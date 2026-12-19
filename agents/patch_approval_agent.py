"""Session-local, explicit human review of immutable manifest patches.

The session store is a trusted application object, not an authentication system.
Validation is repeated against the retained snapshot before approval or use.
No project files are written and no project commands are executed.
"""

import copy
import hashlib
import json
from datetime import datetime, timezone

from agents.remediation_patch_agent import canonical_patch_bytes, patch_identity, validate_snapshot_patch


_BOUND_FIELDS = ("scan_identity", "archive_sha256", "ecosystem", "package", "vulnerability_ids",
                 "installed_version", "proposed_version", "manifest_path", "original_file_sha256",
                 "patched_file_sha256", "declaration_fingerprint")


class PatchReviewStore:
    """Keep historical reviews in one Streamlit session; return defensive copies."""

    def __init__(self):
        self._records = {}

    def get(self, review_id):
        return copy.deepcopy(self._records.get(review_id))


def _binding(patch):
    if not isinstance(patch, dict) or patch.get("generation_status") != "GENERATED":
        raise ValueError("A generated patch is required.")
    payload = patch.get("payload")
    if not isinstance(payload, dict) or "declaration_fingerprint" not in payload:
        raise ValueError("Complete patch provenance is required.")
    identity = patch_identity(payload)
    if any(patch.get(key) != value for key, value in identity.items()):
        raise ValueError("Patch identity does not match its content.")
    return {**identity, **{field: copy.deepcopy(payload[field]) for field in _BOUND_FIELDS}}


def _review_id(binding):
    content = json.dumps([binding["scan_identity"], binding["patch_id"], binding["patch_sha256"]],
                         separators=(",", ":")).encode("utf-8")
    return "vt-patch-review-" + hashlib.sha256(content).hexdigest()


def prepare_patch_review(patch, store):
    """Create or reuse a pending review for exactly this generated patch."""
    if not isinstance(store, PatchReviewStore):
        raise ValueError("A session review store is required.")
    binding = _binding(patch)
    review_id = _review_id(binding)
    existing = store.get(review_id)
    if existing:
        if existing["patch_binding"] != binding:
            raise ValueError("Conflicting review binding.")
        return existing
    record = {"review_id": review_id, "patch_binding": binding, "decision": "PENDING",
              "reviewer_identity": None, "decision_timestamp": None, "comment": None,
              "validation_evidence": None}
    store._records[review_id] = copy.deepcopy(record)
    return record


def _validated(patch, archive, scan_data, supplied):
    """Never trust a caller's status or evidence without fresh validation."""
    if not isinstance(supplied, dict) or supplied.get("validation_status") != "VALIDATED":
        raise ValueError("Successful independent validation is required.")
    binding = _binding(patch)
    fresh = validate_snapshot_patch(patch, archive, scan_data)
    if (fresh.get("validation_status") != "VALIDATED" or not fresh.get("evidence")
            or fresh != supplied or fresh.get("patch_id") != binding["patch_id"]
            or fresh.get("patch_sha256") != binding["patch_sha256"]
            or fresh.get("scan_identity") != binding["scan_identity"]):
        raise ValueError("Validation evidence is missing, stale or inconsistent.")
    return fresh


def submit_patch_decision(store, review_id, decision, reviewer_identity, *, patch, archive=None,
                          scan_data=None, validation=None, comment=None):
    """Finalize once. Rejection does not authorize or require successful validation."""
    if not isinstance(store, PatchReviewStore) or not isinstance(review_id, str):
        raise ValueError("Unknown review.")
    record = store.get(review_id)
    if not record or record["decision"] != "PENDING":
        raise ValueError("Review is unknown or already finalized.")
    if decision not in ("APPROVED", "REJECTED"):
        raise ValueError("Decision must be APPROVED or REJECTED.")
    if (not isinstance(reviewer_identity, str) or not reviewer_identity.strip()
            or len(reviewer_identity) > 200 or any(ord(c) < 32 for c in reviewer_identity)):
        raise ValueError("An explicit reviewer identity of at most 200 characters is required.")
    if comment is not None and (not isinstance(comment, str) or len(comment) > 2000):
        raise ValueError("Review comment exceeds the allowed size or is invalid.")
    binding = _binding(patch)
    if binding != record["patch_binding"] or _review_id(binding) != review_id:
        raise ValueError("Patch does not match this review.")
    evidence = None
    if decision == "APPROVED":
        evidence = _validated(patch, archive, scan_data, validation)
    elif not isinstance(comment, str) or not comment.strip():
        raise ValueError("A rejection reason is required.")
    record.update(decision=decision, reviewer_identity=reviewer_identity.strip(),
                  decision_timestamp=datetime.now(timezone.utc).isoformat(),
                  comment=comment.strip() if comment else None, validation_evidence=copy.deepcopy(evidence))
    store._records[review_id] = copy.deepcopy(record)
    return record


def authorize_patch(store, patch, archive, scan_data, active_scan_identity):
    """Check authorization for a reviewed manifest patch in the active scan only."""
    denied = {"authorized": False, "reason": "Patch or review evidence is invalid or stale."}
    try:
        binding = _binding(patch)
        if (not isinstance(store, PatchReviewStore) or active_scan_identity != binding["scan_identity"]
                or archive.scan_identity != active_scan_identity
                or archive.provenance.archive_sha256 != binding["archive_sha256"]):
            return denied
        record = store.get(_review_id(binding))
        if (not record or record["decision"] != "APPROVED" or record["patch_binding"] != binding
                or not record["reviewer_identity"] or not record["decision_timestamp"]):
            return denied
        _validated(patch, archive, scan_data, record["validation_evidence"])
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError):
        return denied
    return {"authorized": True, "review_id": record["review_id"], "patch_id": binding["patch_id"],
            "reason": "Approval authorizes this manifest patch only; runtime compatibility, dependency resolution, "
                      "reviewer identity and complete remediation remain unverified."}
