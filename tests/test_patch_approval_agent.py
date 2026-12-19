from datetime import datetime, timedelta

import pytest

from agents.patch_approval_agent import (
    PatchReviewStore, authorize_patch, prepare_patch_review, submit_patch_decision,
)
from agents.remediation_patch_agent import generate_snapshot_patch, patch_identity, validate_snapshot_patch
from services.project_archive import ProjectArchive
from test_patch_validation import fixture_snapshot


@pytest.fixture
def context():
    archive, data, dep, vuln, fixed = fixture_snapshot("requirements.txt", b"demo==1.0\n")
    patch = generate_snapshot_patch(archive, data, dep, vuln, fixed)
    validation = validate_snapshot_patch(patch, archive, data)
    return archive, data, patch, validation


def approve(store, context, review_id, **kwargs):
    archive, data, patch, validation = context
    return submit_patch_decision(store, review_id, "APPROVED", "Developer", patch=patch,
                                 archive=archive, scan_data=data, validation=validation, **kwargs)


def test_pending_approval_and_authorization(context):
    archive, data, patch, validation = context
    store = PatchReviewStore()
    pending = prepare_patch_review(patch, store)
    assert pending["decision"] == "PENDING" and pending["reviewer_identity"] is None
    assert pending == prepare_patch_review(patch, store)
    assert not authorize_patch(store, patch, archive, data, archive.scan_identity)["authorized"]
    approved = approve(store, context, pending["review_id"], comment="Reviewed")
    timestamp = datetime.fromisoformat(approved["decision_timestamp"])
    assert timestamp.utcoffset() == timedelta(0)
    assert approved["validation_evidence"] == validation
    assert authorize_patch(store, patch, archive, data, archive.scan_identity)["authorized"]
    assert prepare_patch_review(patch, store) == approved
    with pytest.raises(ValueError):
        approve(store, context, pending["review_id"])
    assert not authorize_patch(store, patch, archive, data, "other")["authorized"]
    assert not authorize_patch(PatchReviewStore(), patch, archive, data, archive.scan_identity)["authorized"]


@pytest.mark.parametrize("status", ["NOT_RUN", "FAILED", "STALE", "NOT_SUPPORTED", "VALIDATED"])
def test_untrusted_validation_blocked_and_rejection_allowed(context, status):
    archive, data, patch, validation = context
    store = PatchReviewStore()
    rid = prepare_patch_review(patch, store)["review_id"]
    forged = {**validation, "validation_status": status, "evidence": ["forged"]}
    with pytest.raises(ValueError):
        submit_patch_decision(store, rid, "APPROVED", "Dev", patch=patch, archive=archive,
                              scan_data=data, validation=forged)
    rejected = submit_patch_decision(store, rid, "REJECTED", "Dev", patch=patch, validation=forged,
                                     comment="Validation needs review")
    assert rejected["decision"] == "REJECTED" and rejected["validation_evidence"] is None
    assert not authorize_patch(store, patch, archive, data, archive.scan_identity)["authorized"]
    with pytest.raises(ValueError):
        submit_patch_decision(store, rid, "REJECTED", "Dev", patch=patch, comment="Again")


@pytest.mark.parametrize("field,value", [
    ("proposed_version", "1.2"), ("unified_diff", "bad"), ("original_file_sha256", "b" * 64),
    ("patched_file_sha256", "b" * 64), ("scan_identity", "c" * 64), ("archive_sha256", "c" * 64),
    ("declaration_fingerprint", "b" * 64),
])
def test_tampered_patch_cannot_reuse_approval(context, field, value):
    archive, data, patch, validation = context
    store = PatchReviewStore()
    rid = prepare_patch_review(patch, store)["review_id"]
    approve(store, context, rid)
    changed = {**patch, "payload": {**patch["payload"], field: value}}
    assert not authorize_patch(store, changed, archive, data, archive.scan_identity)["authorized"]
    try:
        changed.update(patch_identity(changed["payload"]))
    except ValueError:
        return
    new = prepare_patch_review(changed, store)
    assert new["review_id"] != rid and new["decision"] == "PENDING"
    with pytest.raises(ValueError):
        submit_patch_decision(store, new["review_id"], "APPROVED", "Dev", patch=changed,
                              archive=archive, scan_data=data, validation=validation)
    assert store.get(rid)["decision"] == "APPROVED"


@pytest.mark.parametrize("reviewer,decision,comment", [
    ("", "APPROVED", None), (" " * 201, "APPROVED", None), ("Dev\n", "APPROVED", None),
    ("Dev", "PENDING", None), ("Dev", "approve", None), ("Dev", "REJECTED", ""),
    ("Dev", "APPROVED", "x" * 2001),
])
def test_invalid_decision_metadata(context, reviewer, decision, comment):
    archive, data, patch, validation = context
    store = PatchReviewStore()
    rid = prepare_patch_review(patch, store)["review_id"]
    with pytest.raises(ValueError):
        submit_patch_decision(store, rid, decision, reviewer, patch=patch, archive=archive,
                              scan_data=data, validation=validation, comment=comment)
    assert store.get(rid)["decision"] == "PENDING"


def test_missing_validation_stale_archive_and_unknown_review(context):
    archive, data, patch, validation = context
    store = PatchReviewStore()
    rid = prepare_patch_review(patch, store)["review_id"]
    for kwargs in ({"validation": None}, {"validation": {"validation_status": "VALIDATED"}},
                   {"archive": ProjectArchive(archive.provenance, b"bad")},
                   {"scan_data": {**data, "vulnerabilities": []}}):
        args = dict(patch=patch, archive=archive, scan_data=data, validation=validation)
        args.update(kwargs)
        with pytest.raises(ValueError):
            submit_patch_decision(store, rid, "APPROVED", "Dev", **args)
    with pytest.raises(ValueError):
        submit_patch_decision(store, "unknown", "REJECTED", "Dev", patch=patch, comment="No")
    with pytest.raises(ValueError):
        prepare_patch_review({"decision": "APPROVED", "proposal_id": "legacy"}, store)
    approve(store, context, rid)
    assert not authorize_patch(store, patch, archive, {**data, "dependencies": []}, archive.scan_identity)["authorized"]
    assert not authorize_patch(store, patch, ProjectArchive(archive.provenance, b"bad"), data,
                               archive.scan_identity)["authorized"]
