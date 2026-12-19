"""Session-local patch workflow. All operations bind to the active scan snapshot."""

import hashlib
import json
import re

from agents.patch_approval_agent import PatchReviewStore, authorize_patch, prepare_patch_review, submit_patch_decision
from agents.remediation_patch_agent import generate_snapshot_patch, validate_snapshot_patch, valid_version
from utils.declaration_provenance import package_key


def patch_session(state, archive, scan_data):
    """Return isolated state only for the currently verified completed scan."""
    if (archive is None or not isinstance(scan_data, dict)
            or scan_data.get("archive_provenance") != archive.provenance
            or state.get("vulntriage_upload") != archive.scan_identity):
        raise ValueError("The active scan snapshot is unavailable or stale.")
    identity = archive.scan_identity
    current = state.get("soc_patch_workflow")
    if not isinstance(current, dict) or current.get("scan_identity") != identity:
        current = {"scan_identity": identity, "patches": {}, "validations": {},
                   "selections": {}, "reviews": PatchReviewStore()}
        state["soc_patch_workflow"] = current
    return current


def finding_choices(data):
    """Return version-specific findings only, retaining distinct manifest ownership."""
    choices = {}
    for index, finding in enumerate(data.get("vulnerabilities", [])):
        if not isinstance(finding, dict) or "declared_constraint" in finding or "status" in finding:
            continue
        eco, package, version = (finding.get(k) for k in ("ecosystem", "package", "installed_version"))
        if (eco not in ("PyPI", "npm", "Maven") or not isinstance(package, str)
                or not isinstance(version, str) or not version):
            continue
        matches = [d for d in data.get("dependencies", []) if isinstance(d, dict)
                   and d.get("ecosystem") == eco and package_key(d.get("name"), eco) == package_key(package, eco)
                   and d.get("version") == version]
        candidates = finding.get("fixed_versions")
        candidates = sorted({v for v in candidates if valid_version(v, eco) and v != version}) if isinstance(candidates, list) else []
        dep = matches[0] if len(matches) == 1 else None
        declarations = dep.get("declarations", []) if dep else []
        declaration = declarations[0] if isinstance(declarations, list) and len(declarations) == 1 and isinstance(declarations[0], dict) else None
        eligible = bool(eco in ("PyPI", "npm") and dep and declaration and candidates
                        and dep.get("dependency_relationship") == "direct"
                        and dep.get("resolution_status") in ("EXACT_PINNED", "LOCKFILE_RESOLVED")
                        and not dep.get("exposure_source_unverified") and not declaration.get("source_unverified")
                        and declaration.get("declared_version") == version)
        choices[str(index)] = {"finding": finding, "dependency": dep, "declaration": declaration,
                               "candidates": candidates, "eligible": eligible}
    return choices


def generate_for_selection(state, archive, data, finding_key, version):
    workflow = patch_session(state, archive, data)
    choice = finding_choices(data).get(finding_key)
    if not choice or not choice["eligible"] or version not in choice["candidates"]:
        raise ValueError("Select an eligible finding and an OSV fixed version.")
    result = generate_snapshot_patch(archive, data, choice["dependency"], choice["finding"], version)
    if result.get("generation_status") != "GENERATED":
        return result
    patch_id = result["patch_id"]
    workflow["patches"].setdefault(patch_id, result)
    workflow["selections"][(finding_key, version)] = patch_id
    prepare_patch_review(workflow["patches"][patch_id], workflow["reviews"])
    return workflow["patches"][patch_id]


def validate_patch(state, archive, data, patch_id):
    workflow = patch_session(state, archive, data)
    result = validate_snapshot_patch(workflow["patches"][patch_id], archive, data)
    workflow["validations"][patch_id] = result
    return result


def decide_patch(state, archive, data, patch_id, decision, reviewer, comment):
    workflow = patch_session(state, archive, data)
    patch = workflow["patches"][patch_id]
    review = prepare_patch_review(patch, workflow["reviews"])
    validation = validate_patch(state, archive, data, patch_id) if decision == "APPROVED" else None
    return submit_patch_decision(workflow["reviews"], review["review_id"], decision, reviewer,
                                 patch=patch, archive=archive, scan_data=data, validation=validation, comment=comment)


def authorized_download(state, archive, data, patch_id):
    workflow = patch_session(state, archive, data)
    patch = workflow["patches"].get(patch_id)
    if not patch or not authorize_patch(workflow["reviews"], patch, archive, data, workflow["scan_identity"])["authorized"]:
        return None
    payload = patch["payload"]
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", payload["package"]).strip(".-")[:80] or "package"
    return (f"{name}-{patch['patch_sha256'][:12]}.patch", payload["unified_diff"].encode("utf-8"))


def review_for(workflow, patch_id):
    return prepare_patch_review(workflow["patches"][patch_id], workflow["reviews"])
