import copy
from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest

from services.patch_session import (
    authorized_download, decide_patch, finding_choices, generate_for_selection, patch_session,
    review_for, validate_patch,
)
from test_patch_validation import fixture_snapshot


@pytest.fixture(params=[False, True])
def snapshot(request):
    archive, data, dep, vuln, fixed = fixture_snapshot("requirements.txt", b"demo==1.0\n", request.param)
    state = {"vulntriage_upload": archive.scan_identity}
    return state, archive, data, fixed


def generate(snapshot):
    state, archive, data, fixed = snapshot
    result = generate_for_selection(state, archive, data, "0", fixed)
    assert result["generation_status"] == "GENERATED", result
    return result["patch_id"]


def test_generation_validation_approval_and_report_download(snapshot):
    state, archive, data, fixed = snapshot
    workflow = patch_session(state, archive, data)
    assert not workflow["patches"] and finding_choices(data)["0"]["eligible"]
    with pytest.raises(ValueError):
        generate_for_selection(state, archive, data, "0", "999")
    pid = generate(snapshot)
    assert authorized_download(state, archive, data, pid) is None
    with pytest.raises(ValueError):
        decide_patch(state, archive, data, pid, "APPROVED", "", "")
    assert review_for(workflow, pid)["decision"] == "PENDING"
    assert validate_patch(state, archive, data, pid)["validation_status"] == "VALIDATED"
    review = decide_patch(state, archive, data, pid, "APPROVED", "Dev", "Reviewed")
    assert datetime.fromisoformat(review["decision_timestamp"]).utcoffset().total_seconds() == 0
    assert review_for(workflow, pid)["decision"] == "APPROVED"
    name, content = authorized_download(state, archive, data, pid)
    assert name.endswith(".patch") and content == workflow["patches"][pid]["payload"]["unified_diff"].encode()
    assert generate(snapshot) == pid
    assert review_for(workflow, pid)["decision"] == "APPROVED"
    with pytest.raises(ValueError):
        decide_patch(state, archive, data, pid, "REJECTED", "Dev", "Again")
    workflow["patches"][pid]["payload"]["proposed_version"] = "9.9"
    assert authorized_download(state, archive, data, pid) is None


def test_rejection_and_scan_isolation(snapshot):
    state, archive, data, fixed = snapshot
    pid = generate(snapshot)
    assert decide_patch(state, archive, data, pid, "REJECTED", "Dev", "Review needed")["decision"] == "REJECTED"
    assert authorized_download(state, archive, data, pid) is None
    old = patch_session(state, archive, data)
    state["vulntriage_upload"] = "different"
    with pytest.raises(ValueError):
        patch_session(state, archive, data)
    assert old["patches"]


def test_excludes_exposure_and_unsupported_declarations(snapshot):
    state, archive, data, fixed = snapshot
    changed = copy.deepcopy(data)
    changed["vulnerabilities"][0]["declared_constraint"] = ">=1"
    assert not finding_choices(changed)
    changed = copy.deepcopy(data)
    changed["dependencies"][0]["dependency_relationship"] = "transitive"
    assert not finding_choices(changed)["0"]["eligible"]
    with pytest.raises(ValueError):
        generate_for_selection(state, archive, changed, "0", fixed)


def test_npm_preview_and_lockfile_unchanged():
    archive, data, _, _, fixed = fixture_snapshot("package.json", b'{\n  "dependencies": {\n    "demo": "1.0.0"\n  }\n}\n')
    state = {"vulntriage_upload": archive.scan_identity}
    original = archive.getvalue()
    result = generate_for_selection(state, archive, data, "0", fixed)
    assert result["generation_status"] == "GENERATED"
    assert '"demo": "1.1.0"' in result["payload"]["unified_diff"]
    assert archive.getvalue() == original


def test_candidate_and_advisory_reviews_are_isolated(snapshot):
    state, archive, data, fixed = snapshot
    data = copy.deepcopy(data)
    alternate = "1.2.0" if data["vulnerabilities"][0]["ecosystem"] == "npm" else "1.2"
    data["vulnerabilities"][0]["fixed_versions"].append(alternate)
    other = {**data["vulnerabilities"][0], "vulnerability_id": "OSV-2"}
    data["vulnerabilities"].append(other)
    first = generate_for_selection(state, archive, data, "0", fixed)["patch_id"]
    decide_patch(state, archive, data, first, "APPROVED", "Dev", "")
    second = generate_for_selection(state, archive, data, "0", alternate)["patch_id"]
    third = generate_for_selection(state, archive, data, "1", fixed)["patch_id"]
    workflow = patch_session(state, archive, data)
    assert len({first, second, third}) == 3
    assert review_for(workflow, second)["decision"] == review_for(workflow, third)["decision"] == "PENDING"
    assert authorized_download(state, archive, data, second) is None
    assert authorized_download(state, archive, data, third) is None


def test_dashboard_requires_explicit_selection_and_reports_only_authorized(snapshot):
    from services.patch_dashboard import render_patches

    state, archive, data, fixed = snapshot
    ui = MagicMock()
    ui.columns.return_value = [MagicMock() for _ in range(4)]
    ui.selectbox.return_value = None
    ui.button.return_value = False
    with patch("services.patch_dashboard.st", ui):
        render_patches(data, archive, state)
        assert not patch_session(state, archive, data)["patches"]
        ui.download_button.assert_not_called()
        render_patches(data, archive, state, reports=True)
        ui.download_button.assert_not_called()
        pid = generate(snapshot)
        decide_patch(state, archive, data, pid, "APPROVED", "Dev", "")
        render_patches(data, archive, state, reports=True)
        assert ui.download_button.call_args.args[1] == patch_session(state, archive, data)["patches"][pid]["payload"]["unified_diff"].encode()
