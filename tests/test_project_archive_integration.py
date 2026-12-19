import csv
import hashlib
import io
import tempfile
import zipfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

import app
from services.github_repository import RepositoryMetadata, RepositoryRef, RepositorySnapshot
from services.project_archive import ProjectArchive
from test_end_to_end_archive import ArchiveToReportIntegrationTests


def zipped(files, prefix=""):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, content in files.items():
            archive.writestr(prefix + name, content)
    return output.getvalue()


def github(data, name="project", branch="main", sha="a" * 40):
    metadata = RepositoryMetadata(RepositoryRef("owner", name), "main")
    return ProjectArchive.from_github_snapshot(RepositorySnapshot(metadata, branch, sha, data))


def upload(data):
    return SimpleNamespace(name="project.zip", getvalue=lambda: data, size=len(data))


class Slot:
    def container(self):
        return nullcontext()


def streamlit(state):
    return SimpleNamespace(session_state=state, container=lambda **_: nullcontext(), markdown=Mock(),
                           subheader=Mock(), progress=Mock(return_value=Mock()), empty=Mock(return_value=Slot()), info=Mock())


@pytest.mark.parametrize("ecosystems", [{"PyPI"}, {"npm"}, {"Maven"}, {"PyPI", "npm", "Maven"}])
def test_equivalent_upload_and_github_scans(ecosystems):
    fixture = ArchiveToReportIntegrationTests
    files = fixture.project_files(ecosystems)
    manual = upload(zipped(files))
    snapshot = github(zipped(files, "owner-project-abc123/"))
    state = {}
    seen_roots = []

    def query(name, version, ecosystem):
        return fixture.osv_response(name, version, ecosystem)

    original = app.run_vulntriage

    def scan(root, **kwargs):
        seen_roots.append(Path(root))
        assert Path(root).is_dir()
        return original(root, **kwargs)

    with patch.object(app, "st", streamlit(state)), patch.object(app, "_render_pipeline"), \
            patch.object(app, "run_vulntriage", side_effect=scan), \
            patch("agents.vulnerability_agent._query", side_effect=query):
        app._scan_with_progress(manual, app._upload_identity(manual))
        assert state["soc_scan_status"] == "completed", state.get("vulntriage_error")
        first = state["soc_scan_data"]
        first_findings = state["vulntriage_findings"]
        app._scan_with_progress(snapshot, app._upload_identity(snapshot))
        assert state["soc_scan_status"] == "completed", state.get("vulntriage_error")
        second = state["soc_scan_data"]
    assert state["vulntriage_findings"] == first_findings
    assert first["dependencies"] == second["dependencies"]
    assert first["reachability"] == second["reachability"]
    assert second["archive_provenance"].commit_sha == "a" * 40
    assert state["soc_scan_archive"] is snapshot
    assert all(not root.exists() for root in seen_roots)
    assert all(row["Reachability Evidence"] for row in csv.DictReader(io.StringIO(
        app.generate_csv_report(first_findings, second["reachability"]).decode("utf-8"))))


def test_snapshot_identity_switching_and_integrity():
    data = zipped({"root/requirements.txt": "requests==2.31.0"})
    first = github(data)
    second = github(data, name="other")
    third = github(data, branch="release", sha="b" * 40)
    assert len({app._upload_identity(first), app._upload_identity(second), app._upload_identity(third),
                app._upload_identity(upload(data))}) == 4
    assert first.provenance.repository_url == "https://github.com/owner/project"
    assert first.provenance.archive_sha256 == hashlib.sha256(data).hexdigest()
    tampered = ProjectArchive(first.provenance, data + b"changed")
    with pytest.raises(ValueError, match="no longer matches"):
        tampered.getvalue()
    with pytest.raises(ValueError, match="snapshot identity"):
        github(data, sha="main")
    state = {"vulntriage_upload": app._upload_identity(first), "vulntriage_findings": [1],
             "soc_scan_data": {"review_proposals": [{"decision": "APPROVED"}]}}
    assert app._cached_scan_matches(app._upload_identity(first), state)
    assert not app._cached_scan_matches(app._upload_identity(second), state)
    assert not app._cached_scan_matches(app._upload_identity(third), state)
    assert not app._cached_scan_matches(app._upload_identity(upload(data)), state)


@pytest.mark.parametrize("contents", [b"not a zip", zipped({"../escape": "bad"}),
    zipped({"root/../../escape": "bad"})])
def test_failed_scan_clears_old_results_and_cleans_workspace(contents):
    snapshot = github(contents)
    state = {"vulntriage_findings": [1], "vulntriage_upload": "old", "soc_scan_data": {"old": True},
             "soc_scan_archive": object()}
    original = tempfile.TemporaryDirectory
    with original() as base:
        created = []

        def temporary(**kwargs):
            result = original(dir=base, **kwargs)
            created.append(Path(result.name))
            return result

        with patch.object(app, "st", streamlit(state)), patch.object(app, "_render_pipeline"), \
                patch.object(app.tempfile, "TemporaryDirectory", side_effect=temporary):
            app._scan_with_progress(snapshot, app._upload_identity(snapshot))
        assert created and all(not path.exists() for path in created)
    assert state["soc_scan_status"] == "failed"
    assert not {"vulntriage_findings", "vulntriage_upload", "soc_scan_data", "soc_scan_archive"}.intersection(state)


def test_pipeline_exception_cleans_workspace():
    snapshot = github(zipped({"repo/requirements.txt": "requests==2.31.0"}))
    roots = []
    state = {}

    def fail(root, **kwargs):
        roots.append(Path(root))
        raise RuntimeError("scan failed")

    with patch.object(app, "st", streamlit(state)), patch.object(app, "_render_pipeline"), \
            patch.object(app, "run_vulntriage", side_effect=fail):
        app._scan_with_progress(snapshot, app._upload_identity(snapshot))
    assert roots and all(not root.exists() for root in roots)
    assert state["soc_scan_status"] == "failed"
    assert "soc_scan_archive" not in state


def test_selected_check_uses_retained_snapshot_and_keeps_approval():
    data = zipped({"generated/requirements.txt": "requests==2.31.0\n", "generated/main.py": "import requests\n"})
    snapshot = github(data)
    state = {"vulntriage_upload": app._upload_identity(snapshot)}
    scan = {"compatibility_assessments": [{"package": "requests", "ecosystem": "PyPI",
            "installed_version": "2.31.0", "candidate_fixed_versions": ["2.32.0"], "assessment_status": "REVIEW_REQUIRED"}],
            "dependencies": [{"name": "requests", "ecosystem": "PyPI", "version": "2.31.0", "source_file": "requirements.txt"}],
            "code_suggestions": [{"package": "requests", "ecosystem": "PyPI", "source_file": "main.py", "line_number": 1}],
            "review_proposals": [{"proposal_id": "p", "decision": "APPROVED"}]}
    roots = []

    def check(root, assessments, suggestions):
        roots.append(Path(root))
        assert (Path(root) / "main.py").read_text() == "import requests\n"
        assert suggestions[0]["proposed_dependency_change"]["to_version"] == "2.32.0"
        return [{"status": "NOT_RUN"}]

    with patch.object(app, "st", streamlit(state)), patch.object(app, "run_compatibility_tests", side_effect=check):
        updated = app._run_selected_compatibility_check(scan, snapshot, "requests", "PyPI", "2.32.0")
        with pytest.raises(ValueError, match="no longer matches"):
            app._run_selected_compatibility_check(scan, github(data, name="other"), "requests", "PyPI", "2.32.0")
    assert roots and all(not root.exists() for root in roots)
    assert updated["review_proposals"] == scan["review_proposals"]
    assert app._compatibility_run_for_selection(updated, "requests", "PyPI", "2.32.0")["result"]["status"] == "NOT_RUN"
    assert snapshot.getvalue() == data
