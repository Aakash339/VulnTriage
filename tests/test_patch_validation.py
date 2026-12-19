import hashlib
import io
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from agents.dependency_agent import parse_dependencies
from agents.remediation_patch_agent import generate_snapshot_patch, patch_identity, validate_snapshot_patch
from services.github_repository import RepositoryMetadata, RepositoryRef, RepositorySnapshot
from services.project_archive import ArchiveProvenance, ProjectArchive
from utils.patch_validation import apply_manifest_diff


def fixture_snapshot(filename, content, github=False):
    buffer = io.BytesIO()
    prefix = "owner-repo-abc/" if github else ""
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(prefix + filename, content)
        archive.writestr(prefix + "README.md", "Unrelated content\n")
    raw = buffer.getvalue()
    if github:
        metadata = RepositoryMetadata(RepositoryRef("owner", "repo"), "main")
        snapshot = ProjectArchive.from_github_snapshot(RepositorySnapshot(metadata, "main", "a" * 40, raw))
    else:
        snapshot = ProjectArchive(ArchiveProvenance("upload", "test.zip", hashlib.sha256(raw).hexdigest()), raw)
    with tempfile.TemporaryDirectory() as directory:
        import app
        root = app._extract_scan_archive(snapshot, Path(directory))
        dependencies = parse_dependencies(str(root))
    dep = next(d for d in dependencies if d["name"] == "demo")
    version = dep["version"]
    fixed = "1.1.0" if dep["ecosystem"] == "npm" else "1.1"
    vuln = {"package": "demo", "ecosystem": dep["ecosystem"], "installed_version": version,
            "vulnerability_id": "OSV-1", "fixed_versions": [fixed]}
    data = {"archive_provenance": snapshot.provenance, "dependencies": dependencies, "vulnerabilities": [vuln]}
    return snapshot, data, dep, vuln, fixed


@pytest.mark.parametrize("filename,content", [
    ("requirements.txt", b"demo==1.0\r\nother==2.0\r\n"),
    ("pyproject.toml", b'[project]\ndependencies = ["demo==1.0"]\n'),
    ("pyproject.toml", b'[tool.poetry.dependencies]\ndemo = "1.0"\n'),
    ("package.json", b'{\n  "dependencies": {\n    "demo": "1.0.0"\n  }\n}\n'),
])
@pytest.mark.parametrize("github", [False, True])
def test_snapshot_generation_and_independent_validation(filename, content, github):
    snapshot, data, dep, vuln, fixed = fixture_snapshot(filename, content, github)
    original = snapshot.getvalue()
    generated = generate_snapshot_patch(snapshot, data, dep, vuln, fixed)
    assert generated["generation_status"] == "GENERATED", generated
    assert generated["validation_status"] == "NOT_RUN"
    assert generated == generate_snapshot_patch(snapshot, data, dep, vuln, fixed)
    checked = validate_snapshot_patch(generated, snapshot, data)
    assert checked["validation_status"] == "VALIDATED", checked
    assert checked["patch_id"] == generated["patch_id"] and checked["scan_identity"] == snapshot.scan_identity
    assert apply_manifest_diff(content, filename, generated["payload"]["unified_diff"]) != content
    assert snapshot.getvalue() == original


def test_tampering_and_stale_evidence():
    snapshot, data, dep, vuln, fixed = fixture_snapshot("requirements.txt", b"demo==1.0\n")
    generated = generate_snapshot_patch(snapshot, data, dep, vuln, fixed)
    assert validate_snapshot_patch(generated, snapshot, data)["validation_status"] == "VALIDATED"
    for field, value in (("proposed_version", "1.2"), ("unified_diff", "bad"),
                         ("original_file_sha256", "f" * 64), ("patched_file_sha256", "f" * 64),
                         ("manifest_path", "../requirements.txt"), ("declaration_fingerprint", "f" * 64)):
        changed = {**generated, "payload": {**generated["payload"], field: value}}
        assert validate_snapshot_patch(changed, snapshot, data)["validation_status"] != "VALIDATED"
    changed = {**generated, "payload": {**generated["payload"], "proposed_version": "1.2"}}
    changed.update(patch_identity(changed["payload"]))
    assert validate_snapshot_patch(changed, snapshot, data)["validation_status"] != "VALIDATED"
    assert validate_snapshot_patch(generated, ProjectArchive(snapshot.provenance, b"bad"), data)["validation_status"] == "STALE"
    assert validate_snapshot_patch(generated, snapshot, {**data, "dependencies": []})["validation_status"] == "STALE"
    assert validate_snapshot_patch({**generated, "patch_id": "wrong"}, snapshot, data)["validation_status"] == "FAILED"


def test_cleanup_on_success_and_failure():
    snapshot, data, dep, vuln, fixed = fixture_snapshot("requirements.txt", b"demo==1.0\n")
    generated = generate_snapshot_patch(snapshot, data, dep, vuln, fixed)
    real = tempfile.TemporaryDirectory
    created = []
    with real() as parent:
        def workspace(**kwargs):
            result = real(dir=parent, **kwargs)
            created.append(Path(result.name))
            return result
        with patch("agents.remediation_patch_agent.tempfile.TemporaryDirectory", side_effect=workspace):
            assert validate_snapshot_patch(generated, snapshot, data)["validation_status"] == "VALIDATED"
            with patch("utils.patch_validation.apply_manifest_diff", side_effect=ValueError):
                assert validate_snapshot_patch(generated, snapshot, data)["validation_status"] == "FAILED"
        assert created and all(not p.exists() for p in created)


def test_diff_rejects_extra_changes_and_bad_syntax():
    raw = b"demo==1.0\nother==2.0\n"
    for diff in ("--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1 @@\n-demo==wrong\n+demo==1.1\n",
                 "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1 @@\n-demo==1.0\n+demo==1.1\n+other\n"):
        with pytest.raises(ValueError):
            apply_manifest_diff(raw, "requirements.txt", diff)
