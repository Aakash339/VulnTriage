import hashlib
import io
import zipfile

import pytest

from agents.dependency_agent import parse_dependencies
from agents.remediation_patch_agent import (
    canonical_patch_bytes, check_patch_eligibility, patch_identity, safe_project_file,
    safe_relative_path, valid_version,
)
from services.project_archive import ArchiveProvenance, ProjectArchive


def payload():
    return dict(scan_identity="a" * 64, archive_sha256="a" * 64, ecosystem="PyPI",
                package="Demo_Pkg", vulnerability_ids=["OSV-2", "OSV-1"], installed_version="1.0",
                original_declaration="Demo_Pkg==1.0", proposed_version="1.1", manifest_path="requirements.txt",
                original_file_sha256="b" * 64, patched_file_sha256="c" * 64,
                unified_diff="--- requirements.txt\n+++ requirements.txt\n@@ -1 +1 @@\n-Demo_Pkg==1.0\n+Demo_Pkg==1.1\n")


def test_identity_is_canonical_and_binds_content():
    p = payload()
    identity = patch_identity(p)
    assert identity == patch_identity({**p, "vulnerability_ids": ["OSV-1", "OSV-2"], "review_status": "APPROVED"})
    for field, value in (("package", "other"), ("proposed_version", "1.2"), ("manifest_path", "sub/requirements.txt"),
                         ("original_file_sha256", "d" * 64), ("patched_file_sha256", "e" * 64),
                         ("unified_diff", p["unified_diff"] + "+extra\n"), ("vulnerability_ids", ["OSV-3"])):
        assert identity != patch_identity({**p, field: value})
    assert identity != patch_identity({**p, "scan_identity": "github:" + "f" * 64})
    with pytest.raises(ValueError):
        patch_identity({**p, "unified_diff": ""})
    with pytest.raises(ValueError):
        canonical_patch_bytes({k: v for k, v in p.items() if k != "patched_file_sha256"})


@pytest.mark.parametrize("path", ["../a", "/tmp/a", "C:/a", "C:\\a", "\\\\server\\share", "a/../b",
                                   "a\\b", "a\n+++ b", "a\x00b", "a//b", "./a", "x" * 513])
def test_unsafe_paths(path):
    with pytest.raises(ValueError):
        safe_relative_path(path)


@pytest.mark.parametrize("eco,version,expected", [
    ("PyPI", "1.2rc1", True), ("npm", "1.2.3", True), ("npm", "^1.2.3", False),
    ("PyPI", "1.0\n--index-url", False), ("PyPI", "git+https://x", False),
    ("PyPI", "x" * 200, False), ("Maven", "1.0", False),
])
def test_version_validation(eco, version, expected):
    assert valid_version(version, eco) is expected


@pytest.fixture
def scan(tmp_path):
    content = b"demo==1.0\n"
    (tmp_path / "requirements.txt").write_bytes(content)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("requirements.txt", content)
    raw = data.getvalue()
    digest = hashlib.sha256(raw).hexdigest()
    archive = ProjectArchive(ArchiveProvenance("upload", "test.zip", digest), raw)
    dep = parse_dependencies(str(tmp_path))[0]
    vuln = {"package": "demo", "ecosystem": "PyPI", "installed_version": "1.0",
            "vulnerability_id": "OSV-1", "fixed_versions": ["1.1"]}
    state = {"archive_provenance": archive.provenance, "dependencies": [dep], "vulnerabilities": [vuln]}
    return tmp_path, archive, dep, vuln, state


def check(scan, **changes):
    root, archive, dep, vuln, state = scan
    args = dict(project_path=str(root), dependency=dep, vulnerability=vuln, selected_version="1.1",
                scan_identity=archive.scan_identity, archive=archive, scan_data=state)
    args.update(changes)
    return check_patch_eligibility(**args)


def test_eligible_without_generating_or_editing(scan):
    root, _, dep, _, _ = scan
    assert dep["declarations"][0]["manifest_path"] == "requirements.txt"
    result = check(scan)
    assert result["generation_status"] == "ELIGIBLE" and result["validation_status"] == "NOT_RUN"
    assert "patch_id" not in result and (root / "requirements.txt").read_text() == "demo==1.0\n"


def test_candidate_identity_and_snapshot_checks(scan):
    root, archive, dep, vuln, state = scan
    assert check(scan, selected_version="1.2")["generation_status"] == "NOT_SUPPORTED"
    assert check(scan, scan_identity="b" * 64)["generation_status"] == "STALE"
    assert check(scan, scan_data={})["generation_status"] == "STALE"
    for change in ({"ecosystem": "npm"}, {"package": "other"}, {"installed_version": "2.0"},
                   {"status": "POTENTIAL_EXPOSURE", "declared_constraint": ">=1"}):
        modified = {**vuln, **change}
        result = check(scan, vulnerability=modified, scan_data={**state, "vulnerabilities": [modified]})
        assert result["generation_status"] != "ELIGIBLE"
    (root / "requirements.txt").write_text("demo==1.0\n# changed\n")
    assert check(scan)["generation_status"] == "STALE"


@pytest.mark.parametrize("change,expected", [
    ({"dependency_relationship": "transitive"}, "NOT_SUPPORTED"),
    ({"exposure_source_unverified": True}, "NOT_SUPPORTED"),
    ({"declarations": []}, "NOT_SUPPORTED"),
    ({"declarations": [{}, {}]}, "AMBIGUOUS"),
    ({"resolution_status": "RANGE_DECLARED"}, "NOT_SUPPORTED"),
])
def test_reject_unverified_declarations(scan, change, expected):
    _, _, dep, _, state = scan
    modified = {**dep, **change}
    assert check(scan, dependency=modified, scan_data={**state, "dependencies": [modified]})["generation_status"] == expected


def test_symlink_rejected(tmp_path):
    target = tmp_path / "target"
    target.write_text("x")
    try:
        (tmp_path / "link").symlink_to(target)
    except OSError:
        pytest.skip("Symlinks unavailable on this platform")
    with pytest.raises(ValueError):
        safe_project_file(str(tmp_path), "link")


def test_lockfile_declaration_provenance(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies":{"lodash":"^4.0.0"}}')
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}')
    dep = parse_dependencies(str(tmp_path))[0]
    assert dep["source_file"] == "package-lock.json"
    assert dep["declarations"][0]["manifest_path"] == "package.json"
    assert dep["declarations"][0]["declared_version"] == "^4.0.0"
    assert dep["dependency_relationship"] == "direct"


def test_custom_and_lock_only_provenance(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies":{"demo":"1.0.0"}}')
    (tmp_path / ".npmrc").write_text("registry=https://example.test/")
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"},'
        '"node_modules/transitive":{"version":"2.0.0"}}}')
    deps = parse_dependencies(str(tmp_path))
    demo = next(d for d in deps if d["name"] == "demo" and d["source_file"] == "package-lock.json")
    assert demo["exposure_source_unverified"]
    assert not next(d for d in deps if d["name"] == "transitive").get("declarations")
