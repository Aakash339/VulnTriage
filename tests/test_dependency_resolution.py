import json
import io
import zipfile
from unittest.mock import patch

import pytest

from agents.dependency_agent import parse_dependencies
from agents.vulnerability_agent import scan_vulnerabilities
from orchestrator import run_vulntriage
from utils.dependency_resolution import classify_version, lock_satisfies


@pytest.mark.parametrize("ecosystem,value,status", [
    ("PyPI", "2.31.0", "EXACT_PINNED"), ("PyPI", ">=2.0,<3", "RANGE_DECLARED"),
    ("PyPI", "==1.*", "RANGE_DECLARED"), ("PyPI", "", "UNRESOLVED"),
    ("PyPI", "https://example.test/pkg.whl", "UNRESOLVED"), ("PyPI", "???", "UNRESOLVED"),
    ("npm", "1.2.3", "EXACT_PINNED"), ("npm", "^1.2.3", "RANGE_DECLARED"),
    ("npm", "*", "RANGE_DECLARED"), ("npm", "latest", "UNRESOLVED"),
    ("Maven", "1.0.Final", "EXACT_PINNED"), ("Maven", "[1,2)", "RANGE_DECLARED"),
    ("Maven", "${version}", "UNRESOLVED"), ("Maven", "1.+", "UNRESOLVED"),
])
def test_classification(ecosystem, value, status):
    result = classify_version(ecosystem, value)
    assert result["resolution_status"] == status
    assert result["resolved_version"] is None and result["resolution_reason"]


@pytest.mark.parametrize("ecosystem,declared,locked,expected", [
    ("npm", "^1.2.0", "1.4.0", True), ("npm", "^1.2.0", "2.0.0", False),
    ("Maven", "1.0", "1.2", False), ("Maven", "1.+", "1.2", True),
    ("PyPI", ">=2,<3", "2.5", True), ("PyPI", ">=2,<3", "3.0", False),
])
def test_lock_compatibility(ecosystem, declared, locked, expected):
    assert lock_satisfies(ecosystem, declared, locked) is expected


def write(root, name, contents):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")


def npm(root, folder, declaration, versions):
    write(root, folder + "/package.json", json.dumps({"dependencies": {"pkg": declaration}}))
    entries = {"node_modules/pkg": {"version": versions[0]}}
    for i, version in enumerate(versions[1:]):
        entries[f"node_modules/parent{i}/node_modules/pkg"] = {"version": version}
    write(root, folder + "/package-lock.json", json.dumps({"lockfileVersion": 3, "packages": entries}))


def test_lock_scope_provenance_and_multiple_versions(tmp_path):
    npm(tmp_path, "a", "^1.0.0", ["1.2.0", "2.0.0"])
    npm(tmp_path, "b", "^3.0.0", ["4.0.0"])
    write(tmp_path, "c/package.json", '{"dependencies":{"pkg":"^1.0.0"}}')
    records = parse_dependencies(str(tmp_path))
    a = next(d for d in records if d["version"] == "1.2.0")
    assert (a["resolution_status"], a["declared_version"], a["resolution_source"]) == (
        "LOCKFILE_RESOLVED", "^1.0.0", "a/package-lock.json")
    assert any(d["version"] == "2.0.0" and d["declared_version"] == "" for d in records)
    assert any(d["source_file"] == "b/package.json" and d["resolution_status"] == "UNRESOLVED" for d in records)
    assert any(d["source_file"] == "c/package.json" and d["resolution_status"] == "RANGE_DECLARED" for d in records)


def test_gradle_lock_conflicting_and_dynamic(tmp_path):
    write(tmp_path, "build.gradle", "implementation 'g:a:1.+'\nimplementation 'g:b:2.0'\n")
    write(tmp_path, "gradle.lockfile", "g:a:1.2=runtimeClasspath\ng:b:3.0=runtimeClasspath\n")
    records = parse_dependencies(str(tmp_path))
    assert any(d["name"] == "g:a" and d["declared_version"] == "1.+" for d in records)
    assert any(d["name"] == "g:b" and d["version"] == "2.0" and d["resolution_status"] == "UNRESOLVED" for d in records)


def test_query_metadata_cannot_bypass_validation():
    base = {"name": "pkg", "version": "1.2.3", "ecosystem": "npm", "source_file": "package-lock.json"}
    records = [base, {**base, "resolution_status": "RANGE_DECLARED"},
               {**base, "resolution_status": "LOCKFILE_RESOLVED", "resolved_version": "9.0.0", "resolution_source": "package-lock.json"},
               {**base, "resolution_status": "EXACT_PINNED", "version": "^1.2.3"},
               {**base, "resolution_status": "LOCKFILE_RESOLVED", "resolved_version": "1.2.3", "resolution_source": "package-lock.json", "declared_version": "^2.0.0"}]
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}) as query:
        coverage = {}
        assert scan_vulnerabilities(records, coverage) == []
    query.assert_called_once_with("pkg", "1.2.3", "npm")
    assert coverage["not_queried_dependencies"] == 4


def test_resolution_coverage_partial_and_complete(tmp_path):
    write(tmp_path, "requirements.txt", "requests>=2,<3\npackaging==24.0\n")
    npm(tmp_path, "web", "^1.0.0", ["1.2.0"])
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}) as query:
        coverage = {}
        assert run_vulntriage(str(tmp_path), coverage=coverage) == []
    assert query.call_count == 2
    assert coverage["status"] == "PARTIAL"
    assert (coverage["exact_pinned_dependencies"], coverage["lockfile_resolved_dependencies"],
            coverage["range_declared_dependencies"], coverage["unresolved_dependencies"]) == (1, 1, 1, 0)
    write(tmp_path, "requirements.txt", "requests==2.32.0\npackaging==24.0\n")
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        run_vulntriage(str(tmp_path), coverage=coverage)
    assert coverage["status"] == "COMPLETE"


@pytest.mark.parametrize("source", ["upload", "github"])
def test_archive_resolution_uses_only_evidenced_versions(tmp_path, source):
    import app
    from services.github_repository import RepositoryMetadata, RepositoryRef, RepositorySnapshot
    from services.project_archive import ProjectArchive
    from types import SimpleNamespace

    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("project/requirements.txt", "requests>=2,<3\npackaging==24.0\n")
        archive.writestr("project/web/package.json", '{"dependencies":{"lodash":"^4.0.0"}}')
        archive.writestr("project/web/package-lock.json", json.dumps({"lockfileVersion": 3,
            "packages": {"node_modules/lodash": {"version": "4.17.21"}}}))
    data = output.getvalue()
    if source == "github":
        metadata = RepositoryMetadata(RepositoryRef("owner", "project"), "main")
        snapshot = ProjectArchive.from_github_snapshot(RepositorySnapshot(metadata, "main", "a" * 40, data))
    else:
        snapshot = ProjectArchive.from_upload(SimpleNamespace(name="project.zip", getvalue=lambda: data))
    root = app._extract_scan_archive(snapshot, tmp_path)
    coverage = {}
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}) as query:
        assert run_vulntriage(str(root), coverage=coverage) == []
    assert {call.args for call in query.call_args_list} == {
        ("packaging", "24.0", "PyPI"), ("lodash", "4.17.21", "npm")}
    assert coverage["range_declared_dependencies"] == 1
    assert coverage["lockfile_resolved_dependencies"] == 1
    assert coverage["status"] == "PARTIAL"
