import json
import io
import zipfile
from unittest.mock import patch

import pytest

import app
from agents.dependency_agent import parse_dependencies
from agents.vulnerability_agent import scan_vulnerabilities
from orchestrator import run_vulntriage
from utils.python_manifests import MAX_MANIFEST_BYTES


def write(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_pyproject_groups_markers_and_poetry_lock(tmp_path):
    write(tmp_path, "pyproject.toml", '''
[project]
dependencies = ["requests>=2,<3; python_version >= '3.10'"]
[project.optional-dependencies]
test = ["pytest==8.1.0"]
[tool.poetry.dependencies]
python = ">=3.10"
httpx = "^0.27.0"
[tool.poetry.group.dev.dependencies]
ruff = "~0.5.0"
''')
    write(tmp_path, "poetry.lock", '''
[[package]]
name = "requests"
version = "2.32.0"
[[package]]
name = "httpx"
version = "0.27.2"
[[package]]
name = "transitive"
version = "1.0"
optional = true
''')
    records = parse_dependencies(str(tmp_path))
    assert not any(d["name"] == "python" for d in records)
    assert any(d["name"] == "pytest" and d["resolution_status"] == "EXACT_PINNED" for d in records)
    assert any(d["name"] == "httpx" and d["declared_version"] == "^0.27.0" for d in records)
    assert any(d["name"] == "transitive" and d["declared_version"] == "" for d in records)
    assert any(d["name"] == "ruff" and d["resolution_status"] == "RANGE_DECLARED" for d in records)


def test_uv_sources_versions_and_sibling_isolation(tmp_path):
    write(tmp_path, "a/pyproject.toml", '[project]\ndependencies = ["Demo>=1,<2", "local==1.0"]\n')
    write(tmp_path, "a/uv.lock", '''
[[package]]
name = "demo"
version = "1.5"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "demo"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "local"
version = "1.0"
source = { editable = "." }
[[package]]
name = "gitdep"
version = "3.0"
source = { git = "https://example.test/repo" }
''')
    write(tmp_path, "b/pyproject.toml", '[project]\ndependencies = ["demo>=1,<2"]\n')
    records = parse_dependencies(str(tmp_path))
    assert all(d["resolution_status"] == "UNRESOLVED" for d in records if d["name"] in ("local", "gitdep"))
    assert any(d["source_file"] == "b/pyproject.toml" and d["resolution_status"] == "RANGE_DECLARED" for d in records)
    assert {d["version"] for d in records if d["name"] == "demo" and d["resolution_status"] == "LOCKFILE_RESOLVED"} == {"1.5", "2.0"}
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}) as query:
        scan_vulnerabilities(records)
    assert {c.args[0] for c in query.call_args_list} == {"demo"}


def test_pipfile_and_lock_and_conflict(tmp_path):
    write(tmp_path, "Pipfile", '[packages]\nrequests = ">=2,<3"\n[dev-packages]\npytest = "==8.0"\nlocal = {path="../local", editable=true}\n')
    write(tmp_path, "Pipfile.lock", json.dumps({"default": {"requests": {"version": "==2.32.0"},
        "local": {"path": "../local", "editable": True}}, "develop": {"pytest": {"version": "==9.0"}}}))
    records = parse_dependencies(str(tmp_path))
    assert any(d["name"] == "requests" and d["resolution_status"] == "LOCKFILE_RESOLVED" for d in records)
    assert any(d["name"] == "pytest" and d["resolution_status"] == "UNRESOLVED" for d in records)
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}) as query:
        scan_vulnerabilities(records)
    assert "local" not in {c.args[0] for c in query.call_args_list}


def test_markers_and_incompatible_lock_remain_uncertain(tmp_path):
    write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["a>=2; sys_platform == \'win32\'"]\n')
    write(tmp_path, "uv.lock", '''[[package]]
name = "a"
version = "2.1"
source = {registry = "https://pypi.org/simple"}
resolution-markers = ["sys_platform == 'linux'"]
''')
    records = parse_dependencies(str(tmp_path))
    assert any(d["source_file"] == "pyproject.toml" and d["resolution_status"] == "UNRESOLVED" for d in records)


def test_requirements_variants_discovery_and_includes_not_followed(tmp_path):
    write(tmp_path, "requirements-dev.txt", "a==1\n-r ../outside.txt\n-c constraints.txt\n")
    write(tmp_path, "requirements_prod.txt", "b>=2\n")
    write(tmp_path, "notes.txt", "not-a-dependency==1\n")
    write(tmp_path, "constraints.txt", "constraint==1\n")
    records = parse_dependencies(str(tmp_path))
    assert {d["name"] for d in records} == {"a", "b"}
    assert app._find_project_root(tmp_path) == tmp_path


@pytest.mark.parametrize("name,contents", [("uv.lock", "[[broken"), ("poetry.lock", "package = 1"),
    ("Pipfile.lock", "{broken"), ("pyproject.toml", "[project\ndependencies = []"),
    ("Pipfile", "x" * (MAX_MANIFEST_BYTES + 1))])
def test_malformed_or_oversized_manifest_marks_coverage_partial(tmp_path, name, contents):
    write(tmp_path, name, contents)
    coverage = {}
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        run_vulntriage(str(tmp_path), coverage=coverage)
    assert coverage["parsing_failures"] >= 1 and coverage["status"] == "PARTIAL"


@pytest.mark.parametrize("github", [False, True])
def test_python_lock_scan_from_archive(tmp_path, github):
    from services.github_repository import RepositoryMetadata, RepositoryRef, RepositorySnapshot
    from services.project_archive import ProjectArchive
    from types import SimpleNamespace

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("generated/pyproject.toml", '[project]\ndependencies = ["requests>=2,<3"]\n')
        archive.writestr("generated/uv.lock", '''[[package]]
name = "requests"
version = "2.32.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{name = "urllib3"}]
[[package]]
name = "urllib3"
version = "2.2.0"
source = { registry = "https://pypi.org/simple" }
''')
    data = buffer.getvalue()
    if github:
        meta = RepositoryMetadata(RepositoryRef("owner", "project"), "main")
        source = ProjectArchive.from_github_snapshot(RepositorySnapshot(meta, "main", "a" * 40, data))
    else:
        source = ProjectArchive.from_upload(SimpleNamespace(name="project.zip", getvalue=lambda: data))
    root = app._extract_scan_archive(source, tmp_path)
    coverage = {}
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}) as query:
        run_vulntriage(str(root), coverage=coverage)
    assert {c.args for c in query.call_args_list} == {
        ("requests", "2.32.0", "PyPI"), ("urllib3", "2.2.0", "PyPI")}
    assert coverage["status"] == "COMPLETE" and coverage["lockfile_resolved_dependencies"] == 2
    assert next(d for d in parse_dependencies(str(root)) if d["name"] == "requests")["dependency_evidence"] == ["urllib3"]
