import hashlib
import io
import shutil
import subprocess
import zipfile

import pytest

from agents.dependency_agent import parse_dependencies
from agents.remediation_patch_agent import generate_python_patch
from services.project_archive import ArchiveProvenance, ProjectArchive
from utils.declaration_provenance import read_declarations
from utils.python_manifest_patch import patch_python_manifest


@pytest.mark.parametrize("filename", ["requirements.txt", "requirements-dev.txt", "requirements_test.txt"])
@pytest.mark.parametrize("newline,ending", [("\n", True), ("\r\n", True), ("\n", False), ("\r\n", False)])
def test_requirements_preserve_bytes(filename, newline, ending):
    declaration = "Demo_Pkg[extra]==1.0 ; python_version >= '3.10'"
    original = ("# unrelated" + newline + newline + "  " + declaration + "  # note" + (newline if ending else "")).encode()
    patched, diff = patch_python_manifest(original, filename, "demo-pkg", "1.0", "1.1", declaration, "requirements")
    assert patched == original.replace(b"==1.0", b"==1.1")
    assert diff.startswith(f"--- a/{filename}\n+++ b/{filename}\n")
    assert "unrelated" not in diff
    assert ("\\ No newline at end of file" in diff) is not ending
    assert (patched, diff) == patch_python_manifest(original, filename, "demo-pkg", "1.0", "1.1", declaration, "requirements")


@pytest.mark.parametrize("text,section,declaration", [
    ('[project]\ndependencies = ["demo==1.0"]\n', "project.dependencies", "demo==1.0"),
    ('[project]\ndependencies = [\n  "demo[extra]==1.0", # note\n  "other==2.0",\n]\n',
     "project.dependencies", "demo[extra]==1.0"),
    ('[project.optional-dependencies]\ntest = ["demo==1.0"]\n', "project.optional-dependencies.test", "demo==1.0"),
    ('[tool.poetry.dependencies]\ndemo = "==1.0"\n', "tool.poetry.dependencies", "==1.0"),
    ('[tool.poetry.group.dev.dependencies]\ndemo = "1.0"\n', "tool.poetry.group.dev.dependencies", "1.0"),
])
def test_toml_token_only(text, section, declaration):
    patched, diff = patch_python_manifest(text.encode(), "pyproject.toml", "demo", "1.0", "1.1", declaration, section)
    assert patched == text.replace("1.0", "1.1").encode()
    assert diff and "@@ " in diff


@pytest.mark.parametrize("text,section,decl", [
    ("demo==1.0\ndemo==1.0\n", "requirements", "demo==1.0"),
    ("demo>=1.0\n", "requirements", "demo>=1.0"),
    ("demo @ https://example.test/a\n", "requirements", "demo @ https://example.test/a"),
    ('[project]\ndependencies = ["demo==1.0", "demo==1.0"]', "project.dependencies", "demo==1.0"),
    ('[project]\ndependencies = ["demo==1.0"', "project.dependencies", "demo==1.0"),
    ('[project]\ndependencies = ["demo\\u003d\\u003d1.0"]', "project.dependencies", "demo==1.0"),
    ('[tool.poetry.dependencies]\ndemo = {version = "1.0", source = "private"}',
     "tool.poetry.dependencies", "1.0"),
])
def test_reject_ambiguous_or_unsupported(text, section, decl):
    path = "pyproject.toml" if section != "requirements" else "requirements.txt"
    with pytest.raises((ValueError, KeyError)):
        patch_python_manifest(text.encode(), path, "demo", "1.0", "1.1", decl, section)


def test_generated_patch_is_bound_and_never_written(tmp_path):
    raw = b"demo==1.0\nother==2.0\n"
    manifest = tmp_path / "requirements.txt"
    manifest.write_bytes(raw)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("requirements.txt", raw)
    data = buffer.getvalue()
    digest = hashlib.sha256(data).hexdigest()
    snapshot = ProjectArchive(ArchiveProvenance("upload", "test.zip", digest), data)
    dep = next(d for d in parse_dependencies(str(tmp_path)) if d["name"] == "demo")
    vuln = {"package": "demo", "ecosystem": "PyPI", "installed_version": "1.0",
            "vulnerability_id": "OSV-1", "fixed_versions": ["1.1"]}
    state = {"archive_provenance": snapshot.provenance, "dependencies": [dep], "vulnerabilities": [vuln]}
    args = (str(tmp_path), dep, vuln, "1.1", snapshot.scan_identity, snapshot)
    result = generate_python_patch(*args, scan_data=state)
    assert result["generation_status"] == "GENERATED" and result["validation_status"] == "NOT_RUN"
    assert result == generate_python_patch(*args, scan_data=state)
    assert result["payload"]["patched_file_sha256"] == hashlib.sha256(raw.replace(b"1.0", b"1.1")).hexdigest()
    assert manifest.read_bytes() == raw
    assert generate_python_patch(*args, scan_data={})["generation_status"] == "STALE"
    assert generate_python_patch(str(tmp_path), dep, vuln, "1.2", snapshot.scan_identity, snapshot,
                                 scan_data=state)["generation_status"] != "GENERATED"


@pytest.mark.skipif(shutil.which("git") is None, reason="Git is needed to verify patch application")
@pytest.mark.parametrize("raw", [b"# header\ndemo==1.0\nother==2\n", b"demo==1.0",
                                 b"# header\r\ndemo==1.0\r\nother==2\r\n"])
def test_diff_applies_to_temporary_fixture(tmp_path, raw):
    patched, diff = patch_python_manifest(raw, "requirements.txt", "demo", "1.0", "1.1",
                                          "demo==1.0", "requirements")
    target = tmp_path / "requirements.txt"
    target.write_bytes(raw)
    command = [shutil.which("git"), "-c", "core.autocrlf=false", "apply", "--unidiff-zero",
               "--whitespace=nowarn", "-"]
    completed = subprocess.run(command, input=diff.encode(), cwd=tmp_path, capture_output=True, check=False)
    assert completed.returncode == 0, completed.stderr.decode(errors="replace")
    assert target.read_bytes() == patched


def test_sensitive_target_line_and_mixed_endings_rejected():
    for raw in (b"demo==1.0 # token=secret\n", b"demo==1.0\r\nother==2\n"):
        with pytest.raises(ValueError):
            patch_python_manifest(raw, "requirements.txt", "demo", "1.0", "1.1", "demo==1.0", "requirements")
