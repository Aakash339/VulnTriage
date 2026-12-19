import hashlib
import io
import json
import shutil
import subprocess
import zipfile

import pytest

from agents.dependency_agent import parse_dependencies
from agents.remediation_patch_agent import generate_npm_patch, generate_python_patch
from services.project_archive import ArchiveProvenance, ProjectArchive
from utils.npm_manifest_patch import patch_npm_manifest


@pytest.mark.parametrize("section", ["dependencies", "devDependencies", "optionalDependencies"])
@pytest.mark.parametrize("name", ["lodash", "@scope/pkg"])
@pytest.mark.parametrize("newline,ending", [("\n", True), ("\r\n", True), ("\n", False), ("\r\n", False)])
def test_token_only_and_formatting(section, name, newline, ending):
    raw = ('{' + newline + '  "private": true,' + newline + '  "' + section + '": {' + newline +
           '    "' + name + '": "1.2.3",' + newline + '    "other": "9.0.0"' + newline +
           '  }' + newline + '}' + (newline if ending else '')).encode()
    patched, diff = patch_npm_manifest(raw, "app/package.json", name, "1.2.3", "1.2.4", "1.2.3", section)
    assert patched == raw.replace(b'"1.2.3"', b'"1.2.4"')
    assert diff.startswith("--- a/app/package.json\n+++ b/app/package.json\n")
    assert '"other"' not in diff and '"private"' not in diff
    assert (patched, diff) == patch_npm_manifest(raw, "app/package.json", name, "1.2.3", "1.2.4", "1.2.3", section)


@pytest.mark.parametrize("raw,section", [
    (b'{"dependencies":{"x":"1.2.3","x":"1.2.3"}}', "dependencies"),
    (b'{"dependencies":{"x":"1.2.3"},"devDependencies":{"x":"1.2.3"}}', "dependencies"),
    (b'{"dependencies":', "dependencies"),
    (b'{"dependencies":{"x":"1.2.3"},"bad":NaN}', "dependencies"),
    (b'{"dependencies":{"x":"1.2.3"},"overrides":{}}', "dependencies"),
    (b'{"dependencies":{"x":"1.2.3"},"resolutions":{}}', "dependencies"),
    (b'{"peerDependencies":{"x":"1.2.3"}}', "peerDependencies"),
    (b'{"dependencies":{"\\u0078":"1.2.3"}}', "dependencies"),
    (b'{"dependencies":{"x":"1.2.\\u0033"}}', "dependencies"),
    (b'{"dependencies":{"x":"1.2.3"}}', "dependencies"),
])
def test_reject_unsafe_json_or_declarations(raw, section):
    with pytest.raises(ValueError):
        patch_npm_manifest(raw, "package.json", "x", "1.2.3", "1.2.4", "1.2.3", section)


@pytest.mark.parametrize("value", ["^1.2.3", "~1.2.3", "*", "npm:other@1.2.3", "workspace:*",
                                   "file:../x", "git+https://example.test/x", "https://example.test/x"])
def test_no_range_or_custom_source_conversion(value):
    raw = json.dumps({"dependencies": {"x": value}}, indent=2).encode()
    with pytest.raises(ValueError):
        patch_npm_manifest(raw, "package.json", "x", "1.2.3", "1.2.4", value, "dependencies")


@pytest.mark.parametrize("version", ["^1.2.4", "latest", "1.2", "1.2.04", "1.2.4-01", "1.2.4\n", "file:x"])
def test_invalid_candidate(version):
    raw = b'{\n  "dependencies": {\n    "x": "1.2.3"\n  }\n}'
    with pytest.raises(ValueError):
        patch_npm_manifest(raw, "package.json", "x", "1.2.3", version, "1.2.3", "dependencies")


def make_scan(root, extra=None):
    raw = b'{\n  "dependencies": {\n    "@scope/pkg": "1.2.3"\n  }\n}\n'
    (root / "package.json").write_bytes(raw)
    files = {"package.json": raw, **(extra or {})}
    for name, value in files.items():
        (root / name).write_bytes(value)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, value in files.items():
            archive.writestr(name, value)
    data = buffer.getvalue()
    snapshot = ProjectArchive(ArchiveProvenance("upload", "test.zip", hashlib.sha256(data).hexdigest()), data)
    dep = next(d for d in parse_dependencies(str(root)) if d["name"] == "@scope/pkg")
    vuln = {"package": "@scope/pkg", "ecosystem": "npm", "installed_version": "1.2.3",
            "vulnerability_id": "OSV-1", "fixed_versions": ["1.2.4"]}
    state = {"archive_provenance": snapshot.provenance, "dependencies": [dep], "vulnerabilities": [vuln]}
    return (str(root), dep, vuln, "1.2.4", snapshot.scan_identity, snapshot), state, files


def test_engine_provenance_and_lockfile_immutability(tmp_path):
    lock = b'{"lockfileVersion":3,"packages":{"node_modules/@scope/pkg":{"version":"1.2.3"}}}'
    args, state, files = make_scan(tmp_path, {"package-lock.json": lock})
    result = generate_npm_patch(*args, scan_data=state)
    assert result["generation_status"] == "GENERATED" and result["validation_status"] == "NOT_RUN"
    assert result == generate_npm_patch(*args, scan_data=state)
    assert result["payload"]["ecosystem"] == "npm" and result["payload"]["package"] == "@scope/pkg"
    assert any("package-lock.json" in item and "regeneration" in item for item in result["limitations"])
    assert all((tmp_path / name).read_bytes() == value for name, value in files.items())
    assert generate_python_patch(*args, scan_data=state)["generation_status"] != "GENERATED"


def test_reject_stale_identity_and_unverified_inputs(tmp_path):
    args, state, _ = make_scan(tmp_path)
    root, dep, vuln, version, identity, archive = args
    for modified in ({**vuln, "ecosystem": "PyPI"}, {**vuln, "package": "scope-pkg"},
                     {**vuln, "installed_version": "1.2.2"}, {**vuln, "fixed_versions": ["^1.2.4"]}):
        changed = (root, dep, modified, "1.2.4", identity, archive)
        assert generate_npm_patch(*changed, scan_data={**state, "vulnerabilities": [modified]})["generation_status"] != "GENERATED"
    for update in ({"dependency_relationship": "transitive"}, {"declarations": []},
                   {"exposure_source_unverified": True}, {"declarations": dep["declarations"] * 2}):
        changed = {**dep, **update}
        assert generate_npm_patch(root, changed, vuln, version, identity, archive,
                                  scan_data={**state, "dependencies": [changed]})["generation_status"] != "GENERATED"
    (tmp_path / "package.json").write_bytes(b'{"dependencies":{}}')
    assert generate_npm_patch(*args, scan_data=state)["generation_status"] == "STALE"


def test_limits_and_unsafe_paths():
    for path in ("../package.json", "C:/package.json", "bad\n/package.json"):
        with pytest.raises(ValueError):
            patch_npm_manifest(b'{}', path, "x", "1.2.3", "1.2.4", "1.2.3", "dependencies")
    with pytest.raises(ValueError):
        patch_npm_manifest(b" " * (5 * 1024 * 1024 + 1), "package.json", "x", "1.2.3", "1.2.4", "1.2.3", "dependencies")


def test_custom_registry_and_lock_only_are_not_editable(tmp_path):
    args, state, _ = make_scan(tmp_path, {".npmrc": b"registry=https://example.test/\n"})
    assert generate_npm_patch(*args, scan_data=state)["generation_status"] != "GENERATED"
    (tmp_path / ".npmrc").unlink()
    (tmp_path / "package.json").unlink()
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"node_modules/@scope/pkg":{"version":"1.2.3"}}}')
    dep = next(d for d in parse_dependencies(str(tmp_path)) if d["name"] == "@scope/pkg")
    root, _, vuln, version, identity, archive = args
    assert generate_npm_patch(root, dep, vuln, version, identity, archive,
                              scan_data={**state, "dependencies": [dep]})["generation_status"] != "GENERATED"


def test_peer_dependency_is_not_a_direct_upgrade(tmp_path):
    args, state, _ = make_scan(tmp_path)
    root, dep, vuln, version, identity, archive = args
    raw = b'{\n  "peerDependencies": {\n    "@scope/pkg": "1.2.3"\n  }\n}\n'
    (tmp_path / "package.json").write_bytes(raw)
    peer = next(d for d in parse_dependencies(root) if d["name"] == "@scope/pkg")
    assert generate_npm_patch(root, peer, vuln, version, identity, archive,
                              scan_data={**state, "dependencies": [peer]})["generation_status"] != "GENERATED"


@pytest.mark.skipif(shutil.which("git") is None, reason="Git is needed to verify patch application")
@pytest.mark.parametrize("newline,ending", [("\n", True), ("\r\n", True), ("\n", False), ("\r\n", False)])
def test_diff_applies_to_static_fixture(tmp_path, newline, ending):
    raw = ('{' + newline + '  "dependencies": {' + newline + '    "x": "1.2.3"' + newline +
           '  }' + newline + '}' + (newline if ending else '')).encode()
    patched, diff = patch_npm_manifest(raw, "package.json", "x", "1.2.3", "1.2.4", "1.2.3", "dependencies")
    target = tmp_path / "package.json"
    target.write_bytes(raw)
    result = subprocess.run([shutil.which("git"), "-c", "core.autocrlf=false", "apply", "--unidiff-zero",
                             "--whitespace=nowarn", "-"], input=diff.encode(), cwd=tmp_path, capture_output=True)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert hashlib.sha256(target.read_bytes()).digest() == hashlib.sha256(patched).digest()
