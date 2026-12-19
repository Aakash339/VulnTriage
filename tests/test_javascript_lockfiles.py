import json
from unittest.mock import patch

import pytest

from agents.dependency_agent import parse_dependencies
from agents.vulnerability_agent import scan_vulnerabilities
from orchestrator import run_vulntriage
from utils.javascript_lockfiles import LockfileError, read_js_lock


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def manifest(root, folder, deps):
    write(root, folder + "package.json", json.dumps({"dependencies": deps}))


def test_yarn_classic_scoped_multiple_selectors_and_versions(tmp_path):
    manifest(tmp_path, "", {"@scope/pkg": "^1.0.0", "other": "^2.0.0"})
    write(tmp_path, "yarn.lock", '''# yarn lockfile v1
"@scope/pkg@^1.0.0", "@scope/pkg@~1.2.0":
  version "1.2.3"
  resolved "https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz"
  dependencies:
    other "^2.0.0"
other@^2.0.0:
  version "2.1.0"
other@^3.0.0:
  version "3.0.0"
''')
    records = parse_dependencies(str(tmp_path))
    assert {(d["name"], d["version"]) for d in records} == {("@scope/pkg", "1.2.3"), ("other", "2.1.0"), ("other", "3.0.0")}
    assert next(d for d in records if d["name"] == "@scope/pkg")["declared_version"] == "^1.0.0"
    assert all(d["resolution_status"] == "LOCKFILE_RESOLVED" for d in records)


def test_berry_protocols_and_aliases(tmp_path):
    manifest(tmp_path, "", {"lodash": "^4.0.0", "local": "workspace:*", "alias": "npm:real@^1"})
    write(tmp_path, "yarn.lock", '''__metadata:
  version: 8
"lodash@npm:^4.0.0":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
"local@workspace:*":
  version: 0.0.0-use.local
  resolution: "local@workspace:."
"alias@npm:real@^1":
  version: 1.2.3
  resolution: "real@npm:1.2.3"
"gitdep@git+https://example.test/repo":
  version: 1.0.0
  resolution: "gitdep@git+https://example.test/repo"
''')
    records = parse_dependencies(str(tmp_path))
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}) as query:
        scan_vulnerabilities(records)
    assert {c.args[0] for c in query.call_args_list} == {"lodash"}


@pytest.mark.parametrize("version,body", [
    ("5.4", '''specifiers: {foo: "^1.0.0"}
dependencies: {foo: "1.2.3_peer@2.0.0"}
packages:
  /foo/1.2.3_peer@2.0.0: {}
  /@scope/bar/2.0.0: {}
'''),
    ("6.0", '''importers:
  .:
    dependencies:
      foo: {specifier: "^1.0.0", version: "1.2.3(peer@2.0.0)"}
packages:
  /foo@1.2.3(peer@2.0.0): {}
  /@scope/bar@2.0.0: {}
'''),
    ("9.0", '''importers:
  .:
    dependencies:
      foo: {specifier: "^1.0.0", version: "1.2.3(peer@2.0.0)"}
packages:
  foo@1.2.3: {}
  '@scope/bar@2.0.0': {}
snapshots:
  foo@1.2.3(peer@2.0.0): {dependencies: {'@scope/bar': 2.0.0}}
  '@scope/bar@2.0.0': {}
''')])
def test_pnpm_versions_and_peer_suffixes(tmp_path, version, body):
    manifest(tmp_path, "", {"foo": "^1.0.0"})
    write(tmp_path, "pnpm-lock.yaml", f"lockfileVersion: '{version}'\n" + body)
    records = parse_dependencies(str(tmp_path))
    assert {(d["name"], d["version"]) for d in records} == {("foo", "1.2.3"), ("@scope/bar", "2.0.0")}
    assert next(d for d in records if d["name"] == "foo")["declared_version"] == "^1.0.0"


def test_importer_isolation_and_conflict(tmp_path):
    manifest(tmp_path, "a/", {"foo": "^1.0.0"})
    manifest(tmp_path, "b/", {"foo": "^2.0.0"})
    write(tmp_path, "pnpm-lock.yaml", '''lockfileVersion: '9.0'
importers:
  a: {dependencies: {foo: {specifier: "^1.0.0", version: 1.2.3}}}
  b: {dependencies: {foo: {specifier: "^2.0.0", version: 3.0.0}}}
''')
    records = parse_dependencies(str(tmp_path))
    assert any(d["version"] == "1.2.3" and d["declared_version"] == "^1.0.0" for d in records)
    assert any(d["source_file"] == "b/package.json" and d["resolution_status"] == "UNRESOLVED" for d in records)


def test_conflicting_managers_are_not_arbitrarily_selected(tmp_path):
    manifest(tmp_path, "", {"foo": "^1.0.0"})
    write(tmp_path, "yarn.lock", 'foo@^1.0.0:\n  version "1.2.3"\n')
    write(tmp_path, "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"node_modules/foo": {"version": "1.3.0"}}}))
    coverage = {}
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        run_vulntriage(str(tmp_path), coverage=coverage)
    assert coverage["status"] == "PARTIAL" and coverage["parsing_failures"]


def test_pnpm_transitive_cannot_resolve_direct_declaration(tmp_path):
    manifest(tmp_path, "", {"foo": "^1.0.0"})
    write(tmp_path, "pnpm-lock.yaml", """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      foo: {specifier: '^1.0.0', version: '2.0.0'}
packages:
  foo@1.2.0: {}
  foo@2.0.0: {}
""")
    records = parse_dependencies(str(tmp_path))
    assert any(d["source_file"] == "package.json" and d["resolution_status"] == "UNRESOLVED" for d in records)
    assert all(not d.get("declared_version") for d in records if d["version"] == "1.2.0")


@pytest.mark.parametrize("text", ["lockfileVersion: [", "!!python/object:bad {}", "a: &a [1]\nb: *a",
    "a: 1\na: 2", "a: " + "[" * 50 + "]" * 50, "lockfileVersion: '99'"])
def test_unsafe_or_invalid_yaml_marks_partial(tmp_path, text):
    write(tmp_path, "pnpm-lock.yaml", text)
    coverage = {}
    run_vulntriage(str(tmp_path), coverage=coverage)
    assert coverage["status"] == "PARTIAL" and coverage["parsing_failures"]


def test_lock_size_limit(tmp_path, monkeypatch):
    import utils.javascript_lockfiles as js
    path = write(tmp_path, "yarn.lock", "a" * 20)
    monkeypatch.setattr(js, "MAX_LOCK_BYTES", 10)
    with pytest.raises(LockfileError):
        read_js_lock(path, tmp_path)
