"""Strict, in-memory validation of the single-line manifest diffs we generate.

This intentionally does not implement general-purpose patch application.
"""

import copy
import json
import re

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from utils.declaration_provenance import MAX_BYTES, _unique_object

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


def apply_manifest_diff(raw: bytes, path: str, diff: str) -> bytes:
    """Apply exactly one zero-context replacement, checking every source byte."""
    if len(raw) > MAX_BYTES or len(diff.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Patch or manifest exceeds the size limit.")
    lines = diff.split("\n")
    if len(lines) < 6 or lines[:2] != ["--- a/" + path, "+++ b/" + path] or lines[-1] != "":
        raise ValueError("Invalid diff headers.")
    header = re.fullmatch(r"@@ -([1-9][0-9]*)(?:,1)? \+([1-9][0-9]*)(?:,1)? @@", lines[2])
    if not header or header[1] != header[2]:
        raise ValueError("Expected one single-line replacement.")
    index = int(header[1]) - 1
    body = lines[3:-1]
    changes = []
    for line in body:
        if line.startswith(("-", "+")):
            changes.append([line[0], line[1:].encode("utf-8") + b"\n"])
        elif line == "\\ No newline at end of file" and changes and changes[-1][1].endswith(b"\n"):
            changes[-1][1] = changes[-1][1][:-1]
        else:
            raise ValueError("Unsupported diff content.")
    if len(changes) != 2 or [item[0] for item in changes] != ["-", "+"]:
        raise ValueError("Expected one removed and one added line.")
    source = raw.splitlines(keepends=True)
    if index >= len(source) or source[index] != changes[0][1]:
        raise ValueError("Diff does not match the original line.")
    source[index] = changes[1][1]
    patched = b"".join(source)
    if len(patched) > MAX_BYTES or patched == raw:
        raise ValueError("Invalid patched manifest.")
    return patched


def _json_constant(value):
    raise ValueError("Invalid JSON constant.")


def _section(doc, section):
    if section == "project.dependencies":
        return doc["project"]["dependencies"]
    if re.fullmatch(r"project\.optional-dependencies\.[A-Za-z0-9_-]+", section):
        return doc["project"]["optional-dependencies"][section.split(".")[-1]]
    if section in ("tool.poetry.dependencies", "tool.poetry.dev-dependencies"):
        return doc["tool"]["poetry"][section.split(".")[-1]]
    if re.fullmatch(r"tool\.poetry\.group\.[A-Za-z0-9_-]+\.dependencies", section):
        return doc["tool"]["poetry"]["group"][section.split(".")[3]]["dependencies"]
    raise ValueError("Unsupported manifest section.")


def verify_manifest_change(raw, patched, payload, declaration):
    """Independently check the semantic change and the single version token edit."""
    old, new = payload["installed_version"], payload["proposed_version"]
    path, package = payload["manifest_path"], payload["package"]
    before, after = raw.decode("utf-8"), patched.decode("utf-8")
    # Exactly one replacement of the version text must explain the bytes.
    prefix = 0
    while prefix < min(len(before), len(after)) and before[prefix] == after[prefix]:
        prefix += 1
    # Versions can share a prefix, so consider only offsets near the first
    # differing byte. This keeps validation bounded even for repetitive files.
    positions = [i for i in range(max(0, prefix - len(old)), prefix + 1)
                 if before.startswith(old, i) and before[:i] + new + before[i + len(old):] == after]
    if not positions:
        raise ValueError("Change is not a single version replacement.")
    section = declaration["section"]
    if payload["ecosystem"] == "npm":
        original = json.loads(before, object_pairs_hook=_unique_object, parse_constant=_json_constant)
        actual = json.loads(after, object_pairs_hook=_unique_object, parse_constant=_json_constant)
        if section not in ("dependencies", "devDependencies", "optionalDependencies"):
            raise ValueError("Unsupported npm section.")
        expected = copy.deepcopy(original)
        if expected[section][package] != old:
            raise ValueError("Original npm version mismatch.")
        expected[section][package] = new
    elif path.rsplit("/", 1)[-1] == "pyproject.toml":
        original, actual = tomllib.loads(before), tomllib.loads(after)
        expected = copy.deepcopy(original)
        values = _section(expected, section)
        value = declaration["declaration"]
        if isinstance(values, list):
            if values.count(value) != 1:
                raise ValueError("Ambiguous Python dependency.")
            req = Requirement(value)
            if canonicalize_name(req.name) != canonicalize_name(package) or str(req.specifier) != "==" + old:
                raise ValueError("Original Python version mismatch.")
            values[values.index(value)] = value.replace("==" + old, "==" + new, 1) if "==" + old in value else re.sub(r"==\s*" + re.escape(old), "==" + new, value, count=1)
        elif isinstance(values, dict):
            keys = [key for key in values if canonicalize_name(key) == canonicalize_name(package)]
            if len(keys) != 1 or values[keys[0]] != value or value not in (old, "==" + old):
                raise ValueError("Ambiguous Poetry dependency.")
            values[keys[0]] = ("==" if value.startswith("==") else "") + new
        else:
            raise ValueError("Unsupported Python section.")
    else:
        value = declaration["declaration"]
        req = Requirement(value)
        if canonicalize_name(req.name) != canonicalize_name(package) or str(req.specifier) != "==" + old:
            raise ValueError("Original requirement mismatch.")
        match = re.search(r"==\s*" + re.escape(old) + r"(?![\w.!+_-])", value)
        if not match:
            raise ValueError("Unsupported requirement pin.")
        replacement = value[:match.start()] + "==" + new + value[match.end():]
        if before.count(value) != 1 or before.replace(value, replacement, 1) != after:
            # Preserve whitespace between the operator and version.
            replacement = re.sub(r"(?<=\=)(\s*)" + re.escape(old) + r"(?![\w.!+_-])",
                                 lambda m: m[1] + new, value, count=1)
            if before.count(value) != 1 or before.replace(value, replacement, 1) != after:
                raise ValueError("Unexpected requirements change.")
        return
    if actual != expected:
        raise ValueError("Unexpected manifest semantic changes.")
