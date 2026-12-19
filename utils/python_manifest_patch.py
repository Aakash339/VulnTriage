"""In-memory edits of a deliberately small subset of Python manifests.

Requirements support single-line PEP 508 exact == pins. TOML supports static
project dependency arrays, optional groups and simple string Poetry pins.
Escaped strings, multiline strings, inline tables and complex constraints are
excluded. No file is written and includes are never followed.
"""

import copy
import difflib
import hashlib
import re

from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

MAX_BYTES = 5 * 1024 * 1024
_PIN = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9_,. -]+\])?\s*==(?!=)\s*(?P<version>[A-Za-z0-9][A-Za-z0-9.!+_-]*)(?=\s*(?:;|#|$))")
_SENSITIVE = re.compile(r"(?i)(?:https?://|(?:password|passwd|secret|token|api[_-]?key|credential)\s*[:=]|-----BEGIN)")
_QUOTED = re.compile(r"""(?P<q>["'])(?P<value>[^"'\\\r\n]*)(?P=q)""")


def _pin(value, package, installed):
    try:
        req = Requirement(value)
    except InvalidRequirement:
        return False
    specs = list(req.specifier)
    return (not req.url and canonicalize_name(req.name) == canonicalize_name(package)
            and len(specs) == 1 and specs[0].operator == "==" and specs[0].version == installed)


def _requirements_span(text, package, installed, declaration):
    matches = []
    offset = 0
    if any(line.rstrip("\r\n").endswith("\\") for line in text.splitlines(keepends=True)):
        raise ValueError("Continued requirements are unsupported.")
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        leading = len(body) - len(body.lstrip())
        value = re.split(r"\s+#", body[leading:], maxsplit=1)[0].rstrip()
        if value and not value.startswith(("#", "-")):
            try:
                req = Requirement(value)
            except InvalidRequirement:
                req = None
            if req and canonicalize_name(req.name) == canonicalize_name(package):
                match = _PIN.match(value)
                if not match or value != declaration or not _pin(value, package, installed):
                    raise ValueError("Unsupported or conflicting declaration.")
                matches.append((offset + leading + match.start("version"), offset + leading + match.end("version")))
        offset += len(line)
    if len(matches) != 1:
        raise ValueError("Expected one exact direct requirement.")
    return matches[0]


def _section_values(document, section):
    if section == "project.dependencies":
        return document["project"]["dependencies"]
    if re.fullmatch(r"project\.optional-dependencies\.[A-Za-z0-9_-]+", section):
        return document["project"]["optional-dependencies"][section.rsplit(".", 1)[1]]
    if section in ("tool.poetry.dependencies", "tool.poetry.dev-dependencies"):
        return document["tool"]["poetry"][section.rsplit(".", 1)[1]]
    if re.fullmatch(r"tool\.poetry\.group\.[A-Za-z0-9_-]+\.dependencies", section):
        return document["tool"]["poetry"]["group"][section.split(".")[3]]["dependencies"]
    raise ValueError("Unsupported TOML section.")


def _toml_span(text, package, installed, declaration, section):
    document = tomllib.loads(text)
    project = document.get("project", {})
    if any(name in project.get("dynamic", []) for name in ("dependencies", "optional-dependencies")):
        raise ValueError("Dynamic dependencies are unsupported.")
    tool = document.get("tool", {})
    if (tool.get("poetry", {}).get("source") or tool.get("uv", {}).get("index")
            or tool.get("uv", {}).get("sources")):
        raise ValueError("Custom dependency sources are unsupported.")
    if "'''" in text or '\"\"\"' in text or "\\" in text:
        raise ValueError("Multiline or escaped TOML syntax is unsupported.")
    values = _section_values(document, section)
    if isinstance(values, list):
        matches = [v for v in values if isinstance(v, str) and _pin(v, package, installed)]
        if len(matches) != 1 or matches[0] != declaration:
            raise ValueError("Ambiguous or unsupported dependency array.")
    elif isinstance(values, dict):
        entries = [(k, v) for k, v in values.items() if canonicalize_name(k) == canonicalize_name(package)]
        if len(entries) != 1 or not isinstance(entries[0][1], str) or entries[0][1] != declaration:
            raise ValueError("Unsupported Poetry declaration.")
        if declaration not in (installed, "==" + installed):
            raise ValueError("Only exact Poetry pins are supported.")
    else:
        raise ValueError("Unsupported dependency section.")
    # Locate only strings inside the selected table and key. Restrict arrays
    # to one quoted item per line, or a single-item inline array.
    current, in_array, offset, spans = "", False, 0, []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        header = re.fullmatch(r"\s*\[([A-Za-z0-9_.-]+)\]\s*(?:#.*)?", body)
        if header and not in_array:
            current = header[1]
        elif current:
            candidate = False
            if isinstance(values, list):
                key = "dependencies" if section == "project.dependencies" else section.rsplit(".", 1)[1]
                assignment = re.match(r"\s*" + re.escape(key) + r"\s*=\s*\[", body)
                candidate = current == section.rsplit(".", 1)[0] and (in_array or bool(assignment))
                if candidate:
                    # Brackets in extras are inside strings.
                    masked = _QUOTED.sub("", body).split("#", 1)[0]
                    if assignment:
                        in_array = True
                    if "]" in masked:
                        in_array = False
            else:
                key = entries[0][0]
                candidate = current == section and bool(re.match(r"\s*" + re.escape(key) + r"\s*=", body))
            if candidate:
                tokens = list(_QUOTED.finditer(body.split("#", 1)[0]))
                for token in tokens:
                    value = token["value"]
                    if value != declaration:
                        continue
                    if len(tokens) != 1:
                        raise ValueError("Multiple strings on the target line are unsupported.")
                    if isinstance(values, list):
                        pin = _PIN.match(value)
                        if not pin or pin["version"] != installed:
                            raise ValueError("Unsupported version span.")
                        start = token.start("value") + pin.start("version")
                    else:
                        start = token.start("value") + (2 if declaration.startswith("==") else 0)
                    spans.append((offset + start, offset + start + len(installed)))
        offset += len(line)
    if len(spans) != 1:
        raise ValueError("Could not uniquely locate the TOML version token.")
    return spans[0], document


def _diff(path, before, after):
    # Zero context keeps unrelated lines out of the export. Preserve missing EOF
    # newline using the standard unified-diff marker.
    lines = difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                 fromfile="a/" + path, tofile="b/" + path, n=0, lineterm="\n")
    result = []
    for line in lines:
        result.append(line)
        if not line.endswith("\n"):
            result.append("\n\\ No newline at end of file\n")
    return "".join(result)


def patch_python_manifest(raw, path, package, installed, proposed, declaration, section):
    """Return patched bytes and a minimal unified diff after structural checks.

    The caller must validate the selected version and relative path first.
    """
    if (not isinstance(proposed, str) or len(proposed) > 128
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.!+_-]*", proposed)):
        raise ValueError("Invalid proposed version.")
    try:
        Version(proposed)
    except InvalidVersion as error:
        raise ValueError("Invalid proposed version.") from error
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES or not raw:
        raise ValueError("Invalid manifest size.")
    text = raw.decode("utf-8")
    if text.startswith("\ufeff") or "\r" in text.replace("\r\n", "") or ("\r\n" in text and "\n" in text.replace("\r\n", "")):
        raise ValueError("Unsupported encoding or mixed line endings.")
    if path.rsplit("/", 1)[-1] == "pyproject.toml":
        (start, end), original_doc = _toml_span(text, package, installed, declaration, section)
    else:
        start, end = _requirements_span(text, package, installed, declaration)
        original_doc = None
    if text[start:end] != installed:
        raise ValueError("Version span does not match scan evidence.")
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    target_line = text[line_start:line_end if line_end >= 0 else len(text)]
    if _SENSITIVE.search(target_line):
        raise ValueError("Target line may contain sensitive information.")
    after = text[:start] + proposed + text[end:]
    if original_doc is not None:
        proposed_doc = tomllib.loads(after)
        expected = copy.deepcopy(original_doc)
        values = _section_values(expected, section)
        if isinstance(values, list):
            index = values.index(declaration)
            match = _PIN.match(declaration)
            values[index] = declaration[:match.start("version")] + proposed + declaration[match.end("version"):]
        else:
            key = next(k for k in values if canonicalize_name(k) == canonicalize_name(package))
            values[key] = ("==" if declaration.startswith("==") else "") + proposed
        if proposed_doc != expected:
            raise ValueError("Unexpected TOML changes.")
    else:
        pin = _PIN.match(declaration)
        new_declaration = declaration[:pin.start("version")] + proposed + declaration[pin.end("version"):]
        _requirements_span(after, package, proposed, new_declaration)
    patched = after.encode("utf-8")
    if patched == raw:
        raise ValueError("No version change.")
    return patched, _diff(path, text, after)
