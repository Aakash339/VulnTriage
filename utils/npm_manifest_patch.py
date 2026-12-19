"""In-memory, token-only edits for exact public npm declarations.

No package manager is invoked. Peer requirements describe a consumer contract,
so they are deliberately excluded from editable direct dependencies.
"""

import copy
import json
import re

from utils.declaration_provenance import MAX_BYTES, _unique_object
from utils.python_manifest_patch import _diff

SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
EDITABLE_SECTIONS = SECTIONS[:3]
_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*", re.ASCII)
_SEMVER = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", re.ASCII,
)


def exact_npm_version(value):
    if not isinstance(value, str) or len(value) > 128:
        return False
    match = _SEMVER.fullmatch(value)
    return bool(match and not any(part.isdigit() and len(part) > 1 and part[0] == "0"
                                  for part in (match[1] or "").split(".")))


def _reject_constant(value):
    raise ValueError("Non-JSON constant.")


def _version_span(text, section, package, installed):
    """Walk JSON tokens after strict parsing, recording only the exact value span.

    JSONDecoder handles string escaping and scalar syntax. The bounded walk
    retains offsets in the original text, including its original newlines.
    """
    decoder = json.JSONDecoder(object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    document = decoder.decode(text)
    if not isinstance(document, dict):
        raise ValueError("Expected a JSON object.")
    spans = []

    def whitespace(i):
        while i < len(text) and text[i] in " \t\r\n":
            i += 1
        return i

    def walk(i, path, depth):
        if depth > 100:
            raise ValueError("JSON nesting is too deep.")
        i = whitespace(i)
        if text[i] == "{":
            i = whitespace(i + 1)
            while text[i] != "}":
                key_start = i
                key, i = decoder.raw_decode(text, i)
                if not isinstance(key, str):
                    raise ValueError("Invalid JSON key.")
                if path == (section,) and key == package and "\\" in text[key_start:i]:
                    raise ValueError("Escaped dependency names are unsupported.")
                i = whitespace(i)
                if text[i] != ":":
                    raise ValueError("Invalid JSON object.")
                start = whitespace(i + 1)
                if path == (section,) and key == package:
                    value, end = decoder.raw_decode(text, start)
                    if value != installed or text[start:end] != '"' + installed + '"':
                        raise ValueError("Unsupported version token.")
                    spans.append((start + 1, end - 1))
                i = whitespace(walk(start, (*path, key), depth + 1))
                if text[i] == ",":
                    i = whitespace(i + 1)
                else:
                    break
            if text[i] != "}":
                raise ValueError("Invalid JSON object.")
            return i + 1
        if text[i] == "[":
            i = whitespace(i + 1)
            while text[i] != "]":
                i = whitespace(walk(i, (*path, None), depth + 1))
                if text[i] == ",":
                    i = whitespace(i + 1)
                else:
                    break
            if text[i] != "]":
                raise ValueError("Invalid JSON array.")
            return i + 1
        return decoder.raw_decode(text, i)[1]

    walk(0, (), 0)
    if len(spans) != 1:
        raise ValueError("Expected one unescaped dependency token.")
    return spans[0], document


def patch_npm_manifest(raw, path, package, installed, proposed, declaration, section):
    """Return patched bytes and a zero-context diff; never write files."""
    if (not isinstance(raw, bytes) or not raw or len(raw) > MAX_BYTES
            or not isinstance(package, str) or len(package) > 214 or not _NAME.fullmatch(package)
            or not exact_npm_version(installed) or not exact_npm_version(proposed)
            or installed == proposed or declaration != installed or section not in EDITABLE_SECTIONS):
        raise ValueError("Unsupported npm declaration or version.")
    # Diff headers must be unambiguous and free of control characters.
    if (not isinstance(path, str) or len(path) > 512 or path.split("/")[-1] != "package.json"
            or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", p) or p in (".", "..")
                   for p in path.split("/"))):
        raise ValueError("Unsafe manifest path.")
    text = raw.decode("utf-8")
    if (text.startswith("\ufeff") or "\r" in text.replace("\r\n", "")
            or "\r\n" in text and "\n" in text.replace("\r\n", "")):
        raise ValueError("Unsupported encoding or line endings.")
    (start, end), document = _version_span(text, section, package, installed)
    if "overrides" in document or "resolutions" in document:
        raise ValueError("Overrides and resolutions require separate review.")
    owners = []
    for name in SECTIONS:
        entries = document.get(name, {})
        if not isinstance(entries, dict):
            raise ValueError("Invalid dependency section.")
        owners.extend(name for key in entries if key.casefold() == package.casefold())
    if owners != [section] or document[section].get(package) != installed:
        raise ValueError("Ambiguous dependency declaration.")
    # Avoid exporting unrelated data from minified or crowded target lines.
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line = text[line_start:line_end if line_end >= 0 else len(text)].rstrip("\r")
    if not re.fullmatch(r'\s*"' + re.escape(package) + r'"\s*:\s*"' + re.escape(installed) + r'"\s*,?\s*', line):
        raise ValueError("The dependency must occupy its own line.")
    after = text[:start] + proposed + text[end:]
    expected = copy.deepcopy(document)
    expected[section][package] = proposed
    if json.loads(after, object_pairs_hook=_unique_object, parse_constant=_reject_constant) != expected:
        raise ValueError("Unexpected JSON changes.")
    patched = after.encode("utf-8")
    if patched == raw:
        raise ValueError("No version change.")
    return patched, _diff(path, text, after)
