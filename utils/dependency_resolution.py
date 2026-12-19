"""Static version evidence classification. No registry access or package execution."""

from __future__ import annotations

import re
from typing import Any

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version


_NPM_EXACT = re.compile(r"v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_MAVEN_EXACT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_NUMERIC = re.compile(r"\d+(?:\.\d+){0,2}", re.ASCII)


def poetry_constraint(value: str) -> str:
    """Translate only simple numeric Poetry caret/tilde constraints."""
    match = re.fullmatch(r"([~^])(\d+(?:\.\d+){0,2})", value)
    if not match:
        return value
    op, raw = match.groups()
    parts = list(map(int, raw.split(".")))
    base = (parts + [0, 0])[:3]
    index = (next((i for i, n in enumerate(base) if n), len(parts) - 1)
             if op == "^" else (0 if len(parts) == 1 else 1))
    upper = base[:]
    upper[index] += 1
    upper[index + 1:] = [0] * (2 - index)
    return f">={raw},<{'.'.join(map(str, upper))}"


def _numeric(value: str) -> tuple[int, int, int] | None:
    if not _NUMERIC.fullmatch(value) or len(value) > 30:
        return None
    parts = tuple(map(int, value.split(".")))
    return (parts + (0, 0))[:3]


def classify_version(ecosystem: str, value: Any) -> dict[str, Any]:
    """Classify a declaration. resolved_version is reserved for lock evidence."""
    value = value.strip() if isinstance(value, str) else ""
    status, reason = "UNRESOLVED", "Missing or unsupported version declaration."
    if not value:
        reason = "No version was declared."
    elif len(value) > 512 or any(ord(c) < 32 for c in value):
        reason = "Invalid or oversized version declaration."
    elif any(x in value for x in ("${", "$(", "://", "git+", "file:", "workspace:", "link:")):
        reason = "Direct reference or unresolved property requires external resolution."
    elif ecosystem == "PyPI":
        if value == "*":
            return {"resolution_status": "RANGE_DECLARED", "declared_version": value, "resolved_version": None,
                    "resolution_source": None, "resolution_reason": "Unrestricted version without a lockfile."}
        if re.fullmatch(r"[~^]\d+(?:\.\d+){0,2}", value):
            return {"resolution_status": "RANGE_DECLARED", "declared_version": value, "resolved_version": None,
                    "resolution_source": None, "resolution_reason": "Poetry version constraint without a resolved lockfile."}
        try:
            Version(value)
            status, reason = "EXACT_PINNED", "Exact declared version; deployment is unverified."
        except InvalidVersion:
            try:
                specs = SpecifierSet(value)
                if str(specs):
                    status, reason = "RANGE_DECLARED", "Version constraint without a resolved lockfile."
            except InvalidSpecifier:
                pass
    elif ecosystem == "npm":
        if _NPM_EXACT.fullmatch(value):
            status, reason = "EXACT_PINNED", "Exact declared version; deployment is unverified."
        elif re.fullmatch(r"(?:[~^]|[<>]=?|=)?\s*\d+(?:\.(?:\d+|[xX*])){0,2}|[xX*]", value):
            status, reason = "RANGE_DECLARED", "Version constraint without a resolved lockfile."
        elif value in ("latest", "next"):
            reason = "Dynamic npm tag requires resolution."
    elif ecosystem == "Maven":
        if value.endswith("+") or value.casefold() in {"latest", "latest.release", "latest.integration", "latest.milestone"}:
            reason = "Dynamic Maven/Gradle selector requires resolution."
        elif value.startswith(("[", "(")) and value.endswith(("]", ")")):
            status, reason = "RANGE_DECLARED", "Maven version range without a resolved lockfile."
        elif _MAVEN_EXACT.fullmatch(value):
            status, reason = "EXACT_PINNED", "Exact declared version; deployment is unverified."
    return {"resolution_status": status, "declared_version": value, "resolved_version": None,
            "resolution_source": None, "resolution_reason": reason}


def lock_satisfies(ecosystem: str, declaration: str, version: str) -> bool:
    """Prove compatibility for a deliberately limited set of constraints."""
    if classify_version(ecosystem, version)["resolution_status"] != "EXACT_PINNED":
        return False
    declaration = declaration.strip()
    status = classify_version(ecosystem, declaration)["resolution_status"]
    if status == "EXACT_PINNED":
        return declaration == version
    if ecosystem == "PyPI" and status == "RANGE_DECLARED":
        try:
            return SpecifierSet(poetry_constraint(declaration)).contains(Version(version), prereleases=True)
        except (InvalidSpecifier, InvalidVersion):
            return False
    if ecosystem == "PyPI" and declaration == "*":
        return True
    if ecosystem == "npm":
        actual = _numeric(version)
        match = re.fullmatch(r"([~^]?)(\d+(?:\.\d+){0,2})", declaration, re.ASCII)
        if actual is None or not match:
            return False
        op, raw = match.groups()
        base = _numeric(raw)
        if base is None:
            return False
        count = len(raw.split("."))
        if op == "^":
            upper = (base[0]+1, 0, 0) if base[0] else ((0, base[1]+1, 0) if base[1] else (0, 0, base[2]+1))
        elif op == "~" or count < 3:
            upper = (base[0]+1, 0, 0) if count == 1 else (base[0], base[1]+1, 0)
        else:
            return actual == base
        return base <= actual < upper
    if ecosystem == "Maven":
        # Gradle's numeric prefix selector is safe to check without executing a build.
        prefix = re.fullmatch(r"(\d+(?:\.\d+)*)\.\+", declaration, re.ASCII)
        if prefix and re.fullmatch(r"\d+(?:\.\d+)*", version, re.ASCII):
            wanted = prefix.group(1).split(".")
            return version.split(".")[:len(wanted)] == wanted
    # Do not guess Maven ordering or evaluate Gradle expressions.
    return False
