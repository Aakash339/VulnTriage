"""Bounded, static readers for Python manifests and public lockfile records."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from utils.dependency_resolution import lock_satisfies

MAX_MANIFEST_BYTES = 5 * 1024 * 1024
MAX_PYTHON_RECORDS = 20_000
PYTHON_MANIFESTS = {"pyproject.toml", "Pipfile", "uv.lock", "poetry.lock", "Pipfile.lock"}
PYTHON_LOCKS = {"uv.lock", "poetry.lock", "Pipfile.lock"}


def is_requirements_file(name: str) -> bool:
    return name == "requirements.txt" or (
        name.endswith(".txt") and name.startswith(("requirements-", "requirements_"))
        and len(name) > len("requirements-.txt")
    )


def _read(path: Path) -> dict:
    with path.open("rb") as stream:
        data = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("Manifest exceeds size limit")
    parsed = json.loads(data) if path.name == "Pipfile.lock" else tomllib.loads(data.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Invalid manifest")
    return parsed


def _record(name: str, version: str, path: Path, root: Path, marker: str = "", external: bool = False) -> dict:
    return {"name": name, "version": version, "ecosystem": "PyPI", "source_file": path.relative_to(root).as_posix(),
            "environment_marker": marker, "_external": external}


def _requirement(value: str, path: Path, root: Path) -> dict:
    req = Requirement(value)
    specs = list(req.specifier)
    version = str(req.specifier) or (req.url or "")
    if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
        version = specs[0].version
    return _record(req.name, version, path, root, str(req.marker or ""), bool(req.url))


def _table_dependency(name: str, value: Any, path: Path, root: Path) -> dict:
    if isinstance(value, str):
        version, marker, external = value, "", False
    elif isinstance(value, dict):
        version = value.get("version", "")
        marker = value.get("markers", "")
        external = any(key in value for key in ("git", "path", "url", "file", "editable", "develop", "ref", "index"))
        # Source aliases require registry verification, which is outside this parser.
        external = external or "source" in value
    else:
        version, marker, external = "", "", True
    version = version if isinstance(version, str) else ""
    if version.startswith("==") and "*" not in version:
        version = version[2:]
    elif version.startswith(("^", "~")):
        # Preserve Poetry constraints without interpreting them as exact pins.
        pass
    return _record(name, version, path, root, marker if isinstance(marker, str) else "", external)


def _declarations(data: dict, path: Path, root: Path) -> list[dict]:
    records = []
    if path.name == "Pipfile":
        for section in ("packages", "dev-packages"):
            table = data.get(section, {})
            if not isinstance(table, dict):
                raise ValueError("Invalid Pipfile section")
            records.extend(_table_dependency(name, value, path, root) for name, value in table.items())
        sources = data.get("source", [])
        if not isinstance(sources, list) or any(not isinstance(s, dict) or not _public_registry(s.get("url")) for s in sources):
            for record in records:
                record["_external"] = True
        return records
    project = data.get("project", {})
    if not isinstance(project, dict):
        raise ValueError("Invalid project metadata")
    dynamic = project.get("dynamic", [])
    if not isinstance(dynamic, list) or any(key in dynamic for key in ("dependencies", "optional-dependencies")):
        raise ValueError("Dynamic dependency metadata cannot be resolved statically")
    groups = [project.get("dependencies", [])]
    optional = project.get("optional-dependencies", {})
    if not isinstance(optional, dict):
        raise ValueError("Invalid optional dependencies")
    groups.extend(optional.values())
    for group in groups:
        if not isinstance(group, list):
            raise ValueError("Invalid dependency list")
        for value in group:
            if not isinstance(value, str):
                raise ValueError("Invalid requirement")
            try:
                records.append(_requirement(value, path, root))
            except InvalidRequirement:
                raise ValueError("Invalid requirement") from None
    tool = data.get("tool", {})
    poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
    if not isinstance(poetry, dict):
        raise ValueError("Invalid Poetry metadata")
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    groups = poetry.get("group", {})
    if not isinstance(groups, dict):
        raise ValueError("Invalid Poetry groups")
    tables.extend(group.get("dependencies", {}) for group in groups.values() if isinstance(group, dict))
    for table in tables:
        if not isinstance(table, dict):
            raise ValueError("Invalid Poetry dependencies")
        records.extend(_table_dependency(name, value, path, root) for name, value in table.items()
                       if name.casefold() != "python")
    uv = tool.get("uv", {}) if isinstance(tool, dict) else {}
    sources = uv.get("sources", {}) if isinstance(uv, dict) else {}
    if not isinstance(sources, dict):
        raise ValueError("Invalid uv source mapping")
    external_names = {canonicalize_name(name) for name in sources}
    poetry_sources = poetry.get("source", [])
    uv_indexes = uv.get("index", []) if isinstance(uv, dict) else []
    # Custom indexes cannot establish public package identity for exposure queries.
    custom_index = bool(poetry_sources or uv_indexes)
    for record in records:
        if canonicalize_name(record["name"]) in external_names:
            record["_external"] = True
        if custom_index:
            record["exposure_source_unverified"] = True
    return records


def _public_registry(url: object) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
        return parsed.scheme == "https" and parsed.netloc.casefold() == "pypi.org" and parsed.path.rstrip("/") == "/simple" and not parsed.query and not parsed.fragment
    except ValueError:
        return False


def _locks(data: dict, path: Path, root: Path) -> list[dict]:
    records = []
    if path.name == "Pipfile.lock":
        for section in ("default", "develop"):
            table = data.get(section, {})
            if not isinstance(table, dict):
                raise ValueError("Invalid Pipenv lock section")
            for name, info in table.items():
                if not isinstance(info, dict):
                    raise ValueError("Invalid Pipenv lock entry")
                record = _table_dependency(name, info, path, root)
                sources = data.get("_meta", {}).get("sources", []) if isinstance(data.get("_meta", {}), dict) else []
                if not isinstance(sources, list) or any(not isinstance(s, dict) or not _public_registry(s.get("url")) for s in sources):
                    record["_external"] = True
                records.append(record)
        return records
    packages = data.get("package")
    if not isinstance(packages, list):
        raise ValueError("Invalid lock package list")
    for package in packages:
        if not isinstance(package, dict) or not isinstance(package.get("name"), str):
            raise ValueError("Invalid lock package")
        name, version = package["name"], package.get("version", "")
        if not isinstance(version, str):
            version = ""
        source = package.get("source")
        if path.name == "uv.lock":
            public = isinstance(source, dict) and set(source) == {"registry"} and _public_registry(source["registry"])
        else:
            # Poetry omits source for the default index; explicit sources are not assumed public.
            public = source is None
        marker = package.get("resolution-markers", package.get("marker", ""))
        record = _record(name, version, path, root, str(marker) if marker else "", not public)
        dependencies = package.get("dependencies", [])
        if isinstance(dependencies, (list, dict)):
            names = (item.get("name") if isinstance(item, dict) else item for item in dependencies)
            record["dependency_evidence"] = sorted({n for n in names if isinstance(n, str) and n})[:MAX_PYTHON_RECORDS]
        records.append(record)
    return records


def read_python_manifest(path: Path, root: Path) -> list[dict]:
    """Raise on malformed/oversized input so the caller can mark coverage incomplete."""
    data = _read(path)
    records = _locks(data, path, root) if path.name in PYTHON_LOCKS else _declarations(data, path, root)
    if len(records) > MAX_PYTHON_RECORDS:
        raise ValueError("Too many dependency records")
    return records


def associate_python_locks(declarations: list[dict], locks: list[dict]) -> list[dict]:
    """Match same-directory public lock entries without guessing environment selection."""
    from agents.dependency_agent import _classify

    external_declarations = {(Path(d["source_file"]).parent, canonicalize_name(d["name"]))
                             for d in declarations if d.get("_external")}
    locks = [{**d, "_external": True} if (Path(d["source_file"]).parent, canonicalize_name(d["name"]))
             in external_declarations else d for d in locks]
    public = [_classify(d, lock=True) for d in locks if not d.get("_external")]
    external_keys = {(Path(d["source_file"]).parent, canonicalize_name(d["name"]))
                     for d in locks if d.get("_external")}
    by_key: dict[tuple, list[dict]] = {}
    for record in public:
        key = (Path(record["source_file"]).parent, canonicalize_name(record["name"]))
        by_key.setdefault(key, []).append(record)
    result = []
    for declaration in declarations:
        record = _classify(declaration)
        marker = record.get("environment_marker", "")
        external = record.pop("_external", False)
        key = (Path(record["source_file"]).parent, canonicalize_name(record["name"]))
        candidates = by_key.get(key, [])
        versions = {d["version"] for d in candidates if d["resolution_status"] == "LOCKFILE_RESOLVED"}
        if external or key in external_keys:
            record["exposure_source_unverified"] = True
            record.update(resolution_status="UNRESOLVED", resolved_version=None, resolution_source=None,
                          resolution_reason="Local, URL, VCS or custom-index dependency is not a verified PyPI package.")
        elif candidates and len(versions) == 1 and all(d["resolution_status"] == "LOCKFILE_RESOLVED" for d in candidates):
            version = next(iter(versions))
            markers = {d.get("environment_marker", "") for d in candidates}
            if (markers == {marker} or markers == {""}) and lock_satisfies("PyPI", record["version"], version):
                chosen = candidates[0]
                if record.get("exposure_source_unverified"):
                    chosen["exposure_source_unverified"] = True
                # Preserve the declaration on the lock record; its version remains lock-derived.
                chosen["declared_version"] = record["version"]
                chosen["resolution_reason"] = "Matching project lockfile satisfies the declaration; deployment is unverified."
                continue
            record.update(resolution_status="UNRESOLVED", resolution_reason="Lockfile version or environment marker conflicts with the declaration.")
        elif candidates:
            record.update(resolution_status="UNRESOLVED", resolution_reason="Multiple or invalid lockfile versions; environment selection is ambiguous.")
        result.append(record)
    for record in public:
        record.pop("_external", None)
        result.append(record)
    # Non-public lock entries are visible as unqueryable rather than silently
    # disappearing from coverage. Never submit their version as a PyPI release.
    for entry in locks:
        if entry.get("_external"):
            record = _classify(entry)
            record.pop("_external", None)
            record.update(resolution_status="UNRESOLVED", resolved_version=None, resolution_source=None,
                          resolution_reason="Local, VCS, URL or custom-index lock entry is not verified as PyPI.")
            result.append(record)
    return result
