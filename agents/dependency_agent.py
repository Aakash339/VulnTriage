"""Dependency manifest extraction for Python, npm, Maven, and Gradle formats."""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from packaging.requirements import InvalidRequirement, Requirement
from utils.dependency_resolution import classify_version, lock_satisfies
from utils.declaration_provenance import attach_declaration_provenance
from utils.javascript_lockfiles import JS_LOCKS, read_js_lock, associate_js_locks
from utils.python_manifests import (
    MAX_MANIFEST_BYTES, MAX_PYTHON_RECORDS, PYTHON_MANIFESTS, PYTHON_LOCKS,
    is_requirements_file, read_python_manifest, associate_python_locks,
)


_IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "target", "build", "dist"}
_UNSUPPORTED_MANIFESTS = {
    "pdm.lock",
    "pnpm-lock.yml", "bun.lock", "bun.lockb",
}
_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_GRADLE_CONFIGURATIONS = (
    "implementation", "api", "runtimeOnly", "compileOnly", "compileOnlyApi",
    "testImplementation", "testRuntimeOnly", "testCompileOnly", "annotationProcessor", "kapt",
)
_GRADLE_DECLARATION = re.compile(
    r"^\s*(?P<configuration>" + "|".join(sorted(_GRADLE_CONFIGURATIONS, key=len, reverse=True)) +
    r")\b\s*(?:\(\s*)?(?P<quote>['\"])(?P<coordinate>[^'\"\r\n]+)(?P=quote)\s*\)?\s*;?\s*$"
)


def _record_parse_failure(coverage: dict[str, Any] | None) -> None:
    if isinstance(coverage, dict):
        try:
            current = int(coverage.get("parsing_failures", 0))
        except (TypeError, ValueError):
            current = 0
        coverage["parsing_failures"] = current + 1


def _py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _npm_name(name: str) -> str:
    # npm names are case insensitive; retaining the full name keeps scopes distinct.
    return name.lower()


def _requirement_line(raw: str) -> tuple[str, str] | None:
    line = raw.strip()
    if not line or line.startswith("#") or line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
        return None
    editable = line.startswith(("-e ", "--editable "))
    if editable:
        line = line.split(None, 1)[1].strip()
    # pip permits trailing comments after whitespace. Do not trim URL fragments.
    line = re.sub(r"\s+#.*$", "", line).strip()
    # PEP 508 direct references are parsed by packaging and retain their URL as version.
    try:
        requirement = Requirement(line)
        version = str(requirement.specifier) or (requirement.url or "")
        specs = list(requirement.specifier)
        if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
            version = specs[0].version
        # Preserve the URL fragment as the declared version; never infer an installed version.
        return requirement.name, version
    except InvalidRequirement:
        if editable:
            egg = re.search(r"[#&]egg=([^&]+)", line)
            if egg:
                return unquote(egg.group(1)), line
        return None


def _read_requirements(path: Path, root: Path, coverage: dict[str, Any] | None = None) -> list[dict[str, str]]:
    try:
        with path.open("rb") as stream:
            content = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(content) > MAX_MANIFEST_BYTES:
            raise ValueError("Requirements file exceeds size limit")
        lines = content.decode("utf-8").splitlines()
        if len(lines) > MAX_PYTHON_RECORDS:
            raise ValueError("Requirements file exceeds record limit")
    except (OSError, UnicodeError, ValueError):
        _record_parse_failure(coverage)
        return []
    result = []
    had_parse_error = False
    custom_source = any(re.match(r"^\s*(?:--(?:index-url|extra-index-url|find-links|no-index)\b|-[if](?:\s|=))", line)
                        for line in lines)
    for line in lines:
        parsed = _requirement_line(line)
        if parsed:
            name, version = parsed
            record = _dep(name, version, "PyPI", path, root)
            if custom_source or line.lstrip().startswith(("-e ", "--editable ")):
                record["exposure_source_unverified"] = True
            result.append(record)
        else:
            stripped = line.strip()
            is_directive = stripped.startswith(("-r ", "--requirement ", "-c ", "--constraint "))
            if stripped and not stripped.startswith("#") and not is_directive:
                had_parse_error = True
    if had_parse_error:
        _record_parse_failure(coverage)
    return result


def _dep(name: str, version: str, ecosystem: str, path: Path, root: Path) -> dict[str, str]:
    try:
        source = path.relative_to(root).as_posix()
    except ValueError:
        source = path.name
    return {"name": name, "version": version, "ecosystem": ecosystem, "source_file": source}


def _xml_child(element: ET.Element, name: str) -> ET.Element | None:
    """Find a direct XML child by local tag name, ignoring its namespace."""
    for child in element:
        if isinstance(child.tag, str) and child.tag.rsplit("}", 1)[-1] == name:
            return child
    return None


def _xml_text(element: ET.Element, name: str) -> str:
    child = _xml_child(element, name)
    return (child.text or "").strip() if child is not None else ""


def _maven_value(value: str, properties: dict[str, str]) -> str:
    """Resolve available simple POM properties, leaving unknown tokens intact."""
    token = re.compile(r"\$\{([^}]+)\}")
    resolved = value.strip()
    for _ in range(min(32, max(1, len(properties) + 1))):
        if len(resolved) > 4096:
            return ""  # Expansion exceeds the static parser's bound.
        pieces, size, offset = [], 0, 0
        for match in token.finditer(resolved):
            literal = resolved[offset:match.start()]
            replacement = properties.get(match.group(1), match.group(0))
            size += len(literal) + len(replacement)
            if size > 4096:
                return ""
            pieces.extend((literal, replacement))
            offset = match.end()
        updated = "".join(pieces) + resolved[offset:]
        if updated == resolved:
            break
        resolved = updated
    return resolved


def _maven_coordinate(dependency: ET.Element, properties: dict[str, str], root: Path,
                      source: Path, managed_versions: dict[str, str] | None = None) -> dict[str, str] | None:
    group = _maven_value(_xml_text(dependency, "groupId"), properties)
    artifact = _maven_value(_xml_text(dependency, "artifactId"), properties)
    if not group or not artifact or "${" in group or "${" in artifact:
        return None

    version = _xml_text(dependency, "version")
    if version:
        version = _maven_value(version, properties)
    else:
        version = (managed_versions or {}).get(f"{group}:{artifact}", "")
    return _dep(f"{group}:{artifact}", version, "Maven", source, root)


def _pom_dependencies(path: Path, root: Path, coverage: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Read direct POM dependencies; management entries only supply versions."""
    try:
        with path.open("rb") as stream:
            content = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(content) > MAX_MANIFEST_BYTES:
            raise ValueError("Oversized or unsupported POM")
        # Reject DTDs, including UTF-16 encoded declarations, before parsing.
        if b"\x00" in content or b"<!DOCTYPE" in content.upper():
            raise ValueError("Unsupported POM encoding or DTD")
        document = ET.fromstring(content)
    except (OSError, ET.ParseError, ValueError):
        _record_parse_failure(coverage)
        return []

    properties: dict[str, str] = {}
    property_element = _xml_child(document, "properties")
    if property_element is not None:
        for item in property_element:
            if isinstance(item.tag, str):
                properties[item.tag.rsplit("}", 1)[-1]] = (item.text or "").strip()

    parent = _xml_child(document, "parent")
    project_group = _xml_text(document, "groupId") or (_xml_text(parent, "groupId") if parent is not None else "")
    project_version = _xml_text(document, "version") or (_xml_text(parent, "version") if parent is not None else "")
    properties.setdefault("project.groupId", _maven_value(project_group, properties))
    properties.setdefault("pom.groupId", properties["project.groupId"])
    properties.setdefault("project.version", _maven_value(project_version, properties))
    properties.setdefault("pom.version", properties["project.version"])

    managed_versions: dict[str, str] = {}
    management = _xml_child(document, "dependencyManagement")
    management_dependencies = _xml_child(management, "dependencies") if management is not None else None
    if management_dependencies is not None:
        for dependency in management_dependencies:
            if not isinstance(dependency.tag, str) or dependency.tag.rsplit("}", 1)[-1] != "dependency":
                continue
            record = _maven_coordinate(dependency, properties, root, path)
            if record is not None and record["version"]:
                managed_versions.setdefault(record["name"], record["version"])

    direct_dependencies = _xml_child(document, "dependencies")
    if direct_dependencies is None:
        return []
    result = []
    had_parse_error = False
    for dependency in direct_dependencies:
        if not isinstance(dependency.tag, str) or dependency.tag.rsplit("}", 1)[-1] != "dependency":
            continue
        record = _maven_coordinate(dependency, properties, root, path, managed_versions)
        if record is not None:
            result.append(record)
        else:
            had_parse_error = True
    if had_parse_error:
        _record_parse_failure(coverage)
    return result


def _strip_gradle_comments(source: str) -> str:
    """Blank Groovy/Kotlin comments without interpreting the build script."""
    characters = list(source)
    index = 0
    while index < len(source):
        if source[index] in "'\"":
            quote = source[index]
            triple = source.startswith(quote * 3, index)
            delimiter_length = 3 if triple else 1
            index += delimiter_length
            while index < len(source):
                if source[index] == "\\":
                    index += 2
                    continue
                if source.startswith(quote * delimiter_length, index):
                    index += delimiter_length
                    break
                index += 1
            continue
        if source.startswith("//", index):
            end = index + 2
            while end < len(source) and source[end] not in "\r\n":
                end += 1
            for position in range(index, end):
                characters[position] = " "
            index = end
            continue
        if source.startswith("/*", index):
            close = source.find("*/", index + 2)
            end = len(source) if close == -1 else close + 2
            for position in range(index, end):
                if source[position] not in "\r\n":
                    characters[position] = " "
            index = end
            continue
        index += 1
    return "".join(characters)


def _gradle_coordinate(raw: str, path: Path, root: Path) -> dict[str, str] | None:
    parts = raw.strip().split(":")
    if len(parts) != 3:
        return None
    group, artifact, version = (part.strip() for part in parts)
    if not group or not artifact or not version or any("$" in part for part in (group, artifact)):
        return None
    return _dep(f"{group}:{artifact}", version, "Maven", path, root)


def _gradle_declarations(path: Path, root: Path, coverage: dict[str, Any] | None = None) -> list[dict[str, str]]:
    try:
        with path.open("rb") as stream:
            content = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(content) > MAX_MANIFEST_BYTES:
            raise ValueError("Oversized Gradle file")
        source = _strip_gradle_comments(content.decode("utf-8"))
    except (OSError, UnicodeError, ValueError):
        _record_parse_failure(coverage)
        return []
    result = []
    had_parse_error = False
    for line in source.splitlines():
        match = _GRADLE_DECLARATION.fullmatch(line)
        if match:
            dependency = _gradle_coordinate(match.group("coordinate"), path, root)
            if dependency is not None:
                result.append(dependency)
            else:
                had_parse_error = True
        elif re.match(r"^\s*(?:" + "|".join(_GRADLE_CONFIGURATIONS) + r")\b", line):
            # Count declarations the lightweight parser cannot safely evaluate.
            had_parse_error = True
    if had_parse_error:
        _record_parse_failure(coverage)
    return result


def _gradle_lock(path: Path, root: Path, coverage: dict[str, Any] | None = None) -> list[dict[str, str]]:
    try:
        with path.open("rb") as stream:
            content = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(content) > MAX_MANIFEST_BYTES:
            raise ValueError("Oversized Gradle lockfile")
        lines = content.decode("utf-8").splitlines()
    except (OSError, UnicodeError, ValueError):
        _record_parse_failure(coverage)
        return []
    result = []
    had_parse_error = False
    for line in lines:
        value = line.strip()
        if not value or value.startswith("#") or "=" not in value:
            continue
        coordinate = value.split("=", 1)[0].strip()
        dependency = _gradle_coordinate(coordinate, path, root)
        if dependency is not None:
            result.append(dependency)
        else:
            had_parse_error = True
    if had_parse_error:
        _record_parse_failure(coverage)
    return result


def _json(path: Path, coverage: dict[str, Any] | None = None) -> dict[str, Any] | None:
    try:
        with path.open("rb") as stream:
            content = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(content) > MAX_MANIFEST_BYTES:
            raise ValueError("Manifest exceeds size limit")
        value = json.loads(content.decode("utf-8"))
    except (OSError, UnicodeError, ValueError, RecursionError):
        _record_parse_failure(coverage)
        return None
    if not isinstance(value, dict):
        _record_parse_failure(coverage)
        return None
    return value


def _package_manifest(path: Path, root: Path, coverage: dict[str, Any] | None = None) -> list[dict[str, str]]:
    data = _json(path, coverage)
    if data is None:
        return []
    result = []
    had_parse_error = False
    for section in _NPM_SECTIONS:
        values = data.get(section)
        if values is None:
            continue
        if not isinstance(values, dict):
            had_parse_error = True
            continue
        for name, version in values.items():
            if isinstance(name, str) and isinstance(version, str) and name.strip():
                record = _dep(name, version, "npm", path, root)
                if (path.parent / ".npmrc").exists():
                    record["exposure_source_unverified"] = True
                result.append(record)
            else:
                had_parse_error = True
    if had_parse_error:
        _record_parse_failure(coverage)
    return result


def _npm_lock(path: Path, root: Path, coverage: dict[str, Any] | None = None) -> tuple[list[dict[str, str]], bool]:
    data = _json(path, coverage)
    if data is None:
        return [], False
    result: list[dict[str, str]] = []
    lock_version = data.get("lockfileVersion")
    if isinstance(data.get("packages"), dict) and lock_version in (2, 3):
        for package_path, info in data["packages"].items():
            if not package_path or not isinstance(info, dict):
                continue
            # Every package entry is rooted at node_modules; nested paths are valid too.
            match = re.search(r"(?:^|/)node_modules/(.+)$", package_path.replace("\\", "/"))
            if not match:
                continue
            name = match.group(1).split("/node_modules/")[-1]
            version = info.get("version")
            if isinstance(version, str) and version:
                record = _dep(name, version, "npm", path, root)
                record["_lock_direct"] = package_path == f"node_modules/{name}"
                resolved = info.get("resolved", "")
                record["_external"] = (bool(info.get("link")) or bool(info.get("name") and info["name"] != name)
                    or bool(resolved and (not isinstance(resolved, str) or not resolved.startswith("https://registry.npmjs.org/"))))
                result.append(record)
        return result, True
    if lock_version == 1 and isinstance(data.get("dependencies"), dict):
        def walk(tree: dict[str, Any], direct: bool = False) -> None:
            for name, info in tree.items():
                if not isinstance(info, dict):
                    continue
                version = info.get("version")
                if isinstance(version, str) and version:
                    record = _dep(name, version, "npm", path, root)
                    record["_lock_direct"] = direct
                    resolved = info.get("resolved", "")
                    record["_external"] = bool(resolved and (not isinstance(resolved, str)
                        or not resolved.startswith("https://registry.npmjs.org/")))
                    result.append(record)
                children = info.get("dependencies")
                if isinstance(children, dict):
                    walk(children)
        walk(data["dependencies"], True)
        return result, True
    _record_parse_failure(coverage)
    return [], False


def _identity(dep: dict[str, str]) -> tuple[str, str, str]:
    if dep["ecosystem"] == "PyPI":
        name = _py_name(dep["name"])
    elif dep["ecosystem"] == "npm":
        name = _npm_name(dep["name"])
    else:
        # Maven coordinates are exact repository identifiers; do not apply
        # Python/npm punctuation normalization to groupId:artifactId.
        name = dep["name"].strip()
    return dep["ecosystem"], name, dep["version"]


def _classify(record: dict, *, lock: bool = False) -> dict:
    result = dict(record)
    result.pop("_lock_direct", None)
    external = result.pop("_external", False)
    result.update(classify_version(result["ecosystem"], result["version"]))
    if lock:
        result["declared_version"] = ""
        if result["resolution_status"] == "EXACT_PINNED":
            result.update(resolution_status="LOCKFILE_RESOLVED", resolved_version=result["version"],
                          resolution_source=result["source_file"],
                          resolution_reason="Exact version recorded in lockfile; deployment is unverified.")
    if external:
        result["exposure_source_unverified"] = True
        result.update(resolution_status="UNRESOLVED", resolved_version=None, resolution_source=None,
                      resolution_reason="Non-registry or aliased dependency cannot be verified as public npm.")
    return result


def _associate_locks(declarations: list[dict], locks: list[dict], root: Path, *, npm: bool) -> list[dict]:
    """Associate only same-directory, compatible, unambiguous direct lock entries."""
    resolved = [_classify(record, lock=True) for record in locks]
    by_scope: dict[tuple, list[int]] = {}
    for index, record in enumerate(locks):
        if not npm or record.get("_lock_direct", False):
            key = (*_identity(record)[:2], Path(record["source_file"]).parent)
            by_scope.setdefault(key, []).append(index)
    remaining = []
    for declaration in declarations:
        scope = Path(declaration["source_file"]).parent
        identity = _identity(declaration)[:2]
        candidates = by_scope.get((*identity, scope), [])
        versions = {locks[i]["version"] for i in candidates
                    if resolved[i]["resolution_status"] == "LOCKFILE_RESOLVED"}
        compatible = [i for i in candidates if resolved[i]["resolution_status"] == "LOCKFILE_RESOLVED"
                      and lock_satisfies(declaration["ecosystem"], declaration["version"], locks[i]["version"])]
        if len(versions) == 1 and compatible:
            index = compatible[0]
            record = dict(resolved[index])
            record["declared_version"] = declaration["version"]
            record["resolution_reason"] = "Matching same-project lockfile satisfies the declaration; deployment is unverified."
            resolved[index] = record
        else:
            record = _classify(declaration)
            if candidates:
                record["resolution_reason"] = "Lockfile evidence is incompatible, invalid or ambiguous; declaration remains unverified."
                record["resolution_status"] = "UNRESOLVED"
            remaining.append(record)
    # Standalone lock entries remain independently queryable, including transitives.
    return remaining + resolved


def parse_dependencies(project_path: str, coverage: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Extract dependency declarations and lockfile resolutions from a project tree."""
    root = Path(project_path)
    if not root.is_dir():
        _record_parse_failure(coverage)
        return []

    manifests: list[Path] = []
    unsupported_manifests = 0
    walk_failed = False

    def on_walk_error(_error: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    for current, dirs, files in os.walk(root, onerror=on_walk_error):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORED_DIRS)
        base = Path(current)
        for filename in files:
            if is_requirements_file(filename) or filename in PYTHON_MANIFESTS or filename in JS_LOCKS or filename in {
                "package.json", "package-lock.json", "pom.xml",
                "build.gradle", "build.gradle.kts", "gradle.lockfile",
            }:
                manifests.append(base / filename)
            elif filename in _UNSUPPORTED_MANIFESTS:
                unsupported_manifests += 1
    manifests.sort(key=lambda p: p.relative_to(root).as_posix())
    if isinstance(coverage, dict):
        coverage["manifests_scanned"] = len(manifests)
        coverage["unsupported_manifests"] = unsupported_manifests
    if walk_failed:
        _record_parse_failure(coverage)

    python_deps: list[dict[str, str]] = []
    python_declarations: list[dict] = []
    python_locks: list[dict] = []
    npm_declarations: list[dict[str, str]] = []
    npm_locks: list[tuple[Path, list[dict[str, str]], bool]] = []
    js_locks: list[dict] = []
    js_lock_paths: list[Path] = []
    maven_deps: list[dict[str, str]] = []
    gradle_declarations: list[dict[str, str]] = []
    gradle_locks: list[tuple[Path, list[dict[str, str]]]] = []
    for path in manifests:
        if is_requirements_file(path.name):
            python_deps.extend(_read_requirements(path, root, coverage))
        elif path.name in PYTHON_MANIFESTS:
            try:
                records = read_python_manifest(path, root)
                (python_locks if path.name in PYTHON_LOCKS else python_declarations).extend(records)
            except (OSError, ValueError, UnicodeError, RecursionError):
                _record_parse_failure(coverage)
        elif path.name == "package.json":
            npm_declarations.extend(_package_manifest(path, root, coverage))
        elif path.name == "package-lock.json":
            deps, valid = _npm_lock(path, root, coverage)
            npm_locks.append((path, deps, valid))
        elif path.name in JS_LOCKS:
            js_lock_paths.append(path)
            try:
                js_locks.extend(read_js_lock(path, root))
            except (OSError, ValueError, UnicodeError, RecursionError):
                _record_parse_failure(coverage)
        elif path.name == "pom.xml":
            maven_deps.extend(_pom_dependencies(path, root, coverage))
        elif path.name in {"build.gradle", "build.gradle.kts"}:
            gradle_declarations.extend(_gradle_declarations(path, root, coverage))
        elif path.name == "gradle.lockfile":
            gradle_locks.append((path, _gradle_lock(path, root, coverage)))

    manager_paths: dict[Path, set[str]] = {}
    for path in js_lock_paths + [path for path, _, _ in npm_locks]:
        manager_paths.setdefault(path.relative_to(root).parent, set()).add(path.name)
    conflicting = {scope for scope, names in manager_paths.items() if len(names) > 1}
    if conflicting:
        _record_parse_failure(coverage)
    js_scopes = {path.relative_to(root).parent for path in js_lock_paths}
    js_declarations = [d for d in npm_declarations if any(
        scope in (Path(d["source_file"]).parent, *Path(d["source_file"]).parent.parents) for scope in js_scopes)]
    regular_declarations = [d for d in npm_declarations if d not in js_declarations]
    regular_locks = [d for _, entries, valid in npm_locks if valid for d in entries]
    npm_result = _associate_locks(regular_declarations, regular_locks, root, npm=True)
    npm_result += associate_js_locks(js_declarations, js_locks, js_lock_paths, root)
    # Conflicting package managers cannot establish a declaration's resolution.
    for record in npm_result:
        if Path(record["source_file"]).parent in conflicting:
            record.update(resolution_status="UNRESOLVED", resolved_version=None, resolution_source=None,
                          resolution_reason="Conflicting package-manager lockfiles.")
    gradle_result = _associate_locks(gradle_declarations, [d for _, entries in gradle_locks for d in entries], root, npm=False)
    restricted_python_scopes = {Path(d["source_file"]).parent for d in python_declarations
                                if d.get("exposure_source_unverified")}
    for record in python_locks:
        if Path(record["source_file"]).parent in restricted_python_scopes:
            record["exposure_source_unverified"] = True
    combined = ([_classify(d) for d in python_deps + maven_deps] + npm_result + gradle_result
                + associate_python_locks(python_declarations, python_locks))
    # Source settings apply to lock entries as well as declarations. Preserve
    # this restriction even when association replaces a manifest record.
    restricted = {(d["ecosystem"], Path(d["source_file"]).parent) for d in python_deps + npm_declarations + python_declarations
                  if d.get("exposure_source_unverified")}
    unique: dict[tuple, dict] = {}
    for dep in combined:
        scope_path = Path(dep["source_file"]).parent
        npm_config = dep["ecosystem"] == "npm" and any(
            (root / parent / ".npmrc").is_file() for parent in (scope_path, *scope_path.parents))
        if (dep["ecosystem"], scope_path) in restricted or npm_config:
            dep["exposure_source_unverified"] = True
        # Keep distinct project scopes and conflicting declarations visible.
        scope = ("" if dep["ecosystem"] == "PyPI" and is_requirements_file(Path(dep["source_file"]).name)
                 else str(Path(dep["source_file"]).parent))
        if dep["ecosystem"] == "PyPI" and dep.get("environment_marker"):
            scope += "\0" + dep["environment_marker"]
        key = (*_identity(dep), scope, dep["resolution_status"])
        previous = unique.get(key)
        if previous is None or (dep.get("declared_version") and not previous.get("declared_version")):
            unique[key] = dep
    dependencies = sorted(unique.values(), key=lambda d: (d["ecosystem"], _identity(d)[1], d["version"], d["source_file"]))
    attach_declaration_provenance(dependencies, manifests, root)
    if isinstance(coverage, dict):
        coverage["dependencies_detected"] = len(dependencies)
    return dependencies
