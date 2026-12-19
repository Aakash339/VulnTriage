"""Static declaration provenance. No manifest rewriting or package-manager execution."""

import hashlib
import json
from pathlib import Path

from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from utils.dependency_resolution import lock_satisfies

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

MAX_BYTES = 5 * 1024 * 1024


def package_key(name, ecosystem):
    if not isinstance(name, str) or not name.strip():
        return ""
    return canonicalize_name(name.strip()) if ecosystem == "PyPI" else name.strip()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def read_declarations(path: Path, root: Path) -> list[dict]:
    """Return explicit static declarations only; callers treat errors as unavailable."""
    if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Unsafe manifest")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Manifest too large")
    text = raw.decode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    source = path.relative_to(root).as_posix()
    result = []

    def add(name, ecosystem, section, value, version, external=False):
        payload = [source, section, name, value, digest]
        fingerprint = hashlib.sha256(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
        result.append({"name": name, "ecosystem": ecosystem, "manifest_path": source,
                       "section": section, "declared_version": version, "declaration": value,
                       "file_sha256": digest, "declaration_fingerprint": fingerprint,
                       "dependency_relationship": "direct", "source_unverified": bool(external)})

    def requirement(value, section, restricted=False):
        if not isinstance(value, str):
            return
        try:
            req = Requirement(value)
        except InvalidRequirement:
            return
        specs = list(req.specifier)
        version = str(req.specifier) or (req.url or "")
        if len(specs) == 1 and specs[0].operator == "==" and "*" not in specs[0].version:
            version = specs[0].version
        add(req.name, "PyPI", section, value, version, restricted or bool(req.url))

    if path.name == "package.json":
        data = json.loads(text, object_pairs_hook=_unique_object)
        if not isinstance(data, dict):
            raise ValueError("Invalid manifest")
        restricted = any((root / parent / ".npmrc").is_file()
                         for parent in (path.relative_to(root).parent, *path.relative_to(root).parent.parents))
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            entries = data.get(section, {})
            if not isinstance(entries, dict):
                raise ValueError("Invalid dependency section")
            for name, value in entries.items():
                if isinstance(value, str):
                    add(name, "npm", section, value, value, restricted)
    elif path.name == "pyproject.toml":
        data = tomllib.loads(text)
        project = data.get("project", {})
        tool = data.get("tool", {})
        poetry = tool.get("poetry", {})
        restricted = bool(poetry.get("source") or tool.get("uv", {}).get("index") or tool.get("uv", {}).get("sources"))
        if "dependencies" in project.get("dynamic", []):
            raise ValueError("Dynamic dependencies")
        groups = [("project.dependencies", project.get("dependencies", []))]
        groups.extend(("project.optional-dependencies." + key, values)
                      for key, values in project.get("optional-dependencies", {}).items())
        for section, values in groups:
            if not isinstance(values, list):
                raise ValueError("Invalid dependency section")
            for value in values:
                requirement(value, section, restricted)
        tables = [("tool.poetry.dependencies", poetry.get("dependencies", {})),
                  ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies", {}))]
        tables.extend(("tool.poetry.group." + key + ".dependencies", group.get("dependencies", {}))
                      for key, group in poetry.get("group", {}).items() if isinstance(group, dict))
        for section, table in tables:
            if not isinstance(table, dict):
                raise ValueError("Invalid dependency table")
            for name, value in table.items():
                if name.casefold() != "python" and isinstance(value, str):
                    add(name, "PyPI", section, value, value.removeprefix("=="), restricted)
    else:
        restricted = any(line.strip().startswith(("--index-url", "--extra-index-url", "--find-links",
                        "--no-index", "-i ", "-f ", "-e ", "--editable ")) for line in text.splitlines())
        for line in text.splitlines():
            value = line.split(" #", 1)[0].strip()
            if value and not value.startswith(("#", "-")):
                requirement(value, "requirements", restricted)
    return result


def attach_declaration_provenance(dependencies, manifests, root):
    """Attach independently observed declarations, never infer paths from lockfiles."""
    by_scope = {}
    for path in manifests:
        if path.name not in ("package.json", "pyproject.toml") and not (
            path.name == "requirements.txt" or path.name.startswith(("requirements-", "requirements_"))
            and path.suffix == ".txt"
        ):
            continue
        try:
            for declaration in read_declarations(path, root):
                key = (path.relative_to(root).parent, declaration["ecosystem"],
                       package_key(declaration["name"], declaration["ecosystem"]))
                by_scope.setdefault(key, []).append(declaration)
        except (OSError, ValueError, TypeError, AttributeError, RecursionError):
            continue  # No provenance is safer than guessed provenance.
    for dep in dependencies:
        eco = dep["ecosystem"]
        key = (Path(dep["source_file"]).parent, eco, package_key(dep["name"], eco))
        matches = by_scope.get(key, [])
        if matches:
            dep["declarations"] = [dict(item) for item in matches]
            if any(item["source_unverified"] for item in matches):
                dep["exposure_source_unverified"] = True
            if (len(matches) == 1 and not matches[0]["source_unverified"]
                    and dep.get("resolution_status") in ("EXACT_PINNED", "LOCKFILE_RESOLVED")
                    and lock_satisfies(eco, matches[0]["declared_version"], dep.get("version", ""))):
                dep["dependency_relationship"] = "direct"
        # A lock record without a matching declaration remains unknown.
    return dependencies
