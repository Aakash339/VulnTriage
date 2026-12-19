"""Static, bounded readers for common Yarn and pnpm lockfile formats."""

from __future__ import annotations

import csv
import re
from pathlib import Path

import yaml
from yaml.events import AliasEvent, MappingStartEvent, SequenceStartEvent, MappingEndEvent, SequenceEndEvent

MAX_LOCK_BYTES = 5 * 1024 * 1024
MAX_NODES = 150_000
MAX_DEPTH = 40
MAX_RECORDS = 20_000
JS_LOCKS = {"yarn.lock", "pnpm-lock.yaml"}
_NAME = re.compile(r"(?:@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9._~-]+", re.ASCII)
_VERSION = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", re.ASCII)


class LockfileError(ValueError):
    pass


class _Loader(yaml.BaseLoader):
    """Strings only, with duplicate keys rejected."""
    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result or key == "<<":
                raise LockfileError("Duplicate or unsupported YAML key")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def _yaml(text: str) -> dict:
    depth = count = 0
    try:
        for event in yaml.parse(text, Loader=yaml.BaseLoader):
            count += 1
            if count > MAX_NODES or isinstance(event, AliasEvent) or getattr(event, "tag", None):
                raise LockfileError("YAML aliases, tags or excessive nodes are unsupported")
            if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
                depth += 1
                if depth > MAX_DEPTH:
                    raise LockfileError("YAML nesting limit exceeded")
            elif isinstance(event, (MappingEndEvent, SequenceEndEvent)):
                depth -= 1
        result = yaml.load(text, Loader=_Loader)
    except (yaml.YAMLError, RecursionError) as error:
        raise LockfileError("Invalid YAML") from error
    if not isinstance(result, dict):
        raise LockfileError("Expected a lockfile mapping")
    return result


def _name_selector(value: str) -> tuple[str, str] | None:
    match = re.fullmatch(r"(@[^/\s]+/[^@\s]+|[^@\s]+)@(.+)", value)
    if not match or not _NAME.fullmatch(match.group(1)):
        return None
    return match.group(1), match.group(2)


def _public_selector(selector: str) -> bool:
    if selector.startswith("npm:"):
        selector = selector[4:]
    # Alias targets and non-registry protocols require explicit identity mapping.
    return bool(re.fullmatch(r"[0-9A-Za-z.*~^<>=| +_-]+", selector)
                and not any(c in selector for c in (":", "/", "#", "\\", "@")))


def _record(name, version, path, root, selector="", relationship="unknown", importer=".", evidence=(), external=False):
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise LockfileError("Invalid npm package name")
    if not isinstance(version, str):
        version = ""
    return {"name": name, "version": version, "ecosystem": "npm", "source_file": path.relative_to(root).as_posix(),
            "_selector": selector, "_importer": importer, "_external": external or not bool(_VERSION.fullmatch(version)),
            "dependency_relationship": relationship, "dependency_evidence": list(evidence)}


def _classic(text: str) -> dict:
    """Read the indentation-based Yarn v1 subset without evaluating values."""
    result, current, section = {}, None, None
    count = 0
    for line in text.splitlines():
        count += 1
        if count > MAX_NODES:
            raise LockfileError("Too many Yarn lines")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            if not line.endswith(":"):
                raise LockfileError("Unsupported Yarn v1 entry")
            selectors = next(csv.reader([line[:-1]], skipinitialspace=True))
            key = ", ".join(s.strip().strip('"\'') for s in selectors)
            if key in result:
                raise LockfileError("Duplicate Yarn selector")
            current = result[key] = {}
            section = None
        elif current is None or "\t" in line:
            raise LockfileError("Invalid Yarn indentation")
        elif line.startswith("    ") and section:
            continue  # relationships are not inferred from v1 transitive selectors
        elif line.startswith("  ") and not line.startswith("    "):
            item = line.strip()
            if item.endswith(":"):
                section = item[:-1]
            else:
                parts = item.split(None, 1)
                if len(parts) != 2 or parts[0] in current:
                    raise LockfileError("Invalid Yarn field")
                current[parts[0]] = parts[1].strip().strip('"\'')
                section = None
        else:
            raise LockfileError("Unsupported Yarn indentation")
        if len(result) > MAX_RECORDS:
            raise LockfileError("Too many Yarn entries")
    return result


def _yarn(text, path, root):
    berry = "__metadata:" in text
    data = _yaml(text) if berry else _classic(text)
    if berry:
        meta = data.pop("__metadata", {})
        if not isinstance(meta, dict) or not str(meta.get("version", "")).isdigit():
            raise LockfileError("Unsupported Yarn metadata")
        if not 4 <= int(meta["version"]) <= 8:
            raise LockfileError("Unsupported Yarn lock version")
    records = []
    for selectors, info in data.items():
        if not isinstance(info, dict):
            raise LockfileError("Invalid Yarn entry")
        for selector in selectors.split(", "):
            parsed = _name_selector(selector.strip().strip('"\''))
            if not parsed:
                raise LockfileError("Invalid Yarn selector")
            name, declared = parsed
            if declared.startswith("workspace:"):
                continue
            resolution = info.get("resolution", "")
            external = not _public_selector(declared)
            if berry:
                target = _name_selector(resolution) if isinstance(resolution, str) else None
                external = external or not target or target[0] != name or not target[1].startswith("npm:")
            else:
                resolved_url = info.get("resolved", "")
                # Classic tarball hosts are not fetched; accept only the public npm registry.
                external = external or bool(resolved_url and not resolved_url.startswith("https://registry.npmjs.org/"))
            deps = info.get("dependencies", {})
            evidence = sorted(deps) if isinstance(deps, dict) else []
            records.append(_record(name, info.get("version"), path, root, declared.removeprefix("npm:"),
                                   "unknown", evidence=evidence, external=external))
            if len(records) > MAX_RECORDS:
                raise LockfileError("Too many Yarn records")
    return records


def _pnpm_key(key: str) -> tuple[str, str] | None:
    key = key.lstrip("/")
    # v5/v6 use /name/version or /name@version; v9 uses name@version(peer...).
    key = key.split("(", 1)[0]
    parsed = _name_selector(key)
    if parsed:
        name, version = parsed
    else:
        match = re.fullmatch(r"(@[^/]+/[^/]+|[^/]+)/([^/]+)", key)
        if not match:
            return None
        name, version = match.groups()
    # Older pnpm encodes peer suffixes after an underscore.
    version = version.split("_", 1)[0]
    return (name, version) if _NAME.fullmatch(name) and _VERSION.fullmatch(version) else None


def _pnpm(text, path, root):
    data = _yaml(text)
    version = str(data.get("lockfileVersion", "")).strip("'\"").split(".")[0]
    if version not in {"5", "6", "9"}:
        raise LockfileError("Unsupported pnpm lockfile version")
    packages = data.get("packages", {})
    snapshots = data.get("snapshots", {})
    importers = data.get("importers", {})
    if not all(isinstance(x, dict) for x in (packages, snapshots, importers)):
        raise LockfileError("Invalid pnpm sections")
    if not importers and any(section in data for section in ("dependencies", "devDependencies", "optionalDependencies")):
        importers = {".": data}  # Older single-project lockfiles.
    records = []
    for importer, info in importers.items():
        if not isinstance(info, dict) or importer.startswith(("/", "..")) or "\\" in importer:
            raise LockfileError("Invalid pnpm importer")
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            entries = info.get(section, {})
            specifiers = info.get("specifiers", {})
            if not isinstance(entries, dict) or not isinstance(specifiers, dict):
                raise LockfileError("Invalid pnpm dependencies")
            for name, entry in entries.items():
                selector = entry.get("specifier", "") if isinstance(entry, dict) else specifiers.get(name, "")
                resolved = entry.get("version", "") if isinstance(entry, dict) else entry
                if not isinstance(selector, str) or not isinstance(resolved, str):
                    raise LockfileError("Invalid pnpm dependency")
                exact = resolved.split("(", 1)[0].split("_", 1)[0]
                external = not _public_selector(selector) or not _VERSION.fullmatch(exact)
                records.append(_record(name, exact, path, root, selector, "direct", importer, external=external))
    for key, info in {**packages, **snapshots}.items():
        parsed = _pnpm_key(key)
        if not parsed:
            continue  # non-registry keys (e.g. local tarballs) cannot be verified
        name, resolved = parsed
        if not isinstance(info, dict):
            raise LockfileError("Invalid pnpm package entry")
        deps = info.get("dependencies", {})
        resolution = info.get("resolution", {})
        # Explicit tarballs, directories and Git resolutions are not verified npm releases.
        external = not isinstance(resolution, dict) or bool(set(resolution) - {"integrity"})
        records.append(_record(name, resolved, path, root, relationship="unknown",
                               evidence=sorted(deps) if isinstance(deps, dict) else [], external=external))
    return records


def read_js_lock(path: Path, root: Path) -> list[dict]:
    with path.open("rb") as stream:
        raw = stream.read(MAX_LOCK_BYTES + 1)
    if len(raw) > MAX_LOCK_BYTES:
        raise LockfileError("Lockfile exceeds size limit")
    text = raw.decode("utf-8")
    records = _yarn(text, path, root) if path.name == "yarn.lock" else _pnpm(text, path, root)
    if len(records) > MAX_RECORDS:
        raise LockfileError("Too many lockfile records")
    return records


def associate_js_locks(declarations: list[dict], locks: list[dict], lock_paths: list[Path], root: Path) -> list[dict]:
    """Resolve only compatible direct evidence in the owning project/importer."""
    from agents.dependency_agent import _classify
    from utils.dependency_resolution import lock_satisfies

    managers: dict[Path, set[str]] = {}
    for path in lock_paths:
        managers.setdefault(path.relative_to(root).parent, set()).add(path.name)
    indexed: dict[tuple[Path, str], list[dict]] = {}
    result = []
    for raw in locks:
        item = dict(raw)
        importer = item.pop("_importer", ".")
        selector = item.pop("_selector", "")
        external = item.pop("_external", False)
        scope = Path(item["source_file"]).parent / importer
        record = _classify(item, lock=not external)
        if external:
            record["exposure_source_unverified"] = True
            record.update(resolution_status="UNRESOLVED", resolved_version=None, resolution_source=None,
                          resolution_reason="Local, unsupported protocol or non-registry dependency.")
        record["_selector"] = selector
        record["_scope"] = scope
        # pnpm's packages/snapshots table includes transitives. Only importer
        # entries can establish the resolution of a declared dependency.
        record["_can_associate"] = (Path(item["source_file"]).name != "pnpm-lock.yaml"
                                    or item.get("dependency_relationship") == "direct")
        indexed.setdefault((scope, record["name"].lower()), []).append(record)
        result.append(record)

    pending = []
    for declaration in declarations:
        scope = Path(declaration["source_file"]).parent
        name = declaration["name"].lower()
        candidates = indexed.get((scope, name), [])
        # Cross-directory Yarn workspace ownership requires workspace graph evidence.
        # Do not infer it from a matching selector alone.
        sources = {r["source_file"] for r in candidates}
        # A lock at this project containing multiple package managers is ambiguous.
        owning = {p.name for p in lock_paths if p.relative_to(root).parent == scope}
        if len(owning) > 1 or len(sources) > 1:
            record = _classify(declaration)
            record.update(resolution_status="UNRESOLVED", resolution_reason="Conflicting package-manager lockfiles.")
            pending.append(record)
            continue
        matching = [r for r in candidates if r["_can_associate"] and r["resolution_status"] == "LOCKFILE_RESOLVED"
                    and (not r["_selector"] or r["_selector"] == declaration["version"])
                    and lock_satisfies("npm", declaration["version"], r["version"])]
        versions = {r["version"] for r in matching}
        if len(versions) == 1:
            for record in matching:
                record["declared_version"] = declaration["version"]
                record["dependency_relationship"] = "direct"
        else:
            record = _classify(declaration)
            if candidates or owning:
                record.update(resolution_status="UNRESOLVED", resolution_reason="Lock evidence is missing, incompatible or ambiguous.")
            pending.append(record)
    for record in result:
        record.pop("_selector", None)
        record.pop("_scope", None)
        record.pop("_can_associate", None)
    return pending + result
