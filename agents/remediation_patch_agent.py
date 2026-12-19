"""Phase 2B patch contracts and eligibility. This module never edits manifests.

Only a trusted caller that has produced a real diff may finalize a payload.
Hashing is an integrity binding, not a substitute for semantic patch validation.
"""

import hashlib
import io
import json
import re
import tempfile
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Literal, TypedDict

from packaging.version import InvalidVersion, Version

from utils.declaration_provenance import MAX_BYTES, package_key, read_declarations

GenerationStatus = Literal["ELIGIBLE", "NOT_SUPPORTED", "AMBIGUOUS", "STALE", "FAILED", "GENERATED"]
ValidationStatus = Literal["NOT_RUN", "VALIDATED", "FAILED"]


class PatchPayload(TypedDict):
    scan_identity: str
    archive_sha256: str
    ecosystem: str
    package: str
    vulnerability_ids: list[str]
    installed_version: str
    original_declaration: str
    proposed_version: str
    manifest_path: str
    original_file_sha256: str
    patched_file_sha256: str
    unified_diff: str
    declaration_fingerprint: str


class PatchResult(TypedDict, total=False):
    generation_status: GenerationStatus
    validation_status: ValidationStatus
    reason: str
    limitations: list[str]
    payload: PatchPayload
    patch_id: str
    patch_sha256: str


class PatchValidationResult(TypedDict):
    validation_status: Literal["NOT_RUN", "VALIDATED", "FAILED", "STALE", "NOT_SUPPORTED"]
    patch_id: str
    patch_sha256: str
    scan_identity: str
    reason: str
    evidence: list[str]
    limitations: list[str]


_HASH = re.compile(r"[0-9a-f]{64}")
_NPM_VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_LIMITATIONS = ["Manifest eligibility only; dependency resolution, runtime compatibility and security remain unverified.",
                "Generated lockfiles require separate developer-controlled regeneration.",
                "A selected fix applies to the referenced advisory only; other vulnerabilities may remain."]
_FIELDS = tuple(field for field in PatchPayload.__annotations__ if field != "declaration_fingerprint")


def safe_relative_path(value: str) -> str:
    """Require a portable, unambiguous relative POSIX path."""
    if (not isinstance(value, str) or not value or len(value) > 512
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or "\\" in value or ":" in value or value.startswith("/")
            or PureWindowsPath(value).drive or PureWindowsPath(value).is_absolute()
            or any(part in ("", ".", "..") for part in value.split("/"))):
        raise ValueError("Unsafe relative path.")
    return PurePosixPath(value).as_posix()


def safe_project_file(root: str, relative: str) -> Path:
    relative = safe_relative_path(relative)
    base = Path(root)
    if base.is_symlink() or not base.is_dir():
        raise ValueError("Invalid project root.")
    base = base.resolve(strict=True)
    target = base
    for part in relative.split("/"):
        target = target / part
        if target.is_symlink():
            raise ValueError("Symlink paths are not allowed.")
    target = target.resolve(strict=True)
    if not target.is_relative_to(base) or not target.is_file() or target.stat().st_size > MAX_BYTES:
        raise ValueError("Manifest is outside the project or exceeds the size limit.")
    return target


def valid_version(value, ecosystem) -> bool:
    if not isinstance(value, str) or not value or len(value) > 128 or not value.isascii():
        return False
    if ecosystem == "PyPI":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.!+_-]*", value):
            return False
        try:
            Version(value)
            return True
        except InvalidVersion:
            return False
    return ecosystem == "npm" and bool(_NPM_VERSION.fullmatch(value))


def canonical_patch_bytes(payload: dict) -> bytes:
    """Canonical immutable fields only. Mutable review/validation data is excluded."""
    if not isinstance(payload, dict) or any(field not in payload for field in _FIELDS):
        raise ValueError("Incomplete patch payload.")
    data = {field: payload[field] for field in _FIELDS}
    if "declaration_fingerprint" in payload:
        fingerprint = payload["declaration_fingerprint"]
        if not isinstance(fingerprint, str) or not _HASH.fullmatch(fingerprint):
            raise ValueError("Invalid declaration fingerprint.")
        data["declaration_fingerprint"] = fingerprint
    for field in _FIELDS:
        if field == "vulnerability_ids":
            ids = data[field]
            if (not isinstance(ids, list) or not ids or len(ids) > 200
                    or any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", v) for v in ids)):
                raise ValueError("Invalid vulnerability IDs.")
            data[field] = sorted(set(ids))
        elif not isinstance(data[field], str) or not data[field]:
            raise ValueError("Incomplete patch payload.")
    for field in ("archive_sha256", "original_file_sha256", "patched_file_sha256"):
        if not _HASH.fullmatch(data[field]):
            raise ValueError("Invalid content hash.")
    scan = data["scan_identity"]
    if scan != data["archive_sha256"] and not re.fullmatch(r"github:[0-9a-f]{64}", scan):
        raise ValueError("Invalid scan identity.")
    manifest_path = safe_relative_path(data["manifest_path"])
    # Plain unified-diff headers require portable, unquoted path components.
    if any(not re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in manifest_path.split("/")):
        raise ValueError("Manifest path cannot be safely represented in a diff.")
    if (data["ecosystem"] not in ("PyPI", "npm")
            or not valid_version(data["installed_version"], data["ecosystem"])
            or not valid_version(data["proposed_version"], data["ecosystem"])
            or data["installed_version"] == data["proposed_version"]
            or len(data["unified_diff"].encode("utf-8")) > MAX_BYTES
            or not data["unified_diff"].startswith("--- ")
            or "\n+++ " not in data["unified_diff"] or "\n@@ " not in data["unified_diff"]
            or data["original_file_sha256"] == data["patched_file_sha256"]):
        raise ValueError("Incomplete or invalid patch content.")
    data["package"] = package_key(data["package"], data["ecosystem"])
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def patch_identity(payload: dict) -> dict:
    """Fingerprint a complete generated payload; this does not validate the diff."""
    digest = hashlib.sha256(canonical_patch_bytes(payload)).hexdigest()
    return {"patch_id": "vt-patch-" + digest, "patch_sha256": digest}


def check_patch_eligibility(project_path: str, dependency: dict, vulnerability: dict,
                            selected_version: str, scan_identity: str, archive, *, scan_data=None) -> PatchResult:
    """Check one explicitly selected OSV fix against the retained scan snapshot."""
    def reject(status, reason):
        return {"generation_status": status, "validation_status": "NOT_RUN",
                "reason": reason, "limitations": list(_LIMITATIONS)}

    try:
        archive.getvalue()  # verifies retained archive bytes
        if (not isinstance(scan_identity, str) or archive.scan_identity != scan_identity
                or not _HASH.fullmatch(archive.provenance.archive_sha256)):
            return reject("STALE", "Scan and archive identities do not match.")
    except (AttributeError, ValueError, TypeError, OSError):
        return reject("STALE", "A verified scan archive is required.")
    if not isinstance(scan_data, dict) or scan_data.get("archive_provenance") != archive.provenance:
        return reject("STALE", "The completed scan must be bound to this archive.")
    if (not isinstance(scan_data.get("dependencies"), list) or dependency not in scan_data["dependencies"]
            or not isinstance(scan_data.get("vulnerabilities"), list)
            or vulnerability not in scan_data["vulnerabilities"]):
        return reject("NOT_SUPPORTED", "Inputs must come from this completed version-specific scan.")
    if not isinstance(dependency, dict) or not isinstance(vulnerability, dict):
        return reject("NOT_SUPPORTED", "Dependency and version-specific OSV finding are required.")
    eco = dependency.get("ecosystem")
    name = dependency.get("name")
    if eco not in ("PyPI", "npm") or not isinstance(name, str) or not name:
        return reject("NOT_SUPPORTED", "Only Python and npm declarations are supported.")
    if (vulnerability.get("ecosystem") != eco or
            package_key(vulnerability.get("package"), eco) != package_key(name, eco)
            or not isinstance(vulnerability.get("vulnerability_id"), str)
            or not vulnerability["vulnerability_id"].strip()
            or "status" in vulnerability and "declared_constraint" in vulnerability):
        return reject("NOT_SUPPORTED", "A matching version-specific OSV finding is required.")
    installed = vulnerability.get("installed_version")
    if (not valid_version(installed, eco) or dependency.get("version") != installed
            or dependency.get("resolution_status") not in ("EXACT_PINNED", "LOCKFILE_RESOLVED")
            or dependency.get("resolution_status") == "LOCKFILE_RESOLVED"
            and dependency.get("resolved_version") != installed):
        return reject("NOT_SUPPORTED", "Installed and resolved version evidence is inconsistent.")
    candidates = vulnerability.get("fixed_versions")
    if (not valid_version(selected_version, eco) or selected_version == installed
            or not isinstance(candidates, list) or selected_version not in candidates):
        return reject("NOT_SUPPORTED", "Select an exact fixed version from this OSV finding.")
    declarations = dependency.get("declarations")
    if not isinstance(declarations, list) or not declarations:
        return reject("NOT_SUPPORTED", "No editable declaration provenance is available.")
    if len(declarations) != 1:
        return reject("AMBIGUOUS", "Multiple declarations match this dependency.")
    declaration = declarations[0]
    if not isinstance(declaration, dict):
        return reject("NOT_SUPPORTED", "Invalid declaration evidence.")
    if (dependency.get("exposure_source_unverified") or declaration.get("source_unverified")
            or declaration.get("dependency_relationship") != "direct"
            or dependency.get("dependency_relationship") != "direct"
            or declaration.get("ecosystem") != eco
            or package_key(declaration.get("name"), eco) != package_key(name, eco)):
        return reject("NOT_SUPPORTED", "Direct public declaration ownership is unverified.")
    # Phase 2B accepts exact declarations only. Range policy belongs to a later phase.
    if declaration.get("declared_version") != installed:
        return reject("NOT_SUPPORTED", "An exact declaration matching the installed version is required.")
    try:
        path = safe_project_file(project_path, declaration.get("manifest_path"))
        observed = read_declarations(path, Path(project_path).resolve())
        if declaration not in observed:
            return reject("STALE", "Declaration content or fingerprint differs from the scan.")
        relative = declaration["manifest_path"]
        # Match the manifest against the retained archive without extracting it.
        # Multiple matching suffixes are ambiguous across nested projects.
        with zipfile.ZipFile(io.BytesIO(archive.getvalue())) as zipped:
            members = [item for item in zipped.infolist() if not item.is_dir()
                       and (item.filename == relative or item.filename.endswith("/" + relative))]
            if len(members) != 1 or members[0].file_size > MAX_BYTES or members[0].flag_bits & 1:
                return reject("AMBIGUOUS", "The manifest is not unique in the scan archive.")
            with zipped.open(members[0]) as stream:
                original = stream.read(MAX_BYTES + 1)
        if hashlib.sha256(original).hexdigest() != declaration["file_sha256"]:
            return reject("STALE", "Manifest content differs from the retained archive.")
    except (ValueError, OSError, TypeError, UnicodeError, AttributeError, RecursionError, zipfile.BadZipFile, RuntimeError):
        return reject("NOT_SUPPORTED", "The declaration could not be safely verified.")
    return {"generation_status": "ELIGIBLE", "validation_status": "NOT_RUN",
            "reason": "Unique exact direct declaration and OSV candidate verified; no patch generated.",
            "limitations": list(_LIMITATIONS)}


def generate_python_patch(project_path: str, dependency: dict, vulnerability: dict,
                          selected_version: str, scan_identity: str, archive, *, scan_data=None) -> PatchResult:
    """Generate a reviewable Python manifest diff in memory. Never write project files."""
    from utils.python_manifest_patch import patch_python_manifest

    return _generate_manifest_patch(project_path, dependency, vulnerability, selected_version, scan_identity,
                                    archive, scan_data, "PyPI", patch_python_manifest)


def generate_npm_patch(project_path: str, dependency: dict, vulnerability: dict,
                       selected_version: str, scan_identity: str, archive, *, scan_data=None) -> PatchResult:
    """Generate a reviewable npm manifest diff in memory. Never write project files."""
    from utils.npm_manifest_patch import patch_npm_manifest

    return _generate_manifest_patch(project_path, dependency, vulnerability, selected_version, scan_identity,
                                    archive, scan_data, "npm", patch_npm_manifest)


def _generate_manifest_patch(project_path, dependency, vulnerability, selected_version, scan_identity,
                             archive, scan_data, ecosystem, patch_manifest) -> PatchResult:

    eligibility = check_patch_eligibility(project_path, dependency, vulnerability, selected_version,
                                          scan_identity, archive, scan_data=scan_data)
    if eligibility["generation_status"] != "ELIGIBLE":
        return eligibility
    if dependency.get("ecosystem") != ecosystem:
        return {**eligibility, "generation_status": "NOT_SUPPORTED", "reason": "Manifest ecosystem does not match."}
    declaration = dependency["declarations"][0]
    path = declaration["manifest_path"]
    name = PurePosixPath(path).name
    supported = (name == "package.json" if ecosystem == "npm" else
                 name == "pyproject.toml" or name == "requirements.txt" or
                 name.startswith(("requirements-", "requirements_")) and name.endswith(".txt"))
    if not supported:
        return {**eligibility, "generation_status": "NOT_SUPPORTED", "reason": "Unsupported editable manifest."}
    try:
        target = safe_project_file(project_path, path)
        with target.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if hashlib.sha256(raw).hexdigest() != declaration["file_sha256"]:
            raise ValueError("Manifest changed after eligibility check.")
        patched, diff = patch_manifest(raw, path, dependency["name"], vulnerability["installed_version"],
                                       selected_version, declaration["declaration"], declaration["section"])
        with target.open("rb") as stream:
            if stream.read(MAX_BYTES + 1) != raw:
                raise ValueError("Manifest changed during generation.")
        payload: PatchPayload = {
            "scan_identity": scan_identity, "archive_sha256": archive.provenance.archive_sha256,
            "ecosystem": ecosystem, "package": package_key(dependency["name"], ecosystem),
            "vulnerability_ids": [vulnerability["vulnerability_id"]],
            "installed_version": vulnerability["installed_version"], "original_declaration": declaration["declaration"],
            "proposed_version": selected_version, "manifest_path": path,
            "original_file_sha256": hashlib.sha256(raw).hexdigest(),
            "patched_file_sha256": hashlib.sha256(patched).hexdigest(), "unified_diff": diff,
            "declaration_fingerprint": declaration["declaration_fingerprint"],
        }
        identity = patch_identity(payload)
    except (ValueError, OSError, UnicodeError, KeyError, TypeError, RecursionError):
        return {**eligibility, "generation_status": "NOT_SUPPORTED",
                "reason": "The manifest syntax or content could not be safely patched."}
    limitations = list(_LIMITATIONS)
    if ecosystem == "npm":
        lock_names = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
        base = Path(project_path).resolve()
        parent = (base / path).parent
        found = set()
        while parent.is_relative_to(base):
            found.update(name for name in lock_names if (parent / name).is_file())
            if parent == base:
                break
            parent = parent.parent
        if found:
            limitations.append("Associated " + ", ".join(sorted(found)) +
                               " require package-manager-controlled regeneration; this patch does not update them.")
    return {"generation_status": "GENERATED", "validation_status": "NOT_RUN",
            "reason": "In-memory manifest replacement and structural checks completed; separate patch validation remains pending.",
            "limitations": limitations, "payload": payload, **identity}


def generate_snapshot_patch(archive, scan_data: dict, dependency: dict, vulnerability: dict,
                            selected_version: str) -> PatchResult:
    """Generate against the retained snapshot; no network or persistent paths."""
    from app import _extract_scan_archive

    try:
        identity = archive.scan_identity
        with tempfile.TemporaryDirectory(prefix="vt-patch-") as workspace:
            root = _extract_scan_archive(archive, Path(workspace))
            generator = {"PyPI": generate_python_patch, "npm": generate_npm_patch}.get(dependency.get("ecosystem"))
            if not generator:
                return {"generation_status": "NOT_SUPPORTED", "validation_status": "NOT_RUN",
                        "reason": "Unsupported dependency ecosystem."}
            return generator(str(root), dependency, vulnerability, selected_version, identity, archive, scan_data=scan_data)
    except (ValueError, OSError, TypeError, AttributeError, zipfile.BadZipFile, RuntimeError):
        return {"generation_status": "STALE", "validation_status": "NOT_RUN",
                "reason": "The retained scan archive could not be verified or extracted."}


def validate_snapshot_patch(patch: dict, archive, scan_data: dict) -> PatchValidationResult:
    """Re-derive the authorized patch and independently check its diff and semantics.

    Validation concerns manifest integrity only. No code or package manager is run.
    """
    from app import _extract_scan_archive
    from utils.patch_validation import apply_manifest_diff, verify_manifest_change

    payload = patch.get("payload", {}) if isinstance(patch, dict) else {}
    result: PatchValidationResult = {
        "validation_status": "FAILED", "patch_id": "", "patch_sha256": "", "scan_identity": "",
        "reason": "Invalid patch payload or identity.", "evidence": [],
        "limitations": ["Manifest integrity only; runtime compatibility, dependency resolution and security remain unverified.",
                        "Lockfiles are unchanged and require separate regeneration."],
    }
    try:
        if (not isinstance(payload, dict) or set(payload) != set(_FIELDS) | {"declaration_fingerprint"}):
            return result
        identity = patch_identity(payload)
        if any(patch.get(key) != value for key, value in identity.items()):
            return result
        result.update(identity, scan_identity=payload["scan_identity"])
        try:
            if (archive.scan_identity != payload["scan_identity"]
                    or archive.provenance.archive_sha256 != payload["archive_sha256"]
                    or not isinstance(scan_data, dict) or scan_data.get("archive_provenance") != archive.provenance):
                raise ValueError("Snapshot mismatch.")
            archive.getvalue()
        except (ValueError, AttributeError, TypeError, OSError):
            return {**result, "validation_status": "STALE", "reason": "Scan or archive identity does not match."}
        deps = [d for d in scan_data.get("dependencies", []) if isinstance(d, dict)
                and d.get("ecosystem") == payload["ecosystem"]
                and package_key(d.get("name"), payload["ecosystem"]) == payload["package"]
                and d.get("version") == payload["installed_version"]
                and any(isinstance(x, dict) and x.get("manifest_path") == payload["manifest_path"]
                        for x in d.get("declarations", []))]
        vulns = [v for v in scan_data.get("vulnerabilities", []) if isinstance(v, dict)
                 and v.get("ecosystem") == payload["ecosystem"]
                 and package_key(v.get("package"), payload["ecosystem"]) == payload["package"]
                 and v.get("installed_version") == payload["installed_version"]
                 and v.get("vulnerability_id") in payload["vulnerability_ids"]]
        if len(deps) != 1 or len(vulns) != 1 or len(payload["vulnerability_ids"]) != 1:
            return {**result, "validation_status": "STALE", "reason": "Unique scan evidence was not found."}
        dep, vuln = deps[0], vulns[0]
        if (len(dep.get("declarations", [])) != 1 or
                dep["declarations"][0].get("declaration_fingerprint") != payload["declaration_fingerprint"]):
            return {**result, "validation_status": "STALE", "reason": "Declaration fingerprint differs."}
        with tempfile.TemporaryDirectory(prefix="vt-validate-") as workspace:
            root = _extract_scan_archive(archive, Path(workspace))
            generator = {"PyPI": generate_python_patch, "npm": generate_npm_patch}.get(payload["ecosystem"])
            if not generator:
                return {**result, "validation_status": "NOT_SUPPORTED", "reason": "Unsupported ecosystem."}
            regenerated = generator(str(root), dep, vuln, payload["proposed_version"], archive.scan_identity,
                                    archive, scan_data=scan_data)
            if regenerated.get("generation_status") != "GENERATED":
                return {**result, "validation_status": "STALE", "reason": "Declaration or fix provenance could not be verified."}
            if canonical_patch_bytes(regenerated["payload"]) != canonical_patch_bytes(payload):
                return {**result, "reason": "Patch differs from the authorized generated change."}
            path = safe_project_file(str(root), payload["manifest_path"])
            with path.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if hashlib.sha256(raw).hexdigest() != payload["original_file_sha256"]:
                return {**result, "validation_status": "STALE", "reason": "Original manifest hash differs."}
            patched = apply_manifest_diff(raw, payload["manifest_path"], payload["unified_diff"])
            if hashlib.sha256(patched).hexdigest() != payload["patched_file_sha256"]:
                return {**result, "reason": "Patched manifest hash differs."}
            verify_manifest_change(raw, patched, payload, dep["declarations"][0])
        return {**result, "validation_status": "VALIDATED", "reason": "Manifest integrity and static syntax checks passed.",
                "evidence": ["Snapshot and advisory provenance verified.", "Deterministic patch identity verified.",
                             "Diff application, patched hash and single version change verified."]}
    except (ValueError, OSError, TypeError, KeyError, AttributeError, IndexError, RecursionError,
            zipfile.BadZipFile, RuntimeError):
        return {**result, "reason": "Patch or manifest could not be safely validated."}
