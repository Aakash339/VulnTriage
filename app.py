"""Streamlit frontend for the VulnTriage dependency analysis pipeline."""

from __future__ import annotations

import io
import hashlib
import html
import math
import os
import re
import stat
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath

import streamlit as st

from agents.api_impact_agent import analyze_api_impact
from agents.approval_agent import prepare_review_proposals, submit_review_decision
from agents.code_suggestion_agent import generate_code_suggestions
from agents.compatibility_agent import analyze_compatibility
from agents.compatibility_test_agent import run_compatibility_tests
from agents.exposure_agent import analyze_exposure, LIMITATIONS as EXPOSURE_LIMITATIONS
from orchestrator import run_vulntriage
from reports.report_generator import generate_csv_report
from reports.dependency_inventory import (
    STATUSES as RESOLUTION_STATUSES, inventory_rows, resolution_summary, filter_inventory, generate_inventory_csv,
)
from services.project_archive import ProjectArchive
from services.patch_dashboard import render_patches
from utils.python_manifests import PYTHON_MANIFESTS, is_requirements_file
from utils.javascript_lockfiles import JS_LOCKS
from services.github_repository import (
    GitHubRepositoryError, GitHubRepositoryService, RepositorySnapshot, parse_repository_url,
)


MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_EXTRACTED_BYTES = 500 * 1024 * 1024
MAX_ARCHIVE_FILES = 10_000
MAX_SINGLE_FILE_BYTES = 100 * 1024 * 1024
IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "target", "build", "dist"}
PROJECT_MANIFESTS = {
    "requirements.txt", "package.json", "package-lock.json", "pom.xml", *PYTHON_MANIFESTS, *JS_LOCKS,
    "build.gradle", "build.gradle.kts", "gradle.lockfile",
}
PRIORITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "UNKNOWN": 5}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
SORT_OPTIONS = (
    "Risk score (Highest first)",
    "Priority (Highest first)",
    "Severity (Highest first)",
    "Package name (A–Z)",
    "Reachability (USED first)",
    "Vulnerability ID (A–Z)",
)
NAVIGATION_ITEMS = (
    ("overview", "◉  Overview"),
    ("investigation", "⚠  Investigation"),
    ("intelligence", "⌁  Intelligence & Analytics"),
    ("reports", "⇩  Reports"),
)


class ArchiveValidationError(ValueError):
    """Raised when an uploaded archive is unsafe or exceeds configured limits."""


def _upload_identity(uploaded) -> str | None:
    """Identify uploaded projects by content so same-name archives cannot collide."""
    if uploaded is None:
        return None
    if isinstance(uploaded, ProjectArchive):
        return uploaded.scan_identity
    return hashlib.sha256(uploaded.getvalue()).hexdigest()


def _coverage_notice(coverage, vulnerability_count: int, dependencies=None) -> tuple[str, str]:
    """Return concise, non-sensitive dashboard wording for scan coverage."""
    if not isinstance(coverage, dict):
        return "warning", "Scan coverage could not be determined; do not treat this scan as clean."

    def count(name: str) -> int:
        try:
            return max(0, int(coverage.get(name, 0)))
        except (TypeError, ValueError):
            return 0

    status = coverage.get("status")
    detected = count("dependencies_detected")
    queried = count("successfully_queried_dependencies")
    failed = count("failed_queries")
    not_queried = count("not_queried_dependencies")
    parse_failures = count("parsing_failures")
    unsupported = count("unsupported_manifests")
    incomplete_pages = count("incomplete_osv_responses")

    if status == "COMPLETE":
        message = f"Coverage complete: OSV successfully checked {queried} of {detected} detected dependencies."
        if vulnerability_count == 0:
            message += " OSV returned no vulnerability findings."
        return "success", message
    if status == "NO_SUPPORTED_DEPENDENCIES":
        message = "No supported dependencies were detected; OSV was not queried. This is not a clean scan."
        if unsupported:
            message += f" {unsupported} unsupported manifest(s) were present."
        return "warning", message
    if status == "ALL_OSV_QUERIES_FAILED":
        return "error", f"Incomplete scan: all {detected} dependency queries failed. No vulnerability conclusion is available."
    ranges = count("range_declared_dependencies")
    unresolved = count("unresolved_dependencies")
    reasons = []
    if ranges:
        reasons.append(f"{ranges} unresolved version range(s)")
    if unresolved:
        reasons.append(f"{unresolved} unsupported, ambiguous or conflicting dependency record(s); see inventory reasons")
    if isinstance(dependencies, list):
        details = [str(d.get("resolution_reason", "")).casefold() for d in dependencies if isinstance(d, dict)]
        if any("conflict" in reason or "incompatible" in reason for reason in details):
            reasons.append("conflicting or incompatible lockfile evidence")
        if any("local" in reason or "non-registry" in reason or "unsupported" in reason for reason in details):
            reasons.append("unsupported or ambiguous dependency sources")
    if parse_failures:
        reasons.append(f"{parse_failures} malformed or conflicting manifest/lockfile or parsing failure(s)")
    if unsupported:
        reasons.append(f"{unsupported} unsupported manifest(s)")
    if failed:
        reasons.append(f"{failed} failed OSV request(s)")
    if incomplete_pages:
        reasons.append(f"{incomplete_pages} incomplete OSV response(s)")
    return (
        "warning",
        f"Partial scan: {detected} dependencies detected, {queried} queried successfully, {failed} OSV queries failed, "
        f"{not_queried} not queried, {parse_failures} parsing failures, and {unsupported} unsupported manifests. " +
        ("Reasons include " + "; ".join(reasons) + ". " if reasons else "") +
        "Findings may be incomplete; zero findings do not establish safety.",
    )


def _display_coverage_notice(coverage, vulnerability_count: int, dependencies=None) -> tuple[str, str]:
    level, message = _coverage_notice(coverage, vulnerability_count, dependencies)
    getattr(st, level)(message)
    return level, message


def _safe_member_target(destination: Path, member_name: str) -> Path:
    """Resolve an archive path under destination, rejecting traversal variants."""
    if not member_name or "\x00" in member_name or "\\" in member_name:
        raise ArchiveValidationError("The ZIP contains an invalid file path.")
    if member_name.startswith("/") or ":" in member_name:
        raise ArchiveValidationError("The ZIP contains an absolute or unsupported file path.")

    parts = member_name.split("/")
    if any(part in {"", ".", ".."} for part in parts[:-1]):
        raise ArchiveValidationError("The ZIP contains a path traversal entry.")
    relative = PurePosixPath(member_name)
    if relative.is_absolute() or any(part == ".." for part in relative.parts):
        raise ArchiveValidationError("The ZIP contains a path traversal entry.")

    target = destination.joinpath(*relative.parts)
    try:
        if os.path.commonpath((str(destination.resolve()), str(target.resolve()))) != str(destination.resolve()):
            raise ArchiveValidationError("The ZIP contains a path outside its extraction folder.")
    except ValueError as error:
        raise ArchiveValidationError("The ZIP contains an invalid file path.") from error
    return target


def _extract_project_zip(archive_bytes: bytes, destination: Path) -> Path:
    """Safely extract a bounded ZIP and return the likely project root."""
    if len(archive_bytes) > MAX_UPLOAD_BYTES:
        raise ArchiveValidationError("The ZIP exceeds the 100 MB archive limit.")
    destination = destination.resolve()
    try:
        archive = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except (zipfile.BadZipFile, OSError) as error:
        raise ArchiveValidationError("This file is not a readable ZIP archive.") from error

    created_paths: set[Path] = set()

    def rollback_partial_extraction() -> None:
        for path in sorted(created_paths, key=lambda item: len(item.parts), reverse=True):
            try:
                if path.is_dir() and not path.is_symlink():
                    path.rmdir()
                else:
                    path.unlink(missing_ok=True)
            except OSError:
                continue

    try:
        with archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_FILES:
                raise ArchiveValidationError(f"The ZIP has too many entries (limit: {MAX_ARCHIVE_FILES:,}).")
            declared_total = 0
            seen_targets: set[str] = set()
            for info in members:
                if info.flag_bits & 0x1:
                    raise ArchiveValidationError("Password-protected ZIP files are not supported.")
                target = _safe_member_target(destination, info.filename)
                normalized_target = os.path.normcase(str(target.resolve())).casefold()
                if normalized_target in seen_targets:
                    raise ArchiveValidationError("The ZIP contains duplicate file paths.")
                seen_targets.add(normalized_target)
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ArchiveValidationError("Symbolic links in ZIP files are not supported.")
                if info.is_dir():
                    continue
                if info.file_size > MAX_SINGLE_FILE_BYTES:
                    raise ArchiveValidationError("A file in the ZIP exceeds the 100 MB per-file limit.")
                declared_total += info.file_size
                if declared_total > MAX_EXTRACTED_BYTES:
                    raise ArchiveValidationError("The ZIP expands beyond the 500 MB extraction limit.")

            actual_total = 0
            for info in members:
                target = _safe_member_target(destination, info.filename)
                if info.is_dir():
                    if not target.exists():
                        ancestor = target
                        while ancestor != destination and not ancestor.exists():
                            created_paths.add(ancestor)
                            ancestor = ancestor.parent
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                ancestor = target.parent
                while ancestor != destination and not ancestor.exists():
                    created_paths.add(ancestor)
                    ancestor = ancestor.parent
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.exists():
                    created_paths.add(target)
                actual_file_size = 0
                try:
                    with archive.open(info, "r") as source, target.open("wb") as output:
                        while True:
                            chunk = source.read(1024 * 1024)
                            if not chunk:
                                break
                            actual_total += len(chunk)
                            actual_file_size += len(chunk)
                            if actual_total > MAX_EXTRACTED_BYTES or actual_file_size > MAX_SINGLE_FILE_BYTES:
                                raise ArchiveValidationError("The ZIP expanded beyond the configured extraction limit.")
                            output.write(chunk)
                except ArchiveValidationError:
                    raise
                except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, zlib.error) as error:
                    raise ArchiveValidationError("The ZIP is corrupt or cannot be extracted.") from error

    except ArchiveValidationError:
        archive.close()
        rollback_partial_extraction()
        raise
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, zlib.error) as error:
        archive.close()
        rollback_partial_extraction()
        raise ArchiveValidationError("The ZIP is corrupt or cannot be extracted.") from error

    return _find_project_root(destination)


def _extract_scan_archive(archive, destination: Path) -> Path:
    """Extract either source through the same validation path."""
    root = _extract_project_zip(archive.getvalue(), destination)
    if isinstance(archive, ProjectArchive) and archive.provenance.source == "github":
        # GitHub wraps the snapshot in one generated directory. Keep all sibling
        # projects inside that directory, with paths relative to the repository.
        entries = list(destination.iterdir())
        if len(entries) == 1 and entries[0].is_dir():
            root = _find_project_root(entries[0])
    return root


def _find_project_root(extraction_root: Path) -> Path:
    """Select a single manifest-bearing root, including one nested top folder."""
    candidates: list[Path] = []
    for current, directories, filenames in os.walk(extraction_root):
        directories[:] = [name for name in directories if name not in IGNORED_DIRS]
        if PROJECT_MANIFESTS.intersection(filenames) or any(is_requirements_file(name) for name in filenames):
            candidates.append(Path(current))
    if len(candidates) == 1:
        return candidates[0]
    return extraction_root


def _finding_columns() -> list[str]:
    return [
        "package",
        "ecosystem",
        "vulnerability_id",
        "severity",
        "reachability",
        "priority",
        "risk_score",
        "risk_level",
        "risk_factors",
        "risk_explanation",
        "installed_version",
        "recommended_version",
        "recommendation",
    ]


def _field_text(finding, field: str, default: str = "UNKNOWN") -> str:
    if not isinstance(finding, dict):
        return default
    value = finding.get(field)
    return value.strip() if isinstance(value, str) and value.strip() else default


def _finding_identity(record: dict) -> tuple[str, str]:
    ecosystem = _field_text(record, "ecosystem", "").strip()
    package = _field_text(record, "package", "").strip()
    lowered = ecosystem.casefold()
    if lowered == "maven":
        return "Maven", package
    if lowered == "npm":
        return "npm", package.casefold()
    if lowered == "pypi":
        return "PyPI", re.sub(r"[-_.]+", "-", package).casefold()
    return "", package.casefold()


def _priority_rank(finding) -> int:
    return PRIORITY_ORDER.get(_field_text(finding, "priority").upper(), PRIORITY_ORDER["UNKNOWN"])


def _severity_rank(finding) -> int:
    return SEVERITY_ORDER.get(_field_text(finding, "severity").upper(), SEVERITY_ORDER["UNKNOWN"])


def _sort_findings(findings: list, sort_option: str = SORT_OPTIONS[0]) -> list:
    """Return a sorted display copy, leaving the source findings untouched."""
    rows = list(findings)

    def package_key(finding):
        return _field_text(finding, "package", "").casefold()

    def score_key(finding):
        score = _risk_score(finding)
        return -(score if score is not None else -1)

    def priority_key(finding):
        return (_priority_rank(finding), _severity_rank(finding), package_key(finding))

    if sort_option == "Risk score (Highest first)":
        key = lambda finding: (
            score_key(finding),
            _priority_rank(finding), _severity_rank(finding), package_key(finding),
        )
    elif sort_option == "Priority (Highest first)":
        key = priority_key
    elif sort_option == "Severity (Highest first)":
        key = lambda finding: (_severity_rank(finding), _priority_rank(finding), package_key(finding))
    elif sort_option == "Package name (A–Z)":
        key = lambda finding: (package_key(finding), _priority_rank(finding), _severity_rank(finding))
    elif sort_option == "Reachability (USED first)":
        reach_order = {"USED": 0, "NOT_FOUND": 1, "UNKNOWN": 2}
        key = lambda finding: (
            reach_order.get(_field_text(finding, "reachability").upper(), 3),
            _priority_rank(finding), _severity_rank(finding), package_key(finding),
        )
    elif sort_option == "Vulnerability ID (A–Z)":
        key = lambda finding: (
            _field_text(finding, "vulnerability_id", "").casefold(),
            _priority_rank(finding), _severity_rank(finding), package_key(finding),
        )
    else:
        key = priority_key
    return sorted(rows, key=key)


def _filter_findings(
    findings: list, severities: set[str], priorities: set[str], reachability: str, search: str = "",
) -> list:
    """Filter a copy; blank search or empty severity/priority selections add no restriction."""
    selected_severities = {value.strip().upper() for value in (severities or set()) if isinstance(value, str) and value.strip()}
    selected_priorities = {value.strip().upper() for value in (priorities or set()) if isinstance(value, str) and value.strip()}
    selected_reachability = reachability.strip().upper() if isinstance(reachability, str) else "ALL"
    query = search.strip().casefold() if isinstance(search, str) else ""
    filtered = []
    for finding in findings:
        severity = _normal_severity(finding)
        priority = _field_text(finding, "priority").upper()
        if not priority or priority not in PRIORITY_ORDER:
            priority = "UNKNOWN"
        reach = _field_text(finding, "reachability").upper()
        if reach not in {"USED", "NOT_FOUND", "UNKNOWN"}:
            reach = "UNKNOWN"
        if selected_severities and severity not in selected_severities:
            continue
        if selected_priorities and priority not in selected_priorities:
            continue
        if selected_reachability != "ALL" and reach != selected_reachability:
            continue
        if query and not any(query in _field_text(finding, field, "").casefold() for field in (
            "package", "vulnerability_id", "installed_version", "recommended_version",
            "severity", "priority", "reachability", "recommendation",
        )):
            continue
        filtered.append(finding)
    return filtered


def _queue_filter_defaults(findings: list) -> dict[str, object]:
    """Build current-scan defaults for Streamlit's persistent filter widgets."""
    return {
        "soc-severity": sorted({_normal_severity(item) for item in findings}),
        "soc-priority": sorted({
            priority if priority in PRIORITY_ORDER else "UNKNOWN"
            for priority in (_field_text(item, "priority").upper() for item in findings)
        }),
        "soc-reachability": "All",
        "soc-sort": SORT_OPTIONS[0],
        "soc-search": "",
    }


def _reset_queue_filters() -> None:
    findings = st.session_state.get("vulntriage_findings", [])
    for key, value in _queue_filter_defaults(findings).items():
        st.session_state[key] = value


def _prepare_queue(
    findings: list, severities: set[str], priorities: set[str], reachability: str,
    sort_option: str, search: str = "",
) -> list:
    """Apply filters and sort without mutating or losing any source findings."""
    return _sort_findings(_filter_findings(findings, severities, priorities, reachability, search), sort_option)


def _reachability_counts(findings: list) -> dict[str, int]:
    counts = {"USED": 0, "NOT_FOUND": 0, "UNKNOWN": 0}
    for finding in findings:
        status = _field_text(finding, "reachability").upper()
        counts[status if status in counts else "UNKNOWN"] += 1
    return counts


def _reachability_explanation(status: str) -> str:
    """Explain status as a static-analysis signal, not an exploitability verdict."""
    normalized = status.strip().upper() if isinstance(status, str) else "UNKNOWN"
    if normalized == "USED":
        return "A matching import expression was detected. This does not prove the code executes or is exploitable."
    if normalized == "NOT_FOUND":
        return "No matching import was detected in supported files; this does not prove the package is unused or safe."
    return "The scan could not reliably determine whether a matching import exists."


def _reachability_limitations() -> str:
    return (
        "Static analysis may miss dynamic loading, reflection, plugins, and indirect or transitive use. "
        "Java results use curated Maven-coordinate to package-prefix mappings; unmapped or ambiguous "
        "mappings are UNKNOWN. UNKNOWN and NOT_FOUND do not prove that a dependency is unused or safe."
    )


def _risk_analysis_summary(findings: list) -> dict[str, object]:
    scores = [score for finding in findings if (score := _risk_score(finding)) is not None]
    reachability = _reachability_counts(findings)
    return {
        "average": sum(scores) / len(scores) if scores else None,
        "highest": max(scores) if scores else None,
        "unknown_severity": sum(_normal_severity(finding) == "UNKNOWN" for finding in findings),
        "reachability": reachability,
    }


def _security_analytics(findings: list, vulnerabilities: list) -> dict[str, object]:
    """Build scan-grounded analytics without consulting queue widget state."""
    severity_order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
    risk_order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
    severity_rank = {value: index for index, value in enumerate(severity_order)}
    priority_rank = dict(PRIORITY_ORDER)
    severity = {value: 0 for value in severity_order}
    risk_level = {value: 0 for value in risk_order}
    reachability = {"USED": 0, "NOT_FOUND": 0, "UNKNOWN": 0}
    scores = []
    packages: dict[tuple[str, str], dict[str, object]] = {}

    for finding in findings if isinstance(findings, list) else []:
        if not isinstance(finding, dict):
            continue
        finding_severity = _normal_severity(finding)
        severity[finding_severity] += 1
        level = _field_text(finding, "risk_level").upper()
        risk_level[level if level in risk_level else "UNKNOWN"] += 1
        reach = _field_text(finding, "reachability").upper()
        reachability[reach if reach in reachability else "UNKNOWN"] += 1
        score = _risk_score(finding)
        if score is not None:
            scores.append(score)

        package_name = _field_text(finding, "package", "").strip()
        if not package_name:
            continue
        ecosystem_name, package_identity = _finding_identity(finding)
        package_key = (ecosystem_name, package_identity)
        entry = packages.setdefault(package_key, {
            "package": package_name, "vulnerability_count": 0,
            "ecosystem": ecosystem_name or "UNKNOWN",
            "highest_risk_score": None, "highest_severity": "UNKNOWN",
            "remediation_priority": "UNKNOWN",
        })
        entry["vulnerability_count"] += 1
        if score is not None and (entry["highest_risk_score"] is None or score > entry["highest_risk_score"]):
            entry["highest_risk_score"] = score
        if severity_rank[finding_severity] < severity_rank[entry["highest_severity"]]:
            entry["highest_severity"] = finding_severity
        priority = _field_text(finding, "priority").upper()
        if priority not in priority_rank:
            priority = "UNKNOWN"
        if priority_rank[priority] < priority_rank[entry["remediation_priority"]]:
            entry["remediation_priority"] = priority

    package_ranking = sorted(
        packages.values(),
        key=lambda row: (-row["vulnerability_count"],
                         -(row["highest_risk_score"] if row["highest_risk_score"] is not None else -1),
                         row["ecosystem"].casefold(), row["package"].casefold()),
    )
    highest_priority = sorted(
        [finding for finding in findings if isinstance(finding, dict)] if isinstance(findings, list) else [],
        key=lambda row: (
            -(_risk_score(row) if _risk_score(row) is not None else -1),
            _priority_rank(row), _severity_rank(row),
            _field_text(row, "package", "").casefold(),
            _field_text(row, "vulnerability_id", "").casefold(),
        ),
    )[:5]

    ecosystem_counts: dict[str, int] = {}
    for vulnerability in vulnerabilities if isinstance(vulnerabilities, list) else []:
        if not isinstance(vulnerability, dict):
            continue
        ecosystem = _field_text(vulnerability, "ecosystem", "UNKNOWN").strip() or "UNKNOWN"
        ecosystem_counts[ecosystem] = ecosystem_counts.get(ecosystem, 0) + 1
    fixed_count = sum(
        isinstance(record, dict) and isinstance(record.get("fixed_versions"), (list, tuple))
        and any(isinstance(version, str) and version.strip() for version in record["fixed_versions"])
        for record in (vulnerabilities if isinstance(vulnerabilities, list) else [])
    )

    observations = []
    valid_findings = [finding for finding in findings if isinstance(finding, dict)] if isinstance(findings, list) else []
    if not valid_findings:
        observations.append("No vulnerability findings were returned in this scan.")
    else:
        lead_severity = min(severity_order, key=lambda value: (-severity[value], severity_rank[value]))
        observations.append(f"{lead_severity.title()} is the largest severity category ({severity[lead_severity]} of {len(valid_findings)} findings).")
        if scores:
            observations.append(f"The highest recorded risk score is {max(scores):g}/100.")
        if reachability["UNKNOWN"]:
            observations.append(f"{reachability['UNKNOWN']} findings have unknown reachability and may need source-level review.")
        if package_ranking:
            observations.append(f"{package_ranking[0]['package']} ({package_ranking[0]['ecosystem']}) has the most findings ({package_ranking[0]['vulnerability_count']}).")
        if fixed_count:
            observations.append(f"OSV reports fixed versions for {fixed_count} vulnerability record(s).")

    return {
        "total_findings": len(valid_findings),
        "severity_distribution": severity,
        "risk_level_distribution": risk_level,
        "average_risk_score": sum(scores) / len(scores) if scores else None,
        "maximum_risk_score": max(scores) if scores else None,
        "minimum_risk_score": min(scores) if scores else None,
        "package_ranking": package_ranking[:5],
        "reachability_breakdown": reachability,
        "ecosystem_distribution": dict(sorted(ecosystem_counts.items(), key=lambda item: item[0].casefold())),
        "findings_with_fixed_versions": fixed_count,
        "highest_priority_targets": highest_priority,
        "observations": observations,
    }


def _finding_summary(findings: list) -> dict[str, int]:
    packages = {
        _finding_identity(finding)
        for finding in findings
        if _field_text(finding, "package", "")
    }
    return {
        "total": len(findings),
        "unique_packages": len(packages),
        "used": sum(_field_text(finding, "reachability").upper() == "USED" for finding in findings),
        "unknown_reachability": sum(
            _field_text(finding, "reachability").upper() == "UNKNOWN" for finding in findings
        ),
    }


def _table_rows(findings: list) -> list[dict]:
    return [
        {column: (finding.get(column) if isinstance(finding, dict) else None) for column in _finding_columns()}
        for finding in findings
    ]


_PIPELINE_STAGES = (
    ("extraction", "Project Extraction"),
    ("dependencies", "Dependency Detection"),
    ("osv", "OSV Vulnerability Intelligence"),
    ("reachability", "Reachability Analysis"),
    ("risk", "Risk Prioritisation"),
)


def _normal_severity(finding) -> str:
    severity = _field_text(finding, "severity").upper()
    return severity if severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "UNKNOWN"


def _render_theme() -> None:
    st.markdown("""
    <style>
    :root { --bg:#07111d; --panel:#0d1b2a; --panel2:#102235; --line:#263e51;
            --text:#edf4fa; --muted:#b0bfcd; --cyan:#54ddeb; --green:#52e6a0;
            --critical:#ff5265; --high:#ff9a45; --medium:#f4d35e; --low:#45d483; --unknown:#8b98a7; }
    html, body, [class*="st-"], [data-testid="stAppViewContainer"] { font-size:17px; }
    .stApp { background:radial-gradient(ellipse at 18% -15%, #10283c 0, transparent 42%), var(--bg); color:var(--text); }
    [data-testid="stSidebar"] { background:#091522; border-right:1px solid var(--line); min-width:250px; }
    [data-testid="stSidebar"] section { padding:1.25rem .9rem; }
    .block-container { max-width:1600px; padding:4.5rem clamp(1rem,2.3vw,2.5rem) 2.5rem; }
    h1,h2,h3 { color:#f2f7fb; letter-spacing:-.025em; }
    h1 { font-size:2rem !important; } h2 { font-size:1.55rem !important; } h3 { font-size:1.18rem !important; }
    p, li, label, [data-testid="stCaptionContainer"] { color:#d1dce6; }
    [data-testid="stCaptionContainer"] { font-size:.9rem; }
    .soc-brand { color:#f3f8fc; font-size:1.35rem; font-weight:760; letter-spacing:.02em; }
    .soc-subbrand { color:#a9bac9; font-size:.82rem; letter-spacing:.1em; text-transform:uppercase; margin-top:.25rem; }
    .stSidebar [data-testid="stRadio"] label { padding:.62rem .7rem; margin:.2rem 0; border:1px solid transparent;
       border-radius:8px; color:#c6d3de; font-weight:620; }
    .stSidebar [data-testid="stRadio"] label:hover { background:#13283a; border-color:#29465c; }
    .stSidebar [data-testid="stRadio"] label:has(input:checked) { background:#142b3d; border-color:#2a4a60; color:#54ddeb; }
    .stSidebar [data-testid="stRadio"] label p { font-size:.96rem; }
    .soc-topbar { display:flex; align-items:center; justify-content:space-between; gap:1rem; padding:.9rem 1.1rem;
       border:1px solid var(--line); border-radius:12px; background:linear-gradient(110deg,#0d1b2a,#0b1926); margin:.5rem 0 1.1rem; }
    .soc-system { font-weight:700; color:#eaf4fb; letter-spacing:.02em; }
    .soc-meta { color:#b4c3d0; font-size:.92rem; }
    .soc-status { color:var(--green); font-weight:750; letter-spacing:.06em; white-space:nowrap; font-size:.9rem; }
    .soc-dot { display:inline-block; width:.55rem; height:.55rem; border-radius:50%; background:var(--green); margin-right:.45rem;
       box-shadow:0 0 10px #45e39a88; }
    .soc-stage { position:relative; display:grid; grid-template-columns:25px 1fr auto; align-items:center; gap:.6rem;
       padding:.64rem .2rem; color:var(--text); min-height:42px; }
    .soc-stage:not(:last-child)::after { content:""; position:absolute; left:12px; top:31px; height:23px; width:1px; background:#385064; }
    .soc-stage-label { font-size:.96rem; }
    .soc-stage-marker { display:grid; place-items:center; width:21px; height:21px; border-radius:50%;
       border:1px solid #52687a; color:#b0bfcd; background:#0d1b2a; font-size:.73rem; z-index:1; }
    .marker-completed { color:#081a12; background:var(--green); border-color:var(--green); }
    .marker-running { color:#071820; background:var(--cyan); border-color:var(--cyan); }
    .marker-failed { color:#fff; background:var(--critical); border-color:var(--critical); }
    .soc-stage-state { color:#b0bfcd; font-size:.82rem; text-transform:uppercase; letter-spacing:.06em; }
    .state-completed { color:var(--green); } .state-running { color:var(--cyan); } .state-failed { color:#ff7584; }
    .soc-card-grid { display:grid; grid-template-columns:repeat(3,minmax(150px,1fr)); gap:.7rem; margin:.8rem 0 1rem; }
    .soc-card { background:linear-gradient(145deg,#112538,#0b1926); border:1px solid #2a4154; border-top:3px solid var(--accent);
       border-radius:10px; padding:.95rem 1rem; min-height:102px; box-shadow:0 4px 14px #00000018; }
    .soc-card-label { font-size:.82rem; line-height:1.3; text-transform:uppercase; color:#c2cfda; letter-spacing:.075em; font-weight:650; }
    .soc-card-value { color:#f2f7fb; font-size:2.15rem; line-height:1.15; font-weight:790; margin-top:.38rem; font-variant-numeric:tabular-nums; }
    .soc-section-kicker { color:#66ddea; font-size:.78rem; font-weight:720; text-transform:uppercase; letter-spacing:.13em; margin-bottom:.35rem; }
    .soc-panel { border:1px solid var(--line); background:#0b1926; border-radius:12px; padding:1rem 1.1rem; }
    .soc-bar-row { display:grid; grid-template-columns:100px 1fr 45px; gap:.7rem; align-items:center; margin:.72rem 0; color:#c6d2dd; font-size:.92rem; }
    .soc-bar-track { height:10px; background:#1b3041; border-radius:8px; overflow:hidden; }
    .soc-bar-fill { height:100%; border-radius:8px; }
    .soc-scroll { overflow-x:auto; border:1px solid var(--line); border-radius:10px; background:#0b1926; }
    table.soc-queue { border-collapse:collapse; width:100%; min-width:800px; font-size:.98rem; }
    table.soc-queue th { position:sticky; top:0; z-index:1; text-align:left; color:#c2cfda; background:#102235;
       font-size:.8rem; letter-spacing:.065em; text-transform:uppercase; padding:.78rem .85rem; border-bottom:1px solid var(--line); }
    table.soc-queue td { padding:.78rem .85rem; border-bottom:1px solid #1b3041; color:#e1eaf1; }
    table.soc-queue tr:last-child td { border-bottom:0; }
    .tag { display:inline-block; border-radius:5px; padding:.22rem .48rem; font-weight:760; font-size:.83rem; white-space:nowrap; }
    .tag-CRITICAL { color:#ff6979; background:#ff52651c; border:1px solid #ff52654d; }
    .tag-HIGH { color:#ffab62; background:#ff9a4518; border:1px solid #ff9a4540; }
    .tag-MEDIUM { color:#f4d35e; background:#f4d35e18; border:1px solid #f4d35e40; }
    .tag-LOW { color:#55df93; background:#45d48318; border:1px solid #45d48340; }
    .tag-UNKNOWN { color:#a3afbd; background:#8b98a718; border:1px solid #8b98a740; }
    .risk-number { font-variant-numeric:tabular-nums; font-weight:820; font-size:1.08rem; color:#f1f6fa; }
    a { color:var(--cyan) !important; }
    [data-testid="stFileUploader"] section { background:#0d1b2a; border:1px dashed #38566d; border-radius:10px; }
    [data-testid="stFileUploader"] small, [data-testid="stFileUploader"] label { color:#d2dce5 !important; font-size:.92rem !important; }
    [data-testid="stFileUploaderDropzone"] { background:#0d1b2a; }
    [data-testid="stBaseButton-primary"] { min-height:2.8rem; padding:.55rem 1.1rem; font-weight:720; border:1px solid #28bfcf; background:#087c89; color:#f5fcff; }
    [data-testid="stBaseButton-primary"]:hover { background:#0a8d99; border-color:#61e0e9; }
    [data-baseweb="select"] > div, [data-baseweb="tag"] { background:#102235; border-color:#355066; }
    [data-testid="stVerticalBlockBorderWrapper"] { border-color:#263e51; background:#0b1926; }
    @media(max-width:1100px) { .soc-card-grid { grid-template-columns:repeat(3,minmax(100px,1fr)); }
       .soc-topbar { align-items:flex-start; flex-wrap:wrap; } }
    @media(max-width:720px) { .soc-card-grid { grid-template-columns:repeat(2,minmax(100px,1fr)); }
       .soc-topbar { flex-direction:column; } }
    </style>
    """, unsafe_allow_html=True)


def _render_sidebar() -> str:
    with st.sidebar:
        st.markdown('<div class="soc-brand">🛡️ VulnTriage</div><div class="soc-subbrand">Security Operations</div>', unsafe_allow_html=True)
        st.markdown("---")
        st.caption("WORKSPACE")
        labels = {key: label for key, label in NAVIGATION_ITEMS}
        selected = st.radio(
            "Workspace", options=tuple(labels), format_func=lambda key: labels[key],
            key="soc-navigation", label_visibility="collapsed",
        )
        st.markdown("---")
        st.caption("LOCAL ANALYSIS · OSV INTELLIGENCE")
        return selected


def _render_topbar(scan_status: str, project_name: str, container=None) -> None:
    safe_project = html.escape(project_name or "No project uploaded")
    safe_status = html.escape(scan_status.upper())
    markup = (
        '<div class="soc-topbar">'
        '<div><div class="soc-system">VulnTriage Security Operations</div>'
        f'<div class="soc-meta">Project · {safe_project}</div></div>'
        f'<div class="soc-meta">Scan status · <b>{safe_status}</b></div>'
        '<div class="soc-status"><span class="soc-dot"></span>ENGINE READY</div>'
        '</div>'
    )
    target = container if container is not None else st
    target.markdown(markup, unsafe_allow_html=True)


def _render_pipeline(statuses: dict[str, str]) -> None:
    for stage, label in _PIPELINE_STAGES:
        state = statuses.get(stage, "pending")
        symbol = {"completed": "✓", "running": "●", "failed": "×", "pending": "○"}.get(state, "○")
        st.markdown(
            f'<div class="soc-stage"><span class="soc-stage-marker marker-{state}">{symbol}</span>'
            f'<span class="soc-stage-label">{html.escape(label)}</span>'
            f'<span class="soc-stage-state state-{state}">{html.escape(state)}</span></div>',
            unsafe_allow_html=True,
        )


def _risk_score(finding) -> float | None:
    if not isinstance(finding, dict):
        return None
    score = finding.get("risk_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None
    try:
        return float(score) if math.isfinite(score) else None
    except (OverflowError, ValueError):
        return None


def _render_severity_chart(findings: list[dict]) -> None:
    colors = {
        "CRITICAL": "#ff5265", "HIGH": "#ff9a45", "MEDIUM": "#f4d35e",
        "LOW": "#45d483", "UNKNOWN": "#8b98a7",
    }
    counts = {severity: 0 for severity in colors}
    for finding in findings:
        counts[_normal_severity(finding)] += 1
    peak = max(counts.values(), default=0) or 1
    for severity, color in colors.items():
        count = counts[severity]
        width = round(100 * count / peak) if count else 0
        st.markdown(
            f'<div class="soc-bar-row"><span>{severity}</span><div class="soc-bar-track">'
            f'<div class="soc-bar-fill" style="width:{width}%;background:{color}"></div></div>'
            f'<b>{count}</b></div>', unsafe_allow_html=True,
        )


def _render_queue(findings: list[dict], vulnerability_records: list[dict], reachability_records: list[dict], scan_completed: bool) -> None:
    st.markdown('<div class="soc-section-kicker">02 / Investigation</div>', unsafe_allow_html=True)
    st.title("Vulnerability Investigation")
    st.subheader("Priority queue")
    st.caption("Risk score is a deterministic triage heuristic. Filtered rows affect the queue and details; the report retains every finding.")
    st.caption(_reachability_limitations())
    severities = sorted({_normal_severity(item) for item in findings})
    finding_priorities = sorted({_field_text(item, "priority").upper() for item in findings})
    controls = st.columns([1.25, 1, 1, 1])
    sort_option = controls[0].selectbox("Sort queue", SORT_OPTIONS, index=0, key="soc-sort")
    selected_severities = controls[1].multiselect("Severity", severities, default=severities, key="soc-severity")
    selected_priorities = controls[2].multiselect("Priority", finding_priorities, default=finding_priorities, key="soc-priority")
    selected_reach = controls[3].selectbox("Reachability", ["All", "USED", "NOT_FOUND", "UNKNOWN"], key="soc-reachability")
    search_col, reset_col = st.columns([3, 1])
    search = search_col.text_input("Search findings", placeholder="Search package, CVE / OSV ID, version or recommendation", key="soc-search")
    reset_col.button("Reset filters", key="soc-reset-filters", on_click=_reset_queue_filters, help="Restore the full finding set.", use_container_width=True)
    sorted_findings = _prepare_queue(
        findings, set(selected_severities), set(selected_priorities), selected_reach, sort_option, search
    )

    if not scan_completed:
        st.info("Run a project scan to populate the investigation queue.")
        return
    if not findings:
        st.success("No vulnerability findings were returned by the analysis agents for this scan.")
        return
    if not sorted_findings:
        st.info("No findings match the selected filters.")
        return
    st.caption(f"Showing {len(sorted_findings)} of {len(findings)} findings · sorted by {sort_option}.")

    columns = ("package", "ecosystem", "vulnerability_id", "installed_version", "severity", "risk_score", "reachability", "priority")
    labels = ("PACKAGE", "ECOSYSTEM", "CVE / OSV ID", "INSTALLED", "SEVERITY", "RISK", "REACHABILITY", "PRIORITY")
    body = []
    for finding in sorted_findings:
        cells = []
        for field in columns:
            if field == "severity":
                severity = _normal_severity(finding)
                value = f'<span class="tag tag-{severity}">{severity}</span>'
            elif field == "risk_score":
                score = _risk_score(finding)
                value = f'<span class="risk-number">{score:.0f}</span>' if score is not None else "—"
            else:
                value = html.escape(_field_text(finding, field, "—"))
            cells.append(f"<td>{value}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    header = "".join(f"<th>{label}</th>" for label in labels)
    st.markdown(
        '<div class="soc-scroll"><table class="soc-queue"><thead><tr>' + header +
        "</tr></thead><tbody>" + "".join(body) + "</tbody></table></div>",
        unsafe_allow_html=True,
    )

    st.subheader("Finding details")
    vuln_by_key = {
        (*_finding_identity(record), _field_text(record, "vulnerability_id", "").casefold()): record
        for record in vulnerability_records if isinstance(record, dict)
    }
    reach_by_package = {}
    for record in reachability_records:
        if isinstance(record, dict):
            reach_by_package.setdefault(_finding_identity(record), []).append(record)

    for finding in sorted_findings:
        package = _field_text(finding, "package", "Unknown package")
        vuln_id = _field_text(finding, "vulnerability_id", "Unknown ID")
        severity = _normal_severity(finding)
        score = _risk_score(finding)
        score_label = f"{score:.0f}" if score is not None else "—"
        with st.expander(f"{severity}  ·  {package}  ·  {vuln_id}  ·  Risk {score_label}", expanded=False):
            identity = _finding_identity(finding)
            vulnerability = vuln_by_key.get((*identity, vuln_id.casefold()), {})
            left, right = st.columns(2)
            left.markdown("**Vulnerability summary**")
            left.write(_field_text(vulnerability, "summary", "Summary was not included in the OSV result."))
            left.markdown("**Risk explanation**")
            left.write(_field_text(finding, "risk_explanation", "Risk explanation unavailable."))
            left.markdown("**Risk factors**")
            factors = finding.get("risk_factors", []) if isinstance(finding, dict) else []
            if isinstance(factors, list) and factors:
                for factor in factors:
                    left.markdown(f"- {factor}")
            else:
                st.write("No risk factor details were provided.")
            right.markdown("**Versions and remediation**")
            right.write(f"Installed: {_field_text(finding, 'installed_version', 'Not provided')}")
            right.write(f"OSV fixed version: {_field_text(finding, 'recommended_version', 'Not provided')}")
            right.write(_field_text(finding, "recommendation", "No remediation instruction was provided."))
            right.markdown("**Static Import Evidence**")
            reachability_status = _field_text(finding, "reachability").upper()
            right.caption(_reachability_explanation(reachability_status))
            records = reach_by_package.get(identity, [])
            evidence = []
            for record in records:
                items = record.get("evidence")
                if isinstance(items, list):
                    evidence.extend(item for item in items if isinstance(item, str) and item not in evidence)
            if evidence:
                for item in evidence:
                    right.code(item, language=None)
            else:
                right.write("No matching static import evidence was collected.")
            references = vulnerability.get("references", []) if isinstance(vulnerability, dict) else []
            if isinstance(references, list) and references:
                right.markdown("**OSV references**")
                for reference in references:
                    if isinstance(reference, str) and reference.startswith(("https://", "http://")):
                        right.write(reference)


def _render_metrics(findings: list[dict], dependencies: list, scan_completed: bool) -> None:
    vulnerable_packages = len({
        _field_text(item, "package", "").casefold()
        for item in findings if isinstance(item, dict) and _field_text(item, "package", "")
    })
    dependency_count = len({
        (_field_text(item, "ecosystem", "UNKNOWN").casefold(), _field_text(item, "name", "").casefold())
        for item in dependencies if isinstance(item, dict) and _field_text(item, "name", "")
    }) if isinstance(dependencies, list) else 0
    cards = []
    for label, value, color in (
        ("TOTAL VULNERABILITIES", len(findings) if scan_completed else "—", "#48d8e8"),
        ("AFFECTED PACKAGES", vulnerable_packages if scan_completed else "—", "#ff9a45"),
        ("DEPENDENCIES ANALYZED", dependency_count if scan_completed else "—", "#45d483"),
    ):
        cards.append(
            f'<div class="soc-card" style="--accent:{color}"><div class="soc-card-label">{label}</div>'
            f'<div class="soc-card-value">{value}</div></div>'
        )
    st.markdown('<div class="soc-card-grid">' + "".join(cards) + "</div>", unsafe_allow_html=True)


def _render_overview(
    findings: list[dict], dependencies: list, statuses: dict[str, str], scan_completed: bool,
    live_pipeline_displayed: bool = False,
) -> None:
    st.markdown('<div class="soc-section-kicker">01 / Overview</div>', unsafe_allow_html=True)
    st.title("Security Overview")
    st.caption("Current scan status, project exposure summary, and the actual analysis pipeline state.")
    _render_metrics(findings, dependencies, scan_completed)
    if live_pipeline_displayed:
        with st.container(border=True):
            st.subheader("Severity overview · OSV")
            if scan_completed:
                _render_severity_chart(findings)
            else:
                st.info("Severity distribution appears after a completed scan.")
    else:
        left, right = st.columns([1.05, 1])
        with left, st.container(border=True):
            st.subheader("Scan pipeline")
            _render_pipeline(statuses)
        with right, st.container(border=True):
            st.subheader("Severity overview · OSV")
            if scan_completed:
                _render_severity_chart(findings)
            else:
                st.info("Severity distribution appears after a completed scan.")


def _render_resolution_summary(dependencies, coverage, detailed=False) -> None:
    summary = resolution_summary(dependencies, coverage)
    with st.container(border=True):
        st.subheader("Dependency resolution coverage")
        columns = st.columns(3)
        columns[0].metric("Detected records", summary["total"])
        for column, key, label in ((columns[1], "version_coverage", "Version resolution"),
                                   (columns[2], "osv_coverage", "Successful OSV coverage")):
            value = summary[key]
            column.metric(label, f"{value:.1f}%" if value is not None else "N/A")
        st.caption("Version resolution counts exact pins and lockfile versions. OSV coverage counts successful queries. Neither verifies production installation.")
        if detailed:
            labels = {"EXACT_PINNED": "Exact declared pin", "LOCKFILE_RESOLVED": "Recorded in lockfile",
                      "RANGE_DECLARED": "Range without a resolved version", "UNRESOLVED": "Missing, unsupported or conflicting evidence"}
            for status in RESOLUTION_STATUSES:
                count = summary["counts"][status]
                st.markdown(f"**{labels[status]}** · {count}")
                st.progress(count / summary["total"] if summary["total"] else 0.0)


def _render_inventory(dependencies: list[dict], scan_completed: bool, coverage=None) -> None:
    with st.expander("Dependency inventory", expanded=False):
        if not scan_completed:
            st.info("Dependency inventory will appear after scanning a project.")
            return
        if not dependencies:
            st.info("No dependencies were returned by the supported manifest scanners for this project.")
            return
        st.caption(f"{len(dependencies)} dependency records extracted from supported manifest and lock files.")
        rows = inventory_rows(dependencies, coverage)
        ecosystems = sorted({row["ecosystem"] for row in rows if row["ecosystem"]})
        columns = st.columns(3)
        selected_ecosystems = columns[0].multiselect("Inventory ecosystem", ecosystems, key="inventory-ecosystems")
        selected_statuses = columns[1].multiselect("Resolution status", [*RESOLUTION_STATUSES, "UNKNOWN"], key="inventory-statuses")
        search = columns[2].text_input("Search package name", key="inventory-search")
        rows = filter_inventory(rows, selected_ecosystems, selected_statuses, search)
        if not rows:
            st.info("No dependency records match these inventory filters.")
            return
        st.dataframe(rows, hide_index=True, use_container_width=True, height=min(440, 45 + 35 * len(rows)))


def _render_analytics(findings: list, vulnerabilities: list, scan_completed: bool) -> None:
    """Render dedicated scan analytics from unfiltered scan outputs."""
    st.markdown('<div class="soc-section-kicker">03 / Intelligence & analytics</div>', unsafe_allow_html=True)
    st.title("Security Intelligence & Analytics")
    st.caption("Scan-wide patterns and prioritisation signals. Analytics always use the full scan, independent of investigation filters.")
    if not scan_completed:
        st.info("Security analytics will appear after a completed scan.")
        return
    analytics = _security_analytics(findings, vulnerabilities)
    if not analytics["total_findings"]:
        st.info("The completed scan returned no vulnerability findings to analyse.")
        for observation in analytics["observations"]:
            st.markdown(f"- {observation}")
        return

    scores = st.columns(3)
    for column, label, value in (
        (scores[0], "Average risk score", analytics["average_risk_score"]),
        (scores[1], "Maximum risk score", analytics["maximum_risk_score"]),
        (scores[2], "Minimum risk score", analytics["minimum_risk_score"]),
    ):
        column.metric(label, f"{value:.1f}" if value is not None else "—")

    st.caption(
        "OSV severity describes the advisory’s reported impact level. VulnTriage risk scores and risk levels are separate triage outputs "
        "that also consider reachability, fixed-version availability, and evidence confidence. A risk level is not an exploitability verdict."
    )

    left, right = st.columns([1.1, 1])
    with left, st.container(border=True):
        st.subheader("Risk score distribution · risk-level bands")
        _render_distribution(analytics["risk_level_distribution"], ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"))
        st.caption("The risk-level counts summarize the score bands once; see the mean, minimum, and maximum scores above.")
    with right, st.container(border=True):
        st.subheader("Reachability breakdown")
        st.dataframe([{"Reachability": key, "Findings": value} for key, value in analytics["reachability_breakdown"].items()], hide_index=True, use_container_width=True)
        st.subheader("Ecosystem distribution")
        if analytics["ecosystem_distribution"]:
            st.dataframe([{"Ecosystem": key, "Vulnerability records": value} for key, value in analytics["ecosystem_distribution"].items()], hide_index=True, use_container_width=True)
        else:
            st.caption("No ecosystem labels were returned by OSV for this scan.")
        st.metric("Vulnerabilities with OSV fixed versions", analytics["findings_with_fixed_versions"])

    tables = st.columns(2)
    with tables[0]:
        st.subheader("Top 5 Most Vulnerable Dependencies")
        if analytics["package_ranking"]:
            st.dataframe([
                {
                    "Package": row["package"],
                    "Ecosystem": row["ecosystem"],
                    "Vulnerability count": row["vulnerability_count"],
                    "Highest risk score": f"{row['highest_risk_score']:g}" if row["highest_risk_score"] is not None else "Unknown",
                    "Highest severity": row["highest_severity"],
                    "Remediation priority": row["remediation_priority"],
                }
                for row in analytics["package_ranking"]
            ], hide_index=True, use_container_width=True)
        else:
            st.caption("No package names were available to rank.")

    with tables[1]:
        st.subheader("Highest-priority remediation targets")
        st.dataframe([
            {
                "Package": _field_text(row, "package", ""),
                "Ecosystem": _field_text(row, "ecosystem", "UNKNOWN"),
                "Vulnerability ID": _field_text(row, "vulnerability_id", "Unknown"),
                "Risk score": _risk_score(row),
                "Severity": _normal_severity(row),
                "Priority": _field_text(row, "priority"),
            }
            for row in analytics["highest_priority_targets"]
        ], hide_index=True, use_container_width=True)

    st.subheader("Security observations")
    for observation in analytics["observations"]:
        st.markdown(f"- {observation}")
    st.caption("Ecosystem and fixed-version analytics are counted from OSV vulnerability records. Import detection does not prove exploitability; NOT_FOUND does not establish safety.")


def _analysis_records(value) -> list[dict]:
    """Return well-formed optional-agent rows without trusting cached data."""
    if not isinstance(value, (list, tuple)):
        return []
    return [record for record in value if isinstance(record, dict)]


def _analysis_text(value, default: str = "Not provided") -> str:
    return value.strip() if isinstance(value, str) and value.strip() else default


def _compatibility_candidate_versions(assessment: dict) -> list[str]:
    """Expose only exact candidate strings from a reviewable assessment."""
    if str(assessment.get("assessment_status", "")).strip().upper() != "REVIEW_REQUIRED":
        return []
    candidates = assessment.get("candidate_fixed_versions")
    if not isinstance(candidates, (list, tuple)):
        return []
    return list(dict.fromkeys(
        value.strip() for value in candidates
        if isinstance(value, str) and value.strip()
    ))


def _compatibility_identity(package: str, ecosystem: str) -> tuple[str, str]:
    """Normalize supported identities while retaining unknown ecosystems distinctly."""
    raw_ecosystem = ecosystem.strip() if isinstance(ecosystem, str) else ""
    canonical = {"pypi": "PyPI", "npm": "npm", "maven": "Maven"}.get(
        raw_ecosystem.casefold(), raw_ecosystem,
    )
    normalized_package = package.strip() if isinstance(package, str) else ""
    if canonical == "PyPI":
        normalized_package = re.sub(r"[-_.]+", "-", normalized_package).casefold()
    elif canonical != "Maven":
        normalized_package = normalized_package.casefold()
    return canonical, normalized_package


def _compatibility_run_key(package: str, ecosystem: str, selected_version: str) -> str:
    identity = _compatibility_identity(package, ecosystem)
    encoded = "\0".join((*identity, selected_version))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _compatibility_widget_key(package: str, ecosystem: str, control: str) -> str:
    identity_key = _compatibility_run_key(package, ecosystem, control)
    scan_identity = st.session_state.get("vulntriage_upload", "")
    encoded = f"{scan_identity}\0{identity_key}"
    return f"compatibility-{control}-{hashlib.sha256(encoded.encode('utf-8')).hexdigest()[:20]}"


def _selected_compatibility_test_input(
    data: dict, package: str, ecosystem: str, selected_version: str,
) -> dict:
    """Build the agent's existing explicit-change input after validating provenance."""
    identity = _compatibility_identity(package, ecosystem)
    assessments = [
        record for record in _analysis_records(data.get("compatibility_assessments"))
        if _compatibility_identity(record.get("package"), record.get("ecosystem")) == identity
    ]
    if len(assessments) != 1:
        raise ValueError("A unique compatibility assessment is required for this package and ecosystem.")
    assessment = assessments[0]
    candidates = _compatibility_candidate_versions(assessment)
    if selected_version not in candidates:
        raise ValueError("Select a fixed-version candidate from the matching OSV compatibility assessment.")
    installed_version = assessment.get("installed_version")
    if not isinstance(installed_version, str) or not installed_version.strip():
        raise ValueError("The installed version is missing; this change cannot be tested safely.")

    dependencies = []
    for dependency in _analysis_records(data.get("dependencies")):
        dependency_record = {
            "package": dependency.get("name"),
            "ecosystem": dependency.get("ecosystem"),
        }
        if _compatibility_identity(dependency_record.get("package"), dependency_record.get("ecosystem")) == identity:
            dependencies.append(dependency)
    matching_versions = [
        record for record in dependencies
        if record.get("version") == installed_version
    ]
    manifests = list(dict.fromkeys(
        record.get("source_file") for record in matching_versions
        if isinstance(record.get("source_file"), str) and record.get("source_file").strip()
    ))
    manifest_file = manifests[0] if len(manifests) == 1 else ""

    source_file = ""
    line_number = 0
    reference = ""
    for record in _analysis_records(data.get("code_suggestions")):
        if _compatibility_identity(record.get("package"), record.get("ecosystem")) != identity:
            continue
        line = record.get("line_number")
        if isinstance(record.get("source_file"), str) and isinstance(line, int) and not isinstance(line, bool) and line > 0:
            source_file, line_number = record["source_file"], line
            reference = _analysis_text(record.get("detected_reference"), "")
            break
    if not source_file:
        for impact in _analysis_records(data.get("api_impact_results")):
            if _compatibility_identity(impact.get("package"), impact.get("ecosystem")) != identity:
                continue
            for usage in _analysis_records(impact.get("usages")):
                line = usage.get("line_number")
                if isinstance(usage.get("source_file"), str) and isinstance(line, int) and not isinstance(line, bool) and line > 0:
                    source_file, line_number = usage["source_file"], line
                    reference = _analysis_text(usage.get("reference"), "")
                    break
            if source_file:
                break

    return {
        "package": package,
        "ecosystem": identity[0],
        "source_file": source_file,
        "line_number": line_number,
        "detected_reference": reference,
        "review_status": "REVIEW_REQUIRED",
        "proposed_dependency_change": {
            "package": package,
            "ecosystem": identity[0],
            "from_version": installed_version.strip(),
            "to_version": selected_version,
            "manifest_file": manifest_file,
        },
    }


def _compatibility_run_for_selection(data: dict, package: str, ecosystem: str, selected_version: str):
    runs = data.get("compatibility_check_runs")
    if not isinstance(runs, dict):
        return None
    run = runs.get(_compatibility_run_key(package, ecosystem, selected_version))
    if not isinstance(run, dict):
        return None
    if (
        _compatibility_identity(run.get("package"), run.get("ecosystem")) != _compatibility_identity(package, ecosystem)
        or run.get("selected_version") != selected_version
        or not isinstance(run.get("result"), dict)
    ):
        return None
    return run


def _run_selected_compatibility_check(data: dict, uploaded, package: str, ecosystem: str, selected_version: str):
    """Re-extract the matching ZIP and run the existing isolated checker."""
    suggestion = _selected_compatibility_test_input(data, package, ecosystem, selected_version)
    expected_identity = st.session_state.get("vulntriage_upload")
    if uploaded is None or not expected_identity or _upload_identity(uploaded) != expected_identity:
        raise ValueError("The ZIP for this scan is unavailable or no longer matches the completed scan.")

    try:
        with tempfile.TemporaryDirectory(prefix="vulntriage-selected-check-") as temporary_dir:
            project_root = _extract_scan_archive(uploaded, Path(temporary_dir))
            try:
                results = run_compatibility_tests(
                    str(project_root),
                    _analysis_records(data.get("compatibility_assessments")),
                    [suggestion],
                )
            except Exception as error:
                results = [{
                    "package": package,
                    "ecosystem": ecosystem,
                    "status": "FAILED",
                    "test_command": None,
                    "tested_dependency_changes": [],
                    "stdout": "",
                    "stderr": "",
                    "exit_code": None,
                    "reason": f"The compatibility test agent failed ({error.__class__.__name__}).",
                    "limitations": "No reliable compatibility conclusion was produced.",
                }]
    except (OSError, ArchiveValidationError, zipfile.BadZipFile) as error:
        results = [{
            "package": package,
            "ecosystem": ecosystem,
            "status": "NOT_RUN",
            "test_command": None,
            "tested_dependency_changes": [],
            "stdout": "",
            "stderr": "",
            "exit_code": None,
            "reason": f"The project ZIP could not be safely prepared for checking ({error.__class__.__name__}).",
            "limitations": "No compatibility check was performed.",
        }]
    result = results[0] if results else {
        "package": package, "ecosystem": ecosystem, "status": "NOT_RUN", "test_command": None,
        "tested_dependency_changes": [], "stdout": "", "stderr": "", "exit_code": None,
        "reason": "The compatibility test agent returned no result.",
        "limitations": "No compatibility check was performed.",
    }
    run = {
        "package": package,
        "ecosystem": _compatibility_identity(package, ecosystem)[0],
        "selected_version": selected_version,
        "result": result,
    }
    updated_data = dict(data)
    runs = data.get("compatibility_check_runs")
    updated_runs = dict(runs) if isinstance(runs, dict) else {}
    updated_runs[_compatibility_run_key(package, ecosystem, selected_version)] = run
    updated_data["compatibility_check_runs"] = updated_runs
    return updated_data


def _record_review_decision(scan_data: dict, proposal_id: str, decision: str, reviewer: str, comment: str):
    """Return a copied scan-data mapping with a validated decision persisted."""
    proposals = scan_data.get("review_proposals", [])
    updated_proposals = submit_review_decision(proposals, proposal_id, decision, reviewer, comment)
    updated_data = dict(scan_data)
    updated_data["review_proposals"] = updated_proposals
    return updated_data


def _render_optional_stage_status(data: dict, stage: str, label: str) -> None:
    statuses = data.get("analysis_status")
    stage_status = statuses.get(stage) if isinstance(statuses, dict) else None
    if not isinstance(stage_status, dict):
        st.info(f"{label} results are unavailable for this scan (for example, it may be an older saved session).")
    elif stage_status.get("status") == "failed":
        st.warning(f"{label} did not complete: {_analysis_text(stage_status.get('error'), 'No error detail was recorded.')}")


def _render_remediation_compatibility(data: dict | None) -> None:
    """Show optional upgrade-analysis and human-review records from this scan."""
    st.markdown('<div class="soc-section-kicker">04 / Remediation review</div>', unsafe_allow_html=True)
    st.title("Remediation & Compatibility")
    st.caption(
        "These are review signals, not compatibility guarantees. Static API references identify potential impact; "
        "syntax checks do not prove runtime compatibility or security. Human decisions are kept in this Streamlit session only."
    )
    if not isinstance(data, dict) or not data:
        st.info("Compatibility and remediation review results appear after a scan completes.")
        return

    st.subheader("Compatibility assessments")
    _render_optional_stage_status(data, "compatibility", "Compatibility analysis")
    assessments = _analysis_records(data.get("compatibility_assessments"))
    if not assessments:
        st.caption("No compatibility assessments were returned.")
    for index, record in enumerate(assessments):
        package = _analysis_text(record.get("package"), "Unknown package")
        ecosystem = _analysis_text(record.get("ecosystem"), "Unknown ecosystem")
        with st.expander(f"{index + 1}. {package} · {ecosystem} · {_analysis_text(record.get('assessment_status'), 'NOT_ASSESSED')}", expanded=False):
            st.write(f"Installed version: {_analysis_text(record.get('installed_version'), 'Unknown')}")
            candidates = record.get("candidate_fixed_versions")
            if isinstance(candidates, (list, tuple)) and candidates:
                st.write("OSV fixed-version candidates: " + ", ".join(str(value) for value in candidates))
            else:
                st.write("OSV fixed-version candidates: None supplied")
            evidence = record.get("evidence_used")
            if isinstance(evidence, (list, tuple)) and evidence:
                st.write("Evidence used:")
                for item in evidence:
                    st.markdown(f"- {item}")
            else:
                st.write("Evidence used: None recorded")
            st.write(_analysis_text(record.get("explanation")))
            candidates = _compatibility_candidate_versions(record)
            if candidates:
                selected_version = st.selectbox(
                    "Select an OSV fixed-version candidate to check",
                    options=candidates,
                    index=None,
                    placeholder="Choose a version; no version is selected automatically",
                    key=_compatibility_widget_key(package, ecosystem, "selector"),
                )
                run_check = st.button(
                    "Run isolated compatibility check",
                    key=_compatibility_widget_key(package, ecosystem, "action"),
                    disabled=selected_version is None,
                )
                if run_check and selected_version is not None:
                    try:
                        updated_data = _run_selected_compatibility_check(
                            data, st.session_state.get("soc_scan_archive") or st.session_state.get("soc_uploaded_project"),
                            package, ecosystem, selected_version,
                        )
                    except ValueError as error:
                        st.error(str(error))
                    except Exception as error:
                        st.error(f"Compatibility check could not be completed ({error.__class__.__name__}).")
                    else:
                        st.session_state["soc_scan_data"] = updated_data
                        data = updated_data
                        st.success(f"Compatibility check finished for {package} at proposed version {selected_version}.")
                if selected_version:
                    st.write(f"Selected proposed version: {selected_version}")
                    selected_run = _compatibility_run_for_selection(data, package, ecosystem, selected_version)
                    if selected_run is None:
                        st.caption("No check result exists for this selected version yet. Choosing a version does not apply it.")
                    else:
                        check = selected_run["result"]
                        st.write(f"Check result for {selected_version}: {_analysis_text(check.get('status'), 'NOT_RUN')}")
                        changes = _analysis_records(check.get("tested_dependency_changes"))
                        if changes:
                            for change in changes:
                                st.write(
                                    f"Tested change: {_analysis_text(change.get('package'), package)} "
                                    f"({_analysis_text(change.get('ecosystem'), ecosystem)}) "
                                    f"{_analysis_text(change.get('from_version'), 'unknown')} → "
                                    f"{_analysis_text(change.get('to_version'), 'unknown')}"
                                )
                        else:
                            st.write(f"Tested dependency change: {package} → {selected_version} (not applied; check was not run)")
                        command = check.get("test_command")
                        st.write("Command/check: " + (
                            " ".join(str(part) for part in command)
                            if isinstance(command, (list, tuple)) else _analysis_text(command, "Not run")
                        ))
                        st.write(_analysis_text(check.get("reason")))
                        for output_key in ("stdout", "stderr"):
                            output = check.get(output_key)
                            if isinstance(output, str) and output.strip():
                                st.write(f"{output_key.upper()} summary:")
                                st.code(output[:4000], language=None)
                        st.caption(_analysis_text(check.get("limitations"), "A static check cannot establish runtime compatibility or security."))
            else:
                st.caption("No selectable fixed-version candidates are available for this assessment.")

    st.subheader("API usage impact")
    _render_optional_stage_status(data, "api_impact", "API impact analysis")
    impacts = _analysis_records(data.get("api_impact_results"))
    if not impacts:
        st.caption("No API impact records were returned.")
    for index, record in enumerate(impacts):
        package = _analysis_text(record.get("package"), "Unknown package")
        ecosystem = _analysis_text(record.get("ecosystem"), "Unknown ecosystem")
        status = _analysis_text(record.get("status"), "NOT_ASSESSED")
        with st.expander(f"{index + 1}. {package} · {ecosystem} · {status}", expanded=False):
            usages = _analysis_records(record.get("usages"))
            if usages:
                for usage in usages:
                    location = _analysis_text(usage.get("source_file"), "Unknown source")
                    line = usage.get("line_number")
                    if isinstance(line, int) and not isinstance(line, bool) and line > 0:
                        location += f":{line}"
                    st.write(f"{location} · {_analysis_text(usage.get('kind'), 'reference')}")
                    st.code(_analysis_text(usage.get("statement") or usage.get("reference")), language=None)
            else:
                st.write("No identifiable source import or API reference was returned.")
            evidence = record.get("evidence")
            if isinstance(evidence, (list, tuple)):
                for item in evidence:
                    st.markdown(f"- {item}")
            st.write(_analysis_text(record.get("explanation")))
            st.caption("Potential impact is unverified; source references do not establish that an upgrade breaks or preserves behavior.")

    st.subheader("Code modification suggestions")
    _render_optional_stage_status(data, "code_suggestions", "Code suggestion analysis")
    suggestions = _analysis_records(data.get("code_suggestions"))
    if not suggestions:
        st.caption("No source-specific code suggestions were returned.")
    for index, record in enumerate(suggestions):
        package = _analysis_text(record.get("package"), "Unknown package")
        ecosystem = _analysis_text(record.get("ecosystem"), "Unknown ecosystem")
        location = _analysis_text(record.get("source_file"), "Unknown source")
        line = record.get("line_number")
        if isinstance(line, int) and not isinstance(line, bool) and line > 0:
            location += f":{line}"
        with st.expander(f"{index + 1}. {package} · {ecosystem} · {location}", expanded=False):
            st.write(f"Detected reference: {_analysis_text(record.get('detected_reference'))}")
            current = record.get("current_code_snippet")
            if isinstance(current, str) and current.strip():
                st.write("Current code evidence:")
                st.code(current, language=None)
            reliable_snippet = (
                isinstance(record.get("proposed_code_snippet"), str)
                and bool(record["proposed_code_snippet"].strip())
                and str(record.get("guidance_type", "")).upper() == "EVIDENCE_BACKED"
                and bool(record.get("proposed_code_evidence"))
            )
            if reliable_snippet:
                st.write("Evidence-backed proposed snippet:")
                st.code(record["proposed_code_snippet"], language=None)
            else:
                st.info("No safe evidence-backed replacement snippet is available. Any guidance is illustrative and requires maintainer documentation and developer review.")
            st.write(_analysis_text(record.get("guidance") or record.get("explanation")))
            st.write(f"Confidence: {_analysis_text(record.get('confidence'), 'LOW')} · Review status: {_analysis_text(record.get('review_status'), 'NO_SAFE_SUGGESTION')}")

    st.subheader("Initial compatibility checks")
    _render_optional_stage_status(data, "compatibility_tests", "Compatibility checks")
    test_results = _analysis_records(data.get("compatibility_test_results"))
    if not test_results:
        st.caption("No compatibility check records were returned.")
    for index, record in enumerate(test_results):
        package = _analysis_text(record.get("package"), "No package change")
        ecosystem = _analysis_text(record.get("ecosystem"), "Unknown ecosystem")
        status = _analysis_text(record.get("status"), "NOT_RUN")
        with st.expander(f"{index + 1}. {package} · {ecosystem} · {status}", expanded=False):
            changes = _analysis_records(record.get("tested_dependency_changes"))
            if changes:
                for change in changes:
                    st.write(
                        f"Tested change: {_analysis_text(change.get('package'), package)} "
                        f"({_analysis_text(change.get('ecosystem'), ecosystem)}) "
                        f"{_analysis_text(change.get('from_version'), 'unknown')} → "
                        f"{_analysis_text(change.get('to_version'), 'unknown')}"
                    )
            else:
                st.write("Tested dependency change: None")
            command = record.get("test_command")
            st.write("Command: " + (" ".join(str(part) for part in command) if isinstance(command, (list, tuple)) else _analysis_text(command, "Not run")))
            st.write(_analysis_text(record.get("reason")))
            for output_key in ("stdout", "stderr"):
                output = record.get(output_key)
                if isinstance(output, str) and output.strip():
                    st.write(f"{output_key.upper()} summary:")
                    st.code(output[:4000], language=None)
            limitations = record.get("limitations")
            if isinstance(limitations, (list, tuple)):
                for limitation in limitations:
                    st.caption(str(limitation))
            st.caption("A PASSED static syntax check is not proof of API compatibility, runtime behavior, or security.")

    st.subheader("Developer approval")
    _render_optional_stage_status(data, "approvals", "Review proposal preparation")
    proposals = _analysis_records(data.get("review_proposals"))
    if not proposals:
        st.caption("No review proposals were returned.")
    else:
        st.caption("Review decisions are stored in this Streamlit session and are not durable audit records.")
    for index, proposal in enumerate(proposals):
        proposal_id = _analysis_text(proposal.get("proposal_id"), f"missing-id-{index}")
        package = _analysis_text(proposal.get("package"), "Unknown package")
        ecosystem = _analysis_text(proposal.get("ecosystem"), "Unknown ecosystem")
        review_status = _analysis_text(proposal.get("review_status") or proposal.get("decision"), "PENDING").upper()
        with st.expander(f"{index + 1}. {package} · {ecosystem} · {review_status}", expanded=False):
            st.write(f"Proposal ID: {proposal_id}")
            st.write(f"Installed version: {_analysis_text(proposal.get('installed_version'), 'Unknown')}")
            st.write(f"Proposed version: {_analysis_text(proposal.get('proposed_version'), 'None selected')}")
            proposal_candidates = proposal.get("candidate_fixed_versions")
            st.write("OSV fixed-version candidates: " + (
                ", ".join(str(value) for value in proposal_candidates)
                if isinstance(proposal_candidates, (list, tuple)) and proposal_candidates else "None supplied"
            ))
            st.write(f"Confidence: {_analysis_text(proposal.get('confidence'), 'LOW')} · Manifest: {_analysis_text(proposal.get('manifest_file'), 'Not selected')}")
            st.write(f"Compatibility test: {_analysis_text(proposal.get('compatibility_test_status'), 'NOT_RUN')} · {_analysis_text(proposal.get('compatibility_test_summary'))}")
            st.write(_analysis_text(proposal.get("explanation")))
            source_evidence = _analysis_records(proposal.get("source_evidence"))
            for evidence in source_evidence:
                source_location = _analysis_text(evidence.get("source_file"), "Unknown source")
                line = evidence.get("line_number")
                if isinstance(line, int) and not isinstance(line, bool) and line > 0:
                    source_location += f":{line}"
                st.write(f"Evidence: {source_location} · {_analysis_text(evidence.get('reference'))}")
            snippet = proposal.get("proposed_code_snippet")
            if isinstance(snippet, str) and snippet.strip():
                st.write("Evidence-backed proposed code:")
                st.code(snippet, language=None)
            st.write(f"Reviewer: {_analysis_text(proposal.get('reviewer_identity'), 'Not reviewed')} · Decision time: {_analysis_text(proposal.get('decision_timestamp'), 'Not decided')}")
            if proposal.get("review_comment"):
                st.write(f"Review comment: {proposal['review_comment']}")
            if review_status == "PENDING":
                reviewer = st.text_input("Reviewer identity (required)", key=f"reviewer-{proposal_id}")
                comment = st.text_input("Review comment (optional)", key=f"review-comment-{proposal_id}")
                approve_col, reject_col = st.columns(2)
                with approve_col:
                    approve = st.button("Approve proposal", key=f"approve-{proposal_id}", type="primary")
                with reject_col:
                    reject = st.button("Reject proposal", key=f"reject-{proposal_id}")
                selected_decision = "APPROVED" if approve else "REJECTED" if reject else None
                if selected_decision:
                    try:
                        updated_data = _record_review_decision(data, proposal_id, selected_decision, reviewer, comment)
                    except (KeyError, ValueError) as error:
                        st.error(str(error))
                    else:
                        st.session_state["soc_scan_data"] = updated_data
                        st.rerun()
            else:
                st.caption("This proposal has a final decision. The decision cannot be overwritten in this MVP.")


def _render_distribution(counts: dict[str, int], order: tuple[str, ...]) -> None:
    colors = {"CRITICAL": "#ff5265", "HIGH": "#ff9a45", "MEDIUM": "#f4d35e", "LOW": "#45d483", "UNKNOWN": "#8b98a7"}
    peak = max(counts.values(), default=0) or 1
    for label in order:
        count = counts.get(label, 0)
        width = round(100 * count / peak) if count else 0
        color = colors.get(label, "#54ddeb")
        st.markdown(
            f'<div class="soc-bar-row"><span>{html.escape(label)}</span><div class="soc-bar-track">'
            f'<div class="soc-bar-fill" style="width:{width}%;background:{color}"></div></div>'
            f'<b>{count}</b></div>', unsafe_allow_html=True,
        )


def _render_reports(findings: list[dict], scan_completed: bool, reachability_records: list | None = None) -> None:
    st.markdown('<div class="soc-section-kicker">04 / Reports</div>', unsafe_allow_html=True)
    st.title("Scan Reports")
    st.caption("Export the complete scan result as CSV. Queue filters and sorting do not affect the report.")
    if scan_completed:
        st.download_button(
            "⬇  Export complete CSV report",
            data=generate_csv_report(findings, reachability_records),
            file_name="vulntriage-report.csv",
            mime="text/csv",
            type="primary",
            use_container_width=False,
        )
    else:
        st.info("A complete CSV report will be available after a scan finishes.")


def _render_inventory_report(dependencies, coverage, scan_completed) -> None:
    st.subheader("Dependency inventory CSV")
    st.caption("Exports all detected records, including unresolved dependencies, independently of inventory filters.")
    if scan_completed and dependencies:
        st.download_button("Export dependency inventory CSV", generate_inventory_csv(dependencies, coverage),
                           file_name="vulntriage-dependency-inventory.csv", mime="text/csv")
    elif scan_completed:
        st.info("No dependency records are available to export.")
    else:
        st.info("The dependency inventory export becomes available after a scan.")


def _render_exposure(data, scan_completed):
    st.subheader("Potential Vulnerability Exposure")
    st.caption("Declared ranges do not establish installed versions or confirmed vulnerabilities.")
    if not scan_completed:
        st.info("Exposure assessments will appear after a scan.")
        return
    if data.get("exposure_error"):
        st.warning("Potential exposure analysis could not be completed.")
        return
    rows = data.get("potential_exposure", [])
    if not isinstance(rows, list):
        rows = []
    deps = data.get("dependencies", [])
    ranges = sum(isinstance(d, dict) and d.get("resolution_status") == "RANGE_DECLARED" for d in deps)
    rows = [r for r in rows if isinstance(r, dict)]
    identity = lambda r: (r.get("ecosystem"), r.get("package"), r.get("source_file"), r.get("declared_constraint"))
    assessed = {identity(r) for r in rows if r.get("retrieval_complete")}
    potential = {identity(r) for r in rows
                 if r.get("status") == "POTENTIAL_EXPOSURE"}
    uncertain = {identity(r) for r in rows if r.get("status") in ("INDETERMINATE", "NOT_ASSESSED", "QUERY_FAILED")}
    cols = st.columns(4)
    for col, label, count in zip(cols, ("Declared ranges", "Retrieval completed", "Potential exposure",
                                         "Indeterminate / unavailable"),
                                 (ranges, len(assessed), len(potential), len(uncertain))):
        col.metric(label, count)
    st.caption(f"Completed advisory retrieval for {100 * len(assessed) / ranges:.1f}% of declared ranges."
               if ranges else "No declared ranges to assess.")
    st.caption("Counts are per declared dependency. Potential exposure and indeterminate counts may overlap when advisories differ. "
               "Completed retrieval does not imply a conclusive assessment or complete security coverage.")
    st.caption(EXPOSURE_LIMITATIONS)
    if rows:
        st.dataframe(rows, hide_index=True, use_container_width=True)
    else:
        st.info("No potential exposure assessments are available for this scan.")


def _render_exposure_report(data, scan_completed):
    from reports.exposure_report import generate_exposure_csv
    st.subheader("Potential exposure CSV")
    if scan_completed and isinstance(data.get("potential_exposure"), list):
        st.download_button("Export potential exposure CSV", generate_exposure_csv(data["potential_exposure"]),
                           file_name="vulntriage-potential-exposure.csv", mime="text/csv")
    else:
        st.info("Potential exposure export becomes available after a scan.")


def _remember_uploaded_project() -> None:
    """Keep the selected ZIP available while the user visits other sections."""
    uploaded = st.session_state.get("soc-upload-widget")
    if uploaded is None:
        st.session_state.pop("soc_uploaded_project", None)
    else:
        st.session_state["soc_uploaded_project"] = uploaded


def _navigation_section(value: str) -> str:
    """Return a supported workspace key, falling back safely to Overview."""
    allowed = {key for key, _label in NAVIGATION_ITEMS}
    return value if value in allowed else "overview"


def _github_scan_archive(url: str, branch: str | None = None) -> ProjectArchive:
    """Fetch a pinned snapshot for the shared scan path; no UI controls here."""
    from services.github_repository import GitHubRepositoryService

    with GitHubRepositoryService() as service:
        return ProjectArchive.from_github_snapshot(service.fetch_snapshot(url, branch))


def _github_error_message(error: Exception) -> str:
    """Translate service errors into safe, actionable dashboard messages."""
    if not isinstance(error, GitHubRepositoryError):
        return "GitHub could not be reached or returned an unexpected response. Please retry."
    message = str(error)
    stage = {"branch_resolution": "Branch resolution", "archive_download": "Archive download"}.get(error.stage, "GitHub request")
    if error.kind == "primary_rate_limit":
        return f"{stage}: GitHub's primary API rate limit was reached. Try again after the limit resets."
    if error.kind == "secondary_rate_limit":
        return f"{stage}: GitHub reported a secondary rate limit. Wait before retrying."
    if error.kind == "http_429":
        return f"{stage}: GitHub returned HTTP 429 without confirming the primary limit. Wait before retrying."
    if error.kind == "forbidden":
        return f"{stage}: GitHub forbade the request or the resource is inaccessible."
    if error.kind == "network" and error.stage:
        return f"{stage}: The GitHub request timed out or failed. Check your connection and retry."
    if "empty" in message or "no branches" in message or "HTTP 409" in message:
        return "This repository is empty or has no available branches."
    if "rate limit" in message:
        return "GitHub's public API rate limit was reached. Try again later."
    if "not public or metadata" in message:
        return "Only public repositories with valid metadata are supported."
    if "unavailable" in message or "not public" in message:
        return "The repository or branch is unavailable. Check the name and ensure it is public."
    if "size" in message or "length" in message:
        return "The GitHub archive or response exceeds the allowed size or has an invalid size."
    if "time limit" in message or "contact GitHub" in message or "connection" in message:
        return "The GitHub request timed out or failed. Check your connection and retry."
    if "HTTPS GitHub" in message or "Invalid GitHub owner" in message:
        return "Enter a valid HTTPS GitHub repository URL, such as https://github.com/owner/repository."
    if "branch" in message:
        return "The selected branch is invalid or unavailable. Reload the repository."
    if "ZIP" in message or "redirect" in message:
        return "GitHub returned an invalid or unsafe archive. The scan was not started."
    return "GitHub could not provide a valid repository snapshot. Please retry."


def _remember_source_control(widget_key: str, stored_key: str) -> None:
    st.session_state[stored_key] = st.session_state.get(widget_key)
    if st.session_state.get("soc_scan_status") == "failed":
        st.session_state.pop("vulntriage_error", None)
        st.session_state["soc_scan_status"] = "ready"


def _github_url_changed() -> None:
    _remember_source_control("soc-github-url-widget", "soc_github_url")
    for key in ("soc_github_loaded", "soc_github_branch", "soc-github-branch-widget"):
        st.session_state.pop(key, None)
    if st.session_state.get("soc_scan_status") == "failed":
        st.session_state.pop("vulntriage_error", None)
        st.session_state["soc_scan_status"] = "ready"


def _load_github_repository(url: str):
    ref = parse_repository_url(url)
    with GitHubRepositoryService() as service:
        metadata = service.get_metadata(ref)
        branches = service.list_branches(ref)
    if not branches:
        raise GitHubRepositoryError("The repository is empty or has no branches.")
    # The default can disappear between the metadata and branch requests.
    if metadata.default_branch not in branches:
        raise GitHubRepositoryError("The default branch is unavailable. Reload the repository.")
    return metadata, branches


def _download_loaded_github(loaded: dict, url: str, branch: str, progress) -> ProjectArchive:
    if not isinstance(loaded, dict) or loaded.get("url") != url or branch not in loaded.get("branches", []):
        raise GitHubRepositoryError("Reload the repository and select an available branch.")
    metadata = loaded["metadata"]
    if parse_repository_url(url) != metadata.repository:
        raise GitHubRepositoryError("Reload the repository and select an available branch.")
    with GitHubRepositoryService() as service:
        progress.progress(5, text="Resolving the selected GitHub branch")
        sha = service.resolve_branch(metadata.repository, branch)
        progress.progress(10, text="Downloading the pinned GitHub archive")
        archive = service.download_archive(metadata.repository, sha)
    progress.progress(100, text="GitHub snapshot downloaded")
    return ProjectArchive.from_github_snapshot(RepositorySnapshot(metadata, branch, sha, archive))


def _render_github_source():
    """Render controls only. Network requests occur on explicit button clicks."""
    url = st.text_input(
        "GitHub repository URL", value=st.session_state.get("soc_github_url", "") or "",
        placeholder="https://github.com/owner/repository", key="soc-github-url-widget",
        on_change=_github_url_changed,
    )
    if st.button("Load Repository", disabled=not bool(url), key="soc-github-load"):
        for key in ("soc_github_loaded", "soc_github_branch", "soc-github-branch-widget"):
            st.session_state.pop(key, None)
        try:
            with st.spinner("Loading public repository metadata and branches…"):
                metadata, branches = _load_github_repository(url)
            st.session_state["soc_github_loaded"] = {"url": url, "metadata": metadata, "branches": branches}
            st.session_state["soc_github_branch"] = metadata.default_branch
        except Exception as error:
            st.error(_github_error_message(error))
    loaded = st.session_state.get("soc_github_loaded")
    if not isinstance(loaded, dict) or loaded.get("url") != url:
        st.button("▶  Start Security Scan", type="primary", disabled=True, key="soc-github-scan-disabled")
        return None, False
    metadata, branches = loaded["metadata"], loaded["branches"]
    st.caption(f"Repository · {metadata.repository.full_name} · Public")
    selected = st.session_state.get("soc_github_branch", metadata.default_branch)
    if selected not in branches:
        selected = metadata.default_branch
    branch = st.selectbox(
        "Branch", branches, index=branches.index(selected), key="soc-github-branch-widget",
        on_change=_remember_source_control, args=("soc-github-branch-widget", "soc_github_branch"),
    )
    clicked = st.button("▶  Start Security Scan", type="primary", key="soc-github-scan")
    return (loaded, url, branch), clicked


def _render_scan_provenance(provenance) -> None:
    if not provenance:
        return
    if provenance.source == "github":
        st.caption("Completed scan source · GitHub Repository")
        st.write(f"Repository: {provenance.name}")
        st.write(f"Repository URL: {provenance.repository_url}")
        st.text(f"Branch: {provenance.branch}")
        st.code(provenance.commit_sha, language=None)
    else:
        st.caption(f"Completed scan source · Upload ZIP · {provenance.name}")


def _selected_scan_identity(source: str, uploaded, state) -> str | None:
    if source == "Upload ZIP":
        return _upload_identity(uploaded)
    loaded = state.get("soc_github_loaded")
    branch = state.get("soc_github_branch")
    archive = state.get("soc_scan_archive")
    if (not isinstance(loaded, dict) or loaded.get("url") != state.get("soc_github_url")
            or branch not in loaded.get("branches", []) or not isinstance(archive, ProjectArchive)):
        return None
    p = archive.provenance
    if (loaded.get("scan_identity") != archive.scan_identity or p.source != "github"
            or p.repository_url != f"https://github.com/{loaded['metadata'].repository.full_name}"
            or p.branch != branch):
        return None
    return archive.scan_identity


def _clear_completed_scan() -> None:
    for key in ("vulntriage_findings", "vulntriage_upload", "soc_scan_data", "soc_scan_archive", "soc_patch_workflow",
                "soc_pipeline_statuses", "vulntriage_error"):
        st.session_state.pop(key, None)


def _start_github_scan(loaded, url, branch) -> None:
    st.session_state["soc_scan_status"] = "scanning"
    try:
        with st.container(border=True):
            progress = st.progress(0, text="Preparing GitHub snapshot")
            archive = _download_loaded_github(loaded, url, branch, progress)
            progress.progress(100, text="Archive ready for validation")
        _scan_or_reuse(archive, archive.scan_identity)
        if _cached_scan_matches(archive.scan_identity):
            loaded["scan_identity"] = archive.scan_identity
            st.session_state["soc_github_loaded"] = loaded
    except Exception as error:
        _clear_completed_scan()
        st.session_state["soc_scan_status"] = "failed"
        st.session_state["vulntriage_error"] = _github_error_message(error)


def _scan_with_progress(uploaded, upload_identity) -> None:
    statuses = {stage: "pending" for stage, _ in _PIPELINE_STAGES}
    optional_stages = (
        ("compatibility", "Compatibility Analysis", "compatibility_assessments", analyze_compatibility),
        ("api_impact", "API Usage Impact", "api_impact_results", analyze_api_impact),
        ("code_suggestions", "Code Suggestions", "code_suggestions", generate_code_suggestions),
        ("compatibility_tests", "Compatibility Checks", "compatibility_test_results", run_compatibility_tests),
        ("approvals", "Review Proposals", "review_proposals", prepare_review_proposals),
    )
    data = {
        "dependencies": [], "vulnerabilities": [], "reachability": [], "findings": [], "coverage": {},
        "compatibility_assessments": [], "api_impact_results": [], "code_suggestions": [],
        "compatibility_test_results": [], "review_proposals": [],
        "analysis_status": {name: {"status": "pending"} for name, _label, _key, _agent in optional_stages},
    }
    coverage: dict = {}
    current_stage = "extraction"
    st.session_state["soc_scan_status"] = "scanning"
    st.session_state["soc_scan_project"] = uploaded.name
    st.session_state["soc_scan_upload"] = upload_identity
    with st.container(border=True):
        st.markdown('<div class="soc-section-kicker">LIVE / Scan activity</div>', unsafe_allow_html=True)
        st.subheader("Investigation Pipeline")
        progress_bar = st.progress(0, text="Project extraction pending")
        pipeline_slot = st.empty()

        def redraw():
            with pipeline_slot.container():
                _render_pipeline(statuses)

        redraw()
        try:
            archive = uploaded if isinstance(uploaded, ProjectArchive) else ProjectArchive.from_upload(uploaded)
            if isinstance(uploaded, ProjectArchive) and archive.scan_identity != upload_identity:
                raise ArchiveValidationError("The archive does not match the requested scan identity.")
            with tempfile.TemporaryDirectory(prefix="vulntriage-") as temporary_dir:
                current_stage = "extraction"
                statuses[current_stage] = "running"
                redraw()
                project_root = _extract_scan_archive(archive, Path(temporary_dir))
                statuses[current_stage] = "completed"
                progress_bar.progress(10, text="Project extraction complete")
                redraw()

                stage_progress = {"dependencies": 20, "osv": 30, "reachability": 40, "risk": 60}
                stage_names = dict(_PIPELINE_STAGES)

                def on_progress(event: dict) -> None:
                    nonlocal current_stage
                    stage = event.get("stage")
                    state = event.get("status")
                    if stage not in stage_progress or state not in {"started", "completed"}:
                        return
                    current_stage = stage
                    if state == "started":
                        statuses[stage] = "running"
                        previous_progress = 10 if stage == "dependencies" else stage_progress[stage] - 10
                        progress_bar.progress(previous_progress, text=f"{stage_names[stage]} in progress")
                    else:
                        statuses[stage] = "completed"
                        data_key = {"dependencies": "dependencies", "osv": "vulnerabilities",
                                    "reachability": "reachability", "risk": "findings"}[stage]
                        data[data_key] = event.get("data", [])
                        progress_bar.progress(stage_progress[stage], text=f"{stage_names[stage]} complete")
                    redraw()

                findings = run_vulntriage(
                    str(project_root), progress_callback=on_progress, coverage=coverage,
                )
                data["coverage"] = coverage
                try:
                    progress_bar.progress(60, text="Potential exposure analysis in progress")
                    data["potential_exposure"] = analyze_exposure(data["dependencies"])
                except Exception:
                    data["potential_exposure"] = []
                    data["exposure_error"] = True

                # Run source-dependent analysis before TemporaryDirectory cleanup.
                # Each stage is optional: preserve the existing scan result if one fails.
                for index, (stage, label, result_key, agent) in enumerate(optional_stages):
                    analysis_status = data["analysis_status"][stage]
                    analysis_status["status"] = "running"
                    progress_value = 60 + (index * 8)
                    progress_bar.progress(progress_value, text=f"{label} in progress")
                    try:
                        if stage == "compatibility":
                            result = agent(data["dependencies"], data["vulnerabilities"], data["reachability"])
                        elif stage == "api_impact":
                            result = agent(
                                str(project_root), data["dependencies"], data["compatibility_assessments"],
                            )
                        elif stage == "code_suggestions":
                            result = agent(
                                str(project_root), data["api_impact_results"], data["compatibility_assessments"],
                            )
                        elif stage == "compatibility_tests":
                            result = agent(
                                str(project_root), data["compatibility_assessments"], data["code_suggestions"],
                            )
                        else:
                            result = agent(
                                data["compatibility_assessments"], data["api_impact_results"],
                                data["code_suggestions"], data["compatibility_test_results"],
                            )
                        data[result_key] = result
                        analysis_status["status"] = "completed"
                    except Exception as error:
                        analysis_status["status"] = "failed"
                        detail = str(error).strip() or error.__class__.__name__
                        analysis_status["error"] = f"{error.__class__.__name__}: {detail[:240]}"
                    stage_message = f"{label} complete" if analysis_status["status"] == "completed" else f"{label} failed"
                    progress_bar.progress(68 + (index * 8), text=stage_message)
            data["archive_provenance"] = archive.provenance
            st.session_state.pop("soc_patch_workflow", None)
            st.session_state["soc_scan_archive"] = archive
            st.session_state["vulntriage_findings"] = findings
            st.session_state["vulntriage_upload"] = upload_identity
            st.session_state["soc_scan_data"] = data
            st.session_state["soc_pipeline_statuses"] = statuses
            st.session_state["soc_scan_status"] = "completed"
            for key, value in _queue_filter_defaults(findings).items():
                st.session_state[key] = value
            st.session_state.pop("vulntriage_error", None)
            optional_failures = [
                name for name, result in data["analysis_status"].items()
                if result.get("status") == "failed"
            ]
            completion_message = (
                "Vulnerability scan complete; optional analysis had errors"
                if optional_failures else "All analysis stages complete"
            )
            progress_bar.progress(100, text=completion_message)
        except Exception as error:
            statuses[current_stage] = "failed"
            st.session_state["soc_pipeline_statuses"] = statuses
            st.session_state["soc_scan_status"] = "failed"
            st.session_state["vulntriage_error"] = (
                "The repository archive could not be safely scanned. Check the archive and retry."
                if isinstance(uploaded, ProjectArchive) and uploaded.provenance.source == "github"
                else f"The scan could not be completed: {error}"
            )
            for key in ("vulntriage_findings", "vulntriage_upload", "soc_scan_data", "soc_scan_archive", "soc_patch_workflow"):
                st.session_state.pop(key, None)
            progress_bar.progress(0, text=f"{dict(_PIPELINE_STAGES)[current_stage]} failed")
            redraw()


def _cached_scan_matches(upload_identity: str | None, session_state=None) -> bool:
    state = st.session_state if session_state is None else session_state
    return bool(
        upload_identity
        and state.get("vulntriage_upload") == upload_identity
        and "vulntriage_findings" in state
    )


def _scan_or_reuse(uploaded, upload_identity: str) -> bool:
    """Reuse a completed content-identical scan; otherwise start a fresh scan."""
    if _upload_identity(uploaded) != upload_identity:
        raise ArchiveValidationError("The archive does not match the requested scan identity.")
    if _cached_scan_matches(upload_identity):
        st.session_state["soc_scan_upload"] = upload_identity
        st.session_state["soc_scan_status"] = "completed"
        st.info("This exact ZIP content already has a completed scan; reusing its results.")
        return True
    _scan_with_progress(uploaded, upload_identity)
    return False


def main() -> None:
    st.set_page_config(page_title="VulnTriage SOC", page_icon="🛡️", layout="wide")
    _render_theme()
    active_section = _navigation_section(_render_sidebar())
    uploaded = st.session_state.get("soc_uploaded_project")
    source = st.session_state.get("soc_project_source", "Upload ZIP")
    scan_button = False

    if active_section == "overview":
        st.markdown('<div class="soc-brand">VulnTriage</div><div class="soc-subbrand">Dependency Vulnerability Triage Agent</div>', unsafe_allow_html=True)
        st.write("Security operations console for dependency exposure, reachability signals, and remediation triage.")
        sources = ("Upload ZIP", "GitHub Repository")
        source = st.radio(
            "Project source", sources, index=sources.index(source) if source in sources else 0,
            horizontal=True, key="soc-source-widget", on_change=_remember_source_control,
            args=("soc-source-widget", "soc_project_source"),
        )
        st.session_state["soc_project_source"] = source
        topbar_slot = st.empty()
        if source == "Upload ZIP":
            uploaded_from_widget = st.file_uploader(
                "Load Python, npm or Java project archive", type=["zip"],
                help="Supports requirements.txt, npm package.json/package-lock.json, Maven pom.xml and Gradle manifests/lockfiles.",
                key="soc-upload-widget", on_change=_remember_uploaded_project,
            )
            if uploaded_from_widget is not None:
                st.session_state["soc_uploaded_project"] = uploaded_from_widget
            uploaded = st.session_state.get("soc_uploaded_project")
            if uploaded is not None and uploaded_from_widget is None:
                retained_col, clear_col = st.columns([3, 1])
                retained_col.caption(f"Selected project retained for this session: **{html.escape(uploaded.name)}**")
                if clear_col.button("Clear project", key="soc-clear-retained-upload"):
                    st.session_state.pop("soc_uploaded_project", None)
                    uploaded = None
            if uploaded is not None and uploaded.size > MAX_UPLOAD_BYTES:
                st.error("The ZIP exceeds the 100 MB upload limit. Please provide a smaller archive.")
            scan_button = st.button(
                "▶  Start Security Scan", type="primary",
                disabled=(uploaded is None or uploaded.size > MAX_UPLOAD_BYTES), use_container_width=False,
            )
            if scan_button and uploaded is not None:
                identity = _upload_identity(uploaded)
                st.session_state["soc_scan_status"] = "scanning"
                st.session_state["soc_scan_project"] = uploaded.name
                st.session_state["soc_scan_upload"] = identity
                _render_topbar("scanning", uploaded.name, topbar_slot)
                _scan_or_reuse(uploaded, identity)
        else:
            selection, scan_button = _render_github_source()
            if scan_button and selection:
                _render_topbar("scanning", selection[0]["metadata"].repository.full_name, topbar_slot)
                _start_github_scan(*selection)

    upload_identity = _selected_scan_identity(source, uploaded, st.session_state)
    matching_scan = (
        upload_identity is not None
        and st.session_state.get("vulntriage_upload") == upload_identity
        and "vulntriage_findings" in st.session_state
    )
    findings = st.session_state.get("vulntriage_findings", []) if matching_scan else []
    scan_status = st.session_state.get("soc_scan_status", "ready" if uploaded else "idle")
    if not matching_scan and st.session_state.get("soc_scan_status") != "failed":
        scan_status = "ready"
    if active_section == "overview":
        _render_topbar(
            scan_status,
            (uploaded.name if source == "Upload ZIP" and uploaded else
             st.session_state.get("soc_github_loaded", {}).get("metadata").repository.full_name
             if source == "GitHub Repository" and st.session_state.get("soc_github_loaded") else ""),
            topbar_slot,
        )
    if st.session_state.get("vulntriage_error") and st.session_state.get("soc_scan_status") == "failed":
        st.error(st.session_state["vulntriage_error"])

    statuses = st.session_state.get("soc_pipeline_statuses", {stage: "pending" for stage, _ in _PIPELINE_STAGES})
    if not matching_scan and scan_status not in {"scanning", "failed"}:
        statuses = {stage: "pending" for stage, _ in _PIPELINE_STAGES}
    data = st.session_state.get("soc_scan_data", {}) if matching_scan else {}
    dependencies = data.get("dependencies", []) if isinstance(data, dict) else []
    vulnerabilities = data.get("vulnerabilities", []) if isinstance(data, dict) else []
    reachability = data.get("reachability", []) if isinstance(data, dict) else []
    coverage = data.get("coverage", {}) if isinstance(data, dict) else {}
    if matching_scan:
        _render_scan_provenance(data.get("archive_provenance"))
        _display_coverage_notice(coverage, len(vulnerabilities), dependencies)
        if source == "GitHub Repository" and coverage.get("status") == "NO_SUPPORTED_DEPENDENCIES":
            st.info("No supported dependency manifests or dependencies were detected in this repository snapshot.")

    if active_section == "overview":
        _render_overview(findings, dependencies, statuses, matching_scan, scan_button)
        if matching_scan:
            _render_resolution_summary(dependencies, coverage)
        if not matching_scan:
            st.info("Select a project source and start a scan to populate findings, analytics, inventory, and reports.")
    elif active_section == "investigation":
        _render_queue(findings, vulnerabilities, reachability, matching_scan)
    elif active_section == "intelligence":
        _render_analytics(findings, vulnerabilities, matching_scan)
        if matching_scan:
            _render_resolution_summary(dependencies, coverage, detailed=True)
        _render_inventory(dependencies, matching_scan, coverage)
        _render_exposure(data, matching_scan)
        _render_remediation_compatibility(data if matching_scan else {})
        render_patches(data, st.session_state.get("soc_scan_archive") if matching_scan else None, st.session_state)
    elif active_section == "reports":
        _render_reports(findings if matching_scan else [], matching_scan, reachability if matching_scan else [])
        _render_inventory_report(dependencies, coverage, matching_scan)
        _render_exposure_report(data, matching_scan)
        render_patches(data, st.session_state.get("soc_scan_archive") if matching_scan else None,
                       st.session_state, reports=True)


if __name__ == "__main__":
    main()
