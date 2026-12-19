"""Presentation helpers for scan-wide dependency resolution evidence."""

import csv
import io
from collections import Counter
from collections.abc import Mapping

STATUSES = ("EXACT_PINNED", "LOCKFILE_RESOLVED", "RANGE_DECLARED", "UNRESOLVED")
_FIELDS = ("name", "ecosystem", "declared_version", "resolved_version", "resolution_status", "source_file",
           "resolution_source", "resolution_reason", "dependency_relationship", "osv_query_status")
_HEADERS = ("Package name", "Ecosystem", "Declared version", "Resolved version", "Resolution status", "Source file",
            "Resolution evidence source", "Resolution reason", "Dependency relationship", "OSV query status")


def _text(value):
    return value if isinstance(value, str) else ""


def inventory_rows(dependencies, coverage=None):
    """Use recorded outcomes only; old sessions may have no per-record outcomes."""
    outcomes = coverage.get("dependency_query_statuses", []) if isinstance(coverage, Mapping) else []
    if not isinstance(outcomes, list) or not isinstance(dependencies, list) or len(outcomes) != len(dependencies):
        outcomes = []
    rows = []
    for i, dep in enumerate(dependencies if isinstance(dependencies, list) else []):
        if not isinstance(dep, Mapping):
            continue
        status = dep.get("resolution_status")
        status = status if status in STATUSES else "UNKNOWN"
        row = {field: _text(dep.get(field)) for field in _FIELDS}
        row.update(resolution_status=status,
                   declared_version=_text(dep.get("declared_version", dep.get("version", "") if status != "LOCKFILE_RESOLVED" else "")),
                   resolved_version=_text(dep.get("resolved_version")) if status == "LOCKFILE_RESOLVED" else "",
                   dependency_relationship=dep.get("dependency_relationship") if dep.get("dependency_relationship") in ("direct", "transitive") else "UNKNOWN",
                   osv_query_status=outcomes[i] if outcomes and outcomes[i] in ("QUERIED", "FAILED", "NOT_QUERIED") else "UNKNOWN")
        rows.append(row)
    return rows


def resolution_summary(dependencies, coverage=None):
    rows = inventory_rows(dependencies, coverage)
    counts = Counter(row["resolution_status"] for row in rows)
    total = len(rows)
    queried = coverage.get("successfully_queried_dependencies") if isinstance(coverage, Mapping) else None
    if not isinstance(queried, int) or isinstance(queried, bool) or not 0 <= queried <= total:
        queried = None
    return {"total": total, "counts": {status: counts[status] for status in STATUSES},
            "version_coverage": (100 * (counts[STATUSES[0]] + counts[STATUSES[1]]) / total) if total else None,
            "osv_coverage": (100 * queried / total) if total and queried is not None else None}


def filter_inventory(rows, ecosystems=(), statuses=(), search=""):
    term = _text(search).strip().casefold()
    return [row for row in rows if (not ecosystems or row["ecosystem"] in ecosystems)
            and (not statuses or row["resolution_status"] in statuses)
            and (not term or term in row["name"].casefold())]


def _csv_safe(value):
    text = _text(value)
    # Spreadsheet programs may ignore leading whitespace before formula markers.
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")) else text


def generate_inventory_csv(dependencies, coverage=None):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(_HEADERS)
    for row in inventory_rows(dependencies, coverage):
        writer.writerow([_csv_safe(row[field]) for field in _FIELDS])
    return output.getvalue().encode("utf-8")
