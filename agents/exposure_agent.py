"""Conservative, separate analysis of declared ranges against OSV advisories."""

import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from services.osv_exposure import fetch_advisories
from utils.dependency_resolution import poetry_constraint

_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_NPM_NAME = re.compile(r"(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]*")
_STABLE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
LIMITATIONS = "Static constraints and OSV data only; installed versions and exploitability are unverified. No known overlap is not proof of safety."
MAX_PACKAGE_QUERIES = 100


def _identity(name, ecosystem):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def _constraint(ecosystem, text):
    """Return a PEP 440 set for supported constraints; npm is stable numeric only."""
    if not isinstance(text, str) or not text or len(text) > 512:
        return None
    if ecosystem == "PyPI":
        try:
            specs = SpecifierSet(poetry_constraint(text))
            # Wildcards and arbitrary equality need additional ordering semantics.
            if any(s.operator not in (">", ">=", "<", "<=", "==", "!=", "~=")
                   or "*" in s.version or "+" in s.version for s in specs):
                return None
            return specs if str(specs) else None
        except InvalidSpecifier:
            return None
    if ecosystem == "npm":
        match = re.fullmatch(r"([~^]?)(\d+\.\d+\.\d+)", text.strip(), re.ASCII)
        if not match or not _STABLE.fullmatch(match[2]):
            return None
        op, raw = match.groups()
        a, b, c = map(int, raw.split("."))
        if max(a, b, c) > 10**9:
            return None
        if not op:
            return SpecifierSet("==" + raw)
        upper = (a, b + 1, 0) if op == "~" else ((a + 1, 0, 0) if a else ((0, b + 1, 0) if b else (0, 0, c + 1)))
        return SpecifierSet(f">={raw},<{'.'.join(map(str, upper))}")
    return None


def _version(ecosystem, value):
    if not isinstance(value, str) or len(value) > 128:
        raise ValueError("Invalid version")
    if ecosystem == "npm" and not _STABLE.fullmatch(value):
        raise ValueError("Unsupported npm prerelease or version")
    try:
        parsed = Version(value)
        if parsed.local:
            raise ValueError("Local versions are unsupported")
        return parsed
    except InvalidVersion as error:
        raise ValueError("Unsupported version") from error


def _bounds(specs):
    """An enclosing interval. Exclusions are checked on individual witnesses."""
    low, high = None, None
    for spec in specs:
        v = Version(spec.version)
        op = spec.operator
        candidates = []
        if op in (">", ">=", "==", "~="):
            candidates.append(("low", (v, op != ">")))
        if op in ("<", "<=", "=="):
            candidates.append(("high", (v, op != "<")))
        if op == "~=":
            release = list(v.release[:-1])
            if not release or v.epoch:
                raise ValueError("Unsupported compatible release")
            release[-1] += 1
            candidates.append(("high", (Version(".".join(map(str, release))), False)))
        for side, bound in candidates:
            old = low if side == "low" else high
            if old is None or (bound[0] > old[0] if side == "low" else bound[0] < old[0]):
                chosen = bound
            elif bound[0] == old[0]:
                chosen = (old[0], old[1] and bound[1])
            else:
                chosen = old
            if side == "low":
                low = chosen
            else:
                high = chosen
    return low, high


def _disjoint(a, b):
    for lower, upper in ((a[0], b[1]), (b[0], a[1])):
        if lower and upper and (lower[0] > upper[0] or
                                (lower[0] == upper[0] and not (lower[1] and upper[1]))):
            return True
    return False


def _intervals(events, ecosystem):
    """Parse OSV introduced/fixed/last_affected/limit pairs."""
    if not isinstance(events, list) or not events:
        raise ValueError("Missing events")
    intervals, start, opened = [], None, False
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            raise ValueError("Invalid event")
        kind, value = next(iter(event.items()))
        if kind == "introduced":
            if opened:
                raise ValueError("Overlapping events")
            start = None if value == "0" else (_version(ecosystem, value), True)
            if intervals and (start is None or start[0] < intervals[-1][1][0]):
                raise ValueError("Unordered events")
            opened = True
        elif kind in ("fixed", "last_affected", "limit") and opened:
            end = (_version(ecosystem, value), kind == "last_affected")
            if start and (start[0] > end[0] or (start[0] == end[0] and not end[1])):
                raise ValueError("Invalid interval")
            intervals.append((start, end))
            opened = False
        else:
            raise ValueError("Unsupported event")
    if opened:
        intervals.append((start, None))
    return intervals


def assess_advisory(name, ecosystem, constraint, advisory):
    """Only explicit affected versions establish a published-version witness."""
    if not isinstance(advisory, dict) or not isinstance(advisory.get("id"), str):
        return "INDETERMINATE", [], "Malformed advisory."
    if advisory.get("withdrawn"):
        return "NOT_ASSESSED", [], "Withdrawn advisory ignored."
    entries = advisory.get("affected")
    if not isinstance(entries, list):
        return "INDETERMINATE", [], "Affected package data is missing."
    try:
        bounds = _bounds(constraint)
    except (ValueError, InvalidVersion):
        return "INDETERMINATE", [], "Constraint ordering is unsupported."
    evidence, matched, uncertain = [], False, False
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("package"), dict):
            uncertain = True
            continue
        package = entry["package"]
        other = package.get("name")
        if not isinstance(other, str) or not isinstance(package.get("ecosystem"), str):
            uncertain = True
            continue
        if package["ecosystem"] != ecosystem or _identity(other, ecosystem) != _identity(name, ecosystem):
            continue
        matched = True
        versions = entry.get("versions", [])
        ranges = entry.get("ranges", [])
        if not isinstance(versions, list) or not isinstance(ranges, list) or not (versions or ranges):
            uncertain = True
            continue
        if len(versions) > 2000 or len(ranges) > 200:
            uncertain = True
            continue
        for value in versions:
            try:
                _version(ecosystem, value)
                evidence.append("Version " + value)
                if constraint.contains(value, prereleases=bool(constraint.prereleases)):
                    return "POTENTIAL_EXPOSURE", evidence, "An explicitly listed affected version satisfies the declaration."
                if ecosystem == "PyPI" and constraint.contains(value, prereleases=True):
                    uncertain = True  # Environment prerelease selection is unknown.
            except (ValueError, TypeError):
                uncertain = True
        for item in ranges:
            if not isinstance(item, dict) or item.get("type") not in ("ECOSYSTEM", "SEMVER"):
                uncertain = True
                continue
            # SEMVER ordering differs from PEP 440 for prereleases.
            try:
                intervals = _intervals(item.get("events"), ecosystem)
                if item["type"] == "SEMVER" and ecosystem == "PyPI" and any(
                    point and (point[0].is_prerelease or point[0].is_postrelease or point[0].epoch)
                    for interval in intervals for point in interval):
                    raise ValueError("Unsupported SemVer ordering")
                evidence.append(str(item["events"])[:1000])
                if any(not _disjoint(bounds, interval) for interval in intervals):
                    uncertain = True  # Overlap alone does not prove a published version.
            except (ValueError, TypeError):
                uncertain = True
    if not matched or uncertain:
        return "INDETERMINATE", evidence, "Affected data or published-version overlap could not be established reliably."
    return "NO_KNOWN_OVERLAP", evidence, "Evaluated affected versions and intervals do not overlap the supported constraint."


def analyze_exposure(dependencies, fetch=None):
    """Assess range declarations only. Results never enter the findings pipeline."""
    if fetch is None:
        fetch = fetch_advisories
    results, cache = [], {}
    for dep in dependencies if isinstance(dependencies, list) else []:
        if not isinstance(dep, dict) or dep.get("resolution_status") != "RANGE_DECLARED":
            continue
        name, eco = dep.get("name"), dep.get("ecosystem")
        declared = dep.get("declared_version", dep.get("version", ""))
        base = {"package": name if isinstance(name, str) else "", "ecosystem": eco if isinstance(eco, str) else "",
                "declared_constraint": declared if isinstance(declared, str) else "",
                "source_file": dep.get("source_file", ""), "advisory_id": "", "affected_evidence": [],
                "retrieval_complete": False, "limitations": LIMITATIONS}
        pattern = _NAME if eco == "PyPI" else _NPM_NAME if eco == "npm" else None
        constraint = _constraint(eco, declared)
        if (not pattern or not isinstance(name, str) or not pattern.fullmatch(name) or constraint is None
                or dep.get("external") or dep.get("_external") or dep.get("exposure_source_unverified")):
            results.append({**base, "status": "NOT_ASSESSED", "reason": "Unsupported package source, ecosystem or constraint."})
            continue
        key = (eco, _identity(name, eco))
        if key not in cache and len(cache) >= MAX_PACKAGE_QUERIES:
            results.append({**base, "status": "QUERY_FAILED", "reason": "Scan package-query limit reached; retrieval not completed."})
            continue
        if key not in cache:
            try:
                cache[key] = fetch(name, eco)
            except Exception:
                cache[key] = ([], False)
        advisories, complete = cache[key]
        base["retrieval_complete"] = complete
        if not complete:
            results.append({**base, "status": "QUERY_FAILED", "reason": "OSV retrieval failed or was incomplete."})
        for advisory in advisories:
            status, evidence, reason = assess_advisory(name, eco, constraint, advisory)
            results.append({**base, "advisory_id": advisory.get("id", "") if isinstance(advisory, dict) else "",
                            "affected_evidence": evidence, "status": status, "reason": reason})
        if complete and not advisories:
            results.append({**base, "status": "NO_KNOWN_OVERLAP", "reason": "OSV returned no advisories for this package."})
    return results
