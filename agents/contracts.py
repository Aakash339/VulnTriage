
from typing import TypedDict, Literal


ResolutionStatus = Literal["EXACT_PINNED", "LOCKFILE_RESOLVED", "RANGE_DECLARED", "UNRESOLVED"]


class DeclarationProvenance(TypedDict):
    name: str
    ecosystem: str
    manifest_path: str
    section: str
    declared_version: str
    declaration: str
    file_sha256: str
    declaration_fingerprint: str
    dependency_relationship: Literal["direct"]
    source_unverified: bool


# 1. Dependency Agent Output
class DependencyResolution(TypedDict, total=False):
    resolution_status: ResolutionStatus
    declared_version: str
    resolved_version: str | None
    resolution_source: str | None
    resolution_reason: str
    environment_marker: str
    declarations: list[DeclarationProvenance]
    dependency_relationship: str


class Dependency(DependencyResolution):
    name: str
    version: str
    ecosystem: Literal["PyPI", "npm", "Maven"]
    source_file: str


# 2. Vulnerability Agent Output
class Vulnerability(TypedDict):
    package: str
    ecosystem: str
    installed_version: str
    vulnerability_id: str
    summary: str
    severity: str
    fixed_versions: list[str]
    references: list[str]


# 3. Reachability Agent Output
class ReachabilityResult(TypedDict):
    package: str
    status: Literal["USED", "NOT_FOUND", "UNKNOWN"]
    evidence: list[str]


class EcosystemReachabilityResult(ReachabilityResult):
    ecosystem: str


# 4. Remediation Agent Output
class RemediationFinding(TypedDict):
    package: str
    vulnerability_id: str
    severity: str
    reachability: str
    priority: str
    installed_version: str
    recommended_version: str
    recommendation: str
    risk_score: int
    risk_level: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    risk_factors: list[str]
    risk_explanation: str


class EcosystemRemediationFinding(RemediationFinding):
    ecosystem: str
