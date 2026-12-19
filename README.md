# VulnTriage

**Dependency Vulnerability Triage Agent** helps developers and security reviewers make sense of dependency vulnerability results. It scans uploaded Python, npm, Maven, and Gradle projects, checks supported resolved dependencies against [OSV.dev](https://osv.dev/), looks for static import evidence, and organizes returned findings for investigation and remediation.

## Problem and project overview

Dependency scanners can return a long list of advisories, but that list alone does not show which packages appear in source code, whether a fix is available, or which findings deserve attention first. VulnTriage brings dependency detection, OSV vulnerability lookup, basic reachability analysis, explainable risk scoring, and remediation guidance into one local Streamlit workflow.

VulnTriage is a triage aid. An import does not prove execution or exploitability, and the absence of a detected import does not prove that a dependency is unused or safe.

## Key features

- Upload a project ZIP and extract it with path, symlink, entry-count, and size checks.
- Detect dependencies from supported Python, npm, Maven, and Gradle files.
- Query OSV.dev for supported dependencies with queryable versions.
- Search source files for static Python, JavaScript/TypeScript, and Java import evidence.
- Generate risk scores, risk factors, explanations, priorities, and OSV-based remediation suggestions.
- Investigate findings in a searchable, sortable queue with severity, priority, and reachability filters.
- Review scan-wide security analytics and the dependency inventory.
- See scan coverage information when dependencies, parsing, or OSV queries are incomplete.
- Export all returned findings and their reachability evidence to CSV.

## Five-stage scan architecture

The Streamlit application extracts and validates the ZIP, then calls the orchestrator for the four agent stages:

```mermaid
flowchart LR
    A[ZIP extraction and validation] --> B[Dependency detection]
    B --> C[OSV vulnerability intelligence]
    C --> D[Reachability analysis]
    D --> E[Risk prioritisation and remediation]
```

1. **ZIP extraction and validation** checks archive paths and limits, then selects the project root when possible.
2. **Dependency detection** reads supported manifests and lockfiles. Uploaded Maven and Gradle build files are not executed.
3. **OSV vulnerability intelligence** submits supported ecosystem, package, and exact version data to OSV.dev.
4. **Reachability analysis** searches supported source files for imports that match dependencies.
5. **Risk prioritisation and remediation** combines vulnerability and reachability records, calculates a deterministic heuristic score, and provides available fix guidance.

## Supported ecosystems and project files

| Ecosystem | Dependency files | Current behavior and limits |
|---|---|---|
| Python / PyPI | `requirements.txt`, `requirements-*.txt`, `requirements_*.txt`, `pyproject.toml`, `Pipfile`, `uv.lock`, `poetry.lock`, `Pipfile.lock` | Reads supported static declarations and lock entries. Included `-r` and constraint files are not followed. |
| npm | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | Reads supported static declarations and lock entries. Bun is unsupported. |
| Maven | `pom.xml` | Reads top-level direct dependencies as `groupId:artifactId`. Simple properties declared in the same POM can be resolved; a `dependencyManagement` version is used only for a dependency that is actually declared. Management entries alone are not installed dependencies. Test and provided scopes are included. Parent-inherited and profile-activated dependencies and the full Maven transitive graph are not resolved. |
| Gradle / Maven ecosystem | `build.gradle`, `build.gradle.kts`, `gradle.lockfile` | Recognizes common literal dependency declarations and lockfile records. Lockfiles can include resolved transitive dependencies. The parser does not evaluate scripts, variables, or arbitrary Gradle expressions; unresolved and dynamic versions are not guessed. |

Vulnerability queries use OSV ecosystem names **PyPI**, **npm**, and **Maven**. Maven package names retain the exact `groupId:artifactId` coordinate. Dependency and source scanning skip generated or vendor directories including `.git`, `target`, `build`, `dist`, `node_modules`, virtual environments, and Python cache directories.

### OSV queries and scan coverage

For each supported dependency with a queryable version, VulnTriage sends the package name, ecosystem, and version to the OSV query API. Maven coordinates and Maven version strings are preserved. Missing, unresolved, ranged, dynamic, or otherwise unsupported versions are skipped rather than guessed. Failed requests do not create vulnerability findings.

The dashboard distinguishes these coverage outcomes:

- **COMPLETE** — supported dependencies were queried successfully. A successful query with no returned advisories is different from a failed query.
- **PARTIAL** — parsing failures, unsupported manifests, failed queries, or dependencies that could not be queried may have left results incomplete.
- **ALL_OSV_QUERIES_FAILED** — every detected dependency query failed, with no parsing or skipped-query issues; there is no vulnerability conclusion.
- **NO_SUPPORTED_DEPENDENCIES** — no supported dependencies were detected and OSV was not queried. This is not a clean scan.

Coverage counts include detected, successfully queried, failed, and not-queried dependencies, along with parsing failures and unsupported manifests. OSV results depend on network availability and the advisories available in the service; no returned advisory is not proof that a package is safe.

## Reachability analysis

Reachability is a static import-presence check over `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, and `.java` source files. Python imports are read with Python AST. JavaScript/TypeScript import-like statements are recognized with lightweight lexical analysis. Java imports are compared against a small curated mapping:

- `com.google.guava:guava` → `com.google.common`
- `org.apache.commons:commons-lang3` → `org.apache.commons.lang3`
- `com.fasterxml.jackson.core:jackson-databind` → `com.fasterxml.jackson.databind`

Java package names are not inferred from Maven group IDs or artifact IDs. Unmapped or ambiguous Java coordinates remain `UNKNOWN`.

- **USED** — a matching static import was detected. This does not prove runtime execution or exploitability.
- **NOT_FOUND** — no matching import was detected in the relevant supported source files. This does not prove the package is unused or safe.
- **UNKNOWN** — reachability could not be determined confidently, for example because relevant source files were absent or unreadable, scanning was unreliable, or a Java mapping was unavailable or ambiguous.

Dynamic loading, reflection, plugins, indirect or transitive usage, generated runtime behavior, and unsupported source forms may not be detected. Reachability evidence is an investigation lead, not an exploitability verdict.

## Risk scoring and remediation

The deterministic risk score ranges from 0 to 100 and documents four weighted factors:

| Factor | Maximum points |
|---|---:|
| Vulnerability severity | 50 |
| Reachability | 30 |
| Fixed-version availability | 10 |
| Evidence confidence | 10 |

The **OSV severity** is the advisory severity label returned or derived from OSV data. The **VulnTriage risk level** is a band derived from the internal weighted score; it also reflects reachability, fixed-version availability, and evidence confidence. The **remediation priority** is a separate triage field based on severity and reachability: `USED` retains the severity priority, `NOT_FOUND` lowers it by one level, and unknown severity or reachability produces `UNKNOWN`. None of these values is a probability of exploitation.

Recommendations use fixed versions reported by OSV. If OSV does not report a fixed version, VulnTriage says so and advises reviewing the advisory and maintainer guidance; it does not invent a version.

## ZIP security and upload behavior

The application enforces these limits:

- **100 MB** uploaded ZIP size
- **500 MB** total expanded size
- **10,000** archive entries
- **100 MB** per extracted file

The extractor rejects traversal paths, absolute and drive-prefixed paths, backslash paths, symbolic links, encrypted entries, and duplicate normalized paths. Corrupt extraction is rejected and partial files are cleaned up. Extracted project files live in a temporary directory that is removed after the scan succeeds or fails.

Uploads are identified by SHA-256 content hash. Re-uploading identical ZIP bytes can reuse the completed result in the current Streamlit session; different contents trigger a separate scan even when the filename and file size match.

## Installation

Python 3.10 or newer is recommended. From the repository root, create a virtual environment and install runtime dependencies.

**Windows PowerShell:**

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Run the application

From the repository root, start Streamlit:

```bash
streamlit run app.py
```

Upload a ZIP containing one or more supported projects, then select **Start Security Scan**. The dashboard retains the selected project while moving between its navigation sections.

## Dashboard navigation and CSV reports

The dashboard has four workspaces:

- **Overview** — project and scan status, upload controls, pipeline, and summary.
- **Investigation** — searchable and filterable findings plus dependency inventory and finding details.
- **Intelligence & Analytics** — scan-wide severity, risk, reachability, ecosystem, and dependency analytics.
- **Reports** — CSV download.

The CSV includes all findings returned by the scan, regardless of investigation queue search, filters, or sorting. It includes package and ecosystem identity, vulnerability and risk fields, remediation details, reachability evidence, and an interpretation of the reachability status. Use the scan coverage status to judge whether the returned findings may be incomplete; exporting every returned finding does not make an incomplete scan complete.

## Automated tests

Install pytest in the active virtual environment if it is not already available, then run:

```bash
python -m pip install pytest
python -m pytest -q
```

Automated tests mock OSV requests; they do not verify live OSV availability or current advisory contents.

## Known limitations

- Python and npm resolution uses static manifest and lockfile evidence, without running package managers. Unsupported sources, workspace associations and ambiguous versions may remain unresolved. Bun is unsupported.
- Maven extraction focuses on declared direct dependencies and does not resolve the complete Maven dependency graph. Test and provided scopes are included.
- Gradle parsing is intentionally limited to common literal declarations and lockfile records; build scripts are not evaluated.
- Java reachability uses only the three curated mappings above. Other Java dependencies generally remain `UNKNOWN`.
- Reachability does not build a call graph or prove runtime execution, vulnerable code paths, or exploitability. JavaScript/TypeScript analysis is lightweight lexical analysis rather than a complete language parser.
- OSV requests can fail, supported versions can be unavailable, and the OSV database may not contain an advisory. Check coverage and upstream advisory information before drawing conclusions.
- Risk scores, levels, priorities, and recommendations are triage guidance and should be reviewed before making remediation decisions.

## Potential future improvements (not implemented)

- Support additional Python and JavaScript package-manager manifests and lockfiles.
- Improve Maven and Gradle dependency resolution while keeping uploaded build scripts unexecuted.
- Expand Java reachability mappings only when package-to-artifact ownership is well established.
- Add deeper static usage analysis and broader integration checks against controlled fixtures.

### JavaScript lockfile support

Static analysis supports npm `package-lock.json` v1–v3, Yarn Classic's common v1
syntax, Yarn Berry lock metadata versions 4–8, and pnpm lockfile major versions
5, 6 and 9. pnpm importer records are matched within their project directories.
Yarn workspace associations across directories, npm aliases, custom registries,
patches and local/Git protocols are not resolved as public npm releases.
Unsupported syntax, conflicting lockfiles and ambiguous declarations leave scan
coverage incomplete. Lockfile versions describe repository evidence, not a
verified production installation. No package manager is executed.

### Dependency resolution and inventory reporting

VulnTriage statically reads `requirements.txt`, `requirements-*.txt` and
`requirements_*.txt`, `pyproject.toml`, `Pipfile`, `uv.lock`, `poetry.lock` and
`Pipfile.lock`, npm `package.json` and `package-lock.json`, Yarn `yarn.lock`,
`pnpm-lock.yaml`, Maven `pom.xml`, and Gradle build files and lockfiles.
Support is limited to the declarations and lockfile structures the static parsers
recognize. No package manager is run.

`EXACT_PINNED` indicates an exact declaration, and `LOCKFILE_RESOLVED` indicates
an exact lockfile version. `RANGE_DECLARED` indicates a constraint without a
resolution, and `UNRESOLVED` covers missing, unsupported or conflicting evidence.
Neither a pin nor a lockfile verifies a production installation.

Overview shows version resolution coverage as the share of detected records with
an exact pin or lockfile resolution. Successful OSV coverage is the share of
detected records for which the OSV query succeeded. A resolved version may still
have a failed query. Partial scans cannot establish that a project is secure.

Intelligence & Analytics includes a filterable dependency inventory. Reports
offers a separate CSV containing all detected records, including unresolved ones.
The vulnerability CSV remains unchanged. Per-record OSV outcomes and dependency
relationships are shown only when recorded; older sessions may show `UNKNOWN`.
Spreadsheet formula prefixes in inventory exports are escaped.

### Potential vulnerability exposure

Intelligence & Analytics separately evaluates declared ranges against package-level
OSV advisories. This does not resolve installed versions. Potential exposures do
not change confirmed findings, severity totals, risk scores, reachability,
remediation or approval. Reports provides a separate, formula-escaped CSV.

The analyzer supports a conservative subset of PyPI PEP 440 constraints and
stable numeric npm exact, caret and tilde constraints. Maven, Git ranges,
unsupported selectors, local versions and ambiguous evidence remain unassessed
or indeterminate. OSV requests omit the version and use bounded pagination.
Package-level retrieval is limited to 100 distinct packages per scan.

- `POTENTIAL_EXPOSURE` indicates an explicitly listed affected version satisfies
  the constraint. The installed version remains unknown.
- `NO_KNOWN_OVERLAP` indicates evaluated OSV evidence showed no overlap. It
  cannot establish safety.
- `INDETERMINATE` indicates insufficient or unsupported evidence, including
  overlapping intervals without a published-version witness.
- `NOT_ASSESSED` indicates an unsupported package, source or constraint.
- `QUERY_FAILED` indicates failed or incomplete advisory retrieval.

Completed retrieval coverage is the share of declared-range records for which
all requested advisory pages were retrieved. Potential exposure and indeterminate
counts can overlap when different advisories have different outcomes. Retrieval
does not imply a conclusive assessment or complete security coverage. Version
resolution and version-specific OSV coverage remain separate.

### Reviewed remediation patches

After a scan, open **Intelligence & Analytics → Remediation Patches**. Select a
version-specific finding and explicitly choose an OSV fixed-version candidate.
Generate the patch to preview its unified diff. Validate it, then provide a
self-reported reviewer identity to approve or reject it. Rejection requires a
comment. Final decisions cannot be overwritten. **Reports → Approved Remediation
Patches** lists authorized downloads for the current scan.

Patch generation supports exact direct declarations in Python requirements files,
static `pyproject.toml` dependency arrays and simple Poetry pins, and npm
`package.json` dependencies, devDependencies and optionalDependencies. Ambiguous
declarations, ranges, custom sources, peer dependencies, transitive-only entries,
lockfile-only entries and unsupported syntax are excluded. A fix for one advisory
may leave other vulnerabilities unresolved.

Validation checks the exact snapshot, declaration, diff, file hashes and supported
manifest syntax. Approval authorizes only that exact manifest patch. Reviews are
session-local and reviewer identities are self-reported. Downloads are checked
against the active scan and approval. Original archives and repositories remain
unchanged. Generated lockfiles require separate developer-controlled regeneration.
No package installation, dependency resolution, runtime compatibility or
application regression testing is performed by patch validation. Complete
vulnerability remediation remains unverified.

For Linux CI, run the full pytest suite with symlink support to verify the
environment-dependent symlink security test as well as portable path tests.
