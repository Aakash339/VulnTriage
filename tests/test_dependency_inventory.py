import csv
import io
import zipfile
from pathlib import Path
from unittest.mock import patch

import app
from reports.dependency_inventory import inventory_rows, resolution_summary, filter_inventory, generate_inventory_csv
from reports.report_generator import generate_csv_report
from agents.vulnerability_agent import scan_vulnerabilities
from streamlit.testing.v1 import AppTest


def records():
    return [
        {"name": "requests", "ecosystem": "PyPI", "version": "2.31", "source_file": "requirements.txt",
         "resolution_status": "EXACT_PINNED", "declared_version": "2.31"},
        {"name": "lodash", "ecosystem": "npm", "version": "4.17.21", "source_file": "package-lock.json",
         "resolution_status": "LOCKFILE_RESOLVED", "resolved_version": "4.17.21", "resolution_source": "package-lock.json",
         "dependency_relationship": "direct"},
        {"name": "foo", "ecosystem": "PyPI", "version": ">=1", "resolution_status": "RANGE_DECLARED"},
        {"name": "bar", "ecosystem": "npm", "version": "workspace:*", "resolution_status": "UNRESOLVED"},
    ]


def test_summary_filter_and_legacy():
    deps = records()
    coverage = {"successfully_queried_dependencies": 1, "dependency_query_statuses": ["QUERIED", "FAILED", "NOT_QUERIED", "NOT_QUERIED"]}
    summary = resolution_summary(deps, coverage)
    assert summary["version_coverage"] == 50 and summary["osv_coverage"] == 25
    rows = inventory_rows(deps, coverage)
    assert filter_inventory(rows, ["npm"], ["LOCKFILE_RESOLVED"], "LOD") == [rows[1]]
    assert len(deps) == 4 and rows[1]["osv_query_status"] == "FAILED"
    assert inventory_rows([{"name": "legacy", "version": "1"}])[0]["resolution_status"] == "UNKNOWN"
    assert inventory_rows(deps)[0]["osv_query_status"] == "UNKNOWN"


def test_empty_and_csv_safety():
    assert resolution_summary([], {})["version_coverage"] is None
    assert resolution_summary([], {})["osv_coverage"] is None
    deps = [{"name": "=SUM(1,2)", "source_file": "  @cmd", "resolution_reason": "\t=evil"}]
    rows = list(csv.DictReader(io.StringIO(generate_inventory_csv(deps).decode())))
    assert rows[0]["Package name"] == "'=SUM(1,2)"
    assert rows[0]["Source file"] == "'  @cmd" and rows[0]["Resolution reason"].startswith("'")
    assert len(list(csv.reader(io.StringIO(generate_inventory_csv([]).decode())))) == 1
    assert list(csv.reader(io.StringIO(generate_csv_report([]).decode())))[0][0] == "Package"


def test_actual_query_outcomes_and_partial_notice():
    deps = records()
    coverage = {}
    with patch("agents.vulnerability_agent._query", side_effect=[{"vulns": []}, None]):
        scan_vulnerabilities(deps, coverage)
    assert coverage["dependency_query_statuses"] == ["QUERIED", "FAILED", "NOT_QUERIED", "NOT_QUERIED"]
    level, message = app._coverage_notice({**coverage, "status": "PARTIAL", "dependencies_detected": 4,
        "range_declared_dependencies": 1, "unresolved_dependencies": 1, "parsing_failures": 1}, 0)
    assert level == "warning" and "range" in message and "OSV" in message and "zero findings" in message


def test_dashboard_scan_replacement_and_reports():
    def archive(name, version):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("project/requirements.txt", f"{name}{version}\n")
        return out.getvalue()

    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        ui = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=20).run()
        ui.file_uploader(key="soc-upload-widget").upload("a.zip", archive("alpha", "==1.0")).run()
        ui.button[0].click().run()
        assert not ui.exception
        assert ui.session_state["soc_scan_data"]["coverage"]["dependency_query_statuses"] == ["QUERIED"]
        ui.radio(key="soc-navigation").set_value("intelligence").run()
        assert not ui.exception
        ui.text_input(key="inventory-search").set_value("missing").run()
        assert any("No dependency records match" in x.value for x in ui.info)
        ui.radio(key="soc-navigation").set_value("reports").run()
        assert not ui.exception
        ui.radio(key="soc-navigation").set_value("overview").run()
        ui.file_uploader(key="soc-upload-widget").upload("b.zip", archive("beta", ">=2")).run()
        ui.button[0].click().run()
        assert not ui.exception
        data = ui.session_state["soc_scan_data"]
        assert data["dependencies"][0]["name"] == "beta"
        assert data["coverage"]["dependency_query_statuses"] == ["NOT_QUERIED"]
        assert data["coverage"]["status"] == "PARTIAL"


def test_github_dashboard_inventory_and_reports():
    from test_app_github_dashboard import GitHub, dashboard, select_github

    GitHub.calls, GitHub.failure = [], None
    with patch("services.github_repository.GitHubRepositoryService", GitHub), \
            patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        ui = dashboard()
        select_github(ui)
        ui.button(key="soc-github-load").click().run()
        ui.button(key="soc-github-scan").click().run()
        ui.radio(key="soc-navigation").set_value("intelligence").run()
        assert not ui.exception
        assert ui.session_state["soc_scan_data"]["coverage"]["dependency_query_statuses"] == ["QUERIED"]
        ui.radio(key="soc-navigation").set_value("reports").run()
        assert not ui.exception
        assert any("Dependency inventory CSV" in x.value for x in ui.subheader)
