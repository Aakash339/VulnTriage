import csv
import io
import json
from unittest.mock import patch

import pytest
import requests
from packaging.specifiers import SpecifierSet

from agents.exposure_agent import analyze_exposure, assess_advisory
from reports.exposure_report import generate_exposure_csv
from services.osv_exposure import fetch_advisories


def advisory(versions=(), events=(), ecosystem="PyPI", name="demo", **extra):
    entry = {"package": {"name": name, "ecosystem": ecosystem}, "versions": list(versions)}
    if events:
        entry["ranges"] = [{"type": "ECOSYSTEM", "events": list(events)}]
    return {"id": "OSV-test", "affected": [entry], **extra}


def status(spec, record, ecosystem="PyPI"):
    return assess_advisory("demo", ecosystem, SpecifierSet(spec), record)[0]


@pytest.mark.parametrize("spec,versions,expected", [
    (">=1,<2", ["1.5"], "POTENTIAL_EXPOSURE"),
    (">=2,<3", ["1.5"], "NO_KNOWN_OVERLAP"),
    (">=1,<2,!=1.5", ["1.5"], "NO_KNOWN_OVERLAP"),
    (">=1,<=2", ["2"], "POTENTIAL_EXPOSURE"),
    (">=1,<2", ["2"], "NO_KNOWN_OVERLAP"),
    (">=1rc1,<2", ["1rc1"], "POTENTIAL_EXPOSURE"),
    (">=1,<2", ["1.5rc1"], "INDETERMINATE"),
])
def test_explicit_versions(spec, versions, expected):
    assert status(spec, advisory(versions)) == expected


def test_intervals_do_not_invent_published_versions():
    events = [{"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"},
              {"last_affected": "2.5"}, {"introduced": "3.0"}, {"limit": "4.0"}]
    record = advisory(events=events)
    assert status(">=1,<2", record) == "NO_KNOWN_OVERLAP"
    assert status(">=2.5,<=2.5", record) == "INDETERMINATE"
    assert status(">2.5,<3", record) == "NO_KNOWN_OVERLAP"
    assert status(">=3.5,<3.6", record) == "INDETERMINATE"


def test_identity_withdrawal_and_unsupported_ranges():
    assert status(">=1", advisory(["1"], withdrawn="2024-01-01")) == "NOT_ASSESSED"
    assert status(">=1", advisory(["1"], name="other")) == "INDETERMINATE"
    record = advisory(events=[{"introduced": "0"}])
    record["affected"][0]["ranges"][0]["type"] = "GIT"
    assert status(">=1", record) == "INDETERMINATE"
    record = advisory(["1"])
    record["affected"].insert(0, advisory(["2"], name="other")["affected"][0])
    assert status(">=1", record) == "POTENTIAL_EXPOSURE"


def dep(name="demo", eco="PyPI", version=">=1,<2", **extra):
    return {"name": name, "ecosystem": eco, "declared_version": version,
            "resolution_status": "RANGE_DECLARED", "source_file": "manifest", **extra}


def test_dedup_unsupported_and_partial_results():
    calls = []

    def fetch(name, eco):
        calls.append((name, eco))
        return [advisory(["1.5"])], False

    rows = analyze_exposure([dep(), dep(), dep("local", version="file:../x", _external=True),
                             dep("g:a", "Maven", "[1,2)"), dep("x", "npm", "^1.2.0-beta")], fetch)
    assert calls == [("demo", "PyPI")]
    assert [r["status"] for r in rows].count("QUERY_FAILED") == 2
    assert [r["status"] for r in rows].count("POTENTIAL_EXPOSURE") == 2
    assert [r["status"] for r in rows].count("NOT_ASSESSED") == 3
    assert analyze_exposure([dep()], lambda *_: (_ for _ in ()).throw(OSError()))[0]["status"] == "QUERY_FAILED"


def test_npm_stable_subset():
    rows = analyze_exposure([dep("demo", "npm", "^1.2.0")],
                            lambda *_: ([advisory(["1.3.0"], ecosystem="npm")], True))
    assert rows[0]["status"] == "POTENTIAL_EXPOSURE"


def test_custom_manifest_sources_are_not_queried(tmp_path):
    from agents.dependency_agent import parse_dependencies

    (tmp_path / "requirements.txt").write_text("--index-url https://example.test/simple\ndemo>=1,<2\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies":{"other":"^1.2.0"}}', encoding="utf-8")
    (tmp_path / ".npmrc").write_text("registry=https://example.test/\n", encoding="utf-8")
    calls = []
    rows = analyze_exposure(parse_dependencies(str(tmp_path)), lambda *args: calls.append(args))
    assert len(rows) == 2 and all(r["status"] == "NOT_ASSESSED" for r in rows)
    assert not calls


def test_custom_source_restriction_survives_lock_association(tmp_path):
    from agents.dependency_agent import parse_dependencies
    from agents.vulnerability_agent import scan_vulnerabilities

    (tmp_path / "pyproject.toml").write_text(
        '[tool.poetry.dependencies]\ndemo = "^1.0"\n'
        '[[tool.poetry.source]]\nname = "private"\nurl = "https://example.test/simple"\n', encoding="utf-8")
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "demo"\nversion = "1.2"\n', encoding="utf-8")
    dependencies = parse_dependencies(str(tmp_path))
    with patch("agents.vulnerability_agent._query") as query:
        scan_vulnerabilities(dependencies)
    query.assert_not_called()


def test_exact_query_partial_page_preserves_findings_and_coverage(tmp_path):
    from orchestrator import run_vulntriage

    (tmp_path / "requirements.txt").write_text("demo==1.0\n", encoding="utf-8")
    coverage = {}
    with patch("agents.vulnerability_agent._query", return_value={
        "vulns": [{"id": "OSV-test"}], "next_page_token": "more"
    }):
        findings = run_vulntriage(str(tmp_path), coverage=coverage)
    assert len(findings) == 1 and coverage["status"] == "PARTIAL"
    assert coverage["incomplete_osv_responses"] == 1
    assert coverage["successfully_queried_dependencies"] == 0


def test_all_csv_exports_escape_formula_cells():
    from reports.report_generator import generate_csv_report
    from reports.dependency_inventory import generate_inventory_csv

    payload = "  =1+1"
    for data in (generate_csv_report([{"package": payload, "recommendation": payload}]),
                 generate_inventory_csv([{"name": payload}]),
                 generate_exposure_csv([{"package": payload}])):
        rows = list(csv.reader(io.StringIO(data.decode())))
        assert any(cell == "'" + payload for cell in rows[1])


def test_malformed_osv_object_is_incomplete():
    with patch("services.osv_exposure.requests.post", return_value=Response({"unexpected": "value"})):
        assert fetch_advisories("demo", "PyPI") == ([], False)


class Response:
    status_code = 200

    def __init__(self, data):
        self.data = data
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def iter_content(self, _):
        yield self.data if isinstance(self.data, bytes) else json.dumps(self.data).encode()


def test_pagination_and_failure():
    first = Response({"vulns": [{"id": "A"}], "next_page_token": "token"})
    second = Response({"vulns": [{"id": "B"}]})
    with patch("services.osv_exposure.requests.post", side_effect=[first, second]) as post:
        records, complete = fetch_advisories("demo", "PyPI")
    assert complete and len(records) == 2 and first.closed and second.closed
    assert post.call_args_list[0].kwargs["json"] == {"package": {"name": "demo", "ecosystem": "PyPI"}}
    assert post.call_args_list[1].kwargs["json"]["page_token"] == "token"
    with patch("services.osv_exposure.requests.post", side_effect=[Response({"next_page_token": "x"}), requests.Timeout()]):
        assert fetch_advisories("demo", "PyPI") == ([], False)


@pytest.mark.parametrize("data", [b"{bad", {"vulns": "bad"}, {"next_page_token": 42}])
def test_malformed_responses(data):
    response = Response(data)
    with patch("services.osv_exposure.requests.post", return_value=response):
        assert fetch_advisories("demo", "PyPI")[1] is False
    assert response.closed


def test_csv_formula_protection():
    data = generate_exposure_csv([{"package": "=cmd", "reason": "  @evil", "affected_evidence": ["a,b"]}])
    row = next(csv.DictReader(io.StringIO(data.decode())))
    assert row["package"] == "'=cmd" and row["reason"] == "'  @evil"
    assert json.loads(row["affected_evidence"]) == ["a,b"]


def test_dashboard_exposure_separate_and_replaced():
    import zipfile
    from pathlib import Path
    from streamlit.testing.v1 import AppTest

    def archive(requirement):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as z:
            z.writestr("project/requirements.txt", requirement + "\n")
        return output.getvalue()

    with patch("agents.exposure_agent.fetch_advisories", return_value=([advisory(["1.5"])], True)), \
            patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        ui = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=20).run()
        ui.file_uploader(key="soc-upload-widget").upload("a.zip", archive("demo>=1,<2")).run()
        ui.button[0].click().run()
        assert not ui.exception
        data = ui.session_state["soc_scan_data"]
        assert data["potential_exposure"][0]["status"] == "POTENTIAL_EXPOSURE"
        assert not data["vulnerabilities"] and not data["findings"]
        assert data["coverage"]["successfully_queried_dependencies"] == 0
        ui.radio(key="soc-navigation").set_value("intelligence").run()
        assert not ui.exception
        assert any(x.value == "Potential Vulnerability Exposure" for x in ui.subheader)
        ui.radio(key="soc-navigation").set_value("reports").run()
        assert not ui.exception
        ui.radio(key="soc-navigation").set_value("overview").run()
        ui.file_uploader(key="soc-upload-widget").upload("b.zip", archive("other==1.0")).run()
        ui.button[0].click().run()
        assert not ui.exception
        assert ui.session_state["soc_scan_data"]["potential_exposure"] == []


def test_github_scan_exposure_and_failure_isolation():
    from test_app_github_dashboard import GitHub, dashboard, select_github

    GitHub.calls, GitHub.failure = [], None
    with patch("services.github_repository.GitHubRepositoryService", GitHub), \
            patch("agents.vulnerability_agent._query", return_value={"vulns": []}), \
            patch("agents.exposure_agent.analyze_exposure", side_effect=RuntimeError("unavailable")):
        ui = dashboard()
        select_github(ui)
        ui.button(key="soc-github-load").click().run()
        ui.button(key="soc-github-scan").click().run()
        assert not ui.exception
        data = ui.session_state["soc_scan_data"]
        assert data["exposure_error"] and data["coverage"]["status"] == "COMPLETE"
        ui.radio(key="soc-navigation").set_value("intelligence").run()
        assert not ui.exception
        assert any("exposure analysis could not" in x.value for x in ui.warning)
