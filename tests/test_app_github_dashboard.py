import csv
import io
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from services.github_repository import GitHubRepositoryError, RepositoryMetadata, RepositoryRef


URL = "https://github.com/example/project"
SHA = "a" * 40


def archive():
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as z:
        z.writestr("example-project-abc/requirements.txt", "requests==2.31.0\n")
        z.writestr("example-project-abc/main.py", "import requests\n")
    return output.getvalue()


class GitHub:
    calls = []
    failure = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def get_metadata(self, ref):
        self.calls.append(("metadata", ref.full_name))
        if self.failure:
            raise GitHubRepositoryError(self.failure)
        return RepositoryMetadata(ref, "main")

    def list_branches(self, ref):
        self.calls.append(("branches", ref.full_name))
        return ["release", "main"]

    def resolve_branch(self, ref, branch):
        self.calls.append(("resolve", ref.full_name, branch))
        if self.failure:
            raise GitHubRepositoryError(self.failure)
        return SHA

    def download_archive(self, ref, sha):
        self.calls.append(("download", ref.full_name, sha))
        return archive()


@pytest.fixture
def github():
    GitHub.calls = []
    GitHub.failure = None
    with patch("services.github_repository.GitHubRepositoryService", GitHub):
        yield GitHub


def dashboard():
    return AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=20).run()


def select_github(app):
    app.radio(key="soc-source-widget").set_value("GitHub Repository").run()
    app.text_input(key="soc-github-url-widget").set_value(URL).run()


def test_load_scan_rerun_navigation_and_provenance(github):
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        app = dashboard()
        assert not app.exception
        assert app.radio(key="soc-source-widget").value == "Upload ZIP"
        assert len(app.get("file_uploader")) == 1
        select_github(app)
        assert not github.calls
        app.button(key="soc-github-load").click().run()
        assert not app.exception
        assert github.calls == [("metadata", "example/project"), ("branches", "example/project")]
        assert app.selectbox(key="soc-github-branch-widget").value == "main"
        app.run()
        assert len(github.calls) == 2
        app.button(key="soc-github-scan").click().run()
        assert not app.exception
        assert github.calls[-2:] == [("resolve", "example/project", "main"), ("download", "example/project", SHA)]
        assert app.session_state["soc_scan_status"] == "completed"
        provenance = app.session_state["soc_scan_data"]["archive_provenance"]
        assert (provenance.repository_url, provenance.branch, provenance.commit_sha) == (URL, "main", SHA)
        assert any(URL in item.value for item in app.markdown)
        app.radio(key="soc-navigation").set_value("reports").run()
        assert not app.exception
        assert app.session_state["soc_scan_data"]["archive_provenance"] == provenance
        app.radio(key="soc-navigation").set_value("overview").run()
        assert not app.exception
        assert len(github.calls) == 4
        assert app.selectbox(key="soc-github-branch-widget").value == "main"


def test_url_and_branch_changes_hide_stale_results(github):
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        app = dashboard()
        select_github(app)
        app.button(key="soc-github-load").click().run()
        app.button(key="soc-github-scan").click().run()
        app.selectbox(key="soc-github-branch-widget").set_value("release").run()
        assert not app.exception
        assert app.session_state["soc_scan_data"]["archive_provenance"].branch == "main"
        assert not any("Completed scan source" in item.value for item in app.caption)
        app.button(key="soc-github-scan").click().run()
        assert app.session_state["soc_scan_data"]["archive_provenance"].branch == "release"
        app.text_input(key="soc-github-url-widget").set_value("https://github.com/other/project").run()
        assert not app.exception
        assert not any("Completed scan source" in item.value for item in app.caption)
        assert not app.button(key="soc-github-scan-disabled").disabled is False
        assert len(github.calls) == 6
        app.button(key="soc-github-load").click().run()
        assert app.selectbox(key="soc-github-branch-widget").value == "main"
        assert github.calls[-2:] == [("metadata", "other/project"), ("branches", "other/project")]


def test_failed_download_clears_old_results_and_does_not_leak_details(github):
    with patch("agents.vulnerability_agent._query", return_value={"vulns": []}):
        app = dashboard()
        select_github(app)
        app.button(key="soc-github-load").click().run()
        app.button(key="soc-github-scan").click().run()
        github.failure = "GitHub API rate limit reached. secret-token"
        app.button(key="soc-github-scan").click().run()
        assert not app.exception
        assert app.session_state["soc_scan_status"] == "failed"
        assert "soc_scan_data" not in app.session_state
        assert any("rate limit" in item.value for item in app.error)
        assert all("secret-token" not in item.value for item in app.error)


@pytest.mark.parametrize("message,expected", [
    ("Enter a full HTTPS GitHub repository URL.", "valid HTTPS"),
    ("Repository or branch is unavailable or not public.", "unavailable"),
    ("Repository is not public or metadata is invalid.", "Only public"),
    ("The repository is empty or has no branches.", "empty"),
    ("Unable to contact GitHub. Check the connection and retry.", "timed out"),
    ("GitHub response exceeds the allowed size.", "size"),
    ("GitHub did not return a valid ZIP archive.", "invalid or unsafe"),
    ("The selected branch is invalid or unavailable.", "unavailable"),
])
def test_safe_error_messages(message, expected):
    import app
    assert expected in app._github_error_message(GitHubRepositoryError(message))
    assert "secret" not in app._github_error_message(RuntimeError("secret"))


def test_invalid_url_does_not_request_network(github):
    app = dashboard()
    app.radio(key="soc-source-widget").set_value("GitHub Repository").run()
    app.text_input(key="soc-github-url-widget").set_value("https://evil.test/a/b").run()
    app.button(key="soc-github-load").click().run()
    assert not app.exception and not github.calls
    assert any("valid HTTPS" in item.value for item in app.error)


def test_zip_scan_and_reports_survive_source_switch(github):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as z:
        z.writestr("requirements.txt", "requests==2.31.0\n")
        z.writestr("main.py", "import requests\n")
    advisory = {"vulns": [{"id": "TEST-1", "summary": "Test", "severity": [],
        "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                      "ranges": [{"events": [{"fixed": "2.32.0"}]}]}]}]}
    with patch("agents.vulnerability_agent._query", return_value=advisory):
        app = dashboard()
        app.file_uploader(key="soc-upload-widget").upload("project.zip", output.getvalue(), "application/zip").run()
        app.button[0].click().run()
        assert not app.exception
        assert app.session_state["soc_scan_status"] == "completed"
        assert app.session_state["soc_scan_data"]["archive_provenance"].source == "upload"
        app.radio(key="soc-source-widget").set_value("GitHub Repository").run()
        app.radio(key="soc-navigation").set_value("reports").run()
        assert not app.exception
        assert not any("Completed scan source" in item.value for item in app.caption)
        app.radio(key="soc-navigation").set_value("overview").run()
        app.radio(key="soc-source-widget").set_value("Upload ZIP").run()
        assert not app.exception
        assert any("Completed scan source" in item.value for item in app.caption)
        findings = app.session_state["vulntriage_findings"]
        reaches = app.session_state["soc_scan_data"]["reachability"]
        from reports.report_generator import generate_csv_report
        rows = list(csv.DictReader(io.StringIO(generate_csv_report(findings, reaches).decode())))
        assert len(rows) == 1 and rows[0]["Package"] == "requests"
        assert not github.calls
