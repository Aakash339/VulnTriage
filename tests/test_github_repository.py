import hashlib
import io
import zipfile

import pytest
import requests

from services import github_repository as gh


SHA = "a1" * 20
URL = "https://github.com/Example/project"
REF = gh.RepositoryRef("Example", "project")
BASE = "https://api.github.com/repos/Example/project"
META = {"private": False, "visibility": "public", "full_name": "Example/project", "default_branch": "main"}


def archive():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("project/main.py", "import requests")
    return buffer.getvalue()


class Response:
    def __init__(self, body=b"", status=200, headers=None, error=None):
        self.body, self.status_code, self.headers = body, status, headers or {}
        self.error, self.closed = error, False

    def iter_content(self, chunk_size):
        if self.error:
            raise self.error
        for start in range(0, len(self.body), chunk_size):
            yield self.body[start:start + chunk_size]

    def close(self):
        self.closed = True


def json_response(value, **kwargs):
    import json
    return Response(json.dumps(value).encode(), **kwargs)


class Session:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


@pytest.mark.parametrize("url,expected", [
    (URL, REF), (URL + "/", REF), (URL + ".git", REF),
    ("https://github.com/a-b/.github", gh.RepositoryRef("a-b", ".github")),
])
def test_valid_urls(url, expected):
    assert gh.parse_repository_url(url) == expected


@pytest.mark.parametrize("url", [None, "", "http://github.com/a/b", "https://evil.test/a/b",
    "https://github.com.evil.test/a/b", "https://user@github.com/a/b", "https://github.com:443/a/b",
    "https://github.com/a/b/tree/main", "https://github.com/a/b?x=1", "https://github.com/a/b#x",
    "https://github.com/a/%2e%2e", "https://github.com/a/..", "https://github.com//b",
    "https://github.com/a/b\\x", "https://github.com/a/b\n", "https://github.com/a/.git"])
def test_invalid_urls(url):
    with pytest.raises(gh.GitHubRepositoryError):
        gh.parse_repository_url(url)


def test_metadata_branches_pagination_and_snapshot():
    data = archive()
    responses = [json_response(META),
                 json_response([{"name": "main"}], headers={"Link": '<https://evil.test/>; rel="next"'}),
                 json_response([{"name": "feature/test"}]), json_response({"commit": {"sha": SHA}}),
                 Response(status=302, headers={"Location": "https://codeload.github.com/Example/project/zip/" + SHA}),
                 Response(data)]
    session = Session(*responses)
    service = gh.GitHubRepositoryService(session)
    metadata = service.get_metadata(REF)
    assert metadata.default_branch == "main"
    assert service.list_branches(REF) == ["main", "feature/test"]
    assert service.resolve_branch(REF, "feature/test") == SHA
    assert service.download_archive(REF, SHA) == data
    assert [url for url, _ in session.calls] == [BASE, BASE + "/branches?per_page=100&page=1",
        BASE + "/branches?per_page=100&page=2", BASE + "/branches/feature%2Ftest",
        BASE + "/zipball/" + SHA, "https://codeload.github.com/Example/project/zip/" + SHA]
    assert all(r.closed for r in responses)
    assert all(k["stream"] and not k["allow_redirects"] and k["timeout"] == (5, 15) for _, k in session.calls)


def test_fetch_snapshot_defaults_and_pins_sha():
    data = archive()
    session = Session(json_response(META), json_response({"commit": {"sha": SHA.upper()}}), Response(data))
    snapshot = gh.GitHubRepositoryService(session).fetch_snapshot(URL)
    assert (snapshot.metadata.repository, snapshot.branch, snapshot.commit_sha) == (REF, "main", SHA)
    assert snapshot.archive_bytes == data
    assert snapshot.archive_sha256 == hashlib.sha256(data).hexdigest()
    assert [url for url, _ in session.calls] == [BASE, BASE + "/branches/main", BASE + "/zipball/" + SHA]


@pytest.mark.parametrize("status,headers,match", [(404, {}, "unavailable"), (401, {}, "unavailable"),
    (403, {}, "unavailable"), (403, {"X-RateLimit-Remaining": "0"}, "rate limit"),
    (403, {"Retry-After": "30"}, "rate limit"), (429, {}, "HTTP 429"), (500, {}, "HTTP 500")])
def test_http_errors_close_response(status, headers, match):
    response = Response(status=status, headers=headers)
    with pytest.raises(gh.GitHubRepositoryError, match=match):
        gh.GitHubRepositoryService(Session(response)).get_metadata(REF)
    assert response.closed


@pytest.mark.parametrize("data", [None, [], {}, {**META, "private": True}, {**META, "visibility": "internal"},
    {**META, "full_name": "other/project"}, {**META, "default_branch": "../main"}])
def test_invalid_metadata(data):
    response = json_response(data)
    with pytest.raises(gh.GitHubRepositoryError):
        gh.GitHubRepositoryService(Session(response)).get_metadata(REF)
    assert response.closed


@pytest.mark.parametrize("sha", [None, "", "a" * 39, "g" * 40, "a" * 40 + "/evil", 123])
def test_invalid_sha_never_downloaded(sha):
    session = Session()
    with pytest.raises(gh.GitHubRepositoryError, match="SHA"):
        gh.GitHubRepositoryService(session).download_archive(REF, sha)
    assert not session.calls
    with pytest.raises(gh.GitHubRepositoryError, match="SHA"):
        gh.GitHubRepositoryService(Session(json_response({"commit": {"sha": sha}}))).resolve_branch(REF, "main")


@pytest.mark.parametrize("location", ["https://evil.test/file", "http://codeload.github.com/file",
    "https://user@codeload.github.com/file", "https://codeload.github.com:444/file",
    "//codeload.github.com.evil.test/file", "https://[invalid", "file:///tmp/x"])
def test_unsafe_redirects(location):
    response = Response(status=302, headers={"Location": location})
    session = Session(response)
    with pytest.raises(gh.GitHubRepositoryError, match="unsafe"):
        gh.GitHubRepositoryService(session).download_archive(REF, SHA)
    assert response.closed and len(session.calls) == 1


def test_redirect_loop_is_bounded_and_closed():
    responses = [Response(status=302, headers={"Location": BASE + "/zipball/" + SHA})
                 for _ in range(gh.MAX_REDIRECTS + 1)]
    session = Session(*responses)
    with pytest.raises(gh.GitHubRepositoryError, match="redirect limit"):
        gh.GitHubRepositoryService(session).download_archive(REF, SHA)
    assert all(r.closed for r in responses)


@pytest.mark.parametrize("length", [None, "1", "999", "bad", "-1"])
def test_size_limit_even_with_missing_or_false_length(monkeypatch, length):
    monkeypatch.setattr(gh, "MAX_ARCHIVE_BYTES", 10)
    response = Response(b"x" * 11, headers={} if length is None else {"Content-Length": length})
    with pytest.raises(gh.GitHubRepositoryError):
        gh.GitHubRepositoryService(Session(response)).download_archive(REF, SHA)
    assert response.closed


@pytest.mark.parametrize("failure", [requests.Timeout(), requests.ConnectionError()])
def test_network_errors_are_safe(failure):
    with pytest.raises(gh.GitHubRepositoryError, match="contact GitHub"):
        gh.GitHubRepositoryService(Session(failure)).get_metadata(REF)
    response = Response(error=failure)
    with pytest.raises(gh.GitHubRepositoryError, match="download"):
        gh.GitHubRepositoryService(Session(response)).download_archive(REF, SHA)
    assert response.closed


def test_malformed_json_zip_and_branch_list():
    for response, operation in [(Response(b"not json"), lambda s: s.get_metadata(REF)),
                                (Response(b"not zip"), lambda s: s.download_archive(REF, SHA)),
                                (json_response({}), lambda s: s.list_branches(REF)),
                                (json_response([{"name": "../bad"}]), lambda s: s.list_branches(REF))]:
        with pytest.raises(gh.GitHubRepositoryError):
            operation(gh.GitHubRepositoryService(Session(response)))
        assert response.closed


def test_overall_deadline_closes_stream(monkeypatch):
    ticks = iter([0, 0, 121])
    monkeypatch.setattr(gh.time, "monotonic", lambda: next(ticks))
    response = Response(archive())
    with pytest.raises(gh.GitHubRepositoryError, match="time limit"):
        gh.GitHubRepositoryService(Session(response)).download_archive(REF, SHA)
    assert response.closed


def test_manual_reference_cannot_inject_url():
    session = Session()
    with pytest.raises(gh.GitHubRepositoryError):
        gh.GitHubRepositoryService(session).get_metadata(gh.RepositoryRef("a", "b/evil"))
    assert not session.calls


@pytest.mark.parametrize("status,headers,body,kind", [
    (403, {"X-RateLimit-Remaining": "0"}, {}, "primary_rate_limit"),
    (429, {"X-RateLimit-Remaining": "0"}, {}, "primary_rate_limit"),
    (403, {"Retry-After": "60", "X-RateLimit-Remaining": "48"}, {}, "secondary_rate_limit"),
    (429, {}, {"message": "You have exceeded a secondary rate limit"}, "secondary_rate_limit"),
    (429, {"X-RateLimit-Remaining": "47"}, {"message": "Too Many Requests"}, "http_429"),
    (403, {"X-RateLimit-Remaining": "47"}, {"message": "Forbidden secret"}, "forbidden"),
    (404, {}, {}, "unavailable"), (500, {}, {}, "http_error"),
])
def test_error_classification_and_stage(status, headers, body, kind):
    response = json_response(body, status=status, headers=headers)
    with pytest.raises(gh.GitHubRepositoryError) as exc:
        gh.GitHubRepositoryService(Session(response)).resolve_branch(REF, "main")
    assert exc.value.kind == kind and exc.value.stage == "branch_resolution"
    assert response.closed and "secret" not in str(exc.value)


def test_success_not_rate_limited_even_when_remaining_zero():
    response = json_response({"commit": {"sha": SHA}}, headers={"X-RateLimit-Remaining": "0"})
    assert gh.GitHubRepositoryService(Session(response)).resolve_branch(REF, "main") == SHA
    assert response.closed


def test_archive_error_has_distinct_stage():
    response = json_response({"message": "Too Many Requests"}, status=429,
                             headers={"X-RateLimit-Remaining": "47"})
    with pytest.raises(gh.GitHubRepositoryError) as exc:
        gh.GitHubRepositoryService(Session(response)).download_archive(REF, SHA)
    assert (exc.value.stage, exc.value.kind) == ("archive_download", "http_429")
    assert response.closed
