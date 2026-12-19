"""Retrieve bounded, public GitHub repository snapshots without executing code."""

from __future__ import annotations

import hashlib
import io
import re
import time
import zipfile
from dataclasses import dataclass
from urllib.parse import quote, urljoin, urlsplit

import requests


MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_BRANCH_PAGES = 100
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 15
DOWNLOAD_SECONDS = 120
API_ROOT = "https://api.github.com"
_ARCHIVE_HOSTS = {"api.github.com", "codeload.github.com"}
_URL = re.compile(r"https://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+?)/?", re.ASCII)
_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", re.ASCII)
_SHA = re.compile(r"[0-9a-fA-F]{40}", re.ASCII)


class GitHubRepositoryError(ValueError):
    """A safe, user-facing retrieval or validation error."""

    def __init__(self, message: str, *, stage: str = "", kind: str = ""):
        super().__init__(message)
        self.stage = stage
        self.kind = kind


@dataclass(frozen=True)
class RepositoryRef:
    owner: str
    name: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


@dataclass(frozen=True)
class RepositoryMetadata:
    repository: RepositoryRef
    default_branch: str


@dataclass(frozen=True)
class RepositorySnapshot:
    metadata: RepositoryMetadata
    branch: str
    commit_sha: str
    archive_bytes: bytes

    @property
    def archive_sha256(self) -> str:
        return hashlib.sha256(self.archive_bytes).hexdigest()


def parse_repository_url(url: str) -> RepositoryRef:
    """Accept only a repository URL; branches are supplied separately."""
    match = _URL.fullmatch(url) if isinstance(url, str) else None
    if not match:
        raise GitHubRepositoryError("Enter a full HTTPS GitHub repository URL.")
    owner, name = match.groups()
    if name.endswith(".git"):
        name = name[:-4]
    if (not _OWNER.fullmatch(owner) or "--" in owner or not name or name in {".", ".."}
            or len(name) > 100):
        raise GitHubRepositoryError("Invalid GitHub owner or repository name.")
    return RepositoryRef(owner, name)


def _branch_name(value: object) -> str:
    if (not isinstance(value, str) or not value or len(value) > 255 or value == "@"
            or any(ord(c) < 33 or ord(c) == 127 or c in "~^:?*[\\" for c in value)
            or ".." in value or "@{" in value
            or any(not part or part.startswith(".") or part.endswith((".", ".lock"))
                   for part in value.split("/"))):
        raise GitHubRepositoryError("Invalid GitHub branch name.")
    return value


def _commit_sha(value: object) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise GitHubRepositoryError("GitHub returned an invalid commit SHA.")
    return value.lower()


def _api_repo(repository: RepositoryRef) -> str:
    # Revalidate even manually constructed references before building URLs.
    validated = parse_repository_url(f"https://github.com/{repository.full_name}")
    if validated != repository:
        raise GitHubRepositoryError("Invalid repository reference.")
    return f"{API_ROOT}/repos/{repository.full_name}"


def _archive_redirect(url: str) -> str:
    try:
        parts = urlsplit(url)
        valid = (parts.scheme == "https" and parts.hostname in _ARCHIVE_HOSTS
                 and parts.username is None and parts.password is None
                 and parts.port is None and not parts.fragment
                 and not any(ord(c) < 33 or ord(c) == 127 for c in url))
    except ValueError:
        valid = False
    if not valid:
        raise GitHubRepositoryError("GitHub returned an unsafe archive redirect.")
    return url


def _check_status(response, stage: str = "") -> None:
    status = response.status_code
    if status in (403, 429):
        if response.headers.get("X-RateLimit-Remaining") == "0":
            raise GitHubRepositoryError("GitHub primary API rate limit reached. Try again later.",
                                        stage=stage, kind="primary_rate_limit")
        # GitHub can identify secondary limits in the error body. Never expose it.
        secondary = "Retry-After" in response.headers
        if not secondary:
            try:
                import json
                body = bytearray()
                for chunk in response.iter_content(chunk_size=1024):
                    body.extend(chunk[:4096 - len(body)])
                    if len(body) >= 4096:
                        break
                message = json.loads(body).get("message", "")
                secondary = isinstance(message, str) and "secondary rate limit" in message.casefold()
            except (ValueError, AttributeError, requests.RequestException):
                pass
        if secondary:
            raise GitHubRepositoryError("GitHub secondary rate limit reached. Try again later.",
                                        stage=stage, kind="secondary_rate_limit")
        if status == 429:
            raise GitHubRepositoryError("GitHub returned HTTP 429 without a confirmed primary rate limit. Try again later.",
                                        stage=stage, kind="http_429")
        raise GitHubRepositoryError("GitHub forbids this request or the resource is unavailable.",
                                    stage=stage, kind="forbidden")
    if status in (401, 404):
        raise GitHubRepositoryError("Repository or branch is unavailable or not public.", stage=stage, kind="unavailable")
    if status != 200:
        raise GitHubRepositoryError(f"GitHub request failed (HTTP {status}).", stage=stage, kind="http_error")


def _read_bounded(response, limit: int, deadline: float) -> bytes:
    length = response.headers.get("Content-Length")
    if length is not None:
        try:
            size = int(length)
        except (ValueError, TypeError):
            raise GitHubRepositoryError("GitHub returned an invalid response length.") from None
        if size < 0 or size > limit:
            raise GitHubRepositoryError("GitHub response exceeds the allowed size.")
    data = bytearray()
    for chunk in response.iter_content(chunk_size=64 * 1024):
        if time.monotonic() > deadline:
            raise GitHubRepositoryError("GitHub request exceeded the time limit.")
        if chunk:
            if len(data) + len(chunk) > limit:
                raise GitHubRepositoryError("GitHub response exceeds the allowed size.")
            data.extend(chunk)
    if time.monotonic() > deadline:
        raise GitHubRepositoryError("GitHub request exceeded the time limit.")
    return bytes(data)


class GitHubRepositoryService:
    """Use as a context manager. An injected HTTP session remains caller-owned."""

    def __init__(self, session=None):
        self._owns_session = session is None
        self._session = session if session is not None else requests.Session()
        if self._owns_session:
            # Do not implicitly send credentials from .netrc or environment proxies.
            self._session.trust_env = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self._owns_session:
            self._session.close()

    def _get(self, url: str):
        return self._session.get(
            url, headers={"Accept": "application/vnd.github+json", "User-Agent": "VulnTriage",
                          "X-GitHub-Api-Version": "2022-11-28"},
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT), stream=True, allow_redirects=False,
        )

    def _json(self, url: str, stage: str = "") -> tuple[object, str]:
        import json

        try:
            response = self._get(url)
            try:
                _check_status(response, stage)
                body = _read_bounded(response, MAX_JSON_BYTES, time.monotonic() + DOWNLOAD_SECONDS)
                link = response.headers.get("Link", "")
                try:
                    return json.loads(body), link
                except (ValueError, UnicodeError):
                    raise GitHubRepositoryError("GitHub returned malformed JSON.", stage=stage,
                                                kind="invalid_response") from None
            finally:
                response.close()
        except requests.RequestException:
            raise GitHubRepositoryError("Unable to contact GitHub. Check the connection and retry.",
                                        stage=stage, kind="network") from None

    def get_metadata(self, repository: RepositoryRef) -> RepositoryMetadata:
        data, _ = self._json(_api_repo(repository))
        if (not isinstance(data, dict) or data.get("private") is not False
                or data.get("visibility", "public") != "public"
                or not isinstance(data.get("full_name"), str)
                or data["full_name"].casefold() != repository.full_name.casefold()):
            raise GitHubRepositoryError("Repository is not public or metadata is invalid.")
        return RepositoryMetadata(repository, _branch_name(data.get("default_branch")))

    def list_branches(self, repository: RepositoryRef) -> list[str]:
        base = _api_repo(repository) + "/branches"
        branches: list[str] = []
        for page in range(1, MAX_BRANCH_PAGES + 1):
            data, link = self._json(f"{base}?per_page=100&page={page}")
            if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
                raise GitHubRepositoryError("GitHub returned an invalid branch list.")
            for item in data:
                name = _branch_name(item.get("name"))
                if name not in branches:
                    branches.append(name)
            # Never request the URL supplied in Link. Construct the next page internally.
            if not re.search(r';\s*rel\s*=\s*"?next"?(?:\s*[,;]|\s*$)', link, re.IGNORECASE):
                return branches
            if not data:
                raise GitHubRepositoryError("GitHub returned invalid branch pagination.")
        raise GitHubRepositoryError("Repository exceeds the branch pagination limit.")

    def resolve_branch(self, repository: RepositoryRef, branch: str) -> str:
        branch = _branch_name(branch)
        data, _ = self._json(f"{_api_repo(repository)}/branches/{quote(branch, safe='')}", "branch_resolution")
        if not isinstance(data, dict) or not isinstance(data.get("commit"), dict):
            raise GitHubRepositoryError("GitHub returned an invalid branch response.", stage="branch_resolution")
        try:
            return _commit_sha(data["commit"].get("sha"))
        except GitHubRepositoryError as error:
            raise GitHubRepositoryError(str(error), stage="branch_resolution", kind="invalid_response") from None

    def download_archive(self, repository: RepositoryRef, commit_sha: str) -> bytes:
        sha = _commit_sha(commit_sha)
        url = f"{_api_repo(repository)}/zipball/{sha}"
        deadline = time.monotonic() + DOWNLOAD_SECONDS
        try:
            for redirects in range(MAX_REDIRECTS + 1):
                if time.monotonic() > deadline:
                    raise GitHubRepositoryError("GitHub download exceeded the time limit.")
                response = self._get(url)
                try:
                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("Location")
                        if not location or redirects == MAX_REDIRECTS:
                            raise GitHubRepositoryError("GitHub archive redirect limit exceeded or location missing.")
                        try:
                            destination = urljoin(url, location)
                        except ValueError:
                            raise GitHubRepositoryError("GitHub returned an unsafe archive redirect.") from None
                        url = _archive_redirect(destination)
                        continue
                    _check_status(response, "archive_download")
                    archive = _read_bounded(response, MAX_ARCHIVE_BYTES, deadline)
                    if not zipfile.is_zipfile(io.BytesIO(archive)):
                        raise GitHubRepositoryError("GitHub did not return a valid ZIP archive.")
                    return archive
                finally:
                    response.close()
        except GitHubRepositoryError as error:
            if not error.stage:
                error.stage = "archive_download"
            raise
        except requests.RequestException:
            raise GitHubRepositoryError("Unable to download the GitHub archive. Check the connection and retry.",
                                        stage="archive_download", kind="network") from None
        raise GitHubRepositoryError("GitHub archive redirect limit exceeded.")

    def fetch_snapshot(self, url: str, branch: str | None = None) -> RepositorySnapshot:
        repository = parse_repository_url(url)
        metadata = self.get_metadata(repository)
        selected = _branch_name(branch if branch is not None else metadata.default_branch)
        sha = self.resolve_branch(repository, selected)
        return RepositorySnapshot(metadata, selected, sha, self.download_archive(repository, sha))
