"""Immutable scan inputs shared by uploads and public GitHub snapshots."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from services.github_repository import RepositorySnapshot, parse_repository_url


@dataclass(frozen=True)
class ArchiveProvenance:
    source: str
    name: str
    archive_sha256: str
    repository_url: str = ""
    branch: str = ""
    commit_sha: str = ""


@dataclass(frozen=True)
class ProjectArchive:
    """Retain one immutable archive; never retain an extracted directory."""

    provenance: ArchiveProvenance
    archive_bytes: bytes

    @classmethod
    def from_upload(cls, uploaded) -> ProjectArchive:
        data = uploaded.getvalue()
        if not isinstance(data, bytes):
            raise ValueError("Archive content must be immutable bytes.")
        digest = hashlib.sha256(data).hexdigest()
        return cls(ArchiveProvenance("upload", uploaded.name, digest), data)

    @classmethod
    def from_github_snapshot(cls, snapshot: RepositorySnapshot) -> ProjectArchive:
        repository = snapshot.metadata.repository
        url = f"https://github.com/{repository.full_name}"
        if parse_repository_url(url) != repository or not re.fullmatch(r"[0-9a-f]{40}", snapshot.commit_sha):
            raise ValueError("Invalid GitHub snapshot identity.")
        if not isinstance(snapshot.archive_bytes, bytes) or not snapshot.branch:
            raise ValueError("Invalid GitHub snapshot content.")
        provenance = ArchiveProvenance(
            "github", repository.full_name, snapshot.archive_sha256, url, snapshot.branch, snapshot.commit_sha,
        )
        return cls(provenance, snapshot.archive_bytes)

    @property
    def name(self) -> str:
        return self.provenance.name

    @property
    def size(self) -> int:
        return len(self.archive_bytes)

    def getvalue(self) -> bytes:
        """Verify the retained bytes before each extraction or reuse."""
        if not isinstance(self.archive_bytes, bytes) or hashlib.sha256(self.archive_bytes).hexdigest() != self.provenance.archive_sha256:
            raise ValueError("The retained archive no longer matches its snapshot identity.")
        return self.archive_bytes

    @property
    def scan_identity(self) -> str:
        self.getvalue()
        p = self.provenance
        if p.source == "upload":
            return p.archive_sha256  # Preserve existing upload cache keys.
        if p.source != "github":
            raise ValueError("Unsupported archive source.")
        identity = "\0".join((p.source, p.repository_url.casefold(), p.branch, p.commit_sha, p.archive_sha256))
        return "github:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()
