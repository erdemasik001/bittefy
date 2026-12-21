"""An in-memory artifact source standing in for the Hugging Face Hub."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional

from bittefy.artifact.fetch import ArtifactMissing, RemoteFile, require_pinned
from bittefy.models import SourceRef


class FakeHub:
    """repos: {(repo, revision): {path: bytes}}. ``lfs`` paths report a sha256 in metadata.

    ``lie`` maps path -> bytes the metadata should claim instead of the real content,
    to model a hub whose LFS metadata does not match what it serves.
    """

    def __init__(self, repos: dict, *, lfs: frozenset = frozenset(), lie: Optional[dict] = None):
        self.repos = repos
        self.lfs = lfs
        self.lie = lie or {}
        self.listed: list[SourceRef] = []
        self.downloaded: list[str] = []

    def _repo(self, ref: SourceRef) -> dict:
        try:
            return self.repos[(ref.repo, ref.revision)]
        except KeyError:
            raise ArtifactMissing(f"{ref.repo}@{ref.revision}: RepositoryNotFoundError") from None

    def list_files(self, ref: SourceRef) -> list[RemoteFile]:
        require_pinned(ref)
        self.listed.append(ref)
        out = []
        for path, data in self._repo(ref).items():
            claimed = self.lie.get(path, data)
            sha = hashlib.sha256(claimed).hexdigest() if path in self.lfs else None
            out.append(RemoteFile(path, len(data), sha))
        return out

    def fetch_file(self, ref: SourceRef, path: str, dest: Path) -> Path:
        require_pinned(ref)
        data = self._repo(ref)[path]
        self.downloaded.append(path)
        local = dest / ref.revision / path
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(data)
        return local
