"""Fetching artifacts at an exact, content-addressed revision.

NETWORK ACCESS: :class:`HFSource` talks to the Hugging Face Hub. Everything
else in Bittefy depends only on the :class:`ArtifactSource` protocol, so tests
plug in an in-memory source.

A reference that is not pinned (a branch name, or no revision) is refused
before any request is made: fetching ``main`` would verify whatever is there
today, not what was committed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Protocol

from bittefy.models import SourceRef


class ArtifactMissing(Exception):
    """The repo, revision or file cannot be reached (deleted, private, gated, rewritten)."""


class UnpinnedReference(ValueError):
    """Refused: the reference can move, so fetching it proves nothing."""


@dataclass(frozen=True)
class RemoteFile:
    path: str
    size: Optional[int]
    sha256: Optional[str]  # hex, from the hub's LFS metadata; None for non-LFS files


def require_pinned(ref: SourceRef) -> None:
    if not ref.pinned:
        raise UnpinnedReference(f"{ref.kind}:{ref.repo}@{ref.revision} is not a content-addressed revision")


class ArtifactSource(Protocol):
    def list_files(self, ref: SourceRef) -> list[RemoteFile]: ...

    def fetch_file(self, ref: SourceRef, path: str, dest: Path) -> Path:
        """Download one file at ``ref.revision`` under ``dest``; return its local path."""
        ...


class HFSource:
    """Hugging Face Hub, model repos only (every format Bittefy parses today uses model repos)."""

    def __init__(self, *, token: Optional[str] = None, timeout: float = 30.0, api=None, downloader=None):
        if api is None or downloader is None:
            from huggingface_hub import HfApi, hf_hub_download

            api = api or HfApi()
            downloader = downloader or hf_hub_download
        self._api = api
        self._download = downloader
        self._token = token
        self._timeout = timeout

    @staticmethod
    def _missing_errors() -> tuple[type[BaseException], ...]:
        from huggingface_hub import errors as e

        # GatedRepoError subclasses RepositoryNotFoundError; private repos also raise it.
        return (e.RepositoryNotFoundError, e.RevisionNotFoundError, e.DisabledRepoError,
                e.RemoteEntryNotFoundError, e.EntryNotFoundError)

    def list_files(self, ref: SourceRef) -> list[RemoteFile]:
        require_pinned(ref)
        try:
            info = self._api.model_info(ref.repo, revision=ref.revision, files_metadata=True,
                                        timeout=self._timeout, token=self._token)
        except self._missing_errors() as exc:
            raise ArtifactMissing(f"{ref.repo}@{ref.revision}: {type(exc).__name__}") from exc
        if getattr(info, "sha", ref.revision) != ref.revision:
            raise ArtifactMissing(f"hub resolved {ref.repo}@{ref.revision} to a different commit {info.sha}")
        return [
            RemoteFile(path=s.rfilename, size=s.size, sha256=s.lfs.sha256 if s.lfs else None)
            for s in info.siblings or []
        ]

    def fetch_file(self, ref: SourceRef, path: str, dest: Path) -> Path:
        require_pinned(ref)
        try:
            local = self._download(ref.repo, path, revision=ref.revision, cache_dir=str(dest), token=self._token)
        except self._missing_errors() as exc:
            raise ArtifactMissing(f"{ref.repo}@{ref.revision}/{path}: {type(exc).__name__}") from exc
        return Path(local)
