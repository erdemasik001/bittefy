"""Fetching artifacts at an exact, content-addressed revision.

NETWORK ACCESS: :class:`HFSource` talks to the Hugging Face Hub. Everything
else in Bittefy depends only on the :class:`ArtifactSource` protocol, so tests
plug in an in-memory source.

A reference that is not pinned (a branch name, or no revision) is refused
before any request is made: fetching ``main`` would verify whatever is there
today, not what was committed.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Protocol, TypeVar

from bittefy.models import SourceRef


def disable_xet() -> None:
    """Download over plain HTTP instead of Xet storage (Xet transfers can fail on long files)."""
    import os

    os.environ["HF_HUB_DISABLE_XET"] = "1"  # for a huggingface_hub not imported yet
    from huggingface_hub import constants

    constants.HF_HUB_DISABLE_XET = True  # read at call time by file_download

log = logging.getLogger(__name__)
T = TypeVar("T")


class ArtifactMissing(Exception):
    """The repo, revision or file cannot be reached (deleted, private, gated, rewritten)."""


class FetchFailed(Exception):
    """Transient transport failure that persisted through retries. Says nothing about the artifact."""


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

    def __init__(self, *, token: Optional[str] = None, timeout: float = 30.0, api=None, downloader=None,
                 attempts: int = 4, base_delay: float = 2.0, sleep: Callable[[float], None] = time.sleep):
        if api is None or downloader is None:
            from huggingface_hub import HfApi, hf_hub_download

            api = api or HfApi()
            downloader = downloader or hf_hub_download
        self._api = api
        self._download = downloader
        self._token = token
        self._timeout = timeout
        self._attempts = attempts
        self._base_delay = base_delay
        self._sleep = sleep

    def _with_retry(self, what: str, fn: Callable[[], T]) -> T:
        """Retry transport failures. "Not found" answers are final and never retried.

        A retried hf_hub_download resumes from the partial file in the cache dir.
        """
        missing = self._missing_errors()
        for attempt in range(1, self._attempts + 1):
            try:
                return fn()
            except missing:
                raise
            except (UnpinnedReference, TypeError, ValueError, KeyError, AttributeError):
                raise
            except Exception as exc:  # timeouts, connection resets, Xet/CAS transfer errors
                if attempt == self._attempts:
                    raise FetchFailed(f"{what}: {type(exc).__name__}: {exc} "
                                      f"(after {self._attempts} attempts)") from exc
                delay = self._base_delay * 2 ** (attempt - 1)
                log.warning("%s failed (%s); retry %d/%d in %.0fs", what, exc, attempt, self._attempts - 1, delay)
                self._sleep(delay)
        raise AssertionError("unreachable")

    @staticmethod
    def _missing_errors() -> tuple[type[BaseException], ...]:
        from huggingface_hub import errors as e

        # GatedRepoError subclasses RepositoryNotFoundError; private repos also raise it.
        return (e.RepositoryNotFoundError, e.RevisionNotFoundError, e.DisabledRepoError,
                e.RemoteEntryNotFoundError, e.EntryNotFoundError)

    def list_files(self, ref: SourceRef) -> list[RemoteFile]:
        require_pinned(ref)
        try:
            info = self._with_retry(f"list {ref.repo}@{ref.revision}", lambda: self._api.model_info(
                ref.repo, revision=ref.revision, files_metadata=True, timeout=self._timeout, token=self._token))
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
            local = self._with_retry(f"download {ref.repo}@{ref.revision}/{path}", lambda: self._download(
                ref.repo, path, revision=ref.revision, cache_dir=str(dest), token=self._token))
        except self._missing_errors() as exc:
            raise ArtifactMissing(f"{ref.repo}@{ref.revision}/{path}: {type(exc).__name__}") from exc
        return Path(local)
