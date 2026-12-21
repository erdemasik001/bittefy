"""Hashing artifacts: Bittefy's canonical digest plus the subnets' own schemes.

Canonical digest (spec Phase 2): sort files by path, sha256 each, join
``f"{path}\\0{sha256_hex}\\n"``, sha256 the result. Paths are part of it, so a
rename changes the digest (the taoverse scheme below does not have that property).
"""

from __future__ import annotations

import base64
import hashlib
import shutil
import tempfile
from pathlib import Path
from typing import Callable, Iterable, Optional

from bittefy.models import ArtifactDigest, FetchMode, SourceRef

from .fetch import ArtifactMissing, ArtifactSource, RemoteFile, require_pinned

CHUNK = 1 << 20

# File-selection rules. "taoverse" reproduces what transformers.from_pretrained
# pulls into a snapshot, as measured on 6/6 real SN37 commitments
# (docs/FINDINGS.md §3): every file except README.md and .gitattributes.
FILE_SETS: dict[str, Callable[[str], bool]] = {
    "all": lambda path: True,
    "taoverse": lambda path: path not in ("README.md", ".gitattributes"),
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_value(manifest: Iterable[tuple[str, str]]) -> str:
    h = hashlib.sha256()
    for path, sha in sorted(manifest):
        h.update(f"{path}\0{sha}\n".encode())
    return h.hexdigest()


def make_digest(entries: dict[str, tuple[str, int]], *, mode: FetchMode, file_set: str) -> ArtifactDigest:
    """``entries``: path -> (sha256 hex, size)."""
    manifest = tuple(sorted((p, sha) for p, (sha, _) in entries.items()))
    return ArtifactDigest(
        algo="sha256",
        value=canonical_value(manifest),
        file_count=len(manifest),
        total_bytes=sum(size for _, size in entries.values()),
        manifest=manifest,
        mode=mode,
        file_set=file_set,
    )


def hash_remote_files(source: ArtifactSource, ref: SourceRef, files: list[RemoteFile], *,
                      mode: FetchMode, workdir: Optional[Path] = None) -> dict[str, tuple[str, int]]:
    """path -> (sha256 hex, size) for ``files``.

    ``metadata`` mode trusts the hub's LFS sha256 where one exists and downloads
    only the rest (small, non-LFS files). ``download`` mode re-hashes every byte.
    Downloads go to ``workdir`` or to a temporary directory removed afterwards.
    """
    require_pinned(ref)
    out: dict[str, tuple[str, int]] = {}
    tmp = None
    try:
        for f in files:
            if mode == "metadata" and f.sha256:
                out[f.path] = (f.sha256.lower(), f.size or 0)
                continue
            if tmp is None:
                tmp = Path(tempfile.mkdtemp(prefix="bittefy-")) if workdir is None else workdir
            local = source.fetch_file(ref, f.path, tmp)
            out[f.path] = (sha256_file(local), local.stat().st_size)
    finally:
        if tmp is not None and workdir is None:
            shutil.rmtree(tmp, ignore_errors=True)
    return out


def select_files(files: list[RemoteFile], ref: SourceRef, file_set: str) -> list[RemoteFile]:
    """The files a scheme covers: the one named file, or a whole-repo rule."""
    if ref.path is not None:
        chosen = [f for f in files if f.path == ref.path]
        if not chosen:
            raise ArtifactMissing(f"{ref.path} is not in {ref.repo}@{ref.revision}")
        return chosen
    keep = FILE_SETS[file_set]
    return [f for f in files if keep(f.path)]


# --- taoverse (SN6/9/37) -------------------------------------------------------
# Reimplemented from macrocosm-os/taoverse storage/disk/utils.py and model/utils.py.


def walk_order(paths: Iterable[str]) -> list[str]:
    """Order ``paths`` the way os.walk visits them with sorted dirnames and filenames:
    a directory's own files first (sorted), then each subdirectory (sorted), recursively."""
    tree: dict = {}
    for p in paths:
        node = tree
        *dirs, name = p.split("/")
        for d in dirs:
            node = node.setdefault(("d", d), {})
        node[("f", name)] = p

    def visit(node: dict) -> list[str]:
        files = [node[k] for k in sorted(k for k in node if k[0] == "f")]
        for k in sorted(k for k in node if k[0] == "d"):
            files += visit(node[k])
        return files

    return visit(tree)


def _b64(digest: bytes) -> str:
    return base64.b64encode(digest).decode("utf-8")


def taoverse_dir_hash(manifest: Iterable[tuple[str, str]]) -> str:
    """b64(sha256(concat(b64(sha256(file)) for file in os.walk order))). Paths are not hashed."""
    by_path = dict(manifest)
    h = hashlib.sha256()
    for path in walk_order(by_path):
        h.update(_b64(bytes.fromhex(by_path[path])).encode())
    return _b64(h.digest())


def taoverse_secure_hash(dir_hash: str, hotkey: str) -> str:
    """b64(sha256(dir_hash + hotkey)): binds the model hash to the committing hotkey."""
    return _b64(hashlib.sha256((dir_hash + hotkey).encode()).digest())
