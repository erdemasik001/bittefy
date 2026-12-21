"""Core data model (spec §4, revised per docs/FINDINGS.md §8)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Mapping, Optional

GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class CommitmentStatus(str, Enum):
    """Where an on-chain commitment is in its lifecycle."""

    PLAIN = "plain"  # committed in the clear (CommitmentOf, Raw/BigRaw fields)
    REVEALED = "revealed"  # timelock payload already decrypted by the chain
    SEALED = "sealed"  # timelock payload still waiting on drand: unreadable now
    FAILED = "failed"  # timelock reveal failed terminally


class HashScheme(str, Enum):
    """How a declared hash was computed. Different schemes are never comparable."""

    # taoverse (SN6/9/37): b64(sha256(dir_hash_b64 + hotkey_ss58))
    TAOVERSE_SECURE = "taoverse_secure_b64"
    # taoverse legacy 4-token form: the bare dir_hash_b64
    TAOVERSE_DIR = "taoverse_dir_b64"
    # sha256 of one file, lowercase hex (SN65)
    SHA256_FILE = "sha256_file_hex"
    # OCI image manifest digest, "sha256:<hex>" (SN44 private track)
    OCI_DIGEST = "oci_manifest_digest"


SourceKind = Literal["hf", "git", "oci", "url"]


@dataclass(frozen=True)
class SourceRef:
    """Where the committed artifact lives.

    ``revision`` is whatever the commitment says: it may be a branch name or
    missing. Use :attr:`pinned` before fetching anything; Bittefy never fetches
    an unpinned reference as if it were evidence.
    """

    kind: SourceKind
    repo: str
    revision: Optional[str] = None
    path: Optional[str] = None  # a single file inside the repo, when the commitment names one

    @property
    def pinned(self) -> bool:
        """True when the reference is content-addressed and cannot move."""
        if self.revision is None:
            return False
        if self.kind in ("hf", "git"):
            return bool(GIT_SHA_RE.match(self.revision))
        if self.kind == "oci":
            return bool(OCI_DIGEST_RE.match(self.revision))
        return False


@dataclass(frozen=True)
class DeclaredHash:
    """A hash read from the chain. Never accepted from a caller."""

    scheme: HashScheme
    value: str


@dataclass(frozen=True)
class ParsedCommitment:
    """What a parser extracts from one payload."""

    competition: Optional[str] = None
    source_ref: Optional[SourceRef] = None
    declared_hash: Optional[DeclaredHash] = None
    role: Optional[str] = None  # e.g. "miner", "validator"; None when the format has no roles
    extra: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Commitment:
    """One hotkey's current commitment on one subnet, as read from the chain."""

    netuid: int
    hotkey: str  # ss58
    uid: Optional[int]  # None once the hotkey is deregistered
    block: int  # block the visible payload was written (or revealed) at
    status: CommitmentStatus
    raw: bytes  # payload bytes exactly as stored (SCALE prefix included, if any)
    payload: bytes  # raw with a matching SCALE compact length prefix stripped
    parser: str  # which parser produced the fields below: "taoverse" | "sn65" | "sn44" | "generic"
    parsed: Optional[ParsedCommitment] = None  # None => UNPARSEABLE (or sealed)

    @property
    def competition(self) -> Optional[str]:
        return self.parsed.competition if self.parsed else None

    @property
    def source_ref(self) -> Optional[SourceRef]:
        return self.parsed.source_ref if self.parsed else None

    @property
    def declared_hash(self) -> Optional[DeclaredHash]:
        return self.parsed.declared_hash if self.parsed else None
