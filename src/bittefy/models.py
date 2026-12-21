"""Core data model (spec §4, revised per docs/FINDINGS.md §8)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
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


# --- Artifacts and verification (Phase 2) ---------------------------------------

FetchMode = Literal["metadata", "download"]


@dataclass(frozen=True)
class ArtifactDigest:
    """Bittefy's canonical, scheme-independent fingerprint of an artifact.

    ``value`` = sha256 over ``f"{path}\\0{sha256_hex}\\n"`` for every file, sorted by path.
    ``mode`` says where the per-file hashes came from: ``download`` (re-hashed
    locally from the bytes) or ``metadata`` (the hub's LFS sha256, with
    non-LFS files still downloaded and hashed locally).
    """

    algo: str
    value: str
    file_count: int
    total_bytes: int
    manifest: tuple[tuple[str, str], ...]  # (path, sha256 hex), sorted by path
    mode: FetchMode
    file_set: str  # which file-selection rule produced this manifest


@dataclass(frozen=True)
class RebuildResult:
    attempted: bool  # False: no build declared, or the build could not be started
    recipe: Optional[str]
    image_digest: Optional[str]  # repo@sha256:... never a tag
    output_hash: Optional[str]  # in the declared hash's scheme, comparable with it
    duration_s: float
    log_excerpt: str
    reason: str = ""  # why it was (not) attempted, or why it failed
    source: Optional[str] = None  # what was built: "artifact:<path>" or "git:<url>@<sha>"
    output_path: Optional[str] = None  # the artifact file the build reproduces
    exit_code: Optional[int] = None
    # not_declared | unsupported | unavailable: no evidence either way
    # invalid | failed: the declared build cannot reproduce the artifact
    # built: it ran; output_hash is the result
    status: str = "not_declared"


class Provenance(str, Enum):
    """Axis 1 of the verdict (spec §4, extended per docs/FINDINGS.md §8)."""

    VERIFIED = "VERIFIED"  # declared == artifact == rebuild (Phase 4)
    ARTIFACT_MATCHES_COMMITMENT = "ARTIFACT_MATCHES_COMMITMENT"
    MISMATCH = "MISMATCH"  # declared != artifact
    REBUILD_MISMATCH = "REBUILD_MISMATCH"  # Phase 4
    ARTIFACT_MISSING = "ARTIFACT_MISSING"  # repo, revision or file unreachable
    NO_COMMITMENT = "NO_COMMITMENT"
    UNPARSEABLE = "UNPARSEABLE"  # unknown format, or sealed/failed timelock payload
    UNPINNED = "UNPINNED"  # references a mutable location; integrity unverifiable by construction
    NO_DECLARED_HASH = "NO_DECLARED_HASH"  # pinned and reachable, but nothing on chain to compare against
    NOT_AN_ARTIFACT = "NOT_AN_ARTIFACT"  # well-formed record that commits no artifact (e.g. validator)
    UNSUPPORTED_SOURCE = "UNSUPPORTED_SOURCE"  # e.g. OCI images: not fetched yet


@dataclass(frozen=True)
class Verdict:
    provenance: Provenance
    reason: str
    declared: Optional[str] = None  # value from the chain, in its own scheme
    computed: Optional[str] = None  # value Bittefy computed, in the same scheme


@dataclass(frozen=True)
class Verification:
    id: str
    netuid: int
    hotkey: str
    commitment: Optional[Commitment]
    artifact: Optional[ArtifactDigest]
    rebuild: Optional[RebuildResult]
    analysis: Optional[Any]  # AnalysisReport, Phase 3
    verdict: Verdict
    verified_at: datetime
    bittefy_version: str
