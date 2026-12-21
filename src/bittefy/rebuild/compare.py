"""Comparing a hash declared on chain with one computed from the artifact.

The declared hash always comes from the chain (spec §3, core principle). Here it
is translated into the artifact's terms: Bittefy computes the same scheme the
subnet used, from the artifact's manifest, and compares the two strings.
"""

from __future__ import annotations

import hmac
from typing import Optional

from bittefy.artifact.digest import taoverse_dir_hash, taoverse_secure_hash
from bittefy.models import ArtifactDigest, DeclaredHash, HashScheme


class UnsupportedScheme(ValueError):
    pass


def comparable_hash(scheme: HashScheme, digest: ArtifactDigest, hotkey: str) -> str:
    """The artifact's hash in ``scheme``, ready to compare with the declared value."""
    if scheme is HashScheme.SHA256_FILE:
        if digest.file_count != 1:
            raise UnsupportedScheme(f"{scheme.value} needs exactly one file, got {digest.file_count}")
        return digest.manifest[0][1]
    if scheme is HashScheme.TAOVERSE_DIR:
        return taoverse_dir_hash(digest.manifest)
    if scheme is HashScheme.TAOVERSE_SECURE:
        return taoverse_secure_hash(taoverse_dir_hash(digest.manifest), hotkey)
    raise UnsupportedScheme(f"cannot compute {scheme.value} from an artifact manifest")


def hashes_equal(declared: str, computed: str, scheme: HashScheme) -> bool:
    if scheme is HashScheme.SHA256_FILE:  # hex: case-insensitive
        declared, computed = declared.lower(), computed.lower()
    return hmac.compare_digest(declared.encode(), computed.encode())


def compare(declared: DeclaredHash, digest: ArtifactDigest, hotkey: str) -> tuple[bool, Optional[str]]:
    """(matches, computed value in the declared scheme)."""
    computed = comparable_hash(declared.scheme, digest, hotkey)
    return hashes_equal(declared.value, computed, declared.scheme), computed
