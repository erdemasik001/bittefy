"""taoverse ModelId format, used by SN6, SN9 and SN37.

Read from macrocosm-os/taoverse ``model/data.py`` (``ModelId.to_compressed_str`` /
``from_compressed_str``), pinned version 1.4.1. See docs/FINDINGS.md §3.

    {namespace}:{name}:{commit}:{secure_hash}:{competition_id}

Legacy SN9 form, fewer than 5 tokens: ``{namespace}:{name}:{commit}:{hash}``,
where token 3 is the bare directory hash (no hotkey binding).
The literal string ``None`` marks an absent commit or hash.
"""

from __future__ import annotations

import re
from typing import Optional

from bittefy.models import DeclaredHash, HashScheme, ParsedCommitment, SourceRef

from .base import decode_utf8

_B64_SHA256 = re.compile(r"^[A-Za-z0-9+/]{43}=$")
# huggingface_hub's validate_repo_id allows [\w\-.] (so names may start with "_");
# taoverse itself does no validation. Stay at least as lenient as HF.
_HF_PART = re.compile(r"^[A-Za-z0-9_.-]+$")


def _opt(token: str) -> Optional[str]:
    return None if token in ("None", "") else token


class TaoverseParser:
    name = "taoverse"

    def parse(self, payload: bytes, *, hotkey: str) -> Optional[ParsedCommitment]:
        text = decode_utf8(payload)
        if text is None:
            return None
        tokens = text.split(":")
        if len(tokens) not in (4, 5):
            return None
        namespace, name = tokens[0], tokens[1]
        if not (_HF_PART.match(namespace) and _HF_PART.match(name)):
            return None
        commit = _opt(tokens[2])
        hash_token = _opt(tokens[3])
        if hash_token is not None and not _B64_SHA256.match(hash_token):
            return None

        if len(tokens) == 5:
            competition = tokens[4]
            if not competition:
                return None
            scheme = HashScheme.TAOVERSE_SECURE
        else:
            competition = "0"  # taoverse's default_competition_id for the legacy form
            scheme = HashScheme.TAOVERSE_DIR

        return ParsedCommitment(
            competition=competition,
            source_ref=SourceRef(kind="hf", repo=f"{namespace}/{name}", revision=commit),
            declared_hash=DeclaredHash(scheme, hash_token) if hash_token else None,
            extra={"legacy_format": len(tokens) == 4},
        )
