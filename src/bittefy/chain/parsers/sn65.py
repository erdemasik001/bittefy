"""SN65 (True Performance Network) format: one JSON object per commitment.

Observed on finney (docs/FINDINGS.md §4), spec versions 1-3:

    {"spec": 3, "competition_id": "tpn-010", "repository": "ns/name",
     "file": "model.gguf", "file_sha256": "<64 hex>",
     "huggingface_revision": "<40 hex>", "runs": [...]}

Older specs carry ``max_memory`` and ``claims`` instead of ``runs``; those
fields do not matter for provenance and go to ``extra``.
"""

from __future__ import annotations

import json
import re
from typing import Optional

from bittefy.models import DeclaredHash, HashScheme, ParsedCommitment, SourceRef

from .base import decode_utf8

_SHA256_HEX = re.compile(r"^[0-9a-fA-F]{64}$")
_REQUIRED = ("repository", "file", "file_sha256", "huggingface_revision")


class SN65Parser:
    name = "sn65"

    def parse(self, payload: bytes, *, hotkey: str) -> Optional[ParsedCommitment]:
        text = decode_utf8(payload)
        if text is None:
            return None
        try:
            obj = json.loads(text)
        except ValueError:
            return None
        if not isinstance(obj, dict) or not all(isinstance(obj.get(k), str) for k in _REQUIRED):
            return None
        if not _SHA256_HEX.match(obj["file_sha256"]) or "/" not in obj["repository"]:
            return None

        competition = obj.get("competition_id")
        return ParsedCommitment(
            competition=str(competition) if competition is not None else None,
            source_ref=SourceRef(
                kind="hf",
                repo=obj["repository"],
                revision=obj["huggingface_revision"] or None,
                path=obj["file"],
            ),
            declared_hash=DeclaredHash(HashScheme.SHA256_FILE, obj["file_sha256"].lower()),
            role="miner",
            extra={"spec": obj.get("spec")},
        )
