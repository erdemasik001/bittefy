"""SN44 (Score) format: one JSON object per commitment, with several shapes.

Observed on finney (docs/FINDINGS.md §4):

* public HF track: ``{"role": "miner", "model": "ns/name", "revision": "<sha or branch>",
  "chute_id", "slug", "hotkey", "element_id"}``. ``role`` is sometimes absent.
  There is no declared hash: provenance rests on the revision pin alone, and
  ``revision: "main"`` occurs on mainnet (UNPINNED).
* private docker track: ``{"role": "miner", "track": "private", "image_repo",
  "image_tag", "image_digest": "sha256:<hex>", "element_id", "hotkey"}``.
* validator and recovery records (``central_validator``, ``audit_validator``,
  ``miner_recover``): no artifact.

Several shapes embed a ``hotkey`` field. When it differs from the hotkey that
signed the commitment, the payload was copied from someone else; that is
recorded in ``extra["embedded_hotkey_mismatch"]``.
"""

from __future__ import annotations

import json
from typing import Optional

from bittefy.models import DeclaredHash, HashScheme, ParsedCommitment, SourceRef, OCI_DIGEST_RE

from .base import decode_utf8


def _str(obj: dict, key: str) -> Optional[str]:
    value = obj.get(key)
    return value if isinstance(value, str) and value else None


class SN44Parser:
    name = "sn44"

    def parse(self, payload: bytes, *, hotkey: str) -> Optional[ParsedCommitment]:
        text = decode_utf8(payload)
        if text is None:
            return None
        try:
            obj = json.loads(text)
        except ValueError:
            return None
        if not isinstance(obj, dict):
            return None

        extra: dict = {}
        embedded = _str(obj, "hotkey")
        if embedded is not None:
            extra["embedded_hotkey_mismatch"] = embedded != hotkey
        for key in ("chute_id", "slug", "track", "image_tag"):
            if _str(obj, key):
                extra[key] = obj[key]

        role = _str(obj, "role")
        competition = _str(obj, "element_id")
        model = _str(obj, "model")

        if model is not None:
            return ParsedCommitment(
                competition=competition,
                source_ref=SourceRef(kind="hf", repo=model, revision=_str(obj, "revision")),
                declared_hash=None,
                role=role or "miner",
                extra=extra,
            )

        if "image_repo" in obj or "image_digest" in obj:
            image_repo = _str(obj, "image_repo")
            digest = _str(obj, "image_digest")
            source = SourceRef(kind="oci", repo=image_repo, revision=digest) if image_repo else None
            declared = (
                DeclaredHash(HashScheme.OCI_DIGEST, digest)
                if digest and OCI_DIGEST_RE.match(digest)
                else None
            )
            return ParsedCommitment(
                competition=competition, source_ref=source, declared_hash=declared,
                role=role or "miner", extra=extra,
            )

        if role is not None or competition is not None:
            # Validator / recovery records: well-formed, but they commit no artifact.
            return ParsedCommitment(competition=competition, role=role, extra=extra)

        return None
