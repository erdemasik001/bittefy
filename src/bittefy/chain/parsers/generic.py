"""Fallback for formats Bittefy does not know: keep the raw bytes, extract nothing."""

from __future__ import annotations

from typing import Optional

from bittefy.models import ParsedCommitment


class GenericParser:
    name = "generic"

    def parse(self, payload: bytes, *, hotkey: str) -> Optional[ParsedCommitment]:
        return None  # always UNPARSEABLE; the raw payload is preserved on the Commitment
