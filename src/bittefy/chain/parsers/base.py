"""The parser protocol. Supporting a new subnet means adding one file that implements it."""

from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable

from bittefy.models import ParsedCommitment


@runtime_checkable
class CommitmentParser(Protocol):
    """Turns one commitment payload into structured fields.

    ``parse`` returns None when the payload is not in this parser's format.
    It must never raise on malformed input, and it must never touch the network.
    """

    name: str

    def parse(self, payload: bytes, *, hotkey: str) -> Optional[ParsedCommitment]: ...


def decode_utf8(payload: bytes) -> Optional[str]:
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return None
