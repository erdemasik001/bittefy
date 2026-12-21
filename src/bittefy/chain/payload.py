"""Turning commitment storage values back into exact bytes.

Measured on finney with bittensor 11.3.15 (docs/FINDINGS.md §2):

* ``CommitmentOf`` fields arrive as one-key dicts, e.g. ``{"Raw109": "0x6e61…"}``.
  Raw and BigRaw values are always 0x-hex, so they map to bytes unambiguously.
* ``RevealedCommitments`` entries arrive as ``(text, reveal_block)``. The SDK core
  returns the stored ``Vec<u8>`` as a utf-8 string when it is valid utf-8, and
  as ``"0x" + hex`` otherwise. Known limitation: a valid-utf-8 payload that
  literally starts with ``0x`` followed by an even-length hex string cannot be
  told apart from the hex form.
* Revealed timelock payloads were SCALE-encoded by the committing SDK, so they
  start with a compact length prefix. We strip it only when the encoded length
  equals the remaining byte count exactly.
"""

from __future__ import annotations

import re
from typing import Any, Optional

_HEX_BODY = re.compile(r"^(?:[0-9a-fA-F]{2})*$")

HASH_VARIANTS = ("BlakeTwo256", "Sha256", "Keccak256", "ShaThree256")


def text_to_bytes(value: Any) -> bytes:
    """Bytes from a storage value the SDK may have rendered as utf-8 or 0x-hex."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, (list, tuple)):
        return bytes(int(b) for b in value)
    if isinstance(value, str):
        if value[:2] in ("0x", "0X") and _HEX_BODY.match(value[2:]):
            return bytes.fromhex(value[2:])
        return value.encode("utf-8")
    raise TypeError(f"cannot convert {type(value).__name__} to bytes")


def compact_prefix_len(data: bytes) -> Optional[tuple[int, int]]:
    """(prefix_size, encoded_length) of a SCALE compact integer at the start, or None."""
    if not data:
        return None
    mode = data[0] & 0b11
    if mode == 0:
        return 1, data[0] >> 2
    if mode == 1 and len(data) >= 2:
        return 2, int.from_bytes(data[:2], "little") >> 2
    if mode == 2 and len(data) >= 4:
        return 4, int.from_bytes(data[:4], "little") >> 2
    return None  # mode 3 (big integers) never prefixes a commitment-sized payload


def strip_compact_prefix(data: bytes) -> bytes:
    """Remove a SCALE compact length prefix if, and only if, it matches the rest exactly."""
    found = compact_prefix_len(data)
    if found is not None:
        size, length = found
        if length == len(data) - size:
            return data[size:]
    return data


def field_items(entry: Any) -> list[tuple[str, Any]]:
    """(variant, value) pairs from one decoded ``Data`` field."""
    if isinstance(entry, str) and entry:
        return [(entry, None)]
    if isinstance(entry, dict):
        return list(entry.items())
    return []


def fields_raw_bytes(fields: list) -> bytes:
    """Concatenated Raw*/BigRaw bytes of a CommitmentOf ``info.fields`` list."""
    out = b""
    for entry in fields:
        for variant, value in field_items(entry):
            if (variant.startswith("Raw") or variant == "BigRaw") and value is not None:
                out += text_to_bytes(value)
    return out


def fields_hash_text(fields: list) -> bytes:
    """Hash-only fields rendered like the SDK does (``sha256:0x…``, one per line)."""
    parts = []
    for entry in fields:
        for variant, value in field_items(entry):
            if variant in HASH_VARIANTS and value is not None:
                parts.append(f"{variant.lower()}:0x{text_to_bytes(value).hex()}")
    return "\n".join(parts).encode()


def has_variant(fields: list, name: str) -> bool:
    return any(variant == name for entry in fields for variant, _ in field_items(entry))
