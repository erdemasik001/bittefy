"""Parser registry: which parser reads which subnet.

To support a new subnet, write one module implementing ``CommitmentParser``
and register it here (or pass ``parser=`` explicitly).
"""

from __future__ import annotations

from typing import Optional

from bittefy.models import ParsedCommitment

from .base import CommitmentParser
from .generic import GenericParser
from .sn44 import SN44Parser
from .sn65 import SN65Parser
from .taoverse import TaoverseParser

PARSERS: dict[str, CommitmentParser] = {
    p.name: p for p in (TaoverseParser(), SN65Parser(), SN44Parser(), GenericParser())
}

# netuid -> parser name. Netuids get reassigned (SN9 and SN37 now belong to
# other subnets), so this mapping describes where each format was observed.
SUBNET_PARSERS: dict[int, str] = {6: "taoverse", 9: "taoverse", 37: "taoverse", 44: "sn44", 65: "sn65"}


def parser_for(netuid: int, override: Optional[str] = None) -> CommitmentParser:
    name = override or SUBNET_PARSERS.get(netuid, "generic")
    try:
        return PARSERS[name]
    except KeyError:
        raise ValueError(f"unknown parser {name!r}; known: {sorted(PARSERS)}") from None


def parse_payload(
    netuid: int, payload: bytes, hotkey: str, override: Optional[str] = None
) -> tuple[str, Optional[ParsedCommitment]]:
    """Parse with the subnet's parser. Returns (parser_name, parsed or None)."""
    parser = parser_for(netuid, override)
    try:
        parsed = parser.parse(payload, hotkey=hotkey)
    except Exception:  # a parser bug must not take down a whole subnet read
        parsed = None
    return parser.name, parsed


__all__ = ["CommitmentParser", "PARSERS", "SUBNET_PARSERS", "parser_for", "parse_payload"]
