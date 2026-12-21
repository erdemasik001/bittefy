"""Reading commitments: one hotkey, or a whole subnet, pinned to one block.

Two storage maps are combined, as the SDK's ``NeuronCommitment`` does:

* ``Commitments.CommitmentOf(netuid, hotkey) -> {deposit, block, info: {fields}}``
  holds plaintext (Raw/BigRaw) fields, or a sealed timelock payload.
* ``Commitments.RevealedCommitments(netuid, hotkey) -> [(bytes, reveal_block)]``
  holds chain-decrypted timelock payloads, oldest first (at most 10). The chain
  drops the CommitmentOf entry once a sealed payload is fully revealed.

The visible payload is the latest reveal at or after the commit block, or else
the plaintext fields. This mirrors ``bittensor.metagraph.NeuronCommitment.value``.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional

from bittefy.models import Commitment, CommitmentStatus

from .client import ChainClient
from .parsers import parse_payload, parser_for
from .payload import (
    fields_hash_text,
    fields_raw_bytes,
    has_variant,
    strip_compact_prefix,
    text_to_bytes,
)


def build_commitment(
    netuid: int,
    hotkey: str,
    *,
    uid: Optional[int],
    commitment_of: Optional[dict],
    revealed: Optional[Iterable[Any]],
    parser: Optional[str] = None,
) -> Optional[Commitment]:
    """Combine the two storage values for one hotkey. None when it has no commitment."""
    reveals = [(text_to_bytes(data), int(block)) for data, block in (revealed or [])]
    if not commitment_of and not reveals:
        return None

    fields = list(((commitment_of or {}).get("info") or {}).get("fields") or [])
    commit_block = int((commitment_of or {}).get("block") or 0) if commitment_of else None

    visible = [
        (data, block) for data, block in reveals if commit_block is None or block >= commit_block
    ]
    if visible:
        raw, reveal_block = visible[-1]
        status = CommitmentStatus.REVEALED
        block = commit_block if commit_block is not None else reveal_block
        payload = strip_compact_prefix(raw)
    else:
        raw = fields_raw_bytes(fields) or fields_hash_text(fields)
        block = commit_block or 0
        payload = raw
        if has_variant(fields, "TimelockRevealFailed"):
            status = CommitmentStatus.FAILED
        elif has_variant(fields, "TimelockEncrypted"):
            status = CommitmentStatus.SEALED
        else:
            status = CommitmentStatus.PLAIN

    parser_name, parsed = parser_for(netuid, parser).name, None
    if status in (CommitmentStatus.PLAIN, CommitmentStatus.REVEALED) and payload:
        parser_name, parsed = parse_payload(netuid, payload, hotkey, parser)

    return Commitment(
        netuid=netuid,
        hotkey=hotkey,
        uid=uid,
        block=block,
        status=status,
        raw=raw,
        payload=payload,
        parser=parser_name,
        parsed=parsed,
    )


def _storage():
    from bittensor._generated import storage as st

    return st


def read_hotkey(client: ChainClient, netuid: int, hotkey: str, *, block: Optional[int] = None,
                parser: Optional[str] = None) -> Optional[Commitment]:
    """The current commitment of one hotkey, or None (spec verdict NO_COMMITMENT)."""
    st = _storage()
    view = client.snapshot(block)
    commitment_of = client.read(lambda: view.query(st.Commitments.CommitmentOf, [netuid, hotkey]))
    revealed = client.read(lambda: view.query(st.Commitments.RevealedCommitments, [netuid, hotkey]))
    uid = client.read(lambda: view.query(st.SubtensorModule.Uids, [netuid, hotkey]))
    return build_commitment(
        netuid, hotkey, uid=None if uid is None else int(uid),
        commitment_of=commitment_of or None, revealed=revealed, parser=parser,
    )


def read_subnet(client: ChainClient, netuid: int, *, block: Optional[int] = None,
                parser: Optional[str] = None) -> list[Commitment]:
    """Every commitment on a subnet, newest first. Includes deregistered hotkeys (uid None)."""
    st = _storage()
    view = client.snapshot(block)
    committed = dict(client.read(lambda: list(view.query_map(st.Commitments.CommitmentOf, [netuid]))))
    revealed = dict(client.read(lambda: list(view.query_map(st.Commitments.RevealedCommitments, [netuid]))))
    uids = {str(hk): int(u) for hk, u in client.read(lambda: list(view.query_map(st.SubtensorModule.Uids, [netuid])))}

    out = []
    for hotkey in set(committed) | set(revealed):
        c = build_commitment(
            netuid, str(hotkey), uid=uids.get(str(hotkey)),
            commitment_of=committed.get(hotkey), revealed=revealed.get(hotkey), parser=parser,
        )
        if c is not None:
            out.append(c)
    out.sort(key=lambda c: (c.block, c.hotkey), reverse=True)
    return out
