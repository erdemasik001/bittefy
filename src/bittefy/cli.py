"""The ``bittefy`` command."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import Any, Optional, Sequence

from bittefy import __version__
from bittefy.chain import ChainClient, read_hotkey, read_subnet
from bittefy.chain.parsers import PARSERS
from bittefy.models import Commitment


def commitment_to_dict(c: Commitment) -> dict[str, Any]:
    ref, dh = c.source_ref, c.declared_hash
    return {
        "netuid": c.netuid,
        "hotkey": c.hotkey,
        "uid": c.uid,
        "block": c.block,
        "status": c.status.value,
        "parser": c.parser,
        "parsed": c.parsed is not None,
        "role": c.parsed.role if c.parsed else None,
        "competition": c.competition,
        "source_ref": None if ref is None else {
            "kind": ref.kind, "repo": ref.repo, "revision": ref.revision, "path": ref.path, "pinned": ref.pinned,
        },
        "declared_hash": None if dh is None else {"scheme": dh.scheme.value, "value": dh.value},
        "extra": dict(c.parsed.extra) if c.parsed else {},
        "raw_hex": c.raw.hex(),
    }


def _short(value: Optional[str], n: int) -> str:
    if not value:
        return "-"
    return value if len(value) <= n else value[: n - 1] + "…"


def _row(c: Commitment) -> str:
    ref, dh = c.source_ref, c.declared_hash
    if c.parsed is None:
        source = f"UNPARSEABLE  {_short(c.payload.decode('utf-8', 'replace'), 48)!r}" if c.payload else c.status.value.upper()
    elif ref is None:
        source = f"(no artifact, role={c.parsed.role})"
    else:
        pin = "pinned" if ref.pinned else "UNPINNED"
        rev = _short(ref.revision, 12) if ref.revision else "-"
        source = f"{ref.kind}:{_short(ref.repo, 40)}@{rev} {pin}"
        if dh is not None:
            source += f"  {dh.scheme.value}={_short(dh.value, 14)}"
    uid = "-" if c.uid is None else str(c.uid)
    return f"{uid:>4}  {c.hotkey[:10]}…  {c.block:>9}  {c.status.value:<8}  {_short(c.competition, 12):<12}  {source}"


def cmd_chain_commitments(args: argparse.Namespace) -> int:
    with ChainClient(args.network) as client:
        if args.hotkey:
            c = read_hotkey(client, args.netuid, args.hotkey, block=args.block, parser=args.parser)
            rows = [c] if c else []
            if not rows and not args.json:
                print(f"NO_COMMITMENT: {args.hotkey} has no commitment on netuid {args.netuid}")
                return 1
        else:
            rows = read_subnet(client, args.netuid, block=args.block, parser=args.parser)
            if args.live:
                rows = [c for c in rows if c.uid is not None]
            if args.limit:
                rows = rows[: args.limit]

    if args.json:
        json.dump([commitment_to_dict(c) for c in rows], sys.stdout, indent=1)
        print()
        return 0

    print(f"{'uid':>4}  {'hotkey':<11}  {'block':>9}  {'status':<8}  {'competition':<12}  source")
    for c in rows:
        print(_row(c))
    counts = Counter(
        "unparseable" if c.parsed is None
        else "no-artifact" if c.source_ref is None
        else "pinned" if c.source_ref.pinned else "unpinned"
        for c in rows
    )
    print(f"\n{len(rows)} commitments: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bittefy", description="Verify artifacts committed on Bittensor subnets.")
    p.add_argument("--version", action="version", version=f"bittefy {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    chain = sub.add_parser("chain", help="read-only chain inspection").add_subparsers(dest="chain_cmd", required=True)
    cm = chain.add_parser("commitments", help="list commitments on a subnet, or one hotkey's commitment")
    cm.add_argument("--netuid", type=int, required=True)
    cm.add_argument("--hotkey", help="ss58 hotkey; omit to list the whole subnet")
    cm.add_argument("--network", default="finney", help="finney | test | archive | local | ws(s)://URL")
    cm.add_argument("--block", type=int, help="read at this block (needs an archive node for old blocks)")
    cm.add_argument("--parser", choices=sorted(PARSERS), help="override the subnet's parser")
    cm.add_argument("--live", action="store_true", help="only hotkeys still registered (uid present)")
    cm.add_argument("--limit", type=int, default=0)
    cm.add_argument("--json", action="store_true")
    cm.set_defaults(func=cmd_chain_commitments)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
