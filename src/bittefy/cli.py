"""The ``bittefy`` command."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Optional, Sequence

from bittefy import __version__
from bittefy.chain import ChainClient, read_hotkey, read_subnet
from bittefy.chain.parsers import PARSERS
from bittefy.artifact.fetch import FetchFailed, HFSource
from bittefy.verify import verify
from bittefy.models import Commitment, Verification
from bittefy.serialize import commitment_to_dict, verification_to_dict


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


def _print_verification(v: Verification) -> None:
    c, a, vd = v.commitment, v.artifact, v.verdict
    print(f"verdict     {vd.provenance.value}")
    print(f"reason      {vd.reason}")
    print(f"subnet      {v.netuid}   hotkey {v.hotkey}")
    if c is not None:
        print(f"commitment  block {c.block}  uid {'-' if c.uid is None else c.uid}  {c.status.value}  parser={c.parser}")
        if c.source_ref is not None:
            r = c.source_ref
            print(f"source      {r.kind}:{r.repo}@{r.revision}" + (f"  file={r.path}" if r.path else ""))
    if c is not None and c.declared_hash is not None:
        print(f"scheme      {c.declared_hash.scheme.value}")
    if vd.declared or vd.computed:
        print(f"declared    {vd.declared or '-'}   (from chain)")
        print(f"computed    {vd.computed or '-'}   (from artifact)")
    if a is not None:
        print(f"artifact    {a.algo}:{a.value}  {a.file_count} files, {a.total_bytes:,} bytes, "
              f"{a.mode} mode, file set={a.file_set}")
        for path, sha in a.manifest:
            print(f"            {sha}  {path}")


# Exit codes: 0 match, 1 mismatch, 2 could not verify (missing, unpinned, ...), 3 transport error.
EXIT = {"ARTIFACT_MATCHES_COMMITMENT": 0, "VERIFIED": 0, "MISMATCH": 1, "REBUILD_MISMATCH": 1}


def cmd_verify(args: argparse.Namespace) -> int:
    source = HFSource()
    workdir = Path(args.workdir) if args.workdir else None
    try:
        with ChainClient(args.network) as client:
            v = verify(client, args.netuid, args.hotkey, source, mode=args.mode, block=args.block,
                       parser=args.parser, workdir=workdir)
    except FetchFailed as exc:
        print(f"error: could not fetch the artifact: {exc}", file=sys.stderr)
        print("no verdict was produced; this is a transport failure, not evidence about the artifact.\n"
              "retry, use --workdir to resume partial downloads, or set HF_HUB_DISABLE_XET=1 "
              "to download over plain HTTP", file=sys.stderr)
        return 3
    if args.json:
        json.dump(verification_to_dict(v), sys.stdout, indent=1)
        print()
    else:
        _print_verification(v)
    return EXIT.get(v.verdict.provenance.value, 2)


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

    vf = sub.add_parser("verify", help="verify one hotkey's committed artifact against the chain")
    vf.add_argument("--netuid", type=int, required=True)
    vf.add_argument("--hotkey", required=True)
    vf.add_argument("--network", default="finney")
    vf.add_argument("--block", type=int)
    vf.add_argument("--parser", choices=sorted(PARSERS))
    vf.add_argument("--mode", choices=["metadata", "download"], default="metadata",
                    help="metadata: trust the hub's LFS sha256 (fast); download: re-hash every byte")
    vf.add_argument("--workdir", help="keep downloads here instead of a temporary directory")
    vf.add_argument("--json", action="store_true")
    vf.set_defaults(func=cmd_verify)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
