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
from bittefy.artifact.fetch import FetchFailed, HFSource, disable_xet
from bittefy.rebuild.recipes import RECIPES
from bittefy.rebuild.runner import DEFAULT_EPOCH, DockerRunner, RebuildUnavailable, pull_image
from bittefy.verify import verify
from bittefy.models import Commitment, Verification
from bittefy.analysis import AnalysisReport, analyze_path
from bittefy.serialize import analysis_to_dict, commitment_to_dict, verification_to_dict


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


def _print_findings(r: AnalysisReport, indent: str = "") -> None:
    for f in r.findings:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        print(f"{indent}{f.severity.value.upper():<6} {f.rule_id:<20} {loc}")
        print(f"{indent}       {f.evidence}")
    for e in r.parse_errors:
        print(f"{indent}parse error: {e}")


def _print_verification(v: Verification) -> None:
    c, a, vd = v.commitment, v.artifact, v.verdict
    print(f"provenance  {vd.provenance.value}")
    print(f"behaviour   {v.analysis.status if v.analysis else 'not analysed'}")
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
    r = v.rebuild
    if r is not None:
        print(f"rebuild     {r.status}: {r.reason}")
        if r.recipe:
            print(f"            recipe {r.recipe}  image {r.image_digest}  source {r.source}")
        if r.output_hash:
            print(f"rebuilt     {r.output_hash}   (from declared source)")
        if r.status in ("failed",) and r.log_excerpt:
            print("            build log (tail):")
            for line in r.log_excerpt.splitlines()[-15:]:
                print(f"              {line}")
    if v.analysis is not None and (v.analysis.findings or v.analysis.parse_errors):
        print("findings")
        _print_findings(v.analysis, indent="  ")


# Exit codes: 0 match, 1 mismatch, 2 could not verify (missing, unpinned, ...), 3 transport error.
EXIT = {"ARTIFACT_MATCHES_COMMITMENT": 0, "VERIFIED": 0, "MISMATCH": 1, "REBUILD_MISMATCH": 1}


def cmd_verify(args: argparse.Namespace) -> int:
    if args.no_xet:
        disable_xet()
    source = HFSource()
    workdir = Path(args.workdir) if args.workdir else None
    try:
        with ChainClient(args.network) as client:
            v = verify(client, args.netuid, args.hotkey, source, mode=args.mode, block=args.block,
                       parser=args.parser, workdir=workdir, analyze=not args.no_analyze,
                       runner=DockerRunner() if args.rebuild else None)
    except FetchFailed as exc:
        print(f"error: could not fetch the artifact: {exc}", file=sys.stderr)
        print("no verdict was produced; this is a transport failure, not evidence about the artifact.\n"
              "retry, use --workdir to resume partial downloads, or pass --no-xet "
              "to download over plain HTTP", file=sys.stderr)
        return 3
    if args.json:
        json.dump(verification_to_dict(v), sys.stdout, indent=1)
        print()
    else:
        _print_verification(v)
    return EXIT.get(v.verdict.provenance.value, 2)


def cmd_analyze(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if not path.exists():
        print(f"error: {path} does not exist", file=sys.stderr)
        return 2
    r = analyze_path(path)
    if args.json:
        json.dump(analysis_to_dict(r), sys.stdout, indent=1)
        print()
    else:
        print(f"behaviour   {r.status}   ({r.files_scanned} Python files scanned; code is parsed, never run)")
        _print_findings(r)
    return 1 if r.flagged else 0


def cmd_rebuild_pull(args: argparse.Namespace) -> int:
    """NETWORK: pull every recipe's pinned image (the only step that reaches a registry)."""
    for image in sorted({r.image for r in RECIPES.values()}):
        print(f"pulling {image}")
        pull_image(image)
    return 0


def cmd_rebuild_local(args: argparse.Namespace) -> int:
    from bittefy.rebuild.build import build_local

    src = Path(args.path)
    if not src.is_dir():
        print(f"error: {src} is not a directory", file=sys.stderr)
        return 2
    recipe = RECIPES[args.recipe]
    runner = DockerRunner()
    hashes = []
    from bittefy.artifact.digest import sha256_file
    for i in range(2 if args.twice else 1):
        try:
            outcome, output, n = build_local(src, recipe, Path(args.out), runner, source_date_epoch=args.epoch)
        except RebuildUnavailable as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 3
        if output is None:
            print(outcome.log[-3000:], file=sys.stderr)
            print(f"error: build failed (exit {outcome.exit_code}, {n} outputs)", file=sys.stderr)
            return 1
        hashes.append(sha256_file(output))
        print(f"build {i + 1}    {hashes[-1]}  {output}  ({outcome.duration_s:.1f}s)")
    print(f"recipe     {recipe.name}  image {recipe.image}  SOURCE_DATE_EPOCH={args.epoch}")
    if args.twice:
        same = len(set(hashes)) == 1
        print("deterministic: " + ("yes, both builds are identical" if same else "NO, the two builds differ"))
        return 0 if same else 1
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

    vf = sub.add_parser("verify", help="verify one hotkey's committed artifact against the chain")
    vf.add_argument("--netuid", type=int, required=True)
    vf.add_argument("--hotkey", required=True)
    vf.add_argument("--network", default="finney")
    vf.add_argument("--block", type=int)
    vf.add_argument("--parser", choices=sorted(PARSERS))
    vf.add_argument("--mode", choices=["metadata", "download"], default="metadata",
                    help="metadata: trust the hub's LFS sha256 (fast); download: re-hash every byte")
    vf.add_argument("--workdir", help="keep downloads here instead of a temporary directory")
    vf.add_argument("--no-xet", action="store_true",
                    help="download over plain HTTP instead of Xet storage (more reliable for multi-GB files)")
    vf.add_argument("--no-analyze", action="store_true", help="skip static analysis of the repo's code")
    vf.add_argument("--rebuild", action="store_true",
                    help="if the artifact declares a build (bittefy.build.json), rebuild it in a "
                         "network-isolated container and compare")
    vf.add_argument("--json", action="store_true")
    vf.set_defaults(func=cmd_verify)

    rb = sub.add_parser("rebuild", help="reproducible builds: pull the pinned images, or build a local tree")
    rbs = rb.add_subparsers(dest="rebuild_cmd", required=True)
    rbs.add_parser("pull", help="NETWORK: pull every recipe's digest-pinned image").set_defaults(func=cmd_rebuild_pull)
    lb = rbs.add_parser("local", help="build a local source tree exactly as a verifier will")
    lb.add_argument("path")
    lb.add_argument("--recipe", choices=sorted(RECIPES), default="python-wheel")
    lb.add_argument("--out", default="dist")
    lb.add_argument("--epoch", type=int, default=DEFAULT_EPOCH, help="SOURCE_DATE_EPOCH")
    lb.add_argument("--twice", action="store_true", help="build twice and check the hashes are identical")
    lb.set_defaults(func=cmd_rebuild_local)

    an = sub.add_parser("analyze", help="static analysis of a local directory or file (never executes it)")
    an.add_argument("path")
    an.add_argument("--json", action="store_true")
    an.set_defaults(func=cmd_analyze)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
