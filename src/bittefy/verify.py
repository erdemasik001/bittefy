"""The verification pipeline: chain commitment -> artifact -> verdict.

Callers name a (netuid, hotkey). They never supply a hash: the declared hash
is read from the chain, and the artifact location comes from the same
commitment.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from bittefy import __version__
from bittefy.analysis import AnalysisReport, analyze_sources
from bittefy.analysis.report import MAX_FILE_BYTES, wanted
from bittefy.artifact.digest import FILE_SETS, hash_remote_files, make_digest, select_files
from bittefy.artifact.fetch import ArtifactMissing, ArtifactSource, RemoteFile
from bittefy.chain import ChainClient, read_hotkey
from bittefy.models import (
    ArtifactDigest,
    Commitment,
    RebuildResult,
    CommitmentStatus,
    FetchMode,
    HashScheme,
    Provenance,
    Verdict,
    Verification,
)
from bittefy.rebuild.build import MANIFEST_PATH, rebuild_commitment
from bittefy.rebuild.compare import UnsupportedScheme, compare, hashes_equal
from bittefy.rebuild.runner import Runner

TAOVERSE_SCHEMES = (HashScheme.TAOVERSE_SECURE, HashScheme.TAOVERSE_DIR)


def _result(netuid: int, hotkey: str, verdict: Verdict, *, commitment: Optional[Commitment] = None,
            artifact: Optional[ArtifactDigest] = None, analysis: Optional[AnalysisReport] = None,
            rebuild: Optional[RebuildResult] = None) -> Verification:
    return Verification(
        id=uuid.uuid4().hex,
        netuid=netuid,
        hotkey=hotkey,
        commitment=commitment,
        artifact=artifact,
        rebuild=rebuild,
        analysis=analysis,
        verdict=verdict,
        verified_at=datetime.now(timezone.utc),
        bittefy_version=__version__,
    )


def _candidate_file_sets(c: Commitment) -> list[str]:
    """taoverse's file set depends on what transformers downloads, so it is measured, not
    certain: try the measured rule first, then the whole repo. Every other scheme uses
    the whole repo, or the one file the commitment names."""
    dh = c.declared_hash
    if dh is not None and dh.scheme in TAOVERSE_SCHEMES and c.source_ref.path is None:
        return ["taoverse", "all"]
    return ["all"]


def analyze_remote(source: ArtifactSource, ref, files: list[RemoteFile], *,
                   workdir: Optional[Path] = None) -> AnalysisReport:
    """Static analysis of the repo's code and README at the pinned revision. Parsed, never run."""
    import shutil
    import tempfile

    targets = [f for f in files if wanted(f.path) and (f.size or 0) <= MAX_FILE_BYTES]
    sources: dict[str, str] = {}
    tmp = workdir or Path(tempfile.mkdtemp(prefix="bittefy-src-"))
    try:
        for f in targets:
            sources[f.path] = source.fetch_file(ref, f.path, tmp).read_text("utf-8", errors="replace")
    finally:
        if workdir is None:
            shutil.rmtree(tmp, ignore_errors=True)
    return analyze_sources(sources, [f.path for f in files])


def verify_commitment(c: Commitment, source: ArtifactSource, *, mode: FetchMode = "metadata",
                      workdir: Optional[Path] = None, analyze: bool = True,
                      runner: Optional[Runner] = None) -> Verification:
    """``runner``: rebuild the artifact when it declares a build. None skips the rebuild."""
    analysis: Optional[AnalysisReport] = None

    def done(prov: Provenance, reason: str, *, declared: Optional[str] = None, computed: Optional[str] = None,
             artifact: Optional[ArtifactDigest] = None, rebuild: Optional[RebuildResult] = None) -> Verification:
        return _result(c.netuid, c.hotkey, Verdict(prov, reason, declared, computed),
                       commitment=c, artifact=artifact, analysis=analysis, rebuild=rebuild)

    if c.status in (CommitmentStatus.SEALED, CommitmentStatus.FAILED):
        return done(Provenance.UNPARSEABLE, f"timelock payload is {c.status.value}; nothing readable to verify")
    if c.parsed is None:
        return done(Provenance.UNPARSEABLE, f"payload is not in the {c.parser} format")
    ref, declared = c.source_ref, c.declared_hash
    if ref is None:
        return done(Provenance.NOT_AN_ARTIFACT, f"well-formed {c.parsed.role or 'record'} commitment with no artifact")
    if not ref.pinned:
        return done(Provenance.UNPINNED,
                    f"{ref.kind}:{ref.repo}@{ref.revision} can change after the commitment; not fetched",
                    declared=declared.value if declared else None)
    if ref.kind != "hf":
        return done(Provenance.UNSUPPORTED_SOURCE, f"{ref.kind} artifacts are not fetched yet",
                    declared=declared.value if declared else None)

    try:
        files = source.list_files(ref)
        candidates = _candidate_file_sets(c)
        selections = {name: select_files(files, ref, name) for name in candidates}
        needed = {f.path: f for sel in selections.values() for f in sel}
        hashed = hash_remote_files(source, ref, list(needed.values()), mode=mode, workdir=workdir)
        if analyze:
            analysis = analyze_remote(source, ref, files, workdir=workdir)
    except ArtifactMissing as exc:
        return done(Provenance.ARTIFACT_MISSING, str(exc), declared=declared.value if declared else None)

    digests = {
        name: make_digest({f.path: hashed[f.path] for f in sel}, mode=mode, file_set=name)
        for name, sel in selections.items()
    }

    if declared is None:
        return done(Provenance.NO_DECLARED_HASH,
                    f"reachable at pinned revision {ref.revision[:12]}; the commitment declares no hash, "
                    "so integrity rests on the git commit sha alone",
                    artifact=digests[candidates[0]])

    computed_first = None
    for name in candidates:
        try:
            ok, computed = compare(declared, digests[name], c.hotkey)
        except UnsupportedScheme as exc:
            return done(Provenance.UNSUPPORTED_SOURCE, str(exc), declared=declared.value, artifact=digests[name])
        computed_first = computed_first or computed
        if ok:
            return _after_match(c, source, files, runner, workdir, done, declared=declared.value,
                                computed=computed, artifact=digests[name],
                                matched=f"{declared.scheme.value} matches ({name} file set, {mode} mode)")
    return done(Provenance.MISMATCH,
                f"{declared.scheme.value} on chain differs from the artifact at {ref.revision[:12]} "
                f"({', '.join(candidates)} file set(s), {mode} mode)",
                declared=declared.value, computed=computed_first, artifact=digests[candidates[0]])


def _after_match(c, source, files, runner, workdir, done, *, declared, computed, artifact, matched) -> Verification:
    """Axis 1 above ARTIFACT_MATCHES_COMMITMENT needs a rebuild that lands on the chain's hash."""
    declares_build = any(f.path == MANIFEST_PATH for f in files)
    if runner is None:
        why = (f"a build is declared ({MANIFEST_PATH}); rebuild not run" if declares_build
               else "no source is declared, so there is nothing to rebuild")
        return done(Provenance.ARTIFACT_MATCHES_COMMITMENT, f"{matched}; {why}",
                    declared=declared, computed=computed, artifact=artifact)
    r = rebuild_commitment(c, source, files, runner=runner, workdir=workdir)
    kw = dict(declared=declared, computed=computed, artifact=artifact, rebuild=r)
    if r.status == "built":
        if hashes_equal(declared, r.output_hash, c.declared_hash.scheme):
            return done(Provenance.VERIFIED, f"{matched}; {r.reason} and the rebuild reproduces the committed hash "
                                             f"bit for bit ({r.recipe}, {r.image_digest})", **kw)
        return done(Provenance.REBUILD_MISMATCH,
                    f"{matched}, but the declared source does not build it: rebuild gave {r.output_hash}", **kw)
    if r.status in ("failed", "invalid"):
        return done(Provenance.REBUILD_MISMATCH, f"{matched}, but {r.reason}", **kw)
    # not_declared / unsupported / unavailable: no evidence about the source either way
    return done(Provenance.ARTIFACT_MATCHES_COMMITMENT, f"{matched}; {r.reason}", **kw)


def verify(client: ChainClient, netuid: int, hotkey: str, source: ArtifactSource, *,
           mode: FetchMode = "metadata", block: Optional[int] = None, parser: Optional[str] = None,
           workdir: Optional[Path] = None, analyze: bool = True,
           runner: Optional[Runner] = None) -> Verification:
    """Verify one hotkey's current commitment on ``netuid``."""
    c = read_hotkey(client, netuid, hotkey, block=block, parser=parser)
    if c is None:
        return _result(netuid, hotkey, Verdict(Provenance.NO_COMMITMENT, "hotkey has no commitment on this subnet"))
    return verify_commitment(c, source, mode=mode, workdir=workdir, analyze=analyze, runner=runner)


__all__ = ["verify", "verify_commitment", "FILE_SETS"]
