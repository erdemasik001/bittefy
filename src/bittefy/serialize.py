"""JSON-ready dicts for CLI output (and, later, the API)."""

from __future__ import annotations

from typing import Any, Optional

from bittefy.analysis import AnalysisReport
from bittefy.models import ArtifactDigest, Commitment, RebuildResult, Verification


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


def artifact_to_dict(a: Optional[ArtifactDigest]) -> Optional[dict[str, Any]]:
    if a is None:
        return None
    return {
        "algo": a.algo, "value": a.value, "file_count": a.file_count, "total_bytes": a.total_bytes,
        "mode": a.mode, "file_set": a.file_set,
        "manifest": [{"path": p, "sha256": s} for p, s in a.manifest],
    }


def rebuild_to_dict(r: Optional[RebuildResult]) -> Optional[dict[str, Any]]:
    if r is None:
        return None
    return {
        "status": r.status, "attempted": r.attempted, "reason": r.reason, "recipe": r.recipe,
        "image_digest": r.image_digest, "source": r.source, "output_path": r.output_path,
        "output_hash": r.output_hash, "exit_code": r.exit_code, "duration_s": r.duration_s,
        "log_excerpt": r.log_excerpt,
    }


def analysis_to_dict(r: Optional[AnalysisReport]) -> Optional[dict[str, Any]]:
    if r is None:
        return None
    return {
        "status": r.status,
        "files_scanned": r.files_scanned,
        "parse_errors": list(r.parse_errors),
        "findings": [
            {"rule_id": f.rule_id, "severity": f.severity.value, "file": f.file, "line": f.line, "evidence": f.evidence}
            for f in r.findings
        ],
    }


def verification_to_dict(v: Verification) -> dict[str, Any]:
    return {
        "id": v.id,
        "netuid": v.netuid,
        "hotkey": v.hotkey,
        "verdict": {
            "provenance": v.verdict.provenance.value,
            "reason": v.verdict.reason,
            "declared": v.verdict.declared,
            "computed": v.verdict.computed,
        },
        "commitment": commitment_to_dict(v.commitment) if v.commitment else None,
        "artifact": artifact_to_dict(v.artifact),
        "rebuild": rebuild_to_dict(v.rebuild),
        "behaviour": v.analysis.status if v.analysis else None,
        "analysis": analysis_to_dict(v.analysis),
        "verified_at": v.verified_at.isoformat(),
        "bittefy_version": v.bittefy_version,
    }
