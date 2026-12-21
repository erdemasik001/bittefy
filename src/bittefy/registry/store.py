"""Persistent registry of verifications (SQLite for dev; any SQLAlchemy URL for prod)."""

from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from bittefy.models import Verification
from bittefy.registry.models import Base, VerificationRow
from bittefy.serialize import verification_to_dict

ORIGINS = ("chain", "demo")


def _behaviour_kind(status: Optional[str]) -> Optional[str]:
    return None if status is None else status.split("(")[0]


def row_from(v: Verification, origin: str = "chain") -> VerificationRow:
    if origin not in ORIGINS:
        raise ValueError(f"origin must be one of {ORIGINS}")
    doc = verification_to_dict(v)
    a, c, r = v.analysis, v.commitment, v.rebuild
    ref = c.source_ref if c else None
    return VerificationRow(
        id=v.id, netuid=v.netuid, hotkey=v.hotkey, uid=c.uid if c else None, commit_block=c.block if c else None,
        provenance=v.verdict.provenance.value,
        behaviour=_behaviour_kind(a.status) if a else None,
        findings=len(a.findings) if a else 0,
        high_findings=sum(1 for f in a.findings if f.severity.value == "high") if a else 0,
        rebuild_status=r.status if r else None,
        repo=ref.repo if ref else None, revision=ref.revision if ref else None,
        origin=origin, verified_at=v.verified_at, document={**doc, "origin": origin},
    )


@dataclass(frozen=True)
class Page:
    items: list[dict]
    total: int
    limit: int
    offset: int


class Store:
    def __init__(self, url: str = "sqlite:///bittefy.db"):
        kw = {"connect_args": {"check_same_thread": False}} if url.startswith("sqlite") else {}
        self.engine = create_engine(url, future=True, **kw)
        Base.metadata.create_all(self.engine)
        self._session = sessionmaker(self.engine, expire_on_commit=False)
        self._lock = threading.Lock()  # SQLite allows one writer

    def ping(self) -> bool:
        with self._session() as s:
            s.execute(select(1))
        return True

    def save(self, v: Verification, *, origin: str = "chain") -> str:
        row = row_from(v, origin)
        with self._lock, self._session.begin() as s:
            s.merge(row)
        return row.id

    def clear_origin(self, origin: str) -> int:
        """Remove every row of one origin (used to re-seed demo cases idempotently)."""
        if origin == "chain":
            raise ValueError("refusing to delete chain verifications")
        with self._lock, self._session.begin() as s:
            return s.execute(delete(VerificationRow).where(VerificationRow.origin == origin)).rowcount

    def get(self, vid: str) -> Optional[dict]:
        with self._session() as s:
            row = s.get(VerificationRow, vid)
            return row.document if row else None

    def for_hotkey(self, hotkey: str, netuid: Optional[int] = None, limit: int = 20) -> list[dict]:
        q = select(VerificationRow).where(VerificationRow.hotkey == hotkey)
        if netuid is not None:
            q = q.where(VerificationRow.netuid == netuid)
        q = q.order_by(VerificationRow.verified_at.desc()).limit(limit)
        with self._session() as s:
            return [r.document for r in s.scalars(q)]

    def list(self, *, netuid: Optional[int] = None, provenance: Optional[str] = None,
             behaviour: Optional[str] = None, origin: Optional[str] = None, latest_only: bool = False,
             limit: int = 50, offset: int = 0) -> Page:
        q = select(VerificationRow)
        if netuid is not None:
            q = q.where(VerificationRow.netuid == netuid)
        if provenance:
            q = q.where(VerificationRow.provenance == provenance)
        if behaviour:
            q = q.where(VerificationRow.behaviour == behaviour)
        if origin:
            q = q.where(VerificationRow.origin == origin)
        if latest_only:
            q = q.where(VerificationRow.id.in_(self._latest_ids()))
        with self._session() as s:
            total = s.scalar(select(func.count()).select_from(q.subquery()))
            rows = s.scalars(q.order_by(VerificationRow.verified_at.desc(), VerificationRow.id)
                             .limit(limit).offset(offset))
            return Page([self._summary(r) for r in rows], total or 0, limit, offset)

    def _latest_ids(self):
        """The newest verification per (netuid, hotkey, origin): what a subnet looks like now."""
        newest = (select(VerificationRow.netuid, VerificationRow.hotkey, VerificationRow.origin,
                         func.max(VerificationRow.verified_at).label("t"))
                  .group_by(VerificationRow.netuid, VerificationRow.hotkey, VerificationRow.origin).subquery())
        return (select(VerificationRow.id)
                .join(newest, (VerificationRow.netuid == newest.c.netuid) & (VerificationRow.hotkey == newest.c.hotkey)
                      & (VerificationRow.origin == newest.c.origin) & (VerificationRow.verified_at == newest.c.t)))

    @staticmethod
    def _summary(r: VerificationRow) -> dict:
        return {
            "id": r.id, "netuid": r.netuid, "hotkey": r.hotkey, "uid": r.uid, "commit_block": r.commit_block,
            "provenance": r.provenance, "behaviour": r.document.get("behaviour"), "findings": r.findings,
            "high_findings": r.high_findings, "rebuild": r.rebuild_status, "repo": r.repo, "revision": r.revision,
            "origin": r.origin, "verified_at": r.verified_at.isoformat() if r.verified_at else None,
        }

    def summary(self, netuid: int, *, origin: str = "chain") -> dict:
        """Verdict distribution over each hotkey's latest verification on ``netuid``."""
        q = (select(VerificationRow).where(VerificationRow.netuid == netuid, VerificationRow.origin == origin,
                                           VerificationRow.id.in_(self._latest_ids())))
        with self._session() as s:
            rows = list(s.scalars(q))
        last: Optional[datetime] = max((r.verified_at for r in rows), default=None)
        rules: Counter = Counter()
        for r in rows:
            for f in (r.document.get("analysis") or {}).get("findings", []):
                rules[f["rule_id"]] += 1
        return {
            "netuid": netuid, "origin": origin, "hotkeys": len(rows),
            "provenance": dict(Counter(r.provenance for r in rows).most_common()),
            "behaviour": dict(Counter(r.behaviour or "NOT_ANALYSED" for r in rows).most_common()),
            "flagged_and_matching": sum(1 for r in rows if r.behaviour == "FLAGGED" and r.provenance in
                                        ("VERIFIED", "ARTIFACT_MATCHES_COMMITMENT")),
            "findings_by_rule": dict(rules.most_common()),
            "last_verified_at": last.isoformat() if last else None,
        }

    def fingerprints(self, netuid: int) -> dict[str, tuple]:
        """hotkey -> (commit block, raw payload hex) of its latest stored chain verification."""
        q = select(VerificationRow).where(VerificationRow.netuid == netuid, VerificationRow.origin == "chain",
                                          VerificationRow.id.in_(self._latest_ids()))
        with self._session() as s:
            out = {}
            for r in s.scalars(q):
                c = r.document.get("commitment") or {}
                out[r.hotkey] = (c.get("block"), c.get("raw_hex"))
            return out

    def subnets(self) -> list[dict]:
        q = (select(VerificationRow.netuid, VerificationRow.origin, func.count(),
                    func.count(func.distinct(VerificationRow.hotkey)), func.max(VerificationRow.verified_at))
             .group_by(VerificationRow.netuid, VerificationRow.origin).order_by(VerificationRow.netuid))
        with self._session() as s:
            return [{"netuid": n, "origin": o, "verifications": c, "hotkeys": h,
                     "last_verified_at": t.isoformat() if t else None} for n, o, c, h, t in s.execute(q)]

    def counts(self) -> dict:
        """For /metrics. Current state = each hotkey's latest verification (what the explorer shows);
        ``stored`` counts every row kept, history included."""
        latest = VerificationRow.id.in_(self._latest_ids())
        with self._session() as s:
            prov = s.execute(select(VerificationRow.netuid, VerificationRow.origin, VerificationRow.provenance,
                                    func.count()).where(latest).group_by(VerificationRow.netuid,
                                                                         VerificationRow.origin,
                                                                         VerificationRow.provenance)).all()
            beh = s.execute(select(VerificationRow.netuid, VerificationRow.origin, VerificationRow.behaviour,
                                   func.count()).where(latest).group_by(VerificationRow.netuid,
                                                                        VerificationRow.origin,
                                                                        VerificationRow.behaviour)).all()
            stored = s.execute(select(VerificationRow.netuid, VerificationRow.origin, func.count())
                               .group_by(VerificationRow.netuid, VerificationRow.origin)).all()
            docs = s.execute(select(VerificationRow.document).where(latest)).scalars().all()
        rules: Counter = Counter()
        for doc in docs:
            for f in (doc.get("analysis") or {}).get("findings", []):
                rules[(f["rule_id"], f["severity"])] += 1
        return {"provenance": prov, "behaviour": beh, "findings": rules, "stored": stored}
