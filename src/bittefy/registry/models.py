"""Registry schema: one row per verification.

The full verification document (``serialize.verification_to_dict``) is kept
as JSON, so the API returns exactly what the CLI prints with ``--json``. The
columns beside it exist only to filter and count.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, DateTime, Index, Integer, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class VerificationRow(Base):
    __tablename__ = "verifications"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    netuid: Mapped[int] = mapped_column(Integer, index=True)
    hotkey: Mapped[str] = mapped_column(String(64), index=True)
    uid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    commit_block: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    provenance: Mapped[str] = mapped_column(String(40), index=True)
    behaviour: Mapped[Optional[str]] = mapped_column(String(20), nullable=True, index=True)  # CLEAN|FLAGGED|NO_CODE
    findings: Mapped[int] = mapped_column(Integer, default=0)
    high_findings: Mapped[int] = mapped_column(Integer, default=0)
    rebuild_status: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    repo: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    revision: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    origin: Mapped[str] = mapped_column(String(16), default="chain", index=True)  # chain | demo
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    document: Mapped[dict] = mapped_column(JSON)

    __table_args__ = (Index("ix_netuid_hotkey_time", "netuid", "hotkey", "verified_at"),)
