"""Request schemas. The verify request carries no hash: Bittefy reads it from the chain."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

SS58 = r"^[1-9A-HJ-NP-Za-km-z]{46,48}$"


class VerifyRequest(BaseModel):
    # Unknown fields (a "hash", "declared_hash", "repo", ...) are rejected with 422, not ignored:
    # a caller must never believe it influenced what gets compared.
    model_config = ConfigDict(extra="forbid")

    netuid: int = Field(ge=0, le=65535)
    hotkey: str = Field(pattern=SS58)
