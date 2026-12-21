"""Watch mode: poll a subnet's commitments and verify each new or changed one.

The same pattern validators use: read the chain on an interval, act on what
changed. A commitment is identified by (commit block, raw payload), so a new
commit or a timelock reveal triggers a verification; an unchanged one does not.
With a registry, the last state is read back from it, so a restarted watcher
resumes instead of re-verifying the whole subnet.

NETWORK ACCESS: the chain (read-only) and the Hugging Face Hub, via the
injected client and source.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Optional

from bittefy.artifact.fetch import ArtifactSource, FetchFailed
from bittefy.chain import ChainClient, read_subnet
from bittefy.models import Commitment, Verification
from bittefy.verify import verify_commitment


def fingerprint(c: Commitment) -> tuple:
    return (c.block, c.raw.hex())


@dataclass
class TickResult:
    block: Optional[int]
    seen: int = 0
    new: int = 0
    changed: int = 0
    verified: list = field(default_factory=list)  # Verification
    failed: list = field(default_factory=list)  # (hotkey, error)


class Watcher:
    def __init__(self, client: ChainClient, netuid: int, source: ArtifactSource, *, store=None,
                 mode: str = "metadata", runner=None, parser: Optional[str] = None, live_only: bool = True,
                 workers: int = 4, verify_fn: Callable[..., Verification] = verify_commitment,
                 on_result: Optional[Callable[[Verification], None]] = None):
        self.client, self.netuid, self.source, self.store = client, netuid, source, store
        self.mode, self.runner, self.parser, self.live_only, self.workers = mode, runner, parser, live_only, workers
        self.verify_fn, self.on_result = verify_fn, on_result
        self.seen: dict[str, tuple] = store.fingerprints(netuid) if store is not None else {}

    def tick(self) -> TickResult:
        block = self.client.block
        rows = read_subnet(self.client, self.netuid, block=block, parser=self.parser)
        if self.live_only:
            rows = [c for c in rows if c.uid is not None]
        res = TickResult(block=block, seen=len(rows))
        todo = []
        for c in rows:
            prev = self.seen.get(c.hotkey)
            if prev == fingerprint(c):
                continue
            res.changed += prev is not None
            res.new += prev is None
            todo.append(c)

        def one(c: Commitment):
            try:
                return c, self.verify_fn(c, self.source, mode=self.mode, runner=self.runner), None
            except FetchFailed as exc:  # not a verdict: retried on the next tick
                return c, None, exc

        with ThreadPoolExecutor(max_workers=max(1, self.workers)) as pool:
            for c, v, err in pool.map(one, todo):
                if v is None:
                    res.failed.append((c.hotkey, str(err)))
                    continue
                if self.store is not None:
                    self.store.save(v)
                self.seen[c.hotkey] = fingerprint(c)
                res.verified.append(v)
                if self.on_result:
                    self.on_result(v)
        return res

    def run(self, *, interval: float = 60.0, max_ticks: Optional[int] = None,
            on_tick: Optional[Callable[[TickResult], None]] = None, sleep: Callable[[float], None] = time.sleep):
        n = 0
        while max_ticks is None or n < max_ticks:
            r = self.tick()
            if on_tick:
                on_tick(r)
            n += 1
            if max_ticks is None or n < max_ticks:
                sleep(interval)
