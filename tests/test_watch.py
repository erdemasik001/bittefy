"""Watch mode: only new or changed commitments are verified; failures retry; a restart resumes."""

import hashlib
import json

import pytest

from bittefy import watch
from bittefy.artifact.fetch import FetchFailed
from bittefy.chain import build_commitment
from bittefy.demo import MemorySource
from bittefy.models import Provenance
from bittefy.registry import Store
from bittefy.verify import verify_commitment

REV = "2222222222222222222222222222222222222222"
A, B = "5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B", "5CfWovBMC8TGmvPzcteB69CV1KhFccdSNsE8VkV4mm7x4ur7"


def sn65(hotkey, data, *, block, uid=1, repo="m/repo"):
    payload = json.dumps({"spec": 3, "competition_id": "c", "repository": repo, "file": "w.gguf",
                          "file_sha256": hashlib.sha256(data).hexdigest(), "huggingface_revision": REV}).encode()
    prefix = ((len(payload) << 2) | 1).to_bytes(2, "little")
    return build_commitment(65, hotkey, uid=uid, commitment_of=None,
                            revealed=[("0x" + (prefix + payload).hex(), block)])


class Chain:
    def __init__(self):
        self.block, self.rows = 100, []


@pytest.fixture
def chain(monkeypatch):
    ch = Chain()
    monkeypatch.setattr(watch, "read_subnet", lambda client, netuid, block=None, parser=None: list(ch.rows))
    return ch


SRC = MemorySource({("m/repo", REV): {"w.gguf": b"weights"}}, lfs=frozenset({"w.gguf"}))


def counting_verify(calls):
    def f(c, source, **kw):
        calls.append(c.hotkey)
        return verify_commitment(c, source, **kw)
    return f


def test_first_tick_verifies_everything_then_only_changes(chain):
    calls = []
    chain.rows = [sn65(A, b"weights", block=10), sn65(B, b"other", block=11)]
    w = watch.Watcher(chain, 65, SRC, verify_fn=counting_verify(calls))
    r = w.tick()
    assert (r.new, r.changed, len(r.verified)) == (2, 0, 2) and sorted(calls) == sorted([A, B])
    verdicts = {v.hotkey: v.verdict.provenance for v in r.verified}
    assert verdicts == {A: Provenance.ARTIFACT_MATCHES_COMMITMENT, B: Provenance.MISMATCH}

    calls.clear()
    assert w.tick().verified == [] and calls == []  # nothing changed on chain

    chain.rows[1] = sn65(B, b"weights", block=20)  # B re-commits
    r = w.tick()
    assert (r.new, r.changed) == (0, 1) and calls == [B]
    assert r.verified[0].verdict.provenance is Provenance.ARTIFACT_MATCHES_COMMITMENT


def test_deregistered_hotkeys_are_skipped_unless_asked(chain):
    chain.rows = [sn65(A, b"weights", block=10, uid=None)]
    assert watch.Watcher(chain, 65, SRC).tick().seen == 0
    assert watch.Watcher(chain, 65, SRC, live_only=False).tick().seen == 1


def test_transport_failures_are_retried_next_tick(chain):
    attempts = []

    def flaky(c, source, **kw):
        attempts.append(c.hotkey)
        if len(attempts) == 1:
            raise FetchFailed("Xet transfer error")
        return verify_commitment(c, source, **kw)

    chain.rows = [sn65(A, b"weights", block=10)]
    w = watch.Watcher(chain, 65, SRC, verify_fn=flaky)
    r = w.tick()
    assert r.verified == [] and r.failed[0][0] == A
    r = w.tick()
    assert len(r.verified) == 1 and attempts == [A, A]


def test_restart_resumes_from_the_registry(chain, tmp_path):
    store = Store(f"sqlite:///{tmp_path / 'w.db'}")
    chain.rows = [sn65(A, b"weights", block=10), sn65(B, b"weights", block=11)]
    watch.Watcher(chain, 65, SRC, store=store).tick()
    assert store.list().total == 2

    calls = []
    chain.rows.append(sn65("5Ew3MyB15VprZrjQVkpQFj8okmc9xLDSEdNhqMMS5cXsqxDW", b"weights", block=12))
    r = watch.Watcher(chain, 65, SRC, store=store, verify_fn=counting_verify(calls)).tick()  # a new process
    assert calls == ["5Ew3MyB15VprZrjQVkpQFj8okmc9xLDSEdNhqMMS5cXsqxDW"] and r.new == 1
    assert store.list().total == 3


def test_run_sleeps_between_ticks_only(chain):
    chain.rows = [sn65(A, b"weights", block=10)]
    slept, ticks = [], []
    watch.Watcher(chain, 65, SRC).run(interval=30, max_ticks=3, on_tick=ticks.append, sleep=slept.append)
    assert len(ticks) == 3 and slept == [30, 30]
    assert [len(t.verified) for t in ticks] == [1, 0, 0]
