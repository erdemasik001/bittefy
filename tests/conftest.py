"""Offline fakes for chain tests. Nothing here opens a network connection."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
STORAGE = json.loads((FIXTURES / "storage.json").read_text())


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    """Fail loudly if any test tries to open a socket."""

    def guard(*args, **kwargs):
        raise RuntimeError("tests must not touch the network")

    monkeypatch.setattr(socket.socket, "connect", guard)
    monkeypatch.setattr(socket, "create_connection", guard)


def entry(netuid: int, label: str) -> dict[str, Any]:
    return STORAGE["subnets"][str(netuid)][label]


class FakeView:
    """Serves the recorded storage like a block-pinned SDK snapshot."""

    def __init__(self, storage: dict = STORAGE):
        self.block = storage["block"]
        self.calls: list[tuple] = []
        self._subnets = {int(n): list(s.values()) for n, s in storage["subnets"].items()}

    def _rows(self, netuid: int) -> list[dict]:
        return self._subnets.get(netuid, [])

    def query_map(self, item, params):
        self.calls.append(("query_map", item.name, tuple(params)))
        (netuid,) = params
        rows = self._rows(netuid)
        if item.name == "CommitmentOf":
            return [(r["hotkey"], r["commitment_of"]) for r in rows if r["commitment_of"]]
        if item.name == "RevealedCommitments":
            return [(r["hotkey"], [tuple(e) for e in r["revealed"]]) for r in rows if r["revealed"]]
        if item.name == "Uids":
            return [(r["hotkey"], r["uid"]) for r in rows if r["uid"] is not None]
        raise AssertionError(f"unexpected storage map {item}")

    def query(self, item, params):
        self.calls.append(("query", item.name, tuple(params)))
        netuid, hotkey = params
        row = next((r for r in self._rows(netuid) if r["hotkey"] == hotkey), None)
        if row is None:
            return None
        if item.name == "CommitmentOf":
            return row["commitment_of"]
        if item.name == "RevealedCommitments":
            return [tuple(e) for e in row["revealed"]] or None
        if item.name == "Uids":
            return row["uid"]
        raise AssertionError(f"unexpected storage item {item}")


class FakeSubtensor:
    """Stands in for bittensor.Subtensor, including its write methods."""

    def __init__(self, network: str = "finney", view: FakeView | None = None):
        self.network = network
        self.view = view or FakeView()
        self.block = self.view.block
        self.closed = False
        self.submitted = []

    def at(self, block=None):
        return self.view

    def close(self):
        self.closed = True

    def submit_call(self, *a, **kw):  # must be unreachable through the proxy
        self.submitted.append((a, kw))


@pytest.fixture
def fake_subtensor() -> FakeSubtensor:
    return FakeSubtensor()


@pytest.fixture
def client(fake_subtensor):
    from bittefy.chain import ChainClient

    return ChainClient("finney", subtensor_factory=lambda network: fake_subtensor)
