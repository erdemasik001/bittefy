import pytest

from bittefy.chain.client import (
    READ_ALLOWLIST,
    ChainClient,
    ReadOnlyProxy,
    ReadOnlyViolation,
    validate_network,
    with_retry,
)

WRITE_METHODS = ["submit_call", "submit_shielded", "submit_signature", "execute", "execute_tool",
                 "register_wallet", "mine_pow_registration", "prepare_call", "multisig", "compose"]


@pytest.mark.parametrize("name", WRITE_METHODS)
def test_proxy_refuses_write_methods(fake_subtensor, name):
    with pytest.raises(ReadOnlyViolation):
        getattr(ReadOnlyProxy(fake_subtensor), name)


def test_proxy_blocks_submit_even_when_target_has_it(fake_subtensor):
    proxy = ReadOnlyProxy(fake_subtensor)
    with pytest.raises(ReadOnlyViolation):
        proxy.submit_call("anything")
    assert fake_subtensor.submitted == []


def test_proxy_allows_reads_and_wraps_snapshots(fake_subtensor):
    proxy = ReadOnlyProxy(fake_subtensor)
    assert proxy.block == fake_subtensor.block
    snap = proxy.at(None)
    assert isinstance(snap, ReadOnlyProxy)
    with pytest.raises(ReadOnlyViolation):
        snap.submit_call
    with pytest.raises(ReadOnlyViolation):
        proxy.block = 3


def test_allowlist_has_no_write_names():
    assert not READ_ALLOWLIST & set(WRITE_METHODS)


@pytest.mark.parametrize("net", ["finney", "test", "archive", "local", "ws://127.0.0.1:9944", "wss://x"])
def test_networks(net):
    assert validate_network(net) == net


def test_bad_network():
    with pytest.raises(ValueError):
        validate_network("mainnet")


def test_retry_recovers_then_gives_up():
    calls, sleeps = [], []

    def flaky():
        calls.append(1)
        if len(calls) < 3:
            raise ConnectionError("down")
        return "ok"

    assert with_retry(flaky, attempts=3, sleep=sleeps.append) == "ok"
    assert sleeps == [1.0, 2.0]

    def always():
        raise ConnectionError("down")

    with pytest.raises(ConnectionError):
        with_retry(always, attempts=2, sleep=lambda s: None)


def test_retry_does_not_retry_bugs_or_violations():
    calls = []

    def bug():
        calls.append(1)
        raise ValueError("bad input")

    with pytest.raises(ValueError):
        with_retry(bug, attempts=3, sleep=lambda s: None)
    assert len(calls) == 1
    with pytest.raises(ReadOnlyViolation):
        with_retry(lambda: (_ for _ in ()).throw(ReadOnlyViolation("x")), sleep=lambda s: None)


def test_client_is_lazy_and_closes(fake_subtensor):
    made = []
    c = ChainClient("test", subtensor_factory=lambda n: made.append(n) or fake_subtensor)
    assert made == []
    assert c.block == fake_subtensor.block
    assert made == ["test"]
    with c:
        pass
    assert fake_subtensor.closed
