import json

import pytest

from bittefy import cli

from .conftest import FakeSubtensor, entry


@pytest.fixture(autouse=True)
def fake_chain(monkeypatch):
    real = cli.ChainClient

    def make(network):
        return real(network, subtensor_factory=lambda n: FakeSubtensor(n))

    monkeypatch.setattr(cli, "ChainClient", make)


def test_subnet_table(capsys):
    assert cli.main(["chain", "commitments", "--netuid", "44"]) == 0
    out = capsys.readouterr().out
    assert "hf:Cargile/dunlin-790@" in out
    assert "UNPINNED" in out
    assert "UNPARSEABLE" in out
    assert "6 commitments:" in out


def test_live_filter_and_limit(capsys):
    cli.main(["chain", "commitments", "--netuid", "44", "--live", "--json"])
    rows = json.loads(capsys.readouterr().out)
    assert rows and all(r["uid"] is not None for r in rows)
    cli.main(["chain", "commitments", "--netuid", "44", "--limit", "1", "--json"])
    assert len(json.loads(capsys.readouterr().out)) == 1


def test_hotkey_json(capsys):
    hk = entry(37, "taoverse_pinned")["hotkey"]
    assert cli.main(["chain", "commitments", "--netuid", "37", "--hotkey", hk, "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)
    assert row["parser"] == "taoverse"
    assert row["source_ref"]["pinned"] is True
    assert row["declared_hash"] == {"scheme": "taoverse_secure_b64",
                                    "value": "GLlzjzpAFLhk7rlfEx/JcDC0FE/I2WBNdeCakmh446Y="}


def test_no_commitment(capsys):
    assert cli.main(["chain", "commitments", "--netuid", "37", "--hotkey", "5NOPE"]) == 1
    assert "NO_COMMITMENT" in capsys.readouterr().out


def test_bad_network_is_rejected():
    with pytest.raises(ValueError):
        cli.main(["chain", "commitments", "--netuid", "1", "--network", "mainnet"])
