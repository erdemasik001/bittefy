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


def test_verify_command(monkeypatch, capsys):
    from .fakes import FakeHub

    monkeypatch.setattr(cli, "HFSource", lambda: FakeHub({}))
    hk = entry(65, "missing_uid89")["hotkey"]
    assert cli.main(["verify", "--netuid", "65", "--hotkey", hk]) == 2
    out = capsys.readouterr().out
    assert "ARTIFACT_MISSING" in out and "jacob361/ttt" in out

    hk = entry(44, "hf_branch_main")["hotkey"]
    assert cli.main(["verify", "--netuid", "44", "--hotkey", hk, "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["verdict"]["provenance"] == "UNPINNED"


def test_verify_transport_error_is_not_a_verdict(monkeypatch, capsys):
    from bittefy.artifact.fetch import FetchFailed

    class Broken:
        def list_files(self, ref):
            raise FetchFailed("list: timeout (after 4 attempts)")

    monkeypatch.setattr(cli, "HFSource", lambda: Broken())
    hk = entry(65, "demo_uid220")["hotkey"]
    assert cli.main(["verify", "--netuid", "65", "--hotkey", hk]) == 3
    err = capsys.readouterr().err
    assert "no verdict was produced" in err


def test_analyze_command(capsys):
    from pathlib import Path

    fix = Path(__file__).parent / "fixtures" / "analysis"
    assert cli.main(["analyze", str(fix / "sn44_pattern")]) == 1
    out = capsys.readouterr().out
    assert "FLAGGED(" in out and "PLACEHOLDER_MODEL" in out
    assert cli.main(["analyze", str(fix / "clean_miner"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "CLEAN"
    assert cli.main(["analyze", "/no/such/path"]) == 2
