"""Commitment reading, driven by raw storage values recorded from finney (tests/fixtures/storage.json)."""

import pytest

from bittefy.chain import build_commitment, read_hotkey, read_subnet
from bittefy.models import CommitmentStatus, HashScheme

from .conftest import STORAGE, entry


def build(netuid, label, **kw):
    e = entry(netuid, label)
    return build_commitment(netuid, e["hotkey"], uid=e["uid"], commitment_of=e["commitment_of"],
                            revealed=[tuple(x) for x in e["revealed"]], **kw)


def test_sn37_plain_taoverse_demo_target():
    c = build(37, "taoverse_pinned")
    assert c.status is CommitmentStatus.PLAIN
    assert c.uid is None  # hotkey deregistered: SN37's netuid was reassigned
    assert c.block == 5876633
    assert c.parser == "taoverse"
    assert c.source_ref.repo == "Grayx/jpii_11"
    assert c.source_ref.revision == "fa3a6adedbf1080e8db94d8c85d7bbd46ef44da5"
    assert c.declared_hash.scheme is HashScheme.TAOVERSE_SECURE
    assert c.declared_hash.value == "GLlzjzpAFLhk7rlfEx/JcDC0FE/I2WBNdeCakmh446Y="
    assert c.raw == c.payload  # plaintext commitments carry no SCALE prefix


def test_sn37_junk_is_unparseable():
    c = build(37, "taoverse_bad")
    assert c.parser == "taoverse" and c.parsed is None
    assert c.payload.startswith(b"test:test:")


def test_sn9_variants():
    assert not build(9, "taoverse_commit_none").source_ref.pinned
    legacy = build(9, "taoverse_legacy_4tok")
    assert legacy.parsed is not None
    assert legacy.declared_hash.scheme is HashScheme.TAOVERSE_DIR


@pytest.mark.parametrize("label,repo,sha", [
    ("demo_uid220", "Lollab/tpn-genesis-s1", "2ba0f219e46e4c707504c447cf2310d2a067ddf5a4a92ca2ddb8f026a6372cb9"),
    ("demo_uid151", "Destilly/dq-001-3-2b-q8", "731a897649c5ba80121252fd1524cf100398b36022ed9a230a046519f2505ae9"),
    ("missing_uid89", "jacob361/ttt", "c29ac5b99434be42380417e5aff8a907228651a5285beb65f0a6d5098944a0eb"),
])
def test_sn65_revealed_demo_targets(label, repo, sha):
    c = build(65, label)
    assert c.status is CommitmentStatus.REVEALED
    assert c.raw != c.payload and c.payload.startswith(b"{")  # SCALE prefix stripped
    assert c.source_ref.repo == repo and c.source_ref.pinned
    assert c.declared_hash.scheme is HashScheme.SHA256_FILE and c.declared_hash.value == sha


def test_sn44_shapes():
    pinned = build(44, "hf_pinned_uid135")
    assert pinned.source_ref.repo == "Cargile/dunlin-790" and pinned.source_ref.pinned
    assert pinned.declared_hash is None

    branch = build(44, "hf_branch_main")
    assert branch.source_ref.revision == "main" and not branch.source_ref.pinned

    oci = build(44, "oci_private")
    assert oci.source_ref.kind == "oci" and oci.source_ref.pinned
    assert oci.declared_hash.scheme is HashScheme.OCI_DIGEST

    assert not build(44, "oci_bad_digest").source_ref.pinned
    validator = build(44, "validator_record")
    assert validator.parsed.role == "central_validator" and validator.source_ref is None
    assert build(44, "not_json").parsed is None


def test_latest_reveal_wins():
    e = entry(17, "generic_json")
    assert len(e["revealed"]) == 10  # the pallet keeps at most 10
    c = build(17, "generic_json")
    assert c.block == e["revealed"][-1][1]
    assert c.parser == "generic" and c.parsed is None


# --- status logic on synthetic storage --------------------------------------

def test_sealed_and_failed():
    tl = {"encrypted": "0x00", "reveal_round": 1}
    sealed = build_commitment(65, "hk", uid=1, revealed=None,
                              commitment_of={"block": 10, "info": {"fields": [{"TimelockEncrypted": tl}]}})
    assert sealed.status is CommitmentStatus.SEALED and sealed.parsed is None and sealed.parser == "sn65"
    failed = build_commitment(65, "hk", uid=1, revealed=None,
                              commitment_of={"block": 10, "info": {"fields": [{"TimelockRevealFailed": tl}]}})
    assert failed.status is CommitmentStatus.FAILED


def test_reveal_older_than_current_commit_is_ignored():
    c = build_commitment(37, "hk", uid=None, revealed=[("old", 5)],
                         commitment_of={"block": 10, "info": {"fields": [{"Raw3": "0x6e6577"}]}})
    assert c.status is CommitmentStatus.PLAIN and c.payload == b"new" and c.block == 10


def test_no_commitment():
    assert build_commitment(37, "hk", uid=None, commitment_of=None, revealed=None) is None


# --- readers through the fake chain -----------------------------------------

def test_read_subnet(client, fake_subtensor):
    rows = read_subnet(client, 44)
    assert len(rows) == len(STORAGE["subnets"]["44"])
    assert [r.block for r in rows] == sorted((r.block for r in rows), reverse=True)
    names = {name for _, name, _ in fake_subtensor.view.calls}
    assert names == {"CommitmentOf", "RevealedCommitments", "Uids"}


def test_read_hotkey(client):
    e = entry(65, "demo_uid220")
    c = read_hotkey(client, 65, e["hotkey"])
    assert c.uid == 220 and c.source_ref.repo == "Lollab/tpn-genesis-s1"
    assert read_hotkey(client, 65, "5NOPE") is None
