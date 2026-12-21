"""Verdicts end to end, with a fake chain and a fake hub. Includes the swap-attack fixture."""

import hashlib
import json

import pytest

from bittefy.artifact.digest import taoverse_dir_hash, taoverse_secure_hash
from bittefy.chain import build_commitment
from bittefy.models import Provenance
from bittefy.verify import verify, verify_commitment

from .conftest import entry
from .fakes import FakeHub

HK = "5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B"
REV = "50bc274aa6017c7b12e6f7da26fe906bc907a1a3"
ORIGINAL = b"GGUF original weights" * 100
TAMPERED = b"GGUF swapped weights!" * 100


def sn65(file_bytes_declared: bytes, *, revision: str = REV, repo: str = "Lollab/tpn-genesis-s1"):
    payload = json.dumps({
        "spec": 3, "competition_id": "tpn-010", "repository": repo, "file": "S1-Q8_0.gguf",
        "file_sha256": hashlib.sha256(file_bytes_declared).hexdigest(), "huggingface_revision": revision,
    }).encode()
    prefix = ((len(payload) << 2) | 1).to_bytes(2, "little")  # as a revealed timelock payload arrives
    return build_commitment(65, HK, uid=220, commitment_of=None, revealed=[("0x" + (prefix + payload).hex(), 100)])


def hub(content: bytes, **kw) -> FakeHub:
    return FakeHub({("Lollab/tpn-genesis-s1", REV): {"S1-Q8_0.gguf": content, ".gitattributes": b"*.gguf lfs"}},
                   lfs=frozenset({"S1-Q8_0.gguf"}), **kw)


# --- SN65: single-file sha256 ------------------------------------------------

@pytest.mark.parametrize("mode", ["metadata", "download"])
def test_match(mode):
    v = verify_commitment(sn65(ORIGINAL), hub(ORIGINAL), mode=mode)
    assert v.verdict.provenance is Provenance.ARTIFACT_MATCHES_COMMITMENT
    assert v.verdict.declared == v.verdict.computed == hashlib.sha256(ORIGINAL).hexdigest()
    assert v.artifact.file_count == 1 and v.artifact.mode == mode
    assert v.artifact.manifest == (("S1-Q8_0.gguf", hashlib.sha256(ORIGINAL).hexdigest()),)


@pytest.mark.parametrize("mode", ["metadata", "download"])
def test_swap_attack_is_a_mismatch(mode):
    """Miner commits H(original); the artifact the validator gets is different."""
    v = verify_commitment(sn65(ORIGINAL), hub(TAMPERED), mode=mode)
    assert v.verdict.provenance is Provenance.MISMATCH
    assert v.verdict.declared == hashlib.sha256(ORIGINAL).hexdigest()
    assert v.verdict.computed == hashlib.sha256(TAMPERED).hexdigest()


def test_download_mode_catches_lying_hub_metadata():
    """Metadata claims the original; the bytes served are tampered. Only download mode notices."""
    lying = hub(TAMPERED, lie={"S1-Q8_0.gguf": ORIGINAL})
    assert verify_commitment(sn65(ORIGINAL), lying, mode="metadata").verdict.provenance \
        is Provenance.ARTIFACT_MATCHES_COMMITMENT
    assert verify_commitment(sn65(ORIGINAL), lying, mode="download").verdict.provenance is Provenance.MISMATCH


def test_missing_repo_and_missing_file():
    v = verify_commitment(sn65(ORIGINAL, repo="jacob361/ttt"), hub(ORIGINAL))
    assert v.verdict.provenance is Provenance.ARTIFACT_MISSING
    assert "RepositoryNotFoundError" in v.verdict.reason
    empty = FakeHub({("Lollab/tpn-genesis-s1", REV): {"other.gguf": b"x"}})
    assert verify_commitment(sn65(ORIGINAL), empty).verdict.provenance is Provenance.ARTIFACT_MISSING


def test_unpinned_is_never_fetched():
    h = hub(ORIGINAL)
    v = verify_commitment(sn65(ORIGINAL, revision="main"), h)
    assert v.verdict.provenance is Provenance.UNPINNED
    assert h.listed == [] and h.downloaded == []


# --- taoverse ---------------------------------------------------------------

TAO_HK = "5CAxAUyJU6RyDshy1LLQQdYjDKEZzNDx3JGq1eZNYMXJ1PbV"
TAO_REV = "fa3a6adedbf1080e8db94d8c85d7bbd46ef44da5"
TAO_FILES = {"README.md": b"# model", ".gitattributes": b"*.bin lfs", "config.json": b'{"a": 1}',
             "model-00001-of-00002.safetensors": b"S1" * 500, "model-00002-of-00002.safetensors": b"S2" * 500}


def tao_commitment(secure: str):
    text = f"Grayx:jpii_11:{TAO_REV}:{secure}:4"
    return build_commitment(37, TAO_HK, uid=None, revealed=None,
                            commitment_of={"block": 5876633, "info": {"fields": [{f"Raw{len(text)}": "0x" + text.encode().hex()}]}})


def secure_for(paths):
    manifest = [(p, hashlib.sha256(TAO_FILES[p]).hexdigest()) for p in paths]
    return taoverse_secure_hash(taoverse_dir_hash(manifest), TAO_HK)


def tao_hub(files=TAO_FILES):
    return FakeHub({("Grayx/jpii_11", TAO_REV): files}, lfs=frozenset(p for p in files if p.endswith(".safetensors")))


def test_taoverse_match_uses_measured_file_set():
    declared = secure_for([p for p in TAO_FILES if p not in ("README.md", ".gitattributes")])
    v = verify_commitment(tao_commitment(declared), tao_hub())
    assert v.verdict.provenance is Provenance.ARTIFACT_MATCHES_COMMITMENT
    assert v.artifact.file_set == "taoverse" and v.artifact.file_count == 3


def test_taoverse_falls_back_to_whole_repo():
    v = verify_commitment(tao_commitment(secure_for(list(TAO_FILES))), tao_hub())
    assert v.verdict.provenance is Provenance.ARTIFACT_MATCHES_COMMITMENT
    assert v.artifact.file_set == "all"


def test_taoverse_secure_hash_is_bound_to_hotkey():
    """Copying another miner's commitment string fails: the hash includes the hotkey."""
    declared = secure_for([p for p in TAO_FILES if p not in ("README.md", ".gitattributes")])
    c = tao_commitment(declared)
    copied = build_commitment(37, "5SomeoneElse", uid=None, revealed=None,
                              commitment_of={"block": 1, "info": {"fields": [{"Raw1": "0x" + c.raw.hex()}]}})
    assert verify_commitment(copied, tao_hub()).verdict.provenance is Provenance.MISMATCH


def test_taoverse_shard_swapped():
    declared = secure_for([p for p in TAO_FILES if p not in ("README.md", ".gitattributes")])
    swapped = {**TAO_FILES, "model-00002-of-00002.safetensors": b"XX" * 500}
    v = verify_commitment(tao_commitment(declared), tao_hub(swapped))
    assert v.verdict.provenance is Provenance.MISMATCH
    assert v.verdict.declared == declared and v.verdict.computed != declared


# --- verdicts that need no artifact -----------------------------------------

def _from_fixture(netuid, label):
    e = entry(netuid, label)
    return build_commitment(netuid, e["hotkey"], uid=e["uid"], commitment_of=e["commitment_of"],
                            revealed=[tuple(x) for x in e["revealed"]])


@pytest.mark.parametrize("netuid,label,expected", [
    (44, "hf_branch_main", Provenance.UNPINNED),
    (44, "oci_bad_digest", Provenance.UNPINNED),
    (44, "oci_private", Provenance.UNSUPPORTED_SOURCE),
    (44, "validator_record", Provenance.NOT_AN_ARTIFACT),
    (44, "not_json", Provenance.UNPARSEABLE),
    (37, "taoverse_bad", Provenance.UNPARSEABLE),
    (17, "generic_json", Provenance.UNPARSEABLE),
])
def test_static_verdicts(netuid, label, expected):
    h = FakeHub({})
    v = verify_commitment(_from_fixture(netuid, label), h)
    assert v.verdict.provenance is expected
    assert h.listed == []


def test_no_declared_hash_on_pinned_sn44():
    c = _from_fixture(44, "hf_pinned_uid135")
    h = FakeHub({(c.source_ref.repo, c.source_ref.revision): {"miner.py": b"print()", "model.onnx": b"o"}},
                lfs=frozenset({"model.onnx"}))
    v = verify_commitment(c, h)
    assert v.verdict.provenance is Provenance.NO_DECLARED_HASH
    assert v.artifact.file_count == 2 and v.verdict.declared is None


def test_sealed_is_unparseable():
    c = build_commitment(65, HK, uid=1, revealed=None, commitment_of={
        "block": 9, "info": {"fields": [{"TimelockEncrypted": {"encrypted": "0x00", "reveal_round": 1}}]}})
    assert verify_commitment(c, FakeHub({})).verdict.provenance is Provenance.UNPARSEABLE


# --- full pipeline through the fake chain -----------------------------------

def test_verify_reads_hash_from_chain(client):
    """The declared hash comes from recorded mainnet storage, never from the caller."""
    e = entry(65, "demo_uid220")
    declared = "2ba0f219e46e4c707504c447cf2310d2a067ddf5a4a92ca2ddb8f026a6372cb9"
    fake = FakeHub({("Lollab/tpn-genesis-s1", REV): {"S1-Q8_0.gguf": b"not the real 2 GB file"}},
                   lfs=frozenset({"S1-Q8_0.gguf"}), lie={"S1-Q8_0.gguf": b"x"})
    v = verify(client, 65, e["hotkey"], fake)
    assert v.commitment.declared_hash.value == declared
    assert v.verdict.declared == declared
    assert v.verdict.provenance is Provenance.MISMATCH  # fake content cannot hash to the real value


def test_verify_no_commitment(client):
    v = verify(client, 65, "5NoSuchHotkey", FakeHub({}))
    assert v.verdict.provenance is Provenance.NO_COMMITMENT and v.commitment is None


# --- behaviour axis ---------------------------------------------------------

def test_matching_artifact_can_still_be_flagged():
    """The SN44 lesson: an artifact can match its commitment exactly and still be malicious."""
    from pathlib import Path

    fixture = Path(__file__).parent / "fixtures" / "analysis" / "sn44_pattern"
    files = {p.name: p.read_bytes() for p in fixture.iterdir()}
    files["S1-Q8_0.gguf"] = ORIGINAL
    h = FakeHub({("Lollab/tpn-genesis-s1", REV): files}, lfs=frozenset({"S1-Q8_0.gguf", "model.onnx"}))
    v = verify_commitment(sn65(ORIGINAL), h)
    assert v.verdict.provenance is Provenance.ARTIFACT_MATCHES_COMMITMENT  # axis 1: provenance holds
    assert v.analysis.flagged  # axis 2: behaviour does not
    assert {"PLACEHOLDER_MODEL", "README_CODE_DRIFT", "WEIGHT_MANIPULATION"} <= set(v.analysis.by_rule())
    assert "model.onnx" not in h.downloaded  # analysis fetches code and README only


def test_analysis_can_be_skipped_and_reports_no_code():
    v = verify_commitment(sn65(ORIGINAL), hub(ORIGINAL))
    assert v.analysis.status == "NO_CODE"
    assert verify_commitment(sn65(ORIGINAL), hub(ORIGINAL), analyze=False).analysis is None


def test_unfetched_verdicts_have_no_analysis():
    assert verify_commitment(sn65(ORIGINAL, revision="main"), hub(ORIGINAL)).analysis is None
