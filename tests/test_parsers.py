import json
import random

import pytest

from bittefy.chain.parsers import PARSERS, SUBNET_PARSERS, parse_payload, parser_for
from bittefy.chain.parsers.base import CommitmentParser
from bittefy.chain.parsers.sn44 import SN44Parser
from bittefy.chain.parsers.sn65 import SN65Parser
from bittefy.chain.parsers.taoverse import TaoverseParser
from bittefy.models import HashScheme, SourceRef

HK = "5CAxAUyJU6RyDshy1LLQQdYjDKEZzNDx3JGq1eZNYMXJ1PbV"
SHA = "fa3a6adedbf1080e8db94d8c85d7bbd46ef44da5"
SECURE = "GLlzjzpAFLhk7rlfEx/JcDC0FE/I2WBNdeCakmh446Y="


def test_all_parsers_satisfy_protocol():
    for p in PARSERS.values():
        assert isinstance(p, CommitmentParser)


# --- taoverse ---------------------------------------------------------------

def test_taoverse_current_format():
    p = TaoverseParser().parse(f"Grayx:jpii_11:{SHA}:{SECURE}:4".encode(), hotkey=HK)
    assert p.competition == "4"
    assert p.source_ref == SourceRef("hf", "Grayx/jpii_11", SHA)
    assert p.source_ref.pinned
    assert p.declared_hash.scheme is HashScheme.TAOVERSE_SECURE
    assert p.declared_hash.value == SECURE


def test_taoverse_string_competition_and_none_commit():
    p = TaoverseParser().parse(f"memeviss:teeTEE_3:None:{SECURE}:l3".encode(), hotkey=HK)
    assert p.competition == "l3"
    assert p.source_ref.revision is None and not p.source_ref.pinned


def test_taoverse_legacy_four_tokens():
    p = TaoverseParser().parse(f"ns:name:{SHA}:{SECURE}".encode(), hotkey=HK)
    assert p.competition == "0"
    assert p.declared_hash.scheme is HashScheme.TAOVERSE_DIR
    assert p.extra["legacy_format"] is True


def test_taoverse_underscore_name_from_mainnet():
    # Real SN9 payload; rejected by an earlier, stricter name regex.
    text = "Jonathan18:_key_2:7f56eb4430a21f8949b54ce4d44698b5bbc2f3d5:p+sJxSFe/nhl1diJ/m1gYkPHSWYLDnnnF88wOIvbjTQ="
    p = TaoverseParser().parse(text.encode(), hotkey=HK)
    assert p.source_ref.repo == "Jonathan18/_key_2" and p.source_ref.pinned


@pytest.mark.parametrize("bad", [
    "test:test:023iisdwer:w234sweruio:0",
    "xxx:xxx:xxx:xxx:xxx",
    "1lock:parler-tts-roleplay-v1:default:5FvQmumSmvXhQwSjRVqfeRqDGpWKoau4FZovJpgWzdE9L5Ym:5477",
    "https://huggingface.co/KabsonPL/bittensor-miner/blob/main/model.pt",  # real SN37 junk: hash is not b64 sha256
    "a:b:c",
    "a:b:c:d:e:f",
    f":name:{SHA}:{SECURE}:1",
    f"ns:name:{SHA}:{SECURE}:",
    '{"repo": "x/y"}',
])
def test_taoverse_rejects(bad):
    assert TaoverseParser().parse(bad.encode(), hotkey=HK) is None


# --- sn65 -------------------------------------------------------------------

SN65 = {
    "spec": 3, "competition_id": "tpn-010", "repository": "kanoaal/t10-v5a", "file": "model.gguf",
    "file_sha256": "6AC06BF1846A233527D354E538AB16A85A6EB926FBD8636771DE592E747645AA",
    "huggingface_revision": "1b4676a887c3f75a30b8c5b7e41d956ca73b8aac", "runs": [],
}


def test_sn65():
    p = SN65Parser().parse(json.dumps(SN65).encode(), hotkey=HK)
    assert p.competition == "tpn-010"
    assert p.source_ref == SourceRef("hf", "kanoaal/t10-v5a", SN65["huggingface_revision"], "model.gguf")
    assert p.declared_hash.scheme is HashScheme.SHA256_FILE
    assert p.declared_hash.value == SN65["file_sha256"].lower()
    assert p.extra == {"spec": 3}


@pytest.mark.parametrize("change", [
    {"file_sha256": "abc"}, {"repository": "noslash"}, {"file": None}, {"huggingface_revision": 5},
])
def test_sn65_rejects(change):
    assert SN65Parser().parse(json.dumps({**SN65, **change}).encode(), hotkey=HK) is None


def test_sn65_branch_revision_is_unpinned():
    p = SN65Parser().parse(json.dumps({**SN65, "huggingface_revision": "main"}).encode(), hotkey=HK)
    assert p is not None and not p.source_ref.pinned


# --- sn44 -------------------------------------------------------------------

def test_sn44_hf_track_and_embedded_hotkey():
    obj = {"role": "miner", "model": "Cargile/dunlin-790", "revision": "main", "chute_id": "c",
           "slug": "s", "hotkey": "5OTHER", "element_id": "manako/X"}
    p = SN44Parser().parse(json.dumps(obj).encode(), hotkey=HK)
    assert p.source_ref == SourceRef("hf", "Cargile/dunlin-790", "main")
    assert not p.source_ref.pinned
    assert p.declared_hash is None
    assert p.competition == "manako/X"
    assert p.extra["embedded_hotkey_mismatch"] is True


def test_sn44_private_track():
    digest = "sha256:" + "ab" * 32
    obj = {"role": "miner", "track": "private", "image_repo": "ghcr.io/a/b", "image_tag": "v1",
           "image_digest": digest, "element_id": "e", "hotkey": HK}
    p = SN44Parser().parse(json.dumps(obj).encode(), hotkey=HK)
    assert p.source_ref == SourceRef("oci", "ghcr.io/a/b", digest)
    assert p.source_ref.pinned
    assert p.declared_hash.scheme is HashScheme.OCI_DIGEST
    assert p.extra["embedded_hotkey_mismatch"] is False


def test_sn44_malformed_digest():
    obj = {"image_repo": "ghcr.io/a/b", "image_digest": "sha265:" + "ab" * 32}
    p = SN44Parser().parse(json.dumps(obj).encode(), hotkey=HK)
    assert not p.source_ref.pinned and p.declared_hash is None


def test_sn44_validator_record_has_no_artifact():
    p = SN44Parser().parse(json.dumps({"role": "audit_validator", "hotkey": HK}).encode(), hotkey=HK)
    assert p.role == "audit_validator" and p.source_ref is None


@pytest.mark.parametrize("bad", [b"https://x.trycloudflare.com", b"[1,2]", b"{}", b"\xff\xfe"])
def test_sn44_rejects(bad):
    assert SN44Parser().parse(bad, hotkey=HK) is None


# --- registry & robustness --------------------------------------------------

def test_registry():
    assert parser_for(37).name == "taoverse"
    assert parser_for(65).name == "sn65"
    assert parser_for(44).name == "sn44"
    assert parser_for(1234).name == "generic"
    assert parser_for(1234, "sn65").name == "sn65"
    assert set(SUBNET_PARSERS.values()) <= set(PARSERS)
    with pytest.raises(ValueError):
        parser_for(1, "nope")


def test_generic_is_always_unparseable():
    assert parse_payload(17, b'{"repo": "a/b"}', HK) == ("generic", None)


def test_parsers_never_raise_on_garbage():
    rng = random.Random(1337)
    for _ in range(500):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
        for p in PARSERS.values():
            p.parse(blob, hotkey=HK)  # must not raise


def test_parse_payload_survives_a_buggy_parser(monkeypatch):
    def boom(payload, *, hotkey):
        raise RuntimeError("bug")

    monkeypatch.setattr(PARSERS["sn65"], "parse", boom)
    assert parse_payload(65, b"{}", HK) == ("sn65", None)
