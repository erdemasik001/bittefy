"""Registry, REST API and explorer. The verifier is injected: no chain, no hub."""

import re

import pytest
from fastapi.testclient import TestClient

from bittefy import demo
from bittefy.api import create_app
from bittefy.artifact.fetch import FetchFailed
from bittefy.models import Provenance
from bittefy.registry import Store

TOKEN = "s3cret-token"
HK = "5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B"
HK2 = "5CfWovBMC8TGmvPzcteB69CV1KhFccdSNsE8VkV4mm7x4ur7"


@pytest.fixture
def cases():
    return demo.cases(runner=None, log=lambda _: None)  # swap (MISMATCH), SN44 (FLAGGED), clean


def as_chain(v, netuid=65, hotkey=HK):
    """A demo verification relabelled as if it came from the chain, for registry tests."""
    from dataclasses import replace

    return replace(v, netuid=netuid, hotkey=hotkey, id=v.id + hotkey[:4] + str(netuid))


@pytest.fixture
def store(tmp_path):
    return Store(f"sqlite:///{tmp_path / 'r.db'}")


@pytest.fixture
def calls():
    return []


@pytest.fixture
def app(store, cases, calls):
    def verifier(netuid, hotkey):
        calls.append((netuid, hotkey))
        if hotkey == HK2:
            raise FetchFailed("CAS Client Error")
        return as_chain(cases[1], netuid, hotkey)

    return TestClient(create_app(store, verifier=verifier, token=TOKEN))


AUTH = {"Authorization": f"Bearer {TOKEN}"}


# --- POST /verify ---------------------------------------------------------------------

def test_verify_requires_the_bearer_token(app, calls):
    assert app.post("/verify", json={"netuid": 65, "hotkey": HK}).status_code == 401
    assert app.post("/verify", json={"netuid": 65, "hotkey": HK},
                    headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert calls == []


def test_verify_is_disabled_without_a_configured_token(store, cases, monkeypatch):
    monkeypatch.delenv("BITTEFY_API_TOKEN", raising=False)
    c = TestClient(create_app(store, verifier=lambda n, h: cases[0], token=None))
    assert c.post("/verify", json={"netuid": 65, "hotkey": HK}, headers=AUTH).status_code == 503
    assert c.get("/health").json()["verify_enabled"] is False


@pytest.mark.parametrize("extra", [{"hash": "ab" * 32}, {"declared_hash": "x"}, {"repo": "evil/repo"}])
def test_verify_never_accepts_a_hash_from_the_caller(app, calls, extra):
    r = app.post("/verify", json={"netuid": 65, "hotkey": HK, **extra}, headers=AUTH)
    assert r.status_code == 422 and calls == []


@pytest.mark.parametrize("body", [{"netuid": -1, "hotkey": HK}, {"netuid": 65, "hotkey": "not-a-hotkey"},
                                  {"netuid": 65}])
def test_verify_validates_the_body(app, body):
    assert app.post("/verify", json=body, headers=AUTH).status_code == 422


def test_verify_stores_and_returns_the_document(app, calls):
    r = app.post("/verify", json={"netuid": 44, "hotkey": HK}, headers=AUTH)
    assert r.status_code == 201 and calls == [(44, HK)]
    doc = r.json()
    assert doc["verdict"]["provenance"] == "ARTIFACT_MATCHES_COMMITMENT" and doc["behaviour"] == "FLAGGED(17)"
    assert app.get(f"/verify/{doc['id']}").json() == doc
    hk = app.get(f"/verify/hotkey/{HK}", params={"netuid": 44}).json()
    assert [d["id"] for d in hk["items"]] == [doc["id"]]


def test_transport_failure_is_503_and_stores_nothing(app, store):
    r = app.post("/verify", json={"netuid": 65, "hotkey": HK2}, headers=AUTH)
    assert r.status_code == 503 and "no verdict" in r.json()["detail"]
    assert store.list().total == 0


def test_unknown_ids_are_404(app):
    assert app.get("/verify/nope").status_code == 404
    assert app.get(f"/verify/hotkey/{HK}").status_code == 404
    assert app.get("/v/nope").status_code == 404


# --- listing, summary, metrics -----------------------------------------------------------

@pytest.fixture
def filled(store, cases):
    swap, sn44, clean = cases
    store.save(as_chain(swap, 65, HK))
    store.save(as_chain(sn44, 65, HK2))
    store.save(as_chain(clean, 44, HK))
    for v in cases:
        store.save(v, origin="demo")
    return store


def test_list_filters_and_pages(app, filled):
    assert app.get("/verifications").json()["total"] == 6
    assert app.get("/verifications", params={"origin": "chain"}).json()["total"] == 3
    assert app.get("/verifications", params={"netuid": 65, "origin": "chain"}).json()["total"] == 2
    r = app.get("/verifications", params={"verdict": "MISMATCH", "origin": "chain"}).json()
    assert [i["hotkey"] for i in r["items"]] == [HK]
    assert app.get("/verifications", params={"behaviour": "FLAGGED"}).json()["total"] == 2
    page = app.get("/verifications", params={"limit": 2, "offset": 2}).json()
    assert len(page["items"]) == 2 and page["total"] == 6
    assert app.get("/verifications", params={"verdict": "BOGUS"}).status_code == 422
    assert app.get("/verifications", params={"limit": 1000}).status_code == 422


def test_summary_uses_each_hotkeys_latest_verification(app, store, cases, filled):
    from dataclasses import replace
    from datetime import timedelta

    newer = replace(as_chain(cases[2], 65, HK), id="newer", verified_at=cases[2].verified_at + timedelta(hours=1))
    store.save(newer)  # HK on SN65 is now clean
    s = app.get("/subnets/65/summary").json()
    assert s["hotkeys"] == 2
    assert s["provenance"] == {"ARTIFACT_MATCHES_COMMITMENT": 2}
    assert s["behaviour"] == {"CLEAN": 1, "FLAGGED": 1}
    assert s["flagged_and_matching"] == 1 and s["findings_by_rule"]["PLACEHOLDER_MODEL"] >= 1
    assert app.get("/verifications", params={"netuid": 65, "latest": True, "origin": "chain"}).json()["total"] == 2
    demo_summary = app.get("/subnets/65/summary", params={"origin": "demo"}).json()
    assert demo_summary["hotkeys"] == 3  # demo cases never mix into chain statistics


def test_metrics_counts_match_the_registry(app, filled):
    app.post("/verify", json={"netuid": 44, "hotkey": HK}, headers=AUTH)  # HK on SN44 again: history grows
    app.post("/verify", json={"netuid": 65, "hotkey": HK2}, headers=AUTH)
    text = app.get("/metrics").text
    series = dict(re.findall(r"^(bittefy_\w+\{[^}]*\}) (\d+)$", text, re.M))

    # Current state: one count per hotkey, from its latest verification -- what the explorer shows.
    assert series['bittefy_hotkeys{netuid="65",origin="chain",provenance="MISMATCH"}'] == "1"
    assert series['bittefy_hotkeys{netuid="65",origin="chain",provenance="ARTIFACT_MATCHES_COMMITMENT"}'] == "1"
    assert series['bittefy_hotkeys{netuid="44",origin="chain",provenance="ARTIFACT_MATCHES_COMMITMENT"}'] == "1"
    # the POSTed SN44 result is older (verified_at) than the stored clean one, so the latest stays CLEAN
    assert series['bittefy_hotkeys_behaviour{netuid="44",origin="chain",behaviour="CLEAN"}'] == "1"
    assert series['bittefy_hotkeys_behaviour{netuid="65",origin="demo",behaviour="FLAGGED"}'] == "1"
    s44 = app.get("/subnets/44/summary").json()
    assert s44["hotkeys"] == 1 and s44["provenance"] == {"ARTIFACT_MATCHES_COMMITMENT": 1}
    # History: every stored row.
    assert series['bittefy_verifications_stored{netuid="44",origin="chain"}'] == "2"
    assert series['bittefy_verifications_stored{netuid="65",origin="demo"}'] == "3"
    assert series['bittefy_verify_requests_total{result="ok"}'] == "1"
    assert series['bittefy_verify_requests_total{result="fetch_failed"}'] == "1"
    assert int(series['bittefy_findings{rule_id="PLACEHOLDER_MODEL",severity="high"}']) > 0
    assert "# TYPE bittefy_verify_requests_total counter" in text


def test_health(app):
    h = app.get("/health").json()
    assert h["status"] == "ok" and h["verify_enabled"] is True


# --- explorer ---------------------------------------------------------------------------

def test_explorer_pages_render_both_axes(app, filled, cases):
    home = app.get("/").text
    assert "SN65" in home and "Axis 1 · Provenance" in home and "Axis 2 · Behaviour" in home
    assert "Demo cases" in home and "swap attack" in home
    sub = app.get("/subnets/65").text
    assert "MISMATCH" in sub and "match their on-chain commitment exactly" in sub
    assert app.get("/subnets/65", params={"verdict": "MISMATCH"}).status_code == 200
    detail = app.get(f"/v/{cases[1].id}").text
    for text in ("Declared · read from chain", "Artifact · computed", "Rebuild · from declared source",
                 "PLACEHOLDER_MODEL", "is exactly what the chain commits to, and its code is flagged"):
        assert text in detail


def test_explorer_assets_are_served_locally(app, filled):
    home = app.get("/").text
    assert not re.findall(r'(?:src|<link[^>]*href)="https?://', home)
    css = app.get("/static/app.css")
    assert css.status_code == 200
    for name in re.findall(r"url\(([^)]+)\)", css.text):
        assert app.get(f"/static/{name}").status_code == 200, name


def test_demo_page_is_not_presented_as_a_mainnet_subnet(app, filled, store):
    demo_id = store.list(origin="demo").items[0]["id"]
    page = app.get(f"/v/{demo_id}").text
    assert "Demo fixture, not a mainnet miner" in page and "/subnets/65" not in page


def test_explorer_escapes_miner_controlled_text(app, store, cases):
    from dataclasses import replace

    from bittefy.analysis.model import Finding, Severity

    a = cases[1].analysis
    evil = replace(a, findings=(Finding("OBFUSCATION", Severity.HIGH, "<script>alert(1)</script>.py", 1,
                                        "<img src=x onerror=alert(1)>"),))
    v = replace(cases[1], id="evil", analysis=evil)
    store.save(v, origin="demo")
    page = app.get("/v/evil").text
    assert "<script>alert(1)</script>" not in page and "<img src=x" not in page
    assert "&lt;script&gt;" in page


def test_demo_cases_have_the_expected_verdicts(cases):
    assert [v.verdict.provenance for v in cases] == [
        Provenance.MISMATCH, Provenance.ARTIFACT_MATCHES_COMMITMENT, Provenance.ARTIFACT_MATCHES_COMMITMENT]
    assert cases[1].analysis.flagged and cases[2].analysis.status == "CLEAN"


def test_demo_seed_is_idempotent_and_never_touches_chain_rows(store, cases):
    store.save(as_chain(cases[0]))
    demo.seed(store, runner=None, log=lambda _: None)
    demo.seed(store, runner=None, log=lambda _: None)
    assert store.list(origin="demo").total == 3 and store.list(origin="chain").total == 1
    with pytest.raises(ValueError):
        store.clear_origin("chain")
