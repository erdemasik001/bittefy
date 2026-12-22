"""Explorer: subnet list -> subnet summary -> one verification (spec §7, Faz 5).

Server-rendered with Jinja2 (autoescaped): every value shown here may come from
a miner's commitment or repo, so nothing is marked safe.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape

from bittefy import __version__
from bittefy.registry import Store

GOOD = {"VERIFIED", "ARTIFACT_MATCHES_COMMITMENT", "CLEAN"}
BAD = {"MISMATCH", "REBUILD_MISMATCH", "FLAGGED"}
WARN = {"ARTIFACT_MISSING", "UNPINNED", "NO_DECLARED_HASH"}

PROVENANCE_HELP = {
    "VERIFIED": "declared = artifact = rebuild from declared source",
    "ARTIFACT_MATCHES_COMMITMENT": "the artifact is exactly what the chain commits to",
    "MISMATCH": "the artifact changed after the commitment",
    "REBUILD_MISMATCH": "matches the chain, but the declared source does not build it",
    "ARTIFACT_MISSING": "the committed repo or revision is gone",
    "UNPINNED": "commits a branch, not a revision: can change at any time",
    "NO_DECLARED_HASH": "pinned and reachable, but no hash is committed",
    "NO_COMMITMENT": "no commitment on chain",
    "UNPARSEABLE": "commitment format not recognised",
    "NOT_AN_ARTIFACT": "a commitment that names no artifact",
    "UNSUPPORTED_SOURCE": "artifact kind Bittefy cannot fetch yet",
}


def tone(verdict: Optional[str]) -> str:
    v = (verdict or "").split("(")[0]
    return "good" if v in GOOD else "bad" if v in BAD else "warn" if v in WARN else "muted"


def short(value: Optional[str], n: int = 12) -> str:
    if not value:
        return "–"
    return value if len(value) <= 2 * n + 1 else f"{value[:n]}…{value[-6:]}"


def when(value: Optional[str]) -> str:
    """ISO timestamp (UTC) -> "21 Dec 2026, 20:43 UTC"."""
    if not value:
        return "never"
    t = datetime.fromisoformat(value)
    return f"{t.day} {t:%b %Y, %H:%M} UTC"


def plural(word: str, n: int) -> str:
    return word if n == 1 else word + "s"


def sentence(text: str) -> str:
    return f"{text[0].upper()}{text[1:]}." if text else ""


def case_name(hotkey: str) -> str:
    return hotkey.removeprefix("demo: ")


def mount(app: FastAPI, store: Store) -> None:
    env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                      autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
    env.filters.update(tone=tone, short=short, when=when, plural=plural, sentence=sentence, case_name=case_name)
    env.globals.update(version=__version__, provenance_help=PROVENANCE_HELP)

    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")

    def page(name: str, **ctx) -> HTMLResponse:
        return HTMLResponse(env.get_template(name).render(**ctx))

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index():
        subnets = store.subnets()
        chain = [s for s in subnets if s["origin"] == "chain"]
        demos = store.list(origin="demo", limit=50).items
        summaries = {s["netuid"]: store.summary(s["netuid"]) for s in chain}
        chain.sort(key=lambda s: -s["hotkeys"])

        def count(verdict: str) -> int:
            return sum(s["provenance"].get(verdict, 0) for s in summaries.values())

        totals = {"hotkeys": sum(s["hotkeys"] for s in chain),
                  "matching": count("VERIFIED") + count("ARTIFACT_MATCHES_COMMITMENT"),
                  "missing": count("ARTIFACT_MISSING"), "no_hash": count("NO_DECLARED_HASH")}
        # The case the hero shows: right hash, flagged code.
        spotlight = next((r for r in demos if tone(r["provenance"]) == "good" and tone(r["behaviour"]) == "bad"), None)
        return page("index.html", subnets=chain, summaries=summaries, demos=demos, totals=totals, spotlight=spotlight)

    @app.get("/subnets/{netuid}", response_class=HTMLResponse, include_in_schema=False)
    def subnet(request: Request, netuid: int, verdict: Optional[str] = None, behaviour: Optional[str] = None,
               offset: int = Query(0, ge=0)):
        summary = store.summary(netuid)
        rows = store.list(netuid=netuid, origin="chain", latest_only=True, provenance=verdict, behaviour=behaviour,
                          limit=100, offset=offset)
        return page("subnet.html", netuid=netuid, s=summary, rows=rows, verdict=verdict, behaviour=behaviour,
                    nav="subnets")

    @app.get("/v/{vid}", response_class=HTMLResponse, include_in_schema=False)
    def detail(vid: str):
        doc = store.get(vid)
        if doc is None:
            raise HTTPException(404, "no such verification")
        return page("detail.html", d=doc, nav="demo" if doc["origin"] == "demo" else "subnets")
