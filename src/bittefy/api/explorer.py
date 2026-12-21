"""Explorer: subnet list -> subnet summary -> one verification (spec §7, Faz 5).

Server-rendered with Jinja2 (autoescaped): every value shown here may come from
a miner's commitment or repo, so nothing is marked safe.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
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


def mount(app: FastAPI, store: Store) -> None:
    env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                      autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
    env.filters["tone"] = tone
    env.filters["short"] = short
    env.globals.update(version=__version__, provenance_help=PROVENANCE_HELP)

    def page(name: str, **ctx) -> HTMLResponse:
        return HTMLResponse(env.get_template(name).render(**ctx))

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index():
        subnets = store.subnets()
        chain = [s for s in subnets if s["origin"] == "chain"]
        demos = store.list(origin="demo", limit=50).items
        summaries = {s["netuid"]: store.summary(s["netuid"]) for s in chain}
        return page("index.html", subnets=chain, summaries=summaries, demos=demos)

    @app.get("/subnets/{netuid}", response_class=HTMLResponse, include_in_schema=False)
    def subnet(request: Request, netuid: int, verdict: Optional[str] = None, behaviour: Optional[str] = None,
               offset: int = Query(0, ge=0)):
        summary = store.summary(netuid)
        rows = store.list(netuid=netuid, origin="chain", latest_only=True, provenance=verdict, behaviour=behaviour,
                          limit=100, offset=offset)
        return page("subnet.html", netuid=netuid, s=summary, rows=rows, verdict=verdict, behaviour=behaviour)

    @app.get("/v/{vid}", response_class=HTMLResponse, include_in_schema=False)
    def detail(vid: str):
        doc = store.get(vid)
        if doc is None:
            raise HTTPException(404, "no such verification")
        return page("detail.html", d=doc)
