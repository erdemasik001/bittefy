"""REST API (spec §7, Faz 5) and the explorer, served by one FastAPI app.

NETWORK ACCESS: POST /verify reads the chain (read-only) and the Hugging Face
Hub through the injected verifier. Every other route reads the registry only.
"""

from __future__ import annotations

import hmac
import logging
import os
from typing import Callable, Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from bittefy import __version__
from bittefy.api import explorer
from bittefy.api.metrics import RequestCounter, render
from bittefy.api.schemas import VerifyRequest
from bittefy.artifact.fetch import FetchFailed
from bittefy.models import Provenance, Verification
from bittefy.registry import Store

log = logging.getLogger(__name__)

Verifier = Callable[[int, str], Verification]


def default_verifier(network: str = "finney", mode: str = "metadata", rebuild: bool = False) -> Verifier:
    """NETWORK: chain (read-only) + HF Hub."""
    def run(netuid: int, hotkey: str) -> Verification:
        from bittefy.artifact.fetch import HFSource
        from bittefy.chain import ChainClient
        from bittefy.rebuild.runner import DockerRunner
        from bittefy.verify import verify

        with ChainClient(network) as client:
            return verify(client, netuid, hotkey, HFSource(), mode=mode,
                          runner=DockerRunner() if rebuild else None)
    return run


def create_app(store: Store, *, verifier: Optional[Verifier] = None, token: Optional[str] = None) -> FastAPI:
    token = token if token is not None else os.environ.get("BITTEFY_API_TOKEN") or None
    verifier = verifier or default_verifier()
    requests = RequestCounter()
    bearer = HTTPBearer(auto_error=False)

    app = FastAPI(title="Bittefy", version=__version__,
                  description="Verifies artifacts committed on Bittensor subnets. The hash to compare is always "
                              "read from the chain, never taken from the caller.")
    app.state.store = store

    def require_token(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer)) -> None:
        if token is None:
            raise HTTPException(503, "verification is disabled: the server has no BITTEFY_API_TOKEN")
        if creds is None or not hmac.compare_digest(creds.credentials.encode(), token.encode()):
            raise HTTPException(401, "missing or wrong bearer token", headers={"WWW-Authenticate": "Bearer"})

    @app.post("/verify", status_code=201, dependencies=[Depends(require_token)])
    def post_verify(body: VerifyRequest) -> dict:
        try:
            v = verifier(body.netuid, body.hotkey)
        except FetchFailed as exc:
            requests.inc("fetch_failed")
            raise HTTPException(503, f"transport failure, no verdict produced: {exc}") from None
        except Exception:
            requests.inc("error")
            log.exception("verify failed")
            raise HTTPException(502, "verification failed; see server log") from None
        store.save(v)
        requests.inc("ok")
        return store.get(v.id)

    @app.get("/verify/hotkey/{hotkey}")
    def get_hotkey(hotkey: str, netuid: Optional[int] = Query(None, ge=0), limit: int = Query(20, ge=1, le=200)):
        docs = store.for_hotkey(hotkey, netuid, limit)
        if not docs:
            raise HTTPException(404, "no verifications for this hotkey")
        return {"hotkey": hotkey, "netuid": netuid, "items": docs}

    @app.get("/verify/{vid}")
    def get_verification(vid: str) -> dict:
        doc = store.get(vid)
        if doc is None:
            raise HTTPException(404, "no such verification")
        return doc

    @app.get("/verifications")
    def list_verifications(netuid: Optional[int] = Query(None, ge=0), verdict: Optional[Provenance] = None,
                           behaviour: Optional[str] = Query(None, pattern="^(CLEAN|FLAGGED|NO_CODE)$"),
                           origin: Optional[str] = Query(None, pattern="^(chain|demo)$"), latest: bool = False,
                           limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict:
        page = store.list(netuid=netuid, provenance=verdict.value if verdict else None, behaviour=behaviour,
                          origin=origin, latest_only=latest, limit=limit, offset=offset)
        return {"items": page.items, "total": page.total, "limit": page.limit, "offset": page.offset}

    @app.get("/subnets")
    def list_subnets() -> dict:
        return {"items": store.subnets()}

    @app.get("/subnets/{netuid}/summary")
    def subnet_summary(netuid: int, origin: str = Query("chain", pattern="^(chain|demo)$")) -> dict:
        return store.summary(netuid, origin=origin)

    @app.get("/health")
    def health() -> dict:
        try:
            store.ping()
        except Exception as exc:  # report, do not crash the probe
            raise HTTPException(503, f"registry unavailable: {type(exc).__name__}") from None
        return {"status": "ok", "version": __version__, "verify_enabled": token is not None}

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> str:
        return render(store.counts(), requests, __version__)

    explorer.mount(app, store)
    return app
