# Phase 5: registry, API, explorer

```bash
uv run bittefy scan --netuid 65 --db bittefy.db      # verify every live commitment on SN65 (read-only)
uv run bittefy demo seed --db bittefy.db             # fixture cases, stored as origin=demo
BITTEFY_API_TOKEN=... uv run bittefy serve --db bittefy.db   # API + explorer on http://127.0.0.1:8000
```

## REST API

The OpenAPI docs are served at `/docs`.

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/verify` | Bearer token (`BITTEFY_API_TOKEN`). Body is exactly `{netuid, hotkey}`: **any other field, such as a hash, is rejected with 422.** Returns 201 with the stored document. A transport failure returns 503 and stores nothing. Without a configured token the route answers 503. |
| `GET` | `/verify/{id}` | The full verification document, identical to `bittefy verify --json`. |
| `GET` | `/verify/hotkey/{hotkey}?netuid=` | Newest first. |
| `GET` | `/verifications` | Filters: `netuid`, `verdict` (provenance), `behaviour` (`CLEAN`/`FLAGGED`/`NO_CODE`), `origin` (`chain`/`demo`), `latest` (newest per hotkey). Paged with `limit` (≤200) and `offset`. |
| `GET` | `/subnets` | Subnets present in the registry. |
| `GET` | `/subnets/{netuid}/summary` | Provenance and behaviour distributions over each hotkey's latest verification, plus findings by rule and `flagged_and_matching`. |
| `GET` | `/health` | Registry reachable; whether `POST /verify` is enabled. |
| `GET` | `/metrics` | Prometheus text: `bittefy_hotkeys{netuid,origin,provenance}` and `bittefy_hotkeys_behaviour{…}` (each hotkey's latest verification, as the explorer shows), `bittefy_verifications_stored{netuid,origin}` (history), `bittefy_findings{rule_id,severity}`, `bittefy_verify_requests_total{result}`. |

## Registry

`src/bittefy/registry/` is built on SQLAlchemy 2. It uses SQLite by default, and `--db` (or `BITTEFY_DB`) also takes any SQLAlchemy URL, for example Postgres.

* Each row stores the full JSON document plus indexed columns used for filtering.
* `origin=demo` rows (fixture cases) never enter a subnet's chain statistics.

## Explorer

Server-rendered with Jinja2. Autoescaping is on, because every string on the page may come from a miner. There are three pages:

1. `/`: the two questions with a demo case that answers them differently, totals, subnets with their two verdict distributions side by side, then the demo cases.
2. `/subnets/{netuid}`: distributions, findings by rule, a callout counting artifacts that **match the chain and are flagged**, and a table of each hotkey's latest verification, filterable by verdict.
3. `/v/{id}`: provenance and behaviour as separate panels; the three hashes side by side (chain, artifact, rebuild); the commitment; the artifact manifest; findings; and the rebuild log tail.

Stylesheet, fonts and artwork are served from `/static`, so the pages load nothing from other hosts. The look follows a free Figma Community template ([CREDITS](../../src/bittefy/api/static/CREDITS.md)).

The two axes look different on purpose: provenance badges are filled, behaviour badges are outlined.
