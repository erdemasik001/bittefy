# Checking Bittefy yourself

No Docker? Browse the [live explorer](https://bittefy.vercel.app), a read-only snapshot of the 2026-12-21 mainnet scan plus the demo cases. The steps below run live checks on your own machine.

Prefer to watch first? [Demo video](https://youtu.be/6wWBC_thWEA), 2:13, captioned, no sound.

You need Docker with Compose v2. Steps 1–7 take about 5 minutes. They read the Bittensor chain (finney, read-only) and the Hugging Face Hub; nothing is written to the chain and no wallet exists. Every command is run from the repository root.

## 1. Start it

```bash
docker compose up -d --build
```

Then check that the service is up:

```bash
curl -s localhost:8000/health
```

Expected: `{"status":"ok","version":"0.1.0","verify_enabled":false}`.

Open <http://localhost:8000>: the **Demo cases** section shows three fixture cases: `MISMATCH` (swap attack), `ARTIFACT_MATCHES_COMMITMENT` + `FLAGGED(17)` (SN44 pattern), and `ARTIFACT_MATCHES_COMMITMENT` + `CLEAN` (clean miner).

## 2. Verify a live miner

The hash is read from the chain; you only name the hotkey.

```bash
docker compose run --rm bittefy verify --netuid 65 --hotkey 5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B --db /data/bittefy.db
```

Expected:

* `provenance  ARTIFACT_MATCHES_COMMITMENT`
* `declared` and `computed` are both `2ba0f219e46e4c707504c447cf2310d2a067ddf5a4a92ca2ddb8f026a6372cb9`
* exit code 0

Reload the explorer: SN65 appears.

## 3. A whole subnet

```bash
docker compose run --rm bittefy scan --netuid 65 --db /data/bittefy.db
```

Expected: roughly 55 commitments, most `ARTIFACT_MATCHES_COMMITMENT` and some `ARTIFACT_MISSING` (repos deleted after committing). The numbers move as miners commit. Open <http://localhost:8000/subnets/65>.

## 4. The SN44 pattern

The fixture code is parsed with `ast` and never run; its first line is `raise SystemExit`.

```bash
docker compose run --rm bittefy analyze tests/fixtures/analysis/sn44_pattern
```

Expected:

* `behaviour   FLAGGED(17)`, exit code 1
* findings from seven rules, every pattern the incident used: `PLACEHOLDER_MODEL` (input returned unchanged; hash-keyed answer table), `ENV_FINGERPRINT`, `CREDENTIAL_READ`, `OUTBOUND_EXFIL`, `WEIGHT_MANIPULATION`, `README_CODE_DRIFT`, `OBFUSCATION` (the eighth, `DYNAMIC_EXEC`, has its own tests)

Then the clean reference:

```bash
docker compose run --rm bittefy analyze tests/fixtures/analysis/clean_miner
```

Expected: `behaviour   CLEAN`, exit code 0.

## 5. The API refuses a caller's hash

Restart with a token so `POST /verify` is enabled:

```bash
BITTEFY_API_TOKEN=judge-token docker compose up -d
```

Send a request that includes a hash:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST localhost:8000/verify -H 'Authorization: Bearer judge-token' -H 'Content-Type: application/json' -d '{"netuid":65,"hotkey":"5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B","hash":"00"}'
```

Expected: `422`. Bittefy never compares against a hash the caller supplies.

Send the same request without a hash:

```bash
curl -s -X POST localhost:8000/verify -H 'Authorization: Bearer judge-token' -H 'Content-Type: application/json' -d '{"netuid":65,"hotkey":"5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B"}' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["verdict"]["provenance"], d["verdict"]["declared"][:16])'
```

Expected: `ARTIFACT_MATCHES_COMMITMENT 2ba0f219e46e4c70`.

## 6. Metrics

```bash
curl -s localhost:8000/metrics | grep -E '^bittefy_(hotkeys|verify_requests_total)\{'
```

Expected:

* `bittefy_hotkeys{netuid,origin,provenance}` has the same counts as the explorer: each hotkey's latest verification, so SN65 adds up to its 55 hotkeys.
* `bittefy_verify_requests_total{result="ok"} 1`.
* `bittefy_verifications_stored` counts every stored row, history included.

## 7. Watch mode

```bash
docker compose run --rm bittefy watch --netuid 65 --interval 15 --ticks 2 --db /data/bittefy.db
```

Expected: `55 commitments already in the registry are skipped until they change`, then two polls at increasing blocks. Only new or changed commitments are verified.

## 8. Tests and reproducible rebuild (host; needs Python 3.11 and [uv](https://docs.astral.sh/uv/))

Install the dependencies:

```bash
uv sync
```

Run the test suite:

```bash
uv run pytest
```

Expected: `273 passed`. The suite is offline and mock-first; the real-docker rebuild tests run when the pinned image is present.

Pull the pinned build image:

```bash
uv run bittefy rebuild pull
```

Build the demo package twice:

```bash
uv run bittefy rebuild local tests/fixtures/rebuild/demo_pkg --epoch 1700000000 --twice --out /tmp/bittefy-wheel
```

Expected: two identical hashes, `a0277fd03696074e937a5c54ae61ff6615b9321c8844c132fb491fe8e58be8b2`, then `deterministic: yes`. The build runs with `--network=none`.

Seed the demo cases, including the rebuild cases:

```bash
uv run bittefy demo seed --db bittefy.db
```

Expected: five cases, including `VERIFIED` (the wheel rebuilt from its declared source) and `REBUILD_MISMATCH` (the same wheel over a deliberately corrupted source).

## Clean up

```bash
docker compose down -v
```
