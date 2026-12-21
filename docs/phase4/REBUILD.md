# Phase 4: reproducible rebuild

Date: 2026-12-21. The scope was cut down as agreed in Phase 0 (docs/FINDINGS.md §7). ML weights are training outputs and cannot be rebuilt, so a rebuild is offered only where a miner declares a build.

## What a miner declares

The committed repo carries `bittefy.build.json`. It lives at the pinned revision, inside the commitment's snapshot, so the miner cannot edit it after committing:

```json
{
  "bittefy_build": 1,
  "recipe": "python-wheel",
  "source": {"kind": "artifact", "path": "source"},
  "output": "demo_pkg-0.1.0-py3-none-any.whl",
  "source_date_epoch": 1700000000
}
```

* `source.kind` is one of:
  * `artifact`: a directory in the same pinned snapshot.
  * `git`: an `https://` URL plus a full 40-hex commit sha. Branch names are rejected.
* `output` must be the file the commitment hashes. Paths are relative; `..` and absolute paths are rejected.
* Miners produce the artifact the way a verifier will rebuild it: `bittefy rebuild local <dir> --epoch N --twice`.

## How Bittefy rebuilds it

`src/bittefy/rebuild/`:

* `recipes/`: the recipe, not the miner, fixes the image, the command and the output pattern.
  * `python-wheel` runs `pip wheel --no-deps --no-build-isolation --no-index` on `python@sha256:d53230ba…` (CPython 3.11.18, setuptools 79.0.1, wheel 0.46.3).
* `runner.py`: `docker run` with these flags:
  * `--network=none`, `--pull=never`, `--read-only` (tmpfs `/tmp`), `--cap-drop=ALL`, `no-new-privileges`
  * memory and pid limits; the container runs as a non-root uid
  * `SOURCE_DATE_EPOCH`, `PYTHONHASHSEED=0`, `TZ=UTC`, `LC_ALL=C`
  * Only `bittefy rebuild pull` reaches a registry, and it refuses unpinned images.
* `build.py`: fetches the declared source outside the container (HF Hub or git; this is the only network use), normalises permissions, runs the recipe, and hashes the single output.

Isolation, checked inside the container:

* Connecting to `1.1.1.1:443` fails with `Network is unreachable`.
* Writing to `/etc` fails.
* uid is 503, not root.

## Verdicts

| rebuild status | verdict |
| --- | --- |
| `built`, hash equals the chain's | `VERIFIED` |
| `built`, hash differs | `REBUILD_MISMATCH` |
| `failed` (non-zero exit, not exactly one output) or `invalid` (bad manifest; `output` is not the committed file; git sha not found) | `REBUILD_MISMATCH` |
| `not_declared`, `unsupported` (unknown recipe, non-file hash scheme), `unavailable` (no docker or image) | stays `ARTIFACT_MATCHES_COMMITMENT`, with the reason |

A rebuild only runs after `declared == artifact`. A `MISMATCH` never triggers a build.

## Results (done criteria)

* **Deterministic:** `tests/fixtures/rebuild/demo_pkg` was built twice in real docker and gave the same bytes, `a0277fd0…58be8b2`. Every zip entry is dated `SOURCE_DATE_EPOCH` (2023-11-14 22:13:20).
* **Across machines:** GitHub Actions (linux/amd64) built the same wheel byte for byte, `a0277fd0…58be8b2`, as the arm64 Mac used in development ([CI run](https://github.com/erdemasik001/bittefy/actions/runs/50902584776), job `determinism`).
* **VERIFIED:** the demo wheel, its declared source and an SN65-format commitment of its sha256, rebuilt for real in docker (`tests/test_rebuild.py::test_real_end_to_end_verified_and_rebuild_mismatch`).
* **REBUILD_MISMATCH:** same commitment and wheel, with the declared source deliberately corrupted (IoU replaced with `return 1.0`). Axis 1 still matches (`declared == artifact`); the rebuild gives a different hash.
* **Live mainnet:** `bittefy verify --netuid 65 --hotkey 5CdC… --rebuild` → `ARTIFACT_MATCHES_COMMITMENT`, "no bittefy.build.json at this revision: no source is declared…".

## Honest limits (to go in the README)

* No live subnet declares a build today. `VERIFIED` is reachable only for miners who adopt the manifest. Every live commitment stays at `ARTIFACT_MATCHES_COMMITMENT` at best.
* Model weights (GGUF, safetensors, ONNX) cannot be rebuilt bit for bit: no subnet publishes data, seed and training recipe, and GPU training is not deterministic. Bittefy never reports `VERIFIED` for them.
* One recipe so far: pure-Python wheels with setuptools. Packages that need other build backends or C compilers fail offline (`REBUILD_MISMATCH`, with the build log). More recipes are images plus a script.
* Docker tests skip where docker or the pinned image is missing. The rest of the suite stays offline and mock-first.
