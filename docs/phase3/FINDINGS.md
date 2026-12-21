# Phase 3: static analysis findings

Date: 2026-12-21 · finney block 9,772,146 · Script: `docs/phase3/scan_sn44.py` · Raw results: `docs/phase3/sn44_scan.json`

## What was built

Eight `ast`-based rules (spec §5), one module each under `src/bittefy/analysis/rules/`. Code is parsed, never imported or run. Regex only touches string literals.

| rule | catches |
| --- | --- |
| `ENV_FINGERPRINT` | a condition comparing hostname / cwd / temp or home dir / argv / `__file__` / identity env vars with a literal; `"KUBERNETES_SERVICE_HOST" in os.environ` |
| `CREDENTIAL_READ` | secret paths (`.env`, bittensor wallets, `~/.aws`, k8s service-account token, SSH keys, ...) passed to a file call; bulk `os.environ` harvesting |
| `OUTBOUND_EXFIL` | requests to a hard-coded public IP or unknown host; data encoded into a URL; public IP literals |
| `WEIGHT_MANIPULATION` | `set_weights()`-family calls; `/set_weights`, `/sign` routes and `*signer*` hosts in literals |
| `PLACEHOLDER_MODEL` | an inference function returning its input unchanged; hash-keyed lookups; answer tables keyed by digests; `sleep` in inference; allocated-but-unread buffers |
| `README_CODE_DRIFT` | README claims an ML runtime but no code imports any inference runtime; weight files no code or config names |
| `DYNAMIC_EXEC` | `eval`/`exec`/`compile`, `marshal`, computed imports, runtime-built shell commands (high); unpickling, `torch.load` without `weights_only=True` (medium) |
| `OBFUSCATION` | decoding literal payloads, encoded data in exception messages (high); long base64/hex literals, `chr()` chains (medium) |

**SN44 regression fixture** (`tests/fixtures/analysis/sn44_pattern/`) reproduces the incident's shape. It is inert: every module raises `SystemExit` on its first line, and all hosts use the reserved `.invalid` TLD. All six required patterns are caught, plus README drift and the error-message channel: `FLAGGED(17)`.

**Clean reference** (`tests/fixtures/analysis/clean_miner/`), a plain onnxruntime detector: `CLEAN`.

## Real-world check: every live, pinned SN44 HF commitment

77 live miners commit 77 distinct `repo@revision`.

| result | repos |
| --- | --- |
| `CLEAN` | 63 |
| `FLAGGED` | 2 (medium only, reviewed by hand: benign, see below) |
| `ARTIFACT_MISSING` | 12: registered, live miners whose committed repo or revision is gone |

**High-severity findings: 0.** No live SN44 public-track repo shows the incident's patterns today.

### False positives found, and how they were fixed

The first scan produced 6 flagged repos. A manual read of every flagged file showed that the following were false positives, and the rules were changed:

1. **`README_CODE_DRIFT`, per-framework claims (3 repos).** READMEs said "a YOLO detector ... Ultralytics YOLO26n export", and the code correctly runs the exported ONNX with `onnxruntime`. YOLO is an architecture and Ultralytics the training/export tool; neither is the runtime. **Fix:** flag only when the README claims an ML runtime and the code imports *no* inference runtime at all. That is exactly the SN44 incident's shape (README: ONNX batch detector; code: no model).
2. **`README_CODE_DRIFT`, unused weight file (2 repos).** Weight filenames are listed in `config.json` (`"models": [...]`) and loaded as `root / name`. **Fix:** config files (`.json/.yaml/.toml/...`) now count as references. Regression tests for both shapes are in `tests/test_analysis.py`.

### Remaining medium findings (left in place, documented)

* `bev111/ScoreVision` @ `ff176034d8`, `191e4a124f`: `OBFUSCATION` medium, an 11–12 KB base64 literal `SOBOL`.
  * Manual review: it is decoded as `np.frombuffer(b64decode(sobol), dtype="<u4").reshape(7, 305)`, a Sobol quasi-random basis table. Benign numeric data.
  * The rule cannot follow the data across `super().__init__(CFG, SOBOL)` into a parameter, so it reports an opaque blob for human review. Medium means "look at this", not "malicious".

## Known limits (go into the README)

* Static analysis sees code only: weights, native extensions and files fetched at runtime are out of view.
* No inter-procedural data flow: a payload passed through function arguments is judged by its shape alone (see `SOBOL`).
* Determined obfuscation (for example `getattr(__builtins__, "ev"+"al")`) can evade any static rule set. The rules target the incident class and common variants, and they are not a sandbox.
* `ENV_FINGERPRINT` deliberately ignores ordinary config env vars (`DEVICE`, `BATCH_SIZE`). An attacker keying off such a var would need dynamic analysis to catch.
