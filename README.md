# Bittefy

[![ci](https://github.com/erdemasik001/bittefy/actions/workflows/ci.yml/badge.svg)](https://github.com/erdemasik001/bittefy/actions/workflows/ci.yml)

**Bittefy verifies the artifacts miners commit on Bittensor subnets.** It reads a miner's commitment from the chain, fetches the artifact the commitment points at from Hugging Face at exactly the committed revision, and checks two things:

1. **Provenance:** is the artifact byte-for-byte what the chain commits to, and, where the miner declares a build, does the declared source rebuild it?
2. **Behaviour:** does the artifact's code do what its README says? This is static analysis for the SN44 class of attacks.

These are separate verdicts on purpose. An artifact can match its commitment exactly and still be malicious. The SN44 incident was exactly that.

> **Core principle.** The hash Bittefy compares is never taken from the caller. It is always read from the chain. The API accepts `{netuid, hotkey}`, rejects any other field (a hash included), and finds the declared hash itself.

Hackathon: 2026 Bittensor Global Hackathon, Track 2 (Developer Tools & Infrastructure). [Live explorer](https://bittefy.vercel.app): a read-only snapshot of the 2026-12-21 mainnet scan plus the demo cases; live verification runs in the CLI or Docker. [Demo video](https://youtu.be/6wWBC_thWEA) (2:13, captioned). [JUDGE.md](JUDGE.md) walks through checking each claim in this README, one command per step. [docs/JUDGING.md](docs/JUDGING.md) maps the work to the judging criteria, and [docs/GO_TO_MARKET.md](docs/GO_TO_MARKET.md) covers who uses it and how it spreads.

## The problem

On model-submitting subnets, a miner trains offline, uploads to Hugging Face, and commits metadata to the chain (repo, revision, sometimes a hash). Validators poll the chain, download the referenced artifact and run it. Nobody checks that the artifact is what was committed, or that its code does what it claims:

* **Swap attack.** A miner commits hash *H*, then changes the file in the repo. The chain still says *H*. If the commitment pins a branch (`main`) instead of a commit, nothing on chain changes at all.
* **README and code diverge (SN44, December 2026).** Score Vision miner code published on Hugging Face described an ONNX batch detector. The code ran no model: `forward` returned its input, and answers came from a table keyed by the image hash. When it saw marker hostnames or paths, it read environment variables, wallet files, AWS credentials, `.env` files and Kubernetes tokens, sent them to outside hosts, and called an internal signer's `/set_weights`. No verification step caught it; an outside static review did.

Bittefy reproduces both, without real malicious code. Its SN44 regression fixture is inert, and its swap-attack fixture is built in memory. Both are caught (see [JUDGE.md](JUDGE.md)).

## What it found on mainnet (finney, 2026-12-21)

| Subnet | Commitments | Result |
| --- | --- | --- |
| SN65 | 55 live | 41 `ARTIFACT_MATCHES_COMMITMENT` (sha256 of the committed file); 14 `ARTIFACT_MISSING` (repo or revision deleted) |
| SN44 | 244 live | 62 pinned and reachable but with **no hash committed** (`NO_DECLARED_HASH`); 8 `UNPINNED` (commit a branch); 13 `ARTIFACT_MISSING`; 129 private OCI images (`UNSUPPORTED_SOURCE`); static analysis: 60 `CLEAN`, 2 flagged (medium, reviewed by hand: benign) |
| SN37 | demo target | `Grayx/jpii_11`: taoverse secure hash matches (11 files, 6.79 GB, from LFS metadata) |
| SN65 uid 220 | download mode | 2,012,011,936 bytes re-hashed; equals the chain's `file_sha256` |

Details: [docs/FINDINGS.md](docs/FINDINGS.md) (Phase 0 survey), [docs/phase3/FINDINGS.md](docs/phase3/FINDINGS.md) (SN44 static analysis, including false positives found and fixed).

## Quick start

```bash
docker compose up -d --build          # explorer + API on http://localhost:8000, with demo cases
docker compose run --rm bittefy verify --netuid 65 \
  --hotkey 5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B --db /data/bittefy.db
```

Without docker (Python 3.11 and [uv](https://docs.astral.sh/uv/)):

```bash
uv sync
uv run pytest                          # 273 tests; mock-first, offline (docker tests skip without docker)
uv run bittefy verify --netuid 65 --hotkey 5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B
uv run bittefy analyze tests/fixtures/analysis/sn44_pattern
```

## CLI

| Command | What it does |
| --- | --- |
| `bittefy chain commitments --netuid N [--hotkey H] [--live]` | Read and parse commitments (read-only) |
| `bittefy verify --netuid N --hotkey H [--mode download] [--rebuild] [--db]` | One verification. Exit code: 0 match, 1 mismatch, 2 could not verify, 3 transport failure (no verdict) |
| `bittefy scan --netuid N --db X` | Verify every live commitment on a subnet into the registry |
| `bittefy watch --netuid N --interval 60 --db X` | Poll the chain and verify each new or changed commitment; resumes from the registry |
| `bittefy analyze <path>` | Static analysis of a local directory (parsed with `ast`, never run) |
| `bittefy rebuild pull` / `rebuild local <dir> --twice` | Pull the pinned build images / build a tree the way a verifier will, and check determinism |
| `bittefy serve --db X` | REST API and explorer ([docs/phase5/API.md](docs/phase5/API.md)) |
| `bittefy demo seed --db X` | Store the fixture demo cases (kept apart from chain data) |

## Verdicts

**Axis 1, provenance:**

| Verdict | Meaning |
| --- | --- |
| `VERIFIED` | declared = artifact = rebuild from the declared source |
| `ARTIFACT_MATCHES_COMMITMENT` | declared = artifact; no build declared, or none possible (model weights) |
| `MISMATCH` | the artifact is not what the chain commits to |
| `REBUILD_MISMATCH` | matches the chain, but the declared source does not build it |
| `ARTIFACT_MISSING` | the committed repo or revision is gone |
| `UNPINNED` | commits a branch, not a revision: never fetched, since it can change at any time |
| `NO_DECLARED_HASH` | pinned and reachable; the subnet's format commits no hash (SN44) |
| `NO_COMMITMENT`, `UNPARSEABLE`, `NOT_AN_ARTIFACT`, `UNSUPPORTED_SOURCE` | nothing verifiable, and the reason why |

**Axis 2, behaviour:** `CLEAN`, `FLAGGED(n)`, or `NO_CODE`. The eight rules: `ENV_FINGERPRINT`, `CREDENTIAL_READ`, `OUTBOUND_EXFIL`, `WEIGHT_MANIPULATION`, `PLACEHOLDER_MODEL`, `README_CODE_DRIFT`, `DYNAMIC_EXEC`, `OBFUSCATION`.

## Architecture

```
src/bittefy/
├── chain/       read-only Subtensor access (an allowlist proxy refuses anything but reads)
│   └── parsers/ one file per commitment format: taoverse (SN6/9/37), sn65, sn44, generic
├── artifact/    revision-pinned HF fetch (retries, Xet fallback), canonical digest, taoverse hashes
├── analysis/    ast rules + report (code is parsed, never imported)
├── rebuild/     build manifest, digest-pinned recipes, network-isolated docker runner
├── verify.py    the pipeline: commitment → artifact → provenance + behaviour (+ rebuild)
├── registry/    SQLAlchemy store (SQLite by default)
├── api/         FastAPI routes, Prometheus metrics, Jinja2 explorer (third-party art: [CREDITS](src/bittefy/api/static/CREDITS.md))
├── watch.py     polling watcher
└── cli.py
```

Adding a subnet means adding one parser file that implements `CommitmentParser` (`chain/parsers/base.py`) and registering its netuid.

## Known limits

Read these before relying on a verdict.

* **Bittefy verifies the committed artifact, not the process a miner runs.** Attesting a running process needs TEE or remote attestation and is out of scope. What Bittefy checks is what validators download and run.
* **Model weights cannot be rebuilt.** No subnet publishes the data, seed and recipe, and GPU training is not deterministic. For weights, the best honest verdict is `ARTIFACT_MATCHES_COMMITMENT`. `VERIFIED` exists only for artifacts with a declared, reproducible build (`bittefy.build.json`). **No live subnet declares one today.** The demo `VERIFIED` case is a fixture. ([docs/phase4/REBUILD.md](docs/phase4/REBUILD.md))
* **One build recipe:** pure-Python wheels with setuptools, offline.
* **Metadata mode trusts the Hub's LFS sha256** for large files. `--mode download` re-hashes every byte. A test shows a lying hub is caught only in download mode.
* **SN44's format commits no hash.** Integrity there rests on the git commit sha alone (`NO_DECLARED_HASH`). SN44's private track commits OCI image digests, which Bittefy does not fetch (`UNSUPPORTED_SOURCE`).
* **Static analysis sees code only.** Weights, native extensions and files fetched at runtime are out of view. There is no inter-procedural data flow. Determined obfuscation can evade any static rule set: the rules target the incident class and common variants and are not a sandbox. Medium findings mean "look at this", not "malicious".
* **taoverse's file set is measured, not specified.** Bittefy reproduced it on 6 of 6 live models (all files except `README.md` and `.gitattributes`) and falls back to the whole repo.
* **Never writes to the chain**, holds no wallet and spends no TAO.

## Disclosure

Bittefy is conceptually derived from Sorofy, the author's earlier Soroban contract verification project. Two design principles carry over: the compared hash comes from the chain, never from the caller; and builds run digest-pinned and network-isolated. The code was written from scratch for this hackathon; no code is shared. Full statement: [docs/DISCLOSURE.md](docs/DISCLOSURE.md).

## License

MIT. See [LICENSE](LICENSE). The explorer's artwork and fonts have their own terms: [CREDITS.md](src/bittefy/api/static/CREDITS.md).
