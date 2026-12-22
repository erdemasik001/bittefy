# Bittefy against the Track 2 criteria

Every claim below points to a file or test that can be checked; most can be run from [JUDGE.md](../JUDGE.md).

| Criterion | Weight | What Bittefy offers | Evidence |
| --- | --- | --- | --- |
| Practical utility | 25% | Answers a real December 2026 incident (SN44): the artifact matched what was published and still did something else. Bittefy checks both axes on live mainnet data. | `bittefy scan` results in the README (SN65: 41/55 match, 14 missing; SN44: 62 with no committed hash, 8 unpinned); `tests/fixtures/analysis/sn44_pattern` |
| Technical execution & reliability | 25% | Canonical hashing that reproduces subnets' own schemes (taoverse secure hash on 6/6 live models); read-only chain access enforced by an allowlist proxy; network-isolated, digest-pinned rebuild whose output is byte-identical on arm64 (local) and amd64 (CI); transport failures never become verdicts; 273 offline tests | `chain/client.py` (`ReadOnlyProxy`), `artifact/digest.py`, `rebuild/runner.py`, `tests/test_rebuild.py::test_real_build_is_deterministic`, `tests/test_cli.py::test_verify_transport_error_is_not_a_verdict` |
| Developer experience | 15% | `docker compose up`; one CLI; REST API with OpenAPI docs; an explorer; exit codes a CI can use; `rebuild local --twice`, so miners can produce reproducible artifacts | `compose.yaml`, `JUDGE.md`, `/docs` |
| Interoperability & extensibility | 15% | A `CommitmentParser` protocol: one file per subnet format (taoverse, sn65, sn44, generic). Recipes are an image digest plus a script. Rules are one module each. Prometheus `/metrics`; any SQLAlchemy database. | `chain/parsers/`, `rebuild/recipes/`, `analysis/rules/` |
| Problem relevance | 10% | Validators download and run code from public repos with no verification layer. On SN44, 8 live miners commit a branch, so their artifact can change at any time. | `UNPINNED` verdicts in the registry |
| Originality | 10% | Other verification-adjacent Track 2 projects in the build spec's December 2026 survey sample miner answers, gate merges, or check weights or consensus. None ties the on-chain commitment to the artifact and its source. Bittefy separates provenance from behaviour. | README, "The problem" |

## Honest scope

Read this together with the table above.

* `VERIFIED`, the top verdict that requires a rebuild, is reachable only for artifacts that declare a build. No live subnet does today, so the demo `VERIFIED` case is a fixture.
* Model weights get `ARTIFACT_MATCHES_COMMITMENT` at best. Bittefy never claims a weight file was rebuilt.
* SN44's private track (129 OCI images) is not fetched.
