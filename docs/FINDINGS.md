# Phase 0 — Findings

Date: 2026-12-21 · Chain: finney, block ~9,771,300, runtime `spec_version` 600 · SDK: `bittensor` 11.3.15 · Python 3.11 (uv)

All chain access in this phase was read-only. Raw dumps are in `docs/phase0/dumps/`, the scripts that produced them in `docs/phase0/scripts/`.

## TL;DR — four surprises that change the spec

1. **SN37 and SN9 are no longer model-submission subnets.** Their netuids were reassigned (SN9 = `iota`, SN37 = `Aurelius`). The 1,650 (SN37) and 2,013 (SN9) commitments still in storage all belong to hotkeys that are **no longer registered** (0 live UIDs). The newest SN37 commitment is from block 5,876,633. They are still usable as historical fixtures and demo data, but `bittefy watch --netuid 37` would watch nothing.
2. **The "hash encrypted with the hotkey" is not encryption.** It is `secure_hash = b64(sha256(dir_hash_b64 + hotkey_ss58))`. The hotkey is public, so it is **fully verifiable**. Reproduced 6/6 on real SN37 commitments (see §3).
3. **A silent "swap attack" is impossible when the commitment pins a full HF commit sha**, because HF repos are git: the commit sha covers the tree, including the LFS pointers, which carry each file's sha256. Most live subnets pin a sha. For those, `MISMATCH` means the miner **declared a wrong hash**, not that the file was swapped later. The real swap surface is **unpinned references** (branch names, bare repo ids, gists). These exist on mainnet today (§5).
4. **No subnet commits a link from source code to weights.** Model weights are training outputs with no declared build recipe, so open question 5 resolves to "**not reproducible**" for ML artifacts. Recommendation: move the product's centre to Phase 2 + Phase 3 and cut Phase 4 down hard (§7).

## 1. Real SDK API surface (`bittensor` 11.3.15)

| Spec says | Reality | Note |
| --- | --- | --- |
| `bt.Subtensor()` / `bt.Subtensor("test")` | ✅ `Subtensor(network='finney', *, policy=None, fallback_endpoints=None, archive_endpoints=None, retry_forever=False, substrate=None)` | `policy=` may let us enforce read-only (check in Phase 1) |
| `bt.AsyncSubtensor` gone | ✅ gone | |
| `client.identity.commitment(netuid, hotkey_ss58)` | ⚠️ exists, but reads **only** `Commitments.CommitmentOf` | Returns `None` for timelock-revealed commitments (most live ones). Do not use it as the main read path. |
| `client.subnets.commitments(netuid)` | ✅ `-> dict[str, NeuronCommitment]` (`_CommitmentMap`), keyed by hotkey, newest first. Kwargs: `block=`, `revealed_encoding: Literal["raw","scale"]` | **Main read path.** Covers plain and revealed commitments. |
| — | `client.identity.commitments(netuid)` → `list[dict]` | Display rows (`hotkey, uid, commitment, block, status, …`) |
| `client.identity.revealed_commitment(...)` | ✅ raw `RevealedCommitments` storage value | |
| `sub.subnets.metagraph(netuid)` | ✅ `metagraph(netuid, block=None, *, commitments=True, revealed_encoding='raw')` | |
| `client.at(block)` | ✅ exists | |
| `sub.query(bt.storage.…)` | ⚠️ storage descriptors live in `bittensor._generated.storage` / `bittensor._generated.constants`; `sub.constant(item)` for constants | |
| — | `Subtensor.block` is a **property**, not a method | |
| — | Other reads: `subnets.subnet_names()`, `subnets.all()`, `subnets.info(netuid)` | |

`NeuronCommitment` fields: `hotkey, netuid, uid (None once deregistered), block, queried_block, deposit, data, encrypted, reveal_round, revealed: list[(reveal_block, plaintext)], fields`, plus `.value` (the current visible content) and `.status` (`plain | sealed | revealed | failed`).

Write-capable methods on `Subtensor` that the Phase 1 read-only guard must block: `submit_call, submit_shielded, submit_signature, execute, execute_tool, register_wallet, mine_pow_registration, prepare_*_call, multisig`.

## 2. Commitments pallet, measured on finney

| Item | Value | Source |
| --- | --- | --- |
| `MaxFields` | **3** | `Commitments.MaxFields` constant |
| `InitialDeposit` / `FieldDeposit` | **0 / 0** | constants. The spec assumed a non-zero deposit; it is zero today. |
| `MaxSpace` | **3100** | storage |
| `Data::Raw` | ≤ **128** bytes | `pallets/commitments/src/types.rs` |
| `Data::BigRaw` | ≤ **512** bytes | `MAX_BIGRAW_COMMITMENT_SIZE_BYTES`, types.rs:422 |
| `Data::TimelockEncrypted` | ≤ **1024** bytes + `reveal_round: u64` | `MAX_TIMELOCK_COMMITMENT_SIZE_BYTES`, types.rs:421 |
| Hash variants | `BlakeTwo256, Sha256, Keccak256, ShaThree256` (32 bytes) | types.rs |
| Others | `None, ResetBondsFlag, TimelockRevealFailed` | types.rs |
| Revealed history | at most 10 entries (`MAX_REVEALS = 10`) | lib.rs:1342 |

(subtensor `main` @ `d268eb48`, 2026-12-21.)

**Wire detail the parsers must handle:** revealed (timelock) payloads come back with `revealed_encoding="raw"` still carrying a **SCALE compact length prefix**. Examples: `0x69 0x01` → `0x0169 >> 2 = 90` = payload length. That prefix is why the SDK shows some payloads as `i{...}`, `A{...}` or `0x8501…`. Rule: strip a 1-, 2- or 4-byte compact prefix **only when** the decoded length equals the remaining length exactly.

## 3. SN37 / SN9 / SN6 format (taoverse), read from source

Source: `macrocosm-os/taoverse`. finetuning pins `taoverse==1.4.1` (commit `d37be542`). Diffed against `main` @ `8fda7258`: hashing and format code are identical. Only competition-scheduling logic and the `AutoModel` loader changed.

**Commitment string** (`taoverse/model/data.py`, `ModelId.to_compressed_str`):

```
{namespace}:{name}:{commit}:{secure_hash}:{competition_id}
```

* `commit`: 40-hex HF commit sha (or the literal `None`)
* `secure_hash`: 44-char base64 of a sha256
* `competition_id`: int (SN6 uses strings like `l3`)
* Legacy (fewer than 5 tokens): `ns:name:commit:hash`. Treat it as competition 0, with `hash` taken from token 3.
* Max 128 bytes (`MAX_METADATA_BYTES`), so it fits in one `Raw` field.

**Hash algorithm** (`storage/disk/utils.py`, `model/utils.py`, `model_updater.py`):

```
file_hash(f)  = b64( sha256(bytes(f)) )
dir_hash      = b64( sha256( concat( file_hash(f).encode() for f in walk(snapshot) ) ) )
                # os.walk, dirnames.sort(), filenames sorted; PATHS ARE NOT HASHED
secure_hash   = b64( sha256( (dir_hash + hotkey_ss58).encode() ) )
```

* `walk(snapshot)` covers the files `transformers.from_pretrained` + `AutoTokenizer` pulled into `models--ns--name/snapshots/<commit>/`, after symlinks are realized.
* **Measured:** that set = every repo file except `README.md` and `.gitattributes`. **6/6 real SN37 commitments reproduced** (`Grayx/jpii_{1,7,8,9,10,11}`), see `dumps/taoverse_repro.json`.
* Caveat: the file set depends on which files `transformers` chooses to download. A repo holding extra files that `from_pretrained` ignores (e.g. `training_args.bin`) would hash differently under our rule. Phase 2 must record which rule produced a match.
* Weakness to call out in the README: file paths are not part of the hash, so renaming files keeps it the same.

**Fast path:** the HF API (`model_info(files_metadata=True)`) returns `lfs.sha256` for every LFS file. Bittefy can compute the declared hash without downloading GBs of weights. Proposal: offer both a `--mode metadata` (trusts HF's LFS metadata) and a `--mode download` (independent re-hash). The verdict records which mode produced it.

**Private repos:** `upload_model` pushes with `private=True`, but miner docs require the repo to be **public once committed**, and `--update_repo_visibility` flips it. A repo that is still private or deleted after commitment cannot be evaluated by validators either, so `ARTIFACT_MISSING` is the correct, meaningful verdict. It is not a gap in Bittefy. We focus on public repos.

## 4. Live subnets with HF/artifact commitments (scan of all 136 subnets)

Full scan: `dumps/all_subnets_scan.json`. The subnets relevant to Bittefy:

| netuid | name | live / total | payload format | declared hash? |
| --- | --- | --- | --- | --- |
| **65** | True Performance Network | 55 / 55 | JSON `{spec, competition_id, repository, file, file_sha256, huggingface_revision, runs}` | **yes, sha256 of a single file** |
| **44** | Score (the incident subnet) | 243 / 699 | JSON `{role, model, revision, chute_id, slug, hotkey, element_id}`; private track `{image_repo, image_tag, image_digest}` | no (revision pin only) |
| 17 | 404—GEN | 201 / 738 | JSON `{repo, commit}` | no |
| 117 | everyframe.studio | 32 / 34 | `g1r\|repo\|commit\|hash16` | truncated 16-hex |
| 14 | Cacheon | 28 / 313 | JSON `{v, h: sha256, u: HF resolve URL @ sha}` | yes (bundle) |
| 21 | AdTAO | 245 / 3921 | `sn21-model:v1:ghcr.io/…@sha256:…` | image digest |
| 58 | Attune | 346 / 450 | `ghcr.io/…@sha256:…` | image digest |
| 6, 9, 37 | (taoverse, historic) | 0 live | taoverse string | yes, `secure_hash` |
| 3 | Teutonic | 0 / 6750 | `v4\|repo\|hf:sha\|hotkey` | no |

**SN65 HF check (all 55 live miners):** 41 `MATCH` (HF `lfs.sha256` == declared `file_sha256` at the pinned revision), **14 `ARTIFACT_MISSING`** (repo deleted), 0 `MISMATCH`. About a quarter of live, registered miners on SN65 point at artifacts that no longer exist. That is a real, current finding.

**SN44 HF check (live, public track):** 63 repos reachable, 11 `RepositoryNotFound`, 1 `RevisionNotFound` (history rewritten after the commitment), 133 on the private docker track, and 35 with other payloads. Every reachable repo contains `miner.py` and an `.onnx` file. That is exactly the code shape of the SN44 incident and the ideal target for Phase 3 static analysis. (Repos were listed via metadata only; no miner code was downloaded or executed.)

## 5. Unpinned references (the real swap surface)

Mainnet commitments that do **not** pin a content-addressed revision:

* SN38 ChronoLLM: `ngisedroba191026/wigin-submission-slot-02`, a bare repo id with no revision
* SN68 NOVA: `uchiha0818/nova-sniper-47/main/…txt`, a **branch** (`main`)
* SN43 Graphite: `https://gist.github.com/…`, a mutable gist
* SN123 MANTIS: an R2 bucket URL, mutable

For these, the artifact can change after the commitment and nothing on chain notices. **Proposal:** a new provenance verdict `UNPINNED`: the commitment references a mutable location, so integrity is unverifiable by construction. That gives the "swap attack" narrative an honest, real-world target. The live `MISMATCH` demo then becomes a fixture plus, where possible, a real `UNPINNED` case.

## 6. Demo set (public, verifiable, checked today)

| # | Subnet | Hotkey | Commitment block | Artifact | Declared hash | Expected verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | SN65 (live, uid 220) | `5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B` | 8,913,997 | `Lollab/tpn-genesis-s1@50bc274a…` / `S1-Q8_0.gguf` (2.0 GB) | `2ba0f219…6372cb9` | `ARTIFACT_MATCHES_COMMITMENT` |
| 2 | SN65 (live, uid 151) | `5CfWovBMC8TGmvPzcteB69CV1KhFccdSNsE8VkV4mm7x4ur7` | 8,913,994 | `Destilly/dq-001-3-2b-q8@edc827a4…` / `model.gguf` (2.0 GB) | `731a8976…2505ae9`* | `ARTIFACT_MATCHES_COMMITMENT` |
| 3 | SN37 (historic, taoverse) | `5CAxAUyJU6RyDshy1LLQQdYjDKEZzNDx3JGq1eZNYMXJ1PbV` | 5,876,633 | `Grayx/jpii_11@fa3a6ade…` (6.8 GB, 2 shards) | `GLlzjzpAFLhk7rlfEx/JcDC0FE/I2WBNdeCakmh446Y=` | `ARTIFACT_MATCHES_COMMITMENT` |
| + | SN65 (live, uid 89) | `5EnMbp8vLCE2CMgC4eLxeKgFXTDHYgqiJ1vnXp2k5PmkaBZv` | 9,425,004 | `jacob361/ttt` | `c29ac5b9…` | `ARTIFACT_MISSING` |
| + | SN44 (live, uid 135) | `5E59tcLqceUgPN665KVU518WovYyohH3UJ7PKzH3UdJDBZNP` | 9,771,297 | `Cargile/dunlin-790@fc23fb6e…` (`miner.py`, `model.onnx`) | none | Phase 3 analysis target |

\* Full values are in `dumps/sn65_hf_check.json`. Targets 1–3 were matched today via HF LFS metadata (and target 3 via the reproduced taoverse algorithm). The Phase 2 `download` mode re-hashes them independently.

## 7. Answers to the spec's open questions

1. **SN37/SN9 format:** see §3, read from source and reproduced on chain data. But these subnets are dead, so the primary parsers should be **SN65, SN44 and taoverse** (`sn37.py` → `taoverse.py`, reusable for SN6/9/37).
2. **What is actually verifiable:** everything public with a pinned revision. "Encryption" is a public-input keyed hash. Private or deleted repos get `ARTIFACT_MISSING`, which is also what validators experience.
3. **`MaxFields` / per-field bytes:** 3; Raw 128, BigRaw 512, Timelock 1024.
4. **SDK vs spec:** mostly matches. Use `subnets.commitments`, not `identity.commitment`; `.block` is a property; storage descriptors live in `_generated`.
5. **Bit-for-bit reproducible ML builds:** not available. No subnet commits a training recipe, data or seed alongside the weights, and GGUF/safetensors files are training outputs. A rebuild is only meaningful for **packaging steps** (for example, docker images on SN21/SN58/SN44's private track, which are already digest-pinned) or for code-only artifacts. **Recommendation:** shrink Phase 4 to an honest "rebuild not applicable" path plus, at most, one docker/code-only recipe. Spend the saved time on Phase 3 (SN44 static analysis on 63 live repos) and a new `UNPINNED` check.

## 8. Proposed spec changes (need approval)

* Provenance verdicts: add `UNPINNED`. Keep `ARTIFACT_MATCHES_COMMITMENT` as the realistic top verdict for weights. `VERIFIED` only where a rebuild is meaningful.
* Parsers: `taoverse.py` (SN6/9/37), `sn65.py`, `sn44.py` (no hash: provenance = revision pin plus repo reachability), `generic.py`.
* `Commitment.declared_hash` needs an `algo`/scheme tag: `taoverse_secure_b64`, `sha256_file_hex` or `none`. The schemes are not comparable to each other.
* The demo's live watch target becomes **SN65** (hash-bearing) or **SN44** (incident subnet) instead of SN37.
* The `MISMATCH` demo uses a fixture (an honest swap simulation) plus a real `UNPINNED` / `ARTIFACT_MISSING` case from mainnet.
