# Go-to-market summary

## Who needs it

| User | Pain | What Bittefy gives them |
| --- | --- | --- |
| **Validators** | They download and run code from public repos that a miner controls | A pre-flight check before running anything: `bittefy verify` exit code 0, 1, 2 or 3; `FLAGGED` before execution |
| **Subnet owners** | Their incentive is only as honest as what miners submit; SN44 showed what happens when nobody checks | `bittefy watch` on their netuid; an explorer and `/metrics` to alert on `MISMATCH`, `UNPINNED` or `FLAGGED` |
| **Honest miners** | No way to prove their artifact is what they say it is | `bittefy.build.json` plus `bittefy rebuild local --twice`: a build anyone can reproduce gets `VERIFIED` |
| **Stakers, delegators, ecosystem researchers** | No outside view of a subnet's supply-chain hygiene | Per-subnet verdict distributions. For example, 14 of 55 SN65 miners point at deleted repos |

## Adoption path

1. **Read-only, zero-friction start.** Bittefy needs no wallet, no TAO and no cooperation from miners. Anyone can run `docker compose up` and scan a subnet today.
2. **Validators add it as a gate.** Exit codes and JSON output drop into an existing validator loop or CI. `FLAGGED` and `MISMATCH` are reasons not to run an artifact.
3. **Subnet owners require pinning, then a hash, then a build.** The verdicts give owners a concrete ladder to put in their miner rules:
   * stop `UNPINNED`
   * commit a hash (`NO_DECLARED_HASH` → `ARTIFACT_MATCHES_COMMITMENT`)
   * where the artifact is buildable code, declare a build (`VERIFIED`)
4. **Shared registry.** A hosted Bittefy instance shows every model-submitting subnet, so anyone can check a hotkey before delegating or validating.

## Distribution

* Open source; installable with `uv`/`pip`, or as a Docker image.
* Next steps after the hackathon:
  * a GitHub Action for subnet repos (verify a hotkey on every release)
  * parsers for more subnets. Each format is one file implementing `CommitmentParser`.
  * fetching OCI images, which covers SN44's private track (129 miners today)

## Sustainability

* The open-source core stays free.
* A hosted registry with alerting (webhook or Discord on a new `MISMATCH` or `FLAGGED` for a watched subnet) for subnet owners and validators.
* Ecosystem grants. Supply-chain verification is a public good for the network.
* Optional, later: publish Bittefy's verdicts on chain as attestations (spec Phase 7). This needs testnet or mainnet funds and was deliberately left out of the hackathon build.

## What success looks like in 90 days

* Three or more model-submitting subnets watched continuously.
* At least one subnet that requires pinned revisions, or a declared hash, in its miner rules.
* The first live `VERIFIED` artifact from a miner who publishes `bittefy.build.json`.
