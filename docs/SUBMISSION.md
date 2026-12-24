# Submission: 2026 Bittensor Global Hackathon

Deadline: **2027-01-19 15:59 UTC**. Track: **Track 2, Developer Tools & Infrastructure.**

## Project overview (paste into the form)

**Name:** Bittefy

**One line:** Bittefy checks that what a miner committed on chain is what validators actually download, and that its code does what its README says.

**Short description (≈100 words):**

> Bittefy verifies artifacts committed on Bittensor subnets. Given only a netuid and a hotkey, it reads the miner's commitment from the chain, fetches the Hugging Face artifact at exactly the committed revision, and compares hashes using the subnet's own scheme. Where a build is declared, it also rebuilds the artifact from source inside a network-isolated, digest-pinned container. A second, independent axis statically analyses the artifact's code for the patterns of the December 2026 SN44 incident: placeholder models, credential reads, exfiltration, weight manipulation. A CLI, a REST API, an explorer and a watch mode report both verdicts. Bittefy is read-only and never writes to the chain.

**Long description:**

On model-submitting subnets, validators download and run whatever a commitment points at. Nobody checks that the artifact is what was committed, or that its code does what it claims. SN44 showed the cost: published miner code described an ONNX detector but ran no model, and it exfiltrated secrets when it recognised validator infrastructure.

Bittefy gives two separate verdicts:

* **Provenance.** `VERIFIED`, `ARTIFACT_MATCHES_COMMITMENT`, `MISMATCH`, `REBUILD_MISMATCH`, `ARTIFACT_MISSING`, `UNPINNED` and others. The compared hash is always read from the chain, never taken from the caller.
* **Behaviour.** `CLEAN` or `FLAGGED(n)`, from eight `ast`-based rules. Code is parsed, never run.

On mainnet, 2026-12-21:

* SN65: 41 of 55 live miners match their commitment; 14 point at repos that no longer exist.
* SN44: 62 miners commit no hash at all, and 8 commit a branch that can change at any time.

The limits are documented: weights cannot be rebuilt, so `VERIFIED` requires a declared build, and no live subnet declares one yet.

## Links

| Item | Where |
| --- | --- |
| Repository | https://github.com/erdemasik001/bittefy (MIT) |
| Setup + technical docs | `README.md`, `docs/phase*/` |
| CI | https://github.com/erdemasik001/bittefy/actions/workflows/ci.yml: tests including real rebuilds, determinism, image build |
| Live explorer | https://bittefy.vercel.app (read-only snapshot of the 2026-12-21 scan; built with `deploy/vercel/build.sh`) |
| Working prototype | `docker compose up -d --build`, then http://localhost:8000 on the same machine |
| Step-by-step judge walkthrough | `JUDGE.md` |
| Demo video | https://youtu.be/6wWBC_thWEA (captioned, 2:13; script: `docs/DEMO.md`) |
| Go-to-market summary | `docs/GO_TO_MARKET.md` |
| Pre-existing work disclosure | `docs/DISCLOSURE.md` |
| Judging criteria map | `docs/JUDGING.md` |

## Checklist (spec §11)

- [x] Project overview: name, description, Track 2 (above)
- [x] Open-source GitHub repo with setup instructions and technical docs: https://github.com/erdemasik001/bittefy (MIT; CI green)
- [x] Working prototype (CLI, API, explorer, watch; `docker compose up`)
- [x] Demo video: https://youtu.be/6wWBC_thWEA
- [x] Written go-to-market summary (`docs/GO_TO_MARKET.md`)
- [x] `docs/DISCLOSURE.md`
- [x] `docs/JUDGING.md`
- [x] `JUDGE.md`: steps 1–8 run verbatim from a fresh clone on 2026-12-21
- [x] Known limits section in the README

Reminders from the rules:

* A team has 1–5 people. Each person joins one team and submits one project; the track choice is binding.
* There is no live pitch.
* Payment is on-chain USDC after KYC.
