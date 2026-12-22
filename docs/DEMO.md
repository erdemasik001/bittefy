# Demo video script (2–3 minutes, recorded)

The recorded video is 2:13 long, with English captions and no voice-over (HackQuest asks for a "demo video or live product walkthrough" and states no voice, length or language rule). Its terminal scenes replay the real output of the commands, with waiting time cut. The table below is the longer plan it is based on; it also works for a live walkthrough.

Setup before recording:

* `docker compose up -d --build`
* `uv run bittefy demo seed --db bittefy.db` (on the host with docker, so the rebuild cases are included)
* `uv run bittefy scan --netuid 65 --db bittefy.db` and `uv run bittefy scan --netuid 44 --db bittefy.db`
* `uv run bittefy serve --db bittefy.db`

Every case shown is labelled either **live mainnet** or **fixture**.

| Time | Scene | On screen | Say |
| --- | --- | --- | --- |
| 0:00–0:20 | Problem | README "The problem" | On SN44 the README described an ONNX detector; the code returned its input and exfiltrated secrets. No verification step caught it. |
| 0:20–0:50 | Flow | `uv run bittefy chain commitments --netuid 65 --hotkey 5CdC…` → the HF repo at that revision → `uv run bittefy verify --netuid 65 --hotkey 5CdC…` | The hash comes from the chain, the artifact from Hugging Face at exactly that commit. Bittefy compares them; the caller never supplies a hash. |
| 0:50–1:30 | Match, **live mainnet** | SN65 uid 220: `declared == computed` (`2ba0f219…`). Then the explorer's **Reproducible wheel** demo case with three equal hashes (**fixture**) | A real miner's 2 GB file matches its commitment. Weights cannot be rebuilt, so the honest verdict is ARTIFACT_MATCHES_COMMITMENT. VERIFIED, with the rebuild hash too, needs a declared build. Here is what that looks like. |
| 1:30–2:10 | Swap attack, **fixture** | Explorer, **Swap attack** demo case → `MISMATCH`, declared ≠ computed. Then SN44 in the explorer: 8 `UNPINNED` (**live mainnet**) | The chain still holds the old hash; the repo serves new bytes. Bittefy catches it. Live: 8 SN44 miners commit a branch, so their artifact can change at any time. |
| 2:10–2:40 | FLAGGED, **fixture** (the key 30 s, do not rush) | `uv run bittefy analyze tests/fixtures/analysis/sn44_pattern`, then the explorer detail: `ARTIFACT_MATCHES_COMMITMENT` next to `FLAGGED(17)`, findings `PLACEHOLDER_MODEL` and `README_CODE_DRIFT` | This artifact is exactly what was committed, and it is malicious. That is why provenance and behaviour are two separate verdicts. |
| 2:40–3:00 | Watch + explorer, **live mainnet** | `uv run bittefy watch --netuid 65 --interval 20 --ticks 2 --db bittefy.db`; the SN65 / SN44 pages | Bittefy polls the chain the way validators do and keeps each subnet's verdicts current. |
