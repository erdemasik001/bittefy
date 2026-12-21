"""Record raw commitment storage values from finney into tests/fixtures/storage.json.

NETWORK ACCESS: this script reads the live chain (read-only). The test suite
never runs it; tests only read the JSON it produced.

    uv run python tests/fixtures/record_fixtures.py
"""

from __future__ import annotations

import json
from pathlib import Path

from bittefy.chain import ChainClient
from bittefy.chain.commitments import _storage
from bittefy.chain.payload import strip_compact_prefix, text_to_bytes

OUT = Path(__file__).with_name("storage.json")


def _payload_text(entry_c, entry_r) -> str:
    if entry_r:
        return strip_compact_prefix(text_to_bytes(entry_r[-1][0])).decode("utf-8", "replace")
    fields = (entry_c or {}).get("info", {}).get("fields", [])
    return "".join(
        text_to_bytes(v).decode("utf-8", "replace") for f in fields if isinstance(f, dict) for k, v in f.items()
        if k.startswith("Raw") or k == "BigRaw"
    )


# netuid -> selectors: each picks the first hotkey whose payload text satisfies it.
SELECT = {
    37: {
        "taoverse_pinned": lambda t, hk: hk == "5CAxAUyJU6RyDshy1LLQQdYjDKEZzNDx3JGq1eZNYMXJ1PbV",
        "taoverse_bad": lambda t, hk: t.startswith("test:test:"),
    },
    9: {
        "taoverse_commit_none": lambda t, hk: ":None:" in t and t.count(":") == 4,
        "taoverse_legacy_4tok": lambda t, hk: t.count(":") == 3,
    },
    65: {
        "demo_uid220": lambda t, hk: hk == "5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B",
        "demo_uid151": lambda t, hk: hk == "5CfWovBMC8TGmvPzcteB69CV1KhFccdSNsE8VkV4mm7x4ur7",
        "missing_uid89": lambda t, hk: hk == "5EnMbp8vLCE2CMgC4eLxeKgFXTDHYgqiJ1vnXp2k5PmkaBZv",
    },
    44: {
        "hf_pinned_uid135": lambda t, hk: hk == "5E59tcLqceUgPN665KVU518WovYyohH3UJ7PKzH3UdJDBZNP",
        "hf_branch_main": lambda t, hk: '"revision": "main"' in t,
        "oci_private": lambda t, hk: '"image_digest": "sha256:' in t,
        "oci_bad_digest": lambda t, hk: '"sha265:' in t,
        "validator_record": lambda t, hk: '"role": "central_validator"' in t,
        "not_json": lambda t, hk: t.startswith("https://"),
    },
    17: {"generic_json": lambda t, hk: t.startswith('{"repo"')},
}


def main() -> None:
    st = _storage()
    out: dict = {}
    with ChainClient("finney") as client:
        view = client.snapshot()
        block = view.block
        for netuid, selectors in SELECT.items():
            committed = dict(view.query_map(st.Commitments.CommitmentOf, [netuid]))
            revealed = dict(view.query_map(st.Commitments.RevealedCommitments, [netuid]))
            uids = {str(h): int(u) for h, u in view.query_map(st.SubtensorModule.Uids, [netuid])}
            picked: dict = {}
            for label, pred in selectors.items():
                for hk in sorted(set(committed) | set(revealed)):
                    if pred(_payload_text(committed.get(hk), revealed.get(hk)), hk):
                        picked[label] = {
                            "hotkey": hk,
                            "uid": uids.get(hk),
                            "commitment_of": committed.get(hk),
                            "revealed": [list(e) for e in revealed.get(hk, [])],
                        }
                        break
                else:
                    print(f"SN{netuid}: no hotkey for {label}")
            out[str(netuid)] = picked
    OUT.write_text(json.dumps({"network": "finney", "block": block, "subnets": out}, indent=1, default=str))
    print(f"wrote {OUT} at block {block}")


if __name__ == "__main__":
    main()
