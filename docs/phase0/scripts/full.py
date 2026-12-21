import json, bittensor as bt
sub = bt.Subtensor("finney")
out = {}
for n in (44, 14, 17, 117, 3, 65, 134, 6, 23, 129, 21):
    rows = [c for c in sub.subnets.commitments(n).values()]
    live = [c for c in rows if c.uid is not None] or rows
    out[n] = [{"hotkey": c.hotkey, "uid": c.uid, "block": c.block, "value": c.value or c.data} for c in rows]
    print(f"== SN{n} ({len(live)} shown-from)")
    for c in live[:2]: print("  ", c.uid, c.block, (c.value or c.data)[:400])
json.dump(out, open("docs/phase0/dumps/candidate_subnets.json","w"), indent=1, default=str)
