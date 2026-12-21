import json, re, sys, bittensor as bt
sub = bt.Subtensor("finney")
names = sub.subnets.subnet_names()
print("n subnets", len(names)); print({k: names[k] for k in (9, 37, 44) if k in names})
hf = re.compile(r"[A-Za-z0-9_.-]+[:/][A-Za-z0-9_.-]+")
res = {}
for netuid in sorted(names):
    if netuid == 0: continue
    try: rows = sub.subnets.commitments(netuid)
    except Exception as e: print(netuid, "ERR", e); continue
    vals = [(c.hotkey, c.uid, c.block, c.value or c.data or "") for c in rows.values()]
    live = [v for v in vals if v[1] is not None]
    if not vals: continue
    res[netuid] = {"name": names[netuid], "total": len(vals), "live": len(live), "samples": [v[3][:160] for v in (live or vals)[:3]], "max_block": max(v[2] for v in vals)}
    print(netuid, names[netuid], len(vals), len(live), "|", (live or vals)[0][3][:110], flush=True)
json.dump(res, open(sys.argv[1], "w"), indent=1, default=str)
