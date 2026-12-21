import json, sys, bittensor as bt
out = sys.argv[1]
sub = bt.Subtensor("finney")
print("block", sub.block)
for netuid in (37, 9):
    try:
        rows = sub.subnets.commitments(netuid)
    except Exception as e:
        print(netuid, "ERR", type(e).__name__, e); continue
    print(netuid, type(rows), len(rows))
    dump = []
    items = rows.items() if isinstance(rows, dict) else enumerate(rows)
    for k, c in items:
        dump.append({"hotkey": getattr(c,"hotkey",k), "uid": getattr(c,"uid",None), "block": getattr(c,"block",None),
                     "data": getattr(c,"data",None), "value": getattr(c,"value",None), "encrypted": getattr(c,"encrypted",None),
                     "status": getattr(c,"status",None), "fields": repr(getattr(c,"fields",None))})
    json.dump(dump, open(f"{out}/sn{netuid}_commitments.json","w"), indent=1, default=str)
    for d in dump[:5]: print("  ", d["uid"], d["block"], d["value"] or d["data"])
sub.close()
