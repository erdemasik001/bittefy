import json, collections, re
for n in (37, 9):
    d = json.load(open(f"docs/phase0/dumps/sn{n}_commitments.json"))
    reg = [x for x in d if x["uid"] is not None]
    pat = re.compile(r"^[^:]+:[^:]+:[0-9a-f]{40}:[A-Za-z0-9+/]{43}=:\d+$")
    ok = sum(bool(pat.match(x["value"] or x["data"] or "")) for x in d)
    blocks = sorted(x["block"] for x in d)
    print(f"SN{n}: total={len(d)} registered_uid={len(reg)} taoverse_format={ok} enc={sum(bool(x['encrypted']) for x in d)} block_range={blocks[0]}..{blocks[-1]}")
    print("  statuses", collections.Counter(x["status"] for x in d))
    print("  comps", collections.Counter((x["value"] or "").split(":")[-1] for x in d).most_common(6))
    for x in reg[:5]: print("  REG", x["uid"], x["block"], x["value"])
    bad=[x["value"] for x in d if not pat.match(x["value"] or x["data"] or "")][:4]; print("  nonmatching sample", bad)
