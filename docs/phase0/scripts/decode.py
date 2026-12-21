import json
d = json.load(open("docs/phase0/dumps/candidate_subnets.json"))
def payload(v):
    b = bytes.fromhex(v[2:]) if v.startswith("0x") else v.encode("utf-8","surrogateescape")
    # strip SCALE compact length prefix if it matches
    m = b[0] & 3
    if m == 0 and (b[0] >> 2) == len(b) - 1: return b[1:]
    if m == 1 and len(b) > 2 and (int.from_bytes(b[:2], "little") >> 2) == len(b) - 2: return b[2:]
    return b
for n in ("65", "14", "44", "17"):
    live = [x for x in d[n] if x["uid"] is not None]
    print(f"== SN{n} live={len(live)}")
    for x in live[:2]: print("  ", x["uid"], x["hotkey"][:10], payload(x["value"]).decode("utf-8", "replace")[:500])
