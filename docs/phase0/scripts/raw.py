import bittensor as bt
sub = bt.Subtensor("finney")
for n, uids in ((17,(105,185)), (44,(135,86)), (37,())):
    rows = sub.subnets.commitments(n)
    for c in rows.values():
        if c.uid in uids:
            print(f"SN{n} uid{c.uid}", repr(c.fields)[:300])
            v = c.value or c.data
            b = bytes.fromhex(v[2:]) if v.startswith("0x") else v.encode()
            print("   len(payload)", len(b), "first bytes", b[:3], "rest-len", len(b)-1, len(b)-2)
c = sub.identity.commitment(netuid=17, hotkey_ss58=[x for x in sub.subnets.commitments(17).values() if x.uid==105][0].hotkey)
print("identity.commitment ->", type(c).__name__, c.block, repr(c.data)[:120])
