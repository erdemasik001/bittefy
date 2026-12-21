import json, base64, hashlib, re, sys
from huggingface_hub import HfApi, hf_hub_download
from huggingface_hub.utils import HfHubHTTPError
api = HfApi(); pat = re.compile(r"^([^:]+):([^:]+):([0-9a-f]{40}):([A-Za-z0-9+/]{43}=):(\d+)$")
out = []
for n in (37, 9):
    rows = json.load(open(f"docs/phase0/dumps/sn{n}_commitments.json"))
    tried = 0
    for x in rows:
        m = pat.match(x["value"] or "")
        if not m: continue
        ns, name, commit, sh, comp = m.groups()
        try: info = api.model_info(f"{ns}/{name}", revision=commit, files_metadata=True, timeout=15)
        except Exception as e:
            out.append((n, f"{ns}/{name}", "MISSING", type(e).__name__)); tried += 1
            if tried > 40: break
            continue
        size = sum(s.size or 0 for s in info.siblings)
        out.append((n, f"{ns}/{name}", "EXISTS", size, commit, sh, x["hotkey"], [ (s.rfilename, s.size, bool(s.lfs)) for s in info.siblings]))
        tried += 1
        if tried > 40: break
ex = [o for o in out if o[2] == "EXISTS"]
print("checked", len(out), "exists", len(ex))
for o in sorted(ex, key=lambda o: o[3])[:6]: print(o[0], o[1], o[3], o[4][:8], [f[0] for f in o[7]])
json.dump(out, open("docs/phase0/dumps/taoverse_hf_check.json", "w"), indent=1)
