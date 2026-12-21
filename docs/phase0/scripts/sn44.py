import json, collections
from huggingface_hub import HfApi
exec(open("docs/phase0/scripts/decode.py").read().split("for n in")[0])
api = HfApi(); st = collections.Counter(); ex = []
for x in [x for x in d["44"] if x["uid"] is not None]:
    try: p = json.loads(payload(x["value"]))
    except Exception: st["unparseable"] += 1; continue
    if "model" not in p: st["track:" + p.get("track", "?")] += 1; continue
    try:
        info = api.model_info(p["model"], revision=p["revision"], timeout=15)
        files = [s.rfilename for s in info.siblings]; st["exists"] += 1
        if len(ex) < 4: ex.append((x["uid"], p["model"], p["revision"][:8], [f for f in files if f.endswith((".py", ".md", ".onnx", ".pt", ".yaml", ".txt"))][:10]))
    except Exception as e: st["missing:" + type(e).__name__] += 1
print(st); [print(e) for e in ex]
