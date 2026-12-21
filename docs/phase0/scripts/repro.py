import json, base64, hashlib, itertools
from huggingface_hub import HfApi, hf_hub_download
api = HfApi()
rows = [o for o in json.load(open("docs/phase0/dumps/taoverse_hf_check.json")) if o[2] == "EXISTS"]
results = []
for o in rows[:6]:
    _, repo, _, size, commit, declared, hotkey, files = o
    info = api.model_info(repo, revision=commit, files_metadata=True)
    fh = {}
    for s in info.siblings:
        if s.lfs: fh[s.rfilename] = base64.b64encode(bytes.fromhex(s.lfs.sha256)).decode()
        else:
            p = hf_hub_download(repo, s.rfilename, revision=commit, cache_dir=".hfcache")
            fh[s.rfilename] = base64.b64encode(hashlib.sha256(open(p,"rb").read()).digest()).decode()
    cands = {
      "all": sorted(fh),
      "no_readme_gitattr": sorted(f for f in fh if f not in ("README.md", ".gitattributes")),
      "no_gitattr": sorted(f for f in fh if f != ".gitattributes"),
    }
    hit = None
    for k, fl in cands.items():
        dh = hashlib.sha256()
        for f in fl: dh.update(fh[f].encode())
        dir_hash = base64.b64encode(dh.digest()).decode()
        sec = base64.b64encode(hashlib.sha256((dir_hash + hotkey).encode()).digest()).decode()
        if sec == declared: hit = (k, dir_hash)
    print(repo, commit[:8], "declared", declared[:12], "->", hit)
    results.append({"repo": repo, "commit": commit, "hotkey": hotkey, "declared_secure_hash": declared, "match": hit})
json.dump(results, open("docs/phase0/dumps/taoverse_repro.json","w"), indent=1)
