import json, collections
from huggingface_hub import HfApi
from huggingface_hub.utils import RepositoryNotFoundError, RevisionNotFoundError, GatedRepoError
exec(open("docs/phase0/scripts/decode.py").read().split("for n in")[0])
api = HfApi()
res = []
for x in [x for x in d["65"] if x["uid"] is not None]:
    p = json.loads(payload(x["value"]))
    try:
        info = api.model_info(p["repository"], revision=p["huggingface_revision"], files_metadata=True, timeout=20)
        f = {s.rfilename: s for s in info.siblings}.get(p["file"])
        actual = f.lfs.sha256 if f and f.lfs else None
        st = "MATCH" if actual == p["file_sha256"] else ("FILE_MISSING" if not f else "MISMATCH")
        size = f.size if f else None
    except (RepositoryNotFoundError, RevisionNotFoundError, GatedRepoError) as e:
        st, actual, size = "ARTIFACT_MISSING:" + type(e).__name__, None, None
    res.append({"uid": x["uid"], "hotkey": x["hotkey"], "block": x["block"], **p, "hf_lfs_sha256": actual, "size": size, "status": st})
    print(x["uid"], p["repository"], p["file"], size, st, flush=True)
print(collections.Counter(r["status"] for r in res))
json.dump(res, open("docs/phase0/dumps/sn65_hf_check.json", "w"), indent=1)
