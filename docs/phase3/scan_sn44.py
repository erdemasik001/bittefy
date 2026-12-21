"""Scan the code of every live, pinned SN44 HF commitment with Bittefy's static analysis.

NETWORK ACCESS: reads finney (read-only) and downloads .py/README files from the
Hugging Face Hub. Miner code is parsed with ast only; nothing is imported or run.

    uv run python docs/phase3/scan_sn44.py docs/phase3/sn44_scan.json
"""

from __future__ import annotations

import collections
import json
import sys
from concurrent.futures import ThreadPoolExecutor

from bittefy.artifact.fetch import ArtifactMissing, FetchFailed, HFSource
from bittefy.chain import ChainClient, read_subnet
from bittefy.serialize import analysis_to_dict
from bittefy.verify import analyze_remote


def main(out_path: str) -> None:
    with ChainClient("finney") as client:
        block = client.block
        rows = [c for c in read_subnet(client, 44) if c.uid is not None and c.source_ref is not None
                and c.source_ref.kind == "hf" and c.source_ref.pinned]
    # many miners commit the same repo@revision: scan each once
    targets = {}
    for c in rows:
        targets.setdefault((c.source_ref.repo, c.source_ref.revision), []).append(c.uid)
    print(f"block {block}: {len(rows)} live pinned HF commitments, {len(targets)} distinct repo@revision")

    source = HFSource(attempts=2)

    def scan(key):
        repo, rev = key
        ref = next(c.source_ref for c in rows if (c.source_ref.repo, c.source_ref.revision) == key)
        try:
            report = analyze_remote(source, ref, source.list_files(ref))
            return key, analysis_to_dict(report), None
        except (ArtifactMissing, FetchFailed) as exc:
            return key, None, f"{type(exc).__name__}: {exc}"

    results = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for (repo, rev), analysis, error in pool.map(scan, targets):
            results.append({"repo": repo, "revision": rev, "uids": sorted(targets[(repo, rev)]),
                            "error": error, "analysis": analysis})

    status = collections.Counter(r["error"].split(":")[0] if r["error"] else r["analysis"]["status"].split("(")[0]
                                 for r in results)
    rules = collections.Counter(f["rule_id"] for r in results if r["analysis"] for f in r["analysis"]["findings"])
    repos_per_rule = collections.Counter(rule for r in results if r["analysis"]
                                         for rule in {f["rule_id"] for f in r["analysis"]["findings"]})
    summary = {"block": block, "live_pinned_commitments": len(rows), "distinct_targets": len(targets),
               "status": dict(status), "findings_per_rule": dict(rules), "repos_per_rule": dict(repos_per_rule)}
    json.dump({"summary": summary, "results": sorted(results, key=lambda r: r["repo"])},
              open(out_path, "w"), indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
