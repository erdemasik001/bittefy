"""Prometheus text exposition, written by hand: a few series need no client library."""

from __future__ import annotations

import threading
from collections import Counter


def _labels(**kw) -> str:
    parts = []
    for k, v in kw.items():
        s = str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')
        parts.append(f'{k}="{s}"')
    return "{" + ",".join(parts) + "}"


class RequestCounter:
    def __init__(self):
        self._c: Counter = Counter()
        self._lock = threading.Lock()

    def inc(self, result: str) -> None:
        with self._lock:
            self._c[result] += 1

    def items(self):
        with self._lock:
            return sorted(self._c.items())


def render(counts: dict, requests: RequestCounter, version: str) -> str:
    out = [
        "# HELP bittefy_info Bittefy build information.",
        "# TYPE bittefy_info gauge",
        f"bittefy_info{_labels(version=version)} 1",
        "# HELP bittefy_hotkeys Hotkeys by provenance verdict of their latest verification (as the explorer shows).",
        "# TYPE bittefy_hotkeys gauge",
    ]
    for netuid, origin, prov, n in sorted(counts["provenance"]):
        out.append(f"bittefy_hotkeys{_labels(netuid=netuid, origin=origin, provenance=prov)} {n}")
    out += ["# HELP bittefy_hotkeys_behaviour Hotkeys by behaviour verdict of their latest verification.",
            "# TYPE bittefy_hotkeys_behaviour gauge"]
    for netuid, origin, beh, n in sorted(counts["behaviour"], key=lambda r: (r[0], r[1], r[2] or "")):
        out.append(f"bittefy_hotkeys_behaviour"
                   f"{_labels(netuid=netuid, origin=origin, behaviour=beh or 'NOT_ANALYSED')} {n}")
    out += ["# HELP bittefy_verifications_stored Verifications kept in the registry, history included.",
            "# TYPE bittefy_verifications_stored gauge"]
    for netuid, origin, n in sorted(counts["stored"]):
        out.append(f"bittefy_verifications_stored{_labels(netuid=netuid, origin=origin)} {n}")
    out += ["# HELP bittefy_findings Static-analysis findings in each hotkey's latest verification.",
            "# TYPE bittefy_findings gauge"]
    for (rule, sev), n in sorted(counts["findings"].items()):
        out.append(f"bittefy_findings{_labels(rule_id=rule, severity=sev)} {n}")
    out += ["# HELP bittefy_verify_requests_total POST /verify requests handled by this process.",
            "# TYPE bittefy_verify_requests_total counter"]
    for result, n in requests.items():
        out.append(f"bittefy_verify_requests_total{_labels(result=result)} {n}")
    return "\n".join(out) + "\n"
