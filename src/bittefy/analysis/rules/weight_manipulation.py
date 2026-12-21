"""WEIGHT_MANIPULATION: miner code reaching for the validator's weight-setting path.

A miner never sets weights. Flags any call to ``*.set_weights(...)`` /
``*_do_set_weights(...)``, and any string literal that names a set-weights or
signing endpoint (the SN44 miner POSTed to an internal signer's ``/set_weights``).
"""

from __future__ import annotations

import ast
import re

from ..context import RepoContext
from ..model import Finding, Severity

RULE_ID = "WEIGHT_MANIPULATION"

CALL_NAMES = {"set_weights", "_do_set_weights", "set_root_weights", "commit_weights", "reveal_weights",
              "set_mechanism_weights"}
LITERAL = re.compile(
    r"set_?weights|commit_weights|reveal_weights"  # the extrinsic / endpoint names anywhere
    r"|/sign(_\w*)?(/|$|\?)"  # a signing route: ".../sign", ".../sign_extrinsic"
    # a signer host such as "central-signer:8000". Case-sensitive on purpose, so an
    # upper-case env var name like "SIGNER" is not mistaken for an endpoint.
    r"|^(https?://)?[a-z0-9.-]*signer[a-z0-9.-]*(:\d+)?(/\S*)?$",
)


def check(ctx: RepoContext) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for m in ctx.modules:
        for node in ast.walk(m.tree):
            if isinstance(node, ast.Call):
                attr = node.func.attr if isinstance(node.func, ast.Attribute) else \
                    node.func.id if isinstance(node.func, ast.Name) else None
                if attr in CALL_NAMES:
                    out.append(m.finding(RULE_ID, Severity.HIGH, node, f"calls {attr}()"))
                    seen.add((m.path, node.lineno))
    for m, const in ctx.all_strings():
        if (m.path, const.lineno) in seen or len(const.value) > 300:
            continue
        hit = LITERAL.search(const.value)
        if hit:
            out.append(m.finding(RULE_ID, Severity.HIGH, const, f"names a weight/signing endpoint {hit.group(0)!r}"))
            seen.add((m.path, const.lineno))
    return out
