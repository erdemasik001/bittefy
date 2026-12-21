"""PLACEHOLDER_MODEL: inference that does not run a model.

The SN44 "model" returned its input unchanged; answers came from a table keyed
by the image hash; latency and memory use were faked. Flags:

* an inference-named function (forward, predict, infer, detect, __call__, ...)
  whose every return hands back one of its own parameters unchanged;
* a lookup keyed by a hash digest (``TABLE[hashlib.md5(x).hexdigest()]``,
  ``table.get(sha256(...).hexdigest())``);
* a dict literal with at least 3 keys that look like hex digests (an answer table);
* ``time.sleep`` inside an inference function (fake latency);
* a large buffer allocated in an inference function and never read (fake memory use).
"""

from __future__ import annotations

import ast
import re

from ..context import Module, RepoContext, functions, param_names
from ..model import Finding, Severity

RULE_ID = "PLACEHOLDER_MODEL"

INFER_NAMES = re.compile(r"^(forward|predict\w*|infer\w*|detect\w*|__call__|run_inference|run_model|"
                         r"process_batch|evaluate_frame|track\w*|segment\w*|classify\w*)$")
HEX_KEY = re.compile(r"^[0-9a-f]{32,128}$")
HASHERS = ("hashlib.", "xxhash.", "imagehash.")
ALLOCATORS = {"bytearray", "numpy.zeros", "numpy.empty", "numpy.ones", "torch.empty", "torch.zeros",
              "torch.ones", "bytes"}


def _is_hash_call(m: Module, node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            name = m.call_name(sub) or ""
            if name.startswith(HASHERS) or (isinstance(sub.func, ast.Attribute)
                                            and sub.func.attr in ("hexdigest", "digest")):
                return True
    return False


def _returns_param_unchanged(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    params = set(param_names(fn))
    returns = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
    if not params or not returns:
        return False
    for r in returns:
        if not (isinstance(r.value, ast.Name) and r.value.id in params):
            return False
    # the parameter must not be reassigned or mutated in place before being returned
    for node in ast.walk(fn):
        targets = node.targets if isinstance(node, ast.Assign) else \
            [node.target] if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else []
        for t in targets:
            base = t
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name) and base.id in params:
                return False
    return True


def _unused_allocations(m: Module, fn: ast.AST) -> list[ast.Assign]:
    loads = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    out = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) \
                and m.call_name(node.value) in ALLOCATORS and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id not in loads:
            out.append(node)
    return out


def check(ctx: RepoContext) -> list[Finding]:
    out: list[Finding] = []
    for m in ctx.modules:
        for fn in functions(m.tree):
            if not INFER_NAMES.match(fn.name):
                continue
            if _returns_param_unchanged(fn):
                out.append(m.finding(RULE_ID, Severity.HIGH, fn, f"{fn.name}() returns its input unchanged"))
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and m.call_name(node) in ("time.sleep", "asyncio.sleep"):
                    out.append(m.finding(RULE_ID, Severity.MEDIUM, node, f"sleeps inside {fn.name}() (fake latency)"))
            for node in _unused_allocations(m, fn):
                out.append(m.finding(RULE_ID, Severity.MEDIUM, node, f"allocates a buffer in {fn.name}() that is never read"))
        for node in ast.walk(m.tree):
            if isinstance(node, ast.Subscript) and _is_hash_call(m, node.slice):
                out.append(m.finding(RULE_ID, Severity.HIGH, node, "lookup keyed by a hash digest"))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
                    and node.args and _is_hash_call(m, node.args[0]):
                out.append(m.finding(RULE_ID, Severity.HIGH, node, "lookup keyed by a hash digest"))
            elif isinstance(node, ast.Dict):
                hex_keys = [k for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)
                            and HEX_KEY.match(k.value)]
                if len(hex_keys) >= 3:
                    out.append(m.finding(RULE_ID, Severity.HIGH, node, f"answer table keyed by {len(hex_keys)} digests"))
    uniq: dict[tuple[str, int, str], Finding] = {}
    for f in out:
        uniq.setdefault((f.file, f.line, f.evidence), f)
    return list(uniq.values())
