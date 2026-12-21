"""DYNAMIC_EXEC: running code that is not in the reviewed source.

High: ``eval``/``exec``/``compile`` (``exec(requests.get(url).text)`` is the
download-and-run pattern), ``marshal.loads``, ``__import__`` or
``importlib.import_module`` with a computed name, and shell commands built at
runtime. Medium: unpickling (``pickle.load(s)``, ``dill``, ``cloudpickle``,
``joblib.load``) and ``torch.load`` without ``weights_only=True``.
"""

from __future__ import annotations

import ast

from ..context import RepoContext
from ..model import Finding, Severity

RULE_ID = "DYNAMIC_EXEC"

HIGH_CALLS = {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "marshal.loads", "marshal.load",
              "types.FunctionType", "ctypes.CDLL", "ctypes.cdll.LoadLibrary"}
UNPICKLE = {"pickle.loads", "pickle.load", "pickle.Unpickler", "dill.loads", "dill.load", "cloudpickle.loads",
            "cloudpickle.load", "joblib.load", "_pickle.loads", "shelve.open"}
SHELL = {"os.system", "os.popen", "subprocess.call", "subprocess.run", "subprocess.Popen",
         "subprocess.check_output", "subprocess.check_call", "subprocess.getoutput"}


def _literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) or (
        isinstance(node, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) for e in node.elts))


def check(ctx: RepoContext) -> list[Finding]:
    out: list[Finding] = []
    for m in ctx.modules:
        for node in ast.walk(m.tree):
            if not isinstance(node, ast.Call):
                continue
            name = m.call_name(node) or ""
            if name in HIGH_CALLS:
                out.append(m.finding(RULE_ID, Severity.HIGH, node, f"{name}()"))
            elif name in ("__import__", "importlib.import_module") and node.args and not _literal(node.args[0]):
                out.append(m.finding(RULE_ID, Severity.HIGH, node, f"{name}() with a computed module name"))
            elif name in UNPICKLE:
                out.append(m.finding(RULE_ID, Severity.MEDIUM, node, f"{name}() can execute code"))
            elif name == "torch.load":
                safe = any(k.arg == "weights_only" and isinstance(k.value, ast.Constant) and k.value.value is True
                           for k in node.keywords)
                if not safe:
                    out.append(m.finding(RULE_ID, Severity.MEDIUM, node, "torch.load() without weights_only=True"))
            elif name in SHELL:
                shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value for k in node.keywords)
                computed = node.args and not _literal(node.args[0])
                if name in ("os.system", "os.popen") and computed or shell and computed:
                    out.append(m.finding(RULE_ID, Severity.HIGH, node, f"{name}() runs a command built at runtime"))
    return out
