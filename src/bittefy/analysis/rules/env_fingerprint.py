"""ENV_FINGERPRINT: branching on where the code runs.

The SN44 miner switched to hidden behaviour when it saw path markers such as
``sv-comp-`` or a host such as ``central-signer``. Flag a condition that
compares an environment-identity source (hostname, cwd, temp/home dir, argv,
``__file__``, identity env vars) with a string literal, or that tests whether
an identity env var exists.

Reading ordinary config env vars (``os.getenv("BATCH_SIZE")``) is not flagged.
"""

from __future__ import annotations

import ast

from ..context import Module, RepoContext, functions, string_parts
from ..model import Finding, Severity

RULE_ID = "ENV_FINGERPRINT"

IDENTITY_CALLS = {
    "socket.gethostname", "socket.getfqdn", "platform.node", "platform.uname", "os.uname",
    "os.getcwd", "tempfile.gettempdir", "pathlib.Path.home", "pathlib.Path.cwd", "os.path.expanduser",
    "os.getlogin", "getpass.getuser", "os.path.abspath", "os.path.realpath",
}
IDENTITY_NAMES = {"__file__", "sys.argv", "sys.executable"}
IDENTITY_ENV_PREFIXES = ("HOSTNAME", "HOST", "KUBERNETES", "POD_", "NODE_NAME", "CONTAINER", "AWS_",
                         "GITHUB_", "CI", "USER", "LOGNAME", "VALIDATOR", "SIGNER", "WALLET", "BT_")


def _env_key(m: Module, node: ast.AST) -> str | None:
    """The literal key of os.environ[...] / os.environ.get(...) / os.getenv(...), if any."""
    if isinstance(node, ast.Subscript) and m.dotted(node.value) == "os.environ":
        key = node.slice
    elif isinstance(node, ast.Call) and m.call_name(node) in ("os.getenv", "os.environ.get"):
        key = node.args[0] if node.args else None
    else:
        return None
    return key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None


def _is_identity(m: Module, node: ast.AST, tainted: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and m.call_name(sub) in IDENTITY_CALLS:
            return True
        if isinstance(sub, (ast.Name, ast.Attribute)) and (m.dotted(sub) in IDENTITY_NAMES):
            return True
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return True
        key = _env_key(m, sub)
        if key and key.upper().startswith(IDENTITY_ENV_PREFIXES):
            return True
    return False


def _tainted_names(m: Module, scope: ast.AST) -> set[str]:
    """Names assigned from an identity source within ``scope`` (one pass, no aliasing)."""
    names: set[str] = set()
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign) and _is_identity(m, node.value, names):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return names


def _has_literal(node: ast.AST) -> bool:
    return any(isinstance(s, ast.Constant) and isinstance(s.value, str) and s.value for s in ast.walk(node)) \
        or bool([p for p in string_parts(node) if p])


def _env_membership(m: Module, test: ast.AST) -> bool:
    """``"KUBERNETES_SERVICE_HOST" in os.environ``."""
    for node in ast.walk(test):
        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
            if any(m.dotted(c) == "os.environ" for c in node.comparators):
                left = node.left
                if isinstance(left, ast.Constant) and isinstance(left.value, str) \
                        and left.value.upper().startswith(IDENTITY_ENV_PREFIXES):
                    return True
    return False


def check(ctx: RepoContext) -> list[Finding]:
    out: list[Finding] = []
    for m in ctx.modules:
        scopes = [m.tree, *functions(m.tree)]
        seen: set[int] = set()
        for scope in scopes:
            tainted = _tainted_names(m, scope)
            for node in ast.walk(scope):
                test = getattr(node, "test", None) if isinstance(node, (ast.If, ast.While, ast.IfExp, ast.Assert)) else None
                if test is None or id(node) in seen:
                    continue
                compares = [c for c in ast.walk(test) if isinstance(c, ast.Compare)]
                hit = _env_membership(m, test) or any(
                    _is_identity(m, c, tainted) and _has_literal(c) for c in compares
                ) or any(
                    isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                    and c.func.attr in ("startswith", "endswith", "find", "__contains__")
                    and _is_identity(m, c.func.value, tainted) and c.args and _has_literal(c.args[0])
                    for c in ast.walk(test)
                )
                if hit:
                    seen.add(id(node))
                    out.append(m.finding(RULE_ID, Severity.HIGH, node, "branches on the runtime environment"))
    return out
