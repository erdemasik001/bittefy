"""CREDENTIAL_READ: reading secrets a miner never needs.

Flags (a) secret-store paths (``.env``, bittensor wallets, ``~/.aws``,
Kubernetes service-account tokens, SSH keys, ...) passed to a file or
filesystem call, and (b) bulk harvesting of the environment
(``dict(os.environ)``, ``os.environ.copy()``, iterating ``os.environ.items()``,
serialising ``os.environ``).
"""

from __future__ import annotations

import ast
import re

from ..context import Module, RepoContext, string_parts
from ..model import Finding, Severity

RULE_ID = "CREDENTIAL_READ"

SECRET_PATH = re.compile(
    r"(^|[/\\~])\.env(\.|$)|\.bittensor|/wallets?(/|$)|\.aws(/|$)|aws/credentials|/var/run/secrets"
    r"|serviceaccount|kube/config|\.kube(/|$)|\.ssh(/|$)|id_rsa|id_ed25519|\.netrc|\.git-credentials"
    r"|coldkey|/hotkeys?(/|$)|\.docker/config\.json",
    re.IGNORECASE,
)

FS_CALLS = {"open", "io.open", "os.open", "os.listdir", "os.scandir", "os.walk", "glob.glob", "glob.iglob",
            "pathlib.Path", "os.path.join", "os.path.expanduser", "shutil.copy", "shutil.copyfile",
            "shutil.copytree", "builtins.open"}
FS_METHODS = {"read_text", "read_bytes", "open", "glob", "rglob", "iterdir", "joinpath", "expanduser"}
HARVEST_CALLS = {"dict", "json.dumps", "json.dump", "str", "repr", "list", "pickle.dumps", "yaml.dump"}


def _fs_call(m: Module, call: ast.Call) -> bool:
    name = m.call_name(call)
    if name in FS_CALLS or (name and name.split(".")[-1] == "Path"):
        return True
    return isinstance(call.func, ast.Attribute) and call.func.attr in FS_METHODS


def _secret_literal(node: ast.AST) -> str | None:
    for part in string_parts(node):
        if SECRET_PATH.search(part):
            return part
    return None


def check(ctx: RepoContext) -> list[Finding]:
    out: list[Finding] = []
    for m in ctx.modules:
        for node in ast.walk(m.tree):
            if isinstance(node, ast.Call) and _fs_call(m, node):
                for arg in [*node.args, *(k.value for k in node.keywords)]:
                    lit = _secret_literal(arg)
                    if lit:
                        out.append(m.finding(RULE_ID, Severity.HIGH, node, f"secret path {lit!r}"))
                        break
                else:
                    if isinstance(node.func, ast.Attribute) and node.func.attr in FS_METHODS:
                        lit = _secret_literal(node.func.value)
                        if lit:
                            out.append(m.finding(RULE_ID, Severity.HIGH, node, f"secret path {lit!r}"))
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):  # Path.home() / ".aws"
                lit = _secret_literal(node.right)
                if lit:
                    out.append(m.finding(RULE_ID, Severity.HIGH, node, f"secret path {lit!r}"))
            # bulk environment harvesting
            if isinstance(node, ast.Call):
                name = m.call_name(node)
                if name in HARVEST_CALLS and any(m.dotted(a) == "os.environ" for a in node.args):
                    out.append(m.finding(RULE_ID, Severity.HIGH, node, "copies the whole environment"))
                elif name in ("os.environ.copy", "os.environ.items", "os.environ.keys", "os.environ.values"):
                    out.append(m.finding(RULE_ID, Severity.HIGH, node, "enumerates the whole environment"))
            elif isinstance(node, (ast.For, ast.comprehension)) and m.dotted(node.iter) == "os.environ":
                out.append(m.finding(RULE_ID, Severity.HIGH, node.iter, "enumerates the whole environment"))
    # de-duplicate: one finding per (file, line)
    uniq: dict[tuple[str, int], Finding] = {}
    for f in out:
        uniq.setdefault((f.file, f.line), f)
    return list(uniq.values())
