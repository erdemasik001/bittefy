"""Parsed source shared by all rules, plus small ast helpers.

Analysis only parses code. It never imports or executes anything it scans.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Iterator, Optional

from .model import Finding, Severity


@dataclass
class Module:
    path: str
    source: str
    tree: ast.Module
    lines: list[str] = field(init=False)
    aliases: dict[str, str] = field(init=False)  # local name -> dotted origin, from imports

    def __post_init__(self) -> None:
        self.lines = self.source.splitlines()
        self.aliases = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def imported_roots(self) -> set[str]:
        return {origin.split(".")[0] for origin in self.aliases.values()}

    def line(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            text = self.lines[lineno - 1].strip()
            return text if len(text) <= 160 else text[:157] + "..."
        return ""

    def finding(self, rule_id: str, severity: Severity, node: ast.AST, note: str = "") -> Finding:
        lineno = getattr(node, "lineno", 0)
        evidence = self.line(lineno)
        if note:
            evidence = f"{note}: {evidence}" if evidence else note
        return Finding(rule_id, severity, self.path, lineno, evidence)

    def dotted(self, node: ast.AST) -> Optional[str]:
        """``os.path.join`` for an attribute chain, with import aliases resolved."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.append(self.aliases.get(node.id, node.id))
        return ".".join(reversed(parts))

    def call_name(self, call: ast.Call) -> Optional[str]:
        return self.dotted(call.func)


@dataclass
class RepoContext:
    modules: list[Module]
    readme: str  # concatenated README text ("" when absent)
    files: list[str]  # every path in the artifact, code or not
    configs: dict[str, str] = field(default_factory=dict)  # small config/text files: path -> text
    parse_errors: list[str] = field(default_factory=list)

    def all_imported_roots(self) -> set[str]:
        roots: set[str] = set()
        for m in self.modules:
            roots |= m.imported_roots()
        return roots

    def all_strings(self) -> Iterator[tuple[Module, ast.Constant]]:
        for m in self.modules:
            for node in ast.walk(m.tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    yield m, node


def string_parts(node: ast.AST) -> list[str]:
    """Literal string pieces of a constant, f-string, concatenation or path join."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        return [v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
    if isinstance(node, ast.BinOp):
        return string_parts(node.left) + string_parts(node.right)
    if isinstance(node, ast.Call):
        out = []
        for a in node.args:
            out += string_parts(a)
        return out
    return []


def functions(tree: ast.AST) -> Iterator[ast.FunctionDef | ast.AsyncFunctionDef]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    args = fn.args
    names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    return [n for n in names if n not in ("self", "cls")]
