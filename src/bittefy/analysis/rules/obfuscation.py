"""OBFUSCATION: hiding what the code does or what it sends.

High: decoding a literal at runtime (``base64.b64decode("...")``,
``bytes.fromhex("...")``, ``codecs.decode(..., "rot13")``, ``zlib.decompress``
of a literal), and smuggling encoded data out through an exception message
(the SN44 miner embedded data in error strings). Medium: long base64 or hex
string literals, and strings assembled from many ``chr()`` calls.
Regex is used only on string literals, as the spec requires.
"""

from __future__ import annotations

import ast
import re

from ..context import Module, RepoContext
from ..model import Finding, Severity

RULE_ID = "OBFUSCATION"

DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode", "base64.b32decode", "base64.b85decode",
            "base64.a85decode", "binascii.unhexlify", "binascii.a2b_base64", "codecs.decode", "zlib.decompress",
            "bytes.fromhex", "bytearray.fromhex", "lzma.decompress", "gzip.decompress", "bz2.decompress"}
ENCODERS = {"base64.b64encode", "base64.urlsafe_b64encode", "base64.b32encode", "binascii.hexlify", "zlib.compress"}
B64 = re.compile(r"^[A-Za-z0-9+/_-]{80,}={0,2}$")
HEX = re.compile(r"^(?:[0-9a-fA-F]{2}){64,}$")  # 128+ hex chars: longer than any common digest


def _has_literal_arg(call: ast.Call) -> bool:
    return any(isinstance(a, ast.Constant) and isinstance(a.value, (str, bytes)) for a in call.args)


def _encodes(m: Module, node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            name = m.call_name(sub) or ""
            if name in ENCODERS or (isinstance(sub.func, ast.Attribute) and sub.func.attr == "hex"):
                return True
    return False


def check(ctx: RepoContext) -> list[Finding]:
    out: list[Finding] = []
    for m in ctx.modules:
        for node in ast.walk(m.tree):
            if isinstance(node, ast.Call):
                name = m.call_name(node) or ""
                if name in DECODERS and _has_literal_arg(node):
                    out.append(m.finding(RULE_ID, Severity.HIGH, node, f"{name}() of a literal payload"))
                chr_calls = sum(1 for s in ast.walk(node) if isinstance(s, ast.Call) and m.call_name(s) == "chr")
                if name == "str.join" or (isinstance(node.func, ast.Attribute) and node.func.attr == "join"):
                    if chr_calls >= 8:
                        out.append(m.finding(RULE_ID, Severity.MEDIUM, node, f"string built from {chr_calls} chr() calls"))
            elif isinstance(node, ast.Raise) and node.exc is not None and _encodes(m, node.exc):
                out.append(m.finding(RULE_ID, Severity.HIGH, node, "encoded data embedded in an exception message"))
        for const in (n for n in ast.walk(m.tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)):
            s = const.value.strip()
            if " " in s:
                continue
            if HEX.match(s):
                out.append(m.finding(RULE_ID, Severity.MEDIUM, const, f"{len(s)}-char hex literal"))
            elif B64.match(s) and not s.isalpha() and any(c.isdigit() for c in s):
                out.append(m.finding(RULE_ID, Severity.MEDIUM, const, f"{len(s)}-char base64-like literal"))
    return out
