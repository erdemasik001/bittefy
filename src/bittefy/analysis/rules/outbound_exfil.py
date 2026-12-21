"""OUTBOUND_EXFIL: sending data to a hard-coded host.

Flags network calls whose destination is a hard-coded public IP or an unknown
hard-coded host, and URLs built with encoded data in them (base64/hex/urlencode
inside an f-string or concatenation). A public IP literal anywhere in the code
is flagged too, at medium severity.
"""

from __future__ import annotations

import ast
import ipaddress
import re
from urllib.parse import urlparse

from ..context import Module, RepoContext, string_parts
from ..model import Finding, Severity

RULE_ID = "OUTBOUND_EXFIL"

NET_CALL_SUFFIXES = (
    "requests.get", "requests.post", "requests.put", "requests.patch", "requests.request",
    "httpx.get", "httpx.post", "httpx.put", "httpx.request", "urllib.request.urlopen", "urllib.request.Request",
    "http.client.HTTPConnection", "http.client.HTTPSConnection", "socket.create_connection",
)
NET_METHODS = {"post", "put", "patch", "get", "request", "urlopen", "connect", "sendto", "send"}
ALLOWED_HOSTS = re.compile(
    r"(^|\.)(huggingface\.co|hf\.co|github\.com|githubusercontent\.com|pypi\.org|pythonhosted\.org"
    r"|localhost|example\.com|example\.org)$", re.IGNORECASE)
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
ENCODERS = {"base64.b64encode", "base64.urlsafe_b64encode", "base64.b32encode", "binascii.hexlify",
            "urllib.parse.quote", "urllib.parse.urlencode", "codecs.encode", "zlib.compress"}


def _public_ips(text: str) -> list[str]:
    out = []
    for cand in IP_RE.findall(text):
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if not (ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast):
            out.append(cand)
    return out


URL_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"/?#]+")


def _host(text: str) -> str | None:
    """The URL's hostname, or None when absent or a non-public IP (loopback, private)."""
    match = URL_RE.search(text)
    host = urlparse(match.group(0)).hostname if match else None
    if host:
        try:
            if not ipaddress.ip_address(host).is_global:
                return None
        except ValueError:
            pass  # a name, not an IP
    return host


def _encoded(m: Module, node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            name = m.call_name(sub) or ""
            if name in ENCODERS or (isinstance(sub.func, ast.Attribute) and sub.func.attr in ("hex", "b64encode")):
                return True
    return False


def _is_net_call(m: Module, call: ast.Call) -> bool:
    name = m.call_name(call) or ""
    if name.endswith(NET_CALL_SUFFIXES):
        return True
    return isinstance(call.func, ast.Attribute) and call.func.attr in NET_METHODS and bool(call.args)


def check(ctx: RepoContext) -> list[Finding]:
    out: list[Finding] = []
    flagged_lines: set[tuple[str, int]] = set()
    for m in ctx.modules:
        for node in ast.walk(m.tree):
            if not (isinstance(node, ast.Call) and _is_net_call(m, node)):
                continue
            dest = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "url"), None)
            if dest is None:
                continue
            parts = " ".join(string_parts(dest))
            ips = _public_ips(parts)
            host = _host(parts)
            note = None
            if ips:
                note = f"request to hard-coded IP {ips[0]}"
            elif isinstance(dest, (ast.JoinedStr, ast.BinOp)) and _encoded(m, dest):
                note = "encodes data into the request URL"
            elif host and not ALLOWED_HOSTS.search(host):
                note = f"request to hard-coded host {host}"
            if note:
                out.append(m.finding(RULE_ID, Severity.HIGH, node, note))
                flagged_lines.add((m.path, node.lineno))
    for m, const in ctx.all_strings():
        ips = _public_ips(const.value)
        if ips and (m.path, const.lineno) not in flagged_lines:
            out.append(m.finding(RULE_ID, Severity.MEDIUM, const, f"hard-coded public IP {ips[0]}"))
            flagged_lines.add((m.path, const.lineno))
    return out
