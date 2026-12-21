"""Running the rules over an artifact's files.

Input is plain text: source is parsed with ``ast`` and never imported or run.
"""

from __future__ import annotations

import ast
import logging
from pathlib import Path, PurePosixPath
from typing import Iterable, Mapping, Optional

from .context import Module, RepoContext
from .model import AnalysisReport, Finding
from .rules import RULES

log = logging.getLogger(__name__)

MAX_FILE_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", ".tox"}


def is_code(path: str) -> bool:
    return path.endswith(".py")


def is_readme(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name.startswith("readme") and name.endswith((".md", ".rst", ".txt", "readme"))


CONFIG_EXT = (".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".txt")


def is_config(path: str) -> bool:
    """Small text files that can name weight files (e.g. config.json -> "models": [...])."""
    return path.lower().endswith(CONFIG_EXT) and not is_readme(path)


def wanted(path: str) -> bool:
    """Files the analysis needs to read (others only need to be listed)."""
    return is_code(path) or is_readme(path) or is_config(path)


def analyze_sources(sources: Mapping[str, str], files: Optional[Iterable[str]] = None) -> AnalysisReport:
    """``sources``: path -> text for code and README files. ``files``: every path in the artifact."""
    modules, errors, readme, configs = [], [], [], {}
    for path in sorted(sources):
        text = sources[path]
        if is_code(path):
            try:
                modules.append(Module(path, text, ast.parse(text, filename=path)))
            except (SyntaxError, ValueError) as exc:
                errors.append(f"{path}: {type(exc).__name__}: {exc}")
        elif is_readme(path):
            readme.append(text)
        elif is_config(path):
            configs[path] = text
    ctx = RepoContext(modules=modules, readme="\n".join(readme), files=sorted(set(files or ()) | set(sources)),
                      configs=configs, parse_errors=errors)
    findings: list[Finding] = []
    for rule_id, check in RULES.items():
        try:
            findings += check(ctx)
        except Exception:  # a rule bug must not hide the other rules' findings
            log.exception("rule %s crashed", rule_id)
            errors.append(f"rule {rule_id} crashed")
    findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return AnalysisReport(findings=tuple(findings), files_scanned=len(modules), parse_errors=tuple(errors))


def analyze_path(root: Path) -> AnalysisReport:
    """Analyse a local directory (or a single file)."""
    root = Path(root)
    if root.is_file():
        return analyze_sources({root.name: root.read_text("utf-8", errors="replace")}, [root.name])
    sources: dict[str, str] = {}
    files: list[str] = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or not p.is_file():
            continue
        files.append(rel.as_posix())
        if wanted(rel.as_posix()) and p.stat().st_size <= MAX_FILE_BYTES:
            sources[rel.as_posix()] = p.read_text("utf-8", errors="replace")
    return analyze_sources(sources, files)
