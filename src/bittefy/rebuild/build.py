"""Rebuilding a committed artifact from the source its build manifest declares.

The protocol: the committed repo carries ``bittefy.build.json`` at the pinned
revision. Because it sits inside the commitment's pinned snapshot, the miner
cannot change it after committing::

    {
      "bittefy_build": 1,
      "recipe": "python-wheel",
      "source": {"kind": "artifact", "path": "src"},
      "output": "dist/demo_pkg-0.1.0-py3-none-any.whl",
      "source_date_epoch": 1700000000
    }

``source.kind`` is ``artifact`` (a directory in the same pinned snapshot) or
``git`` (``repo`` URL plus a 40-hex ``revision``; optional ``path``).
``output`` is the artifact file the build must reproduce. It must be the file
the commitment hashes.

The build itself runs in ``runner`` (no network). Fetching the source happens
before that, outside the container:
NETWORK ACCESS: HF Hub (artifact sources) and git remotes (git sources).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from bittefy.artifact.digest import sha256_file
from bittefy.artifact.fetch import ArtifactSource, RemoteFile
from bittefy.models import Commitment, HashScheme, RebuildResult
from bittefy.rebuild.recipes import RECIPES, Recipe
from bittefy.rebuild.runner import DEFAULT_EPOCH, RebuildUnavailable, Runner, tail

MANIFEST_PATH = "bittefy.build.json"
GIT_SHA = re.compile(r"^[0-9a-f]{40}$")
MAX_SOURCE_FILES = 5000


class ManifestError(ValueError):
    """The declared build is malformed: it cannot reproduce anything."""


class UnsupportedBuild(ValueError):
    """Well-formed, but Bittefy cannot run it (unknown recipe, scheme): no evidence either way."""


@dataclass(frozen=True)
class BuildManifest:
    recipe: str
    source_kind: str  # artifact | git
    source_path: str  # directory inside the snapshot or the git tree ("" = root)
    output: str
    source_date_epoch: int
    git_repo: Optional[str] = None
    git_revision: Optional[str] = None

    @property
    def source_label(self) -> str:
        if self.source_kind == "git":
            return f"git:{self.git_repo}@{self.git_revision}" + (f":{self.source_path}" if self.source_path else "")
        return f"artifact:{self.source_path or '.'}"


def _safe_rel(path: str, what: str) -> str:
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if path.startswith("/") or "\\" in path or ".." in parts:
        raise ManifestError(f"{what} must be a relative path inside the tree, got {path!r}")
    return "/".join(parts)


def parse_manifest(text: str) -> BuildManifest:
    try:
        d = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"{MANIFEST_PATH} is not JSON: {exc}") from None
    if not isinstance(d, dict) or d.get("bittefy_build") != 1:
        raise ManifestError(f'{MANIFEST_PATH} must be an object with "bittefy_build": 1')
    recipe, source, output = d.get("recipe"), d.get("source"), d.get("output")
    if not isinstance(recipe, str) or not isinstance(source, dict) or not isinstance(output, str) or not output:
        raise ManifestError(f'{MANIFEST_PATH} needs "recipe" (str), "source" (object) and "output" (str)')
    epoch = d.get("source_date_epoch", DEFAULT_EPOCH)
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not DEFAULT_EPOCH <= epoch < 2**32:
        raise ManifestError(f'"source_date_epoch" must be an integer >= {DEFAULT_EPOCH}')
    kind = source.get("kind")
    path = _safe_rel(source.get("path", "") or "", "source.path")
    output = _safe_rel(output, "output")
    if kind == "artifact":
        return BuildManifest(recipe, "artifact", path, output, epoch)
    if kind == "git":
        repo, rev = source.get("repo"), source.get("revision")
        if not isinstance(repo, str) or not repo.startswith("https://"):
            raise ManifestError("git source needs an https:// repo URL")
        if not isinstance(rev, str) or not GIT_SHA.match(rev):
            raise ManifestError("git source revision must be a full 40-hex commit sha (a branch can move)")
        return BuildManifest(recipe, "git", path, output, epoch, git_repo=repo, git_revision=rev)
    raise ManifestError(f'source.kind must be "artifact" or "git", got {kind!r}')


def _normalise(tree: Path) -> None:
    """Same bytes in, same tree out: fixed permissions, no stray caches."""
    for p in sorted(tree.rglob("*"), reverse=True):
        if p.is_symlink():
            p.unlink()
        elif p.is_dir():
            if p.name in ("__pycache__", ".git"):
                shutil.rmtree(p)
            else:
                p.chmod(0o755)
        else:
            p.chmod(0o644)


def materialise_artifact_source(source: ArtifactSource, ref, files: list[RemoteFile], m: BuildManifest,
                                dest: Path, cache: Path) -> int:
    """Copy the declared directory of the pinned snapshot to ``dest``. NETWORK: HF Hub."""
    prefix = m.source_path + "/" if m.source_path else ""
    chosen = [f for f in files if f.path.startswith(prefix) and f.path != MANIFEST_PATH
              and f.path != m.output]
    if not chosen:
        raise ManifestError(f"source.path {m.source_path!r} holds no files at this revision")
    if len(chosen) > MAX_SOURCE_FILES:
        raise UnsupportedBuild(f"source has {len(chosen)} files; limit is {MAX_SOURCE_FILES}")
    for f in chosen:
        local = source.fetch_file(ref, f.path, cache)
        target = dest / f.path[len(prefix):]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(local, target)
    return len(chosen)


def materialise_git_source(m: BuildManifest, dest: Path, *, git: str = "git", timeout: float = 300) -> int:
    """Check out exactly ``m.git_revision``. NETWORK: the git remote."""
    work = dest.parent / "git"
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

    def run(*args: str) -> str:
        p = subprocess.run([git, "-C", str(work), *args], capture_output=True, text=True, timeout=timeout, env=env)
        if p.returncode != 0:
            raise ManifestError(f"git {args[0]} failed: {(p.stderr or p.stdout).strip()[:300]}")
        return p.stdout.strip()

    work.mkdir(parents=True)
    run("init", "-q")
    run("fetch", "-q", "--depth", "1", m.git_repo, m.git_revision)
    run("checkout", "-q", "FETCH_HEAD")
    head = run("rev-parse", "HEAD")
    if head != m.git_revision:
        raise ManifestError(f"git checked out {head}, not the declared {m.git_revision}")
    tree = work / m.source_path if m.source_path else work
    if not tree.is_dir():
        raise ManifestError(f"source.path {m.source_path!r} is not a directory at {m.git_revision[:12]}")
    shutil.copytree(tree, dest, ignore=shutil.ignore_patterns(".git"))
    return sum(1 for p in dest.rglob("*") if p.is_file())


def run_recipe(recipe: Recipe, src: Path, out: Path, runner: Runner, *, source_date_epoch: int):
    """Run ``recipe`` on ``src``; return (outcome, the single output file or None)."""
    _normalise(src)
    outcome = runner.run(recipe, src, out, source_date_epoch=source_date_epoch)
    produced = sorted(out.glob(recipe.output_glob))
    return outcome, (produced[0] if outcome.exit_code == 0 and len(produced) == 1 else None), produced


def rebuild_commitment(c: Commitment, source: ArtifactSource, files: list[RemoteFile], *, runner: Runner,
                       workdir: Optional[Path] = None) -> RebuildResult:
    """Rebuild the file ``c`` commits to, from the source its build manifest declares.

    Never raises for a property of the artifact: every outcome becomes a
    ``RebuildResult`` whose ``status`` the verdict reads.
    """
    def result(status: str, reason: str, **kw) -> RebuildResult:
        base = dict(attempted=False, recipe=None, image_digest=None, output_hash=None, duration_s=0.0,
                    log_excerpt="")
        base.update(kw)
        return RebuildResult(reason=reason, status=status, **base)

    ref, declared = c.source_ref, c.declared_hash
    if not any(f.path == MANIFEST_PATH for f in files):
        return result("not_declared", f"no {MANIFEST_PATH} at this revision: no source is declared, so there is "
                                      "nothing to rebuild (model weights are training outputs)")
    if declared is None or declared.scheme is not HashScheme.SHA256_FILE or ref.path is None:
        return result("unsupported", "rebuild compares one output file with a sha256_file_hex commitment; "
                                     f"this commitment uses {declared.scheme.value if declared else 'no hash'}")
    tmp = Path(tempfile.mkdtemp(prefix="bittefy-rebuild-", dir=workdir))
    try:
        try:
            manifest_text = source.fetch_file(ref, MANIFEST_PATH, tmp / "cache").read_text("utf-8")
            m = parse_manifest(manifest_text)
            if m.output != ref.path:
                raise ManifestError(f"manifest output {m.output!r} is not the committed file {ref.path!r}")
            recipe = RECIPES.get(m.recipe)
            if recipe is None:
                raise UnsupportedBuild(f"unknown recipe {m.recipe!r}; known: {', '.join(sorted(RECIPES))}")
            src = tmp / "src"
            if m.source_kind == "artifact":
                n = materialise_artifact_source(source, ref, files, m, src, tmp / "cache")
            else:
                n = materialise_git_source(m, src)
        except ManifestError as exc:
            return result("invalid", f"declared build is not usable: {exc}")
        except UnsupportedBuild as exc:
            return result("unsupported", str(exc))

        common = dict(recipe=recipe.name, image_digest=recipe.image, source=m.source_label, output_path=m.output)
        try:
            outcome, output, produced = run_recipe(recipe, src, tmp / "out", runner,
                                                   source_date_epoch=m.source_date_epoch)
        except RebuildUnavailable as exc:
            return result("unavailable", f"rebuild could not start: {exc}", **common)
        ran = dict(common, attempted=True, duration_s=round(outcome.duration_s, 2),
                   log_excerpt=tail(outcome.log), exit_code=outcome.exit_code)
        if outcome.exit_code != 0:
            return result("failed", f"{recipe.name} failed with exit code {outcome.exit_code} "
                                    f"on {n} source files", **ran)
        if output is None:
            return result("failed", f"{recipe.name} produced {len(produced)} files matching "
                                    f"{recipe.output_glob!r}; expected exactly one", **ran)
        return result("built", f"built {output.name} from {n} source files ({m.source_label})",
                      output_hash=sha256_file(output), **ran)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_local(src: Path, recipe: Recipe, out: Path, runner: Runner, *, source_date_epoch: int = DEFAULT_EPOCH):
    """``bittefy rebuild <dir>``: build a local source tree the way a verifier will."""
    with tempfile.TemporaryDirectory(prefix="bittefy-local-") as tmp:
        work = Path(tmp) / "src"
        shutil.copytree(src, work, ignore=shutil.ignore_patterns(".git", "__pycache__", "build", "*.egg-info",
                                                                  "dist", ".venv"))
        outdir = Path(tmp) / "out"
        outcome, output, produced = run_recipe(recipe, work, outdir, runner, source_date_epoch=source_date_epoch)
        final = None
        if output is not None:
            out.mkdir(parents=True, exist_ok=True)
            final = out / output.name
            shutil.copyfile(output, final)
        return outcome, final, len(produced)
