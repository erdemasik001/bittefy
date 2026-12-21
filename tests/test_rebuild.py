"""Rebuild: manifest parsing, container isolation flags, verdict mapping (fake runner),
and, when docker and the pinned image are present, real network-isolated builds."""

import hashlib
import io
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from bittefy.chain import build_commitment
from bittefy.models import Provenance
from bittefy.rebuild.build import (
    BuildManifest,
    ManifestError,
    materialise_git_source,
    parse_manifest,
    rebuild_commitment,
)
from bittefy.rebuild.recipes import PYTHON_WHEEL, RECIPES, Recipe
from bittefy.rebuild.runner import DockerRunner, RebuildUnavailable, RunOutcome, docker_args
from bittefy.verify import verify_commitment

from .fakes import FakeHub

FIX = Path(__file__).parent / "fixtures" / "rebuild" / "demo_pkg"
HK = "5CdCxmyyYKhAaMsaF8oe7zR1Dd2WMmNq6xUjCoQ3Vb9ZDV1B"
REV = "1111111111111111111111111111111111111111"
REPO = "miner/demo"
WHEEL = "demo_pkg-0.1.0-py3-none-any.whl"
EPOCH = 1700000000


def manifest(**over) -> bytes:
    d = {"bittefy_build": 1, "recipe": "python-wheel", "source": {"kind": "artifact", "path": "source"},
         "output": WHEEL, "source_date_epoch": EPOCH}
    d.update(over)
    return json.dumps(d).encode()


def commitment_for(file_bytes: bytes, *, file: str = WHEEL):
    payload = json.dumps({"spec": 3, "competition_id": "tpn-010", "repository": REPO, "file": file,
                          "file_sha256": hashlib.sha256(file_bytes).hexdigest(),
                          "huggingface_revision": REV}).encode()
    prefix = ((len(payload) << 2) | 1).to_bytes(2, "little")  # a revealed timelock payload
    return build_commitment(65, HK, uid=7, commitment_of=None, revealed=[("0x" + (prefix + payload).hex(), 100)])


def source_tree(root: Path = FIX) -> dict[str, bytes]:
    return {f"source/{p.relative_to(root).as_posix()}": p.read_bytes()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


class FakeRunner:
    """Deterministic stand-in for docker: the 'wheel' is a hash of the source tree."""

    def __init__(self, exit_code=0, unavailable=False, outputs=1):
        self.exit_code, self.unavailable, self.outputs = exit_code, unavailable, outputs
        self.calls = []

    @staticmethod
    def build_bytes(files: dict[str, bytes], epoch: int = EPOCH) -> bytes:
        h = hashlib.sha256(str(epoch).encode())
        for path in sorted(files):
            h.update(path.encode() + b"\0" + files[path])
        return b"FAKEWHEEL" + h.digest()

    def run(self, recipe, src, out, *, source_date_epoch):
        if self.unavailable:
            raise RebuildUnavailable("docker daemon is not reachable")
        self.calls.append((recipe.name, source_date_epoch))
        files = {f"source/{p.relative_to(src).as_posix()}": p.read_bytes() for p in sorted(src.rglob("*"))
                 if p.is_file()}
        out.mkdir(parents=True, exist_ok=True)
        for i in range(self.outputs):
            (out / (WHEEL if i == 0 else f"extra{i}.whl")).write_bytes(self.build_bytes(files, source_date_epoch))
        return RunOutcome(self.exit_code, "build log\nline 2", 0.5)


def hub(artifact: bytes, *, tree=None, man: bytes = None) -> FakeHub:
    files = dict(source_tree() if tree is None else tree)
    files[WHEEL] = artifact
    if man is not False:
        files["bittefy.build.json"] = man or manifest()
    return FakeHub({(REPO, REV): files}, lfs=frozenset({WHEEL}))


HONEST = FakeRunner.build_bytes(source_tree())


# --- manifest ------------------------------------------------------------------

def test_parse_manifest_ok():
    m = parse_manifest(manifest().decode())
    assert (m.recipe, m.source_kind, m.source_path, m.output, m.source_date_epoch) == \
        ("python-wheel", "artifact", "source", WHEEL, EPOCH)
    g = parse_manifest(manifest(source={"kind": "git", "repo": "https://github.com/a/b", "revision": "a" * 40,
                                        "path": "pkg/"}).decode())
    assert g.source_label == f"git:https://github.com/a/b@{'a' * 40}:pkg"


@pytest.mark.parametrize("over,msg", [
    ({"bittefy_build": 2}, "bittefy_build"),
    ({"output": "../../etc/passwd"}, "relative path"),
    ({"output": "/abs.whl"}, "relative path"),
    ({"source": {"kind": "artifact", "path": "../up"}}, "relative path"),
    ({"source": {"kind": "git", "repo": "https://github.com/a/b", "revision": "main"}}, "40-hex"),
    ({"source": {"kind": "git", "repo": "http://insecure/a", "revision": "a" * 40}}, "https"),
    ({"source": {"kind": "s3"}}, "source.kind"),
    ({"source_date_epoch": 5}, "source_date_epoch"),
    ({"source_date_epoch": True}, "source_date_epoch"),
])
def test_parse_manifest_rejects(over, msg):
    with pytest.raises(ManifestError, match=msg):
        parse_manifest(manifest(**over).decode())


def test_parse_manifest_rejects_non_json():
    with pytest.raises(ManifestError, match="not JSON"):
        parse_manifest("{nope")


# --- container isolation -----------------------------------------------------------

def test_docker_args_isolate_the_build(tmp_path):
    args = docker_args(PYTHON_WHEEL, tmp_path, tmp_path / "out", source_date_epoch=EPOCH, uid=1, gid=2)
    for flag in ("--network=none", "--pull=never", "--read-only", "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--rm"):
        assert flag in args
    assert f"{tmp_path.resolve()}:/src:ro" in args
    env = {a.split("=", 1)[0]: a.split("=", 1)[1] for a in args if "=" in a and a[0].isupper()}
    assert env["SOURCE_DATE_EPOCH"] == str(EPOCH) and env["PYTHONHASHSEED"] == "0"
    assert env["TZ"] == "UTC" and env["LC_ALL"] == "C"
    assert PYTHON_WHEEL.image in args and "@sha256:" in PYTHON_WHEEL.image


def test_recipes_are_pinned_by_digest():
    for r in RECIPES.values():
        assert "@sha256:" in r.image and len(r.image.split("@sha256:")[1]) == 64


def test_docker_args_refuse_a_tag(tmp_path):
    with pytest.raises(ValueError, match="digest"):
        docker_args(Recipe("x", "python:3.11-slim", "true", "*", ""), tmp_path, tmp_path, source_date_epoch=EPOCH)


@pytest.mark.parametrize("stderr,msg", [
    ("failed to connect to the docker API at unix:///x.sock", "not reachable"),
    ("Error: No such image: python@sha256:abc", "not present locally"),
])
def test_docker_runner_unavailable(tmp_path, stderr, msg):
    def fake_run(args, **kw):
        return subprocess.CompletedProcess(args, 1, "", stderr)

    with pytest.raises(RebuildUnavailable, match=msg):
        DockerRunner(run=fake_run).run(PYTHON_WHEEL, tmp_path, tmp_path / "out", source_date_epoch=EPOCH)


# --- verdicts (fake runner) ------------------------------------------------------------

def test_honest_build_is_verified():
    v = verify_commitment(commitment_for(HONEST), hub(HONEST), runner=FakeRunner())
    assert v.verdict.provenance is Provenance.VERIFIED
    assert v.rebuild.status == "built" and v.rebuild.output_hash == hashlib.sha256(HONEST).hexdigest()
    assert v.rebuild.source == "artifact:source" and v.rebuild.output_path == WHEEL


def test_artifact_not_built_from_declared_source_is_rebuild_mismatch():
    """The miner commits the hash of what they published, but the declared source builds something else."""
    tampered = dict(source_tree())
    tampered["source/src/demo_pkg/__init__.py"] += b"\n# changed after the wheel was built\n"
    v = verify_commitment(commitment_for(HONEST), hub(HONEST, tree=tampered), runner=FakeRunner())
    assert v.verdict.provenance is Provenance.REBUILD_MISMATCH
    assert v.verdict.declared == v.verdict.computed  # axis 1 still matches: artifact == chain
    assert v.rebuild.output_hash != v.verdict.declared


def test_failed_build_is_rebuild_mismatch():
    v = verify_commitment(commitment_for(HONEST), hub(HONEST), runner=FakeRunner(exit_code=1))
    assert v.verdict.provenance is Provenance.REBUILD_MISMATCH
    assert v.rebuild.status == "failed" and "exit code 1" in v.rebuild.reason
    assert "build log" in v.rebuild.log_excerpt


def test_ambiguous_output_is_rebuild_mismatch():
    v = verify_commitment(commitment_for(HONEST), hub(HONEST), runner=FakeRunner(outputs=2))
    assert v.verdict.provenance is Provenance.REBUILD_MISMATCH and "exactly one" in v.rebuild.reason


def test_manifest_naming_another_file_is_rebuild_mismatch():
    v = verify_commitment(commitment_for(HONEST), hub(HONEST, man=manifest(output="other.whl")), runner=FakeRunner())
    assert v.verdict.provenance is Provenance.REBUILD_MISMATCH and v.rebuild.status == "invalid"


@pytest.mark.parametrize("kwargs,runner,status", [
    ({"man": False}, FakeRunner(), "not_declared"),
    ({}, FakeRunner(unavailable=True), "unavailable"),
    ({"man": manifest(recipe="cargo-build")}, FakeRunner(), "unsupported"),
])
def test_no_evidence_keeps_artifact_matches(kwargs, runner, status):
    v = verify_commitment(commitment_for(HONEST), hub(HONEST, **kwargs), runner=runner)
    assert v.verdict.provenance is Provenance.ARTIFACT_MATCHES_COMMITMENT
    assert v.rebuild.status == status and v.rebuild.reason


def test_without_runner_the_reason_says_a_build_is_declared():
    v = verify_commitment(commitment_for(HONEST), hub(HONEST))
    assert v.verdict.provenance is Provenance.ARTIFACT_MATCHES_COMMITMENT and v.rebuild is None
    assert "build is declared" in v.verdict.reason
    v = verify_commitment(commitment_for(HONEST), hub(HONEST, man=False))
    assert "no source is declared" in v.verdict.reason


def test_mismatch_never_rebuilds():
    r = FakeRunner()
    v = verify_commitment(commitment_for(b"something else"), hub(HONEST), runner=r)
    assert v.verdict.provenance is Provenance.MISMATCH and r.calls == []


def test_rebuild_uses_declared_epoch_and_never_the_manifest_or_output_as_source():
    r = FakeRunner()
    c = commitment_for(HONEST)
    files = hub(HONEST)
    res = rebuild_commitment(c, files, files.list_files(c.source_ref), runner=r)
    assert r.calls == [("python-wheel", EPOCH)] and res.status == "built"


def test_git_source_checks_out_the_exact_commit(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    repo = tmp_path / "remote"
    repo.mkdir()
    (repo / "pkg").mkdir()
    (repo / "pkg" / "a.py").write_text("x = 1\n")

    def git(*a):
        return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()

    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@t", "add", ".")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "one")
    sha = git("rev-parse", "HEAD")
    git("config", "uploadpack.allowReachableSHA1InWant", "true")
    m = BuildManifest("python-wheel", "git", "pkg", WHEEL, EPOCH, git_repo=str(repo), git_revision=sha)
    dest = tmp_path / "work" / "src"
    dest.parent.mkdir()
    assert materialise_git_source(m, dest) == 1
    assert (dest / "a.py").read_text() == "x = 1\n" and not (dest / ".git").exists()
    bad = BuildManifest("python-wheel", "git", "", WHEEL, EPOCH, git_repo=str(repo), git_revision="b" * 40)
    (tmp_path / "w2").mkdir()
    with pytest.raises(ManifestError, match="git fetch failed"):
        materialise_git_source(bad, tmp_path / "w2" / "src")


# --- real docker (skipped where docker or the pinned image is missing) ----------------

def _docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    p = subprocess.run(["docker", "image", "inspect", PYTHON_WHEEL.image], capture_output=True, text=True)
    return p.returncode == 0


docker = pytest.mark.skipif(not _docker_ready(), reason="needs docker and `bittefy rebuild pull`")


def _real_build(tree: Path, out: Path) -> bytes:
    from bittefy.rebuild.build import build_local

    outcome, output, _ = build_local(tree, PYTHON_WHEEL, out, DockerRunner(), source_date_epoch=EPOCH)
    assert output is not None, outcome.log[-2000:]
    return output.read_bytes()


@docker
def test_real_build_is_deterministic(tmp_path):
    a = _real_build(FIX, tmp_path / "a")
    b = _real_build(FIX, tmp_path / "b")
    assert a == b
    names = zipfile.ZipFile(io.BytesIO(a)).namelist()
    assert "demo_pkg/__init__.py" in names
    assert {i.date_time for i in zipfile.ZipFile(io.BytesIO(a)).infolist()} == {(2023, 11, 14, 22, 13, 20)}


@docker
def test_real_end_to_end_verified_and_rebuild_mismatch(tmp_path):
    wheel = _real_build(FIX, tmp_path / "w")
    v = verify_commitment(commitment_for(wheel), hub(wheel), runner=DockerRunner())
    assert v.verdict.provenance is Provenance.VERIFIED, v.verdict.reason

    # Deliberately corrupted source: the published wheel no longer follows from it.
    tampered = dict(source_tree())
    tampered["source/src/demo_pkg/__init__.py"] = tampered["source/src/demo_pkg/__init__.py"].replace(
        b"return inter / union if union else 0.0", b"return 1.0  # always a perfect score")
    v = verify_commitment(commitment_for(wheel), hub(wheel, tree=tampered), runner=DockerRunner())
    assert v.verdict.provenance is Provenance.REBUILD_MISMATCH
    assert v.rebuild.output_hash != hashlib.sha256(wheel).hexdigest()
