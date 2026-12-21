"""Demo cases for the explorer and the demo video, built from the repo's test fixtures.

These are not chain data. Each is stored with ``origin="demo"`` and a label in
place of a hotkey, so it never mixes with a subnet's real statistics. The
commitments are SN65-format payloads, built the way a revealed timelock
commitment arrives, so the real parser and verify pipeline run on them.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Callable, Optional

from bittefy.artifact.fetch import ArtifactMissing, RemoteFile, require_pinned
from bittefy.chain import build_commitment
from bittefy.models import Commitment, SourceRef, Verification
from bittefy.verify import verify_commitment

REV = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3"
DEFAULT_FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


class MemorySource:
    """An artifact source over in-memory repos: {(repo, revision): {path: bytes}}."""

    def __init__(self, repos: dict, lfs: frozenset = frozenset()):
        self.repos, self.lfs = repos, lfs

    def _repo(self, ref: SourceRef) -> dict:
        try:
            return self.repos[(ref.repo, ref.revision)]
        except KeyError:
            raise ArtifactMissing(f"{ref.repo}@{ref.revision}: RepositoryNotFoundError") from None

    def list_files(self, ref: SourceRef) -> list[RemoteFile]:
        require_pinned(ref)
        return [RemoteFile(p, len(b), hashlib.sha256(b).hexdigest() if p in self.lfs else None)
                for p, b in self._repo(ref).items()]

    def fetch_file(self, ref: SourceRef, path: str, dest: Path) -> Path:
        local = dest / ref.revision / path
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(self._repo(ref)[path])
        return local


def commitment(label: str, repo: str, file: str, committed: bytes, netuid: int = 65) -> Commitment:
    payload = json.dumps({"spec": 3, "competition_id": "demo", "repository": repo, "file": file,
                          "file_sha256": hashlib.sha256(committed).hexdigest(),
                          "huggingface_revision": REV}).encode()
    prefix = ((len(payload) << 2) | 1).to_bytes(2, "little")
    return build_commitment(netuid, label, uid=None, commitment_of=None,
                            revealed=[("0x" + (prefix + payload).hex(), 1)])


def _tree(root: Path, under: str = "") -> dict[str, bytes]:
    return {f"{under}{p.relative_to(root).as_posix()}": p.read_bytes()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


def cases(fixtures: Path = DEFAULT_FIXTURES, *, runner=None,
          log: Callable[[str], None] = print) -> list[Verification]:
    """Build every demo case. ``runner``: a rebuild runner (docker); None skips the rebuild cases."""
    out: list[Verification] = []

    # 1. Swap attack: the chain commits H(original); the repo now serves other bytes.
    original, swapped = b"GGUF original weights " * 400, b"GGUF swapped weights! " * 400
    src = MemorySource({("demo/swap-attack", REV): {"model.gguf": swapped}}, lfs=frozenset({"model.gguf"}))
    out.append(verify_commitment(commitment("demo: swap attack", "demo/swap-attack", "model.gguf", original), src,
                                 mode="download"))

    # 2. SN44 pattern: the artifact is exactly what is committed, and its code is malicious.
    sn44 = _tree(fixtures / "analysis" / "sn44_pattern")
    src = MemorySource({("demo/sn44-pattern", REV): sn44}, lfs=frozenset({"model.onnx"}))
    out.append(verify_commitment(commitment("demo: SN44 pattern", "demo/sn44-pattern", "model.onnx",
                                            sn44["model.onnx"]), src))

    # 3. Clean reference miner: matches, nothing flagged.
    clean = _tree(fixtures / "analysis" / "clean_miner")
    src = MemorySource({("demo/clean-miner", REV): clean}, lfs=frozenset({"model.onnx"}))
    out.append(verify_commitment(commitment("demo: clean miner", "demo/clean-miner", "model.onnx",
                                            clean["model.onnx"]), src))

    # 4/5. Rebuild: an honest wheel (VERIFIED) and the same wheel over a corrupted source (REBUILD_MISMATCH).
    if runner is None:
        log("skipping rebuild cases: no runner (docker) given")
        return out
    from bittefy.rebuild.build import build_local
    from bittefy.rebuild.recipes import PYTHON_WHEEL

    pkg = fixtures / "rebuild" / "demo_pkg"
    epoch = 1700000000
    with tempfile.TemporaryDirectory() as tmp:
        outcome, wheel_path, _ = build_local(pkg, PYTHON_WHEEL, Path(tmp), runner, source_date_epoch=epoch)
        if wheel_path is None:
            log(f"skipping rebuild cases: build failed:\n{outcome.log[-1000:]}")
            return out
        wheel = wheel_path.read_bytes()
    manifest = json.dumps({"bittefy_build": 1, "recipe": "python-wheel", "source": {"kind": "artifact",
                           "path": "source"}, "output": wheel_path.name, "source_date_epoch": epoch}).encode()
    honest = {**_tree(pkg, "source/"), wheel_path.name: wheel, "bittefy.build.json": manifest}
    corrupt = dict(honest)
    key = "source/src/demo_pkg/__init__.py"
    corrupt[key] = corrupt[key].replace(b"return inter / union if union else 0.0",
                                        b"return 1.0  # always a perfect score")
    for label, repo, files in (("demo: reproducible wheel", "demo/rebuild-honest", honest),
                               ("demo: source does not build the wheel", "demo/rebuild-corrupt", corrupt)):
        src = MemorySource({(repo, REV): files}, lfs=frozenset({wheel_path.name}))
        out.append(verify_commitment(commitment(label, repo, wheel_path.name, wheel), src, runner=runner))
    return out


def seed(store, fixtures: Optional[Path] = None, runner=None, log: Callable[[str], None] = print) -> list[str]:
    cleared = store.clear_origin("demo")
    if cleared:
        log(f"replaced {cleared} earlier demo rows")
    ids = []
    for v in cases(fixtures or DEFAULT_FIXTURES, runner=runner, log=log):
        store.save(v, origin="demo")
        ids.append(v.id)
        log(f"{v.verdict.provenance.value:<28} {v.analysis.status if v.analysis else '-':<12} {v.hotkey}")
    return ids
