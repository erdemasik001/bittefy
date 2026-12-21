"""Running a recipe in a network-isolated, digest-pinned container.

The container gets no network (``--network=none``), a read-only root, no
capabilities, and a fixed environment (``SOURCE_DATE_EPOCH``,
``PYTHONHASHSEED``, ``TZ``, ``LC_ALL``). ``--pull=never`` keeps the daemon from
fetching anything during a build: the image must already be present, and is
named by digest so that what is present is exactly what was pinned.

NETWORK ACCESS: none here. ``pull_image`` is the only call that reaches a
registry, and it is run on its own, never as part of a build.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Protocol

from bittefy.rebuild.recipes import Recipe

DEFAULT_EPOCH = 315532800  # 1980-01-01: the earliest timestamp a zip file can hold
LOG_TAIL = 4000


class RebuildUnavailable(RuntimeError):
    """The build could not be started (no docker, no image): says nothing about the artifact."""


@dataclass(frozen=True)
class RunOutcome:
    exit_code: int
    log: str
    duration_s: float


class Runner(Protocol):
    def run(self, recipe: Recipe, src: Path, out: Path, *, source_date_epoch: int) -> RunOutcome: ...


def build_env(source_date_epoch: int) -> dict[str, str]:
    return {
        "SOURCE_DATE_EPOCH": str(source_date_epoch),
        "PYTHONHASHSEED": "0",
        "TZ": "UTC",
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": "/tmp",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PIP_NO_INDEX": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }


def docker_args(recipe: Recipe, src: Path, out: Path, *, source_date_epoch: int,
                uid: Optional[int] = None, gid: Optional[int] = None) -> list[str]:
    if "@sha256:" not in recipe.image:
        raise ValueError(f"recipe {recipe.name}: image must be pinned by digest, got {recipe.image!r}")
    uid = os.getuid() if uid is None else uid
    gid = os.getgid() if gid is None else gid
    args = [
        "docker", "run", "--rm",
        "--network=none",
        "--pull=never",
        "--read-only",
        "--tmpfs", "/tmp:rw,exec,size=1g",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=512",
        "--memory=2g",
        "--user", f"{uid}:{gid}",
        "-v", f"{src.resolve()}:/src:ro",
        "-v", f"{out.resolve()}:/out:rw",
        "-w", "/tmp",
    ]
    for k, v in sorted(build_env(source_date_epoch).items()):
        args += ["-e", f"{k}={v}"]
    return args + [recipe.image, "sh", "-eu", "-c", recipe.script]


class DockerRunner:
    def __init__(self, *, docker: str = "docker", timeout: float = 900.0,
                 run: Callable[..., subprocess.CompletedProcess] = subprocess.run):
        self.docker = docker
        self.timeout = timeout
        self._run = run

    def _check(self, image: str) -> None:
        if shutil.which(self.docker) is None and self._run is subprocess.run:
            raise RebuildUnavailable("docker is not installed")
        probe = self._run([self.docker, "image", "inspect", "--format", "{{.Id}}", image],
                          capture_output=True, text=True, timeout=60)
        if probe.returncode != 0:
            err = (probe.stderr or "").strip()
            if "Cannot connect" in err or "failed to connect" in err or "daemon" in err:
                raise RebuildUnavailable(f"docker daemon is not reachable: {err[:200]}")
            raise RebuildUnavailable(f"image {image} is not present locally; run: bittefy rebuild pull")

    def run(self, recipe: Recipe, src: Path, out: Path, *, source_date_epoch: int) -> RunOutcome:
        self._check(recipe.image)
        out.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        try:
            p = self._run(docker_args(recipe, src, out, source_date_epoch=source_date_epoch),
                          capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired as exc:
            return RunOutcome(124, f"build timed out after {self.timeout:.0f}s\n{exc.stdout or ''}",
                              time.monotonic() - start)
        return RunOutcome(p.returncode, (p.stdout or "") + (p.stderr or ""), time.monotonic() - start)


def pull_image(image: str, *, docker: str = "docker") -> None:
    """NETWORK: fetch a pinned image from its registry. Never called during a build."""
    if "@sha256:" not in image:
        raise ValueError(f"refusing to pull an unpinned image: {image}")
    subprocess.run([docker, "pull", image], check=True)


def tail(log: str, n: int = LOG_TAIL) -> str:
    return log if len(log) <= n else "..." + log[-n:]
