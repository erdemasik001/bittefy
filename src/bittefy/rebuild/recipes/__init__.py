"""Build recipes: how a declared source becomes an artifact, inside a pinned image.

A recipe fixes everything the miner does not choose: the image (by digest,
never a tag), the command and the environment. The miner's build manifest
only picks a recipe by name and points at the source.

Every recipe runs with no network, so it can use only what is already in
its image and in the source tree.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Recipe:
    name: str
    image: str  # repo@sha256:<digest>: a multi-arch index digest, never a tag
    script: str  # POSIX sh, run with `sh -eu -c`; source at /src (read-only), output to /out
    output_glob: str  # which file in /out is the artifact
    description: str


# Official python:3.11-slim (CPython 3.11.18, setuptools 79.0.1, wheel 0.46.3), pinned 2026-12-21.
PYTHON_311_SLIM = "python@sha256:d53230baf257e695b3d3096b8bfe47bb24ebde171eb74b9d3c5164cf017849cf"

PYTHON_WHEEL = Recipe(
    name="python-wheel",
    image=PYTHON_311_SLIM,
    script=(
        "cp -R /src /tmp/src\n"
        "cd /tmp/src\n"
        "python -m pip wheel --no-deps --no-build-isolation --no-index --no-cache-dir -w /out .\n"
    ),
    output_glob="*.whl",
    description="Pure-Python wheel built with the image's setuptools; no dependencies are fetched",
)

RECIPES: dict[str, Recipe] = {r.name: r for r in (PYTHON_WHEEL,)}

__all__ = ["Recipe", "RECIPES", "PYTHON_WHEEL", "PYTHON_311_SLIM"]
