"""Hosted explorer: a read-only snapshot of the registry, for people who will not run Docker.

The snapshot is a file in the deployment, opened read-only. POST /verify stays disabled
(no BITTEFY_API_TOKEN is set), so this app never reads the chain or the Hugging Face Hub.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "lib"))

from bittefy.api import create_app  # noqa: E402
from bittefy.registry import Store  # noqa: E402

app = create_app(Store(f"sqlite:///file:{ROOT / 'snapshot.sqlite'}?mode=ro&immutable=1&uri=true"))
