"""Read-only access to a Subtensor chain.

``bittensor.Subtensor`` can submit extrinsics. Bittefy never writes, so the
SDK object is wrapped in an allowlist proxy: any attribute outside the read
surface raises :class:`ReadOnlyViolation` before it can be called.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Optional, TypeVar

log = logging.getLogger(__name__)

NETWORKS = ("finney", "test", "archive", "local")

# The only SDK attributes Bittefy may touch. Everything else (submit_call,
# execute, register_wallet, multisig, prepare_*_call, ...) is refused.
READ_ALLOWLIST = frozenset({"block", "query", "query_map", "at", "constant", "spec_version", "close"})

# Errors that are bugs or bad input, not transient network trouble: never retried.
_NO_RETRY = (TypeError, ValueError, KeyError, AttributeError, NotImplementedError)

T = TypeVar("T")


class ReadOnlyViolation(RuntimeError):
    """Raised when code tries to use a chain method outside the read allowlist."""


class ReadOnlyProxy:
    """Exposes only allowlisted attributes of the wrapped SDK object."""

    __slots__ = ("_target",)

    def __init__(self, target: Any):
        object.__setattr__(self, "_target", target)

    def __getattr__(self, name: str) -> Any:
        if name not in READ_ALLOWLIST:
            raise ReadOnlyViolation(f"chain access is read-only; {name!r} is not allowed")
        value = getattr(object.__getattribute__(self, "_target"), name)
        if name == "at":
            return lambda *a, **kw: ReadOnlyProxy(value(*a, **kw))
        return value

    def __setattr__(self, name: str, value: Any) -> None:
        raise ReadOnlyViolation("chain proxy is immutable")


def validate_network(network: str) -> str:
    if network in NETWORKS or network.startswith(("ws://", "wss://")):
        return network
    raise ValueError(f"unknown network {network!r}: use one of {NETWORKS} or a ws:// / wss:// URL")


def with_retry(fn: Callable[[], T], *, attempts: int = 3, base_delay: float = 1.0,
               sleep: Callable[[float], None] = time.sleep) -> T:
    """Run ``fn``, retrying transient failures with exponential backoff."""
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except (ReadOnlyViolation, *_NO_RETRY):
            raise
        except Exception as exc:  # network / RPC errors from the SDK
            if attempt == attempts:
                raise
            delay = base_delay * 2 ** (attempt - 1)
            log.warning("chain read failed (%s), retry %d/%d in %.1fs", exc, attempt, attempts - 1, delay)
            sleep(delay)
    raise AssertionError("unreachable")


class ChainClient:
    """A lazily connected, read-only chain handle."""

    def __init__(self, network: str = "finney", *, subtensor_factory: Optional[Callable[[str], Any]] = None,
                 attempts: int = 3):
        self.network = validate_network(network)
        self._factory = subtensor_factory
        self._attempts = attempts
        self._sub: Optional[ReadOnlyProxy] = None

    def _connect(self) -> ReadOnlyProxy:
        if self._sub is None:
            factory = self._factory
            if factory is None:  # imported lazily: tests never need the SDK's network stack
                import bittensor as bt

                factory = bt.Subtensor
            self._sub = ReadOnlyProxy(with_retry(lambda: factory(self.network), attempts=self._attempts))
        return self._sub

    @property
    def block(self) -> int:
        return with_retry(lambda: self._connect().block, attempts=self._attempts)

    def snapshot(self, block: Optional[int] = None) -> ReadOnlyProxy:
        """A read-only view pinned to one block, so a multi-map read is consistent."""
        return with_retry(lambda: self._connect().at(block), attempts=self._attempts)

    def read(self, fn: Callable[[], T]) -> T:
        return with_retry(fn, attempts=self._attempts)

    def close(self) -> None:
        if self._sub is not None:
            try:
                self._sub.close()
            finally:
                self._sub = None

    def __enter__(self) -> "ChainClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
