"""Bittefy: verify that artifacts committed on a Bittensor subnet are what they claim to be."""

__version__ = "0.1.0"


def main() -> None:
    from bittefy.cli import main as cli_main

    raise SystemExit(cli_main())
