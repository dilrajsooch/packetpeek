"""Module entry point enabling ``python -m packetpeek``."""

from __future__ import annotations

import sys

from packetpeek.cli import main

if __name__ == "__main__":  # pragma: no cover - thin shim
    sys.exit(main())
