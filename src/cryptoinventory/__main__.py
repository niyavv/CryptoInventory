"""Entry point for ``python -m cryptoinventory``."""

from __future__ import annotations

from cryptoinventory.cli import main

if __name__ == "__main__":  # pragma: no cover - exercised via subprocess in tests
    raise SystemExit(main())
