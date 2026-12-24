"""CLI entrypoint wrapper so `python backend/cli.py ...` works from repo root."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.cli import main

if __name__ == "__main__":
    sys.exit(main())
