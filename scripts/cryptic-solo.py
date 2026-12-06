#!/usr/bin/env python3
"""Command entry point for the CRYPTIC Bitcoin Core solo miner."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.mining.bitcoin_core_solo import main

if __name__ == "__main__":
    raise SystemExit(main())
