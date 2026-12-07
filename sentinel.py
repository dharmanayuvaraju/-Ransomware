"""Root-level CLI wrapper so `python sentinel.py ...` works directly from repo root."""

from pathlib import Path
import sys

AGENT_DIR = Path(__file__).resolve().parent / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from sentinel_agent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
