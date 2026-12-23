"""Put the scripts on the path so `python -m pytest scripts/security-static -q` works from the repo root."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
