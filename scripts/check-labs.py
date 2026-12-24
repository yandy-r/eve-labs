#!/usr/bin/env python3
"""Run the lab validator directly from a checkout."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python" / "src"))

from evelab.common.checklabs import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
