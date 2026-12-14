"""The module runs from its own directory (`python module.py`), so its packages import as top level."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
