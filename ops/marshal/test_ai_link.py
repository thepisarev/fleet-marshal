"""Historical entry point for the ai-link suite.

The MVP kept every test in this one file. The suite now lives in `tests/`, split
by concern (protocol, preflight, memory, queue, results, fake end-to-end, live
execution, CLI). This module stays so that the documented command still runs
everything:

    python3 ops/marshal/test_ai_link.py
    python3 -m unittest discover -s ops/marshal -t ops/marshal
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parent


def load_tests(loader, tests, pattern):  # noqa: ARG001 - unittest protocol
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    return loader.discover(start_dir=str(HERE / "tests"), top_level_dir=str(HERE))


if __name__ == "__main__":
    unittest.main()
