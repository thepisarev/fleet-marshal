#!/usr/bin/env python3
"""Compatibility entry point for the optional backup integration."""
from pathlib import Path
import sys

# In a checkout use only the adjacent package, even if a system copy exists.
root = Path(__file__).resolve().parent.parent
if not (root / "ai_link").is_dir():
    root = Path("/usr/local/lib/ai-link")
if not (root / "ai_link/private/backup/__init__.py").is_file():
    raise SystemExit("Optional AI-Link backup integration is not installed")
sys.path.insert(0, str(root))
from ai_link.private.backup import run_entrypoint

run_entrypoint("control-backup", globals())
