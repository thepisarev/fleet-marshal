#!/usr/bin/env python3
"""Compatibility entry point for the optional backup integration."""
from importlib import import_module
from pathlib import Path
import sys

PACKAGE_NAME = "fleet_marshal"
if PACKAGE_NAME not in ("ai_link", "fleet_marshal"):
    raise ImportError(f"unsupported package name: {PACKAGE_NAME}")

# In a checkout use only the adjacent package, even if a system copy exists.
root = Path(__file__).resolve().parent.parent
if not (root / PACKAGE_NAME).is_dir():
    root = Path("/usr/local/lib/ai-link")
if (root / PACKAGE_NAME).is_symlink() or not (root / PACKAGE_NAME / "private/backup/__init__.py").is_file():
    raise SystemExit("Optional AI-Link backup integration is not installed")
sys.path.insert(0, str(root))
run_entrypoint = import_module(PACKAGE_NAME + ".private.backup").run_entrypoint

run_entrypoint("control-backup", globals())
