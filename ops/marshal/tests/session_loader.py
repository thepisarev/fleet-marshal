"""Load the installed session programs from the source tree.

The session endpoint reads its installation profile when it is imported. A
public tree has only the example profile, so tests that exercise the session
code itself give it a synthetic copy in a private temporary directory.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import tempfile
from pathlib import Path

from .harness import PACKAGE_ROOT

BIN = PACKAGE_ROOT / "bin"
PUBLIC_SESSION = BIN / "ai-link-session"
FAMILY_MCP = BIN / "ai-link-family-mcp"


def load(path: Path, name: str, **module_globals):
    # These are extensionless executables, so the loader has to be named: the
    # test imports exactly the file that gets installed, not a copy of it.
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_file_location(name, path, loader=loader)
    module = importlib.util.module_from_spec(spec)
    for key, value in module_globals.items():
        setattr(module, key, value)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def load_public_session(name: str, test_case):
    """Import `bin/ai-link-session` against a synthetic copy of the example profile."""
    directory = tempfile.TemporaryDirectory()
    test_case.addCleanup(directory.cleanup)
    root = Path(directory.name)
    os.chmod(root, 0o700)
    profile = json.loads((BIN / "session.example.json").read_text(encoding="utf-8"))
    for key in ("claude_home", "grok_home", "review_home"):
        profile[key] = str(root / "providers" / key.removesuffix("_home"))
    profile["session_cli"] = str(root / "provider-session")
    # Loaded as a source checkout, the endpoint requires an explicit adapter.
    profile["preflight_adapter"] = "session-preflight-v1"
    target = root / "session.json"
    target.write_text(json.dumps(profile), encoding="utf-8")
    os.chmod(target, 0o600)
    return load(PUBLIC_SESSION, name, PRIVATE_PROFILE_DIR=root)
