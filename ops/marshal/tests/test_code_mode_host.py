"""The Pro health refuses a code-mode host from another Codex release."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from tests.test_endpoints import install_test_codex_endpoint


def state(home: Path) -> tuple[int, str]:
    endpoint = install_test_codex_endpoint(home, home / "unused-verifier")
    result = subprocess.run([str(endpoint), "health"], env={**os.environ, "HOME": str(home)},
                            capture_output=True, text=True, timeout=10)
    return result.returncode, (result.stderr if result.returncode else json.loads(result.stdout)["code_mode_host"])


def release(root: Path, name: str, *, helper: bool = True) -> Path:
    directory = root / name / "bin"
    directory.mkdir(parents=True)
    for tool in ("codex", "codex-code-mode-host") if helper else ("codex",):
        path = directory / tool
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
    return directory


def link(home: Path, codex: Path, helper: Path | None) -> None:
    bin_dir = home / ".local/bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "codex").symlink_to(codex)
    if helper is not None:
        (bin_dir / "codex-code-mode-host").symlink_to(helper)


def test_helper_of_the_same_release_is_ok(tmp_path: Path) -> None:
    current = release(tmp_path / "opt", "codex-0.169.0")
    link(tmp_path, current / "codex", current / "codex-code-mode-host")
    assert state(tmp_path) == (0, "ok")


def test_helper_of_an_older_release_is_refused(tmp_path: Path) -> None:
    current = release(tmp_path / "opt", "codex-0.169.0", helper=False)
    old = release(tmp_path / "opt", "codex-0.147.0")
    link(tmp_path, current / "codex", old / "codex-code-mode-host")
    rc, message = state(tmp_path)
    assert rc == 69
    assert "code-mode host is mismatch" in message


def test_missing_helper_is_refused(tmp_path: Path) -> None:
    current = release(tmp_path / "opt", "codex-0.169.0", helper=False)
    link(tmp_path, current / "codex", None)
    rc, message = state(tmp_path)
    assert rc == 69
    assert "code-mode host is missing" in message
