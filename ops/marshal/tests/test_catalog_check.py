"""An unreadable Codex catalog is reported as such, not as a missing model."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENDPOINT = ROOT.parent / "codex-worker/ai-link-codex-task"


def check_script() -> str:
    source = ENDPOINT.read_text(encoding="utf-8")
    body = re.search(r"^catalog_has_model\(\) \{\n.*?<<'PY'\n(.*?)\nPY\n", source, re.S | re.M)
    return body.group(1)


def test_a_codex_that_cannot_start_is_a_failed_check(tmp_path: Path) -> None:
    codex = tmp_path / "codex"
    codex.write_text("#!/bin/sh\nexit 1\n")
    codex.chmod(0o755)
    run_dir = tmp_path / "run"
    (run_dir / "task-locks").mkdir(parents=True, mode=0o700)
    result = subprocess.run([sys.executable, "-B", "-I", "-", str(ROOT), str(codex), "gpt-6.2-astra",
                             str(run_dir), "check"],
                            input=check_script(), env={"HOME": str(tmp_path), "AI_LINK_PACKAGE_NAME": "fleet_marshal"}, text=True, capture_output=True, timeout=120)
    assert result.returncode == 2


def test_callers_tell_unreadable_from_absent() -> None:
    source = ENDPOINT.read_text(encoding="utf-8")
    assert source.count("the Codex model catalog could not be read; retry") >= 3
    assert 'catalog_has_model "$model" || catalog_ok=false' not in source
