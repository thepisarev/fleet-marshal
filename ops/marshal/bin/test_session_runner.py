"""Exercise the exported runner and host policy with isolated session state."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

BIN = Path(__file__).resolve().parent
HOST = BIN / "ai-link-session-host.sh"
RUNNER = BIN / "ai-link-session-run"


class SessionRunnerTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        binaries = self.home / ".local/bin"
        binaries.mkdir(parents=True)
        tmux = binaries / "tmux"
        tmux.write_text(
            '#!/bin/bash\nfor arg; do\n'
            '  case "$arg" in\n'
            '    new-session) printf "%s" "${@: -1}" > "$HOME/argv"; exit 0 ;;\n'
            '    has-session) exit 1 ;;\n'
            '  esac\ndone\n'
        )
        tmux.chmod(0o700)
        conf = self.home / "tmux.conf"
        conf.touch()
        self.env = {
            "HOME": str(self.home),
            "PATH": os.defpath,
            "AI_LINK_TMUX_CONF": str(conf),
            "AI_LINK_CLAUDE_BIN": "/usr/bin/true",
            "AI_LINK_SESSION_STATE_DIR": str(self.home / "state dir"),
        }

    def launch(self, session="session-1", **settings):
        return subprocess.run(
            ["bash", str(RUNNER), session, str(self.home), "--resume", "literal;argument"],
            env={**self.env, **settings}, capture_output=True, text=True, timeout=5,
        )

    def test_core_and_host_arguments(self):
        for managed in (False, True):
            with self.subTest(managed=managed):
                settings = {"AI_LINK_SESSION_HOST_FILE": str(HOST), "AI_LINK_CLIENT_SESSION": "a" * 64} if managed else {}
                proc = self.launch(**settings)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                command = shlex.split((self.home / "argv").read_text())
                self.assertEqual(command[-2:], ["--resume", "literal;argument"])
                self.assertEqual("--permission-mode" in command, managed)
                self.assertEqual("AI_LINK_CLIENT_SESSION=" + "a" * 64 in command, managed)
                self.assertIn("AI_LINK_SESSION_ID=session-1", command)
                self.assertIn("AI_LINK_SESSION_WORKDIR=" + str(self.home), command)
                self.assertEqual((self.home / "state dir/tmux").stat().st_mode & 0o777, 0o700)

    def test_invalid_id_rejected_before_socket_cleanup(self):
        target = self.home / "preserve.sock"
        target.touch()
        result = self.launch("../../preserve")
        self.assertEqual(result.returncode, 65, result.stderr)
        self.assertTrue(target.exists())

    def test_missing_requested_host_or_cleanup_stops_before_tmux(self):
        path = self.home / "profile"
        for exists in (False, True):
            if exists:
                path.write_text('host_cleanup="$HOME/missing"\n')
            result = self.launch(AI_LINK_SESSION_HOST_FILE=str(path))
            self.assertEqual(result.returncode, 69, result.stderr)
            self.assertFalse((self.home / "argv").exists())

    def test_workspace_trust_refuses_unresolvable_and_mismatched_paths(self):
        title = "ai-link-00000000-0000-4000-8000-000000000000-0123456789abcdef"
        overlay = os.environ.get("AI_LINK_TEST_SESSION_HOST", str(HOST))
        command = """
set -eu
source "$1"
state_dir=$HOME
resolve_id() { echo one; }
require_live_tmux() { :; }
jq() { case "$2" in .title*) echo "$TITLE";; *) echo "$ACTUAL";; esac; }
flock() { touch "$HOME/locked"; }
socket_path() { echo "$HOME/sock"; }
current_input_text() { return 0; }
cmd_accept_workspace_trust one --expected-title "$TITLE" --expected-cwd "$EXPECTED"
"""
        (self.home / "one.json").write_text(json.dumps({"id": "one"}))
        for actual, expected, allowed in (
            ("missing/one", "absent/two", False),
            ("missing", "missing", False),
            (".", "..", False),
            (".", ".", True),
        ):
            with self.subTest(actual=actual, expected=expected):
                result = subprocess.run(["bash", "-c", command, "test", overlay],
                    env={**self.env, "TITLE": title, "ACTUAL": str(self.home / actual),
                         "EXPECTED": str(self.home / expected)}, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0 if allowed else 65, result.stderr)
                self.assertEqual((self.home / "locked").exists(), allowed)


if __name__ == "__main__":
    unittest.main()
