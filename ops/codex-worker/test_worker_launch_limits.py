"""Exercise launch construction without a provider, network or live worker."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent
LIMITS = {
    "NODE_OPTIONS": "",
    "VITEST_MAX_WORKERS": "2",
    "VITEST_MAX_THREADS": "2", "VITEST_MAX_FORKS": "2",
    "VITEST_MIN_THREADS": "1", "VITEST_MIN_FORKS": "1",
}


class Launched(BaseException):
    pass


class LaunchLimitsTests(unittest.TestCase):
    def detached_environment(self):
        source = (ROOT / "ai-link-codex-task").read_text().split("spawn_detached_start() {", 1)[1]
        source = "env = {" + source.split("env = {", 1)[1].split("# The session", 1)[0]
        scope = {"os": os}
        exec(source, scope)
        return scope["env"]

    def cli_launch(self, *, live=False, sandbox="read-only", agents="true", overrides=None):
        source = (ROOT / "ai-link-codex-task").read_text().split("launch_codex_session() {", 1)[1]
        source = "home = os.environ" + source.split("home = os.environ", 1)[1]
        source = source.split("\n' \"$codex\"", 1)[0]
        scope = dict(os=os, sys=sys, subprocess=subprocess, workdir="/fixture/task",
                     codex="/fixture/codex", sandbox=sandbox, model="test-model",
                     final="/fixture/final", task_id="fixture", agents_enabled=agents,
                     relay_socket="/fixture/socket" if live else "", live_input=str(live).lower(),
                     package_root="/usr/local/lib/ai-link")
        with patch.dict(os.environ, {"HOME": "/fixture", "PATH": "/usr/bin:/bin", **(overrides or {})}, clear=True):
            # Real tasks cross this whitelist before launch_codex_session.
            # Testing only the latter would miss lost explicit host settings.
            detached_env = self.detached_environment()
        # The detached wrapper exports its installed package before launch.
        detached_env["AI_LINK_PACKAGE_NAME"] = "fleet_marshal"
        with patch.dict(os.environ, detached_env, clear=True), \
                patch("os.path.isdir", return_value=False), \
                patch("os.execve", side_effect=Launched) as launch:
            with self.assertRaises(Launched):
                exec(source, scope)
        return launch.call_args.args

    def test_detachment_preserves_only_named_launch_settings(self):
        explicit = {**LIMITS, "NODE_OPTIONS": "", "AI_LINK_CODEX_MAX_HELPERS": "5"}
        with patch.dict(os.environ, {**explicit, "UNRELATED_SECRET": "fixture"}, clear=True):
            self.assertEqual(self.detached_environment(), explicit)

    def test_cli_all_sandboxes_and_agent_modes_default_to_three(self):
        for sandbox in ("read-only", "workspace-write"):
            for agents in ("true", "false"):
                with self.subTest(sandbox=sandbox, agents=agents):
                    _, argv, env = self.cli_launch(sandbox=sandbox, agents=agents)
                    self.assertIn("agents.max_concurrent_threads_per_session=3", argv)
                    self.assertIn("agents.enabled=" + agents, argv)
                    self.assertEqual({key: env[key] for key in LIMITS}, LIMITS)

    def test_cli_and_live_keep_explicit_limits(self):
        for live in (False, True):
            for options in ("--max-old-space-size=6144 --trace-warnings", ""):
                overrides = {**{key: "4" for key in LIMITS}, "NODE_OPTIONS": options,
                             "AI_LINK_CODEX_MAX_HELPERS": "5"}
                with self.subTest(live=live, options=options):
                    _, argv, env = self.cli_launch(live=live, overrides=overrides)
                    self.assertEqual({key: env[key] for key in overrides}, overrides)
                    if live:
                        self.assertEqual(argv[:3], ["/usr/bin/python3", "-I", "-c"])
                        with patch.object(sys, "argv", ["-c", *argv[4:]]), \
                                patch.object(sys, "path", []), patch("runpy.run_module") as run:
                            exec(argv[3], {})
                            self.assertEqual(sys.path[0], "/usr/local/lib/ai-link")
                            self.assertEqual(sys.argv[1], "/fixture/codex")
                            run.assert_called_once_with("fleet_marshal.live_supervisor", run_name="__main__", alter_sys=True)
                    else:
                        self.assertIn("agents.max_concurrent_threads_per_session=5", argv)

    def test_live_passes_default_helper_limit_to_app_server(self):
        _, _, env = self.cli_launch(live=True)
        self.assertEqual(env["AI_LINK_CODEX_MAX_HELPERS"], "3")
        self.assertEqual({key: env[key] for key in LIMITS}, LIMITS)

    def test_cli_invalid_helper_limit_cannot_launch(self):
        for value in ("", "0", "-1", "three", "2147483648", "٣"):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                self.cli_launch(overrides={"AI_LINK_CODEX_MAX_HELPERS": value})

    def shell_limits(self, *, review, overrides=None):
        source = (ROOT / ("codex-review-exec" if review else "worker-exec")).read_text()
        capture = "import json,os,sys;print(json.dumps(dict(env=dict(os.environ),argv=sys.argv[1:])))"
        if review:
            # Run the actual validation, env -i assignments and Codex arguments;
            # substitute only the provider process and its output redirection.
            source = "helpers=" + source.split("\nhelpers=", 1)[1].split("\nrc=$?", 1)[0]
            source = source.replace('/usr/bin/nice -n 5 "$codex" exec', '"$python" -c "$capture"')
            source = source.replace('>/dev/null 2>"$error_file"', "")
            prefix = 'review_prompt=fixture; execution_root=/fixture/run; review_root=/fixture; review_model=test; staged_result=/fixture/result\n'
        else:
            source = "export NODE_OPTIONS=" + source.split("export NODE_OPTIONS=", 1)[1].split("\njob_tmp=", 1)[0]
            source += '\n"$python" -c "$capture"\n'
            prefix = ""
        result = subprocess.run(["/bin/bash", "-c", prefix + source],
            env={"HOME": "/fixture", "PATH": "/usr/bin:/bin", "python": sys.executable,
                 "capture": capture, **(overrides or {})}, text=True, capture_output=True)
        return result

    def test_heavy_and_review_defaults_and_explicit_values(self):
        for review in (False, True):
            for overrides in ({}, {**{key: "4" for key in LIMITS}, "NODE_OPTIONS": ""},
                              {"NODE_OPTIONS": "--max-old-space-size=8192", "AI_LINK_CODEX_MAX_HELPERS": "5"}):
                with self.subTest(review=review, overrides=overrides):
                    result = self.shell_limits(review=review, overrides=overrides)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    launch = json.loads(result.stdout)
                    expected = {**LIMITS, **{key: value for key, value in overrides.items() if key in LIMITS}}
                    self.assertEqual({key: launch["env"][key] for key in LIMITS}, expected)
                    if review:
                        self.assertIn("agents.enabled=false", launch["argv"])
                        helpers = overrides.get("AI_LINK_CODEX_MAX_HELPERS", "3")
                        self.assertIn("agents.max_concurrent_threads_per_session=" + helpers, launch["argv"])

    def test_review_invalid_helper_limit_cannot_launch(self):
        for value in ("", "0", "-1", "three", "2147483648", "٣"):
            with self.subTest(value=value):
                result = self.shell_limits(review=True, overrides={"AI_LINK_CODEX_MAX_HELPERS": value})
                self.assertEqual(result.returncode, 64)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
