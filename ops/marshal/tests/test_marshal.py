"""Offline checks for the public entry point and release bootstrap."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from fleet_marshal import cli  # noqa: E402
from fleet_marshal.adapters import Command, Plan  # noqa: E402
from fleet_marshal.core_profile import PROFILE, PUBLIC_PROFILE, load_profile  # noqa: E402
from fleet_marshal.delegation import MAC_CODEX  # noqa: E402
from fleet_marshal.ingress import load_key, verify  # noqa: E402
from fleet_marshal.lanes import lane_for  # noqa: E402
from fleet_marshal.marshal_output import LABELS  # noqa: E402
from fleet_marshal.provision import ProvisionPlan  # noqa: E402

MARSHAL = PACKAGE_ROOT / "bin/marshal"
BOOTSTRAP = PACKAGE_ROOT / "install/get-marshal.sh"
TASK_ID = "task-00000000-0000-4000-8000-000000000001"
PUBLIC = load_profile(PUBLIC_PROFILE)
PRIVATE_HOSTS = set(PROFILE.roles.values()) - set(PUBLIC.roles.values())
WORKER_PINS = {transport["worker_pin"] for transport in PROFILE.transports if transport["worker_pin"]}
PROFILE_LANES = {lane["name"] for lane in PROFILE.lanes} | PROFILE.refused_lanes.keys()
PUBLIC_LANES = {lane["name"] for lane in PUBLIC.lanes} | PUBLIC.refused_lanes.keys()
# The public profile intentionally exposes its neutral lane names.
INTERNAL_NAMES = sorted(PRIVATE_HOSTS | WORKER_PINS | (PROFILE_LANES - PUBLIC_LANES) | LABELS.keys())
INTERNAL_TEXT = ", ".join(name.title() for name in INTERNAL_NAMES) + (
    "; /home/agent/project /var/lib/ai-link-owner/queue"
)
INTERNAL_NAME_PATTERN = "|".join(map(re.escape, INTERNAL_NAMES))


def parser_commands(parser, commands=()):
    yield commands, parser.prog
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, child in action.choices.items():
                yield from parser_commands(child, (*commands, name))


def example_plan():
    worktree = Path("/home/agent/worktrees/ai-link") / TASK_ID
    provision = ProvisionPlan(Path("/home/other.agent/repository"), "ai-link/example", worktree, "a" * 40)
    adapter, lane = "fixture", MAC_CODEX
    worker_args = ()
    if WORKER_PINS:
        worker_pin = min(WORKER_PINS)
        adapter, lane = "heavy", lane_for("worker", worker_pin)
        worker_args = ("--worker", worker_pin)
    step = Command(purpose="inspect", argv=("inspect", *worker_args, str(worktree)))
    plan = Plan(adapter, lane, [step], notes=[INTERNAL_TEXT])
    return plan, provision


def run_example_plan(args):
    plan, provision = example_plan()
    with patch.object(cli, "build_engine") as build_engine:
        engine = build_engine.return_value
        engine.task.return_value = SimpleNamespace(task_id=TASK_ID, mode="implement")
        engine._memory_for.return_value.to_payload.return_value = {}
        engine.plan_for.return_value = plan
        engine.worktree_plan.return_value = provision
        return cli.run_cli(args)


class IsolatedHome(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "home with spaces"
        self.home.mkdir()
        self.tools = self.root / "tools"
        self.tools.mkdir()
        (self.tools / "python3").symlink_to(sys.executable)
        self.env = {
            "HOME": str(self.home),
            "PATH": str(self.tools),
            "TMPDIR": str(self.root),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def invoke(self, *args):
        return subprocess.run(
            args, cwd=self.home, env=self.env, check=False, capture_output=True, text=True
        )


class MarshalTests(IsolatedHome):
    def assert_public_text(self, text):
        if INTERNAL_NAMES:
            self.assertNotRegex(text, rf"(?i)(?:\b|(?<=\\[nrtbfva]))(?:{INTERNAL_NAME_PATTERN})\b")
        self.assertNotRegex(text, r"(?i)/var/lib/ai-link-owner|/home/[^/\s'\"<>]+")

    def installed_marshal(self, child, source):
        bin_dir = self.home / ".local/bin"
        bin_dir.mkdir(parents=True)
        shutil.copytree(PACKAGE_ROOT / "fleet_marshal", bin_dir.parent / "fleet_marshal",
                        ignore=shutil.ignore_patterns("__pycache__"))
        marshal = bin_dir / "marshal"
        shutil.copy2(MARSHAL, marshal)
        script = bin_dir / child
        script.write_text("#!/usr/bin/env python3\n" + source)
        script.chmod(0o755)
        return marshal

    def test_node_agent_enrollment_and_source_editor_dispatch(self):
        marshal = self.installed_marshal("ai-link", "print('inventory editor')\n")
        pair = self.invoke(marshal, "node", "add", "forge", "--agent", "claude", "--help")
        self.assertEqual(pair.returncode, 0, pair.stderr)
        self.assertIn("--accept-new-host-key", pair.stdout)
        editor = self.invoke(marshal, "node", "add", "inventory.json", "forge", "--platform", "linux",
                             "--agent", "claude", "--transport", "ssh", "--endpoint", "forge-claude-ssh",
                             "--description", "executor")
        self.assertEqual(editor.returncode, 0, editor.stderr)
        self.assertEqual(editor.stdout.strip(), "inventory editor")

    def test_public_help_lists_commands_without_internal_names(self):
        expected = {
            (): ("Fleet Marshal", "agent-db", "intent", "submit a Codex task", "node", "plan"),
            ("node",): ("add", "stage", "coordinator"),
            ("run",): ("marshal run task_id", 'marshal run [--sol] "TASK" --scope PATH'),
        }
        with patch.dict(os.environ, AI_LINK_CLI_NAME="marshal"):
            commands = list(parser_commands(cli.build_parser()))
        for command, prog in commands:
            with self.subTest(command=command):
                result = self.invoke(MARSHAL, *command, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"usage: {prog}", result.stdout)
                self.assert_public_text(result.stdout + result.stderr)
                for text in expected.get(command, ()):
                    self.assertIn(text, result.stdout)

    def test_compatibility_help_names_fleet_marshal(self):
        for entry in (PACKAGE_ROOT / "ai-link", PACKAGE_ROOT / "bin/alink"):
            with self.subTest(entry=entry.name):
                result = self.invoke(entry, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Fleet Marshal", result.stdout)

    def test_runtime_error_names_fleet_marshal(self):
        result = self.invoke(MARSHAL, "intent", "answer", TASK_ID,
                             "--text", "Continue", "--key", self.home / "missing.key")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.startswith("Fleet Marshal: "), result.stderr)
        self.assertIn("marshal intent --generate-key", result.stderr)

    def test_parser_errors_hide_internal_names_and_preserve_exit_codes(self):
        for args in (
            ("unknown-command",),
            ("run",),
            ("run", TASK_ID, "--bad-option"),
            ("run", "--json", TASK_ID, "--bad-option"),
            ("queue", "--lane", "Invalid Lane!"),
            ("intent", INTERNAL_TEXT),
            ("intent", f"invalid\n{MAC_CODEX.title()}"),
        ):
            with self.subTest(args=args):
                expected = self.invoke(PACKAGE_ROOT / "ai-link", *args)
                actual = self.invoke(MARSHAL, *args)
                self.assertEqual(actual.returncode, expected.returncode)
                self.assertIn("usage: marshal", actual.stderr)
                self.assert_public_text(actual.stderr)

    def test_intent_redacts_key_instructions_and_keeps_the_signature_valid(self):
        key = self.home / f"{MAC_CODEX.title()}.key"
        result = self.invoke(MARSHAL, "intent", "--generate-key", "--key", key)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("configured ingress key path on the coordinator", result.stdout)
        self.assert_public_text(result.stdout + result.stderr)

        answer = ("intent", "answer", TASK_ID, "--key", key, "--text")
        result = self.invoke(MARSHAL, *answer, "Continue")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_public_text(result.stdout + result.stderr)
        self.assertEqual(verify(result.stdout.encode(), load_key(key)).text, "Continue")

        result = self.invoke(MARSHAL, *answer, INTERNAL_TEXT)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assert_public_text(result.stderr)

    def test_plan_displays_configured_paths_without_changing_the_plan(self):
        marshal = self.installed_marshal(
            "ai-link",
            "import runpy, sys\n"
            f"fixture = runpy.run_path({str(Path(__file__).resolve())!r})\n"
            "raise SystemExit(fixture['run_example_plan'](sys.argv[1:]))\n",
        )
        for options in ((), ("--json",)):
            with self.subTest(options=options):
                result = self.invoke(marshal, "plan", TASK_ID, *options)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_public_text(result.stdout + result.stderr)
                self.assertIn("<configured path>", result.stdout)
                if options:
                    plan, _ = example_plan()
                    self.assertEqual(json.loads(result.stdout)["plan_sha256"], plan.sha256())

    def test_filters_both_child_streams_and_preserves_exit_code(self):
        marshal = self.installed_marshal(
            "alink",
            "import sys\n"
            f"print('stdout: ' + {INTERNAL_TEXT!r})\n"
            f"print('stderr: ' + {INTERNAL_TEXT!r}, file=sys.stderr)\n"
            "raise SystemExit(75)\n",
        )
        result = self.invoke(marshal, "run", "Check output")
        self.assertEqual(result.returncode, 75, result.stderr)
        self.assertTrue(result.stdout.startswith("stdout: "))
        self.assertTrue(result.stderr.startswith("stderr: "))
        self.assert_public_text(result.stdout + result.stderr)
        self.assertEqual(result.stdout.removeprefix("stdout: "), result.stderr.removeprefix("stderr: "))

    def test_run_passes_the_prompt_and_options_to_the_installed_alink(self):
        marshal = self.installed_marshal(
            "alink", "import json, sys\nprint(json.dumps(sys.argv[1:]))\n",
        )
        for selector in ("--sol", "--astra", "--astra62", "--terra", "--luna", "--nova", "--model=gpt-7.1-nova"):
            if selector in ("--nova", "--model=gpt-7.1-nova"):
                self.env["AI_LINK_DYNAMIC_MODELS"] = "1"
            for prompt in ("Доработай тесты; $HOME", TASK_ID):
                for leading in ([prompt, selector], [selector, prompt]):
                    with self.subTest(leading=leading):
                        args = [*leading, "--scope", "some path", "--parent", "task-parent"]
                        result = self.invoke(marshal, "run", *args)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(json.loads(result.stdout), ["delegate", "codex", *args])


class BootstrapTests(IsolatedHome):
    def setUp(self):
        super().setUp()
        for name in ("uname", "mktemp", "rm", "cat", "bash"):
            (self.tools / name).symlink_to(shutil.which(name))
        for name in ("git", "ssh"):
            (self.tools / name).symlink_to("/usr/bin/true")
        self.archive = self.root / "release.tar.gz"
        self.download_log = self.root / "download.json"
        curl = self.tools / "curl"
        curl.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, shutil, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "Path(os.environ['DOWNLOAD_LOG']).write_text(json.dumps(args))\n"
            "shutil.copyfile(os.environ['TEST_ARCHIVE'], args[args.index('--output') + 1])\n"
        )
        curl.chmod(0o755)
        self.env.update(TEST_ARCHIVE=str(self.archive), DOWNLOAD_LOG=str(self.download_log))

    def bootstrap(self, checksum):
        return self.invoke("/bin/bash", BOOTSTRAP, "v1.2.3", checksum, "https://example.test/releases/download")

    def test_missing_dependencies_refuse_before_download(self):
        for name in ("python3", "git", "ssh", "curl"):
            with self.subTest(dependency=name):
                tool = self.tools / name
                hidden = tool.with_suffix(".hidden")
                tool.rename(hidden)
                try:
                    result = self.bootstrap("a" * 64)
                finally:
                    hidden.rename(tool)
                self.assertEqual(result.returncode, 69, result.stderr)
                self.assertIn(f"missing dependency: {name}", result.stderr)
                self.assertFalse(self.download_log.exists())
                self.assertFalse((self.home / ".local").exists())

    def test_bad_checksum_refuses_before_creating_install_paths(self):
        self.archive.write_bytes(b"not the pinned release")
        result = self.bootstrap("a" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release SHA-256 mismatch", result.stderr)
        self.assertFalse((self.home / ".local").exists())

    def make_release(self):
        with tarfile.open(self.archive, "w:gz") as bundle:
            sources = [PACKAGE_ROOT / name for name in (
                "ai-link", "bin/alink", "bin/marshal", "registry.example.json",
            )]
            sources.extend((PACKAGE_ROOT / "fleet_marshal").rglob("*.py"))
            for source in sources:
                bundle.add(source, arcname=source.relative_to(PACKAGE_ROOT).as_posix())
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def test_help_template_verifies_the_installer_before_execution(self):
        checker = shutil.which("shasum") or shutil.which("sha256sum")
        if checker is None:
            self.skipTest("a SHA-256 command is required to exercise the template")
        (self.tools / Path(checker).name).symlink_to(checker)
        help_result = self.invoke("/bin/bash", BOOTSTRAP, "--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        template = "(\n" + help_result.stdout.split("\n(\n", 1)[1].split("\n)\n", 1)[0] + "\n)"
        if Path(checker).name == "sha256sum":
            template = template.replace("shasum -a 256 -c -", "sha256sum -c -")
        marker = self.home / "executed"
        self.env["TEST_EXECUTED"] = str(marker)
        self.archive.write_text('printf "%s\\n" "$@" > "$TEST_EXECUTED"\n')
        for checksum, expected in (
            ("a" * 64, False),
            (hashlib.sha256(self.archive.read_bytes()).hexdigest(), True),
        ):
            with self.subTest(correct_checksum=expected):
                result = self.invoke("/bin/bash", "-c", template.replace("INSTALLER_SHA256", checksum))
                self.assertEqual(result.returncode == 0, expected, result.stderr)
                self.assertEqual(marker.exists(), expected)
        self.assertEqual(
            marker.read_text().splitlines(), ["VERSION", "ARCHIVE_SHA256", "HTTPS_RELEASE_BASE_URL"]
        )

    def test_invalid_archive_with_correct_checksum_does_not_install(self):
        self.archive.write_bytes(b"not a release archive")
        result = self.bootstrap(hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("get-marshal:", result.stderr)
        self.assertNotIn("SHA-256 mismatch", result.stderr)
        self.assertFalse(os.path.lexists(self.home / ".local/bin/marshal"))
        self.assertEqual(list((self.home / ".local/lib/fleet-marshal").iterdir()), [])

    def test_installer_refuses_to_replace_an_existing_command(self):
        command = self.home / ".local/bin/marshal"
        command.parent.mkdir(parents=True)
        command.write_text("existing command")
        result = self.bootstrap(self.make_release())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to replace existing command", result.stderr)
        self.assertEqual(command.read_text(), "existing command")

    def test_retry_refuses_a_modified_release(self):
        checksum = self.make_release()
        first = self.bootstrap(checksum)
        self.assertEqual(first.returncode, 0, first.stderr)
        command = self.home / ".local/bin/marshal"
        installed = command.resolve()
        runtime = installed.parent.parent
        extra = runtime / "fleet_marshal" / "unexpected.py"
        extra.write_text("# extra Python module\n")
        result = self.bootstrap(checksum)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected entry", result.stderr)
        self.assertIn(str(extra), result.stderr)
        self.assertTrue(extra.exists())
        extra.unlink()

        unexpected_dir = runtime / "unexpected-directory"
        unexpected_dir.mkdir()
        result = self.bootstrap(checksum)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(unexpected_dir), result.stderr)
        unexpected_dir.rmdir()

        installed.write_text("# changed command\n")
        result = self.bootstrap(checksum)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("installed release differs", result.stderr)
        self.assertEqual(command.resolve(), installed)
        self.assertEqual(installed.read_text(), "# changed command\n")

    def test_pinned_release_installs_and_prints_a_working_next_step(self):
        checksum = self.make_release()
        self.env.pop("PYTHONDONTWRITEBYTECODE")
        result = self.bootstrap(checksum)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(self.download_log.read_text())[-1],
            "https://example.test/releases/download/v1.2.3/fleet-marshal-v1.2.3.tar.gz",
        )
        command = self.home / ".local/bin/marshal"
        installed = command.resolve()
        runtime = installed.parent.parent
        self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
        receipt = json.loads((runtime / "install-receipt.json").read_text())
        self.assertEqual(receipt["archive_sha256"], checksum)
        self.assertEqual(receipt["files"]["fleet_marshal/cli.py"],
                         hashlib.sha256((runtime / "fleet_marshal/cli.py").read_bytes()).hexdigest())
        self.assertFalse((runtime / "ai_link").exists())
        self.assertEqual(receipt["files"]["bin/marshal"], hashlib.sha256(MARSHAL.read_bytes()).hexdigest())

        self.env["PATH"] = f"{self.tools}:{command.parent}:/usr/bin:/bin"
        for line in result.stdout.splitlines():
            if line.startswith(("  cp -n ", "  marshal node add ")):
                step = self.invoke("/bin/bash", "-c", line)
                self.assertEqual(step.returncode, 0, step.stderr)
        inventory = json.loads((self.home / "inventory.json").read_text())
        self.assertIn("codex", inventory["nodes"]["local"]["agents"])
        retry = self.bootstrap(checksum)
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(command.resolve(), installed)
        self.assertEqual(json.loads((runtime / "install-receipt.json").read_text()), receipt)


if __name__ == "__main__":
    unittest.main()
