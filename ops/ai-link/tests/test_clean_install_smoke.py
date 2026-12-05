"""Exercise the host-side smoke driver without privileges or containers."""

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "install" / "clean-install-smoke.sh"
CONTAINERS = ("--coordinator", "control", "--node", "worker")
STEPS = (
    "prepare_coordinator", "prepare_node", "stage_release", "copy_coordinator",
    "copy_node", "fixture_coordinator", "fixture_node", "install_coordinator",
    "transfer_enrollment", "install_node", "transfer_receipt", "activate_node",
    "install_owner", "submit_ask", "check_status", "approve_ask", "follow_ask",
    "get_result",
)

ENGINE = r"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

root = Path(os.environ["SMOKE_MOCK_ROOT"])
args = sys.argv[1:]
with (root / "calls.jsonl").open("a") as log:
    print(json.dumps(args), file=log)


def cp_path(path):
    if ":" not in path:
        return Path(path)
    container, path = path.split(":", 1)
    return root / container / path.lstrip("/")


if args[0] == "cp":
    src, dst = map(cp_path, args[1:])
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst)
    else:
        shutil.copyfile(src, dst)
    sys.exit(0)

assert args[:4] == ["exec", "--user", "0", "-i"], args
container = args[4]
argv = args[args.index("GIT_ALLOW_PROTOCOL=file") + 1:]
task = "task-00000000-0000-4000-8000-000000000001"
packet_sha = "a" * 64
demo_commit = "b" * 40

if argv[:2] == ["bash", "-seu"]:
    script = sys.stdin.read()
    if "apt-get update" in script:
        if container == os.environ.get("SMOKE_FAIL_CONTAINER"):
            sys.exit("fixture container boot failed")
    elif 'commit="$(git' in script:
        checkout = cp_path(container + ":" + argv[-2])
        assert subprocess.check_output(
            ["git", "-C", checkout, "rev-parse", "HEAD"], text=True
        ).strip() == argv[-1]
        assert not subprocess.check_output(["git", "-C", checkout, "status", "--porcelain"])
        package = checkout / "ops" / "ai-link"
        assert (package / "README.md").read_text() == "public release\n"
        assert not (package / "private").exists()
        assert not (checkout / ".git/objects/info/alternates").exists()
        excluded = os.environ["SMOKE_EXCLUDED_BLOB"]
        assert subprocess.run(["git", "-C", checkout, "cat-file", "-e", excluded]).returncode
    elif "git config --system" in script:
        assert "insteadOf" in script
        print(demo_commit)
    else:
        raise AssertionError(script)
elif argv[0] == "install":
    assert container == "worker" and "/usr/local/bin/codex" in argv
    assert "--output-last-message" in sys.stdin.read()
elif argv[0] == "sha256sum":
    path = cp_path(container + ":" + argv[-1])
    print(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + argv[-1])
elif argv[0] == "/opt/fleet-marshal/ops/ai-link/bin/marshal":
    assert argv[1] == "install" and argv[-1] == "--yes"
    role = argv[2]
    state = cp_path(container + ":/var/lib/marshal-install")
    state.mkdir(parents=True, exist_ok=True)
    if role == "coordinator" and "--node-host" in argv:
        assert container == "control" and argv[argv.index("--node-host") + 1] == "worker"
        (state / "node-enrollment.tar").write_bytes(b"enrollment")
    elif role in ("node", "coordinator"):
        option = "--enrollment" if role == "node" else "--node-receipt"
        transfer = cp_path(container + ":" + argv[argv.index(option) + 1]).read_bytes()
        digest = argv[argv.index(option + "-sha256") + 1]
        assert hashlib.sha256(transfer).hexdigest() == digest
        if role == "node":
            assert container == "worker" and transfer == b"enrollment"
            (state / "node-receipt.json").write_bytes(b"receipt")
        else:
            assert container == "control" and transfer == b"receipt"
    else:
        assert role == "owner" and container == "control"
elif argv[0] == "sudo":
    assert container == "control"
    at = argv.index("/home/marshal-operator/.local/bin/marshal")
    verb, *rest = argv[at + 1:]
    if verb == "submit":
        assert rest[rest.index("--base-sha") + 1] == demo_commit
        print(json.dumps({"task_id": task, "packet_sha256": packet_sha}))
    elif verb == "status":
        assert rest == [task, "--json"]
        print(json.dumps({"status": "awaiting_approval", "packet_sha256": packet_sha}))
    elif verb == "approve":
        assert rest == [task, "--sha", packet_sha]
    elif verb == "follow":
        assert rest == [task, "--timeout", "60", "--json"]
    elif verb == "get":
        assert rest == [task, "--json"]
        print(json.dumps({"exit_code": 0, "final": "Linux Codex is connected."}))
    else:
        assert verb in ("doctor", "lanes") and not rest
else:
    raise AssertionError(argv)
"""


class CleanInstallSmokeTests(unittest.TestCase):
    def run_script(self, *args, check=True, env=None):
        return subprocess.run(
            ["bash", str(SCRIPT), *args], capture_output=True, text=True,
            check=check, env=env,
        )

    def test_bash_syntax(self):
        subprocess.run(["bash", "-n", str(SCRIPT)], check=True)

    def test_help(self):
        help_text = self.run_script("--help").stdout
        for option in ("PUBLIC_TREE", "--coordinator", "--node", "--engine", "--dry-run",
                       "--log-dir", "systemd"):
            self.assertIn(option, help_text)

    def test_dry_run_lists_commands_without_accessing_engine_or_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            trap_engine = root / "podman"
            trap_engine.write_text("#!/bin/sh\nexit 99\n")
            trap_engine.chmod(0o755)
            env = {**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"]}
            result = self.run_script(
                *CONTAINERS, "--engine", "podman", "--dry-run",
                "--log-dir", str(root / "logs"), str(root / "absent tree"), env=env,
            )
            header, *steps = result.stdout.splitlines()
            self.assertEqual(header, "Engine podman | coordinator control | node worker")
            self.assertEqual([row.split(" | ")[0] for row in steps], list(STEPS))
            self.assertIn("marshal install coordinator --node-receipt", result.stdout)
            self.assertEqual(result.stderr, "")
            self.assertEqual(list(root.iterdir()), [trap_engine])

    def test_rejects_incomplete_or_ambiguous_topology(self):
        for args, fragment in (
            (("--coordinator", "control", "."), "--node"),
            (("--coordinator", "control", "--node", "control", "."), "separate containers"),
            ((*CONTAINERS, "--engine", "other", "."), "docker or podman"),
            (CONTAINERS, "PUBLIC_TREE is required"),
        ):
            with self.subTest(args=args):
                result = self.run_script("--dry-run", *args, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(fragment, result.stderr)

    @staticmethod
    def fixture(root):
        release = root / "public checkout"
        package = release / "ops" / "ai-link"
        private = package / "private"
        private.mkdir(parents=True)
        (package / "README.md").write_text("public release\n")
        excluded = private / "fixture"
        excluded.write_text("excluded fixture\n")
        subprocess.run(["git", "init", "-q", "--template=", release], check=True)
        git = ["git", "-C", release]
        subprocess.run([*git, "add", "."], check=True)
        subprocess.run(
            [*git, "-c", "user.name=Smoke", "-c", "user.email=smoke@example.invalid",
             "commit", "-qm", "release"], check=True,
        )
        # The driver stages the selected commit, even if its source is dirty.
        (package / "README.md").write_text("dirty working file\n")
        blob = subprocess.check_output([*git, "hash-object", excluded], text=True).strip()
        engine = root / "podman"
        mock = root / "mock_engine.py"
        mock.write_text(ENGINE)
        engine.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(mock))} \"$@\"\n")
        engine.chmod(0o755)
        env = {
            **os.environ,
            "PATH": str(root) + os.pathsep + os.environ["PATH"],
            "SMOKE_MOCK_ROOT": str(root),
            "SMOKE_EXCLUDED_BLOB": blob,
        }
        return release, env

    @unittest.skipUnless(shutil.which("git"), "git is unavailable")
    def test_drives_only_public_install_commands_with_verified_transfers(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release, env = self.fixture(root)
            result = self.run_script(
                *CONTAINERS, "--engine", "podman", "--log-dir", str(root / "logs"), str(release),
                env=env, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.splitlines()[0], "STEP | OK/FAIL | reason")
            self.assertEqual(
                [row.split(" | ")[:2] for row in result.stdout.splitlines()[1:]],
                [[step, "OK"] for step in STEPS],
            )
            calls = [json.loads(row) for row in (root / "calls.jsonl").read_text().splitlines()]
            wrapper = "/opt/fleet-marshal/ops/ai-link/bin/marshal"
            installs = [
                (call[4], call[call.index(wrapper) + 2])
                for call in calls if wrapper in call
            ]
            self.assertEqual(installs, [
                ("control", "coordinator"), ("worker", "node"),
                ("control", "coordinator"), ("control", "owner"),
            ])
            run, = (root / "logs").iterdir()
            self.assertEqual({log.stem for log in run.iterdir()}, set(STEPS))

    @unittest.skipUnless(shutil.which("git"), "git is unavailable")
    def test_failed_node_setup_skips_dependent_steps_and_keeps_logs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release, env = self.fixture(root)
            result = self.run_script(
                *CONTAINERS, "--engine", "podman", "--log-dir", str(root / "logs"), str(release),
                env={**env, "SMOKE_FAIL_CONTAINER": "worker"}, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("prepare_node | FAIL | exit 1 (fixture container boot failed)", result.stdout)
            self.assertIn("copy_node | SKIP | requires prepare_node (FAIL)", result.stdout)
            self.assertIn("install_coordinator | OK", result.stdout)
            self.assertIn("get_result | SKIP", result.stdout)
            log, = (root / "logs").glob("*/copy_node.log")
            self.assertEqual(log.read_text(), "requires prepare_node (FAIL)\n")

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck is unavailable")
    def test_shellcheck(self):
        subprocess.run(["shellcheck", str(SCRIPT)], check=True)


if __name__ == "__main__":
    unittest.main()
