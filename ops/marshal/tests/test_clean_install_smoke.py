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
    "fixture_coordinator", "fixture_node", "prepare_admin", "trust_node",
    "install_coordinator", "add_node", "install_owner", "check_lanes", "submit_ask",
    "check_status", "approve_ask", "follow_ask", "get_result", "snapshot_nodes",
    "repeat_add_node",
)
SECOND_NODE = ("--node2", "worker-two")
SECOND_STEPS = (
    "prepare_node2", "fixture_node2", "trust_node2", "add_node2", "check_both_lanes",
    "exercise_node", "exercise_node2", "list_both_nodes",
)

ENGINE = r"""
import ast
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
    container, path = path.split(":", 1)
    return root / container / path.lstrip("/")


if args[0] == "cp":
    src, dst = args[1:]
    assert dst == "control:/opt/fleet-marshal", args
    target = cp_path(dst)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, target)
    sys.exit(0)

assert args[:4] == ["exec", "--user", "0", "-i"], args
container = args[4]
argv = args[args.index("GIT_ALLOW_PROTOCOL=file") + 1:]
packet_sha = "a" * 64
demo_commit = "b" * 40
admin = "marshal-smoke-admin"
node2_admin = "marshal-smoke-vps-admin"
admin_home = "/home/" + admin
admin_key = "ssh-ed25519 admin-key smoke-admin"
state_path = root / "state.json"
state = json.loads(state_path.read_text()) if state_path.exists() else {
    "coordinator": False, "owner": False, "nodes": [], "pinned": [],
    "installed_fake": {}, "tasks": {}, "repeated": False,
}

if argv[:2] == ["bash", "-seu"]:
    script = sys.stdin.read()
    if "apt-get update" in script:
        port = "2222" if container == "worker-two" else "22"
        assert argv[-1] == port
        assert r"printf 'Port %s\n'" in script
        assert script.index("90-marshal-smoke.conf") < script.index("restart ssh.service")
        if container == os.environ.get("SMOKE_FAIL_CONTAINER"):
            sys.exit("fixture container boot failed")
    elif 'commit="$(git' in script:
        checkout = cp_path(container + ":" + argv[-2])
        assert subprocess.check_output(
            ["git", "-C", checkout, "rev-parse", "HEAD"], text=True
        ).strip() == argv[-1]
        assert not subprocess.check_output(["git", "-C", checkout, "status", "--porcelain"])
        package = checkout / "ops" / "marshal"
        assert (package / "README.md").read_text() == "public release\n"
        assert not (package / "private").exists()
        assert not (checkout / ".git/objects/info/alternates").exists()
        for relative, blob in json.loads(os.environ["SMOKE_EXCLUDED_BLOBS"]).items():
            assert not (package / relative).exists(), relative
            assert subprocess.run(["git", "-C", checkout, "cat-file", "-e", blob]).returncode, relative
    elif "git config --system" in script:
        assert "insteadOf" in script
        print(demo_commit)
    elif argv[-1] == admin:
        assert container == "control" and "ssh-keygen" in script
    elif argv[-1] == admin_key:
        assert argv[-2] == {"worker": admin, "worker-two": node2_admin}[container]
        assert "authorized_keys" in script
    else:
        raise AssertionError(script)
elif argv[0] == "cat":
    if container == "control":
        assert argv[1:] == [admin_home + "/.ssh/id_ed25519.pub"]
        print(admin_key)
    else:
        assert argv[1:] == ["/etc/ssh/ssh_host_ed25519_key.pub"]
        print(f"ssh-ed25519 key-{container} fixture")
elif argv[0] == "runuser":
    assert container == "control" and argv[:4] == ["runuser", "-u", admin, "--"]
    if argv[4:] == ["test", "-d", admin_home + "/demo"]:
        raise SystemExit(1)
    if argv[4:6] == ["git", "clone"]:
        assert argv[6:] == ["-q", "https://github.com/example/demo.git", admin_home + "/demo"], argv
        raise SystemExit
    assert argv[-1] == admin_home + "/.ssh/known_hosts"
    address, kind, blob = sys.stdin.read().split()
    host = {"worker": "worker", "[worker-two]:2222": "worker-two"}[address]
    assert (kind, blob) == ("ssh-ed25519", f"key-{host}")
    state["pinned"].append(address)
elif argv[0] == "install":
    assert container in ("worker", "worker-two") and argv[-1] == "/usr/local/bin/codex"
    fake = sys.stdin.read()
    subprocess.run([sys.executable, "-B", "-c", fake, "login", "status"], check=True)
    reply = fake.splitlines()[1].removeprefix("REPLY = ")
    state["installed_fake"][container] = ast.literal_eval(reply)
elif argv[0] == "/opt/fleet-marshal/ops/marshal/bin/marshal":
    assert container == "control" and argv[1] == "install"
    if argv[2] == "coordinator":
        assert argv[3:] == [
            "--repo", "demo=https://github.com/example/demo.git@" + demo_commit, "--yes",
        ]
        assert not state["nodes"] and not state["coordinator"]
        state["coordinator"] = True
    else:
        assert argv[2:] == ["owner", "--yes"] and state["nodes"] == ["worker"]
        state["owner"] = True
elif argv[0] == "sudo":
    assert container == "control" and argv[:3] == ["sudo", "-n", "-H"]
    if argv[4] == admin:
        at = argv.index("/usr/local/bin/marshal")
        node = argv[at + 3]
        options = ["--port", "2222", "--login", node2_admin, "--allow-source-history",
                   "--source-checkout", admin_home + "/demo"] if node == "worker-two" else ["--github-fallback"]
        address = "[worker-two]:2222" if node == "worker-two" else node
        assert argv[at + 1:] == ["node", "add", node, "--host", node, *options, "--yes"]
        assert state["coordinator"] and address in state["pinned"] and node in state["installed_fake"]
        if node in state["nodes"]:
            assert state["owner"] and any(job["got"] for job in state["tasks"].values())
            state["repeated"] = True
            print(f"{node} is already connected.")
        else:
            assert node == "worker" or state["repeated"]
            state["nodes"].append(node)
            print(f"{node} connected as {node}-codex.")
    else:
        assert argv[4] == "marshal-operator" and state["owner"]
        at = argv.index("/home/marshal-operator/.local/bin/marshal")
        verb, *rest = argv[at + 1:]
        if verb == "lanes":
            assert rest == ["--json"]
            print(json.dumps([{"lane": f"{node}-codex"} for node in state["nodes"]]))
        elif verb == "node":
            assert rest == ["list", "--json"]
            drift = os.environ.get("SMOKE_REPEAT_DRIFT") if state["repeated"] else None
            generation = len(state["nodes"]) + 1 + (drift == "generation")
            nodes = [
                {"host": node, "lane": f"{node}-codex",
                 "node_id": f"node-{node}" + ("-new" if drift == "node_id" else ""),
                 "instance_id": f"instance-{node}" + ("-new" if drift == "instance_id" else "")}
                for node in state["nodes"]
            ]
            print(json.dumps({"inventory_generation": f"gen-{generation}", "nodes": nodes}))
        elif verb == "submit":
            assert rest[rest.index("--base-sha") + 1] == demo_commit
            target = rest[rest.index("--target-host") + 1]
            assert target in state["nodes"] and rest[rest.index("--lane") + 1] == f"{target}-codex"
            task = f"task-00000000-0000-4000-8000-{len(state['tasks']) + 1:012d}"
            state["tasks"][task] = {"target": target, "stage": "submitted", "got": False}
            print(json.dumps({"task_id": task, "packet_sha256": packet_sha}))
        else:
            task = rest[0]
            job = state["tasks"][task]
            if verb == "status":
                assert rest == [task, "--json"] and job["stage"] == "submitted"
                job["stage"] = "checked"
                print(json.dumps({"status": "awaiting_approval", "packet_sha256": packet_sha}))
            elif verb == "approve":
                assert rest == [task, "--sha", packet_sha] and job["stage"] == "checked"
                job["stage"] = "approved"
            elif verb == "follow":
                assert rest == [task, "--timeout", "60", "--json"] and job["stage"] == "approved"
                job["stage"] = "followed"
            else:
                assert verb == "get" and rest == [task, "--json"] and job["stage"] == "followed"
                job["got"] = True
                target = job["target"]
                if target == os.environ.get("SMOKE_WRONG_REPLY"):
                    target = "worker"
                print(json.dumps({"exit_code": 0, "final": state["installed_fake"][target]}))
else:
    raise AssertionError(argv)

state_path.write_text(json.dumps(state))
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
        for option in ("PUBLIC_TREE", "--coordinator", "--node", "--node2", "--engine", "--dry-run",
                       "--log-dir", "systemd"):
            self.assertIn(option, help_text)

    def test_dry_run_lists_commands_without_accessing_engine_or_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            trap_engine = root / "podman"
            trap_engine.write_text("#!/bin/sh\nexit 99\n")
            trap_engine.chmod(0o755)
            env = {**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"]}
            for options, suffix, expected in (
                ((), "", STEPS),
                (SECOND_NODE, " | node2 worker-two", STEPS + SECOND_STEPS),
                ((*SECOND_NODE, "--claude"), " | node2 worker-two", STEPS + SECOND_STEPS +
                 ("fixture_claude", "add_claude", "exercise_claude", "codex_after_claude", "share_claude")),
            ):
                with self.subTest(options=options):
                    result = self.run_script(
                        *CONTAINERS, *options, "--engine", "podman", "--dry-run",
                        "--log-dir", str(root / "logs"), str(root / "absent tree"), env=env,
                    )
                    header, *steps = result.stdout.splitlines()
                    self.assertEqual(header, "Engine podman | coordinator control | node worker" + suffix)
                    self.assertEqual([row.split(" | ")[0] for row in steps], list(expected))
                    self.assertIn("marshal node add worker --host worker --github-fallback --yes", result.stdout)
                    if options:
                        self.assertIn("pin [worker-two]:2222", result.stdout)
                        self.assertIn("marshal node add worker-two --host worker-two --port 2222 "
                                      "--login marshal-smoke-vps-admin --allow-source-history --yes", result.stdout)
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(list(root.iterdir()), [trap_engine])

    def test_rejects_incomplete_or_ambiguous_topology(self):
        for args, fragment in (
            (("--coordinator", "control", "."), "--node"),
            (("--coordinator", "control", "--node", "control", "."), "separate containers"),
            ((*CONTAINERS, "--node2", "worker", "."), "separate containers"),
            ((*CONTAINERS, "--node2", "control", "."), "separate containers"),
            ((*CONTAINERS, "--node2", "Bad.Name", "."), "valid Marshal node name with --node2"),
            ((*CONTAINERS, "--node2"), "--node2 requires a value"),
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
        package = release / "ops" / "marshal"
        private = package / "private"
        private.mkdir(parents=True)
        (package / "README.md").write_text("public release\n")
        excluded = {
            name: package / name for name in (
                "private/fixture", "export-ailink", "export-marshal", "export-marshal.paths",
                "SPEC-MARSHAL-RENAME-STAGE2.md", "SPEC-MARSHAL-SURFACES.md",
            )
        }
        for name, path in excluded.items():
            path.write_text(name)
        subprocess.run(["git", "init", "-q", "--template=", release], check=True)
        git = ["git", "-C", release]
        subprocess.run([*git, "add", "."], check=True)
        subprocess.run(
            [*git, "-c", "user.name=Smoke", "-c", "user.email=smoke@example.invalid",
             "commit", "-qm", "release"], check=True,
        )
        # The driver stages the selected commit, even if its source is dirty.
        (package / "README.md").write_text("dirty working file\n")
        blobs = {name: subprocess.check_output([*git, "hash-object", path], text=True).strip()
                 for name, path in excluded.items()}
        engine = root / "podman"
        mock = root / "mock_engine.py"
        mock.write_text(ENGINE)
        engine.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(mock))} \"$@\"\n")
        engine.chmod(0o755)
        env = {
            **os.environ,
            "PATH": str(root) + os.pathsep + os.environ["PATH"],
            "SMOKE_MOCK_ROOT": str(root),
            "SMOKE_EXCLUDED_BLOBS": json.dumps(blobs),
        }
        return release, env

    @unittest.skipUnless(shutil.which("git"), "git is unavailable")
    def test_enrolls_and_exercises_one_or_two_nodes(self):
        for options, steps, targets in (
            ((), STEPS, ["worker"]),
            (SECOND_NODE, STEPS + SECOND_STEPS, ["worker", "worker", "worker-two"]),
        ):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                release, env = self.fixture(root)
                result = self.run_script(
                    *CONTAINERS, *options, "--engine", "podman", "--log-dir", str(root / "logs"),
                    str(release), env=env, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.splitlines()[0], "STEP | OK/FAIL | reason")
                self.assertEqual(
                    [row.split(" | ")[:2] for row in result.stdout.splitlines()[1:]],
                    [[step, "OK"] for step in steps],
                )
                calls = [json.loads(row) for row in (root / "calls.jsonl").read_text().splitlines()]
                self.assertEqual([call[2] for call in calls if call[0] == "cp"],
                                 ["control:/opt/fleet-marshal"])
                state = json.loads((root / "state.json").read_text())
                self.assertTrue(state["repeated"])
                self.assertEqual([job["target"] for job in state["tasks"].values()], targets)
                self.assertTrue(all(job["got"] for job in state["tasks"].values()))
                self.assertEqual(len(set(state["installed_fake"].values())), len(state["nodes"]))
                run, = (root / "logs").iterdir()
                self.assertEqual(run.stat().st_mode & 0o777, 0o700)
                self.assertEqual({log.stem for log in run.iterdir()}, set(steps))
                self.assertTrue(all(log.stat().st_mode & 0o777 == 0o600 for log in run.iterdir()))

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
            self.assertIn("fixture_node | SKIP | requires prepare_node (FAIL)", result.stdout)
            self.assertIn("install_coordinator | OK", result.stdout)
            self.assertIn("get_result | SKIP", result.stdout)
            log, = (root / "logs").glob("*/fixture_node.log")
            self.assertEqual(log.read_text(), "requires prepare_node (FAIL)\n")

    def test_rejects_a_log_directory_writable_by_others(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release, env = self.fixture(root)
            logs = root / "logs"
            logs.mkdir()
            logs.chmod(0o777)
            result = self.run_script(
                *CONTAINERS, "--engine", "podman", "--log-dir", str(logs), str(release),
                env=env, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--log-dir must be owned by this user and not writable by others", result.stderr)
            self.assertFalse((root / "calls.jsonl").exists())
            self.assertEqual(list(logs.iterdir()), [])

    def test_repeat_detects_inventory_or_identity_drift(self):
        for field in ("generation", "node_id", "instance_id"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                release, env = self.fixture(root)
                result = self.run_script(
                    *CONTAINERS, "--engine", "podman", "--log-dir", str(root / "logs"), str(release),
                    env={**env, "SMOKE_REPEAT_DRIFT": field}, check=False,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("repeat_add_node | FAIL", result.stdout)
                self.assertIn("changed the inventory generation or node IDs", result.stdout)

    def test_two_node_smoke_detects_a_wrong_reply(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release, env = self.fixture(root)
            result = self.run_script(
                *CONTAINERS, *SECOND_NODE, "--engine", "podman", "--log-dir", str(root / "logs"),
                str(release), env={**env, "SMOKE_WRONG_REPLY": "worker-two"}, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exercise_node | OK", result.stdout)
            self.assertIn("exercise_node2 | FAIL", result.stdout)
            self.assertIn("list_both_nodes | SKIP | requires exercise_node2 (FAIL)", result.stdout)

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck is unavailable")
    def test_shellcheck(self):
        subprocess.run(["shellcheck", str(SCRIPT)], check=True)


if __name__ == "__main__":
    unittest.main()
