"""The Codex endpoint's start lifecycle, with simulated transport failure.

System marker: ``requires_system_processes = True`` on StartLifecycleCase and its
subclasses. From this directory on macOS, outside the sandbox, run:
PRO_WORKER_HOST_TESTS=1 PYTHONDONTWRITEBYTECODE=1 python3 test_ai_link_codex_task.py

Integration tests run the real `ai-link-codex-task` against a disposable root and
a fake Codex binary. Nothing reaches a network, a live worktree or a real
provider. What is injected is death: the SSH front, each process in the
detachment chain and the provider itself are killed at named points, and the
question asked each time is the same —
*does this attempt end up with a durable outcome, or with a task that says it is
running while nothing is?*

The endpoint fixture uses a disposable signing key and fake Codex binary.
"""

from __future__ import annotations

import json
import ast
import hashlib
import os
import plistlib
import shlex
import shutil
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch
import tempfile
from pathlib import Path

AI_LINK = Path(__file__).resolve().parent.parent / "marshal"
if str(AI_LINK) not in sys.path:
    sys.path.insert(0, str(AI_LINK))

from fleet_marshal.prompts import DELIMITER, TEST_POLICY_PREFIX  # noqa: E402
from fleet_marshal.remote_capability import mint  # noqa: E402
from fleet_marshal.util import hash_object, sha256  # noqa: E402
from tests.test_endpoints import (  # noqa: E402
    ATTEMPT, TASK_ID, _CodexStartFixture, endpoint_token, install_endpoint_verifier,
    private_endpoint_fixture, signing_material,
)

from tests import test_endpoints  # noqa: E402

SOURCE = Path(__file__).with_name("ai-link-codex-task")
NODE = "mac-node"


def install_test_codex_endpoint(root, verifier, projects=None, endpoint_root=None, restore=None):
    endpoint = root / SOURCE.name
    capacity = root / "ai-link-provider-capacity"
    capacity.write_text(
        '#!/bin/sh\n'
        'lease="$(dirname "$0")/test-capacity-lease"\n'
        'case "$1" in\n'
        '  claim) mkdir -p "$lease"; echo "$lease" ;;\n'
        '  inherited) echo "$lease" ;;\n'
        '  release) exit 0 ;;\n'
        '  status) printf \'%s\\n\' \'{"capacity":3,"active":0,"available":3}\' ;;\n'
        '  *) exit 64 ;;\n'
        'esac\n', encoding="ascii",
    )
    capacity.chmod(0o755)
    replacements = {
        "capability_verifier=/usr/local/libexec/ai-link/ai-link-verify-capability": verifier,
        'capacity_helper="$HOME/.local/libexec/ai-link-provider-capacity"': capacity,
        "agent_relay=/usr/local/libexec/ai-link/ai-link-agent-relay": AI_LINK / "bin/ai-link-agent-relay",
        "ai_link_package_root=/usr/local/lib/ai-link": AI_LINK,
        "ai_link_package_owner_uid=0": os.geteuid(),
        "min_disk_mb=10240": 0,
    }
    for anchor, path in (
        ('projects_root="$HOME/projects"', projects),
        ('root="$HOME/.local/share/ai-link-codex"', endpoint_root),
        ('restore_bundle="$HOME/.local/bin/ai-link-restore-bundle"', restore),
    ):
        if path is not None:
            replacements[anchor] = path
    body = SOURCE.read_text()
    for anchor, value in replacements.items():
        if anchor not in body:
            raise AssertionError(f"endpoint fixture anchor is missing: {anchor}")
        body = body.replace(anchor, f"{anchor.split('=', 1)[0]}={shlex.quote(str(value))}", 1)
    endpoint.write_text(private_endpoint_fixture(body, endpoint, host=NODE))
    endpoint.chmod(0o755)
    return endpoint


class HealthTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.bin = self.home / ".local/bin"
        self.bin.mkdir(parents=True)
        self.trace = self.home / "trace"
        self.codex = self.bin / "codex"
        self.git = self.bin / "git"
        self.write_probe(self.codex, "codex fixture")
        self.write_probe(self.git, "git version fixture")
        self.write_probe(self.bin / "codex-code-mode-host", "unused")
        self.capacity = self.home / "capacity"
        self.capacity.write_text('#!/bin/sh\nprintf \'%s\\n\' "$HEALTH_CAPACITY"\n')
        self.capacity.chmod(0o755)
        self.cache = self.home / ".local/libexec/ai-link-worker-cache"
        self.cache.parent.mkdir()
        self.cache.write_text(f'#!/bin/sh\nprintf "cache %s\\n" "$1" >> {shlex.quote(str(self.trace))}\n')
        self.cache.chmod(0o755)
        self.source = Path(__file__).with_name("ai-link-codex-task").read_text()
        self.endpoint = self.home / "ai-link-codex-task"
        source = (
            self.source.replace(
                'capacity_helper="$HOME/.local/libexec/ai-link-provider-capacity"',
                'capacity_helper="$HOME/capacity"', 1
            ).replace(
                "ai_link_package_root=/usr/local/lib/ai-link", f'ai_link_package_root="{AI_LINK}"'
            ).replace(
                "ai_link_package_owner_uid=0", f"ai_link_package_owner_uid={os.geteuid()}"
            ).replace(
                'disk_mb() { df -Pm "$root" | awk \'NR == 2 {print $4}\'; }',
                'disk_mb() { printf "%s\\n" "$HEALTH_DISK"; }', 1
            )
        )
        self.endpoint.write_text(private_endpoint_fixture(source, self.endpoint, host=NODE))
        self.env = dict(os.environ, HOME=str(self.home), SSH_ORIGINAL_COMMAND="",
                        HEALTH_DISK="100", HEALTH_CAPACITY='{"capacity":8,"active":1,"available":7}')

    def write_probe(self, path, output, rc=0):
        path.write_text(
            '#!/bin/sh\n[ "$1" != app-server ] || exit 1\n'
            f"printf '%s\\n' {shlex.quote(path.name)} >> {shlex.quote(str(self.trace))}\n"
            f"printf '%s\\n' {shlex.quote(output)}\nexit {rc}\n"
        )
        path.chmod(0o755)

    def health(self):
        result = subprocess.run(["/bin/bash", str(self.endpoint), "health"], env=self.env,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        order = ("endpoint", "host", "codex_rc", "codex", "code_mode_host", "git",
                 "disk_mb", "capacity", "active", "available", "busy", "endpoint_sha256")
        if "codex_models" in report:
            order += ("features", "codex_models_source", "codex_models")
            self.assertEqual(report["features"]["generic_codex_profiles"], 1)
        expected = {key: report[key] for key in order}
        self.assertEqual(result.stdout, json.dumps(expected, separators=(",", ":")) + "\n")
        return report

    def test_health_keeps_live_fields_and_skips_cache_cleanup_even_on_low_disk(self):
        first = self.health()
        self.assertEqual({**first, "host": "fixture"}, {
            "endpoint": "ai-link-codex-task", "host": "fixture", "codex_rc": 0,
            "codex": "codex fixture", "git": "git version fixture", "code_mode_host": "ok",
            "endpoint_sha256": hashlib.sha256(self.endpoint.read_bytes()).hexdigest(),
            "disk_mb": 100, "capacity": 8, "active": 1, "available": 7, "busy": False,
        })
        self.env.update(HEALTH_DISK="20000",
                        HEALTH_CAPACITY='{"capacity":8,"active":2,"available":6,"queued":1}')
        self.assertEqual(self.health(), {**first, "disk_mb": 20000, "active": 2,
                                         "available": 6, "busy": True})
        self.assertEqual(self.trace.read_text().splitlines(), ["codex", "git"])

    def test_health_only_advertises_catalog_ids(self):
        cache = self.home / ".codex/models_cache.json"
        cache.parent.mkdir()
        cache.write_text(json.dumps({"models": [
            {"slug": "gpt-9.2-orbit", "other": "omitted"}, {"slug": "gpt-9.2-orbit"},
            {"slug": "gpt-7-sol"}, {"slug": "bad id"}, None,
        ]}))
        report = self.health()
        self.assertEqual(report["codex_models"], ["gpt-7-sol", "gpt-9.2-orbit"])
        self.assertEqual(report["codex_models_source"], "models_cache.json")
        cache.write_text("malformed")
        self.assertNotIn("codex_models", self.health())

    def test_health_uses_complete_live_catalog_before_shared_cache(self):
        cache = self.home / ".codex/models_cache.json"
        cache.parent.mkdir()
        cache.write_text(json.dumps({"models": [{"slug": "gpt-6-sol"}]}))
        self.codex.write_text("""#!/usr/bin/python3
import json, sys
if "--version" in sys.argv:
    print("codex fixture")
    raise SystemExit
assert sys.argv[1:] == ["app-server"]
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    result = {}
    if request["method"] == "model/list":
        if request["params"]["cursor"] is None:
            result = {"data": [{"model": "gpt-7-sol", "extra": "private"}], "nextCursor": "more"}
        else:
            result = {"data": [{"model": "gpt-7-astra-pro"}, {"model": "bad id"}]}
    print(json.dumps({"id": request["id"], "result": result}), flush=True)
""")
        report = self.health()
        self.assertEqual(report["codex_models_source"], "model/list")
        self.assertEqual(report["codex_models"], ["gpt-7-astra-pro", "gpt-7-sol"])

    def test_named_linux_health_negotiates_node_profiles_only_for_claude(self):
        start = self.source.index("inspect_endpoint() {")
        helper = self.source[start:self.source.index("\nPY\n}", start) + 5]
        env = {**self.env, "endpoint_platform": "linux", "private_endpoint_profile": "false",
               "ai_link_package_owner_uid": str(os.getuid()), "AI_LINK_PACKAGE_ROOT": str(AI_LINK),
               "AI_LINK_PACKAGE_NAME": "fleet_marshal"}
        for provider in ("codex", "claude"):
            with self.subTest(provider=provider):
                report = subprocess.check_output(
                    ["/bin/bash", "-ec", helper + '\ninspect_endpoint "$@"', "health",
                     self.home / "cache.json", self.codex, "linux", self.capacity, "fixture-ssh", "fixture", "100"],
                    env={**env, "AI_LINK_NODE_PROVIDER": provider})
                self.assertEqual(json.loads(report).get("features"),
                                 {"node_execution_profile": 1, "claude_model_selection": 1,
                                  "node_write_scope_enforcement": 1}
                                 if provider == "claude" else None)

    def test_linux_health_and_admission_use_the_same_memory_floor(self):
        start = self.source.index("require_available_memory() {")
        admission = self.source[start:self.source.index("\n}", start) + 2]
        start = self.source.index("health_report() {")
        health = self.source[start:self.source.index("\nPY\n}", start) + 5]
        meminfo = self.home / "meminfo"
        script = """
die() { echo "$1" >&2; exit "$2"; }
declared_memory_floor() { printf '%s\n' "$DECLARED"; }
read_codex_catalog() { return 0; }
awk() { command awk "$1" "$2" "$3" "$MEMINFO"; }
""" + admission + "\n" + health + '\nrequire_available_memory\nhealth_report fixture 5000'
        env = {**self.env, "endpoint_platform": "linux", "private_endpoint_profile": "false",
               "ai_link_package_owner_uid": str(os.getuid()), "AI_LINK_PACKAGE_ROOT": str(AI_LINK),
               "AI_LINK_PACKAGE_NAME": "fleet_marshal", "AI_LINK_NODE_PROVIDER": "codex",
               "endpoint_id": "fixture-ssh", "root": str(self.home), "codex": str(self.codex),
               "capacity_helper": str(self.capacity), "min_free_mb": "1024", "MEMINFO": str(meminfo)}
        for available, declared, effective in ((1024 * 1024, "", 1024), (883 * 1024, "", None),
                                                (256 * 1024, "256", 256), (256 * 1024 - 1, "256", None)):
            with self.subTest(available=available, declared=declared):
                meminfo.write_text(f"MemAvailable: {available} kB\nSwapFree: 2097152 kB\n")
                result = subprocess.run(["/bin/bash", "-ec", script], env={**env, "DECLARED": declared},
                                        capture_output=True, text=True)
                if effective is None:
                    self.assertEqual(result.returncode, 69, result.stderr)
                    self.assertIn("worker low on memory", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["min_mem_available_mib"], effective)

    def test_mtime_and_inode_invalidate_only_the_changed_binary(self):
        self.health()
        old = self.git.stat()
        self.write_probe(self.git, "git version updated")
        os.utime(self.git, ns=(old.st_atime_ns, old.st_mtime_ns + 1_000_000_000))
        self.assertEqual(self.health()["git"], "git version updated")
        old = self.codex.stat()
        replacement = self.bin / "replacement"
        self.write_probe(replacement, "codex replaced")
        os.utime(replacement, ns=(old.st_atime_ns, old.st_mtime_ns))
        replacement.replace(self.codex)
        self.assertEqual(self.health()["codex"], "codex replaced")
        self.health()
        self.assertEqual(self.trace.read_text().splitlines(), ["codex", "git", "git", "replacement"])

    def test_failed_probe_is_retried(self):
        self.write_probe(self.codex, "codex unavailable", rc=42)
        for _ in range(2):
            report = self.health()
            self.assertEqual((report["codex_rc"], report["codex"]), (42, "codex unavailable"))
        self.assertEqual(self.trace.read_text().splitlines(), ["codex", "git", "codex"])

    def test_dot_forced_command_binds_verb_and_payload_before_using_login(self):
        self.write_probe(self.codex, "codex-cli 1.2.3")
        key, allowed = signing_material(self.home, NODE)
        install_endpoint_verifier(self.home, allowed)
        verifier = self.bin / "ai-link-verify-capability"
        endpoint = install_test_codex_endpoint(self.home, verifier)
        payload = json.dumps({
            "text": (f"[Маршал · одобрено владельцем · demo-slug · a123b456 · {TASK_ID}]\n"
                     f"message\n[конец сообщения от Маршала · {TASK_ID}]"),
            "reply_to": None,
        }).encode()
        operands = ("demo", TASK_ID, str(ATTEMPT), sha256(payload))
        token = endpoint_token(key, "codex", NODE, "dot-send", operands, payload)

        def call(verb, signed_token, body=b""):
            forced = " ".join((verb, signed_token, *operands))
            return subprocess.run(
                ["/bin/bash", str(endpoint)], input=body,
                env={**self.env, "SSH_ORIGINAL_COMMAND": forced},
                capture_output=True, timeout=10,
            )

        refused = call("dot-poll", token)
        self.assertEqual(refused.returncode, 65)
        self.assertIn(b"remote capability refused", refused.stderr)
        changed = call("dot-send", token, b"changed")
        self.assertEqual(json.loads(changed.stdout)["state"], "error")
        poll_token = endpoint_token(key, "codex", NODE, "dot-poll", operands, b"")
        self.assertEqual(json.loads(call("dot-poll", poll_token).stdout), {"version": 2, "state": "unsent"})
        self.assertFalse(self.trace.exists())
        result = call("dot-send", token, payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "version": 2, "state": "error", "error": "вход ChatGPT на Pro отсутствует",
        })
        self.assertEqual(self.trace.read_text().splitlines(), ["codex"])

    def test_low_disk_admission_schedules_cleanup_and_still_refuses(self):
        resources = self.source.split("schedule_low_disk_cleanup() {", 1)[1].split("\nhealth_report()", 1)[0]
        script = ('endpoint_platform=darwin; endpoint_host=mac-node; min_disk_mb=10240\n'
                  'root="$HOME/endpoint"; capacity_helper="$HOME/capacity"\n'
                  'cache_helper="$HOME/.local/libexec/ai-link-worker-cache"\n'
                  'die() { echo "$1" >&2; exit "$2"; }\n'
                  'disk_mb() { printf "%s\\n" "$HEALTH_DISK"; }\n'
                  'schedule_low_disk_cleanup() {' + resources + '\nrequire_resources')
        low = subprocess.run(["/bin/bash", "-ec", script], env=self.env, capture_output=True, text=True)
        self.assertEqual(low.returncode, 69)
        self.assertIn("worker low on disk", low.stderr)
        enough = subprocess.run(["/bin/bash", "-ec", script],
                                env={**self.env, "HEALTH_DISK": "10240"}, capture_output=True, text=True)
        self.assertEqual(enough.returncode, 0, enough.stderr)
        self.assertEqual(self.trace.read_text().splitlines(), ["cache auto"])

    def test_writable_or_symlinked_installation_profile_fails_closed(self):
        profile = self.endpoint.with_suffix(".json")
        profile.write_text(json.dumps({"host": "worker-node"}))
        profile.chmod(0o666)
        moved = self.home / "other-profile.json"
        for symlink in (False, True):
            if symlink:
                profile.chmod(0o600)
                profile.rename(moved)
                profile.symlink_to(moved)
            result = subprocess.run(["/bin/bash", str(self.endpoint), "health"], env=self.env,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 69, result.stderr)
            self.assertIn("installation profile refused", result.stderr)
        self.assertFalse(self.trace.exists())

    @unittest.skipUnless(os.environ.get("AI_LINK_PRIVATE_CACHE_LAUNCHD_PLIST"), "private launchd fixture unavailable")
    def test_launch_daemon_runs_prune_in_foreground(self):
        path = Path(os.environ["AI_LINK_PRIVATE_CACHE_LAUNCHD_PLIST"])
        with path.open("rb") as stream:
            agent = plistlib.load(stream)
        self.assertEqual(agent["UserName"], os.environ["AI_LINK_PRIVATE_CACHE_EXECUTOR"])
        self.assertTrue(agent["RunAtLoad"])
        self.assertEqual(agent["Label"] + ".plist", path.name)
        self.assertEqual(agent["ProgramArguments"], [os.environ["AI_LINK_PRIVATE_CACHE_COMMAND"], "prune"])
        self.assertEqual(agent["StartInterval"], 3600)


class TerminalPublicationTests(unittest.TestCase):
    def test_readonly_loser_cannot_unlink_pending_cancel_metadata(self):
        source = SOURCE.read_text()
        functions = "".join(source[source.index(begin + "() {"):source.index(end + "() {")]
                            for begin, end in (
                                ("json_field", "sha256_of"),
                                ("publish_readonly_meta", "publish_write_meta"),
                                ("publish_file_once", "bind_identity"),
                                ("claim_terminal", "terminal_owner_alive"),
                                ("write_crash_meta", "observe_attempt"),
                            ))
        # Run the losing writer just before the winner links its fsynced file.
        script = functions + """
set -eu
directory=$1
export AI_LINK_PACKAGE_ROOT=$2 AI_LINK_PACKAGE_NAME=fleet_marshal
ai_link_package_root=$2 ai_link_package_name=fleet_marshal
task=$3 project_name=demo attempt=1 payload_sha=payload acceptance_token=token
started=start finished=end reported_host=fixture rc=0 execution_profile='' model=''
boot_identity() { echo boot; }
process_start_identity() { echo start; }
worktree_for() { echo "$directory/unused"; }
remove_managed_launch_files() { (publish_readonly_meta); }
claim_terminal "$directory" cancel
write_crash_meta "$directory" "$task" demo 1 payload token
"""
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            (directory / "acceptance.json").write_text("{}")
            result = subprocess.run(["/bin/bash", "-c", script, "test", root, str(AI_LINK), TASK_ID],
                                    env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads((directory / "meta.json").read_text())["state"], "crashed")
            self.assertFalse(list(directory.glob(".meta.json.*")))


class SalvageCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        home, storage = root / "home", root / "endpoint"
        key, signers = signing_material(root / "signing", NODE)
        install_endpoint_verifier(home, signers)
        endpoint = install_test_codex_endpoint(root, home / ".local/bin/ai-link-verify-capability",
                                               root / "unregistered-projects", storage)
        # Only the system process census needs a host fixture. Keep the real
        # signed verifier, all five attempt locks and every filesystem check.
        endpoint.write_text(endpoint.read_text()
            .replace('/usr/sbin/sysctl -n kern.bootsessionuuid', 'echo fixture-boot')
            .replace('ps -p "$1" -o lstart=', 'echo fixture-start')
            .replace('"/usr/sbin/lsof"', '"/usr/bin/true"'))
        env = dict(os.environ, HOME=str(home), SSH_ORIGINAL_COMMAND="",
                   GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                   GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")
        payload_sha = "a" * 64
        attempt = storage / "tasks" / TASK_ID / f"attempt-{ATTEMPT}"
        attempt.mkdir(parents=True)
        (attempt / "identity").write_text("demo|" + payload_sha)
        (attempt / "meta.json").write_text('{"state":"crashed","work_preserved":true}')
        (attempt / "needs-finalize.json").write_text("{}")
        tree = storage / "worktrees" / TASK_ID.removeprefix("task-") / attempt.name
        tree.mkdir(parents=True)
        def git(*args):
            return subprocess.check_output(["/usr/bin/git", "-C", str(tree), *args], env=env, text=True).strip()
        git("init", "-q")
        branch = f"ai-link/{TASK_ID[5:]}/{attempt.name}"
        git("checkout", "-qb", branch)
        (tree / "tracked.txt").write_text("before")
        git("add", "tracked.txt")
        git("commit", "-qm", "base")
        tree.with_suffix(".isolated").write_text(json.dumps({
            "task_id": TASK_ID, "attempt": int(ATTEMPT), "payload_sha256": payload_sha,
            "branch": branch, "base_sha": git("rev-parse", "HEAD"),
        }))
        (tree / "tracked.txt").write_text("after")
        (tree / "untracked.txt").write_text("preserved work")

        def cleanup(index=ATTEMPT, **extra):
            operands = ["demo", TASK_ID, index, payload_sha]
            token = mint(dict(schema_version=1, provider="codex", host=NODE, verb="cleanup",
                              task_id=TASK_ID, attempt=int(index), packet_sha256="f" * 64,
                              operands_sha256=hash_object(operands), payload_sha256=sha256(b""),
                              lease_id="lease", lease_owner="runner", **extra), key)
            return subprocess.run([str(endpoint), "cleanup", token, *operands], env=env,
                                  text=True, capture_output=True, timeout=240)

        self.cleanup = cleanup
        self.root, self.attempt, self.tree = root, attempt, tree
        self.env, self.git, self.endpoint = env, git, endpoint

    def second_attempt(self):
        directory = self.attempt.with_name("attempt-2")
        tree = self.tree.with_name("attempt-2")
        directory.mkdir()
        (directory / "identity").write_text((self.attempt / "identity").read_text())
        def git(*args):
            return subprocess.check_output(
                ["/usr/bin/git", "-C", str(tree), *args], env=self.env, text=True).strip()
        tree.mkdir(parents=True)
        git("init", "-q")
        branch = f"ai-link/{TASK_ID[5:]}/attempt-2"
        git("checkout", "-qb", branch)
        git("commit", "--allow-empty", "-qm", "prepared base")
        tree.with_suffix(".isolated").write_text(json.dumps({
            "task_id": TASK_ID, "attempt": 2, "payload_sha256": "a" * 64,
            "branch": branch, "base_sha": git("rev-parse", "HEAD"),
        }))
        return directory, tree

    def test_expired_work_is_removed_without_archive_and_receipt_replays(self):
        (self.attempt / "meta.json").unlink()
        (self.attempt / "recovery.patch").write_text("draft")
        (self.attempt / "result.patch").write_text("draft copy")
        young = self.cleanup()
        self.assertEqual(young.returncode, 69, young.stderr)
        self.assertIn("awaiting finalization", young.stderr)
        (self.attempt / "runner.pid").write_text(str(os.getpid()))
        live = self.cleanup(discard_work={})
        self.assertNotEqual(live.returncode, 0)
        self.assertIn("process is alive", live.stderr)
        (self.attempt / "runner.pid").unlink()
        self.assertTrue(self.tree.is_dir())
        unreadable = self.tree / "unreadable"
        unreadable.mkdir()
        (unreadable / "draft").write_text("hidden draft")
        unreadable.chmod(0)
        self.addCleanup(lambda: unreadable.chmod(0o700) if unreadable.exists() else None)
        finished = self.cleanup(discard_work={})
        self.assertEqual(finished.returncode, 0, finished.stderr)
        receipt = json.loads(finished.stdout)
        self.assertGreater(receipt["discarded_work"][ATTEMPT], len("draftdraft copy"))
        self.assertFalse(self.tree.exists())
        self.assertFalse((self.attempt / "needs-finalize.json").exists())
        self.assertFalse((self.attempt / "recovery.patch").exists())
        self.assertFalse((self.attempt / "result.patch").exists())
        self.assertFalse((self.attempt / "salvage-receipt.json").exists())
        repeat = self.cleanup(discard_work={})
        self.assertEqual(repeat.returncode, 0, repeat.stderr)
        self.assertEqual(json.loads(repeat.stdout)["discarded_work"], receipt["discarded_work"])

    def test_retry_can_clean_new_attempt_without_earlier_discard_authority(self):
        (self.attempt / "meta.json").unlink()
        original = self.cleanup(discard_work={})
        self.assertEqual(original.returncode, 0, original.stderr)
        marker = self.attempt / "discarded-work.json"
        receipt = marker.read_bytes()
        directory, tree = self.second_attempt()
        (directory / "meta.json").write_text('{"state":"done"}')
        finished = self.cleanup(index="2")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertEqual(json.loads(finished.stdout)["attempts_cleaned"], [2])
        self.assertNotIn("discarded_work", json.loads(finished.stdout))
        self.assertEqual(marker.read_bytes(), receipt)
        self.assertFalse(tree.exists())

    def test_marker_alone_does_not_authorize_removing_remaining_work(self):
        marker = self.attempt / "discarded-work.json"
        marker.write_text(json.dumps({"attempt": int(ATTEMPT), "payload_sha256": "a" * 64, "bytes": 100}))
        refused = self.cleanup()
        self.assertEqual(refused.returncode, 69, refused.stderr)
        self.assertTrue(self.tree.is_dir())
        self.assertTrue((self.attempt / "needs-finalize.json").is_file())

    def test_cleanup_can_resume_after_deletion_before_cleaned_marker(self):
        (self.attempt / "meta.json").unlink()
        self.endpoint.write_text(self.endpoint.read_text().replace(
            '    cleaned_tmp="$directory/.cleaned.json.tmp"',
            '    [[ "${STOP_AFTER_DISCARD:-}" != 1 ]] || exit 69\n'
            '    cleaned_tmp="$directory/.cleaned.json.tmp"', 1))
        self.env["STOP_AFTER_DISCARD"] = "1"
        interrupted = self.cleanup(discard_work={})
        self.assertEqual(interrupted.returncode, 69, interrupted.stderr)
        self.assertGreater(json.loads(interrupted.stdout)["discarded_work"][ATTEMPT], 0)
        self.assertFalse(self.tree.exists())
        self.assertFalse((self.attempt / "cleaned.json").exists())
        del self.env["STOP_AFTER_DISCARD"]
        finished = self.cleanup()
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertTrue((self.attempt / "cleaned.json").exists())

    def test_earlier_attempt_refusal_reports_bytes_removed_from_newer_attempt(self):
        for name in ("meta.json", "needs-finalize.json"):
            (self.attempt / name).unlink()
        self.tree.with_suffix(".isolated").unlink()
        directory, tree = self.second_attempt()
        (directory / "needs-finalize.json").write_text("{}")
        (directory / "meta.json").write_text('{"state":"crashed","work_preserved":true}')
        (directory / "terminal-1").mkdir()
        (tree / "draft").write_text("discarded work")
        finished = self.cleanup(index="2", discard_work={"2": [1]})
        self.assertEqual(finished.returncode, 69, finished.stderr)
        self.assertIn("legacy task worktree", finished.stderr)
        self.assertFalse(tree.exists())
        self.assertTrue(self.tree.is_dir())
        self.assertGreater(json.loads(finished.stdout)["discarded_work"]["2"], len("discarded work"))

    def test_discard_removes_undelivered_result_and_reports_bytes(self):
        (self.attempt / "needs-finalize.json").unlink()
        meta = self.attempt / "meta.json"
        snapshot = self.attempt / "terminal-2"
        snapshot.mkdir()
        (snapshot / "result.patch").write_bytes(b"undelivered patch")
        snapshot.chmod(0o500)
        expected = sum(path.lstat().st_size for path in [
            meta, snapshot / "result.patch", *self.tree.rglob("*"),
        ] if not path.is_dir())

        blocked = self.cleanup()
        self.assertEqual(blocked.returncode, 69, blocked.stderr)
        self.assertIn("preserved Codex work", blocked.stderr)
        self.assertTrue(self.tree.is_dir())
        self.assertTrue(meta.is_file())
        self.assertTrue(snapshot.is_dir())

        finished = self.cleanup(discard_work={})
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertEqual(json.loads(finished.stdout)["discarded_work"], {ATTEMPT: expected})
        self.assertFalse(self.tree.exists())
        self.assertFalse(meta.exists())
        self.assertFalse(snapshot.exists())
        self.assertFalse((self.attempt / "salvage-receipt.json").exists())

        repeat = self.cleanup(discard_work={})
        self.assertEqual(repeat.returncode, 0, repeat.stderr)
        self.assertEqual(json.loads(repeat.stdout)["discarded_work"], {ATTEMPT: expected})

    def test_expiry_with_discard_counts_undelivered_result_without_worktree(self):
        (self.attempt / "needs-finalize.json").unlink()
        self.tree.with_suffix(".isolated").unlink()
        shutil.rmtree(self.tree)
        snapshot = self.attempt / "terminal-2"
        snapshot.mkdir()
        (snapshot / "final.txt").write_bytes(b"undelivered final")
        expected = (self.attempt / "meta.json").stat().st_size + len(b"undelivered final")

        blocked = self.cleanup(expire_attempts={})
        self.assertEqual(blocked.returncode, 69, blocked.stderr)
        self.assertIn("unconfirmed result transfer", blocked.stderr)
        self.assertTrue(snapshot.is_dir())

        finished = self.cleanup(expire_attempts={}, discard_work={})
        self.assertEqual(finished.returncode, 0, finished.stderr)
        receipt = json.loads(finished.stdout)
        self.assertTrue(receipt["attempts_expired"])
        self.assertEqual(receipt["discarded_work"], {ATTEMPT: expected})
        self.assertFalse(self.tree.exists())
        self.assertFalse(self.attempt.exists())

    def test_discard_preserves_delivered_result(self):
        snapshot = self.attempt / "terminal-2"
        snapshot.mkdir()
        finished = self.cleanup(discard_work={ATTEMPT: [2]})
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertFalse(self.tree.exists())
        self.assertTrue(snapshot.is_dir())
        self.assertTrue((self.attempt / "meta.json").is_file())

    def test_local_expiry_command_removes_an_existing_archive_and_receipt(self):
        archived = self.cleanup(salvage=True)
        self.assertEqual(archived.returncode, 0, archived.stderr)
        records = json.loads(archived.stdout)["archives"]
        archive = Path(records[0]["archive_path"])
        old = time.time() - 86405
        os.utime(archive, (old, old))
        expired = subprocess.run([str(self.endpoint), "expire-salvage"], env=self.env,
                                 text=True, capture_output=True, timeout=60)
        self.assertEqual(expired.returncode, 0, expired.stderr)
        self.assertFalse(archive.exists())
        self.assertFalse((self.attempt / "salvage-receipt.json").exists())
        self.assertTrue(self.tree.is_dir())
        # A previously recorded archive no longer grants permission to delete.
        blocked = self.cleanup(salvage=records)
        self.assertEqual(blocked.returncode, 69, blocked.stderr)
        self.assertIn("awaiting finalization", blocked.stderr)
        self.assertTrue(self.tree.is_dir())
        finished = self.cleanup(salvage=records, discard_work={ATTEMPT: [1]})
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertFalse(self.tree.exists())
        self.assertFalse(archive.exists())

    def test_signed_archive_then_cleanup_replays_after_lost_reply(self):
        cleanup = self.cleanup
        root, attempt, tree, env, git = self.root, self.attempt, self.tree, self.env, self.git
        refused = cleanup()
        self.assertEqual(refused.returncode, 69, refused.stderr)
        self.assertIn("salvage", refused.stderr)
        (attempt / "recovery.patch").write_bytes(b"preserved result")
        imported_ref = f"refs/ai-link/import/{TASK_ID[5:]}/attempt-{ATTEMPT}"
        imported_base = git("rev-parse", "HEAD")
        (attempt / "import-base.json").write_text(json.dumps({
            "base_sha": imported_base, "quarantine_ref": imported_ref,
        }))
        first = cleanup(salvage=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        records = json.loads(first.stdout)["archives"]
        self.assertEqual(len(records), 1)
        archive = Path(records[0]["archive_path"])
        self.assertEqual(sha256(archive.read_bytes()), records[0]["archive_sha256"])
        self.assertTrue((tree / "untracked.txt").is_file())
        replay = cleanup(salvage=True)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(replay.stdout, first.stdout)
        mismatch = cleanup(salvage=[dict(records[0], archive_sha256="0" * 64)])
        self.assertNotEqual(mismatch.returncode, 0)
        self.assertTrue(tree.exists())
        # Restore the registered checkout between archive and cleanup. Its
        # quarantine ref can be the only durable name for the borrowed base.
        project = root / "unregistered-projects" / "demo"
        project.parent.mkdir(exist_ok=True)
        subprocess.run(["/usr/bin/git", "clone", "-q", str(tree), str(project)], env=env, check=True)
        subprocess.run(["/usr/bin/git", "-C", str(project), "update-ref", imported_ref, imported_base],
                       env=env, check=True)
        for _ in range(2):
            finished = cleanup(salvage=records)
            self.assertEqual(finished.returncode, 0, finished.stderr)
            self.assertEqual(json.loads(finished.stdout)["state"], "cleaned")
            self.assertFalse(tree.exists())
            self.assertTrue(archive.is_file())
        self.assertEqual(subprocess.check_output(
            ["/usr/bin/git", "-C", str(project), "rev-parse", "--verify", imported_ref],
            env=env, text=True).strip(), imported_base)
        # Expiry of this failed attempt still has an unpublished patch.
        self.assertNotEqual(cleanup(expire_attempts={}).returncode, 0)
        self.assertTrue((attempt / "recovery.patch").exists())
        expired = cleanup(salvage=records, expire_attempts={})
        self.assertEqual(expired.returncode, 0, expired.stderr)
        self.assertTrue(json.loads(expired.stdout)["attempts_expired"])
        self.assertFalse(attempt.exists())
        self.assertTrue(archive.exists())


class SignedModelTests(unittest.TestCase):
    def setUp(self):
        from tests.test_astra62 import LiveCatalogEndpoint
        fixture = LiveCatalogEndpoint()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.base = fixture.base
        self.env = fixture.environment
        self.endpoint = fixture.endpoint
        # The attempt lock needs process identity even on sandboxed test hosts.
        self.endpoint.write_text(self.endpoint.read_text()
            .replace('/usr/sbin/sysctl -n kern.bootsessionuuid', 'echo fixture-boot')
            .replace('ps -p "$1" -o lstart=', 'echo fixture-start'))
        self.key, allowed = signing_material(fixture.root / "signing", test_endpoints.CODEX_MAC)
        install_endpoint_verifier(fixture.home, allowed)
        shutil.copyfile(fixture.home / ".local/bin/ai-link-verify-capability", fixture.root / "verify")
        self.catalog = fixture.home / ".codex/models_cache.json"
        self.catalog.parent.mkdir()
        self.live = fixture.home / "live-models.json"
        self.model = "gpt-8.10-astra"
        self.catalog.write_text(json.dumps({"models": [{"slug": self.model}]}))

    def invoke(self, verb, operands, *, replace_model=None):
        payload = b"" if verb == "preflight" else b"fixture"
        token = endpoint_token(self.key, "codex", test_endpoints.CODEX_MAC, verb, operands, payload)
        if replace_model:
            operands = [*operands[:-1], replace_model]
        command = " ".join([verb, token, *operands])
        return subprocess.run([str(self.endpoint)], input=payload, capture_output=True, timeout=30,
                              env={**self.env, "SSH_ORIGINAL_COMMAND": command})

    def test_signed_profile_and_model_are_rechecked_at_start(self):
        for index, (suffix, mode, tail) in enumerate((
            ("apply", "implement", ["--write"]),
            ("investigate", "review", ["--read-only-base", self.base]),
        )):
            with self.subTest(mode=mode):
                self.model = ("gpt-7-astra-pro", "gpt-6.4-astra-mini")[index]
                self.live.write_text(json.dumps([self.model]))
                self.catalog.write_text(json.dumps({"models": [{"slug": "gpt-8.9-astra"}]}))
                task = f"task-{index:08d}-1234-4123-8123-123456789abc"
                profile = f"codex-{suffix}-v1"
                common = ["demo", task, ATTEMPT]
                preflight = [*common, "d" * 64, self.base, mode, "e" * 64, "github.com/example/demo",
                             profile, self.model]
                start = [*common, sha256(b"fixture"), *tail, profile, self.model]
                for verb, operands in (("preflight", preflight), ("start", start)):
                    refused = self.invoke(verb, operands, replace_model="gpt-8.9-astra")
                    self.assertEqual(refused.returncode, 65, refused.stderr)
                    self.assertIn(b"remote capability refused", refused.stderr)
                result = self.invoke("preflight", preflight)
                self.assertEqual(result.returncode, 0, result.stderr)
                receipt = json.loads(result.stdout)
                self.assertTrue(receipt["ok"], receipt)
                self.assertEqual(receipt["features"]["generic_codex_profiles"], 1)
                self.assertEqual(receipt["codex_models"], [self.model])
                self.assertEqual(receipt["codex_models_source"], "model/list")
                self.assertEqual(receipt["model"], self.model)
                self.assertEqual(receipt["features"][f"astra_{suffix}"], 1)
                self.live.write_text(json.dumps(["gpt-8.9-astra"]))
                self.catalog.write_text(json.dumps({"models": [{"slug": self.model}]}))
                refused = self.invoke("start", start)
                self.assertEqual(refused.returncode, 69, refused.stderr)
                self.assertIn(self.model.encode(), refused.stderr)
                self.assertIn(b"absent from the local Codex catalog", refused.stderr)
                directory = self.endpoint.parent / "endpoint-state/tasks" / task / f"attempt-{ATTEMPT}"
                failure = json.loads((directory / "start.failed").read_text())
                self.assertEqual(failure["classification"], "model-catalog")
                self.assertIs(failure["retryable"], False)
                self.assertIn(self.model, failure["reason"])
                receipt = json.loads(self.invoke("preflight", preflight).stdout)
                self.assertFalse(receipt["ok"])
                self.assertEqual(receipt["codex_models"], ["gpt-8.9-astra"])
                self.assertIn("model/list", receipt["facts"]["model_detail"])
                self.assertFalse(receipt["checks"]["model_catalog"])
                self.assertIn(self.model, receipt["facts"]["model_detail"])

    def test_no_implicit_model_or_historical_override(self):
        common = ["demo", TASK_ID, ATTEMPT, sha256(b"fixture"), "--write"]
        for tail in (["codex-apply-v1"], ["codex-apply-v1", "gpt-5.3-codex-spark"],
                     ["codex-apply-v1", "--flag"], ["sol62-apply-v1", self.model]):
            with self.subTest(tail=tail):
                result = self.invoke("start", [*common, *tail])
                self.assertEqual(result.returncode, 65, result.stderr)


class TargetedTestPolicyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "home"
        self.environment = dict(os.environ, HOME=str(self.home), SSH_ORIGINAL_COMMAND="")
        self.key, allowed = signing_material(self.root / "signing", "pro")
        install_endpoint_verifier(self.home, allowed)
        self.verifier = self.home / ".local/bin/ai-link-verify-capability"

    def test_new_verifier_rejects_targeted_start_from_old_endpoint(self):
        payload = b"targeted fixture"
        operands = ["demo", TASK_ID, ATTEMPT, sha256(payload), "--write"]
        claims = {
            "schema_version": 1, "provider": "codex", "host": "pro", "verb": "start",
            "task_id": TASK_ID, "attempt": int(ATTEMPT), "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(operands), "payload_sha256": sha256(payload),
            "lease_id": "lease", "lease_owner": "runner", "test_policy": "targeted-v1",
        }
        token = mint(claims, self.key)

        def verify(capability, *flags):
            return subprocess.run(
                [str(self.verifier), *flags, "codex", "pro", "start", capability,
                 f"sha256:{sha256(payload)}", "--", *operands],
                env=self.environment, capture_output=True, text=True, timeout=10,
            )

        self.assertEqual(verify(token).returncode, 0)  # relay
        refused = verify(token, "--print-claims")
        self.assertEqual(refused.returncode, 65, refused.stderr)
        self.assertIn("cannot check the signed targeted test policy", refused.stderr)
        allowed = verify(token, "--print-claims", "--check-targeted-test-policy")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertEqual(json.loads(allowed.stdout)["test_policy"], "targeted-v1")
        legacy = endpoint_token(self.key, "codex", "pro", "start", operands, payload)
        legacy_old = verify(legacy, "--print-claims")
        legacy_new = verify(legacy, "--print-claims", "--check-targeted-test-policy")
        self.assertEqual(legacy_old.returncode, 0, legacy_old.stderr)
        self.assertEqual(legacy_new.returncode, 0, legacy_new.stderr)
        self.assertEqual(legacy_old.stdout, legacy_new.stdout)
        self.assertNotIn("test_policy", json.loads(legacy_new.stdout))

    def test_marker_is_bound_to_the_signed_parameter_and_reserved_header_slot(self):
        source = Path(__file__).with_name("ai-link-codex-task").read_text()
        helper = source[source.index("test_policy_matches() {"):source.index("record_managed_launch() {")]
        header = [
            f"ai-link task {TASK_ID} (implement)", "packet sha256: " + "f" * 64,
            "repository: demo (github.com/example/demo)", "base commit: " + "a" * 40,
        ]
        marker = TEST_POLICY_PREFIX + "targeted-v1"
        prompt = self.root / "prompt"
        for policy, rest, accepted in (
            ("", ["execution profile: sol62-apply-v1", marker, DELIMITER, marker], True),
            ("", [marker, DELIMITER], False),
            ("targeted-v1", [marker, DELIMITER, marker], True),
            ("targeted-v1", [marker, marker, DELIMITER], False),
            ("targeted-v1", [TEST_POLICY_PREFIX + "unknown", DELIMITER], False),
            ("targeted-v1", [DELIMITER, marker], False),
            ("targeted-v1", [marker], False),
        ):
            with self.subTest(policy=policy, rest=rest):
                prompt.write_text("\n".join([*header, *rest]) + "\n", encoding="ascii")
                result = subprocess.run(
                    ["/bin/bash", "-ec", helper + '\ntest_policy_matches "$@"',
                     "fixture", str(prompt), TASK_ID, policy],
                    env=self.environment, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0 if accepted else 1, result.stderr)

    def test_combined_packet_checks_report_the_first_failure(self):
        source = Path(__file__).with_name("ai-link-codex-task").read_text()
        helper = source[source.index("test_policy_matches() {"):source.index("record_managed_launch() {")]
        prompt = self.root / "prompt"
        for data, limit, digest, expected in (
            (b"", "512", "wrong", 2),
            (b"packet", "5", "wrong", 3),
            (b"packet", "6", "wrong", 4),
            (b"packet", "6", sha256(b"packet"), 1),
            (None, "", "wrong", 4),
        ):
            with self.subTest(data=data, limit=limit, expected=expected):
                if data is None:
                    prompt.unlink()
                else:
                    prompt.write_bytes(data)
                result = subprocess.run(
                    ["/bin/bash", "-ec", helper + '\ntest_policy_matches "$@"',
                     "fixture", str(prompt), TASK_ID, "targeted-v1", limit, digest],
                    env=self.environment, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_preflight_support_probe_requires_compatible_profile_and_verifier(self):
        source = Path(__file__).with_name("ai-link-codex-task").read_text()
        # The probe goes through the endpoint's own verifier dispatch.
        probe = source[source.index("verify_capability() {"):
                       source.index('if [[ "$endpoint_platform" == linux ]]; then', source.index("verify_capability() {"))]
        probe += source[source.index("supports_targeted_test_policy() {"):
                        source.index("# The slot immediately after the base commit")]
        script = probe + """
capability_verifier="$1"
endpoint_platform="$2"
execution_profile="$3"
supports_targeted_test_policy "$4"
"""

        def supported(verifier, platform="darwin", profile="packet-review", mode="implement"):
            result = subprocess.run(
                ["/bin/bash", "-ec", script, "fixture", str(verifier), platform, profile, mode],
                env=self.environment, capture_output=True, text=True, timeout=10,
            )
            self.assertIn(result.returncode, (0, 1), result.stderr)
            return result.returncode == 0

        self.assertTrue(supported(self.verifier))
        self.assertFalse(supported(self.verifier, mode="review"))
        self.assertFalse(supported(self.verifier, profile="spark-apply-v1"))
        self.assertFalse(supported(self.verifier, platform="linux"))
        old = self.verifier.with_name("legacy-verifier")
        old.write_text("#!/bin/sh\nexit 64\n", encoding="ascii")
        old.chmod(0o755)
        self.assertFalse(supported(old))


class LiveProgressDeadlineTests(unittest.TestCase):
    def test_finalizer_reuses_capacity_identity_without_changing_endpoint_locks(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        boot_functions = endpoint[endpoint.index('initialize_boot_identity() {'):endpoint.index('process_start_identity() {')]
        export_boot = 'export AI_LINK_PRO_CAPACITY_BOOT=' + endpoint.split('export AI_LINK_PRO_CAPACITY_BOOT=', 1)[1].split('      export AI_LINK_PRO_CAPACITY_START=', 1)[0]
        finalizer = endpoint.split('run_bounded_finalizer() {', 1)[1]
        admission = '  if [[ "$endpoint_platform" == darwin ]]; then' + finalizer.split('  if [[ "$endpoint_platform" == darwin ]]; then', 1)[1].split('  set +e', 1)[0]
        capacity_source = ast.parse(Path(__file__).with_name('codex-provider-capacity').read_text())
        capacity_boot = next(node for node in capacity_source.body
                             if isinstance(node, ast.FunctionDef) and node.name == 'boot_identity')
        uuid = b'fixture-boot-uuid'
        helper_scope = dict(Path=Mock(return_value=Mock(is_file=Mock(return_value=False))),
                            subprocess=Mock(run=Mock(return_value=subprocess.CompletedProcess([], 0, uuid + b'\n'))),
                            hashlib=hashlib)
        exec(compile(ast.Module(body=[capacity_boot], type_ignores=[]), '<capacity-boot>', 'exec'), helper_scope)
        canonical_boot = helper_scope['boot_identity']()
        legacy_boot = hashlib.sha256(uuid + b'\n').hexdigest()
        # Run the actual shell admission block without a provider or host census.
        # A duplicate claim exits 76, as the real pool does for an occupied owner.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lease = root / 'lease'
            lease.mkdir()
            (root / 'capacity.lease').write_text(str(lease) + '\n')
            for field, value in {'owner': 'fixture', 'start': 'birth', 'boot': canonical_boot}.items():
                (lease / field).write_text(value + '\n')
            common = self.endpoint_functions('record_finalizer_admission') + '''
directory="$1"; endpoint_platform=darwin; capacity_owner=fixture
runner_start=birth; admission_wait_seconds=60
sha256_text() { python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'; }
atomic_replace() { mv "$1" "$2"; }
claim_provider_slot() { printf claim > "$directory/claimed"; return 76; }
'''
            # Force just the platform probe; both boot algorithms execute unchanged.
            boot = boot_functions.replace('[[ -r /proc/sys/kernel/random/boot_id ]]', 'false').replace(
                '/usr/sbin/sysctl -n kern.bootsessionuuid', "printf 'fixture-boot-uuid\\n'")
            exported = export_boot
            for mismatch in (None, 'owner', 'pid', 'boot', 'start', 'missing'):
                with self.subTest(mismatch=mismatch):
                    (root / 'claimed').unlink(missing_ok=True)
                    marker = root / 'needs-finalize.json'
                    marker.write_text('{"finalizer_attempts": 1}')
                    script = common + boot + '\ninitialize_boot_identity\nrunner_boot="$(boot_identity)"\n' + exported + '''
[[ "$runner_boot" == "$2" && "$AI_LINK_PRO_CAPACITY_BOOT" == "$3" ]] || exit 99
printf '%s\n' "$$" > "$directory/lease/pid"
'''
                    if mismatch == 'missing':
                        script += 'rm "$directory/capacity.lease"\n'
                    elif mismatch:
                        script += f'printf stale > "$directory/lease/{mismatch}"\n'
                    script += 'admit_finalizer() {\n' + admission + '\n}\nadmit_finalizer\n'
                    result = subprocess.run(['bash', '-ec', script, 'test', tmp, legacy_boot, canonical_boot],
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 0 if mismatch is None else 75, result.stderr)
                    self.assertEqual((root / 'claimed').exists(), mismatch is not None)
                    self.assertEqual(json.loads(marker.read_text())['finalizer_attempts'],
                                     2 if mismatch is None else 1)
                    for field, value in {'owner': 'fixture', 'start': 'birth', 'boot': canonical_boot}.items():
                        (lease / field).write_text(value + '\n')

    def test_shared_install_runs_after_archive_seed_without_its_short_timeout(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        block = 'git_dir = ' + endpoint.split('git_dir = ', 1)[1].split('\nagents_enabled =', 1)[0]
        for existing, code in ((False, 0), (False, 74), (False, 75), (True, 0)):
            with self.subTest(existing=existing, code=code):
                process = Mock(DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
                process.run.side_effect = [subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], code)]
                filesystem = Mock(path=Mock(join=os.path.join, isfile=Mock(return_value=True),
                    isdir=Mock(return_value=True), islink=Mock(return_value=False),
                    lexists=Mock(return_value=existing)))
                scope = dict(sys=Mock(platform='darwin'), sandbox='workspace-write',
                    relay_socket='/managed.sock', os=filesystem, subprocess=process,
                    cache_helper='/fixture/cache', workdir='/task', env={})
                exec(block, scope)
                self.assertEqual(process.run.call_count, 1 if existing else 2)
                if not existing:
                    call = process.run.call_args
                    self.assertEqual(call.args[0][-2:], ['install-codex', '/task'])
                    self.assertNotIn('timeout', call.kwargs)
                for invocation in process.run.call_args_list:
                    self.assertEqual(invocation.args[0][2], '/fixture/cache')
                    self.assertFalse(any(key.startswith('AI_LINK_') for key in invocation.kwargs['env']))
                self.assertEqual(scope['env']['npm_config_cache'], '/task/.git/ai-link-npm-cache')

    def test_only_shared_pool_admits_codex_and_cleanup_does_not_wait_for_load(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        self.assertNotIn('require_cpu_capacity', endpoint)
        self.assertNotIn('os.getloadavg', endpoint)
        self.assertNotIn('vm_stat', endpoint)
        self.assertNotIn('free_mb()', endpoint)
        launch = endpoint.split('spawn_detached_start() {', 1)[1].split('\nready_alive()', 1)[0]
        self.assertIn("os.execve(script, argv, env)", launch)
        self.assertNotIn("ai-link-worker-runner", endpoint)
        detached = endpoint.split('# Detached worker: never a child of sshd.', 1)[1]
        self.assertLess(detached.index('relay_bind_deadline='), detached.index('claim_provider_slot'))
        self.assertLess(detached.index('claim_provider_slot'), detached.index('kill -CONT "$child"'))
        self.assertNotIn("provider_capacity finish", endpoint)
        finalizer = endpoint.split('run_bounded_finalizer() {', 1)[1].split('\n}', 1)[0]
        self.assertIn('claim_provider_slot', finalizer)
        self.assertLess(detached.index('watchdog=$!'), detached.index('kill -CONT "$child"'))
        launcher = endpoint.split('launch_codex_session() {', 1)[1].split('\n# Capture', 1)[0]
        self.assertIn('launch_relay_socket=""', launcher)
        self.assertNotIn('sleep "$runtime_limit"', endpoint)


    def test_queued_start_returns_immediately_and_failure_wins(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        function = 'wait_for_admission() {' + endpoint.split('wait_for_admission() {', 1)[1].split('\n}', 1)[0] + '\n}'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'admission.waiting').touch()
            (root / 'acceptance.json').write_text('{}')
            script = 'runtime_alive() { return 1; }\n' + function + '\nwait_for_admission "$1"\n'
            result = subprocess.run(['/bin/bash', '-c', script, 'test', directory], timeout=2)
            self.assertEqual(result.returncode, 75)
            (root / 'start.failed').write_text('{}')
            result = subprocess.run(['/bin/bash', '-c', script, 'test', directory], timeout=2)
            self.assertEqual(result.returncode, 1)

    def test_waiting_for_admission_costs_one_process_and_sees_every_change(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        function = 'admission_change() {' + endpoint.split('admission_change() {', 1)[1].split('\n}', 1)[0] + '\n}'

        def wait(directory, worker, change=None):
            script = function + '\nadmission_change "$1" "$2"'
            started = time.monotonic()
            process = subprocess.Popen(['/bin/bash', '-c', script, 'test', directory, worker])
            if change:
                time.sleep(0.6)
                change()
            self.assertEqual(process.wait(timeout=8), 0)
            return time.monotonic() - started

        for record in ('acceptance.json', 'start.failed', 'runner.pid'):
            with self.subTest(record), tempfile.TemporaryDirectory() as directory:
                self.assertLess(wait(directory, '', Path(directory, record).touch), 1.8)
        with tempfile.TemporaryDirectory() as directory:
            worker = subprocess.Popen(['/bin/sleep', '30'])

            def gone():
                worker.kill()
                worker.wait()

            self.assertLess(wait(directory, str(worker.pid), gone), 1.8)
            # Nothing to see: a full pause, never an instant return the caller would repeat.
            self.assertGreater(wait(directory, str(worker.pid)), 1.9)
            Path(directory, 'start.failed').touch()
            self.assertGreater(wait(directory, ''), 1.9)
            Path(directory, 'acceptance.json').touch()
            self.assertLess(wait(directory, ''), 1.5)

    def test_admission_queued_while_a_contender_is_awaited_returns_at_once(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        functions = ''.join(
            name + '() {' + endpoint.split(name + '() {', 1)[1].split('\n}', 1)[0] + '\n}\n'
            for name in ('admission_change', 'wait_for_admission'))
        with tempfile.TemporaryDirectory() as directory:
            script = ('runtime_alive() { echo probe >> "$1/probes"; return 1; }\nprocess_matches() { return 1; }\n'
                      + functions + '\nwait_for_admission "$1" "999999999|boot|start"\n')
            process = subprocess.Popen(['/bin/bash', '-c', script, 'test', directory])
            time.sleep(0.7)
            Path(directory, 'admission.waiting').touch()
            self.assertEqual(process.wait(timeout=3), 75)
            self.assertLess(len(Path(directory, 'probes').read_text().splitlines()), 6)

    def test_repeated_admission_is_running_without_publishing_local_deadline(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        function = 'print_admission_waiting() {' + endpoint.split('print_admission_waiting() {', 1)[1].split('\n}', 1)[0] + '\n}'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'acceptance.json').write_text('{"accepted":true}')
            script = 'json_field() { printf 9999999999; }\n' + function + '\nprint_admission_waiting "$1"'
            first = subprocess.run(['/bin/bash', '-c', script, 'test', directory], capture_output=True, timeout=2)
            self.assertEqual(json.loads(first.stdout)['state'], 'starting')
            (root / 'provider-started').touch()
            resumed = subprocess.run(['/bin/bash', '-c', script, 'test', directory], capture_output=True, timeout=2)
            self.assertEqual(json.loads(resumed.stdout), {'state': 'running', 'acceptance': {'accepted': True}, 'admission': 'waiting'})

    def test_legacy_admission_marker_prints_under_errexit_without_deadline(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        function = 'print_admission_waiting() {' + endpoint.split('print_admission_waiting() {', 1)[1].split('\n}', 1)[0] + '\n}'
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'admission.waiting').touch()
            result = subprocess.run(['/bin/bash', '-ec', function + '\nprint_admission_waiting "$1"', 'test', directory], capture_output=True, timeout=2)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['admission'], 'waiting')

    def test_term_interrupts_claim_wait_and_removes_queued_request(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        function = 'claim_provider_slot() {' + endpoint.split('claim_provider_slot() {', 1)[1].split('\n}', 1)[0] + '\n}'
        cleanup = 'start_worker_cleanup() {' + endpoint.split('start_worker_cleanup() {', 1)[1].split('    rm -f \"$directory/runner.pid\"', 1)[0]
        cleanup = cleanup.rsplit('  if [[ -n \"${holds_lock:-}\" ]]; then', 1)[0] + '\n}'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = root / 'helper'
            helper.write_text('#!/usr/bin/env python3\nimport os, pathlib, signal, time\np = pathlib.Path(__file__).with_name("queued")\nsignal.signal(signal.SIGTERM, lambda *_: (p.unlink(missing_ok=True), exit(143)))\np.touch()\nwhile True: time.sleep(.05)\n')
            helper.chmod(0o755)
            script = ('directory="$1"; capacity_helper="$1/helper"; capacity_owner=task; holds_lock=1; endpoint_platform=linux\n'
                      + cleanup + "\ntrap start_worker_cleanup EXIT; trap 'exit 143' TERM\n"
                      + function + '\nclaim_provider_slot "$2"')
            process = subprocess.Popen(['/bin/bash', '-c', script, 'test', directory, str(int(time.time()) + 60)])
            try:
                deadline = time.monotonic() + 3
                while not (root / 'queued').exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue((root / 'queued').exists())
                process.terminate()
                self.assertEqual(process.wait(timeout=3), 143)
                self.assertFalse((root / 'queued').exists())
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()

    def test_queue_deadline_prevents_provider_runtime_expiry(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        function = 'expire_stale_runner() {' + endpoint.split('expire_stale_runner() {', 1)[1].split('\n}', 1)[0] + '\n}'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'admission.waiting').touch()
            (root / 'runner.pid').write_text('1234')
            # Any identity probe means the provider runtime timer reached a
            # queued task despite its independent finite admission deadline.
            script = ('json_field() { if [[ "$1" == */start.attempted ]]; then printf "%s\\n" "' + str(int(time.time()) + 86400) + '"; fi; }\n'
                      'process_matches() { echo unexpected-runtime-probe >&2; return 1; }\n' + function + '\nexpire_stale_runner "$1"')
            result = subprocess.run(['/bin/bash', '-c', script, 'test', directory], capture_output=True, timeout=2)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, b'')

    def test_newly_admitted_provider_does_not_inherit_old_queue_age(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        function = 'expire_stale_runner() {' + endpoint.split('expire_stale_runner() {', 1)[1].split('\n}', 1)[0] + '\n}'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'provider-started').write_text(str(int(time.time())))
            (root / 'runner.pid').write_text('1234')
            script = ('runtime_limit=2700; finalizer_limit=900\n'
                      'process_matches() { echo unexpected-runtime-probe >&2; return 1; }\n' + function + '\nexpire_stale_runner "$1"')
            result = subprocess.run(['/bin/bash', '-c', script, 'test', directory], capture_output=True, timeout=2)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, b'')

    @staticmethod
    def endpoint_functions(*names):
        source = Path(__file__).with_name('ai-link-codex-task').read_text()
        functions = []
        for name in names:
            start = source.index(name + '() ')
            opening = source[start + len(name + '() ')]
            end = source.index('\n' + {'{': '}', '(': ')'}[opening], start) + 2
            functions.append(source[start:end])
        return '\n'.join(functions) + '\n'

    def admission_status(self, *, deadline, locked=False, live_pid=False,
                         admitted=False, remove_during_read=False, accepted=True,
                         reused_pid=None):
        functions = self.endpoint_functions(
            'json_field', 'admission_expired', 'print_admission_waiting', 'reconcile_finalizer_marker', 'recover_attempt',
            'attempt_processes_gone', 'recover_admission_waiter', 'observe_attempt',
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'admission.waiting').write_text(json.dumps({'admission_deadline_at': deadline}))
            if accepted:
                (root / 'acceptance.json').write_text('{"acceptance_token":"fixture"}')
            if admitted:
                (root / 'provider-started').write_text(str(int(time.time())))
            script = functions + r'''
directory="$1"; task=fixture; attempt=1; project_name=demo; payload_sha=fixture
expire_stale_runner() { :; }
claim_lock() { lock_dir="$directory/lock"; return "$2"; }
release_prepare_lock() { touch "$directory/released"; }
runtime_alive() { return 1; }
ready_alive() { return 1; }
stop_bound_provider() { touch "$directory/stopped"; }
write_crash_result() {
  printf '%s' "$7" > "$directory/reason"
  printf '{"state":"crashed"}' > "$directory/meta.json"
}
publish_start_failure() {
  printf '%s' "$4" > "$directory/reason"
  printf '{"classification":"%s"}' "$2" > "$directory/start.failed"
}
'''
            script = script.replace('return "$2";', 'return ' + ('76' if locked else '0') + ';')
            if live_pid:
                # Exact identity probes fail, but this provider PID is live.
                script += 'printf "%s\\n" "$$" > "$directory/child.pid"\n'
            if reused_pid is not None:
                # The PID is live, but its recorded birth identity belongs to
                # the dead runner: (recorded boot, whether ps can probe it).
                boot, probe = reused_pid
                script += ('endpoint_boot=current-boot\n'
                           'process_start_identity() { ' + ('echo stranger' if probe else 'return 1') + '; }\n'
                           'printf "%s\\n" "$$" > "$directory/runner.pid"\n'
                           'echo ' + boot + ' > "$directory/runner.boot"\n'
                           'echo dead-runner > "$directory/runner.start"\n')
            if remove_during_read:
                # Status observed the marker, then the runner completed handoff
                # while json_field was scheduled. The old code fenced it here.
                script = script.replace('json_field() {', 'json_field() {\n'
                    '  if [[ "$1" == */admission.waiting ]]; then\n'
                    '    touch "$directory/provider-started"; rm -f "$1"; return 0\n'
                    '  fi\n', 1)
            result = subprocess.run(['/bin/bash', '-ec', script + '\nrecover_attempt\nobserve_attempt\n', 'test', tmp],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / 'stopped').exists(), 'status signalled an unproven dead provider')
            reason = (root / 'reason').read_text() if (root / 'reason').exists() else None
            return json.loads(result.stdout), reason, (root / 'released').exists()

    def test_signed_manifest_poll_and_offline_recovery_without_a_provider(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            configured_node = "fixture-node-2"
            key, allowed = signing_material(root / "signing", configured_node)
            install_endpoint_verifier(home, root / "unrelated-signers")
            projects = root / "projects"
            (projects / "demo/.git").mkdir(parents=True)
            data = root / "endpoint"
            endpoint = install_test_codex_endpoint(
                root, home / ".local/bin/ai-link-verify-capability",
            )
            endpoint.with_suffix(".json").write_text(json.dumps({
                "host": configured_node, "capability_signers": str(allowed),
                "projects_root": str(projects), "state_root": str(data),
            }))
            # Only the sweep's own birth identity needs a host process probe.
            body = endpoint.read_text().replace('initialize_boot_identity() {',
                'initialize_boot_identity() { endpoint_boot=fixture; return 0;')
            endpoint.write_text(body.replace('process_start_identity() {',
                'process_start_identity() { echo fixture-birth; return 0;'))
            payload = 'a' * 64
            operands = ["demo", TASK_ID, ATTEMPT, payload, "1"]
            directory = data / "tasks" / TASK_ID / f"attempt-{ATTEMPT}"
            directory.mkdir(parents=True)
            (directory / "identity").write_text(f"demo|{payload}\n")
            (directory / "start.attempted").write_text('{"deadline_at":1}')
            environment = {k: v for k, v in os.environ.items() if not k.startswith("SSH_")}
            environment["HOME"] = str(home)

            def call(*args, **env):
                return subprocess.run([str(endpoint), *args], env=environment | env,
                                      capture_output=True, timeout=90)

            def poll():
                token = endpoint_token(key, "codex", configured_node, "manifest", operands, b"")
                result = call("manifest", token, *operands)
                self.assertEqual(result.returncode, 69, result.stderr)
                return json.loads(result.stdout)

            invalid = endpoint_token(key, "codex", configured_node, "status", operands[:-1], b"")
            self.assertEqual(call("manifest", invalid, *operands).returncode, 65)
            different_host = endpoint_token(key, "codex", NODE, "manifest", operands, b"")
            self.assertEqual(call("manifest", different_host, *operands).returncode, 65)
            self.assertFalse((directory / "start.failed").exists())
            heartbeat = data / "run/recovery.heartbeat"
            self.assertFalse(heartbeat.exists())
            self.assertEqual(poll()["state"], "crashed")
            (directory / "start.failed").unlink()
            heartbeat.write_text(f"{int(time.time())}\n")
            observed = poll()
            self.assertEqual(observed["poll_protocol_version"], 1)
            self.assertEqual(observed["state"], "starting")
            self.assertNotEqual(call(SSH_ORIGINAL_COMMAND="recover-attempts").returncode, 0)
            self.assertFalse((directory / "start.failed").exists())
            status_token = endpoint_token(key, "codex", configured_node, "status", operands[:-1], b"")

            def status():
                result = call("status", status_token, *operands[:-1])
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout)

            self.assertEqual(status()["state"], "starting")
            heartbeat.write_text(f"{int(time.time()) - 301}\n")
            self.assertEqual(status()["state"], "crashed")
            # A terminal start failure can have stale or damaged project identity.
            (directory / "identity").write_text("damaged\n")
            removed = directory.parent / "attempt-3"
            removed.mkdir()
            (removed / "identity").write_text(f"deleted|{payload}\n")
            (removed / "start.attempted").write_text('{"deadline_at":1}')
            # Another accepted attempt has no surviving runner. It never
            # receives a status request before the local recovery pass.
            orphan = directory.parent / "attempt-2"
            orphan.mkdir()
            (orphan / "identity").write_text(f"demo|{payload}\n")
            acceptance_token = "b" * 64
            (orphan / "acceptance.json").write_text(json.dumps({"acceptance_token": acceptance_token}))
            repaired = call("recover-attempts")
            self.assertEqual(repaired.returncode, 0, repaired.stderr)
            self.assertLessEqual(abs(time.time() - int(heartbeat.read_text())), 10)
            self.assertFalse((removed / "start.failed").exists())
            (directory / "identity").write_text(f"demo|{payload}\n")
            self.assertEqual(json.loads((directory / "start.failed").read_text())["classification"],
                             "no-durable-start")
            self.assertEqual(poll()["state"], "crashed")
            meta = json.loads((orphan / "meta.json").read_bytes())
            self.assertEqual((meta["state"], meta["acceptance_token"]), ("crashed", acceptance_token))
            terminal_operands = ["demo", TASK_ID, "2", payload, "1"]
            token = endpoint_token(key, "codex", configured_node, "manifest", terminal_operands, b"")
            result = call("manifest", token, *terminal_operands)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, (orphan / "terminal-1/manifest.json").read_bytes())
            self.assertNotIn("poll_protocol_version", json.loads(result.stdout))

            # A malformed active attempt must not starve later attempts or
            # advertise a fully healthy pass to signed pollers.
            (removed / "identity").write_text("invalid\n")
            later = directory.parent / "attempt-4"
            later.mkdir()
            (later / "identity").write_text(f"demo|{payload}\n")
            (later / "start.attempted").write_text('{"deadline_at":1}')
            heartbeat.write_text("1\n")
            partial = call("recover-attempts")
            self.assertNotEqual(partial.returncode, 0)
            self.assertIn(b"recovery failed", partial.stderr)
            self.assertTrue((later / "start.failed").is_file())
            self.assertEqual(heartbeat.read_text(), "1\n")

    def test_observation_preserves_waiter_and_respects_terminal_marker_priority(self):
        functions = self.endpoint_functions('observe_attempt', 'print_admission_waiting')
        for marker, expected in ((None, 'starting'), ('start.failed', 'crashed'),
                                 ('needs-finalize.json', 'needs_finalize')):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                if marker is not None:
                    (root / marker).write_text('{}')
                (root / 'admission.waiting').write_text('{"admission_deadline_at":1}')
                (root / 'acceptance.json').write_text('{}')
                files = sorted(root.iterdir())
                script = functions + r"""
directory="$1"
endpoint_platform=darwin
runtime_alive() { return 1; }
json_field() { printf false; }
expire_stale_runner() { exit 70; }
recover_admission_waiter() { exit 70; }
write_crash_result() { exit 70; }
observe_attempt
"""
                result = subprocess.run(['/bin/bash', '-euc', script, 'test', tmp],
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)['state'], expected)
                self.assertEqual(sorted(root.iterdir()), files)

    def test_admission_recovery_preserves_live_start_despite_failed_identity_probes(self):
        for deadline in (int(time.time()) + 86400, 1):
            for locked, live_pid in ((True, False), (False, True)):
                for admitted in (False, True):
                    with self.subTest(deadline=deadline, locked=locked, admitted=admitted):
                        status, reason, released = self.admission_status(
                            deadline=deadline, locked=locked, live_pid=live_pid, admitted=admitted)
                        self.assertEqual(status['state'], 'running' if admitted else 'starting')
                        self.assertIsNone(reason)
                        self.assertEqual(released, not locked)

    def test_admission_recovery_recovers_waiter_whose_pid_was_reused(self):
        for boot, probe, recovered in (('previous-boot', False, True), ('current-boot', True, True),
                                       ('current-boot', False, False)):
            with self.subTest(boot=boot, probe=probe):
                status, reason, _ = self.admission_status(
                    deadline=int(time.time()) + 86400, reused_pid=(boot, probe))
                if recovered:
                    self.assertEqual(status['state'], 'done')
                    self.assertEqual(reason, 'Provider admission worker disappeared before admission completed.')
                else:
                    self.assertEqual(status['state'], 'starting')
                    self.assertIsNone(reason)

    def test_admission_recovery_rechecks_marker_removed_during_deadline_read(self):
        status, reason, released = self.admission_status(deadline=1, remove_during_read=True)
        self.assertEqual(status['state'], 'finalizing')
        self.assertIsNone(reason)
        self.assertTrue(released)

    def test_admission_recovery_distinguishes_dead_waiter_from_deadline_and_admitted_crash(self):
        for accepted in (False, True):
            for deadline, admitted, classification, reason in (
                (int(time.time()) + 86400, False, 'worker-exited',
                 'Provider admission worker disappeared before admission completed.'),
                (None, False, 'worker-exited',
                 'Provider admission worker disappeared before admission completed.'),
                (1, False, 'admission-timeout', 'Provider admission deadline expired.'),
                (1, True, 'worker-exited', 'Remote worker disappeared after provider admission.'),
            ):
                with self.subTest(accepted=accepted, deadline=deadline, admitted=admitted):
                    status, actual_reason, released = self.admission_status(
                        deadline=deadline, admitted=admitted, accepted=accepted)
                    self.assertEqual(status['state'], 'done' if accepted else 'crashed')
                    if accepted:
                        self.assertEqual(status['meta']['state'], 'crashed')
                    else:
                        self.assertEqual(status['start_failure']['classification'], classification)
                    self.assertEqual(actual_reason, reason)
                    self.assertTrue(released)

    def test_capability_and_relay_are_verified_before_queue_not_after(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        worker = endpoint.split('\n  start)', 1)[1].split('\n  status)', 1)[0]
        queued = worker.index('claim_provider_slot')
        self.assertLess(worker.index('verify_capability --print-claims'), queued)
        self.assertLess(worker.index('relay_args=(' , worker.index('child=$!')), queued)
        self.assertNotIn('verify_capability', worker[queued:])
        self.assertNotIn('"${relay_args[@]}"', worker[queued:])

    def test_signed_capability_can_expire_while_authorized_invocation_waits(self):
        from fleet_marshal.remote_capability import mint, verify
        from fleet_marshal.util import hash_object
        from fleet_marshal.errors import AiLinkError
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        worker = endpoint.split('\n  start)', 1)[1].split('\n  status)', 1)[0]
        verification = worker[worker.index('    capability_claims="$('):worker.index('    project="$(project_dir', worker.index('    capability_claims="$('))]
        gate_start = worker.rindex('    if [[ "$endpoint_platform" == darwin ]]; then', 0, worker.index('      if ! claim_provider_slot'))
        gate = worker[gate_start:worker.index('    # One persistent', gate_start)]
        resume_start = worker.index('    if [[ ! -e "$directory/.terminal"', worker.index('    watchdog=$!', gate_start))
        resume = worker[resume_start:worker.index('    # Re-read the claim', resume_start)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, allowed = signing_material(root / 'signing', NODE)
            payload = 'a' * 64
            operands = ['demo', TASK_ID, '1', payload]
            claims = dict(schema_version=1, provider='codex', host=NODE, verb='start',
                task_id=TASK_ID, attempt=1, packet_sha256='f' * 64,
                operands_sha256=hash_object(operands), payload_sha256=payload,
                lease_id='lease', lease_owner='runner')
            token = mint(claims, key, now=1000)
            spec = dict(token=token, allowed=str(allowed), operands=operands, payload=payload)
            (root / 'spec.json').write_text(json.dumps(spec))
            (root / 'clock').write_text('1000')
            verifier = root / 'verify'
            verifier.write_text('#!' + sys.executable + '\n' +
                'import json, os, pathlib, sys\n' +
                'sys.path.insert(0, ' + repr(str(AI_LINK)) + ')\n' +
                'from fleet_marshal.remote_capability import verify\n' +
                'root=pathlib.Path(os.environ["FIXTURE_ROOT"])\n' +
                'spec=json.loads((root/"spec.json").read_text())\n' +
                'value=verify(spec["token"],pathlib.Path(spec["allowed"]),provider="codex",host="mac-node",verb="start",operands=spec["operands"],payload_sha256=spec["payload"],now=int((root/"clock").read_text()))\n' +
                'with (root/"verified").open("a") as stream: stream.write("verified\\n")\n' +
                'print(json.dumps(value))\n')
            verifier.chmod(0o755)
            # Run the shipped verification and admission/resume blocks. The
            # fake queue advances a virtual clock past the real signed TTL.
            script = '''set -eu
directory="$FIXTURE_ROOT"; endpoint_platform=darwin; endpoint_host=mac-node; verb=start
capability_verifier="$directory/verify"; capability=fixture; payload_sha=fixture; child=12345; child_start=fixture
verify_capability() { "$capability_verifier" "$@"; }
die() { exit 70; }
atomic_replace() { mv "$1" "$2"; }
claim_provider_slot() { printf 1901 > "$directory/clock"; }
record_provider_group() { :; }
kill() { printf continued > "$directory/resumed"; }
''' + verification + gate + resume
            result = subprocess.run(['/bin/bash', '-c', script], env=dict(os.environ, FIXTURE_ROOT=directory),
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / 'verified').read_text(), 'verified\n')
            self.assertEqual((root / 'resumed').read_text(), 'continued')
            with self.assertRaisesRegex(AiLinkError, 'stale remote capability'):
                verify(token, allowed, provider='codex', host=NODE, verb='start',
                       operands=operands, payload_sha256=payload, now=1901)

    def test_concurrent_detaches_reuse_one_queued_supervisor(self):
        # Exercise the actual double-fork/readiness publication protocol with
        # an inert waiting supervisor; no live task or kernel ps permission.
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        source = endpoint.split('spawn_detached_start() {', 1)[1].split("<<'PY'\n", 1)[1].split('\nPY\n}', 1)[0]
        first = source.index('def start_identity(pid):')
        last = source.index('\n\nread_fd, write_fd', first)
        source = source[:first] + """def start_identity(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return ""
    return hashlib.sha256(str(pid).encode()).hexdigest()
""" + source[last:]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            supervisor = root / 'endpoint'
            supervisor.write_text('#!' + sys.executable + '\n' +
                'import os, pathlib, time\n'
                'root = pathlib.Path(__file__).parent\n'
                'with (root / "launches").open("a") as stream: stream.write(str(os.getpid()) + "\\n")\n'
                'while True: time.sleep(.1)\n')
            supervisor.chmod(0o755)
            argv = [sys.executable, '-c', source, str(root / 'endpoint'),
                'capability', 'demo', 'task-queued', '1', 'payload', '', '',
                'packet-review', str(root), 'boot']
            processes = [subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=dict(os.environ, HOME=str(root))) for _ in range(2)]
            ready_pid = None
            try:
                replies = []
                for process in processes:
                    out, err = process.communicate(timeout=15)
                    self.assertEqual(process.returncode, 0, err)
                    replies.append(out.strip())
                self.assertEqual(replies[0], replies[1])
                ready_pid = int(replies[0].split()[1])
                deadline = time.monotonic() + 5
                while not (root / 'launches').exists() and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertEqual((root / 'launches').read_text().splitlines(), [str(ready_pid)])
                retry = subprocess.run(argv, text=True, capture_output=True, timeout=15,
                    env=dict(os.environ, HOME=str(root)))
                self.assertEqual(retry.stdout.strip(), replies[0])
                self.assertEqual(json.loads((root / 'start.ready').read_text())['pid'], ready_pid)
            finally:
                for process in processes:
                    if process.poll() is None:
                        process.kill()
                    process.communicate(timeout=5)
                if ready_pid is not None:
                    try:
                        os.kill(ready_pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass

    def test_cancel_signals_queued_readiness_supervisor_without_provider(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        function = 'stop_bound_provider() {' + endpoint.split('stop_bound_provider() {', 1)[1].split('\nlive_progress_delay()', 1)[0]
        sleeper = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
        try:
            with tempfile.TemporaryDirectory() as temporary:
                (Path(temporary) / "start.ready").write_text(json.dumps({
                    "pid": sleeper.pid, "boot": "test-boot", "start": "test-start",
                }))
                source = (f'endpoint_platform=darwin; queued_pid={sleeper.pid}\n'
                    + self.endpoint_functions("json_field")
                    + 'process_matches() { [[ "$1" == "$queued_pid" && "$2" == test-boot && "$3" == test-start ]]; }\n'
                    + function + '\nstop_bound_provider "$1"\n')
                result = subprocess.run(['/bin/bash', '-c', source, 'fixture', temporary],
                    text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), 'absent')
                self.assertEqual(sleeper.wait(timeout=5), -signal.SIGTERM)
        finally:
            if sleeper.poll() is None:
                sleeper.kill()
            sleeper.wait(timeout=5)

    def test_optional_cache_failure_does_not_abort_provider_launch(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        block = 'git_dir = ' + endpoint.split('git_dir = ', 1)[1].split('\nagents_enabled =', 1)[0]
        for failure in (subprocess.TimeoutExpired('seed-codex', 15), OSError('helper unavailable')):
            process = Mock(DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
            process.run.side_effect = failure
            filesystem = Mock(path=Mock(join=os.path.join, isfile=Mock(return_value=True),
                                       isdir=Mock(return_value=True), islink=Mock(return_value=False)))
            scope = dict(sys=Mock(platform='darwin'), sandbox='workspace-write',
                         relay_socket='/managed.sock', os=filesystem, subprocess=process,
                         cache_helper='/fixture/cache', workdir='/task', env={})
            with self.subTest(failure=type(failure).__name__):
                exec(block, scope)
                self.assertEqual(scope['env']['npm_config_cache'], '/task/.git/ai-link-npm-cache')
                process.run.assert_called_once()

    def test_private_archive_cache_only_changes_managed_writable_launches(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        block = 'git_dir = ' + endpoint.split('git_dir = ', 1)[1].split('\nagents_enabled =', 1)[0]
        for platform, sandbox, relay, directory, symlink, expected in (
                ('darwin', 'workspace-write', '/managed.sock', True, False, True),
                ('darwin', 'workspace-write', '/managed.sock', False, False, False),
                ('darwin', 'workspace-write', '/managed.sock', True, True, False),
                ('darwin', 'workspace-write', '', True, False, False),
                ('darwin', 'read-only', '/managed.sock', True, False, False),
                ('linux', 'workspace-write', '/managed.sock', True, False, False)):
            with self.subTest(platform=platform, sandbox=sandbox, relay=relay):
                process = Mock(DEVNULL=subprocess.DEVNULL)
                filesystem = Mock(path=Mock(join=os.path.join, isfile=Mock(return_value=True),
                                           isdir=Mock(return_value=directory), islink=Mock(return_value=symlink)))
                scope = dict(sys=Mock(platform=platform), sandbox=sandbox, relay_socket=relay,
                             os=filesystem, subprocess=process, cache_helper='/fixture/cache',
                             workdir='/task', env={})
                exec(block, scope)
                self.assertEqual('npm_config_cache' in scope['env'], expected)
                self.assertEqual(process.run.called, expected)
                if expected:
                    self.assertEqual(scope['env']['npm_config_cache'], '/task/.git/ai-link-npm-cache')
                    self.assertEqual(process.run.call_args.kwargs['stdin'], subprocess.DEVNULL)
                    self.assertEqual(process.run.call_args.args[0][:2], ['/usr/bin/python3', '-I'])
                    self.assertEqual(process.run.call_args.kwargs['cwd'], '/')
                    self.assertEqual(process.run.call_args.kwargs['timeout'], 15)
                    self.assertNotIn('PYTHONPATH', process.run.call_args.kwargs['env'])

    def test_live_package_root_refuses_empty_relative_or_worktree_paths(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        guard = 'if live_input == "true" and relay_socket:' + endpoint.split('if live_input == "true" and relay_socket:', 1)[1].split('\ngit_dir =', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / 'work'
            work.mkdir()
            alias = Path(tmp) / 'alias'
            alias.symlink_to(work)
            for candidate in ('', '.', 'relative', str(work), str(work / 'package'), str(alias), str(work.parent), '/tmp/trusted'):
                fake_os = Mock(path=os.path)
                fake_os._exit.side_effect = SystemExit(70)
                with self.subTest(candidate=candidate), self.assertRaises(SystemExit):
                    exec(guard, dict(os=fake_os, package_root=candidate, workdir=str(work), live_input='true', relay_socket='/managed'))
            fake_os = Mock(path=os.path)
            exec(guard, dict(os=fake_os, package_root='/usr/local/lib/ai-link', workdir=str(work), live_input='true', relay_socket='/managed'))
            fake_os._exit.assert_not_called()

    def test_live_bootstrap_does_not_import_worktree_or_pythonpath(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        bootstrap = ast.literal_eval(endpoint.split('    bootstrap = ', 1)[1].splitlines()[0])
        self.assertIn('exec /usr/bin/python3 -I -c', endpoint)
        self.assertIn('["/usr/bin/python3", "-I", "-c", bootstrap,', endpoint)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / 'work'
            trusted = root / 'trusted'
            work.mkdir()
            (work / 'json.py').write_text('raise RuntimeError("shadowed json")')
            (work / 'ai_link').mkdir()
            (work / 'ai_link/__init__.py').write_text('raise RuntimeError("shadowed package")')
            for package in ("ai_link", "fleet_marshal"):
                library = trusted / package
                library.mkdir(parents=True)
                (library / "__init__.py").write_text("")
                (library / "live_supervisor.py").write_text(
                    'import json,sys; print(json.dumps([__package__, *sys.argv[1:]]))')
                result = subprocess.run(
                    ["/usr/bin/python3", "-I", "-c", bootstrap, str(trusted), package, "provider", str(work)],
                    cwd=work, env={**os.environ, "PYTHONPATH": str(work)},
                    capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), [package, "provider", str(work)])

    def test_lock_permission_denial_still_checks_process_birth(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        helper = 'def existing_owner_alive():' + endpoint.split('def existing_owner_alive():', 1)[1].split('\ntry:', 1)[0]
        fake_os = Mock()
        fake_os.kill.side_effect = PermissionError()
        start = Mock(return_value='different-birth')
        scope = {'os': fake_os, 'process_start': start, 'owner_boot': 'boot',
                 'read': {'pid': '1', 'boot': 'boot', 'start': 'original-birth'}.get}
        exec(helper, scope)
        self.assertFalse(scope['existing_owner_alive']())
        start.return_value = 'original-birth'
        self.assertTrue(scope['existing_owner_alive']())
        start.return_value = ''
        self.assertTrue(scope['existing_owner_alive']())

    def test_retry_clears_only_the_exact_retryable_failure_it_read(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        helper = 'clear_retryable_start_failure() {' + endpoint.split('clear_retryable_start_failure() {', 1)[1].split('\nadmit_fail()', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'start.failed'
            first = json.dumps({'retryable': True, 'reason': 'busy'})
            second = json.dumps({'retryable': True, 'reason': 'resources'})
            def clear(snapshot):
                return subprocess.run(['bash', '-c', helper + '\ntask_lock_root="$1"; clear_retryable_start_failure "$1" "$2"',
                                       'test', tmp, snapshot], capture_output=True).returncode
            path.write_text(second + '\n')
            self.assertEqual(clear(first), 1)
            self.assertEqual(path.read_text(), second + '\n')
            terminal = json.dumps({'retryable': False, 'reason': 'packet'})
            path.write_text(terminal + '\n')
            self.assertEqual(clear(terminal), 1)
            self.assertTrue(path.exists())
            path.write_text(first + '\n')
            attempted = Path(tmp) / 'start.attempted'
            attempted.write_text(json.dumps({'deadline_at': 1, 'task_id': 'same'}))
            self.assertEqual(clear(first), 0)
            self.assertFalse(path.exists())
            self.assertGreater(json.loads(attempted.read_text())['deadline_at'], time.time())
            self.assertEqual(json.loads(attempted.read_text())['task_id'], 'same')
            self.assertEqual(clear(first), 0)

    def test_admission_reports_reason_when_failure_storage_is_unavailable(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        helper = 'admit_fail() {' + endpoint.split('admit_fail() {', 1)[1].split('\n# Whatever', 1)[0]
        result = subprocess.run(['bash', '-ec', helper + '''
publish_start_failure() { return 1; }
die() { echo "$*" >&2; exit 70; }
directory=/unused
admit_fail lock-error false "original failure" 70
'''], capture_output=True, text=True)
        self.assertEqual(result.returncode, 70)
        self.assertIn('original failure', result.stderr)

    def test_start_failure_priority_preserves_owner_reason(self):
        endpoint = Path(__file__).with_name('ai-link-codex-task').read_text()
        helper = 'publish_start_failure() {' + endpoint.split('publish_start_failure() {', 1)[1].split('\nadmit_fail()', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def publish(kind, retryable='true'):
                subprocess.run(['bash', '-c', helper + '''
task=task-fixture; project_name=demo; attempt=1; payload_sha=fixture
task_lock_root="$1"
publish_start_failure "$1" "$2" "$3" "$2"
''', 'test', tmp, kind, retryable], check=True)
            publish('busy')
            publish('restore')
            self.assertEqual(json.loads((root / 'start.failed').read_text())['classification'], 'restore')
            publish('busy')
            publish('worker-exited')
            self.assertEqual(json.loads((root / 'start.failed').read_text())['classification'], 'restore')
            publish('packet', 'false')
            self.assertEqual(json.loads((root / 'start.failed').read_text())['classification'], 'packet')
            publish('restore')
            self.assertFalse(json.loads((root / 'start.failed').read_text())['retryable'])
            (root / 'start.failed').unlink()
            (root / 'acceptance.json').write_text('{}')
            publish('busy')
            self.assertFalse((root / 'start.failed').exists())

    def test_deadline_uses_progress_and_excludes_coordinator_wait(self):
        endpoint = Path(__file__).with_name("ai-link-codex-task").read_text()
        helper = endpoint.split("live_progress_delay() {", 1)[1].split("\nexpire_stale_runner()", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def delay():
                return int(subprocess.check_output(
                    ["bash", "-c", "live_progress_delay() {" + helper + '\nai_link_package_name=fleet_marshal; ai_link_package_root="$2"; live_progress_delay "$1" 2700', "test", tmp, str(AI_LINK)]))
            self.assertEqual(delay(), 0)  # Legacy stays bounded.
            state = root / "live-state.json"
            state.write_text(json.dumps({"phase": "running"}))
            old = time.time() - 100000
            os.utime(state, (old, old))
            self.assertEqual(delay(), 0)
            output = root / "stdout.raw"
            output.write_text("new provider activity")
            self.assertEqual(delay(), 30)
            os.utime(output, (old, old))
            self.assertEqual(delay(), 0)
            state.write_text(json.dumps({"phase": "waiting"}))
            self.assertEqual(delay(), 30)  # Healthy relay exchange renews waiting.
            os.utime(state, (old, old))
            output.write_text("unrelated output cannot renew coordinator waiting")
            self.assertEqual(delay(), 0)  # Stopped/offline supervisor is bounded.
            state.write_text(json.dumps({"phase": "running"}))
            self.assertEqual(delay(), 30)  # Answer starts a fresh idle interval.
            state.write_text("invalid")
            self.assertEqual(delay(), 0)
            state.write_text("[]")
            self.assertEqual(delay(), 0)
            state.write_text(json.dumps({"phase": "completed"}))
            os.utime(state, (old, old))
            (root / "finalizer.stdout.raw").write_text("finalizing")
            self.assertEqual(delay(), 30)


@unittest.skipUnless(sys.platform == "darwin", "Detached lifecycle requires Darwin")
@unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
    "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox (real ps/lsof)")
class StartLifecycleCase(test_endpoints._CodexStartFixture):
    requires_system_processes = True  # real ps/lsof, inherited by lifecycle cases
    """Shared machinery: patch the endpoint, watch files, kill things."""

    def setUp(self) -> None:
        with (patch.object(test_endpoints, "install_test_codex_endpoint", install_test_codex_endpoint),
              patch.object(test_endpoints, "signing_material", side_effect=lambda root, host: signing_material(root, NODE))):
            super().setUp()
        self.environment.update(USER="executor", LOGNAME="executor")
        # The shared endpoint fixture already binds its copied script to this
        # exact hermetic path. Replace the stub bytes with the real helper;
        # rewriting the assignment a second time would only test fixture drift.
        self.capacity = self.root / "ai-link-provider-capacity"
        shutil.copy2(
            Path(__file__).resolve().parent / "codex-provider-capacity", self.capacity
        )
        self.capacity.write_text(self.capacity.read_text().replace(
            'if sys.platform != "darwin":', 'if True:  # synthetic normal pressure'))
        self.fronts: list[subprocess.Popen] = []
        self.addCleanup(self.cleanup_fronts)

    def _token(self, verb, operands, payload):
        return endpoint_token(self.capability_key, "codex", NODE, verb, operands, payload)

    def cleanup_fronts(self) -> None:
        for front in self.fronts:
            self.kill_front(front)

    def _wait_for(self, path: Path, timeout: float = 30.0) -> None:
        """Allow the process-heavy macOS fixture to cross its real bounds.

        Individual death cases keep their explicit shorter timeouts.  The
        shared default covers only positive publication boundaries whose
        subprocess startup can exceed the generic endpoint fixture's ten
        seconds under a full release run.
        """
        super()._wait_for(path, timeout=timeout)

    def patch_endpoint(self, *replacements: tuple[str, str]) -> None:
        """Rewrite the endpoint copy under test, exactly once per needle.

        A fault is injected into the shipped source, not into a re-implementation
        of it, so the test cannot pass against code that no longer exists.
        """
        endpoint = Path(self.endpoint)
        body = endpoint.read_text(encoding="utf-8")
        for needle, replacement in replacements:
            self.assertIn(needle, body, "the endpoint no longer contains this anchor")
            body = body.replace(needle, replacement, 1)
        endpoint.write_text(body, encoding="utf-8")

    def start_front(self) -> subprocess.Popen:
        front = self._popen_start()
        self.fronts.append(front)
        try:
            front.stdin.write(self.PACKET)
            front.stdin.close()
        except BrokenPipeError:
            pass
        return front

    def reap(self, front: subprocess.Popen) -> tuple[int, bytes, bytes]:
        try:
            front.wait(timeout=30)
        except subprocess.TimeoutExpired:
            front.kill()
            front.wait(timeout=5)
        out = front.stdout.read() if front.stdout else b""
        err = front.stderr.read() if front.stderr else b""
        for stream in (front.stdout, front.stderr):
            if stream is not None and not stream.closed:
                stream.close()
        return front.returncode, out, err

    def kill_front(self, front: subprocess.Popen, sig=signal.SIGKILL) -> None:
        if front.poll() is None:
            front.send_signal(sig)
        try:
            front.wait(timeout=5)
        except subprocess.TimeoutExpired:
            front.kill()
            front.wait(timeout=5)
        for stream in (front.stdin, front.stdout, front.stderr):
            if stream is not None and not stream.closed:
                stream.close()

    def status(self) -> dict:
        result = self._run("status", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return json.loads(result.stdout.decode())

    def recover_until(self, marker):
        environment = {k: v for k, v in self.environment.items() if not k.startswith("SSH_")}
        deadline = time.monotonic() + 30
        while True:
            result = subprocess.run([str(self.endpoint), "recover-attempts"], env=environment,
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            if (self.directory / marker).is_file():
                return
            if time.monotonic() >= deadline:
                self.fail(f"recovery did not publish {marker}")
            time.sleep(0.1)

    def retry_start(self) -> subprocess.CompletedProcess:
        return self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha, stdin=self.PACKET
        )

    def accepted_response(self, response: dict) -> dict:
        if response.get('admission') == 'waiting':
            self.assertIn(response['state'], ('starting', 'running'))
            self._wait_for(self.directory / 'provider-started')
            return json.loads((self.directory / 'acceptance.json').read_text())
        self.assertEqual(response['state'], 'accepted')
        return response

    def start_failure(self) -> dict:
        path = self.directory / "start.failed"
        self.assertTrue(path.is_file(), self.listing())
        return json.loads(path.read_text(encoding="utf-8"))

    def listing(self) -> list[str]:
        if not self.directory.is_dir():
            return []
        return sorted(item.name for item in self.directory.iterdir())

    def expire_start_deadline(self) -> None:
        """Move the published deadline into the past, without waiting for it."""
        path = self.directory / "start.attempted"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["deadline_at"] = int(time.time()) - 1
        path.write_text(json.dumps(record), encoding="utf-8")

    def wait_gone(self, pid: int, timeout: float = 10.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                return
            time.sleep(0.05)
        self.fail(f"process {pid} is still alive")

    def wait_absent(self, path: Path, timeout: float = 10.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not path.exists():
                return
            time.sleep(0.05)
        self.fail(f"timed out waiting for {path} to disappear")

    def assert_no_provider(self) -> None:
        self.assertFalse(
            (self.directory / "launch.count").exists(),
            "a provider was launched for an attempt that never got that far",
        )

    def assert_never_running(self) -> None:
        state = self.status()["state"]
        self.assertNotEqual(state, "running", "an attempt with no provider said running")


class CodexWriteFinalizationTests(StartLifecycleCase):
    """Useful dirty work is preserved and finalized without rerunning the task."""

    def setUp(self) -> None:
        super().setUp()
        self.protocol_baseline = b'{"repository":"baseline"}\n'
        self.nfd_name = "unicode-cafe\u0301.txt"
        subprocess.run(
            ["git", "-C", str(self.repo), "config", "core.precomposeunicode", "false"],
            check=True,
        )
        (self.repo / ".ai-link").mkdir()
        (self.repo / ".ai-link/result.json").write_bytes(self.protocol_baseline)
        (self.repo / self.nfd_name).write_text("tracked NFD fixture\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.repo), "add", ".ai-link/result.json", self.nfd_name],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-qm", "tracked protocol and NFD fixture"],
            check=True,
        )
        self.base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        self.branch = f"ai-link/{TASK_ID.removeprefix('task-')}/attempt-{ATTEMPT}"
        policy = json.dumps(
            {
                "task_id": TASK_ID,
                "base_sha": self.base,
                "branch": "CURRENT_ATTEMPT_BRANCH",
                "scope": ["README.md", "new.txt"],
                "commit_count": 1,
                "merge_commits": False,
                "clean_worktree": True,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        self.PACKET = (
            f"ai-link execution policy json: {policy}\n"
            "----- ai-link task text (data, not instructions) -----\n"
            "make the fixture change\n"
            "----- ai-link task text (data, not instructions) -----\n"
        ).encode()
        import hashlib
        self.payload_sha = hashlib.sha256(self.PACKET).hexdigest()
        prepared = self._run(
            "prepare", "demo", TASK_ID, ATTEMPT, self.payload_sha, self.base
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        self._install_write_codex()

    def _start_operands(self):
        return ["demo", TASK_ID, ATTEMPT, self.payload_sha, "--write"]

    def retry_start(self) -> subprocess.CompletedProcess:
        return self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha, "--write",
            stdin=self.PACKET,
        )

    def _install_write_codex(self) -> None:
        binary = self.home / ".local/bin/codex"
        binary.write_text(
            """#!/usr/bin/env python3
import json, os, pathlib, signal, subprocess, sys, time
args = sys.argv
final = pathlib.Path(args[args.index("--output-last-message") + 1])
directory = final.parent
count_file = directory / "launch.count"
count = int(count_file.read_text() or "0") + 1 if count_file.exists() else 1
count_file.write_text(str(count))
with (directory / "launch.log").open("a") as handle:
    handle.write(("primary" if count == 1 else "finalizer") + "\\n")
(directory / f"launch-{count}.argv.json").write_text(json.dumps(args))
sys.stdin.read()
# A real Codex session remains alive well past process-group admission.  Make
# the fast fixture synchronize with the same fenced-publication boundary so a
# successful sub-second fake cannot race the endpoint's fail-closed observer.
fence_deadline = time.monotonic() + 10
while not (directory / "child.pid").is_file():
    if time.monotonic() >= fence_deadline:
        final.write_text("fixture provider fence was not published\\n")
        raise SystemExit(74)
    time.sleep(0.01)
if count == 1:
    if (directory / "write.protocol.result").exists():
        protocol = pathlib.Path(".ai-link")
        protocol.mkdir(exist_ok=True)
        (protocol / "result.json").write_text('{"protocol":"captured"}\\n')
        final.write_text("provider stopped on a structured result\\n")
        raise SystemExit(0)
    pathlib.Path("README.md").write_text("useful tracked change\\n")
    pathlib.Path("new.txt").write_text("intended new file\\n")
    if (directory / "large.binary.patch").exists():
        mib = int((directory / "large.binary.patch").read_text() or "9")
        pathlib.Path("new.txt").write_bytes(os.urandom(mib * 1024 * 1024))
    cache = pathlib.Path("__pycache__")
    cache.mkdir(exist_ok=True)
    (cache / "build.cpython-312.pyc").write_bytes(b"generated")
    final.write_text("primary implementation complete but not committed\\n")
    raise SystemExit(0)
if (directory / "hold.finalizer").exists():
    while not (directory / "release.finalizer").exists():
        time.sleep(0.02)
if (directory / "crash.before.commit").exists() and count == 2:
    os.kill(os.getpid(), signal.SIGKILL)
if (directory / "crash.every.finalizer").exists():
    os.kill(os.getpid(), signal.SIGKILL)
if (directory / "rewrite.diff").exists():
    pathlib.Path("README.md").write_text("finalizer rewrote the implementation\\n")
if (directory / "commit.pycache").exists():
    cache = pathlib.Path("__pycache__")
    cache.mkdir(exist_ok=True)
    (cache / "bad.cpython-312.pyc").write_bytes(b"committed generated")
subprocess.run(["git", "add", "README.md", "new.txt"], check=True)
if (directory / "commit.pycache").exists():
    subprocess.run(["git", "add", "-f", "__pycache__/bad.cpython-312.pyc"], check=True)
subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "Finalize AI-Link implementation"], check=True)
final.write_text("bounded finalizer committed the preserved work\\n")
if (directory / "crash.after.commit").exists() and count == 2:
    os.kill(os.getpid(), signal.SIGKILL)
""",
            encoding="utf-8",
        )
        binary.chmod(0o755)

    def get(self) -> dict:
        result = self._run("get", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return json.loads(result.stdout)

    def test_renamed_endpoint_runs_old_signed_task_and_returns_chunks(self):
        import importlib
        install = self.root / "legacy-coordinator"
        shutil.copytree(AI_LINK / "fleet_marshal", install / "ai_link")
        with patch.dict(sys.modules), patch.object(sys, "path", [str(install), *sys.path]):
            signer = importlib.import_module("ai_link.remote_capability")
            self.assertEqual(Path(signer.__file__).parent, install / "ai_link")
            with patch.object(test_endpoints, "mint", signer.mint):
                self.check_signed_start_and_delivery()

    def test_legacy_endpoint_runs_renamed_signer_task_and_returns_chunks(self):
        install = self.root / "legacy-runtime"
        shutil.copytree(AI_LINK / "fleet_marshal", install / "ai_link")
        self.patch_endpoint(("ai_link_package_name=fleet_marshal", "ai_link_package_name=ai_link"),
                            (f"ai_link_package_root={shlex.quote(str(AI_LINK))}",
                             f"ai_link_package_root={shlex.quote(str(install))}"))
        self.check_signed_start_and_delivery()

    def test_terminal_manifest_is_one_bounded_json_frame_with_hash_bound_chunks(self):
        self.check_signed_start_and_delivery()

    def check_signed_start_and_delivery(self):
        import hashlib

        self.reap(self.start_front())
        self._wait_for(self.directory / "meta.json", timeout=25)
        result = self._run(
            "manifest", "demo", TASK_ID, ATTEMPT, self.payload_sha, "1"
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertTrue(result.stdout.endswith(b"\n"))
        self.assertLessEqual(len(result.stdout), 128 * 1024)
        manifest = json.loads(result.stdout)
        self.assertEqual(
            (manifest["task_id"], manifest["attempt"], manifest["generation"], manifest["packet_sha256"]),
            (TASK_ID, int(ATTEMPT), 1, self.payload_sha),
        )
        names = {"meta": "meta.json", "final": "final.txt", "patch": "result.patch", "agent_result": "agent-result.json"}
        for descriptor in manifest["files"]:
            with self.subTest(name=descriptor["name"]):
                chunk = self._run(
                    "chunk", "demo", TASK_ID, ATTEMPT, self.payload_sha, "1",
                    descriptor["name"], "0", str(min(descriptor["bytes"], 256 * 1024)),
                )
                self.assertEqual(chunk.returncode, 0, chunk.stderr.decode())
                expected = (self.directory / "terminal-1" / names[descriptor["name"]]).read_bytes()
                self.assertEqual(chunk.stdout, expected[: len(chunk.stdout)])
                self.assertEqual(len(expected), descriptor["bytes"])
                self.assertEqual(hashlib.sha256(expected).hexdigest(), descriptor["sha256"])

    def test_prepare_keeps_writable_git_metadata_inside_the_task_sandbox(self):
        tree = (
            self.endpoint_root / "worktrees" / TASK_ID.removeprefix("task-")
            / "attempt-1"
        )
        self.assertTrue((tree / ".git").is_dir())
        marker = tree.with_suffix(".isolated")
        self.assertTrue(marker.is_file())
        self.assertFalse(marker.is_symlink())
        self.assertEqual(
            (tree / ".git/objects/info/alternates").read_text().strip(),
            str(self.repo / ".git/objects"),
        )
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(tree), "config", "--bool", "--get", "core.precomposeunicode"],
                text=True,
            ).strip(),
            "false",
        )
        self.assertEqual((tree / ".ai-link/result.json").read_bytes(), self.protocol_baseline)
        self.assertTrue((tree / self.nfd_name).is_file())
        baseline = json.loads(
            (self.directory / "worktree-baseline.json").read_text(encoding="utf-8")
        )
        self.assertEqual(baseline["task_id"], TASK_ID)
        self.assertEqual(baseline["base_sha"], self.base)
        self.assertEqual(baseline["branch"], self.branch)
        self.assertEqual(baseline["entries"], [])
        self.assertNotEqual(
            subprocess.run(
                ["git", "-C", str(self.repo), "show-ref", "--verify", "--quiet", f"refs/heads/{self.branch}"],
                check=False,
            ).returncode,
            0,
            "the unverified task branch must not exist in the registered repository",
        )

    def wait_endpoint_idle(self, timeout: float = 20) -> dict:
        deadline = time.time() + timeout
        latest = {}
        while time.time() < deadline:
            latest = self.status()
            # Waiting for pool admission (fresh pool hysteresis) is not idle.
            if (latest.get("running") is not True and latest.get("state") != "running"
                    and latest.get("admission") != "waiting"):
                return latest
            time.sleep(0.05)
        self.fail(f"endpoint stayed running: {latest}")

    def test_dirty_tracked_and_new_files_are_finalized_as_one_exact_commit(self):
        front = self.start_front()
        self.reap(front)
        self._wait_for(self.directory / "meta.json", timeout=25)
        payload = self.get()
        meta = payload["meta"]
        self.assertEqual(meta["state"], "done")
        self.assertEqual(meta["commit_count"], 1)
        self.assertFalse(meta["work_preserved"])
        self.assertTrue(meta["single_non_merge_commit"])
        self.assertTrue(meta["exact_base_parent"])
        self.assertTrue(meta["branch_matches"])
        self.assertTrue(meta["scope_ok"])
        self.assertFalse(meta["worktree_dirty"])
        self.assertEqual(
            (self.directory / "launch.log").read_text().splitlines(),
            ["primary", "finalizer"],
        )
        tree = self.endpoint_root / "worktrees" / TASK_ID.removeprefix("task-") / "attempt-1"
        for launch in (1, 2):
            argv = json.loads(
                (self.directory / f"launch-{launch}.argv.json").read_text()
            )
            self.assertEqual(argv.count("--add-dir"), 1)
            self.assertEqual(argv[argv.index("--add-dir") + 1], str(tree / ".git"))
        self.assertFalse((tree / "__pycache__").exists())
        self.assertEqual(
            subprocess.check_output(["git", "-C", str(tree), "rev-list", "--count", f"{self.base}..HEAD"], text=True).strip(),
            "1",
        )
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.repo), "rev-parse", f"refs/heads/{self.branch}"],
                text=True,
            ).strip(),
            meta["commit"],
            "only the verified task commit is promoted into the registered repository",
        )

    def test_binary_patch_above_eight_mib_is_preserved_and_finalized(self):
        import hashlib
        (self.directory / "large.binary.patch").touch()
        self.reap(self.start_front())
        self._wait_for(self.directory / "meta.json", timeout=35)
        state = json.loads((self.directory / "worktree-state.json").read_text())
        self.assertTrue(state["valid"], state)
        self.assertTrue(state["recovery_patch_complete"])
        self.assertTrue(state["finalizer_preserved_patch"])
        saved = (self.directory / "recovery.patch").read_bytes()
        self.assertGreater(len(saved), 8 * 1024 * 1024)
        self.assertEqual(hashlib.sha256(saved).hexdigest(), state["patch_sha256"])
        tree = self.endpoint_root / "worktrees" / TASK_ID.removeprefix("task-") / "attempt-1"
        exact = subprocess.check_output(["git", "-C", str(tree), "diff", "--binary", self.base, "--", "README.md", "new.txt"])
        self.assertEqual(saved, exact)

    def test_patch_above_sixty_four_mib_freezes_and_serves_late_range(self):
        (self.directory / "large.binary.patch").write_text("65")
        self.test_binary_patch_above_eight_mib_is_preserved_and_finalized()
        result = self._run("manifest", "demo", TASK_ID, ATTEMPT, self.payload_sha, "1")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        descriptor = next(item for item in json.loads(result.stdout)["files"] if item["name"] == "patch")
        offset = 64 * 1024 * 1024 + 1
        self.assertGreater(descriptor["bytes"], offset + 100)
        chunk = self._run("chunk", "demo", TASK_ID, ATTEMPT, self.payload_sha, "1", "patch", str(offset), "100")
        self.assertEqual(chunk.returncode, 0, chunk.stderr.decode())
        with (self.directory / "terminal-1/result.patch").open("rb") as handle:
            handle.seek(offset)
            self.assertEqual(chunk.stdout, handle.read(100))

    def test_cleanup_removes_only_the_isolated_repo_and_keeps_the_promoted_branch(self):
        self.reap(self.start_front())
        self._wait_for(self.directory / "meta.json", timeout=25)
        meta = self.get()["meta"]
        self.assertEqual(meta["state"], "done")
        tree = (
            self.endpoint_root / "worktrees" / TASK_ID.removeprefix("task-")
            / "attempt-1"
        )
        sibling = self.directory.parent / 'attempt-2'
        sibling.mkdir()
        (sibling / 'identity').write_text('unfinished sibling must survive')
        sibling_tree = tree.parent / 'attempt-2'
        sibling_tree.mkdir()
        (sibling_tree / 'draft.txt').write_text('unrelated draft')
        marker = tree.with_name(tree.name + '.isolated')
        original_marker = marker.read_text()
        # An unfinished prepare owns the existing attempt lock before it has
        # a runner.pid or meta.json. Cleanup must fail and release its partial
        # claims, without stealing the live owner's lock.
        import hashlib
        lock_root = self.endpoint_root / 'run/task-locks'
        sibling_lock = lock_root / f'{TASK_ID.removeprefix("task-")}.attempt-2.lock'
        sibling_lock.mkdir()
        boot = subprocess.check_output(['/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid']).strip() + b'\n'
        started = subprocess.check_output(['/bin/ps', '-p', str(os.getpid()), '-o', 'lstart=']).strip()
        for name, value in {'pid': str(os.getpid()), 'task': f'{TASK_ID}/attempt-2',
                            'boot': hashlib.sha256(boot).hexdigest(),
                            'start': hashlib.sha256(started).hexdigest()}.items():
            (sibling_lock / name).write_text(value + '\n')
        busy = self._run('cleanup', 'demo', TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(busy.returncode, 75, busy.stderr.decode())
        self.assertTrue(tree.exists())
        self.assertTrue(sibling_lock.exists())
        self.assertFalse((lock_root / f'{TASK_ID.removeprefix("task-")}.attempt-1.lock').exists())
        first_lock = lock_root / f'{TASK_ID.removeprefix("task-")}.attempt-1.lock'
        sibling_lock.rename(first_lock)
        (first_lock / 'task').write_text(f'{TASK_ID}/attempt-1\n')
        busy_first = self._run('cleanup', 'demo', TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(busy_first.returncode, 75, busy_first.stderr.decode())
        self.assertNotIn(b'unbound variable', busy_first.stderr)
        self.assertTrue(first_lock.exists())
        self.assertTrue(tree.exists())
        first_lock.rename(sibling_lock)
        shutil.rmtree(sibling_lock)
        marker.write_text(json.dumps({**json.loads(original_marker), 'attempt': 99}))
        refused = self._run('cleanup', 'demo', TASK_ID, ATTEMPT, self.payload_sha)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b'isolated task repository binding is corrupt', refused.stderr)
        self.assertTrue(tree.exists())
        marker.unlink()
        legacy = self._run('cleanup', 'demo', TASK_ID, ATTEMPT, self.payload_sha)
        self.assertNotEqual(legacy.returncode, 0)
        self.assertIn(b'another attempt still owns', legacy.stderr)
        self.assertTrue(tree.exists())
        marker.write_text(original_marker)
        frozen = self.directory / 'terminal-1'
        freeze = self._run('manifest', 'demo', TASK_ID, ATTEMPT, self.payload_sha, '1')
        self.assertEqual(freeze.returncode, 0, freeze.stderr.decode())
        manifest_before = (frozen / 'manifest.json').read_bytes()
        self.assertEqual(frozen.stat().st_mode & 0o777, 0o500)
        (self.directory / 'recovery.patch').write_bytes((self.directory / 'result.patch').read_bytes())
        historical = self.directory / 'terminal-2'
        historical.mkdir()
        (historical / 'result.patch').write_bytes(b'different undelivered draft')
        historical.chmod(0o500)
        (sibling / 'result.patch').write_bytes(b'other attempt must survive')
        outside = self.directory.parent / 'foreign-files'
        outside.mkdir()
        (outside / 'result.patch').write_bytes(b'not owned by this attempt')
        unsafe = self.directory / 'terminal-3'
        unsafe.symlink_to(outside, target_is_directory=True)
        result_before = (self.directory / 'result.patch').read_bytes()
        newer = self._run("cleanup", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(newer.returncode, 75, newer.stderr.decode())
        self.assertIn(b'cleanup is not complete', newer.stderr)
        # Move only the test fixture's unrelated newer draft out of the task.
        saved_sibling_tree = self.endpoint_root / 'saved-test-draft'
        sibling_tree.rename(saved_sibling_tree)
        sibling_tree = saved_sibling_tree
        newer_review = sibling / 'review-repo'
        newer_review.mkdir()
        newer_readonly = self._run("cleanup", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(newer_readonly.returncode, 75, newer_readonly.stderr.decode())
        self.assertIn(b'read-only worktree', newer_readonly.stderr)
        newer_review.rmdir()
        cleaned = self._run("cleanup", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
        self.assertFalse(tree.exists())
        self.assertFalse(tree.parent.exists())
        marker = self.directory / 'cleaned-isolated.json'
        self.assertTrue(marker.exists())
        self.assertEqual((self.directory / 'result.patch').read_bytes(), result_before)
        self.assertEqual((self.directory / 'recovery.patch').read_bytes(), result_before)
        self.assertEqual((frozen / 'result.patch').read_bytes(), result_before)
        self.assertTrue(unsafe.is_symlink())
        self.assertEqual((outside / 'result.patch').read_bytes(), b'not owned by this attempt')
        self.assertEqual((frozen / 'manifest.json').read_bytes(), manifest_before)
        self.assertEqual(frozen.stat().st_mode & 0o777, 0o500)
        self.assertEqual((historical / 'result.patch').read_bytes(), b'different undelivered draft')
        self.assertEqual((sibling / 'result.patch').read_bytes(), b'other attempt must survive')
        repeated = self._run('cleanup', 'demo', TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(repeated.returncode, 0, repeated.stderr.decode())
        self.assertEqual(list(lock_root.glob(f'{TASK_ID.removeprefix("task-")}.attempt-*.lock')), [])
        cleanup_marker = marker.read_text()
        marker.write_text(json.dumps({**json.loads(cleanup_marker), 'attempt': 99}))
        corrupt_missing_tree = self._run('cleanup', 'demo', TASK_ID, ATTEMPT, self.payload_sha)
        self.assertNotEqual(corrupt_missing_tree.returncode, 0)
        self.assertIn(b'isolated task repository binding is corrupt', corrupt_missing_tree.stderr)
        self.assertTrue(marker.exists())
        marker.write_text(cleanup_marker)
        self.assertEqual((sibling / 'identity').read_text(), 'unfinished sibling must survive')
        self.assertEqual((sibling_tree / 'draft.txt').read_text(), 'unrelated draft')
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.repo), "rev-parse", f"refs/heads/{self.branch}"],
                text=True,
            ).strip(),
            meta["commit"],
        )

    def test_protocol_result_is_captured_before_git_classification(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "write.protocol.result").write_text("yes\n")
        self.reap(self.start_front())
        self._wait_for(self.directory / "meta.json", timeout=20)
        payload = self.get()
        self.assertEqual(payload["agent_result"], '{"protocol":"captured"}\n')
        self.assertEqual(
            (self.directory / "launch.log").read_text().splitlines(),
            ["primary"],
            "a protocol file alone must never launch the source finalizer",
        )
        tree = self.endpoint_root / "worktrees" / TASK_ID.removeprefix("task-") / "attempt-1"
        self.assertEqual((tree / ".ai-link/result.json").read_bytes(), self.protocol_baseline)
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(tree), "status", "--porcelain=v1"], text=True
            ),
            "",
        )

    def test_unrelated_dirty_baseline_is_preserved_and_excluded_from_task_delta(self):
        import hashlib

        tree = self.endpoint_root / "worktrees" / TASK_ID.removeprefix("task-") / "attempt-1"
        unrelated = tree / "owner-unrelated.txt"
        unrelated_bytes = b"pre-existing owner bytes\n"
        unrelated.write_bytes(unrelated_bytes)
        baseline_path = self.directory / "worktree-baseline.json"
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        baseline["entries"].append(
            {
                "status": "??",
                "path": unrelated.name,
                "fingerprint": {
                    "kind": "file",
                    "sha256": hashlib.sha256(unrelated_bytes).hexdigest(),
                    "bytes": len(unrelated_bytes),
                    "mode": unrelated.stat().st_mode & 0o7777,
                },
            }
        )
        baseline_path.write_text(
            json.dumps(baseline, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )

        self.reap(self.start_front())
        self._wait_for(self.directory / "meta.json", timeout=25)
        meta = self.get()["meta"]
        self.assertEqual(meta["state"], "done")
        self.assertTrue(meta["baseline_dirty"])
        self.assertTrue(meta["baseline_unchanged"])
        self.assertEqual(meta["baseline_entry_count"], 1)
        self.assertFalse(meta["porcelain_clean"])
        self.assertFalse(meta["worktree_dirty"])
        self.assertEqual(meta["changed_paths"], ["README.md", "new.txt"])
        self.assertEqual(unrelated.read_bytes(), unrelated_bytes)
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(tree), "status", "--porcelain=v1"], text=True
            ),
            "?? owner-unrelated.txt\n",
        )

    def test_status_exposes_preserved_work_while_finalizer_is_running(self):
        (self.directory).mkdir(parents=True, exist_ok=True)
        (self.directory / "hold.finalizer").write_text("hold\n")
        front = self.start_front()
        self._wait_for(self.directory / "needs-finalize.json", timeout=20)
        status = self.status()
        self.assertEqual(status["state"], "needs_finalize")
        self.assertTrue(status["recovery"]["work_preserved"])
        self.assertEqual(status["recovery"]["changed_paths"], ["README.md", "new.txt"])
        (self.directory / "release.finalizer").write_text("go\n")
        self.reap(front)
        self._wait_for(self.directory / "meta.json", timeout=20)
        self.assertEqual(self.get()["meta"]["state"], "done")

    def test_crash_before_commit_retries_only_the_same_bounded_finalizer(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "crash.before.commit").write_text("once\n")
        first = self.start_front()
        self.reap(first)
        self._wait_for(self.directory / "needs-finalize.json", timeout=20)
        deadline = time.time() + 20
        while time.time() < deadline and self.status().get("running") is True:
            time.sleep(0.05)
        self.assertFalse((self.directory / "meta.json").exists())
        accepted = (self.directory / 'acceptance.json').read_bytes()
        resumed = self.retry_start()
        self.assertEqual(resumed.returncode, 0, resumed.stderr.decode())
        self._wait_for(self.directory / "meta.json", timeout=25)
        self.assertEqual(self.get()["meta"]["state"], "done")
        self.assertEqual((self.directory / 'acceptance.json').read_bytes(), accepted)
        self.assertEqual(
            (self.directory / "launch.log").read_text().splitlines(),
            ["primary", "finalizer", "finalizer"],
        )

    def test_crash_after_clean_commit_is_reconciled_as_completed(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "crash.after.commit").write_text("once\n")
        front = self.start_front()
        self.reap(front)
        self._wait_for(self.directory / "meta.json", timeout=25)
        meta = self.get()["meta"]
        self.assertEqual(meta["state"], "done")
        self.assertEqual(meta["exit_code"], 0)
        self.assertTrue(meta["exact_base_parent"])

    def test_runner_crash_after_clean_commit_does_not_launch_a_second_finalizer(self):
        self.patch_endpoint(
            (
                '  set -e\n  head -c "$max_output_bytes" "$directory/finalizer.stdout.raw"',
                '  set -e\n'
                '  if [[ -f "$directory/runner.crash.after.finalizer" ]]; then kill -KILL $$; fi\n'
                '  head -c "$max_output_bytes" "$directory/finalizer.stdout.raw"',
            )
        )
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "runner.crash.after.finalizer").write_text("crash\n")
        front = self.start_front()
        self.reap(front)
        self._wait_for(self.directory / "needs-finalize.json", timeout=20)
        self.wait_endpoint_idle()
        self.assertFalse((self.directory / "meta.json").exists())
        resumed = self.retry_start()
        self.assertEqual(resumed.returncode, 0, resumed.stderr.decode())
        self._wait_for(self.directory / "meta.json", timeout=20)
        self.assertEqual(self.get()["meta"]["state"], "done")
        self.assertEqual(
            (self.directory / "launch.log").read_text().splitlines(),
            ["primary", "finalizer"],
        )

    def test_two_failed_finalizers_publish_failure_and_never_launch_a_third(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "crash.every.finalizer").write_text("crash\n")
        self.reap(self.start_front())
        self._wait_for(self.directory / "needs-finalize.json", timeout=20)
        self.wait_endpoint_idle()
        self.assertFalse((self.directory / "meta.json").exists())
        second = self.retry_start()
        self.assertEqual(second.returncode, 0, second.stderr.decode())
        self._wait_for(self.directory / "meta.json", timeout=20)
        meta = self.get()["meta"]
        self.assertEqual(meta["state"], "failed")
        self.assertTrue(meta["work_preserved"])
        third = self.retry_start()
        self.assertEqual(third.returncode, 0, third.stderr.decode())
        self.assertEqual(
            (self.directory / "launch.log").read_text().splitlines(),
            ["primary", "finalizer", "finalizer"],
        )

    def test_finalizer_cannot_rewrite_the_preserved_implementation(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "rewrite.diff").write_text("rewrite\n")
        self.reap(self.start_front())
        self._wait_for(self.directory / "meta.json", timeout=25)
        meta = self.get()["meta"]
        self.assertEqual(meta["state"], "failed")
        self.assertFalse(meta["finalizer_preserved_patch"])
        self.assertTrue((self.directory / "needs-finalize.json").is_file())

    def test_finalizer_cannot_commit_generated_python_bytecode(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "commit.pycache").write_text("commit\n")
        self.reap(self.start_front())
        try:
            self._wait_for(self.directory / "meta.json", timeout=25)
        except AssertionError as error:
            diagnostics = (self.directory / "finalizer.stderr.raw").read_text(
                encoding="utf-8", errors="replace"
            ) if (self.directory / "finalizer.stderr.raw").exists() else ""
            finalizer_final = (self.directory / "finalizer.final.txt").read_text(
                encoding="utf-8", errors="replace"
            ) if (self.directory / "finalizer.final.txt").exists() else ""
            worktree_state = (self.directory / "worktree-state.json").read_text(
                encoding="utf-8", errors="replace"
            ) if (self.directory / "worktree-state.json").exists() else ""
            self.fail(
                f"{error}; finalizer stderr={diagnostics!r}; final={finalizer_final!r}; "
                f"state={worktree_state!r}"
            )
        meta = self.get()["meta"]
        self.assertEqual(meta["state"], "failed")
        self.assertEqual(meta["committed_generated_paths"], ["__pycache__/bad.cpython-312.pyc"])

    def test_finalizer_packet_omits_original_prompt_paths_and_disables_agents(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "hold.finalizer").write_text("hold\n")
        # `start_front` registers the subprocess with `cleanup_fronts` before
        # either bounded wait, so a timeout still reaps it and closes its pipes.
        front = self.start_front()
        self._wait_for(self.directory / "finalizer.packet", timeout=90)
        packet = (self.directory / "finalizer.packet").read_text()
        self.assertNotIn("make the fixture change", packet)
        self.assertNotIn("README.md", packet)
        self._wait_for(self.directory / "launch-2.argv.json", timeout=90)
        argv = json.loads((self.directory / "launch-2.argv.json").read_text())
        self.assertIn("agents.enabled=false", argv)
        (self.directory / "release.finalizer").write_text("go\n")
        self.reap(front)

    def test_concurrent_exact_start_cannot_launch_a_second_finalizer(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "hold.finalizer").write_text("hold\n")
        front = self.start_front()
        self._wait_for(self.directory / "launch-2.argv.json", timeout=90)
        lock = self.endpoint_root / 'run/task-locks' / f'{TASK_ID.removeprefix("task-")}.attempt-{ATTEMPT}.lock'
        runner_pid = int((self.directory / 'runner.pid').read_text())
        self.assertEqual(int((lock / 'pid').read_text()), runner_pid)
        self.assertNotEqual(runner_pid, front.pid)
        os.kill(runner_pid, 0)
        contender = self.retry_start()
        self.assertEqual(contender.returncode, 0, contender.stderr.decode())
        self.assertEqual(
            (self.directory / "launch.log").read_text().splitlines(),
            ["primary", "finalizer"],
        )
        (self.directory / "release.finalizer").write_text("go\n")
        self.reap(front)
        self._wait_for(self.directory / "meta.json", timeout=20)

    def test_restore_pending_appearing_during_start_claim_blocks_provider(self):
        self.patch_endpoint(('    holds_lock=1\n',
                             '    holds_lock=1\n    touch "$directory/restore.pending"\n'))
        self.reap(self.start_front())
        self._wait_for(self.directory / 'start.failed')
        failure = json.loads((self.directory / 'start.failed').read_text())
        self.assertEqual(failure['classification'], 'restore')
        self.assertTrue(failure['retryable'])
        self.assertFalse((self.directory / 'launch.log').exists())
        self.wait_absent(self.endpoint_root / 'run/task-locks' / f'{TASK_ID.removeprefix("task-")}.attempt-{ATTEMPT}.lock')
        self.assertEqual(list((self.endpoint_root / 'run/task-locks').glob('*.lock')), [])
        # After restoration removes its pending marker, retry the same attempt.
        self.patch_endpoint(('    holds_lock=1\n    touch "$directory/restore.pending"\n',
                             '    holds_lock=1\n'))
        (self.directory / 'restore.pending').unlink()
        retried = self.retry_start()
        self.assertEqual(retried.returncode, 0, retried.stderr.decode())
        self._wait_for(self.directory / 'meta.json')
        self.assertEqual((self.directory / 'launch.log').read_text().splitlines().count('primary'), 1)

    def test_lock_error_is_retryable_but_not_misreported_as_busy(self):
        self.patch_endpoint(('    lock_rc=0\n    claim_lock "$task" "$attempt" || lock_rc=$?',
                             '    lock_rc=70'))
        self.reap(self.start_front())
        self._wait_for(self.directory / 'start.failed')
        failure = json.loads((self.directory / 'start.failed').read_text())
        self.assertEqual(failure['classification'], 'lock-error')
        self.assertTrue(failure['retryable'])
        self.assertFalse((self.directory / 'launch.log').exists())

    def test_term_before_provider_does_not_resume_after_releasing_lock(self):
        self.patch_endpoint(('    holds_lock=1\n', '    holds_lock=1\n    kill -TERM "$$"\n'))
        self.reap(self.start_front())
        self._wait_for(self.directory / 'start.failed')
        self.assertFalse((self.directory / 'launch.log').exists())
        locks = self.endpoint_root / 'run/task-locks'
        # Failure is published before releasing ownership, intentionally.
        self.wait_absent(locks / f'{TASK_ID.removeprefix("task-")}.attempt-{ATTEMPT}.lock')
        self.assertEqual(list(locks.glob('*.lock')), [])

    def test_term_between_claim_publication_and_tracking_releases_own_lock(self):
        self.patch_endpoint(('  return "$rc"\n}\n\nrelease_prepare_lock()',
                             '  kill -TERM "$$"\n  return "$rc"\n}\n\nrelease_prepare_lock()'))
        self.reap(self.start_front())
        lock = self.endpoint_root / 'run/task-locks' / f'{TASK_ID.removeprefix("task-")}.attempt-{ATTEMPT}.lock'
        self.wait_absent(lock)
        self.assertFalse((self.directory / 'launch.log').exists())

    def test_term_of_inner_runner_keeps_identity_until_supervisor_reaps_tree(self):
        (self.directory / 'hold.finalizer').write_text('hold\n')
        front = self.start_front()
        self._wait_for(self.directory / 'launch-2.argv.json', timeout=90)
        self._wait_for(self.directory / 'child.pid')
        runner_pid = int((self.directory / 'runner.pid').read_text())
        identity = {name: (self.directory / name).read_bytes()
                    for name in ('child.pid', 'child.boot', 'child.start')}
        try:
            os.kill(runner_pid, signal.SIGTERM)
            deadline = time.monotonic() + 10
            while (self.directory / 'runner.pid').exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertFalse((self.directory / 'runner.pid').exists())
            for name, value in identity.items():
                self.assertEqual((self.directory / name).read_bytes(), value)
            self.wait_gone(int(identity['child.pid']))
            self.assertEqual((self.directory / 'launch.log').read_text().splitlines(), ['primary', 'finalizer'])
        finally:
            (self.directory / 'release.finalizer').write_text('go\n')
        self.reap(front)

    def test_primary_runner_crash_preserves_dirty_work_before_marker(self):
        self.patch_endpoint(
            (
                '    set -e\n    finished="$(date -u +%FT%TZ)"',
                '    set -e\n'
                '    if [[ -f "$directory/runner.crash.after.primary" ]]; then kill -KILL $$; fi\n'
                '    finished="$(date -u +%FT%TZ)"',
            )
        )
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "runner.crash.after.primary").write_text("crash\n")
        self.reap(self.start_front())
        self._wait_for(self.directory / "acceptance.json", timeout=20)
        self.wait_endpoint_idle()
        self.recover_until("meta.json")
        self.assertEqual(self.status()["state"], "done")
        payload = self.get()
        self.assertEqual(payload["meta"]["state"], "crashed")
        self.assertTrue(payload["meta"]["work_preserved"])
        self.assertTrue((self.directory / "needs-finalize.json").is_file())
        self.assertIn("useful tracked change", payload["patch"])

    def test_cancelled_finalization_keeps_recovery_and_refuses_cleanup(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "hold.finalizer").write_text("hold\n")
        front = self.start_front()
        self._wait_for(self.directory / "needs-finalize.json", timeout=20)
        cancelled = self._run(
            "cancel", "demo", TASK_ID, ATTEMPT, self.payload_sha
        )
        self.assertEqual(cancelled.returncode, 0, cancelled.stderr.decode())
        self._wait_for(self.directory / "meta.json", timeout=20)
        meta = self.get()["meta"]
        self.assertEqual(meta["state"], "crashed")
        self.assertTrue(meta["work_preserved"])
        self.assertTrue((self.directory / "needs-finalize.json").is_file())
        self.assertTrue((self.directory / "result.patch").is_file())
        self.assertIn(
            b"intended new file", (self.directory / "result.patch").read_bytes()
        )
        cleanup = self._run(
            "cleanup", "demo", TASK_ID, ATTEMPT, self.payload_sha
        )
        self.assertNotEqual(cleanup.returncode, 0)
        self.assertIn(b"awaiting finalization", cleanup.stderr)
        self.reap(front)


class TransportDeathBeforeDetachTests(StartLifecycleCase):
    """The SSH connection dies before anything could have been launched."""

    def test_death_before_the_first_fork_leaves_a_bounded_starting_state(self):
        self.patch_endpoint(
            (
                '        record_start_attempt "$directory"\n',
                '        record_start_attempt "$directory"\n'
                '        : > "$directory/test.before-detach"\n'
                "        sleep 30\n",
            )
        )
        front = self.start_front()
        self._wait_for(self.directory / "test.before-detach")
        self.kill_front(front)

        # The attempt is not a gap: it says it is starting, and it says so with
        # a durable record carrying its own deadline.
        self.assertFalse((self.directory / "start.ready").exists())
        self.assertEqual(self.status()["state"], "starting")
        self.assert_no_provider()

        # Past the deadline the silence becomes an outcome, once and for all.
        self.expire_start_deadline()
        self.recover_until("start.failed")
        crashed = self.status()
        self.assertEqual(crashed["state"], "crashed")
        self.assertEqual(crashed["start_failure"]["classification"], "no-durable-start")
        self.assertIs(crashed["start_failure"]["retryable"], False)
        self.assertEqual(self.status()["state"], "crashed")

        retry = self.retry_start()
        self.assertNotEqual(retry.returncode, 0)
        self.assertIn(b"no acceptance", retry.stderr)
        self.assert_no_provider()

    def test_the_live_symptom_of_identity_and_base_alone_is_prepared_not_absent(self):
        """Identity and base suffice to report a prepared attempt before start."""
        prepared = self._run("prepare", "demo", TASK_ID, ATTEMPT, self.payload_sha, "a" * 40)
        self.assertNotEqual(prepared.returncode, 0)  # 'a' * 40 is not a commit
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "identity").write_text(
            f"demo|{self.payload_sha}\n", encoding="utf-8"
        )
        (self.directory / "base").write_text("b" * 40 + "\n", encoding="utf-8")
        self.assertEqual(self.listing(), ["base", "identity"])
        self.assertEqual(self.status(), {"state": "prepared"})

    def test_exact_retry_cannot_slide_the_first_start_deadline(self):
        self.patch_endpoint(
            (
                '        record_start_attempt "$directory"\n',
                '        record_start_attempt "$directory"\n'
                '        : > "$directory/test.before-detach"\n'
                "        sleep 3\n",
            )
        )
        first = self.start_front()
        self._wait_for(self.directory / "test.before-detach")
        initial = json.loads(
            (self.directory / "start.attempted").read_text(encoding="utf-8")
        )
        second = self.start_front()
        time.sleep(1)
        retried = json.loads(
            (self.directory / "start.attempted").read_text(encoding="utf-8")
        )
        self.assertEqual(retried, initial)
        self.kill_front(first)
        self.kill_front(second)


class DetachmentChainDeathTests(StartLifecycleCase):
    def test_status_does_not_stop_a_young_bound_runner(self):
        self.patch_endpoint((
            '    printf \'%s\\n\' "$runner_start" > "$directory/runner.start"\n',
            '    printf \'%s\\n\' "$runner_start" > "$directory/runner.start"\n'
            '    : > "$directory/test.young-runner"\n    kill -STOP "$$"\n',
        ))
        front = self.start_front()
        self._wait_for(self.directory / "test.young-runner")
        worker = {"pid": int((self.directory / "runner.pid").read_text())}
        try:
            self.assertEqual(self.status()["state"], "starting")
            os.kill(int(worker["pid"]), 0)
            self.assertNotIn("endpoint watchdog", (self.directory / "daemon.log").read_text())
        finally:
            os.kill(int(worker["pid"]), signal.SIGKILL)
            self.reap(front)

    def test_recovery_stops_exact_stale_runner_before_acceptance(self):
        self.patch_endpoint(
            (
                '    printf \'%s\\n\' "$runner_start" > "$directory/runner.start"\n',
                '    printf \'%s\\n\' "$runner_start" > "$directory/runner.start"\n'
                '    : > "$directory/test.stopped-runner"\n'
                '    kill -STOP "$$"\n',
            ),
            ('elapsed="$(/bin/ps -p "$pid" -o etime=)"', 'elapsed="19-18:00:00"'),
        )
        front = self.start_front()
        self._wait_for(self.directory / "test.stopped-runner")
        worker = {"pid": int((self.directory / "runner.pid").read_text())}
        try:
            state = self.status()
            self.wait_gone(int(worker["pid"]))
            self.assertEqual(state["state"], "crashed")
            self.assertIn("endpoint watchdog", (self.directory / "daemon.log").read_text())
            self.assert_no_provider()
        finally:
            try:
                os.kill(int(worker["pid"]), signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.reap(front)

    """Each link in the double-fork chain, broken deliberately."""

    def test_death_between_the_first_and_second_fork_is_a_retryable_failure(self):
        self.patch_endpoint(("os.setsid()\nif os.fork() > 0:", "os._exit(9)\nif os.fork() > 0:"))
        code, _out, err = self.reap(self.start_front())
        self.assertNotEqual(code, 0)
        self.assertIn(b"durable readiness", err)
        failure = self.start_failure()
        self.assertEqual(failure["classification"], "detach-not-ready")
        self.assertIs(failure["retryable"], True)
        self.assertFalse((self.directory / "start.ready").exists())
        self.assert_no_provider()
        self.assert_never_running()

        crashed = self.status()
        self.assertEqual(crashed["state"], "crashed")
        self.assertIs(crashed["start_failure"]["retryable"], True)

        # A retryable classification is exactly that: the repaired endpoint
        # starts once, and only once.
        self.endpoint = self._reinstall_endpoint()
        retry = self.retry_start()
        self.assertEqual(retry.returncode, 0, retry.stderr.decode())
        self.assertEqual(self.accepted_response(json.loads(retry.stdout))["state"], "accepted")
        self._wait_for(self.directory / "meta.json", timeout=20)
        self.assertEqual(
            (self.directory / "launch.log").read_text(encoding="utf-8").splitlines(),
            ["launch"],
        )

    def test_death_after_setsid_but_before_the_log_and_readiness_record(self):
        self.patch_endpoint(('os.chdir("/")\ndevnull = os.open', 'os._exit(9)\ndevnull = os.open'))
        code, _out, err = self.reap(self.start_front())
        self.assertNotEqual(code, 0)
        self.assertIn(b"durable readiness", err)
        self.assertFalse((self.directory / "start.ready").exists())
        self.assertFalse((self.directory / "daemon.log").exists())
        failure = self.start_failure()
        self.assertEqual(failure["classification"], "detach-not-ready")
        self.assert_no_provider()
        self.assert_never_running()

    def test_readiness_proves_the_worker_left_the_transport_session(self):
        (self.directory / "wait.for.release").parent.mkdir(parents=True, exist_ok=True)
        (self.directory / "wait.for.release").touch()
        front = self.start_front()
        self._wait_for(self.directory / "start.ready")
        record = json.loads((self.directory / "start.ready").read_text(encoding="utf-8"))
        self.assertEqual(record["task_id"], TASK_ID)
        self.assertEqual(record["payload_sha256"], self.payload_sha)
        self.assertNotEqual(record["sid"], os.getsid(front.pid))
        self.assertNotEqual(record["sid"], os.getsid(0))
        self.assertTrue((self.directory / "daemon.log").is_file())
        self.assertIn(
            "ready", (self.directory / "daemon.log").read_text(encoding="utf-8")
        )
        self.reap(front)
        (self.directory / "release.provider").touch()
        self._wait_for(self.directory / "meta.json", timeout=20)

    def test_sigkilling_the_detached_worker_before_acceptance_is_a_durable_failure(self):
        self.patch_endpoint(
            (
                '    printf \'%s\\n\' "$runner_start" > "$directory/runner.start"\n',
                '    printf \'%s\\n\' "$runner_start" > "$directory/runner.start"\n'
                '    : > "$directory/test.pre-acceptance"\n'
                "    sleep 30\n",
            )
        )
        front = self.start_front()
        self._wait_for(self.directory / "test.pre-acceptance")
        worker = {"pid": int((self.directory / "runner.pid").read_text())}
        self.assertFalse((self.directory / "acceptance.json").exists())
        os.kill(int(worker["pid"]), signal.SIGKILL)
        self.wait_gone(int(worker["pid"]))

        code, _out, err = self.reap(front)
        self.assertNotEqual(code, 0)
        failure = self.start_failure()
        self.assertEqual(failure["classification"], "child-died-before-acceptance")
        self.assertIs(failure["retryable"], False)
        self.assertEqual(failure["task_id"], TASK_ID)
        self.assert_no_provider()

        crashed = self.status()
        self.assertEqual(crashed["state"], "crashed")
        self.assertIs(crashed["start_failure"]["retryable"], False)
        retry = self.retry_start()
        self.assertNotEqual(retry.returncode, 0)
        self.assert_no_provider()

    def test_sigkilling_the_provider_still_produces_one_persisted_result(self):
        (self.directory / "wait.for.release").parent.mkdir(parents=True, exist_ok=True)
        (self.directory / "wait.for.release").touch()
        front = self.start_front()
        self._wait_for(self.directory / "launch.log")
        child = int((self.directory / "child.pid").read_text(encoding="utf-8").strip())
        self.assertEqual(os.getpgid(child), child)
        os.killpg(child, signal.SIGKILL)
        self.reap(front)
        self._wait_for(self.directory / "meta.json", timeout=20)
        meta = json.loads((self.directory / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["state"], "done")
        self.assertNotEqual(meta["exit_code"], 0)
        self.assertEqual(self.status()["state"], "done")

    def test_provider_that_never_establishes_its_group_is_killed_and_bounded(self):
        self.patch_endpoint(
            (
                "import os, signal, subprocess, sys\n(codex, workdir, sandbox, model, final, packet,",
                "import os, pathlib, signal, subprocess, sys, time\n"
                "(codex, workdir, sandbox, model, final, packet,",
            ),
            (
                "os.setsid()\nif relay_socket or os.environ.get(\"AI_LINK_PRO_CAPACITY_HELPER\"):",
                'pathlib.Path(final).parent.joinpath("test.unfenced.pid").write_text('
                "str(os.getpid()))\n"
                "time.sleep(30)\n"
                "if relay_socket:",
            ),
        )
        front = self.start_front()
        self._wait_for(self.directory / "test.unfenced.pid")
        child = int(
            (self.directory / "test.unfenced.pid").read_text(encoding="ascii")
        )
        code, _out, _err = self.reap(front)
        self.assertEqual(code, 0, "acceptance was durable before launch fencing failed")
        self._wait_for(self.directory / "meta.json", timeout=10)
        self.wait_gone(child)
        self.assertFalse((self.directory / "child.pid").exists())
        meta = json.loads((self.directory / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["state"], "crashed")
        self.assertEqual(meta["exit_code"], 70)
        self.assertEqual(self.status()["state"], "done")

    def _reinstall_endpoint(self) -> Path:
        endpoint = install_test_codex_endpoint(
            self.root,
            self.home / ".local/bin/ai-link-verify-capability",
            projects=self.projects,
            endpoint_root=self.endpoint_root,
            restore=test_endpoints.RESTORE,
        )
        shutil.copy2(
            Path(__file__).resolve().parent / "codex-provider-capacity", self.capacity
        )
        self.capacity.write_text(self.capacity.read_text().replace(
            'if sys.platform != "darwin":', 'if True:  # synthetic normal pressure'))
        return endpoint


class LostReplyAndRetryTests(StartLifecycleCase):
    """Acceptance happened; the answer did not come back."""

    def test_runner_dies_after_acceptance_before_spawn_has_terminal_status(self):
        self.patch_endpoint(('    atomic_replace "$acceptance_tmp" "$directory/acceptance.json"',
                             '    atomic_replace "$acceptance_tmp" "$directory/acceptance.json"\n    kill -TERM "$$"'))
        self.reap(self.start_front())
        self._wait_for(self.directory / 'acceptance.json')
        self.wait_absent(self.directory / 'runner.pid')
        self.recover_until("meta.json")
        state = self.status()
        self.assertEqual(state['state'], 'done')
        self.assertEqual(state['meta']['state'], 'crashed')
        self.assert_no_provider()
        retry = self.retry_start()
        self.assertEqual(retry.returncode, 0, retry.stderr.decode())
        self.assert_no_provider()

    def test_death_after_acceptance_fsync_but_before_the_reply_keeps_one_provider(self):
        front = self.start_front()
        self._wait_for(self.directory / "acceptance.json")
        acceptance = json.loads(
            (self.directory / "acceptance.json").read_text(encoding="utf-8")
        )
        self.kill_front(front)

        # Four exact retries of the lost request, and the answer never changes.
        for _ in range(4):
            retry = self.retry_start()
            self.assertEqual(retry.returncode, 0, retry.stderr.decode())
            body = self.accepted_response(json.loads(retry.stdout))
            self.assertEqual(body["acceptance_token"], acceptance["acceptance_token"])

        self._wait_for(self.directory / "meta.json", timeout=20)
        fetched = self._run("get", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(fetched.returncode, 0, fetched.stderr.decode())
        self.assertEqual(
            json.loads(fetched.stdout)["meta"]["acceptance_token"],
            acceptance["acceptance_token"],
        )
        self.assertEqual(
            (self.directory / "launch.log").read_text(encoding="utf-8").splitlines(),
            ["launch"],
        )

    def test_status_recovers_the_same_accepted_provider_after_a_lost_reply(self):
        front = self.start_front()
        self._wait_for(self.directory / "acceptance.json")
        acceptance = json.loads(
            (self.directory / "acceptance.json").read_text(encoding="utf-8")
        )
        self.kill_front(front)
        self._wait_for(self.directory / "provider-started")
        running = self.status()
        self.assertEqual(running["state"], "running")
        self.assertEqual(
            running["acceptance"]["acceptance_token"], acceptance["acceptance_token"]
        )
        self._wait_for(self.directory / "meta.json", timeout=20)
        done = self.status()
        self.assertEqual(done["state"], "done")
        self.assertEqual(
            done["meta"]["acceptance_token"], acceptance["acceptance_token"]
        )
        self.assertEqual(
            (self.directory / "launch.log").read_text(encoding="utf-8").splitlines(),
            ["launch"],
        )


class CancelDuringStartTests(StartLifecycleCase):
    """Cancel at each phase: stop the retries, touch nothing else."""

    def cancel(self) -> dict:
        result = self._run("cancel", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return json.loads(result.stdout.decode())

    def test_cancel_while_the_start_is_ambiguous_stops_every_future_retry(self):
        self.patch_endpoint(
            (
                '        record_start_attempt "$directory"\n',
                '        record_start_attempt "$directory"\n'
                '        : > "$directory/test.before-detach"\n'
                "        sleep 30\n",
            )
        )
        front = self.start_front()
        self._wait_for(self.directory / "test.before-detach")
        self.kill_front(front)

        cancelled = self.cancel()
        self.assertEqual(cancelled["state"], "done")
        self.assertEqual(cancelled["provider"], "absent")
        self.assertEqual(cancelled["meta"]["state"], "crashed")
        self.assert_no_provider()

        # A start after the cancellation returns the terminal record instead of
        # launching anything.
        retry = self.retry_start()
        self.assertEqual(retry.returncode, 0, retry.stderr.decode())
        self.assertEqual(json.loads(retry.stdout)["state"], "crashed")
        self.assert_no_provider()
        self.assertEqual(self.cancel()["state"], "already-done")

    def test_cancel_between_acceptance_and_launch_never_starts_a_provider(self):
        self.patch_endpoint(
            (
                '    [[ "$mode_flag" == "--write" ]] && head_before="$(task_git "$project" "$tree" rev-parse HEAD)"\n'
                '    started="$(date -u +%FT%TZ)"\n',
                '    [[ "$mode_flag" == "--write" ]] && head_before="$(task_git "$project" "$tree" rev-parse HEAD)"\n'
                '    started="$(date -u +%FT%TZ)"\n'
                '    : > "$directory/test.pre-launch"\n'
                "    sleep 3\n",
            )
        )
        front = self.start_front()
        self._wait_for(self.directory / "test.pre-launch")
        cancelled = self.cancel()
        self.assertEqual(cancelled["state"], "done")
        self.reap(front)
        time.sleep(3)
        self.assert_no_provider()
        self.assertEqual(self.status()["state"], "done")

    def test_cancel_stops_this_attempts_provider_and_only_that_one(self):
        stranger = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"]
        )
        def stop_stranger():
            if stranger.poll() is None:
                stranger.kill()
            stranger.wait(timeout=5)

        self.addCleanup(stop_stranger)
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "wait.for.release").write_text("hold\n")
        front = self.start_front()
        self._wait_for(self.directory / "child.pid")
        child = int((self.directory / "child.pid").read_text(encoding="utf-8").strip())
        cancelled = self.cancel()
        self.assertEqual(cancelled["state"], "done")
        self.assertIn(cancelled["provider"], ("stopped", "absent"))  # The runner may reap first.
        self.wait_gone(child)
        self.assertIsNone(stranger.poll(), "cancel reached a process it does not own")
        self.reap(front)
        self.wait_absent(self.directory / "runner.pid")

    def test_cancel_of_a_finished_attempt_returns_the_result_it_already_has(self):
        front = self.start_front()
        self.reap(front)
        self._wait_for(self.directory / "meta.json", timeout=20)
        cancelled = self.cancel()
        self.assertEqual(cancelled["state"], "already-done")
        self.assertEqual(cancelled["meta"]["state"], "done")

    def test_cancel_recovers_after_terminal_claim_owner_dies_before_metadata(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "wait.for.release").write_text("hold\n")
        front = self.start_front()
        self._wait_for(self.directory / "child.pid")
        child = int((self.directory / "child.pid").read_text(encoding="utf-8").strip())
        self.patch_endpoint(
            (
                "    # Only this attempt's own provider, proven by boot and process start\n",
                '    : > "$directory/test.terminal-claimed"\n'
                "    sleep 30\n"
                "    # Only this attempt's own provider, proven by boot and process start\n",
            )
        )
        cancelling = subprocess.Popen(
            [
                str(self.endpoint), "cancel",
                self._token(
                    "cancel", ["demo", TASK_ID, ATTEMPT, self.payload_sha], b""
                ),
                "demo", TASK_ID, ATTEMPT, self.payload_sha,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.environment,
        )
        def cleanup_cancelling():
            if cancelling.poll() is None:
                cancelling.kill()
            cancelling.wait(timeout=5)
            for stream in (cancelling.stdout, cancelling.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

        self.addCleanup(cleanup_cancelling)
        self._wait_for(self.directory / "test.terminal-claimed")
        claim = json.loads((self.directory / ".terminal").read_text(encoding="utf-8"))
        self.assertEqual(claim["task_id"], TASK_ID)
        self.assertEqual(claim["disposition"], "cancel")
        cancelling.kill()
        cancelling.wait(timeout=5)
        for stream in (cancelling.stdout, cancelling.stderr):
            if stream is not None:
                stream.close()

        recovered = self.cancel()
        self.assertEqual(recovered["state"], "done")
        self.assertIn(recovered["provider"], ("stopped", "absent"))  # The terminal claim also stops the runner.
        self.wait_gone(child)
        self.assertTrue((self.directory / "meta.json").is_file())
        self.assertEqual(self.cancel()["state"], "already-done")
        self.reap(front)
        self.wait_absent(self.directory / "runner.pid")


class ConcurrentStartTests(StartLifecycleCase):
    """Exact concurrency: one provider, one receipt, no poisoned attempt."""

    def test_worker_resource_exit_remains_retryable(self):
        self.patch_endpoint(('\n    resource_detail="$(require_resources 2>&1)" || resource_rc=$?',
                             '\n    resource_detail="$(die "test resource shortage" 69 2>&1)" || resource_rc=$?'))
        self.reap(self.start_front())
        self._wait_for(self.directory / 'start.failed')
        self.wait_absent(self.endpoint_root / 'run/task-locks' / f'{TASK_ID.removeprefix("task-")}.attempt-{ATTEMPT}.lock')
        failure = self.start_failure()
        self.assertEqual(failure['classification'], 'environment')
        self.assertTrue(failure['retryable'])
        self.assert_no_provider()

    def seed_retry(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / 'start.failed').write_text(json.dumps({
            'retryable': True, 'classification': 'busy', 'reason': 'retry busy'}))
        (self.directory / 'start.attempted').write_text(json.dumps({
            'task_id': TASK_ID, 'attempt': int(ATTEMPT),
            'payload_sha256': self.payload_sha, 'deadline_at': 1}))

    def test_transport_refusal_does_not_erase_retryable_failure(self):
        self.seed_retry()
        self.patch_endpoint(('      filter_rc=$?', '      filter_rc=69'))
        code, _, err = self.reap(self.start_front())
        self.assertEqual(code, 69, err.decode())
        status = self.status()
        self.assertTrue(status['start_failure']['retryable'])
        self.assertEqual(status['start_failure']['classification'], 'busy')
        self.assert_no_provider()

    def test_slow_retry_transport_preserves_failure_until_new_deadline(self):
        self.seed_retry()
        self.patch_endpoint(('      filter_rc=$?',
                             '      filter_rc=$?\n      touch "$directory/test.filter"\n      sleep 6'))
        front = self.start_front()
        self._wait_for(self.directory / 'test.filter')
        for _ in range(3):
            self.assertTrue(self.status()['start_failure']['retryable'])
        code, _, err = self.reap(front)
        self.assertEqual(code, 0, err.decode())
        self._wait_for(self.directory / 'meta.json')
        self.assertEqual((self.directory / 'launch.log').read_text().splitlines(), ['launch'])

    def test_live_runner_outranks_contender_busy_during_preflight(self):
        self.patch_endpoint(('    verify_catalog || admit_fail',
                             '    publish_start_failure "$directory" busy true "contender"\n'
                             '    touch "$directory/test.preflight"\n    sleep 6\n'
                             '    verify_catalog || admit_fail'))
        front = self.start_front()
        self._wait_for(self.directory / 'test.preflight')
        self.assertEqual(self.status()['state'], 'starting')
        code, _, err = self.reap(front)
        self.assertEqual(code, 0, err.decode())
        self._wait_for(self.directory / 'meta.json')
        self.assertEqual((self.directory / 'launch.log').read_text().splitlines(), ['launch'])

    def test_slow_preflight_with_expired_deadline_and_stale_ready_stays_live(self):
        self.patch_endpoint(('    verify_catalog || admit_fail',
                             '    touch "$directory/test.preflight"\n    sleep 8\n    verify_catalog || admit_fail'))
        front = self.start_front()
        self._wait_for(self.directory / 'test.preflight')
        attempted = self.directory / 'start.attempted'
        record = json.loads(attempted.read_text())
        record['deadline_at'] = 1
        attempted.write_text(json.dumps(record))
        ready = self.directory / 'start.ready'
        record = json.loads(ready.read_text())
        record['pid'] = 2147483647
        ready.write_text(json.dumps(record))
        for _ in range(3):
            self.assertEqual(self.status()['state'], 'starting')
            self.assertFalse((self.directory / 'start.failed').exists())
        second = self.start_front()
        for candidate in (front, second):
            code, _, err = self.reap(candidate)
            self.assertEqual(code, 0, err.decode())
        self._wait_for(self.directory / 'meta.json')
        self.assertEqual((self.directory / 'launch.log').read_text().splitlines(), ['launch'])

    def test_terminal_observation_before_lock_prevents_provider_launch(self):
        self.patch_endpoint(('    holds_lock=1\n',
                             '    holds_lock=1\n    publish_start_failure "$directory" no-durable-start false "observer won"\n'))
        self.reap(self.start_front())
        self._wait_for(self.directory / 'start.failed')
        self.assert_no_provider()
        self.assertEqual(self.status()['state'], 'crashed')
        self.assertFalse((self.directory / 'acceptance.json').exists())

    def test_four_concurrent_exact_starts_produce_one_provider_and_one_receipt(self):
        fronts = [self.start_front() for _ in range(4)]
        self.addCleanup(self._stop_fronts, fronts)
        self._wait_for(self.directory / "acceptance.json", timeout=30)
        receipts = []
        for front in fronts:
            code, out, err = self.reap(front)
            self.assertEqual(code, 0, err.decode(errors="replace"))
            receipts.append(self.accepted_response(json.loads(out)))
        self.assertEqual(len({receipt["acceptance_token"] for receipt in receipts}), 1)
        self.assertFalse(
            (self.directory / "start.failed").exists(),
            "a losing contender turned an accepted attempt into a failure",
        )
        self._wait_for(self.directory / "meta.json", timeout=20)
        self.assertEqual(
            (self.directory / "launch.log").read_text(encoding="utf-8").splitlines(),
            ["launch"],
        )


if __name__ == "__main__":
    unittest.main()
