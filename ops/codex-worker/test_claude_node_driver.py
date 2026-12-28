"""Exercise the fenced node driver with a fake CLI and the shared Git assessor."""

import hashlib
import json
import os
import runpy
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
DRIVER = HERE / "claude-node-driver.py"
TASK = "task-11111111-1111-4111-a111-111111111111"
BRANCH = "ai-link/11111111-1111-4111-a111-111111111111/attempt-1"
FAKE = """#!/usr/bin/env python3
import json, os, pathlib, re, subprocess, sys
args = sys.argv
os.chdir(args[args.index("--worktree") + 1])
prompt = sys.stdin.read()
action = prompt.splitlines()[-1]
if action in ("commit", "escape", "error"):
    path = "out" if action == "escape" else "allowed"
    pathlib.Path(path).write_text("work")
    subprocess.run(["git", "add", path], check=True)
    subprocess.run(["git", "commit", "-qm", "one commit"], check=True)
if action == "question":
    folder = pathlib.Path(".ai-link")
    folder.mkdir()
    (folder / "result.json").write_text(json.dumps({"status":"question"}))
model = args[args.index("--model") + 1]
if action == "unavailable":
    print(json.dumps({"type":"result", "is_error":True,
                      "errors":[f"There is an issue with the selected model ({model}). It may not exist or you may not have access to it."]}))
    sys.exit(1)
if action == "switched":
    model = "claude-haiku-5-5"
reply = prompt.split(": ")[-1].strip() if "--smoke" in args else action
print(json.dumps({"type":"result", "is_error":action=="error", "result":reply, "modelUsage":{model:{}}}))
"""


class ClaudeDriverTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tree = self.root / "tree"
        self.tree.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("checkout", "-qb", BRANCH)
        self.git("commit", "--allow-empty", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")
        self.cli = self.root / "fake"
        self.cli.write_text(FAKE)
        self.cli.chmod(0o755)
        self.packet = self.root / "packet.txt"
        self.final = self.root / "final.txt"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.tree, *args], text=True).strip()

    def write_packet(self, action, scope=("allowed",)):
        policy = dict(task_id=TASK, base_sha=self.base, branch="CURRENT_ATTEMPT_BRANCH",
                      scope=list(scope), commit_count=1, merge_commits=False, clean_worktree=True)
        self.packet.write_text("ai-link execution policy json: " + json.dumps(policy)
                               + "\n----- ai-link task text (data, not instructions) -----\n" + action)

    def launch(self, action, crash=False, model="claude-opus-5-5"):
        self.write_packet(action)
        args = [sys.executable, "-IB", DRIVER, "run", "--model", model,
                "--catalog", HERE / "ai-link-codex-catalog", "--profile", "{}", "--cli", self.cli, "--boundary", self.cli,
                "--access", "read-only" if action == "review" else "workspace-write",
                "--worktree", self.tree, "--final", self.final, "--packet", self.packet,
                "--stdout", self.root / "out.log", "--stderr", self.root / "err.log"]
        with subprocess.Popen(args) as proc:
            _, status = os.waitpid(proc.pid, os.WUNTRACED)
            self.assertTrue(os.WIFSTOPPED(status))
            proc.send_signal(signal.SIGKILL if crash else signal.SIGCONT)
            return proc.wait(timeout=15)

    def run_endpoint(self, script):
        result = subprocess.run(["/bin/bash", "-c", 'set -eu\nbranch_for() { echo "$branch"; }\n' + script],
                       env={**os.environ, "HOME": str(self.root), "tree": str(self.tree), "directory": str(self.root),
                           "head_before": self.base, "branch": BRANCH, "task": TASK, "attempt": "1",
                           "packet": str(self.packet), "payload_sha": hashlib.sha256(self.packet.read_bytes()).hexdigest(),
                           "AI_LINK_PACKAGE_ROOT": str(HERE.parent / "marshal"),
                           "AI_LINK_NODE_PROVIDER": "claude", "AI_LINK_PACKAGE_NAME": "fleet_marshal"},
                       capture_output=True, text=True, timeout=30)
        return result

    @staticmethod
    def endpoint_functions(source):
        def section(start, end):
            return source[source.index(start):source.index(end, source.index(start))]

        return "\n".join((
            section("assess_write_worktree() {", "\nwrite_needs_finalize() {"),
            section("json_field() {", "\n# Match a binding"),
            section("publish_file_once() {", "\n}\n") + "\n}\n",
        ))

    def assessment(self):
        endpoint = (HERE / "ai-link-codex-task").read_text()
        result = self.run_endpoint(self.endpoint_functions(endpoint) + '\nassess_write_worktree "$directory/state" "$directory"')
        self.assertEqual(result.returncode, 0, (self.root / "stderr.log").read_text())
        return json.loads((self.root / "state").read_text())

    def run_write_phase(self, phase):
        endpoint = (HERE / "ai-link-codex-task").read_text()
        if phase == "first":
            start = endpoint.index('    if [[ "$mode_flag" == "--write" ]]; then\n      capture_rc=0')
            end = endpoint.index('    else\n      if [[ "$mode_flag" == "--read-only-base" ]]; then', start)
            body = endpoint[start:end] + "\nfi\n"
        elif phase == "relaunch":
            start = endpoint.index('    if [[ -f "$directory/needs-finalize.json" ]]; then',
                                   endpoint.index("    # An exact start retry after a crash"))
            body = endpoint[start:endpoint.index('    acceptance_tmp=', start)]
        else:
            start = endpoint.index("write_crash_meta() {")
            body = endpoint[start:endpoint.index("\n# A poll reads persisted evidence.", start)]
            body += '\nwrite_crash_meta "$directory" "$task" demo "$attempt" "$payload_sha" token'
        acceptance = {"state": "accepted", "task_id": TASK}
        (self.root / "acceptance.json").write_text(json.dumps(acceptance))
        (self.root / "base").write_text(self.base)
        (self.root / "mode").write_text("write")
        result = self.run_endpoint(self.endpoint_functions(endpoint) + """
provider=claude mode_flag=--write project="$directory" rc=0 started=now finished=now
claim_terminal() { :; }
assert_terminal_claim() { :; }
remove_managed_launch_files() { :; }
capture_agent_result() { :; }
worktree_for() { echo "$directory/tree"; }
project_dir() { echo "$directory"; }
write_needs_finalize() { echo "unexpected finalization marker" >&2; exit 91; }
run_bounded_finalizer() { echo "unexpected finalizer launch" >&2; exit 92; }
promote_verified_branch() { echo "unexpected promotion" >&2; exit 93; }
publish_write_meta() { echo "unexpected result publication" >&2; exit 94; }
""" + body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((self.root / "meta.json").read_text()), {
            "state": "write_scope_refused", "acceptance": acceptance, "work_preserved": True,
        })
        self.assertFalse((self.root / "result.patch").exists())
        self.assertFalse((self.root / "needs-finalize.json").exists())

    def test_first_write_refuses_uncommitted_path_and_preserves_patch(self):
        self.write_packet("fixture")
        (self.tree / "allowed.bak").write_text("out of scope")
        self.run_write_phase("first")
        self.assertIn("allowed.bak", (self.root / "recovery.patch").read_text())
        self.assertEqual(self.git("rev-parse", "HEAD"), self.base)

    def test_needs_finalize_relaunch_reassesses_the_attempt_tree(self):
        self.write_packet("fixture")
        (self.tree / "allowed").write_text("in scope")
        marker = self.assessment()
        self.assertFalse(marker["scope_refused"])
        (self.root / "needs-finalize.json").write_text(json.dumps(marker))
        (self.tree / "out").write_text("out of scope")
        self.git("add", "out")
        self.run_write_phase("relaunch")
        self.assertIn("diff --git a/out b/out", (self.root / "recovery.patch").read_text())
        self.assertEqual(self.git("rev-parse", "HEAD"), self.base)

    def test_write_refuses_empty_signed_scope(self):
        self.write_packet("fixture", scope=())
        self.run_write_phase("first")

    def test_crash_recovery_refuses_out_of_scope_commit(self):
        self.assertEqual(self.launch("escape"), 0)
        self.run_write_phase("recovery")
        self.assertIn("diff --git a/out b/out", (self.root / "recovery.patch").read_text())

    def test_read_probe_requires_both_cli_denials(self):
        verify = runpy.run_path(str(DRIVER))["verify_read_denials"]
        denials = [{"tool_name": "Read", "tool_input": {"file_path": p}}
                   for p in ("/workspace/login-check", "/workspace/process-check")]
        verify({"permission_denials": denials})
        for response in ({}, {"permission_denials": denials[:1]},
                         {"permission_denials": [denials[0], dict(denials[1], tool_name="Edit")]}):
            with self.assertRaises(ValueError):
                verify(response)

    def test_health_enrollment_preserves_login_diagnostics(self):
        endpoint = (HERE / "ai-link-codex-task").read_text()
        start = endpoint.index("      smoke=false", endpoint.index('usage: health [enrollment]'))
        handler = endpoint[start:endpoint.index("      exit", start)]
        fake_driver = self.root / "smoke.py"
        fake_driver.write_text(
            'import os, pathlib, sys\n'
            'pathlib.Path(os.environ["state"]).write_text(os.environ["after"])\n'
            'sys.exit(int(os.environ["fixture_returncode"]))\n')
        status = self.root / "status"
        status.write_text('#!/bin/sh\nif [ "$1" = _health-profile ]; then echo \'{"login_profile":"share-login","login_user":"fixture","login_uid":1234,"shared_cli_warnings":["fixture warning"]}\'; else cat "$state"; fi\n')
        status.chmod(0o755)
        state = self.root / "state"
        env = {**os.environ, "state": str(state), "claude_boundary": str(status),
               "claude_driver": str(fake_driver)}
        helpers = """
die() { echo "$1" >&2; exit "$2"; }
disk_mb() { echo 100; }
json_field_from_binding() { echo '{}'; }
health_report() { echo '{"codex":"version","codex_rc":0}'; }
"""
        for rc, after, expected in ((75, "", "busy"), (70, "login_copy_missing", "login_copy_missing"),
                                    (0, "login_copy_invalid", "login_copy_invalid"), (0, "", None)):
            with self.subTest(rc=rc, after=after):
                state.write_text("")
                output = subprocess.check_output(
                    ["/bin/bash", "-ec", helpers + handler, "endpoint", "health", "enrollment"],
                    env={**env, "model": "claude-opus-5-5", "fixture_returncode": str(rc), "after": after})
                report = json.loads(output)
                self.assertEqual(report.get("claude_login_status"), expected)
                self.assertEqual((report["login_profile"], report["login_user"], report["login_uid"]),
                                 ("share-login", "fixture", 1234))
                self.assertEqual(report["shared_cli_warnings"], ["fixture warning"])
                self.assertEqual(report["auth_api_smoke"], expected is None)

    def test_one_commit(self):
        self.assertEqual(self.launch("commit"), 0)
        self.assertTrue(self.assessment()["valid"])
        self.assertEqual(self.final.read_text(), "commit")

    def test_rejects_out_of_scope_commit(self):
        self.assertEqual(self.launch("escape"), 0)
        state = self.assessment()
        self.assertFalse(state["valid"])
        self.assertEqual(state["scope_violations"], ["out"])
        self.assertTrue(state["scope_refused"])

    def test_exact_model_launch_and_refusals(self):
        model = "claude-sonnet-5-5"
        for action in ("unavailable", "switched"):
            with self.subTest(action=action):
                self.assertEqual(self.launch(action, model=model), 78)
                self.assertIn(model, (self.root / "err.log").read_text())
                self.assertFalse(self.final.exists())
                self.assertFalse(Path(str(self.final) + ".verified").exists())
        self.assertEqual(self.launch("review", model=model), 0)

    def test_question(self):
        self.assertEqual(self.launch("question"), 0)
        self.assertEqual(json.loads((self.tree / ".ai-link/result.json").read_text())["status"], "question")

    def test_crash_before_fence(self):
        self.assertLess(self.launch("commit", crash=True), 0)
        self.assertEqual(self.base, self.git("rev-parse", "HEAD"))
        self.assertFalse(self.final.exists())

    def test_error_json_fails_even_with_commit(self):
        self.assertNotEqual(self.launch("error"), 0)
        self.assertTrue(self.assessment()["valid"])
        self.assertFalse(Path(str(self.final) + ".verified").exists())

if __name__ == "__main__":
    unittest.main()
