"""Exercise both sides of the coordinator's session boundary.

Recorders stand in for the session CLI and Git so these tests can check which
arguments reach each tool and which requests the boundary refuses.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import errno
import hashlib
import inspect
import io
import json
import os
import pwd
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import datetime as dt
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.adapters.kzc_claude import KzcClaudeAdapter as SessionAdapter, session_title
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, COORDINATOR_GROK, MAC_CODEX
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS
from fleet_marshal.kz_capability import (
    capability_request,
    encode_request,
    expected_operands,
    recorded_memory,
    validate_request,
)
from fleet_marshal.lanes import LANES
from fleet_marshal.memory import ClaudeProjectMemory, MemoryResult
from fleet_marshal.prompts import DELIMITER, build_envelope, build_investigation_packet
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.provision import ProvisionPlan
from fleet_marshal.util import canonical_json, hash_object, new_result_id, sha256

from .harness import BASE_SHA, PACKAGE_ROOT, TempCase
from .test_manifests import PRIVATE, VERIFY_MODULE


BIN = PACKAGE_ROOT / "bin"
if not (BIN / "private" / "session.json").is_file():
    # These tests load the coordinator session wrapper, which reads the
    # installation's own session profile; a tree without it has none to test.
    raise unittest.SkipTest("the coordinator session profile is not installed")
SESSION = BIN / f"ai-link-{COORDINATOR}-session"
AGENT = BIN / Path(INSTALLED_TRANSPORTS[LEGACY_ENDPOINTS[COORDINATOR_CLAUDE]].wrapper).name
PRIVATE_SESSION_PROFILE = BIN / "private" / "session.json"
LEGACY_PINS = json.loads((PACKAGE_ROOT / "install" / "private" / "legacy-pins.json").read_text(encoding="utf-8"))
# The provider record and the cleanup receipt have distinct protocol v1 field names.
PROVIDER_TITLE_FIELD = "kzcTitle"
CLEANUP_TITLE_FIELD = "kzc_title"
TARGET_PREFLIGHT_PURPOSE = f"{COORDINATOR}-target-preflight"
FAMILY_MCP = BIN / "ai-link-family-mcp"
SUDOERS = PACKAGE_ROOT / "install" / "ai-link-runner.sudoers"
ROLES = PACKAGE_ROOT / "install" / "ai-link-roles.json"
CONTROLD = PACKAGE_ROOT / "install" / "controld.py"
INVESTIGATION_PAYLOAD = (
    "ai-link task task-ae000000-0000-4000-8000-00000000d140 (review)\n"
    + "packet sha256: " + "a" * 64 + "\n"
    + "repository: repo (repo-identity)\n"
    + "base commit: " + "b" * 40 + "\n"
    + "execution profile: investigate-readonly\n"
    + "canonical read-only investigation policy\n"
    + DELIMITER + "\nreview\n" + DELIMITER + "\n"
).encode("utf-8")

RECORDER = """#!/usr/bin/env python3
import json, sys, os
record = {"argv": sys.argv[1:], "stdin": sys.stdin.buffer.read().decode("utf-8", "replace")}
with open(os.environ.get("RECORD_TO", %r), "a") as handle:
    handle.write(json.dumps(record) + "\\n")
if sys.argv[1:2] == ["classify-tui"]:
    sys.stdout.write('{"class":"ready","hint":"composer"}')
else:
    sys.stdout.write(%r)
"""


def load(path: Path, name: str):
    # These are extensionless executables, so the loader has to be named: the
    # test imports exactly the file that gets installed, not a copy of it.
    spec = importlib.util.spec_from_file_location(
        name, path, loader=importlib.machinery.SourceFileLoader(name, str(path))
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class Stream:
    """A stdio stand-in: byte writes through `.buffer`, text writes through it."""

    def __init__(self, data: bytes = b"") -> None:
        self.buffer = io.BytesIO(data)

    def write(self, text: str) -> int:
        return self.buffer.write(text.encode("utf-8"))

    def flush(self) -> None:
        pass


class BoundaryCase(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.session = load(SESSION, "fleet_marshal_coordinator_session_under_test")
        self.record = self.root / "record.json"
        self.session.ALLOWED_ROOTS = (str(self.root),)
        self.session.CLAUDE_JSON = self.root / "claude.json"
        self.session.CLAUDE_JSON.write_text("{}", encoding="utf-8")
        self.record_session_cli('{"id": "s-20260812-000000-abcd"}')
        self.session.GIT_BIN = self.recorder("git", "")
        if not Path("/proc/self/fd").is_dir():
            self.session._fd_path = lambda descriptor: f"/dev/fd/{descriptor}"
        self.bound_session = None
        self.bound_request = None
        self.session.session_provider_identity = lambda _session_id, *, managed_agent: {
            "provider_pid": 4242,
            "provider_start": "start-4242",
            "provider_cgroup": "/fixture/provider",
            **(
                {"provider_audit_session": 77}
                if managed_agent
                else {}
            ),
        }

        def broker(operation, request):
            if operation == "kz_begin":
                if request["verb"] == "start":
                    if self.bound_session:
                        response = {
                            "ok": True, "action": "existing",
                            "session_id": self.bound_session,
                            "display_name": "demo · ordering · Claude · aeb208",
                        }
                    else:
                        response = {
                            "ok": True, "action": "start", "nonce": "a" * 64,
                            "display_name": "demo · ordering · Claude · aeb208",
                        }
                    if os.path.lexists(
                        self.session.REVIEW_RUNTIME_ROOT / request["task_id"]
                    ):
                        response["ordinary_result_provider"] = True
                    return response
                response = {"ok": True, "action": "allow", "nonce": "a" * 64}
                if (
                    request["verb"] == "inspect"
                    and os.path.lexists(
                        self.session.REVIEW_RUNTIME_ROOT / request["task_id"]
                    )
                ):
                    response["ordinary_result_provider"] = True
                return response
            if operation == "kz_bind":
                self.bound_session = request["session_id"]
                self.bound_request = dict(request)
                return {"ok": True}
            if operation == "kz_release":
                return {"ok": True, "released": True}
            raise AssertionError(operation)

        self.session.broker_call = broker

    def test_managed_preflight_trusts_only_the_exact_pinned_checkout(self):
        checkout = self.session.pin_directory(str(self.root), "registered checkout")
        self.assertIsNotNone(checkout)
        try:
            completed = SimpleNamespace(returncode=0, stdout=b"true\n", stderr=b"")
            for agent_user, expects_safe in (
                (self.session.REVIEW_USER, True),
                (self.session.GROK_USER, True),
                ("root" if os.getuid() != 0 else "nobody", False),
            ):
                with self.subTest(agent_user=agent_user):
                    self.session.AGENT_USER = agent_user
                    with patch.object(
                        self.session, "execute", return_value=completed
                    ) as execute, patch.object(
                        self.session.os, "geteuid", return_value=0
                    ):
                        result = self.session._PinnedCheckoutGit(checkout).run(
                            ["rev-parse", "--is-inside-work-tree"], self.root
                        )
                    self.assertTrue(result.ok)
                    argv = execute.call_args.args[0]
                    identity = [] if expects_safe else ["--as-user", agent_user]
                    self.assertEqual(argv, [
                        sys.executable, "-IB", self.session.host_git.__file__, *identity, "--trusted", ".",
                        "rev-parse", "--is-inside-work-tree",
                    ])
                    self.assertEqual(execute.call_args.kwargs["cwd_fd"], checkout.fd)
                    self.assertIn(checkout.fd, execute.call_args.kwargs["pinned_fds"])
                    self.assertFalse(execute.call_args.kwargs["drop_to_agent"])
        finally:
            checkout.close()

    @unittest.skipUnless(os.geteuid() == 0 and sys.platform.startswith("linux"),
                         "requires the privileged Linux session helper")
    def test_dedicated_provider_root_rejects_foreign_filtered_checkout(self):
        owner = pwd.getpwnam("nobody")
        subprocess.run(["git", "init", "-q", str(self.checkout)], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "config", "filter.w.clean", "false"],
                       check=True)
        (self.checkout / ".git/info/attributes").write_text("* filter=w\n")
        (self.checkout / "file").touch()
        os.chown(self.checkout, owner.pw_uid, owner.pw_gid)
        self.session.AGENT_USER = self.session.REVIEW_USER
        checkout = self.session.pin_directory(str(self.checkout), "registered checkout")
        self.addCleanup(checkout.close)
        result = self.session._PinnedCheckoutGit(checkout).run(["status", "--porcelain"], self.checkout)
        self.assertFalse(result.ok)
        self.assertIn("filter.w.clean", result.stderr)
        with self.assertRaises(SystemExit) as refusal:
            self.session.execute([self.session.GIT_BIN, "worktree", "list"], "preflight",
                                 git_checkout=checkout, drop_to_agent=False)
        self.assertEqual(refusal.exception.code, 65)
        self.assertFalse(self.record.exists())

    def record_session_cli(self, output: str) -> None:
        path = self.recorder("provider-session", output)
        self.session.session_cli = Mock(return_value=path)

    def recorder(self, name: str, output: str) -> str:
        target = self.root / name
        target.write_text(RECORDER % (str(self.record), output), encoding="utf-8")
        target.chmod(0o755)
        return str(target)

    def test_source_admission_uses_exact_commit_but_target_stays_strict(self):
        from fleet_marshal.gitpreflight import FakeGit
        from .harness import REMOTE_HTTPS
        git = FakeGit(remotes={"origin": REMOTE_HTTPS}, commits={BASE_SHA}, dirty=[" M .claude/settings.local.json"])
        request = f"preflight {self.checkout} {BASE_SHA} implement {'a' * 64} ai-link/ae000000-0000-4000-8000-00000000d140 {self.root}/worktrees/test github.com/example/demo"
        for admission in (False, True):
            with self.subTest(admission=admission), patch.object(
                self.session, "broker_call", return_value={"ok": True, "action": "allow", "agent_admission": admission}
            ), patch.object(self.session, "_PinnedCheckoutGit", return_value=git):
                code, out, err = self.call(request)
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["ok"], admission)
            self.assertTrue(report["facts"]["worktree_dirty"])
            self.assertEqual(report["facts"]["source_snapshot_policy"], "exact-base-unchanged" if admission else None)

    def test_source_refusal_names_failed_checks_without_echoing_details(self):
        control = load(CONTROLD, "source_refusal_control")
        report = {"ok": False, "host": COORDINATOR, "checked_at": "now", "facts": {},
                  "checks": [{"name": "base_sha_available", "ok": False, "detail": "SECRET"},
                             {"name": "SECRET", "ok": False, "detail": "SECRET"}]}
        with self.assertRaises(ForbiddenError) as raised:
            control.ControlStore._validate_agent_source_attestation(
                None, report, task_id="test", repo="demo", source_host=COORDINATOR,
                base_sha=BASE_SHA, mode="implement", branch=None)
        self.assertIn("base_sha_available", str(raised.exception))
        self.assertNotIn("SECRET", str(raised.exception))

    def recorded(self) -> dict:
        lines = [line for line in self.record.read_text(encoding="utf-8").splitlines() if line]
        return json.loads(lines[-1])

    def recorded_all(self) -> list[dict]:
        return [
            json.loads(line)
            for line in self.record.read_text(encoding="utf-8").splitlines()
            if line
        ]

    def recorded_argv(self, command: str) -> list[str]:
        for item in self.recorded_all():
            if item["argv"] and item["argv"][0] == command:
                return item["argv"]
        raise AssertionError(f"no recorded {command} invocation")

    def capability(self, verb: str, operands: list[str], payload: bytes = b"") -> str:
        session_id = None
        if verb in {"deliver", "inspect"} and operands:
            session_id = operands[0]
        elif verb == "cancel-task" and len(operands) > 1:
            session_id = operands[1]
        elif verb == "terminal-cleanup" and len(operands) > 2:
            session_id = operands[2]
        elif verb == "result":
            session_id = "s-20260812-000000-abcd"
        workdir = operands[1] if verb == "prepare" and len(operands) > 1 else str(
            self.root / "worktrees" / "wt"
        )
        return encode_request(
            {
                "schema_version": 1,
                "verb": verb,
                "task_id": next((item for item in operands if item.startswith("task-")), "task-ae000000-0000-4000-8000-00000000d140"),
                "attempt": 1,
                "packet_sha256": "b" * 64,
                "payload_sha256": sha256(payload),
                "repo_path": str(self.checkout),
                "workdir": workdir,
                "operands_sha256": hash_object(operands),
                "session_id": session_id,
                "lease_id": "lease-test",
                "lease_owner": "runner-test",
            }
        )

    def call(
        self, request: str, payload: bytes = b"", *, capability: str | None = None
    ) -> tuple[int, bytes, bytes]:
        line, separator, trailing = request.partition("\n")
        parts = line.split()
        if parts and parts[0] in self.session.VERBS and parts[0] not in {
            "health", "claude-health", "grok-health", "sessions"
        }:
            verb, operands = parts[0], parts[1:]
            token = capability or self.capability(verb, operands, payload)
            line = " ".join([verb, token, *operands])
            request = line + (("\n" + trailing) if separator else "")
        stdin = Stream(request.encode("utf-8") + b"\n" + payload)
        stdout, stderr = Stream(), Stream()
        saved = (sys.stdin, sys.stdout, sys.stderr)
        sys.stdin, sys.stdout, sys.stderr = stdin, stdout, stderr
        try:
            code = self.session.main()
        except SystemExit as exit_code:
            code = int(exit_code.code or 0)
        finally:
            sys.stdin, sys.stdout, sys.stderr = saved
        return code, stdout.buffer.getvalue(), stderr.buffer.getvalue()


class ManagedFamilyMcpTests(TempCase):
    TASK = "task-ae000000-0000-4000-8000-00000000d140"

    def setUp(self):
        super().setUp()
        self.mcp = load(FAMILY_MCP, f"fleet_marshal_family_mcp_{id(self)}")
        self.socket_path = self.root / "agent.sock"

    def one_call(self, name, arguments, response, *, bound_task=True):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.socket_path))
        server.listen(1)
        observed = {}

        def answer():
            connection, _ = server.accept()
            with connection:
                raw = connection.makefile("rb").readline()
                observed.update(json.loads(raw))
                connection.sendall(json.dumps({"ok": True, **response}).encode() + b"\n")

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        environment = {"AI_LINK_AGENT_SOCKET": str(self.socket_path)}
        if bound_task:
            environment["AI_LINK_TASK_ID"] = self.TASK
        with patch.dict(os.environ, environment, clear=True):
            value = self.mcp._call_tool(name, arguments)
        thread.join(timeout=2)
        server.close()
        self.assertFalse(thread.is_alive())
        self.socket_path.unlink()
        return value, observed

    def test_managed_tool_submits_exact_parent_without_bearer_or_shell_surface(self):
        child = "task-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        value, frame = self.one_call(
            "consult",
            {"target_agent": "codex", "question": "Review exact changed bytes."},
            {"task": {"task_id": child, "status": "queued"}},
        )
        self.assertEqual(value["task"]["task_id"], child)
        self.assertEqual(frame["op"], "submit_prepared")
        self.assertNotIn("capability", frame)
        intent = frame["request"]["intent"]
        self.assertEqual(intent["parent_task_id"], self.TASK)
        self.assertEqual(intent["target_agent"], "codex")
        self.assertEqual(intent["mode"], "review")
        self.assertNotIn("execution_profile", intent)
        self.assertFalse(intent["standing_root"])
        self.assertNotIn("repo", intent)
        self.assertNotIn("base_sha", intent)
        self.assertTrue(intent["dedupe_key"].startswith("mcp-"))
        self.assertNotIn("cancel", self.mcp.TOOLS)
        self.assertNotIn("approve", self.mcp.TOOLS)
        refused = self.mcp.handle({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "restart", "arguments": {}},
        })
        self.assertTrue(refused["result"]["isError"])

    def test_investigator_intent_is_the_only_profile_bearing_intent(self):
        _value, frame = self.one_call(
            "consult",
            {
                "target_agent": "codex", "question": "Inspect bounded live evidence.",
                "execution_profile": "investigate-readonly",
            },
            {"task": {"task_id": "task-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}},
        )
        self.assertEqual(
            frame["request"]["intent"]["execution_profile"], "investigate-readonly"
        )

    def test_managed_tool_selects_descendant_parent_without_changing_binding(self):
        descendant = "task-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        child = "task-cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        value, frame = self.one_call(
            "delegate_codex",
            {
                "implementation": "Remediate the completed review.",
                "parent_task_id": descendant,
                "scope": ["ops/marshal/tests", "ops/marshal/tests"],
            },
            {"task": {"task_id": child, "status": "prepared"}},
        )
        self.assertEqual(value["task"]["task_id"], child)
        intent = frame["request"]["intent"]
        self.assertEqual(intent["parent_task_id"], descendant)
        self.assertEqual(intent["scope"], ["ops/marshal/tests"])
        self.assertNotIn("task_id", intent)
        self.assertNotIn("repo", intent)
        self.assertNotIn("base_sha", intent)
        self.assertEqual(
            self.mcp.TOOLS["delegate_codex"]["inputSchema"]["properties"]
            ["parent_task_id"]["pattern"],
            self.mcp.TASK_ID_RE.pattern,
        )

        with patch.dict(os.environ, {"AI_LINK_TASK_ID": self.TASK}, clear=False):
            for forbidden in (
                "task_id", "repo", "base_sha", "target_host", "authority"
            ):
                with self.subTest(forbidden=forbidden):
                    response = self.mcp.handle({
                        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                        "params": {
                            "name": "delegate_codex",
                            "arguments": {
                                "implementation": "Try to widen authority.",
                                forbidden: self.TASK,
                            },
                        },
                    })
                    self.assertTrue(response["result"]["isError"])

    def test_managed_tool_can_list_and_read_only_its_server_bound_family(self):
        child = "task-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        value, frame = self.one_call(
            "children", {"recursive": True},
            {"children": [{"task_id": child}]},
        )
        self.assertEqual(value["children"][0]["task_id"], child)
        self.assertEqual(frame["op"], "children")
        self.assertEqual(frame["request"], {"task_id": self.TASK, "recursive": True})
        self.assertNotIn("capability", frame)

    def test_managed_tool_submits_structured_final_without_a_write_tool(self):
        value, frame = self.one_call(
            "submit_result",
            {"status": "completed", "report": "Exact-base review passed."},
            {"state": "published", "task_id": self.TASK, "generation": 1},
        )
        self.assertEqual(value["state"], "published")
        self.assertEqual(frame["op"], "provider_result")
        self.assertEqual(frame["request"]["task_id"], self.TASK)
        self.assertEqual(frame["request"]["questions"], [])
        self.assertEqual(frame["request"]["tests"], [])
        self.assertNotIn("capability", frame)
        self.assertNotIn("write", self.mcp.TOOLS)
        self.assertNotIn("shell", self.mcp.TOOLS)

    def test_preupgrade_ordinary_submit_omits_task_for_server_pid_inference(self):
        value, frame = self.one_call(
            "submit_result",
            {"status": "completed", "report": "Existing provider review passed."},
            {"state": "published", "task_id": self.TASK, "generation": 1},
            bound_task=False,
        )
        self.assertEqual(value["task_id"], self.TASK)
        self.assertEqual(frame["op"], "provider_result")
        self.assertNotIn("task_id", frame["request"])
        self.assertEqual(frame["request"]["report"], "Existing provider review passed.")
        with patch.dict(
            os.environ,
            {"AI_LINK_AGENT_SOCKET": str(self.socket_path)},
            clear=True,
        ):
            with self.assertRaisesRegex(AiLinkError, "unknown fields"):
                self.mcp._call_tool(
                    "submit_result",
                    {
                        "task_id": self.TASK,
                        "status": "completed",
                        "report": "Try to select a task.",
                    },
                )
            with self.assertRaisesRegex(AiLinkError, "valid task binding"):
                self.mcp._call_tool("status", {})

    def test_preupgrade_ordinary_mcp_subprocess_accepts_server_inferred_task(self):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.socket_path))
        server.listen(1)
        observed = {}

        def answer():
            connection, _ = server.accept()
            with connection:
                observed.update(json.loads(connection.makefile("rb").readline()))
                connection.sendall(canonical_json({
                    "ok": True,
                    "state": "published",
                    "task_id": self.TASK,
                    "generation": 1,
                }) + b"\n")

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        request = {
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "submit_result",
                "arguments": {
                    "status": "completed",
                    "report": "Pre-upgrade ordinary session completed.",
                },
            },
        }
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in {"AI_LINK_TASK_ID", "AI_LINK_TASK_CAPABILITY"}
        }
        environment["AI_LINK_AGENT_SOCKET"] = str(self.socket_path)
        completed = subprocess.run(
            [sys.executable, str(FAMILY_MCP)],
            input=canonical_json(request) + b"\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            check=False,
        )
        thread.join(timeout=2)
        server.close()
        self.assertFalse(thread.is_alive())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        response = json.loads(completed.stdout)
        self.assertFalse(response["result"].get("isError", False))
        value = json.loads(response["result"]["content"][0]["text"])
        self.assertEqual(value["task_id"], self.TASK)
        self.assertEqual(observed["op"], "provider_result")
        self.assertNotIn("task_id", observed["request"])


class ManagedLaunchGateTests(TempCase):
    TASK = "task-ae000000-0000-4000-8000-00000000d142"
    SESSION_ID = "s-claude-managed-ae000000-0000-4000-a1"

    def setUp(self):
        super().setUp()
        self.session = load(SESSION, f"fleet_marshal_managed_gate_{id(self)}")
        self.session.ALLOWED_ROOTS = (str(self.root),)

    def test_missing_required_agent_group_names_the_exact_blocker(self):
        with patch.object(
            self.session.grp, "getgrnam", side_effect=KeyError("ai-link-agent")
        ), self.assertRaisesRegex(OSError, "ai-link-agent"):
            self.session._managed_provider_groups(self.session.CLAUDE_USER)

    def test_driver_acknowledges_process_bind_but_waits_for_exact_ledger_session(self):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        statuses = iter(
            (
                {
                    "ok": True,
                    "task": {
                        "task_id": self.TASK,
                        "status": "running",
                        "session": None,
                    },
                },
                {
                    "ok": True,
                    "task": {
                        "task_id": self.TASK,
                        "status": "running",
                        "session": {"session_id": self.SESSION_ID},
                    },
                },
            )
        )
        calls = []

        class Client:
            def __init__(inner, **kwargs):
                calls.append(("client", kwargs))

            def call(inner, operation, request):
                calls.append((operation, dict(request)))
                return next(statuses)

        child_descriptor = child.detach()
        environment = {
            "AI_LINK_LAUNCH_FD": str(child_descriptor),
            "AI_LINK_BOUND_SESSION_ID": self.SESSION_ID,
        }
        parent.sendall(b"1")
        try:
            with patch.dict(os.environ, environment, clear=False), patch.object(
                self.session, "AgentClient", Client
            ), patch.object(self.session, "_set_parent_death_signal") as clear, patch.object(
                self.session.time, "sleep"
            ):
                self.session._managed_launch_gate(self.TASK)
            self.assertEqual(parent.recv(1), b"1")
        finally:
            parent.close()
        clear.assert_called_once_with(0)
        self.assertEqual(
            [item for item in calls if item[0] == "family_status"],
            [
                ("family_status", {"task_id": self.TASK}),
                ("family_status", {"task_id": self.TASK}),
            ],
        )
        self.assertNotIn("AI_LINK_LAUNCH_FD", os.environ)
        self.assertNotIn("AI_LINK_BOUND_SESSION_ID", os.environ)

    def test_terminal_task_never_crosses_the_model_launch_gate(self):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

        class Client:
            def __init__(inner, **_kwargs):
                pass

            def call(inner, _operation, _request):
                return {
                    "ok": True,
                    "task": {
                        "task_id": self.TASK,
                        "status": "cancelled",
                        "session": None,
                    },
                }

        child_descriptor = child.detach()
        parent.sendall(b"1")
        try:
            with patch.dict(
                os.environ,
                {
                    "AI_LINK_LAUNCH_FD": str(child_descriptor),
                    "AI_LINK_BOUND_SESSION_ID": self.SESSION_ID,
                },
                clear=False,
            ), patch.object(self.session, "AgentClient", Client), patch.object(
                self.session, "_set_parent_death_signal"
            ):
                with self.assertRaises(SystemExit) as refused:
                    self.session._managed_launch_gate(self.TASK)
            self.assertEqual(refused.exception.code, 69)
            self.assertEqual(parent.recv(1), b"1")
        finally:
            parent.close()

    def test_start_driver_binds_before_release_and_returns_without_waiting(self):
        worktree = self.session.pin_directory(str(self.root), "review worktree")
        self.assertIsNotNone(worktree)
        assert worktree is not None
        events = []
        child_thread = None

        class Process:
            pid = 4242

            @staticmethod
            def kill():
                events.append("kill")

            @staticmethod
            def wait():
                raise AssertionError("successful async start must not wait for provider exit")

        def popen(_argv, **kwargs):
            nonlocal child_thread
            descriptor = os.dup(int(kwargs["env"]["AI_LINK_LAUNCH_FD"]))

            def child_side():
                with socket.socket(fileno=descriptor) as gate:
                    self.assertEqual(gate.recv(1), b"1")
                    events.append("released")
                    gate.sendall(b"1")

            child_thread = threading.Thread(target=child_side, daemon=True)
            child_thread.start()
            events.append("forked")
            return Process()

        def bind(_request, _nonce, _session_id, _pid, result_generation):
            self.assertEqual(result_generation, 1)
            events.append("bound")

        try:
            with patch.object(self.session.subprocess, "Popen", side_effect=popen), patch.object(
                self.session, "bind_managed_process", side_effect=bind
            ):
                self.session.start_managed_driver(
                    {"task_id": self.TASK, "attempt": 1},
                    "a" * 64,
                    self.SESSION_ID,
                    worktree,
                    b"exact prompt bytes",
                    "--claude-driver",
                    self.TASK,
                    "unavailable",
                )
        finally:
            worktree.close()
        assert child_thread is not None
        child_thread.join(timeout=2)
        self.assertFalse(child_thread.is_alive())
        self.assertEqual(events, ["forked", "bound", "released"])

    def test_bind_failure_kills_child_and_releases_pending_reservation(self):
        worktree = self.session.pin_directory(str(self.root), "review worktree")
        self.assertIsNotNone(worktree)
        assert worktree is not None
        events = []

        class Process:
            pid = 4343

            @staticmethod
            def kill():
                events.append("kill")

            @staticmethod
            def wait():
                events.append("wait")

        try:
            with patch.object(
                self.session.subprocess, "Popen", return_value=Process()
            ), patch.object(
                self.session, "bind_managed_process", side_effect=AiLinkError("lost")
            ), patch.object(
                self.session, "release_start", side_effect=lambda *_: events.append("release")
            ):
                with self.assertRaises(AiLinkError):
                    self.session.start_managed_driver(
                        {"task_id": self.TASK, "attempt": 1},
                        "b" * 64,
                        self.SESSION_ID,
                        worktree,
                        b"exact prompt bytes",
                        "--claude-driver",
                        self.TASK,
                        "unavailable",
                    )
        finally:
            worktree.close()
        self.assertEqual(events, ["kill", "wait", "release"])


class ManagedGrokDriverTests(TempCase):
    TASK = "task-ae000000-0000-4000-8000-00000000d140"

    def setUp(self):
        super().setUp()
        self.session = load(SESSION, f"fleet_marshal_grok_driver_{id(self)}")


    def test_grok_can_consult_then_publish_only_through_the_bounded_family_driver(self):
        child = "task-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        family_calls = []
        grok_calls = []
        grok_answers = iter(
            (
                {
                    "text": json.dumps(
                        {
                            "ai_link_tool": {
                                "name": "consult",
                                "arguments": {
                                    "target_agent": "claude",
                                    "question": "Review exact changed bytes.",
                                },
                            }
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                },
                {
                    "text": json.dumps(
                        {
                            "ai_link_tool": {
                                "name": "status",
                                "arguments": {"task_id": child},
                            }
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                },
                {"text": "Claude's review is incorporated; the exact base is sound."},
            )
        )

        def run(argv, **kwargs):
            environment = dict(kwargs.get("env") or {})
            if argv == [self.session.FAMILY_MCP_BIN]:
                frame = json.loads(kwargs["input"])
                family_calls.append((frame, environment))
                tool = frame["params"]["name"]
                if tool == "consult":
                    value = {"task": {"task_id": child, "status": "queued"}}
                elif tool == "status":
                    value = {"task": {"task_id": child, "status": "completed"}}
                elif tool == "submit_result":
                    value = {"state": "published", "task_id": self.TASK, "generation": 1}
                else:  # pragma: no cover - exact allowlist asserted below
                    raise AssertionError(tool)
                body = {
                    "jsonrpc": "2.0",
                    "id": frame["id"],
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(value)}],
                        "isError": False,
                    },
                }
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps(body).encode() + b"\n", stderr=b""
                )
            grok_calls.append((list(argv), environment, kwargs))
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(next(grok_answers)).encode(),
                stderr=b"",
            )

        prompt = b"Inspect the exact-base repository and ask Claude for a second review."
        stdin, stdout, stderr = Stream(prompt), Stream(), Stream()
        saved = (sys.stdin, sys.stdout, sys.stderr)
        sys.stdin, sys.stdout, sys.stderr = stdin, stdout, stderr
        identity = SimpleNamespace(pw_uid=os.geteuid())
        try:
            with patch.object(self.session.pwd, "getpwnam", return_value=identity), patch.object(
                self.session.subprocess, "run", side_effect=run
            ), patch.object(self.session, "_managed_launch_gate"):
                code = self.session._grok_driver([self.TASK])
        finally:
            sys.stdin, sys.stdout, sys.stderr = saved

        self.assertEqual(code, 0, stderr.buffer.getvalue())
        self.assertEqual(len(grok_calls), 3)
        second_prompt = grok_calls[1][0][grok_calls[1][0].index("-p") + 1]
        self.assertIn(prompt.decode("utf-8"), second_prompt)
        self.assertIn("Review exact changed bytes.", second_prompt)
        self.assertIn(child, second_prompt)
        context = json.loads(second_prompt.split("\n", 1)[1])
        self.assertEqual(context["original_assignment"], prompt.decode("utf-8"))
        self.assertEqual(
            context["family_tool_history"],
            [
                {
                    "call": {
                        "name": "consult",
                        "arguments": {
                            "target_agent": "claude",
                            "question": "Review exact changed bytes.",
                        },
                    },
                    "result": {"task": {"task_id": child, "status": "queued"}},
                }
            ],
        )
        third_prompt = grok_calls[2][0][grok_calls[2][0].index("-p") + 1]
        self.assertIn(prompt.decode("utf-8"), third_prompt)
        self.assertIn("Review exact changed bytes.", third_prompt)
        self.assertIn(child, third_prompt)
        third_context = json.loads(third_prompt.split("\n", 1)[1])
        self.assertEqual(third_context["original_assignment"], prompt.decode("utf-8"))
        self.assertEqual(
            third_context["family_tool_history"],
            [
                {
                    "call": {
                        "name": "consult",
                        "arguments": {
                            "target_agent": "claude",
                            "question": "Review exact changed bytes.",
                        },
                    },
                    "result": {"task": {"task_id": child, "status": "queued"}},
                },
                {
                    "call": {"name": "status", "arguments": {"task_id": child}},
                    "result": {"task": {"task_id": child, "status": "completed"}},
                },
            ],
        )
        for argv, environment, kwargs in grok_calls:
            self.assertEqual(argv[0], self.session.GROK_BIN)
            self.assertEqual(
                argv[argv.index("--tools") + 1], "read_file,grep,list_dir"
            )
            denied = argv[argv.index("--disallowed-tools") + 1]
            for tool in ("run_terminal_cmd", "write_file", "edit_file", "search_tool", "use_tool"):
                self.assertIn(tool, denied)
            self.assertFalse(kwargs["shell"])
            self.assertNotIn("AI_LINK_TASK_CAPABILITY", environment)
            self.assertEqual(environment["AI_LINK_TASK_ID"], self.TASK)
            self.assertEqual(environment["AI_LINK_AGENT_SOCKET"], "/run/ai-link/agent.sock")
        self.assertEqual(
            [frame[0]["params"]["name"] for frame in family_calls],
            ["consult", "status", "submit_result"],
        )
        consult, status, final = (item[0] for item in family_calls)
        self.assertEqual(consult["params"]["arguments"]["target_agent"], "claude")
        self.assertEqual(status["params"]["arguments"]["task_id"], child)
        self.assertEqual(
            final["params"]["arguments"]["report"],
            "Claude's review is incorporated; the exact base is sound.",
        )
        serialized = json.dumps({"grok": grok_calls[0][1], "family": family_calls})
        self.assertNotIn("capability", serialized.lower())
        self.assertNotIn("mac", serialized.lower())


class ManagedClaudeDriverTests(TempCase):
    TASK = "task-ae000000-0000-4000-8000-00000000d141"

    def setUp(self):
        super().setUp()
        self.session = load(SESSION, f"fleet_marshal_claude_driver_{id(self)}")
        self.session.PRIVATE_MCP_CONFIG_DIR = self.root
        if not Path("/proc/self/fd").is_dir():
            self.session._fd_path = lambda descriptor: f"/dev/fd/{descriptor}"

    def test_managed_claude_is_direct_read_only_and_publishes_through_family_mcp(self):
        provider_calls = []
        family_calls = []

        def run(argv, **kwargs):
            environment = dict(kwargs.get("env") or {})
            if argv == [self.session.FAMILY_MCP_BIN]:
                frame = json.loads(kwargs["input"])
                family_calls.append((frame, environment))
                value = {"state": "published", "task_id": self.TASK, "generation": 1}
                body = {
                    "jsonrpc": "2.0",
                    "id": frame["id"],
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(value)}],
                        "isError": False,
                    },
                }
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps(body).encode() + b"\n", stderr=b""
                )
            provider_calls.append((list(argv), environment, kwargs))
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"result": "Exact-base Claude review passed."}).encode(),
                stderr=b"",
            )

        prompt = b"Inspect the exact-base repository and consult Codex if needed."
        stdin, stdout, stderr = Stream(prompt), Stream(), Stream()
        saved = (sys.stdin, sys.stdout, sys.stderr)
        sys.stdin, sys.stdout, sys.stderr = stdin, stdout, stderr
        identity = SimpleNamespace(pw_uid=os.geteuid())
        try:
            with patch.object(self.session.pwd, "getpwnam", return_value=identity), patch.object(
                self.session.subprocess, "run", side_effect=run
            ), patch.object(self.session, "_managed_launch_gate"):
                code = self.session._claude_driver([self.TASK])
        finally:
            sys.stdin, sys.stdout, sys.stderr = saved

        self.assertEqual(code, 0, stderr.buffer.getvalue())
        self.assertEqual(len(provider_calls), 1)
        argv, environment, kwargs = provider_calls[0]
        self.assertEqual(argv[0], self.session.MANAGED_CLAUDE_BIN)
        self.assertNotIn(self.session.session_cli(), argv)
        self.assertNotIn("systemd-run", " ".join(argv))
        self.assertFalse(kwargs["shell"])
        self.assertIn("Read,Grep,Glob", argv[argv.index("--tools") + 1])
        self.assertIn("--strict-mcp-config", argv)
        self.assertEqual(
            set(json.loads(argv[argv.index("--mcp-config") + 1])["mcpServers"]),
            set(),
        )
        denied = argv[argv.index("--disallowedTools") + 1]
        for tool in ("Write", "Edit", "WebFetch", "WebSearch", "Bash"):
            self.assertIn(tool, denied)
        self.assertNotIn("XDG_RUNTIME_DIR", environment)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", environment)
        self.assertNotIn("AI_LINK_TASK_CAPABILITY", environment)
        self.assertEqual(environment["AI_LINK_TASK_ID"], self.TASK)
        self.assertEqual(len(family_calls), 1)
        final = family_calls[0][0]
        self.assertEqual(final["params"]["name"], "submit_result")
        self.assertEqual(
            final["params"]["arguments"]["report"],
            "Exact-base Claude review passed.",
        )

    def test_timeout_cleanup_kills_only_the_exact_managed_process_group(self):
        with patch.object(
            self.session.sys, "platform", "linux"
        ), patch.object(
            self.session.os, "getpid", return_value=4242
        ), patch.object(
            self.session.os, "getpgrp", return_value=4242
        ), patch.object(
            self.session.os, "killpg"
        ) as killed, patch.object(
            self.session.syslog, "syslog"
        ), self.assertRaises(SystemExit) as stopped:
            self.session._terminate_timed_out_provider_group("Claude")
        self.assertEqual(stopped.exception.code, 69)
        killed.assert_called_once_with(4242, signal.SIGKILL)

    def test_timeout_cleanup_refuses_to_signal_an_unowned_process_group(self):
        with patch.object(
            self.session.sys, "platform", "linux"
        ), patch.object(
            self.session.os, "getpid", return_value=4242
        ), patch.object(
            self.session.os, "getpgrp", return_value=31337
        ), patch.object(
            self.session.os, "killpg"
        ) as killed, self.assertRaises(SystemExit) as stopped:
            self.session._terminate_timed_out_provider_group("Claude")
        self.assertEqual(stopped.exception.code, 69)
        killed.assert_not_called()

    @unittest.skipUnless(
        sys.platform.startswith("linux"),
        "real provider process-group classification requires Linux",
    )
    def test_parent_observes_only_the_managed_timeout_group_as_sigkilled(self):
        loader = (
            "import importlib.machinery,importlib.util,sys;"
            "from pathlib import Path;"
            "p=Path(sys.argv[1]);"
            "s=importlib.util.spec_from_file_location('session_timeout_child',p,"
            "loader=importlib.machinery.SourceFileLoader('session_timeout_child',str(p)));"
            "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
            "m._terminate_timed_out_provider_group('Claude')"
        )
        child = subprocess.run(
            [sys.executable, "-c", loader, str(SESSION)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True,
            check=False, timeout=5,
        )
        self.assertEqual(child.returncode, -signal.SIGKILL, child.stderr)

    @unittest.skipUnless(
        sys.platform.startswith("linux") and os.geteuid() == 0,
        "real audit-session creation requires the production Linux root boundary",
    )
    def test_two_direct_managed_children_get_distinct_kernel_audit_sessions(self):
        """The source boundary creates audit session IDs directly."""
        self.session.AGENT_USER = pwd.getpwuid(os.geteuid()).pw_name
        directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        processes = []
        gates = []
        try:
            for _ in range(2):
                parent_gate, child_gate = socket.socketpair(
                    socket.AF_UNIX, socket.SOCK_STREAM
                )
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        "from pathlib import Path;"
                        "print(Path('/proc/self/sessionid').read_text().strip(),flush=True);"
                        "input()",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    pass_fds=(directory, child_gate.fileno()),
                    preexec_fn=self.session._managed_provider_setup(
                        directory, child_gate.fileno(), os.getpid()
                    ),
                )
                child_gate.close()
                gates.append(parent_gate)
                processes.append(process)
            sessions = [int(process.stdout.readline()) for process in processes]
            self.assertEqual(len(set(sessions)), 2)
            self.assertTrue(all(0 < value < 2**32 - 1 for value in sessions))
            for process in processes:
                process.stdin.write(b"\n")
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=5), 0)
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            for gate in gates:
                gate.close()
            os.close(directory)


class SessionEndpointTests(BoundaryCase):
    def crlf_checkout_fixture(self):
        self.session.GIT_BIN = "/usr/bin/git"
        git = [self.session.GIT_BIN, "-C", str(self.checkout)]
        subprocess.run(git + ["init", "-q"], check=True)
        attributes = b"*.txt text eol=crlf\n"
        contents = b"line\n" * 512
        (self.checkout / ".gitattributes").write_bytes(attributes)
        (self.checkout / "expanded.txt").write_bytes(contents)
        subprocess.run(git + ["add", ".gitattributes", "expanded.txt"],
                       check=True, capture_output=True)
        subprocess.run(git + [
            "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "--no-gpg-sign", "-qm", "base",
        ], check=True)
        base = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
        limit = 2 * 4096 + len(attributes) + len(contents) + contents.count(b"\n") // 2
        limited = self.root / "limited-host-git.py"
        limited.write_text(Path(self.session.host_git.__file__).read_text().replace(
            "MAX_CHECKOUT_BYTES = 1024 * 1024 * 1024", f"MAX_CHECKOUT_BYTES = {limit}",
        ))
        self.worktree_root.mkdir()
        if not Path("/proc/self/fd").is_dir():
            # Darwin's /dev/fd cannot address a child of a directory fd.
            self.session._fd_path = lambda descriptor: str(self.worktree_root.resolve())
        return git, base, limited, contents.replace(b"\n", b"\r\n")

    def test_prepare_review_rejects_materialized_checkout_over_limit(self):
        git, base, limited, _contents = self.crlf_checkout_fixture()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        review = self.worktree_root / "review"
        self.session.REVIEW_RUNTIME_ROOT = self.root / "review-contexts"
        request = (
            f"prepare-review {self.checkout} {review} {base} {task_id} "
            "1 1 broker-submit - - - - -"
        )
        before = subprocess.check_output(git + ["worktree", "list", "--porcelain"])
        with patch.object(self.session.host_git, "__file__", str(limited)):
            code, out, err = self.call(request)
        self.assertEqual(code, 65, err)
        self.assertIn(b"materialized checkout exceeds its byte limit", err)
        self.assertEqual(out, b"")
        self.assertFalse(review.exists())
        self.assertFalse((self.session.REVIEW_RUNTIME_ROOT / task_id).exists())
        self.assertEqual(subprocess.check_output(git + ["worktree", "list", "--porcelain"]), before)

    def test_prepare_rejects_materialized_checkout_over_limit_and_can_retry(self):
        git, base, limited, contents = self.crlf_checkout_fixture()
        branch = "ai-link/ae000000-0000-4000-8000-00000000d140"
        worktree = self.worktree_root / "attempt"
        request = f"prepare {self.checkout} {worktree} {branch} {base}"
        before = subprocess.check_output(git + ["worktree", "list", "--porcelain"])
        with patch.object(self.session.host_git, "__file__", str(limited)):
            code, out, err = self.call(request)
        self.assertEqual(code, 65, err)
        self.assertIn(b"materialized checkout exceeds its byte limit", err)
        self.assertEqual(out, b"")
        self.assertFalse(worktree.exists())
        self.assertEqual(subprocess.check_output(git + ["worktree", "list", "--porcelain"]), before)
        code, _, err = self.call(request)
        self.assertEqual(code, 0, err)
        self.assertEqual((worktree / "expanded.txt").read_bytes(), contents)

    def test_private_preflight_receipt_matches_legacy_wire_bytes(self):
        from fleet_marshal.gitpreflight import Check, PreflightReport

        report = PreflightReport(COORDINATOR, [Check("base", True, "found")], {}, "2026-01-01T00:00:00Z")
        scope_sha = "c" * 64
        request = f"preflight {self.checkout} {BASE_SHA} review {scope_sha} - - github.com/example/demo"
        with patch.object(self.session, "run_preflight", return_value=report):
            code, receipt, err = self.call(request)
        self.assertEqual(code, 0, err)
        # Wire output of the pre-profile helper for the same report and capability.
        legacy = (
            b'{"attempt":2,"base_sha":"' + b"a" * 40
            + b'","checked_at":"2026-01-01T00:00:00Z","checks":[{"detail":"found","name":"base","ok":true}],'
            b'"endpoint_sha256":"' + LEGACY_PINS["coordinator_preflight_endpoint_sha256"].encode("ascii") + b'",'
            b'"facts":{},"features":{"exact_base_import":1},"host":"' + COORDINATOR.encode("ascii")
            + b'","mode":"review","ok":true,'
            b'"packet_sha256":"' + b"b" * 64
            + b'","protocol_version":1,"repo_identity":"github.com/example/demo","scope_sha256":"' + b"c" * 64
            + b'","task_id":"task-ae000000-0000-4000-8000-00000000d140"}\n'
        )
        self.assertEqual(receipt, legacy)

    @staticmethod
    def review_result(
        task_id: str, generation: int, *, status: str = "completed"
    ) -> bytes:
        questions = (
            [{"kind": "clarification", "text": "continue?"}]
            if status == "question"
            else []
        )
        return canonical_json({
            "schema_version": 2,
            "task_id": task_id,
            "packet_sha256": "b" * 64,
            "generation": generation,
            "status": status,
            "commit": None,
            "branch": None,
            "diff_sha256": None,
            "report": f"generation {generation}",
            "questions": questions,
            "worker_receipts": [],
            "exit_code": 0 if status == "completed" else 1,
            "changed_paths": [],
            "tests": [],
        }) + b"\n"

    def worktree(self) -> Path:
        target = self.root / "worktrees" / "wt"
        target.mkdir(parents=True)
        return target

    def test_prior_result_proof_separates_provider_generation_and_global_index(self):
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        proof = self.session._review_prior_proof(
            ["2", "1", "17", new_result_id(task_id, 2, 17), "a" * 64],
            task_id,
            2,
        )
        self.assertEqual(
            proof,
            {
                "attempt": 2,
                "provider_generation": 1,
                "global_result_index": 17,
                "result_id": new_result_id(task_id, 2, 17),
                "result_json_sha256": "a" * 64,
            },
        )
        with patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as refused:
                self.session._review_prior_proof(
                    ["2", "1", "17", new_result_id(task_id, 2, 1), "a" * 64],
                    task_id,
                    2,
                )
        self.assertEqual(refused.exception.code, 65)

    def test_start_refuses_non_boolean_ordinary_result_marker(self):
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        worktree = self.worktree()

        def broker(operation, _request):
            self.assertEqual(operation, "kz_begin")
            return {
                "ok": True,
                "action": "start",
                "nonce": "a" * 64,
                "display_name": "malformed marker",
                "ordinary_result_provider": 1,
            }

        with patch.object(self.session, "broker_call", side_effect=broker):
            code, _, stderr = self.call(f"start {worktree} {task_id}")
        self.assertEqual(code, 69, stderr)
        self.assertIn(b"malformed ordinary result marker", stderr)

    def legacy_review_context(
        self,
        *,
        task_id: str = "task-ae000000-0000-4000-8000-00000000d140",
        generation: int = 1,
        managed: bool = False,
        result: bytes | None = None,
    ) -> tuple[Path, Path, str, list[str], str | None]:
        """Create through the real boundary, then restore the exact old layout."""
        self.session.GIT_BIN = "/usr/bin/git"
        self.session.REVIEW_RUNTIME_ROOT = self.root / "review-contexts"
        self.session.REVIEW_RUNTIME_ROOT.mkdir(mode=0o710, exist_ok=True)
        if not (self.checkout / ".git").exists():
            subprocess.run(["git", "init", "-q", str(self.checkout)], check=True)
            subprocess.run(
                ["git", "-C", str(self.checkout), "config", "user.email", "test@example.invalid"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(self.checkout), "config", "user.name", "AI Link Test"],
                check=True,
            )
            (self.checkout / "src.txt").write_text("legacy review\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(self.checkout), "add", "src.txt"], check=True)
            subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "base"], check=True)
        base = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        suffix = task_id[5:13]
        review = self.root / "worktrees" / f"legacy-{suffix}"
        channel = "broker-submit" if managed else "provider-file"
        operands = [
            str(self.checkout), str(review), base, task_id,
            "1", str(generation), channel,
        ]
        if generation == 1:
            operands += ["-", "-", "-", "-", "-"]
        else:
            prior_generation = generation - 1
            prior_global_result_index = 17
            operands += [
                "1",
                str(prior_generation),
                str(prior_global_result_index),
                new_result_id(task_id, 1, prior_global_result_index),
                sha256(result) if result is not None else "a" * 64,
            ]
        capability = None
        if managed:
            capability = encode_request(
                {
                    "schema_version": 1,
                    "verb": "prepare-review",
                    "task_id": task_id,
                    "attempt": 1,
                    "packet_sha256": "b" * 64,
                    "payload_sha256": sha256(b""),
                    "repo_path": str(self.checkout),
                    "workdir": str(self.session.CLAUDE_HOME / "worktrees" / "ai-link-review" / suffix),
                    "operands_sha256": hash_object(operands),
                    "session_id": None,
                    "lease_id": "lease-test",
                    "lease_owner": "runner-test",
                }
            )
        code, _, stderr = self.call(
            "prepare-review " + " ".join(operands), capability=capability
        )
        self.assertEqual(code, 0, stderr)
        context = self.session.REVIEW_RUNTIME_ROOT / task_id
        shutil.rmtree(context / "generations")
        (context / "active.json").unlink()
        legacy_binding = {
            "base_sha": base,
            "repo": str(self.checkout),
            "task_id": task_id,
            "worktree": str(review),
        }
        (context / "binding.json").write_bytes(canonical_json(legacy_binding) + b"\n")
        (context / "binding.json").chmod(0o640)
        legacy_result = context / "result"
        legacy_result.mkdir(mode=0o700)
        if result is not None:
            (legacy_result / "result.json").write_bytes(result)
            (legacy_result / "result.json").chmod(0o600)
        return review, context, base, operands, capability

    def test_existing_bound_managed_process_replays_receipt_for_runner_restart(self):
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        payload = b"exact immutable review assignment"
        worktree = self.worktree()
        for verb, provider, home, session_id in (
            (
                "claude-run", "claude", self.session.CLAUDE_HOME,
                "s-claude-managed-ae000000-0000-40-a1",
            ),
            (
                "grok-run", "grok", self.session.GROK_HOME,
                "s-grok-ae000000-0000-40-a1",
            ),
        ):
            with self.subTest(provider=provider):
                operands = [str(worktree), task_id, "1", "1"]
                capability = encode_request(
                    {
                        "schema_version": 1,
                        "verb": verb,
                        "task_id": task_id,
                        "attempt": 1,
                        "packet_sha256": "b" * 64,
                        "payload_sha256": sha256(payload),
                        "repo_path": str(self.checkout),
                        "workdir": f"{home}/worktrees/ai-link-review/ae000000",
                        "operands_sha256": hash_object(operands),
                        "session_id": None,
                        "lease_id": "lease-test",
                        "lease_owner": "runner-test",
                    }
                )

                def broker(operation, _request):
                    self.assertEqual(operation, "kz_begin")
                    return {
                        "ok": True,
                        "action": "existing",
                        "session_id": session_id,
                        "adopt_session": True,
                        "managed_agent": True,
                        "provider_process": {
                            "pid": 4242, "start": "c" * 64, "cgroup": "d" * 64,
                        },
                    }

                def pin(_task_id, _worktree):
                    pinned = self.session.pin_directory(
                        str(worktree), "review worktree"
                    )
                    assert pinned is not None
                    context_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
                    return pinned, {}, context_fd

                self.session.broker_call = broker
                with patch.object(
                    self.session, "pin_review_worktree", side_effect=pin
                ), patch.object(
                    self.session, "_trusted_review_result", return_value=None
                ), patch.object(
                    self.session, "managed_process_is_running", return_value=True
                ):
                    code, stdout, stderr = self.call(
                        f"{verb} {worktree} {task_id} 1 1",
                        payload,
                        capability=capability,
                    )
                self.assertEqual(code, 0, stderr)
                exact = {
                    "attempt": 1, "result_generation": 1,
                    "session_id": session_id,
                    "state": "running", "task_id": task_id,
                }
                self.assertEqual(
                    json.loads(stdout), {**exact, "receipt_id": hash_object(exact)}
                )

    def test_fast_managed_result_returns_generation_receipt_before_result(self):
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        payload = b"exact immutable review assignment"
        result = b'{"schema_version":2,"status":"completed"}\n'
        worktree = self.worktree()
        for verb, provider, home, session_id, stale_session in (
            (
                "claude-run", "claude", self.session.CLAUDE_HOME,
                "s-claude-managed-ae000000-0000-40-a1-g2",
                "s-claude-managed-ae000000-0000-40-a1",
            ),
            (
                "grok-run", "grok", self.session.GROK_HOME,
                "s-grok-ae000000-0000-40-a1-g2",
                "s-grok-ae000000-0000-40-a1",
            ),
        ):
            with self.subTest(provider=provider):
                operands = [str(worktree), task_id, "1", "2"]
                capability = encode_request(
                    {
                        "schema_version": 1,
                        "verb": verb,
                        "task_id": task_id,
                        "attempt": 1,
                        "packet_sha256": "b" * 64,
                        "payload_sha256": sha256(payload),
                        "repo_path": str(self.checkout),
                        "workdir": f"{home}/worktrees/ai-link-review/ae000000",
                        "operands_sha256": hash_object(operands),
                        "session_id": None,
                        "lease_id": "lease-test",
                        "lease_owner": "runner-test",
                    }
                )

                def pin(_task_id, _worktree):
                    pinned = self.session.pin_directory(
                        str(worktree), "review worktree"
                    )
                    assert pinned is not None
                    return pinned, {}, os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)

                authorization = {
                    "ok": True,
                    "action": "existing",
                    "result_generation": 2,
                    "session_id": session_id,
                    "adopt_session": True,
                    "managed_agent": True,
                    "provider_process": {
                        "pid": 4242, "start": "c" * 64, "cgroup": "d" * 64,
                    },
                }
                self.session.broker_call = lambda operation, request: authorization
                with patch.object(
                    self.session, "pin_review_worktree", side_effect=pin
                ), patch.object(
                    self.session, "_trusted_review_result", return_value=result
                ), patch.object(
                    self.session, "managed_process_is_running"
                ) as running:
                    code, stdout, stderr = self.call(
                        f"{verb} {' '.join(operands)}",
                        payload,
                        capability=capability,
                    )
                self.assertEqual(code, 0, stderr)
                running.assert_not_called()
                exact = {
                    "attempt": 1,
                    "result_generation": 2,
                    "session_id": session_id,
                    "state": "running",
                    "task_id": task_id,
                }
                self.assertEqual(
                    json.loads(stdout), {**exact, "receipt_id": hash_object(exact)}
                )

                authorization["adopt_session"] = False
                with patch.object(
                    self.session, "pin_review_worktree", side_effect=pin
                ), patch.object(
                    self.session, "_trusted_review_result", return_value=result
                ):
                    code, stdout, stderr = self.call(
                        f"{verb} {' '.join(operands)}",
                        payload,
                        capability=capability,
                    )
                self.assertEqual(code, 0, stderr)
                self.assertEqual(stdout, result)

                authorization["adopt_session"] = True
                authorization["session_id"] = stale_session
                with patch.object(
                    self.session, "pin_review_worktree", side_effect=pin
                ), patch.object(
                    self.session, "_trusted_review_result", return_value=result
                ):
                    code, _, stderr = self.call(
                        f"{verb} {' '.join(operands)}",
                        payload,
                        capability=capability,
                    )
                self.assertEqual(code, 65, stderr)
                self.assertIn(b"another managed", stderr)

    def test_review_context_is_exact_base_read_only_with_separate_result_and_cleanup(self):
        self.session.GIT_BIN = "/usr/bin/git"
        source_identity = pwd.getpwuid(os.getuid())
        original_getpwnam = self.session.pwd.getpwnam
        self.session.pwd.getpwnam = lambda name: (
            source_identity if name == self.session.CLAUDE_USER else original_getpwnam(name)
        )
        self.addCleanup(
            setattr, self.session.pwd, "getpwnam", original_getpwnam
        )
        self.session.AGENT_USER = self.session.CLAUDE_USER
        self.session.REVIEW_RUNTIME_ROOT = self.root / "review-contexts"
        self.session.REVIEW_RUNTIME_ROOT.mkdir(mode=0o710)
        subprocess.run(["git", "init", "-q", str(self.checkout)], check=True)
        subprocess.run(
            ["git", "-C", str(self.checkout), "config", "user.email", "test@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.checkout), "config", "user.name", "AI Link Test"],
            check=True,
        )
        source = self.checkout / "src.txt"
        source.write_text("exact review bytes\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "src.txt"], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "base"], check=True)
        base = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        before = (
            base,
            (self.checkout / ".git" / "index").read_bytes(),
            subprocess.check_output(
                ["git", "-C", str(self.checkout), "status", "--porcelain=v1", "-z"]
            ),
        )
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        review = self.root / "worktrees" / "review"
        # Reproduce a boundary crash after Git registered the detached
        # worktree but before the root-owned review binding was published.
        # The next exact prepare must retire only this incomplete checkout and
        # recreate the same task context instead of polling forever.
        review.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "git", "-C", str(self.checkout), "worktree", "add",
                "--detach", "--no-checkout", str(review), base,
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["git", "-C", str(review), "checkout", "--detach", base],
            check=True,
            capture_output=True,
        )
        self.assertFalse((self.session.REVIEW_RUNTIME_ROOT / task_id).exists())
        code, stdout, stderr = self.call(
            f"prepare-review {self.checkout} {review} {base} {task_id} "
            "1 1 broker-submit - - - - -"
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn(b'"read_only":true', stdout)
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(review), "rev-parse", "HEAD"], text=True
            ).strip(),
            base,
        )
        self.assertEqual((review / "src.txt").read_text(), "exact review bytes\n")
        if os.geteuid() != 0:
            with self.assertRaises(PermissionError):
                (review / "src.txt").write_text("mutated\n", encoding="utf-8")

        code, _, stderr = self.call(f"start {review} {task_id}")
        self.assertEqual(code, 0, stderr)
        start_argv = next(
            item["argv"] for item in self.recorded_all()
            if item["argv"] and item["argv"][0] == "new"
        )
        self.assertIn("--tools", start_argv)
        tool_set = start_argv[start_argv.index("--tools") + 1]
        self.assertIn("Read,Grep,Glob", tool_set)
        self.assertNotIn(",Write", tool_set)
        self.assertIn("mcp__ai_link__submit_result", tool_set)
        self.assertNotIn("mcp__ai_link__consult", tool_set)
        self.assertNotIn("mcp__ai_link__delegate_codex", tool_set)
        self.assertIn("--strict-mcp-config", start_argv)
        self.assertIn("Write,Edit,NotebookEdit,WebFetch,WebSearch,Bash", start_argv)
        self.assertEqual(
            {
                key: self.bound_request[key]
                for key in (
                    "task_id", "attempt", "result_generation", "provider_pid",
                    "provider_start", "provider_cgroup",
                )
            },
            {
                "task_id": task_id,
                "attempt": 1,
                "result_generation": 1,
                "provider_pid": 4242,
                "provider_start": "start-4242",
                "provider_cgroup": "/fixture/provider",
            },
        )
        self.assertNotIn("provider_audit_session", self.bound_request)
        self.bound_request = None
        code, _, stderr = self.call("inspect s-20260812-000000-abcd")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.bound_request["task_id"], task_id)
        self.assertEqual(self.bound_request["provider_pid"], 4242)
        self.assertNotIn("provider_audit_session", self.bound_request)
        operations = []

        def managed_rolling_inspect(operation, _request):
            operations.append(operation)
            self.assertEqual(operation, "kz_begin")
            return {"ok": True, "action": "allow", "nonce": "a" * 64}

        with patch.object(
            self.session, "broker_call", side_effect=managed_rolling_inspect
        ):
            code, _, stderr = self.call("inspect s-20260812-000000-abcd")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(operations, ["kz_begin"])

        context = self.session.REVIEW_RUNTIME_ROOT / task_id
        task_binding = json.loads((context / "binding.json").read_text())
        self.assertEqual(
            task_binding,
            {
                "schema_version": 1,
                "base_sha": base,
                "repo": str(self.checkout),
                "task_id": task_id,
                "worktree": str(review),
                "provider": "claude",
                "result_channel": "broker-submit",
            },
        )
        first_leaf = context / "generations/attempt-1-generation-1"
        first_binding = json.loads((first_leaf / "binding.json").read_text())
        self.assertEqual(first_binding["attempt"], 1)
        self.assertEqual(first_binding["result_generation"], 1)
        self.assertEqual(first_binding["result_channel"], "broker-submit")
        result = first_leaf / "result.json"
        result.write_bytes(b'{"schema_version":2,"status":"completed"}')
        result.chmod(0o600)
        code, stdout, stderr = self.call(f"result {review} 1 1")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout, result.read_bytes())

        code, stdout, stderr = self.call(
            f"prepare-review {self.checkout} {review} {base} {task_id} "
            f"1 2 broker-submit 1 1 7 {new_result_id(task_id, 1, 7)} "
            f"{sha256(result.read_bytes())}"
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["result_generation"], 2)
        second_leaf = context / "generations/attempt-1-generation-2"
        self.assertTrue(result.is_file(), "switching must preserve the old generation")
        self.assertEqual(self.call(f"result {review} 1 2")[0], 66)
        second = second_leaf / "result.json"
        second.write_bytes(b'{"schema_version":2,"status":"question"}')
        second.chmod(0o600)
        self.assertEqual(self.call(f"result {review} 1 1")[1], result.read_bytes())
        self.assertEqual(self.call(f"result {review} 1 2")[1], second.read_bytes())
        self.assertEqual(
            json.loads((context / "active.json").read_text())["result_generation"],
            2,
        )

        pinned, binding, context_fd = self.session.pin_review_worktree(task_id, str(review))
        os.close(context_fd)
        self.session.cleanup_review_context(task_id, pinned, binding)
        pinned.close()
        self.assertFalse(review.exists())
        self.assertFalse((self.session.REVIEW_RUNTIME_ROOT / task_id).exists())
        after = (
            subprocess.check_output(
                ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
            ).strip(),
            (self.checkout / ".git" / "index").read_bytes(),
            subprocess.check_output(
                ["git", "-C", str(self.checkout), "status", "--porcelain=v1", "-z"]
            ),
        )
        self.assertEqual(after, before)

    def test_legacy_provider_result_migrates_exactly_and_cleanup_removes_context(self):
        source_identity = pwd.getpwuid(os.getuid())
        original_getpwnam = self.session.pwd.getpwnam
        self.session.pwd.getpwnam = lambda name: (
            source_identity
            if name in {self.session.CLAUDE_USER, "ai-link-control"}
            else original_getpwnam(name)
        )
        self.addCleanup(setattr, self.session.pwd, "getpwnam", original_getpwnam)
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        result = self.review_result(task_id, 1)
        review, context, _base, operands, capability = self.legacy_review_context(
            result=result
        )

        code, _, stderr = self.call(
            "prepare-review " + " ".join(operands), capability=capability
        )
        self.assertEqual(code, 0, stderr)
        leaf = context / "generations" / "attempt-1-generation-1"
        self.assertEqual((leaf / "result.json").read_bytes(), result)
        self.assertFalse((context / "result").exists())
        self.assertFalse(
            any(name.startswith(".generations-migration-") for name in os.listdir(context))
        )
        self.assertEqual(
            json.loads((context / "binding.json").read_text())["result_channel"],
            "provider-file",
        )
        code, stdout, stderr = self.call(f"result {review} 1 1")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout, result)

        pinned, binding, context_fd = self.session.pin_review_worktree(
            operands[3], str(review)
        )
        os.close(context_fd)
        self.session.cleanup_review_context(operands[3], pinned, binding)
        pinned.close()
        self.assertFalse(review.exists())
        self.assertFalse(context.exists())

    def test_legacy_broker_result_and_waiting_generation_migrate_with_prior_proof(self):
        source_identity = pwd.getpwuid(os.getuid())
        original_getpwnam = self.session.pwd.getpwnam
        self.session.pwd.getpwnam = lambda name: (
            source_identity
            if name in {self.session.CLAUDE_USER, self.session.REVIEW_USER, "ai-link-control"}
            else original_getpwnam(name)
        )
        self.addCleanup(setattr, self.session.pwd, "getpwnam", original_getpwnam)
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        managed_result = self.review_result(task_id, 1)
        _review, context, _base, operands, capability = self.legacy_review_context(
            managed=True, result=managed_result
        )
        code, _, stderr = self.call(
            "prepare-review " + " ".join(operands), capability=capability
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            (context / "generations/attempt-1-generation-1/result.json").read_bytes(),
            managed_result,
        )

        later_task = "task-be000000-0000-4000-8000-00000000d140"
        _later_review, later_context, _base, later, later_capability = (
            self.legacy_review_context(
                task_id=later_task, generation=2, managed=True, result=None
            )
        )
        code, _, stderr = self.call(
            "prepare-review " + " ".join(later), capability=later_capability
        )
        self.assertEqual(code, 0, stderr)
        self.assertTrue(
            (later_context / "generations/attempt-1-generation-2").is_dir()
        )
        self.assertFalse((later_context / "result").exists())

        continued_task = "task-ce000000-0000-4000-8000-00000000d140"
        prior_question = self.review_result(continued_task, 1, status="question")
        _continued, continued_context, _base, continued, continued_capability = (
            self.legacy_review_context(
                task_id=continued_task,
                generation=2,
                managed=True,
                result=prior_question,
            )
        )
        code, _, stderr = self.call(
            "prepare-review " + " ".join(continued),
            capability=continued_capability,
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            (
                continued_context
                / "generations/attempt-1-generation-1/result.json"
            ).read_bytes(),
            prior_question,
        )
        self.assertTrue(
            (continued_context / "generations/attempt-1-generation-2").is_dir()
        )
        self.assertFalse(
            (
                continued_context
                / "generations/attempt-1-generation-2/result.json"
            ).exists()
        )
        self.assertFalse((continued_context / "result").exists())

    def test_legacy_migration_recovers_staging_rollback_and_partial_retirement(self):
        source_identity = pwd.getpwuid(os.getuid())
        original_getpwnam = self.session.pwd.getpwnam
        self.session.pwd.getpwnam = lambda name: (
            source_identity
            if name in {self.session.CLAUDE_USER, "ai-link-control"}
            else original_getpwnam(name)
        )
        self.addCleanup(setattr, self.session.pwd, "getpwnam", original_getpwnam)
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        result = self.review_result(task_id, 1)
        _review, context, _base, operands, capability = self.legacy_review_context(
            result=result
        )
        stale_binding = context / ".binding.json.new-999-0123456789abcdef"
        stale_binding.write_bytes(b"partial")
        stale_binding.chmod(0o600)
        old_stale_binding = context / "binding.json.new-998"
        old_stale_binding.write_bytes(b"partial")
        old_stale_binding.chmod(0o600)
        stale_tree = context / ".generations-migration-999-fedcba9876543210"
        stale_tree.mkdir(mode=0o700)
        (stale_tree / "partial").write_bytes(b"partial")

        original_write = self.session._write_review_binding
        failed = False

        def fail_commit(path, value, group_id, **kwargs):
            nonlocal failed
            if path == context / "binding.json" and not failed:
                failed = True
                raise OSError("injected migration commit failure")
            return original_write(path, value, group_id, **kwargs)

        with patch.object(self.session, "_write_review_binding", side_effect=fail_commit):
            with self.assertRaisesRegex(OSError, "injected migration commit failure"):
                self.call(
                    "prepare-review " + " ".join(operands), capability=capability
                )
        self.assertEqual(
            set(json.loads((context / "binding.json").read_text())),
            {"base_sha", "repo", "task_id", "worktree"},
        )
        self.assertEqual((context / "result/result.json").read_bytes(), result)
        self.assertFalse((context / "generations").exists())
        self.assertFalse(stale_binding.exists())
        self.assertFalse(old_stale_binding.exists())
        self.assertFalse(stale_tree.exists())

        original_rename = self.session.os.rename
        renamed = False

        def crash_after_generation_rename(source, target, *args, **kwargs):
            nonlocal renamed
            if target == "generations" and not renamed:
                renamed = True
                original_rename(source, target, *args, **kwargs)
                raise OSError("injected crash after generation rename")
            return original_rename(source, target, *args, **kwargs)

        with patch.object(self.session.os, "rename", side_effect=crash_after_generation_rename):
            with self.assertRaisesRegex(OSError, "after generation rename"):
                self.call(
                    "prepare-review " + " ".join(operands), capability=capability
                )
        self.assertEqual(
            set(json.loads((context / "binding.json").read_text())),
            {"base_sha", "repo", "task_id", "worktree"},
        )
        self.assertTrue((context / "generations/attempt-1-generation-1").is_dir())
        self.assertEqual((context / "result/result.json").read_bytes(), result)
        staged_result = context / "generations/attempt-1-generation-1/result.json"
        staged_result.write_bytes(b"corrupt")
        staged_result.chmod(0o600)
        code, _, stderr = self.call(
            "prepare-review " + " ".join(operands), capability=capability
        )
        self.assertEqual(code, 65, stderr)
        self.assertIn(b"differs from the legacy bytes", stderr)
        self.assertEqual((context / "result/result.json").read_bytes(), result)
        staged_result.write_bytes(result)
        staged_result.chmod(0o600)

        original_rmdir = self.session.os.rmdir
        interrupted = False

        def fail_retirement(path, *args, **kwargs):
            nonlocal interrupted
            if path == "result" and not interrupted:
                interrupted = True
                raise OSError("injected retirement failure")
            return original_rmdir(path, *args, **kwargs)

        with patch.object(self.session.os, "rmdir", side_effect=fail_retirement):
            with self.assertRaisesRegex(OSError, "injected retirement failure"):
                self.call(
                    "prepare-review " + " ".join(operands), capability=capability
                )
        self.assertTrue((context / "result").is_dir())
        self.assertEqual(os.listdir(context / "result"), [])
        self.assertEqual(
            (context / "generations/attempt-1-generation-1/result.json").read_bytes(),
            result,
        )
        code, _, stderr = self.call(
            "prepare-review " + " ".join(operands), capability=capability
        )
        self.assertEqual(code, 0, stderr)
        self.assertFalse((context / "result").exists())

    def test_waiting_generation_migration_crash_replays_exact_prior_archive(self):
        source_identity = pwd.getpwuid(os.getuid())
        original_getpwnam = self.session.pwd.getpwnam
        self.session.pwd.getpwnam = lambda name: (
            source_identity
            if name in {self.session.CLAUDE_USER, self.session.REVIEW_USER, "ai-link-control"}
            else original_getpwnam(name)
        )
        self.addCleanup(setattr, self.session.pwd, "getpwnam", original_getpwnam)
        task_id = "task-de000000-0000-4000-8000-00000000d140"
        prior = self.review_result(task_id, 1, status="question")
        _review, context, _base, operands, capability = self.legacy_review_context(
            task_id=task_id, generation=2, managed=True, result=prior
        )
        original_rename = self.session.os.rename
        crashed = False

        def crash_after_generation_rename(source, target, *args, **kwargs):
            nonlocal crashed
            if target == "generations" and not crashed:
                crashed = True
                original_rename(source, target, *args, **kwargs)
                raise OSError("injected waiting-generation migration crash")
            return original_rename(source, target, *args, **kwargs)

        with patch.object(
            self.session.os, "rename", side_effect=crash_after_generation_rename
        ):
            with self.assertRaisesRegex(OSError, "waiting-generation migration crash"):
                self.call(
                    "prepare-review " + " ".join(operands), capability=capability
                )
        self.assertEqual(
            (context / "result/result.json").read_bytes(), prior
        )
        self.assertEqual(
            (
                context / "generations/attempt-1-generation-1/result.json"
            ).read_bytes(),
            prior,
        )
        self.assertTrue(
            (context / "generations/attempt-1-generation-2/binding.json").is_file()
        )
        code, _, stderr = self.call(
            "prepare-review " + " ".join(operands), capability=capability
        )
        self.assertEqual(code, 0, stderr)
        self.assertFalse((context / "result").exists())
        self.assertEqual(
            (
                context / "generations/attempt-1-generation-1/result.json"
            ).read_bytes(),
            prior,
        )
        self.assertFalse(
            (
                context / "generations/attempt-1-generation-2/result.json"
            ).exists()
        )

    def test_waiting_generation_migration_refuses_changed_prior_bytes(self):
        source_identity = pwd.getpwuid(os.getuid())
        original_getpwnam = self.session.pwd.getpwnam
        self.session.pwd.getpwnam = lambda name: (
            source_identity
            if name in {self.session.CLAUDE_USER, self.session.REVIEW_USER, "ai-link-control"}
            else original_getpwnam(name)
        )
        self.addCleanup(setattr, self.session.pwd, "getpwnam", original_getpwnam)
        task_id = "task-ee000000-0000-4000-8000-00000000d140"
        prior = self.review_result(task_id, 1, status="question")
        _review, context, _base, operands, capability = self.legacy_review_context(
            task_id=task_id, generation=2, managed=True, result=prior
        )
        changed = canonical_json({
            **json.loads(prior), "report": "changed after signed persistence",
        }) + b"\n"
        (context / "result/result.json").write_bytes(changed)
        (context / "result/result.json").chmod(0o600)
        code, _, stderr = self.call(
            "prepare-review " + " ".join(operands), capability=capability
        )
        self.assertEqual(code, 65, stderr)
        self.assertIn(b"signed prior digest", stderr)
        self.assertEqual((context / "result/result.json").read_bytes(), changed)
        self.assertFalse((context / "generations").exists())

    def test_legacy_migration_refuses_malformed_binding_and_wrong_result_owner(self):
        source_identity = pwd.getpwuid(os.getuid())
        original_getpwnam = self.session.pwd.getpwnam
        self.session.pwd.getpwnam = lambda name: (
            source_identity
            if name in {self.session.CLAUDE_USER, "ai-link-control"}
            else original_getpwnam(name)
        )
        self.addCleanup(setattr, self.session.pwd, "getpwnam", original_getpwnam)
        result = b'{"status":"completed"}\n'
        _review, context, _base, operands, capability = self.legacy_review_context(
            result=result
        )
        malformed = json.loads((context / "binding.json").read_text())
        malformed["result_channel"] = "provider-file"
        (context / "binding.json").write_bytes(canonical_json(malformed) + b"\n")
        code, _, stderr = self.call(
            "prepare-review " + " ".join(operands), capability=capability
        )
        self.assertEqual(code, 65, stderr)
        self.assertTrue((context / "result/result.json").is_file())

        (context / "binding.json").write_bytes(
            canonical_json({
                "base_sha": operands[2], "repo": operands[0],
                "task_id": operands[3], "worktree": operands[1],
            }) + b"\n"
        )
        wrong_control = SimpleNamespace(
            pw_uid=source_identity.pw_uid + 10000,
            pw_gid=source_identity.pw_gid,
        )
        with patch.object(self.session, "_control_identity", return_value=wrong_control):
            code, _, stderr = self.call(
                "prepare-review " + " ".join(operands), capability=capability
            )
        self.assertEqual(code, 65, stderr)
        self.assertIn(b"result directory is not control-private", stderr)
        self.assertEqual((context / "result/result.json").read_bytes(), result)

    def test_managed_review_switches_broker_generations_and_refuses_stale_run(self):
        self.session.GIT_BIN = "/usr/bin/git"
        self.session.REVIEW_RUNTIME_ROOT = self.root / "review-contexts"
        self.session.REVIEW_RUNTIME_ROOT.mkdir(mode=0o710)
        subprocess.run(["git", "init", "-q", str(self.checkout)], check=True)
        subprocess.run(
            ["git", "-C", str(self.checkout), "config", "user.email", "test@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.checkout), "config", "user.name", "AI Link Test"],
            check=True,
        )
        (self.checkout / "src.txt").write_text("managed bytes\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "src.txt"], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "base"], check=True)
        base = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        review = self.root / "worktrees" / "managed-review"
        managed_workdir = str(self.session.CLAUDE_HOME / "worktrees" / "ai-link-review" / "ae000000")
        source_identity = pwd.getpwuid(os.getuid())
        original_getpwnam = self.session.pwd.getpwnam
        self.session.pwd.getpwnam = lambda name: (
            source_identity
            if name in {self.session.CLAUDE_USER, self.session.REVIEW_USER, "ai-link-control"}
            else original_getpwnam(name)
        )
        self.addCleanup(
            setattr, self.session.pwd, "getpwnam", original_getpwnam
        )
        broker_call = self.session.broker_call

        def managed_broker_call(operation, request):
            response = broker_call(operation, request)
            if operation == "kz_begin":
                response["managed_agent"] = True
            return response

        self.session.broker_call = managed_broker_call

        def capability(verb: str, operands: list[str], payload: bytes = b"") -> str:
            return encode_request(
                {
                    "schema_version": 1,
                    "verb": verb,
                    "task_id": task_id,
                    "attempt": 1,
                    "packet_sha256": "b" * 64,
                    "payload_sha256": sha256(payload),
                    "repo_path": str(self.checkout),
                    "workdir": managed_workdir,
                    "operands_sha256": hash_object(operands),
                    "session_id": None,
                    "lease_id": "lease-test",
                    "lease_owner": "runner-test",
                }
            )

        wrong = [
            str(self.checkout), str(review), base, task_id,
            "1", "1", "provider-file", "-", "-", "-", "-", "-",
        ]
        code, _, stderr = self.call(
            "prepare-review " + " ".join(wrong),
            capability=capability("prepare-review", wrong),
        )
        self.assertEqual(code, 65, stderr)

        first = [
            str(self.checkout), str(review), base, task_id,
            "1", "1", "broker-submit", "-", "-", "-", "-", "-",
        ]
        code, _, stderr = self.call(
            "prepare-review " + " ".join(first),
            capability=capability("prepare-review", first),
        )
        self.assertEqual(code, 0, stderr)
        context = self.session.REVIEW_RUNTIME_ROOT / task_id
        self.assertEqual(
            json.loads((context / "binding.json").read_text())["result_channel"],
            "broker-submit",
        )

        second = [
            *first[:5],
            "2",
            "broker-submit",
            "1",
            "1",
            "7",
            new_result_id(task_id, 1, 7),
            "a" * 64,
        ]
        code, _, stderr = self.call(
            "prepare-review " + " ".join(second),
            capability=capability("prepare-review", second),
        )
        self.assertEqual(code, 0, stderr)
        old_leaf = context / "generations/attempt-1-generation-1"
        new_leaf = context / "generations/attempt-1-generation-2"
        self.assertTrue(old_leaf.is_dir())
        self.assertTrue(new_leaf.is_dir())

        stale_operands = [str(review), task_id, "1", "1"]
        code, _, stderr = self.call(
            "claude-run " + " ".join(stale_operands),
            b"managed assignment",
            capability=capability(
                "claude-run", stale_operands, b"managed assignment"
            ),
        )
        self.assertEqual(code, 65, stderr)
        self.assertIn(b"non-active result generation", stderr)

        exact_result = new_leaf / "result.json"
        exact_result.write_bytes(b'{"status":"completed"}')
        exact_result.chmod(0o600)
        current_operands = [str(review), task_id, "1", "2"]
        self.session.broker_call = lambda operation, request: {
            "ok": True,
            "action": "allow",
            "nonce": "a" * 64,
            "result_generation": 2,
        }
        code, stdout, stderr = self.call(
            "claude-run " + " ".join(current_operands),
            b"managed assignment",
            capability=capability(
                "claude-run", current_operands, b"managed assignment"
            ),
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout, exact_result.read_bytes())

    def exact_base_capability(self, verb: str, operands: list[str]) -> str:
        request = {
                "schema_version": 1,
                "verb": verb,
                "task_id": operands[1],
                "attempt": int(operands[2]) - 1,
                "packet_sha256": operands[3],
                "payload_sha256": sha256(b""),
                "repo_path": operands[0],
                "workdir": str(self.root / "unused-worktree"),
                "operands_sha256": hash_object(operands),
                "session_id": None,
                "lease_id": None,
                "lease_owner": None,
            }
        if verb == "export-base" and len(operands) == 7:
            request["transfer"] = {"have_sha": operands[-1]}
        return encode_request(request)

    def prepare_private_source(self) -> tuple[list[str], str, bytes, bytes]:
        self.session.GIT_BIN = "/usr/bin/git"
        self.session.AGENT_USER = __import__("pwd").getpwuid(os.getuid()).pw_name
        self.session.BASE_SPOOL_ROOT = self.root / "base-spool"
        subprocess.run(["git", "init", "-q", str(self.checkout)], check=True)
        subprocess.run(
            ["git", "-C", str(self.checkout), "config", "user.email", "test@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.checkout), "config", "user.name", "AI Link Test"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.checkout), "remote", "add", "origin", "git@github.com:example/demo.git"],
            check=True,
        )
        (self.checkout / "private.bin").write_bytes(b"private source\n" * 8192)
        subprocess.run(["git", "-C", str(self.checkout), "add", "private.bin"], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "private base"], check=True)
        base = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        status = subprocess.check_output(
            ["git", "-C", str(self.checkout), "status", "--porcelain=v1", "-z"]
        )
        index = (self.checkout / ".git/index").read_bytes()
        operands = [
            str(self.checkout),
            "task-ae000000-0000-4000-8000-00000000d140",
            "1",
            "b" * 64,
            base,
            "github.com/example/demo",
        ]
        return operands, base, status, index

    def test_exact_base_export_reuses_disk_pack_and_cleanup_is_idempotent(self):
        operands, base, status, index = self.prepare_private_source()
        token = self.exact_base_capability("export-base", operands)
        first = self.call("export-base " + " ".join(operands), capability=token)
        second = self.call("export-base " + " ".join(operands), capability=token)
        self.assertEqual(first[0], 0, first[2])
        self.assertEqual(second[0], 0, second[2])
        self.assertEqual(first[2], b"", "an absent first receipt is normal, not an error")
        self.assertEqual(first[1], second[1])
        receipt = json.loads(first[1])
        pack = Path(receipt["spool_path"])
        self.assertTrue(pack.is_file())
        self.assertEqual(pack.stat().st_nlink, 1)
        self.assertEqual(stat.S_IMODE(pack.stat().st_mode), 0o640)
        digest = hashlib.sha256()
        with pack.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        self.assertEqual(digest.hexdigest(), receipt["pack_sha256"])
        self.assertEqual(receipt["source_head"], base)
        self.assertEqual(
            subprocess.check_output(["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True).strip(),
            base,
        )
        self.assertEqual(
            subprocess.check_output(["git", "-C", str(self.checkout), "status", "--porcelain=v1", "-z"]),
            status,
        )
        self.assertEqual((self.checkout / ".git/index").read_bytes(), index)
        cleanup = self.exact_base_capability("base-spool-cleanup", operands)
        cleaned = self.call("base-spool-cleanup " + " ".join(operands), capability=cleanup)
        absent = self.call("base-spool-cleanup " + " ".join(operands), capability=cleanup)
        self.assertEqual(cleaned[0], 0, cleaned[2])
        self.assertEqual(absent[0], 0, absent[2])
        self.assertFalse(pack.exists())

    def test_exact_base_export_uses_verified_common_ancestor_and_replays_receipt(self):
        operands, common, _status, _index = self.prepare_private_source()
        (self.checkout / "base-a.txt").write_text("base a\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "base-a.txt"], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "base a"], check=True)
        approved_base = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        subprocess.run(["git", "-C", str(self.checkout), "checkout", "-qb", "candidate", common], check=True)
        (self.checkout / "candidate.txt").write_text("candidate only\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "candidate.txt"], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "candidate"], check=True)
        candidate = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        operands[4] = approved_base
        operands.append(candidate)

        token = self.exact_base_capability("export-base", operands)
        first = self.call("export-base " + " ".join(operands), capability=token)
        replay_operands = [*operands[:-1], approved_base]
        replay = self.call(
            "export-base " + " ".join(replay_operands),
            capability=self.exact_base_capability("export-base", replay_operands),
        )

        self.assertEqual(first[0], 0, first[2])
        self.assertEqual(replay[0], 0, replay[2])
        self.assertEqual(first[1], replay[1])
        receipt = json.loads(first[1])
        self.assertEqual(receipt["schema_version"], 2)
        self.assertEqual(receipt["have_sha"], common)
        self.assertLess(receipt["pack_bytes"], 32 * 1024)
        pack = Path(receipt["spool_path"]).read_bytes()
        objects = self.root / "incremental-objects"
        objects.mkdir()
        indexed = subprocess.run(
            ["git", "-C", str(self.checkout), "index-pack", "--stdin"],
            input=pack,
            env={**os.environ, "GIT_OBJECT_DIRECTORY": str(objects)},
            capture_output=True,
            check=False,
        )
        self.assertEqual(indexed.returncode, 0, indexed.stderr.decode())
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.checkout), "merge-base", candidate, approved_base],
                text=True,
            ).strip(),
            common,
        )

    def test_exact_base_export_uses_approved_base_as_have_for_descendant_hint(self):
        operands, common, _status, _index = self.prepare_private_source()
        (self.checkout / "approved.txt").write_text("approved base\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "approved.txt"], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "approved base"], check=True)
        approved = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        (self.checkout / "later.txt").write_text("candidate descendant\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "later.txt"], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "later"], check=True)
        descendant = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        operands[1] = "task-33333333-3333-4333-8333-333333333333"
        operands[4] = approved
        operands.append(descendant)

        result = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )

        self.assertEqual(result[0], 0, result[2])
        receipt = json.loads(result[1])
        self.assertEqual(receipt["schema_version"], 2)
        self.assertEqual(receipt["have_sha"], approved)
        self.assertNotEqual(approved, common)

    def test_exact_base_export_falls_back_to_full_for_unknown_hint_and_allows_empty_difference(self):
        operands, base, _status, _index = self.prepare_private_source()
        operands[1] = "task-11111111-1111-4111-8111-111111111111"
        operands.append("0" * 40)
        unknown = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )
        self.assertEqual(unknown[0], 0, unknown[2])
        full_receipt = json.loads(unknown[1])
        self.assertEqual(full_receipt["schema_version"], 1)
        self.assertNotIn("have_sha", full_receipt)
        cleanup_operands = operands[:6]
        self.call(
            "base-spool-cleanup " + " ".join(cleanup_operands),
            capability=self.exact_base_capability("base-spool-cleanup", cleanup_operands),
        )

        empty_operands = [*operands[:6], base]
        empty_operands[1] = "task-22222222-2222-4222-8222-222222222222"
        empty = self.call(
            "export-base " + " ".join(empty_operands),
            capability=self.exact_base_capability("export-base", empty_operands),
        )
        self.assertEqual(empty[0], 0, empty[2])
        empty_receipt = json.loads(empty[1])
        self.assertEqual(empty_receipt["schema_version"], 2)
        self.assertEqual(empty_receipt["have_sha"], base)
        self.assertGreater(empty_receipt["pack_bytes"], 0)

    def test_v2_cleanup_allows_v1_export_for_the_same_attempt(self):
        operands, common, _status, _index = self.prepare_private_source()
        # The runner calls from its own directory, closed to the account of the checkout.
        closed = self.root / "service"
        closed.mkdir()
        self.addCleanup(closed.chmod, 0o700)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(closed)
        closed.chmod(0)
        (self.checkout / "approved.txt").write_text("approved base\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "approved.txt"], check=True)
        subprocess.run(
            ["git", "-C", str(self.checkout), "commit", "-qm", "approved base"],
            check=True,
        )
        base = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        operands[1] = "task-55555555-5555-4555-8555-555555555555"
        operands[4] = base
        incremental_operands = [*operands, common]

        incremental = self.call(
            "export-base " + " ".join(incremental_operands),
            capability=self.exact_base_capability("export-base", incremental_operands),
        )
        self.assertEqual(incremental[0], 0, incremental[2])
        incremental_receipt = json.loads(incremental[1])
        self.assertEqual(incremental_receipt["schema_version"], 2)
        self.assertEqual(incremental_receipt["have_sha"], common)
        self.assertEqual(incremental[2], b"")

        cleanup_operands = operands[:6]
        cleanup = self.call(
            "base-spool-cleanup " + " ".join(cleanup_operands),
            capability=self.exact_base_capability("base-spool-cleanup", cleanup_operands),
        )
        self.assertEqual(cleanup[0], 0, cleanup[2])

        full = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )
        self.assertEqual(full[0], 0, full[2])
        full_receipt = json.loads(full[1])
        self.assertEqual(full_receipt["schema_version"], 1)
        self.assertNotIn("have_sha", full_receipt)
        self.assertEqual(full_receipt["task_id"], incremental_receipt["task_id"])
        self.assertEqual(full_receipt["attempt"], incremental_receipt["attempt"])
        self.assertEqual(full_receipt["spool_path"], incremental_receipt["spool_path"])

        final_cleanup = self.call(
            "base-spool-cleanup " + " ".join(cleanup_operands),
            capability=self.exact_base_capability("base-spool-cleanup", cleanup_operands),
        )
        self.assertEqual(final_cleanup[0], 0, final_cleanup[2])

    def test_exact_base_receipt_read_loops_across_short_regular_file_reads(self):
        operands, _base, _status, _index = self.prepare_private_source()
        token = self.exact_base_capability("export-base", operands)
        first = self.call("export-base " + " ".join(operands), capability=token)
        self.assertEqual(first[0], 0, first[2])
        receipt_path = (
            self.session.BASE_SPOOL_ROOT / operands[1] / "attempt-1.json"
        )
        receipt_identity = (receipt_path.stat().st_dev, receipt_path.stat().st_ino)
        real_read = os.read

        def short_receipt_read(descriptor, count):
            info = os.fstat(descriptor)
            if (info.st_dev, info.st_ino) == receipt_identity and count:
                count = min(count, 1)
            return real_read(descriptor, count)

        with patch.object(self.session.os, "read", side_effect=short_receipt_read):
            reused = self.call("export-base " + " ".join(operands), capability=token)

        self.assertEqual(reused[0], 0, reused[2])
        self.assertEqual(reused[2], b"")
        self.assertEqual(reused[1], first[1])

    def test_exact_base_export_requires_native_registered_history(self):
        operands, base, _status, _index = self.prepare_private_source()
        other = self.root / "other-source"
        subprocess.run(["git", "init", "-q", str(other)], check=True)

        def git(path, *args, **options):
            return subprocess.check_output(["git", "-C", str(path), *args], **options)

        git(other, "-c", "user.name=Fixture", "-c", "user.email=t@t",
            "commit", "--allow-empty", "-qm", "unrelated")
        outside = git(other, "rev-parse", "HEAD").decode().strip()
        alternate = self.checkout / ".git/objects/info/alternates"
        alternate.write_text(str(other / ".git/objects") + "\n")
        foreign = [*operands[:4], outside, operands[5]]
        for kind in ("alternate", "alternate-only ref", "unreachable native object"):
            with self.subTest(kind=kind):
                if kind == "alternate-only ref":
                    git(self.checkout, "update-ref", "refs/heads/fixture", outside)
                if kind == "unreachable native object":
                    git(self.checkout, "update-ref", "-d", "refs/heads/fixture")
                    pack = git(other, "pack-objects", "--stdout", "--revs",
                               input=(outside + "\n").encode())
                    git(self.checkout, "index-pack", "--stdin", input=pack)
                self.assertEqual(git(self.checkout, "cat-file", "-t", outside).strip(), b"commit")
                refused = self.call(
                    "export-base " + " ".join(foreign),
                    capability=self.exact_base_capability("export-base", foreign),
                )
                self.assertEqual(refused[0], 65, refused[2])
                self.assertIn(b"source history", refused[2])
                self.assertFalse((self.session.BASE_SPOOL_ROOT / operands[1]).exists())
        # Native history remains usable with an alternate configured.
        git(self.checkout, "pack-refs", "--all")
        exported = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )
        self.assertEqual(exported[0], 0, exported[2])
        self.assertEqual(json.loads(exported[1])["base_sha"], base)

    def test_exact_base_export_preserves_a_preexisting_dirty_source(self):
        operands, base, _status, index = self.prepare_private_source()
        tracked = self.checkout / "private.bin"
        tracked.write_bytes(tracked.read_bytes() + b"uncommitted tail\n")
        untracked = self.checkout / "owner-salvage.txt"
        untracked.write_text("preserve me\n", encoding="utf-8")
        status = subprocess.check_output(
            ["git", "-C", str(self.checkout), "status", "--porcelain=v1", "-z"]
        )
        tracked_bytes = tracked.read_bytes()
        untracked_bytes = untracked.read_bytes()

        result = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )

        self.assertEqual(result[0], 0, result[2])
        receipt = json.loads(result[1])
        self.assertEqual(receipt["source_head"], base)
        self.assertEqual(tracked.read_bytes(), tracked_bytes)
        self.assertEqual(untracked.read_bytes(), untracked_bytes)
        self.assertEqual((self.checkout / ".git/index").read_bytes(), index)
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.checkout), "status", "--porcelain=v1", "-z"]
            ),
            status,
        )

    def test_exact_base_export_refuses_source_mutation_during_pack(self):
        operands, _base, _status, _index = self.prepare_private_source()
        tracked = self.checkout / "private.bin"
        tracked.write_bytes(tracked.read_bytes() + b"dirty before pack\n")
        real_pack = self.session._write_exact_pack

        def mutate_after_pack(checkout, output_fd, base_sha, history_git, have_sha):
            real_pack(checkout, output_fd, base_sha, history_git, have_sha)
            tracked.write_bytes(tracked.read_bytes() + b"changed during pack\n")

        with patch.object(self.session, "_write_exact_pack", mutate_after_pack):
            result = self.call(
                "export-base " + " ".join(operands),
                capability=self.exact_base_capability("export-base", operands),
            )
        self.assertEqual(result[0], 65)
        self.assertIn(b"source checkout changed", result[2])
        task_dir = self.session.BASE_SPOOL_ROOT / operands[1]
        self.assertFalse((task_dir / "attempt-1.pack").exists())

    def test_exact_base_export_reaps_only_old_exact_spools(self):
        operands, _base, _status, _index = self.prepare_private_source()
        stale = (
            self.session.BASE_SPOOL_ROOT
            / "task-11111111-1111-4111-8111-111111111111"
        )
        self.session.BASE_SPOOL_ROOT.mkdir(mode=0o750)
        self.session.BASE_SPOOL_ROOT.chmod(0o750)
        stale.mkdir(mode=0o750)
        stale.chmod(0o750)
        for name, body in (
            ("attempt-1.pack", b"old pack"),
            ("attempt-1.json", b"{}"),
        ):
            path = stale / name
            path.write_bytes(body)
            path.chmod(0o640)
            os.utime(
                path,
                (0, 0),
            )
        os.utime(stale, (0, 0))
        result = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )
        self.assertEqual(result[0], 0, result[2])
        self.assertFalse(stale.exists())

    def test_exact_base_export_enforces_global_spool_quota(self):
        operands, _base, _status, _index = self.prepare_private_source()
        self.session.MAX_BASE_SPOOL_BYTES = self.session.MAX_BASE_PACK_BYTES - 1
        result = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )
        self.assertEqual(result[0], 69)
        self.assertIn(b"no quota", result[2])

    def test_exact_base_export_refuses_identity_and_hardlink_drift(self):
        operands, _base, _status, _index = self.prepare_private_source()
        wrong = [*operands[:-1], "github.com/example/other"]
        refused = self.call(
            "export-base " + " ".join(wrong),
            capability=self.exact_base_capability("export-base", wrong),
        )
        self.assertEqual(refused[0], 65)
        token = self.exact_base_capability("export-base", operands)
        exported = self.call("export-base " + " ".join(operands), capability=token)
        self.assertEqual(exported[0], 0, exported[2])
        pack = Path(json.loads(exported[1])["spool_path"])
        os.link(pack, pack.with_suffix(".hardlink"))
        drift = self.call("export-base " + " ".join(operands), capability=token)
        self.assertEqual(drift[0], 65)
        self.assertIn(b"unsafe", drift[2])
        self.assertIn(b"exact-base", drift[2])

    def test_exact_base_export_accepts_advanced_and_diverged_source_heads(self):
        operands, base, _status, _index = self.prepare_private_source()
        linked = self.root / "linked-source"
        linked.symlink_to(self.checkout, target_is_directory=True)
        linked_operands = [str(linked), *operands[1:]]
        linked_result = self.call(
            "export-base " + " ".join(linked_operands),
            capability=self.exact_base_capability("export-base", linked_operands),
        )
        self.assertEqual(linked_result[0], 65)
        self.assertIn(b"symlink/non-directory", linked_result[2])

        (self.checkout / "later.txt").write_text("later\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "later.txt"], check=True)
        subprocess.run(["git", "-C", str(self.checkout), "commit", "-qm", "later"], check=True)
        descendant = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        self.assertNotEqual(descendant, base)
        advanced = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )
        self.assertEqual(advanced[0], 0, advanced[2])
        self.assertEqual(json.loads(advanced[1])["source_head"], descendant)

        subprocess.run(
            ["git", "-C", str(self.checkout), "checkout", "--orphan", "unrelated"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["git", "-C", str(self.checkout), "rm", "-q", "--cached", "-r", "."],
            check=True,
        )
        (self.checkout / "unrelated.txt").write_text("unrelated\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.checkout), "add", "-A"], check=True)
        subprocess.run(
            ["git", "-C", str(self.checkout), "commit", "-qm", "unrelated root"],
            check=True,
        )
        # A lost export reply must reuse the already published exact pack even
        # if the registered checkout subsequently moves.  Its receipt keeps
        # the source HEAD captured when those exact bytes were created.
        reused = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )
        self.assertEqual(reused[0], 0, reused[2])
        self.assertEqual(reused[1], advanced[1])
        self.assertEqual(json.loads(reused[1])["source_head"], descendant)
        current_head = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        self.assertNotEqual(
            json.loads(reused[1])["source_head"],
            current_head,
            "schema-v1 source_head is the capture-time HEAD, not current checkout state",
        )

        cleanup = self.call(
            "base-spool-cleanup " + " ".join(operands),
            capability=self.exact_base_capability("base-spool-cleanup", operands),
        )
        self.assertEqual(cleanup[0], 0, cleanup[2])
        diverged_head = subprocess.check_output(
            ["git", "-C", str(self.checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        self.assertNotEqual(diverged_head, base)
        self.assertNotEqual(diverged_head, descendant)
        diverged = self.call(
            "export-base " + " ".join(operands),
            capability=self.exact_base_capability("export-base", operands),
        )
        self.assertEqual(diverged[0], 0, diverged[2])
        self.assertEqual(json.loads(diverged[1])["source_head"], diverged_head)

    # -- what reaches the session CLI -------------------------------------

    def test_start_binds_the_memory_snapshot_as_add_dir(self):
        """The far side is where a snapshot path becomes readable memory."""
        worktree = self.worktree()
        memory = self.root / "memory-snapshots" / "task"
        memory.mkdir(parents=True)
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        code, _, stderr = self.call(f"start {worktree} {task_id} {memory}")
        self.assertEqual(code, 0, stderr)
        argv = self.recorded_argv("new")
        self.assertEqual(argv[:5], ["new", "--detach", "--json", "--same-dir", "."])
        self.assertEqual(self.recorded_argv("accept-workspace-trust")[0], "accept-workspace-trust")
        self.assertTrue(argv[5].startswith(session_title(task_id) + "-"))
        self.assertEqual(argv[6:8], ["--", "--add-dir"])
        published = Path(argv[8])
        self.assertNotEqual(published, memory)
        self.assertIn(".ai-link-published-memory", published.parts)
        self.assertTrue(published.is_dir())

    def test_existing_start_does_not_open_claude_or_confirm_trust(self):
        self.bound_session = "s-already-bound"
        worktree = self.worktree()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        code, stdout, stderr = self.call(f"start {worktree} {task_id}")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["state"], "existing")
        self.assertEqual(
            self.recorded()["argv"],
            ["rename", "s-already-bound", "demo · ordering · Claude · aeb208"],
        )
        self.assertNotIn("new", [item["argv"][0] for item in self.recorded_all()])
        self.assertNotIn(
            "accept-workspace-trust", [item["argv"][0] for item in self.recorded_all()]
        )
        self.assertEqual(self.session.CLAUDE_JSON.read_text(encoding="utf-8"), "{}")

    def test_start_seeds_trust_only_for_the_pinned_worktree(self):
        worktree = self.worktree()
        stranger = self.root / "elsewhere"
        stranger.mkdir()
        self.session.CLAUDE_JSON.write_text(
            json.dumps(
                {
                    "oauthAccount": {"emailAddress": "owner@example.invalid"},
                    "projects": {
                        str(stranger.resolve()): {"hasTrustDialogAccepted": True}
                    },
                }
            ),
            encoding="utf-8",
        )
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        self.assertEqual(self.call(f"start {worktree} {task_id}")[0], 0)
        document = json.loads(self.session.CLAUDE_JSON.read_text(encoding="utf-8"))
        self.assertEqual(document["oauthAccount"]["emailAddress"], "owner@example.invalid")
        self.assertTrue(
            document["projects"][str(stranger.resolve())]["hasTrustDialogAccepted"]
        )
        self.assertTrue(
            document["projects"][str(worktree.resolve())]["hasTrustDialogAccepted"]
        )

    def test_seed_trust_allows_root_helper_to_merge_agent_owned_store(self):
        """The root helper updates the store owned by the provider account."""
        worktree = self.worktree()
        agent = type("Identity", (), {"pw_uid": os.getuid(), "pw_gid": os.getgid()})()
        with patch.object(self.session.os, "geteuid", return_value=0), patch.object(
            self.session.pwd, "getpwnam", return_value=agent
        ):
            self.session.seed_workspace_trust(worktree)
        document = json.loads(self.session.CLAUDE_JSON.read_text(encoding="utf-8"))
        self.assertTrue(
            document["projects"][str(worktree.resolve())]["hasTrustDialogAccepted"]
        )

    def test_seed_trust_refuses_a_store_owned_by_a_stranger(self):
        worktree = self.worktree()
        real_fstat = self.session.os.fstat

        def fake_fstat(fd):
            info = real_fstat(fd)
            return os.stat_result(
                (
                    info.st_mode,
                    info.st_ino,
                    info.st_dev,
                    info.st_nlink,
                    info.st_uid + 1,
                    info.st_gid,
                    info.st_size,
                    info.st_atime,
                    info.st_mtime,
                    info.st_ctime,
                )
            )

        agent = type("Identity", (), {"pw_uid": os.getuid(), "pw_gid": os.getgid()})()
        with patch.object(self.session.os, "fstat", side_effect=fake_fstat), patch.object(
            self.session.os, "geteuid", return_value=0
        ), patch.object(self.session.pwd, "getpwnam", return_value=agent):
            with self.assertRaises(SystemExit) as refused:
                self.session.seed_workspace_trust(worktree)
        self.assertEqual(refused.exception.code, 69)
        self.assertEqual(self.session.CLAUDE_JSON.read_text(encoding="utf-8"), "{}")

    def test_seed_trust_refuses_a_symlinked_lock(self):
        worktree = self.worktree()
        victim = self.root / "victim"
        victim.write_text("root-owned-stand-in\n", encoding="utf-8")
        lock = Path(str(self.session.CLAUDE_JSON) + ".lock")
        lock.symlink_to(victim)
        with self.assertRaises(SystemExit) as refused:
            self.session.seed_workspace_trust(worktree)
        self.assertEqual(refused.exception.code, 69)
        self.assertEqual(victim.read_text(encoding="utf-8"), "root-owned-stand-in\n")
        self.assertTrue(lock.is_symlink())

    def test_start_without_memory_binds_nothing(self):
        worktree = self.worktree()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        self.assertEqual(self.call(f"start {worktree} {task_id}")[0], 0)
        self.assertNotIn("--add-dir", self.recorded_argv("new"))

    def test_memory_publication_survives_runner_path_swap_and_rejects_changed_retry(self):
        source = self.root / "memory-snapshots" / "task"
        source.mkdir(parents=True)
        (source / "MEMORY.md").write_text("trusted\n", encoding="utf-8")
        pinned = self.session.pin_directory(str(source), "memory directory")
        request = {
            "task_id": "task-ae000000-0000-4000-8000-00000000d140",
            "attempt": 1,
        }
        published = self.session.publish_memory_snapshot(pinned, request, "a" * 64)
        pinned.close()
        try:
            original = published.path / "MEMORY.md"
            self.assertEqual(original.read_text(encoding="utf-8"), "trusted\n")
            source.rename(source.with_name("source-old"))
            source.mkdir()
            (source / "MEMORY.md").write_text("attacker replacement\n", encoding="utf-8")
            self.assertEqual(original.read_text(encoding="utf-8"), "trusted\n")
            replacement = self.session.pin_directory(str(source), "memory directory")
            with self.assertRaises(SystemExit) as refused:
                self.session.publish_memory_snapshot(replacement, request, "a" * 64)
            replacement.close()
            self.assertEqual(refused.exception.code, 65)
        finally:
            published.close()

    def test_mount_transition_is_refused_even_when_path_is_lexically_beneath_root(self):
        child = self.root / "mounted" / "nested"
        child.mkdir(parents=True)
        mounted_inode = (self.root / "mounted").stat().st_ino

        def identity(descriptor):
            return ("mnt_id", 2 if os.fstat(descriptor).st_ino == mounted_inode else 1)

        with patch.object(self.session, "_mount_identity", side_effect=identity):
            with self.assertRaises(SystemExit) as refused:
                self.session.pin_directory(str(child), "mounted child")
        self.assertEqual(refused.exception.code, 65)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "real bind-mount negative runs only in privileged Linux CI")
    def test_real_linux_bind_mount_beneath_allowed_root_is_refused(self):
        outside = self.root / "outside"
        mountpoint = self.root / "mounted"
        outside.mkdir()
        mountpoint.mkdir()
        subprocess.run(["mount", "--bind", str(outside), str(mountpoint)], check=True)
        self.addCleanup(
            lambda: subprocess.run(["umount", str(mountpoint)], check=False)
        )
        with self.assertRaises(SystemExit) as refused:
            self.session.pin_directory(str(mountpoint), "bind mount")
        self.assertEqual(refused.exception.code, 65)

    def test_a_pending_start_recovers_only_its_nonce_named_session(self):
        worktree = self.worktree()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        nonce = "c" * 64
        title = f"{session_title(task_id)}-{nonce[:16]}"
        session_id = "s-recovered-exact"
        self.record_session_cli(
            json.dumps({"sessions": [
                {"id": session_id, "title": title, "cwd": str(worktree)},
                {"id": "s-owner", "title": "normal work", "cwd": str(worktree)},
            ]})
        )
        bindings = []

        def broker(operation, request):
            if operation == "kz_begin":
                return {"ok": True, "action": "pending", "nonce": nonce,
                        "display_name": "demo · ordering · Claude · aeb208"}
            if operation == "kz_bind":
                bindings.append(dict(request))
                return {"ok": True}
            raise AssertionError(operation)

        self.session.broker_call = broker
        code, stdout, stderr = self.call(f"start {worktree} {task_id}")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["id"], session_id)
        self.assertEqual(self.recorded_argv("list"), ["list", "--active", "--json"])
        self.assertEqual(self.recorded_argv("accept-workspace-trust")[0], "accept-workspace-trust")
        self.assertEqual(bindings[0]["session_id"], session_id)

    def test_a_pending_start_without_its_exact_session_never_starts_a_duplicate(self):
        worktree = self.worktree()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        nonce = "c" * 64
        self.record_session_cli(
            json.dumps({"sessions": [
                {"id": "s-owner", "title": session_title(task_id), "cwd": str(worktree)}
            ]})
        )
        releases = []

        def broker(operation, request):
            if operation == "kz_begin":
                return {"ok": True, "action": "pending", "nonce": nonce,
                        "display_name": "demo · ordering · Claude · aeb208"}
            if operation == "kz_release":
                releases.append(dict(request))
                return {"ok": True, "released": True}
            raise AssertionError(operation)

        self.session.broker_call = broker
        code, _, stderr = self.call(f"start {worktree} {task_id}")
        self.assertEqual(code, 69, stderr)
        self.assertEqual(self.recorded()["argv"], ["list", "--active", "--json"])
        self.assertEqual(releases[0]["nonce"], nonce)

    def test_a_committed_bind_with_a_lost_reply_is_retried_not_restarted(self):
        worktree = self.worktree()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        calls = []
        committed = set()

        def broker(operation, request):
            if operation == "kz_begin":
                return {"ok": True, "action": "start", "nonce": "d" * 64,
                        "display_name": "demo · ordering · Claude · aeb208"}
            if operation == "kz_bind":
                calls.append(dict(request))
                key = (request["task_id"], request["attempt"], request["session_id"])
                if key not in committed:
                    committed.add(key)
                    raise self.session.CapabilityUnavailable("reply lost after commit")
                return {"ok": True, "duplicate": True}
            raise AssertionError(operation)

        self.session.broker_call = broker
        code, stdout, stderr = self.call(f"start {worktree} {task_id}")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["id"], "s-20260812-000000-abcd")
        self.assertEqual(len(calls), 2)

    def test_a_lost_session_new_reply_recovers_before_reservation_release(self):
        worktree = self.worktree()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        nonce = "e" * 64
        session_id = "s-recovered-after-lost-new"
        calls = self.root / "session-calls.jsonl"
        fake = self.root / "uncertain-session"
        registry = json.dumps(
            {
                "sessions": [
                    {
                        "id": session_id,
                        "title": f"{session_title(task_id)}-{nonce[:16]}",
                        "cwd": str(worktree),
                    }
                ]
            }
        )
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import json,sys\n"
            "from pathlib import Path\n"
            f"log=Path({str(calls)!r})\n"
            "with log.open('a') as stream: stream.write(json.dumps(sys.argv[1:])+'\\n')\n"
            "if sys.argv[1]=='new': print('{lost reply'); raise SystemExit(1)\n"
            f"if sys.argv[1]=='list': print({registry!r})\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        self.session.session_cli = Mock(return_value=str(fake))
        bindings = []
        releases = []

        def broker(operation, request):
            if operation == "kz_begin":
                return {"ok": True, "action": "start", "nonce": nonce,
                        "display_name": "demo · ordering · Claude · aeb208"}
            if operation == "kz_bind":
                bindings.append(dict(request))
                return {"ok": True}
            if operation == "kz_release":
                releases.append(dict(request))
                return {"ok": True}
            raise AssertionError(operation)

        self.session.broker_call = broker
        code, stdout, stderr = self.call(f"start {worktree} {task_id}")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout), {"id": session_id, "state": "recovered"})
        self.assertEqual(bindings[0]["session_id"], session_id)
        self.assertEqual(releases, [])
        invocations = [json.loads(line) for line in calls.read_text().splitlines()]
        self.assertEqual(invocations[0][0], "new")
        self.assertEqual(invocations[1], ["list", "--active", "--json"])
        self.assertEqual(invocations[2][0], "accept-workspace-trust")

    def test_memory_snapshot_exports_only_curated_project_memory(self):
        checkout = self.checkout
        agent_home = self.root / "agent-home"
        claude_home = agent_home / ".claude"
        memory = (
            claude_home / "projects" / ClaudeProjectMemory.encode(checkout) / "memory"
        )
        memory.mkdir(parents=True)
        (memory / "MEMORY.md").write_text("- [A](a.md)\n", encoding="utf-8")
        (memory / "a.md").write_text("curated\n", encoding="utf-8")
        (memory / "archive.md").write_text("not selected\n", encoding="utf-8")
        (claude_home / ".credentials.json").write_text("SECRET\n", encoding="utf-8")
        self.session.AGENT_HOME = agent_home
        task = "task-ae000000-0000-4000-8000-00000000d140"
        code, stdout, stderr = self.call(f"memory-snapshot {checkout} {task}")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["task_id"], task)
        self.assertNotIn(b"not selected", stdout)
        self.assertNotIn(b"SECRET", stdout)

    def test_memory_snapshot_refuses_an_intermediate_hidden_source_symlink(self):
        checkout = self.checkout
        agent_home = self.root / "agent-home"
        projects = agent_home / ".claude/projects"
        projects.mkdir(parents=True)
        outside = self.root / "outside-memory-project"
        memory = outside / "memory"
        memory.mkdir(parents=True)
        (memory / "MEMORY.md").write_text("- [outside](outside.md)\n", encoding="utf-8")
        (memory / "outside.md").write_text("OUTSIDE-SENTINEL\n", encoding="utf-8")
        encoded = ClaudeProjectMemory.encode(checkout)
        (projects / encoded).symlink_to(outside, target_is_directory=True)
        self.session.AGENT_HOME = agent_home
        task = "task-ae000000-0000-4000-8000-00000000d140"

        code, stdout, stderr = self.call(f"memory-snapshot {checkout} {task}")

        self.assertEqual(code, 65, stderr)
        self.assertNotIn(b"OUTSIDE-SENTINEL", stdout)
        self.assertIn(b"symlink/non-directory", stderr)

    def test_memory_snapshot_refuses_a_symlinked_claude_state_root(self):
        checkout = self.checkout
        agent_home = self.root / "agent-home-linked-state"
        agent_home.mkdir()
        outside = self.root / "outside-claude-state"
        memory = outside / "projects" / ClaudeProjectMemory.encode(checkout) / "memory"
        memory.mkdir(parents=True)
        (memory / "MEMORY.md").write_text("- [outside](outside.md)\n", encoding="utf-8")
        (memory / "outside.md").write_text("OUTSIDE-SENTINEL\n", encoding="utf-8")
        (agent_home / ".claude").symlink_to(outside, target_is_directory=True)
        self.session.AGENT_HOME = agent_home
        task = "task-ae000000-0000-4000-8000-00000000d140"

        code, stdout, stderr = self.call(f"memory-snapshot {checkout} {task}")

        self.assertEqual(code, 65, stderr)
        self.assertNotIn(b"OUTSIDE-SENTINEL", stdout)
        self.assertIn(b"symlink/non-directory", stderr)

    def test_root_memory_snapshot_uses_the_descriptor_bound_drop_child(self):
        checkout = self.checkout
        task = "task-ae000000-0000-4000-8000-00000000d140"
        archive = json.dumps({"task_id": task}).encode("utf-8")
        invoked = subprocess.CompletedProcess([], 0, archive, b"")
        with patch.object(self.session.os, "geteuid", return_value=0), patch.object(
            self.session, "execute", return_value=invoked
        ) as execute, patch.object(self.session, "_agent_memory_capture") as in_process:
            code, stdout, stderr = self.call(f"memory-snapshot {checkout} {task}")

        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout, archive)
        in_process.assert_not_called()
        argv = execute.call_args.args[0]
        self.assertEqual(argv[1:3], [str(SESSION.resolve()), "--agent-memory-child"])
        descriptor = execute.call_args.kwargs["cwd_fd"]
        self.assertEqual(execute.call_args.kwargs["pinned_fds"], (descriptor,))
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_internal_memory_child_refuses_to_capture_before_the_agent_uid(self):
        identity = type(
            "Identity", (),
            {"pw_name": "agent", "pw_uid": 900, "pw_gid": 901},
        )()
        with patch.object(
            self.session.pwd, "getpwnam", return_value=identity
        ), patch.object(
            self.session.os, "geteuid", return_value=0
        ), patch.object(self.session, "_agent_memory_capture") as capture:
            with self.assertRaises(SystemExit) as refusal:
                self.session._agent_memory_child(
                    [
                        str(self.checkout),
                        "task-ae000000-0000-4000-8000-00000000d140",
                    ]
                )
        self.assertEqual(refusal.exception.code, 77)
        capture.assert_not_called()

    def test_cancel_task_is_bound_to_the_exact_ai_link_title(self):
        task = "task-ae000000-0000-4000-8000-00000000d140"
        session = "s-20260812-000000-abcd"
        self.record_session_cli(json.dumps({"title": f"{session_title(task)}-{'a' * 16}"}))
        code, _, stderr = self.call(f"cancel-task {task} {session}")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.recorded()["argv"], ["stop", session])

    def test_cancel_task_does_not_treat_inspect_failure_as_success(self):
        task = "task-ae000000-0000-4000-8000-00000000d140"
        session = "s-20260812-000000-abcd"
        failing = self.root / "session-fail"
        failing.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        failing.chmod(0o755)
        self.session.session_cli = Mock(return_value=str(failing))
        code, stdout, stderr = self.call(f"cancel-task {task} {session}")
        self.assertEqual(code, 69, stderr)
        self.assertNotIn(b"already-terminal", stdout)
        self.assertIn(b"cannot inspect", stderr)

    def test_cancel_task_uses_provider_title_when_display_title_differs(self):
        task = "task-ae000000-0000-4000-8000-00000000d140"
        session = "s-20260812-000000-abcd"
        self.record_session_cli(
            json.dumps(
                {
                    "title": "demo-8d",
                    PROVIDER_TITLE_FIELD: f"{session_title(task)}-{'a' * 16}",
                }
            ),
        )
        code, _, stderr = self.call(f"cancel-task {task} {session}")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.recorded()["argv"], ["stop", session])

    def test_cancel_task_refuses_a_normal_interactive_session(self):
        task = "task-ae000000-0000-4000-8000-00000000d140"
        session = "s-20260812-000000-abcd"
        owned = "s-20260812-owned-abcd"
        self.record_session_cli('{"title":"my real work"}')
        token = self.capability("cancel-task", [task, owned])
        code, _, stderr = self.call(
            f"cancel-task {task} {session}", capability=token
        )
        self.assertEqual(code, 65)
        self.assertIn(b"exact operands", stderr)

    @unittest.skipUnless(
        sys.platform.startswith("linux") and os.geteuid() == 0,
        "terminal cleanup drop boundary requires the production Linux root",
    )
    def test_terminal_cleanup_stops_only_exact_title_worktree_and_status(self):
        task = "task-ae000000-0000-4000-8000-00000000d140"
        session = "s-20260812-000000-abcd"
        worktree = self.worktree()
        title = f"{session_title(task)}-{'a' * 16}"
        calls = self.root / "cleanup-calls.jsonl"
        fake = self.root / "cleanup-session"
        active = json.dumps(
            {
                "id": session, "active": True, "serviceState": "active",
                PROVIDER_TITLE_FIELD: title, "title": "readable", "workdir": str(worktree),
            }
        )
        inactive = json.dumps(
            {
                "id": session, "active": False, "serviceState": "inactive",
                PROVIDER_TITLE_FIELD: title, "title": "renamed display only", "workdir": str(worktree),
            }
        )
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import json,sys\n"
            f"p={str(calls)!r}\n"
            "try: xs=[json.loads(x) for x in open(p)]\n"
            "except FileNotFoundError: xs=[]\n"
            "xs.append(sys.argv[1:])\n"
            "open(p,'w').write(''.join(json.dumps(x)+'\\n' for x in xs))\n"
            f"print({active!r} if len(xs)==1 else {inactive!r})\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        self.session.session_cli = Mock(return_value=str(fake))
        request = f"terminal-cleanup {task} 1 {session} {worktree} completed"
        code, stdout, stderr = self.call(request)
        self.assertEqual(code, 0, stderr)
        receipt = json.loads(stdout)
        self.assertEqual(receipt["state"], "cleaned")
        self.assertEqual(receipt[CLEANUP_TITLE_FIELD], title)
        invocations = [json.loads(line) for line in calls.read_text().splitlines()]
        self.assertEqual(
            invocations,
            [["inspect", "--json", session], ["stop", session], ["inspect", "--json", session]],
        )

    def test_terminal_cleanup_never_blind_stops_when_inspect_is_unavailable(self):
        task = "task-ae000000-0000-4000-8000-00000000d140"
        session = "s-20260812-000000-abcd"
        worktree = self.worktree()
        failing = self.root / "cleanup-inspect-fails"
        failing.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        failing.chmod(0o755)
        self.session.session_cli = Mock(return_value=str(failing))
        code, _, stderr = self.call(
            f"terminal-cleanup {task} 1 {session} {worktree} failed"
        )
        self.assertEqual(code, 69)
        self.assertIn(b"inspect", stderr)

    def test_terminal_cleanup_refuses_forged_title_or_worktree(self):
        task = "task-ae000000-0000-4000-8000-00000000d140"
        session = "s-20260812-000000-abcd"
        worktree = self.worktree()
        self.record_session_cli(
            json.dumps(
                {
                    "active": True,
                    PROVIDER_TITLE_FIELD: "human session",
                    "workdir": str(worktree),
                }
            ),
        )
        code, _, stderr = self.call(
            f"terminal-cleanup {task} 1 {session} {worktree} cancelled"
        )
        self.assertEqual(code, 65)
        self.assertIn(b"another task", stderr)
        self.assertNotIn(["stop", session], [x["argv"] for x in self.recorded_all()])

    def test_an_unreadable_snapshot_is_a_refusal_not_a_silent_clean_run(self):
        worktree = self.worktree()
        task_id = "task-ae000000-0000-4000-8000-00000000d140"
        absent = self.root / "memory-snapshots" / "gone"
        code, _, stderr = self.call(f"start {worktree} {task_id} {absent}")
        self.assertEqual(code, 69)
        self.assertIn("does not exist", stderr.decode())

    def test_the_prompt_travels_on_stdin_and_never_becomes_an_argument(self):
        hostile = "Fix $(id) `whoami`; rm -rf / --no-preserve-root\nsecond line\n"
        code, _, stderr = self.call("deliver s-20260812-000000-abcd", hostile.encode())
        self.assertEqual(code, 0, stderr)
        recorded = self.recorded()
        self.assertEqual(recorded["argv"][0:2], ["send", "--delivery-id"])
        self.assertEqual(recorded["argv"][-1], "s-20260812-000000-abcd")
        self.assertEqual(recorded["stdin"], hostile)

    def test_deliver_retries_when_the_claude_prompt_is_not_ready(self):
        script = self.root / "session-unready"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"path = {str(self.record)!r}\n"
            "state = {'n': 0, 'calls': []}\n"
            "if __import__('os').path.exists(path):\n"
            "    state = json.loads(open(path).read())\n"
            "state.setdefault('calls', []).append(sys.argv[1:])\n"
            "if sys.argv[1] == 'classify-tui':\n"
            "    json.dump(state, open(path, 'w'))\n"
            "    sys.stdout.write('{\"class\":\"ready\",\"hint\":\"composer\"}')\n"
            "    raise SystemExit(0)\n"
            "if sys.argv[1] == 'accept-workspace-trust':\n"
            "    json.dump(state, open(path, 'w'))\n"
            "    sys.exit(0)\n"
            "state['n'] = state.get('n', 0) + 1\n"
            "state['argv'] = sys.argv[1:]\n"
            "state['stdin'] = sys.stdin.buffer.read().decode()\n"
            "json.dump(state, open(path, 'w'))\n"
            "if state['n'] < 2:\n"
            "    sys.stderr.write('Claude prompt is unavailable or a modal dialog is open\\n')\n"
            "    sys.exit(3)\n"
            "sys.stdout.write('Sent: s-20260812-000000-abcd\\n')\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        self.session.session_cli = Mock(return_value=str(script))
        self.session.DELIVER_NOT_READY_SLEEP = 0
        prompt = b"retry after the prompt appears\n"
        code, stdout, stderr = self.call("deliver s-20260812-000000-abcd", prompt)
        self.assertEqual(code, 0, stderr)
        self.assertIn(b"Sent:", stdout)
        recorded = self.recorded()
        self.assertEqual(recorded["n"], 2)
        self.assertEqual(recorded["argv"][0:2], ["send", "--delivery-id"])
        self.assertEqual(recorded["argv"][-1], "s-20260812-000000-abcd")
        self.assertEqual(recorded["stdin"], prompt.decode())
        self.assertTrue(any(call[0] == "classify-tui" for call in recorded["calls"]))
        self.assertEqual(
            [call for call in recorded["calls"] if call[0] == "accept-workspace-trust"],
            [],
        )

    def test_deliver_confirms_trust_once_when_classified(self):
        script = self.root / "session-trust-then-ready"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"path = {str(self.record)!r}\n"
            "state = {'calls': []}\n"
            "if __import__('os').path.exists(path):\n"
            "    state = json.loads(open(path).read())\n"
            "state.setdefault('calls', []).append(sys.argv[1:])\n"
            "accepted = any(c[0] == 'accept-workspace-trust' for c in state['calls'][:-1])\n"
            "json.dump(state, open(path, 'w'))\n"
            "if sys.argv[1] == 'classify-tui':\n"
            "    kind = 'ready' if accepted else 'trust'\n"
            "    sys.stdout.write(json.dumps({'class': kind, 'hint': kind}))\n"
            "    raise SystemExit(0)\n"
            "if sys.argv[1] == 'accept-workspace-trust':\n"
            "    raise SystemExit(0)\n"
            "sys.stdout.write('Sent: s-20260812-000000-abcd\\n')\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        self.session.session_cli = Mock(return_value=str(script))
        self.session.DELIVER_NOT_READY_SLEEP = 0
        code, stdout, stderr = self.call(
            "deliver s-20260812-000000-abcd", b"after trust\n"
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn(b"Sent:", stdout)
        calls = [item[0] for item in self.recorded()["calls"]]
        self.assertEqual(calls.count("accept-workspace-trust"), 1)
        self.assertIn("send", calls)

    def test_deliver_gives_up_after_trust_handling_instead_of_looping(self):
        script = self.root / "session-unknown-modal"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"path = {str(self.record)!r}\n"
            "calls = []\n"
            "if __import__('os').path.exists(path):\n"
            "    calls = json.loads(open(path).read()).get('calls', [])\n"
            "calls.append(sys.argv[1:])\n"
            "json.dump({'calls': calls, 'argv': sys.argv[1:]}, open(path, 'w'))\n"
            "if sys.argv[1] == 'classify-tui':\n"
            "    sys.stdout.write('{\"class\":\"unknown-modal\",\"hint\":\"numbered-choice\"}')\n"
            "    raise SystemExit(0)\n"
            "sys.stderr.write('should not send\\n')\n"
            "sys.exit(3)\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        self.session.session_cli = Mock(return_value=str(script))
        self.session.DELIVER_NOT_READY_SLEEP = 0
        self.session.DELIVER_NOT_READY_RETRIES = 3
        code, _, stderr = self.call("deliver s-20260812-000000-abcd", b"never lands\n")
        self.assertEqual(code, 69, stderr)
        self.assertIn("unknown TUI", stderr.decode())
        calls = self.recorded()["calls"]
        self.assertEqual(calls[0][0], "classify-tui")
        self.assertFalse(any(call[0] == "send" for call in calls))
        self.assertFalse(any(call[0] == "accept-workspace-trust" for call in calls))

    def test_deliver_routes_a_paste_chip_to_receipt_aware_send(self):
        script = self.root / "session-paste-chip"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"path = {str(self.record)!r}\n"
            "calls = []\n"
            "if __import__('os').path.exists(path):\n"
            "    calls = json.loads(open(path).read()).get('calls', [])\n"
            "calls.append(sys.argv[1:])\n"
            "json.dump({'calls': calls, 'argv': sys.argv[1:]}, open(path, 'w'))\n"
            "if sys.argv[1] == 'classify-tui':\n"
            "    sys.stdout.write('{\"class\":\"paste-chip\",\"hint\":\"paste-chip\"}')\n"
            "    raise SystemExit(0)\n"
            "sys.stdout.write('Sent: s-20260812-000000-abcd\\n')\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        self.session.session_cli = Mock(return_value=str(script))
        self.session.DELIVER_NOT_READY_SLEEP = 0
        code, stdout, stderr = self.call(
            "deliver s-20260812-000000-abcd", b"after chip\n"
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn(b"Sent:", stdout)
        calls = [item[0] for item in self.recorded()["calls"]]
        self.assertIn("send", calls)
        self.assertNotIn("accept-workspace-trust", calls)

    def test_deliver_without_a_prompt_is_refused(self):
        self.assertEqual(self.call("deliver s-20260812-000000-abcd")[0], 64)

    def test_prepare_issues_exactly_the_command_the_provision_plan_describes(self):
        """Both sides derive the same git invocation, independently."""
        repo = self.checkout
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        worktree = self.root / "worktrees" / "new"
        branch = "ai-link/ae000000-0000-4000-8000-00000000d140"
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
             "commit", "--allow-empty", "--no-gpg-sign", "-qm", "base"],
            check=True,
        )
        base = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        execute = self.session.execute

        def record_and_create(argv, verb, stdin=None, **kwargs):
            completed = execute(argv, verb, stdin, **kwargs)
            if argv[:3] == [self.session.GIT_BIN, "worktree", "add"] and not completed.returncode:
                worktree.mkdir()
            return completed

        with patch.object(self.session, "execute", side_effect=record_and_create):
            code, _, stderr = self.call(f"prepare {repo} {worktree} {branch} {base}")
        self.assertEqual(code, 0, stderr)
        plan = ProvisionPlan(repo, branch, worktree, base)
        argv = self.recorded()["argv"]
        self.assertIn("core.hooksPath=/dev/null", argv[:argv.index("worktree")])
        argv = argv[argv.index("worktree"):]
        self.assertEqual(argv[:5], plan.create_argv()[3:8])
        self.assertTrue(argv[5].startswith(("/proc/self/fd/", "/dev/fd/")))
        self.assertEqual(argv[6], base)

    def test_prepare_missing_parent_is_created_for_the_agent_when_root(self):
        target = self.root / "fresh-parent" / "worktree"
        identity = type("Identity", (), {"pw_uid": 900, "pw_gid": 901})()
        with patch.object(self.session.os, "geteuid", return_value=0), patch.object(
            self.session.pwd, "getpwnam", return_value=identity
        ), patch.object(self.session.os, "fchown") as chown, patch.object(
            self.session.os, "fchmod"
        ) as chmod:
            pinned = self.session.pin_destination_parent(str(target), "worktree")
        try:
            self.assertTrue(target.parent.is_dir())
            chown.assert_called_once_with(pinned.fd, 900, 901)
            chmod.assert_called_once_with(pinned.fd, 0o700)
        finally:
            pinned.close()

    def test_prepare_re_enters_its_own_worktree_and_refuses_a_stranger(self):
        repo = self.checkout
        branch = "ai-link/ae000000-0000-4000-8000-00000000d140"
        existing = self.root / "worktrees" / "again"
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "test"], check=True)
        (repo / "seed").write_text("x\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "seed"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "seed"], check=True)
        base = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True,
            capture_output=True, text=True,
        ).stdout.strip()
        subprocess.run(
            ["git", "-C", str(repo), "worktree", "add", "-qb", branch, str(existing), base],
            check=True,
        )
        self.session.GIT_BIN = "git"
        code, _, stderr = self.call(f"prepare {repo} {existing} {branch} {base}")
        if code == 65 and b"refusing mount transition" in stderr:
            self.skipTest("existing-worktree proof requires a temporary root on one mount")
        self.assertEqual(code, 0, stderr)
        impostor = self.root / "worktrees" / "impostor"
        impostor.mkdir()
        (impostor / ".git").write_bytes((existing / ".git").read_bytes())
        code, _, stderr = self.call(f"prepare {repo} {impostor} {branch} {base}")
        self.assertEqual(code, 65, stderr)
        self.assertIn(b"backlink names a different worktree", stderr)
        occupied = self.root / "worktrees" / "occupied"
        occupied.mkdir(parents=True)
        self.assertEqual(self.call(f"prepare {repo} {occupied} {branch} {base}")[0], 65)

    def test_intermediate_symlink_is_refused_for_each_path_consuming_verb(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / ".ai-link").mkdir()
        (outside / ".ai-link/result.json").write_text('{"secret":true}', encoding="utf-8")
        link = self.root / "linked"
        link.symlink_to(outside, target_is_directory=True)
        task = "task-ae000000-0000-4000-8000-00000000d140"
        cases = (
            f"result {link} 1 1",
            f"start {link} {task}",
            f"memory-snapshot {link} {task}",
            f"prepare {link} {self.root / 'worktrees/new'} ai-link/ae000000-0000-4000-8000-00000000d140 {'a' * 40}",
            f"prepare {self.checkout} {link / 'new'} ai-link/ae000000-0000-4000-8000-00000000d140 {'a' * 40}",
        )
        for request in cases:
            with self.subTest(request=request):
                code, _, stderr = self.call(request)
                self.assertEqual(code, 65, stderr)
                self.assertIn(b"symlink/non-directory", stderr)

    def test_result_directory_swap_after_pin_cannot_redirect_the_read(self):
        worktree = self.worktree()
        trusted = worktree / ".ai-link"
        trusted.mkdir()
        (trusted / "result.json").write_text('{"trusted":true}', encoding="utf-8")
        outside = self.root / "outside-result"
        outside.mkdir()
        (outside / "result.json").write_text('{"secret":true}', encoding="utf-8")
        original = self.session.pin_directory

        def pin_and_swap(value, what):
            pinned = original(value, what)
            if what != "worktree":
                return pinned
            moved = self.root / "pinned-worktree"
            worktree.rename(moved)
            worktree.symlink_to(outside, target_is_directory=True)
            return pinned

        with patch.object(self.session, "pin_directory", side_effect=pin_and_swap):
            code, stdout, stderr = self.call(f"result {worktree} 1 1")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout), {"trusted": True})

    def test_start_uses_inherited_pinned_descriptors_and_closes_them_after_exec(self):
        worktree = self.worktree()
        task = "task-ae000000-0000-4000-8000-00000000d140"
        seen = {}
        original = self.session.execute

        def inspect_execute(argv, verb, stdin=None, **kwargs):
            if argv[0] == self.session.session_cli() and argv[1] == "new":
                descriptor = kwargs["pinned_fds"][0]
                seen["fd"] = descriptor
                self.assertEqual(os.fstat(descriptor), worktree.stat())
                self.assertEqual(argv[5], ".")
                self.assertEqual(kwargs["cwd_fd"], descriptor)
            return original(argv, verb, stdin, **kwargs)

        with patch.object(self.session, "execute", side_effect=inspect_execute):
            code, _, stderr = self.call(f"start {worktree} {task}")
        self.assertEqual(code, 0, stderr)
        with self.assertRaises(OSError):
            os.fstat(seen["fd"])

    def test_a_branch_outside_the_ai_link_namespace_is_refused(self):
        repo = self.checkout
        worktree = self.root / "worktrees" / "new"
        for branch in ("main", "ai-link/../main", "release"):
            code, _, _ = self.call(f"prepare {repo} {worktree} {branch} {'a' * 40}")
            self.assertIn(code, (64, 65), branch)

    # -- results -----------------------------------------------------------

    def test_result_returns_the_file_and_66_when_it_is_not_written_yet(self):
        worktree = self.worktree()
        code, _, _ = self.call(f"result {worktree} 1 1")
        self.assertEqual(code, 66, "not written yet is its own answer, not a failure")
        target = worktree / ".ai-link" / "result.json"
        target.parent.mkdir()
        target.write_text('{"status": "completed"}', encoding="utf-8")
        code, stdout, _ = self.call(f"result {worktree} 1 1")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["status"], "completed")

    def test_a_symlinked_result_file_is_refused(self):
        worktree = self.worktree()
        target = worktree / ".ai-link" / "result.json"
        target.parent.mkdir()
        secret = self.root / "secret.json"
        secret.write_text("{}", encoding="utf-8")
        target.symlink_to(secret)
        self.assertEqual(self.call(f"result {worktree} 1 1")[0], 65)

    # -- what cannot be expressed -----------------------------------------

    def test_there_is_no_spelling_for_stop_or_interrupt(self):
        for verb in ("stop", "interrupt", "attach", "key", "control-send", "run"):
            code, _, stderr = self.call(f"{verb} s-20260812-000000-abcd")
            self.assertEqual(code, 64, verb)
            self.assertIn("unknown verb", stderr.decode())

    def test_a_request_line_cannot_carry_shell_metacharacters(self):
        worktree = self.worktree()
        for hostile in (
            f"result {worktree}; provider-session stop s-1",
            f"result {worktree} && rm -rf /",
            f"result $(echo {worktree})",
            "result `pwd`",
            "result /tmp/x|cat",
        ):
            code, _, stderr = self.call(hostile)
            self.assertEqual(code, 64, hostile)
            self.assertIn("outside the allowed set", stderr.decode())

    def test_a_second_line_is_payload_and_never_a_second_request(self):
        worktree = self.worktree()
        code, _, _ = self.call(f"result {worktree} 1 1\nstart {worktree} task-x")
        # The trailing text is payload for a verb that takes none. The exact
        # payload hash refuses it, and it can never become a second request.
        self.assertEqual(code, 65)
        self.assertFalse(self.record.exists(), "a payload cannot invoke the session CLI")

    def test_a_path_outside_every_allowed_root_is_refused(self):
        for hostile in ("/etc", "/home/agent/.claude", "/var/lib/ai-link"):
            code, _, stderr = self.call(f"result {hostile} 1 1")
            self.assertEqual(code, 65, hostile)
            self.assertIn("outside every allowed root", stderr.decode())

    def test_traversal_is_refused_before_confinement_is_even_consulted(self):
        code, _, stderr = self.call(f"result {self.root}/../../etc 1 1")
        self.assertEqual(code, 64)
        self.assertIn("relative segment", stderr.decode())

    def test_a_relative_path_is_refused(self):
        self.assertEqual(self.call("result worktrees/wt 1 1")[0], 64)

    def test_an_oversized_payload_is_refused(self):
        code, _, stderr = self.call(
            "deliver s-20260812-000000-abcd", b"x" * (512 * 1024 + 10)
        )
        self.assertEqual(code, 64)
        self.assertIn("exceeds", stderr.decode())

    def test_a_malformed_task_id_or_session_id_is_refused(self):
        worktree = self.worktree()
        self.assertEqual(self.call(f"start {worktree} task-nope")[0], 64)
        self.assertEqual(self.call("inspect not-a-session")[0], 64)


class AgentWrapperTests(TempCase):
    """The runner side: it validates, then crosses only if there is a gap."""

    def setUp(self) -> None:
        super().setUp()
        self.agent = load(AGENT, "fleet_marshal_coordinator_agent_under_test")

    def test_it_execs_the_session_directly_when_it_is_already_the_agent(self):
        import pwd

        self.agent.AGENT_USER = pwd.getpwuid(os.getuid()).pw_name
        self.assertEqual(self.agent.command_for("/x/session"), ["/x/session"])

    def test_it_crosses_with_sudo_to_the_agent_account(self):
        self.agent.AGENT_USER = "root" if os.getuid() != 0 else "nobody"
        command = self.agent.command_for("/x/session")
        self.assertEqual(command[0], "/usr/bin/sudo")
        self.assertIn("-n", command, "a scheduler has no terminal to type a password at")
        self.assertEqual(command[-1], "/x/session")
        self.assertIn(self.agent.AGENT_USER, command)

    def test_an_unknown_account_does_not_silently_become_a_local_run(self):
        self.agent.AGENT_USER = "no-such-account-here"
        # Nothing to cross to: the wrapper runs the script as itself, which the
        # far side will then refuse if the paths are not its own.
        self.assertEqual(self.agent.command_for("/x/session"), ["/x/session"])

    def test_the_wrapper_refuses_operands_it_cannot_put_on_one_line(self):
        for hostile in ("a b", "a\nb", "a;b", "$(id)", "a|b", "a`b`"):
            self.assertFalse(self.agent.OPERAND_CHARSET.fullmatch(hostile), hostile)

    def test_the_verb_tables_on_both_sides_agree(self):
        session = load(SESSION, "fleet_marshal_coordinator_session_verbs")
        self.assertEqual(self.agent.VERBS, session.VERBS)
        self.assertEqual(self.agent.VERBS["prepare-review"], (13,))

    def test_the_adapter_only_produces_verbs_that_exist(self):
        adapter = SessionAdapter()
        plan = adapter.describe_plan(
            workdir=Path("/home/agent/worktrees/x"),
            task_id="task-ae000000-0000-4000-8000-00000000d140",
            prompt=b"do the thing",
        )
        for step in plan.steps:
            self.assertEqual(step.argv[0], AGENT.name)
            self.assertIn(step.argv[1], self.agent.VERBS, step.purpose)


class CapabilityAuthorityTests(TempCase):
    """The broker re-derives authority; a runner's token is only a request."""

    def running(self):
        engine = self.engine()
        state = self.claimed(engine, memory_policy="clean")
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        memory = MemoryResult(
            policy="clean",
            status="disabled",
            provider="none",
            reason="policy clean",
        )
        engine._record_memory(state, memory)
        plan = engine.plan_for(engine.task(state.task_id), memory)
        engine._start_execution(engine.task(state.task_id), plan, type("E", (), {"name": "fake"})())
        return engine, engine.task(state.task_id)

    def test_preflight_is_allowed_on_a_prepared_task_without_a_lease(self):
        engine = self.engine()
        state = self.submit(engine).task
        self.assertEqual(state.status, "prepared")
        self.assertIsNone(state.lease)
        operands = expected_operands(state, engine.registry, "preflight")
        request = capability_request(
            state=state,
            registry=engine.registry,
            verb="preflight",
            operands=operands,
            payload=b"",
        )
        self.assertEqual(validate_request(request, state, engine.registry), ("preflight", operands))
        self.assertIsNone(request["lease_id"])
        self.assertIsNone(request["lease_owner"])
        with self.assertRaises(AiLinkError):
            validate_request(request, self.claimed(engine, memory_policy="clean"), engine.registry)

    def test_exact_base_export_and_cleanup_are_directly_capability_bound(self):
        engine = self.engine()
        state = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
        ).task
        state = engine.delegate_authorize_when_ready(
            state.task_id,
            state.packet_sha256,
            request_id="delegate:coordinator-boundary-direct",
        )
        self.assertEqual(state.status, "prepared")
        self.assertEqual(state.preflight["facts"]["repo_path"], str(self.checkout))

        for verb in ("export-base", "base-spool-cleanup"):
            with self.subTest(verb=verb):
                operands = expected_operands(state, engine.registry, verb)
                request = capability_request(
                    state=state,
                    registry=engine.registry,
                    verb=verb,
                    operands=operands,
                    payload=b"",
                )
                self.assertEqual(
                    validate_request(request, state, engine.registry),
                    (verb, operands),
                )

                unauthorized = replace(state, run_authorization=None)
                with self.assertRaisesRegex(AiLinkError, "authorized delegated preflight"):
                    validate_request(request, unauthorized, engine.registry)

                wrong_status = replace(state, status="running")
                with self.assertRaises(AiLinkError):
                    validate_request(request, wrong_status, engine.registry)

                with self.assertRaisesRegex(AiLinkError, "registered task path"):
                    validate_request(
                        {**request, "repo_path": str(self.root / "other-checkout")},
                        state,
                        engine.registry,
                    )

                preflight = {
                    **state.preflight,
                    "facts": {
                        **state.preflight["facts"],
                        "repo_path": str(self.root / "other-checkout"),
                    },
                }
                with self.assertRaisesRegex(AiLinkError, "source preflight path"):
                    validate_request(
                        request,
                        replace(state, preflight=preflight),
                        engine.registry,
                    )

    def test_incremental_export_hint_is_optional_but_capability_bound(self):
        engine = self.engine()
        state = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
        ).task
        state = engine.delegate_authorize_when_ready(
            state.task_id, state.packet_sha256, request_id="delegate:bound-have-hint"
        )
        operands = [*expected_operands(state, engine.registry, "export-base"), "c" * 40]
        request = capability_request(
            state=state, registry=engine.registry, verb="export-base",
            operands=operands, payload=b"",
        )
        self.assertEqual(request["transfer"], {"have_sha": "c" * 40})
        self.assertEqual(
            validate_request(request, state, engine.registry), ("export-base", operands)
        )
        with self.assertRaisesRegex(AiLinkError, "have hint is malformed"):
            validate_request(
                {**request, "transfer": {"have_sha": "not-a-sha"}},
                state,
                engine.registry,
            )
        with self.assertRaisesRegex(AiLinkError, "operands differ"):
            validate_request(
                {**request, "transfer": {"have_sha": "d" * 40}},
                state,
                engine.registry,
            )

    def test_coordinator_target_preflight_crosses_the_agent_boundary(self):
        from fleet_marshal.gitpreflight import Check, PreflightReport
        from fleet_marshal.naming import task_branch
        from fleet_marshal.util import new_task_id, now_iso

        engine = self.engine()
        identity = engine.registry.identity("demo")
        task_id = new_task_id()
        branch = task_branch(task_id)
        state = self.submit(
            engine,
            source_host=CODEX_MAC,
            task_id=task_id,
            source_preflight=PreflightReport(
                host=CODEX_MAC,
                checks=[Check("ok", True)],
                facts={
                    "repo": "demo",
                    "repo_path": str(self.pro_checkout),
                    "registered_identity": identity,
                    "canonical_remote": identity,
                    "base_sha": BASE_SHA,
                    "base_sha_present": True,
                    "worktree_dirty": False,
                    "mode": "implement",
                    "branch": branch,
                    "handoff_expected_sha256": None,
                },
                checked_at=now_iso(),
            ),
        ).task
        receipt = {
            "protocol_version": 1,
            "task_id": state.task_id,
            "attempt": state.attempt + 1,
            "packet_sha256": state.packet_sha256,
            "base_sha": state.packet["base_sha"],
            "mode": state.mode,
            "scope_sha256": hash_object(list(state.packet["scope"])),
            "repo_identity": state.packet["repo_identity"],
            "host": COORDINATOR,
            "checked_at": engine._clock().astimezone(__import__("datetime").timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "endpoint_sha256": "e" * 64,
            "ok": True,
            "checks": {},
            "facts": {"repo_path": str(self.checkout)},
        }
        encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
        executor = FakeExecutor(responses={TARGET_PREFLIGHT_PURPOSE: CommandOutcome(0, encoded)})
        # The runner UID cannot traverse the provider home (0700). These
        # sentinels make local preflight or stat fail inside the runner.
        with patch("fleet_marshal.engine.run_preflight", side_effect=PermissionError("local stat")), \
             patch.object(Path, "is_dir", side_effect=PermissionError("local is_dir")):
            outcome = engine.target_preflight(state.task_id, executor)
        self.assertEqual(outcome.status, "awaiting_approval")
        self.assertEqual(executor.calls[0].purpose, TARGET_PREFLIGHT_PURPOSE)
        self.assertEqual(list(executor.calls[0].argv[:2]), [AGENT.name, "preflight"])
        session_profile = json.loads(PRIVATE_SESSION_PROFILE.read_text(encoding="utf-8"))
        provider_home = Path(session_profile["claude_home"])
        self.assertNotIn(str(provider_home), " ".join(executor.calls[0].argv[2:3]))

        approved = engine.approve(state.task_id, state.packet_sha256)
        claimed = engine.claim(approved.task.lane, task_id=state.task_id)
        self.assertIsNotNone(claimed)
        # After target preflight, the planner must accept provider-owned paths
        # that its own UID cannot inspect.
        with patch("fleet_marshal.provision.real_path", side_effect=PermissionError("local realpath")), \
             patch.object(Path, "exists", side_effect=PermissionError("local exists")):
            plan = engine.worktree_plan(claimed)
        self.assertEqual(plan.repo_path, self.checkout)
        self.assertEqual(
            plan.worktree,
            provider_home / "worktrees" / "ai-link"
            / state.task_id.removeprefix("task-"),
        )

    def test_start_is_exactly_bound_and_mutations_are_refused(self):
        engine, state = self.running()
        operands = expected_operands(state, engine.registry, "start")
        request = capability_request(
            state=state, registry=engine.registry, verb="start", operands=operands, payload=b""
        )
        self.assertEqual(validate_request(request, state, engine.registry), ("start", operands))
        mutations = (
            {"attempt": state.attempt + 1},
            {"task_id": "task-00000000-0000-4000-8000-000000000000"},
            {"packet_sha256": "0" * 64},
            {"payload_sha256": "0" * 64},
            {"workdir": "/home/agent/worktrees/other"},
            {"repo_path": "/home/agent/workspaces/other"},
            {"operands_sha256": hash_object([*operands[:-1], "mutated"])},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(AiLinkError):
                validate_request({**request, **mutation}, state, engine.registry)

    def test_delivery_cancel_and_inspection_require_the_exact_ledger_session(self):
        engine, state = self.running()
        session_id = "s-20260812-owned-abcd"
        engine._append(
            state.task_id,
            "session_started",
            {
                "adapter": SessionAdapter.name,
                "session_id": session_id,
                "workdir": str(engine.execution_workdir(state)),
                "plan_sha256": state.lease["plan_sha256"],
                "executor": "fake",
            },
            "session:test",
        )
        state = engine.task(state.task_id)
        envelope = build_envelope(state.packet, recorded_memory(state), state.packet_sha256, 1)
        deliver = capability_request(
            state=state,
            registry=engine.registry,
            verb="deliver",
            operands=[session_id],
            payload=envelope,
        )
        validate_request(deliver, state, engine.registry)
        for mutation in (
            {"session_id": "s-owner-interactive"},
            {"operands_sha256": hash_object(["s-owner-interactive"])},
            {"payload_sha256": sha256(b"injected prompt")},
        ):
            with self.assertRaises(AiLinkError):
                validate_request({**deliver, **mutation}, state, engine.registry)
        inspect = capability_request(
            state=state,
            registry=engine.registry,
            verb="inspect",
            operands=[session_id],
            payload=b"",
        )
        validate_request(inspect, state, engine.registry)
        result = capability_request(
            state=state,
            registry=engine.registry,
            verb="result",
            operands=expected_operands(state, engine.registry, "result"),
            payload=b"",
        )
        self.assertEqual(result["session_id"], session_id)
        validate_request(result, state, engine.registry)
        with self.assertRaises(AiLinkError):
            validate_request({**result, "session_id": None}, state, engine.registry)
        engine.cancel(state.task_id, "owner stop")
        cancelling = engine.task(state.task_id)
        cancel_operands = [state.task_id, session_id]
        cancel = capability_request(
            state=cancelling,
            registry=engine.registry,
            verb="cancel-task",
            operands=cancel_operands,
            payload=b"",
        )
        validate_request(cancel, cancelling, engine.registry)


class BrokerCapabilityLifecycleTests(TempCase):
    """The durable authority fences sessions independently of the runner."""

    def setUp(self) -> None:
        super().setUp()
        self.controld = load(CONTROLD, "ai_link_controld_coordinator_boundary")
        self.store = self.controld.ControlStore(self.root / "control.sqlite3")
        self.addCleanup(self.store.close)
        self.synced = 0

    def running(self, *, clock=None, executor_id="scheduler-a", **overrides):
        engine = self.engine(clock=clock, executor_id=executor_id)
        state = self.claimed(engine, memory_policy="clean", **overrides)
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        memory = MemoryResult(
            policy="clean", status="disabled", provider="none", reason="policy clean"
        )
        engine._record_memory(state, memory)
        state = engine.task(state.task_id)
        plan = engine.plan_for(state, memory)
        engine._start_execution(state, plan, type("E", (), {"name": "fake"})())
        self.sync(engine)
        return engine, engine.task(state.task_id)

    def sync(self, engine) -> None:
        records = engine.ledger.read_verified()
        for record in records[self.synced:]:
            self.store.append(
                event=record["event"],
                task_id=record["task_id"],
                payload=record["payload"],
                idempotency_key=record["idempotency_key"],
                peer_uid=0,
                role="unrestricted",
            )
        self.synced = len(records)

    def start_request(self, engine, state):
        operands = expected_operands(state, engine.registry, "start")
        return capability_request(
            state=state, registry=engine.registry, verb="start", operands=operands, payload=b""
        )

    def managed_run_request(self, engine, state):
        verb = "grok-run" if state.lane == COORDINATOR_GROK else "claude-run"
        payload = build_envelope(
            state.packet, recorded_memory(state), state.packet_sha256, 1
        )
        operands = expected_operands(state, engine.registry, verb)
        return capability_request(
            state=state, registry=engine.registry, verb=verb,
            operands=operands, payload=payload,
        )

    def bind(self, state, first, session_id="s-ai-link-bound"):
        return self.store.kz_bind({
            "task_id": state.task_id,
            "attempt": state.attempt,
            "nonce": first["nonce"],
            "session_id": session_id,
        })

    def test_pending_bind_lost_reply_and_delivery_are_durably_fenced(self):
        engine, state = self.running()
        start = self.start_request(engine, state)
        first = self.store.kz_begin(start, engine.registry)
        again = self.store.kz_begin(start, engine.registry)
        self.assertEqual((first["action"], again["action"]), ("start", "pending"))
        self.assertEqual(first["nonce"], again["nonce"])

        session_id = "s-ai-link-bound"
        engine._append(
            state.task_id,
            "session_started",
            {
                "adapter": SessionAdapter.name,
                "session_id": session_id,
                "workdir": str(engine.execution_workdir(state)),
                "plan_sha256": state.lease["plan_sha256"],
                "executor": "fake",
            },
            "session:test",
        )
        self.sync(engine)
        state = engine.task(state.task_id)
        envelope = build_envelope(state.packet, recorded_memory(state), state.packet_sha256, 1)
        delivery = capability_request(
            state=state, registry=engine.registry, verb="deliver",
            operands=[session_id], payload=envelope,
        )
        with self.assertRaisesRegex(ValueError, "durably bound"):
            self.store.kz_begin(delivery, engine.registry)

        self.assertFalse(self.bind(state, first)["duplicate"])
        self.assertTrue(self.bind(state, first)["duplicate"], "lost bind reply is idempotent")
        self.assertEqual(self.store.kz_begin(start, engine.registry)["session_id"], session_id)
        self.assertEqual(self.store.kz_begin(delivery, engine.registry)["action"], "allow")

        for mutation in (
            {"attempt": state.attempt + 1},
            {"task_id": "task-00000000-0000-4000-8000-000000000000"},
            {"session_id": "s-owner-interactive"},
            {"workdir": "/home/agent/workspaces/other"},
            {"payload_sha256": sha256(b"arbitrary prompt")},
        ):
            with self.subTest(mutation=mutation), self.assertRaises((ValueError, AiLinkError)):
                self.store.kz_begin({**delivery, **mutation}, engine.registry)

        engine.cancel(state.task_id, "owner stop")
        self.sync(engine)
        cancelling = engine.task(state.task_id)
        cancel = capability_request(
            state=cancelling, registry=engine.registry, verb="cancel-task",
            operands=[state.task_id, session_id], payload=b"",
        )
        self.assertEqual(self.store.kz_begin(cancel, engine.registry)["action"], "allow")

    def test_managed_launcher_is_single_writer_and_dead_owner_is_recovered(self):
        engine, state = self.running(
            mode="review", target_agent="claude", target_host=COORDINATOR,
            source_agent="owner", source_host="local", delegation_origin="owner",
        )
        request = self.managed_run_request(engine, state)
        identities = {
            7101: (7101, "1" * 64, "a" * 64),
            7102: (7102, "2" * 64, "b" * 64),
        }
        with patch.object(
            self.store, "_kz_process_identity",
            side_effect=lambda pid: identities[pid],
        ), patch.object(self.store, "_kz_exact_process_alive", return_value=True):
            first = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7101
            )
            competing = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7102
            )
        self.assertEqual(first["action"], "start")
        self.assertEqual(competing["action"], "pending")

        with patch.object(
            self.store, "_kz_process_identity",
            side_effect=lambda pid: identities[pid],
        ), patch.object(self.store, "_kz_exact_process_alive", return_value=False):
            recovered = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7102
            )
        self.assertEqual(recovered["action"], "start")
        self.assertTrue(recovered["recovered"])
        self.assertEqual(recovered["nonce"], first["nonce"])

        binding = {
            "task_id": state.task_id, "attempt": state.attempt,
            "nonce": first["nonce"], "session_id": "s-managed-recovered",
            "provider_pid": 8102, "provider_start": "c" * 64,
            "provider_cgroup": "d" * 64, "provider_audit_session": 81_002,
        }
        with patch.object(
            self.store, "_kz_process_identity", return_value=identities[7102]
        ):
            self.assertFalse(self.store.kz_bind(binding, peer_pid=7102)["duplicate"])

    def test_ordinary_launcher_death_releases_its_pending_reservation(self):
        engine, state = self.running()
        request = self.start_request(engine, state)
        identities = {
            7101: (7101, "1" * 64, "a" * 64),
            7102: (7102, "2" * 64, "b" * 64),
        }
        with patch.object(
            self.store, "_kz_process_identity", side_effect=lambda pid: identities[pid]
        ), patch.object(self.store, "_kz_exact_process_alive", return_value=True):
            first = self.store.kz_begin(request, engine.registry, peer_pid=7101)
            competing = self.store.kz_begin(request, engine.registry, peer_pid=7102)
        self.assertEqual(first["action"], "start")
        self.assertEqual(competing["action"], "pending")

        with patch.object(
            self.store, "_kz_process_identity", side_effect=lambda pid: identities[pid]
        ), patch.object(self.store, "_kz_exact_process_alive", return_value=False):
            recovered = self.store.kz_begin(request, engine.registry, peer_pid=7102)
        self.assertEqual(recovered["action"], "start")
        self.assertTrue(recovered["recovered"])
        self.assertEqual(recovered["nonce"], first["nonce"])
        row = self.store.connection.execute(
            "SELECT launcher_pid,launcher_start,launcher_cgroup FROM kz_sessions"
            " WHERE task_id=? AND attempt=?", (state.task_id, state.attempt)
        ).fetchone()
        self.assertEqual(tuple(row), identities[7102])

    def test_old_unfenced_pending_start_expires_after_the_existing_grace(self):
        engine, state = self.running()
        request = self.start_request(engine, state)
        first = self.store.kz_begin(request, engine.registry)
        with self.store.connection:
            self.store.connection.execute(
                "UPDATE kz_sessions SET created_at='2000-01-01T00:00:00Z'"
                " WHERE task_id=? AND attempt=?", (state.task_id, state.attempt)
            )
        launcher = (7102, "2" * 64, "b" * 64)
        with patch.object(
            self.store, "_kz_process_identity", return_value=launcher
        ):
            recovered = self.store.kz_begin(request, engine.registry, peer_pid=7102)
        self.assertEqual(recovered["action"], "start")
        self.assertTrue(recovered["recovered"])
        self.assertEqual(recovered["nonce"], first["nonce"])

    def test_exact_managed_process_observation_is_fail_closed_tristate(self):
        start = "a" * 64
        cgroup = "b" * 64
        with patch.object(
            self.controld, "_proc_identity", return_value=(1, start, cgroup)
        ):
            self.assertIs(self.store._kz_exact_process_alive(8101, start, cgroup), True)
            self.assertIs(
                self.store._kz_exact_process_alive(8101, "c" * 64, cgroup), False
            )
            self.assertIs(
                self.store._kz_exact_process_alive(8101, start, "d" * 64), None
            )
        for error, expected in (
            (FileNotFoundError(errno.ENOENT, "gone"), False),
            (ProcessLookupError(errno.ESRCH, "gone"), False),
            (OSError(errno.EIO, "transient procfs failure"), None),
            (PermissionError(errno.EACCES, "procfs unreadable"), None),
            (ValueError("malformed stat"), None),
            (ForbiddenError("incomplete proc identity"), None),
        ):
            with self.subTest(error=type(error).__name__), patch.object(
                self.controld, "_proc_identity", side_effect=error
            ):
                self.assertIs(
                    self.store._kz_exact_process_alive(8101, start, cgroup), expected
                )
        for malformed in (
            (None, start, cgroup),
            (8101, None, cgroup),
            (8101, "not-a-fence", cgroup),
            (8101, start, "not-a-fence"),
        ):
            with self.subTest(malformed=malformed):
                self.assertIs(self.store._kz_exact_process_alive(*malformed), None)

    def test_pending_procfs_uncertainty_retains_the_original_launcher(self):
        engine, state = self.running(
            mode="review", target_agent="claude", target_host=COORDINATOR,
            source_agent="owner", source_host="local", delegation_origin="owner",
        )
        request = self.managed_run_request(engine, state)
        old_launcher = (7401, "1" * 64, "2" * 64)
        new_launcher = (7402, "3" * 64, "4" * 64)
        with patch.object(
            self.controld, "_proc_identity", return_value=old_launcher
        ):
            first = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7401
            )
        self.assertEqual(first["action"], "start")

        for error in (
            OSError(errno.EIO, "transient procfs failure"),
            PermissionError(errno.EACCES, "procfs unreadable"),
            ValueError("malformed stat"),
            ForbiddenError("incomplete proc identity"),
        ):
            def inspect(pid, *, inspection_error=error):
                if pid == 7402:
                    return new_launcher
                if pid == 7401:
                    raise inspection_error
                raise AssertionError(f"unexpected PID {pid}")

            with self.subTest(error=type(error).__name__), patch.object(
                self.controld, "_proc_identity", side_effect=inspect
            ):
                deferred = self.store.kz_begin(
                    request, engine.registry, b"k" * 32, peer_pid=7402
                )
                self.assertEqual(deferred["action"], "pending")
                self.assertIs(deferred["inspection_deferred"], True)
                self.assertNotIn("recovered", deferred)
                row = self.store.connection.execute(
                    "SELECT state,launcher_pid,launcher_start,launcher_cgroup"
                    " FROM kz_sessions WHERE task_id=? AND attempt=?",
                    (state.task_id, state.attempt),
                ).fetchone()
                self.assertEqual(tuple(row), ("pending", *old_launcher))

    @unittest.skipUnless(COORDINATOR_GROK in LANES, "requires a coordinator Grok lane")
    def test_bind_adopts_a_reservation_recorded_without_launcher_identity(self):
        # An authenticated binder can adopt a legacy reservation that lacks
        # launcher identity exactly once during a rolling upgrade.
        engine, state = self.running(
            mode="review", target_agent="grok", target_host=COORDINATOR,
            source_agent="claude", source_host=COORDINATOR, delegation_origin="owner",
        )
        request = self.managed_run_request(engine, state)
        launcher = (7601, "1" * 64, "2" * 64)
        provider = (8601, "5" * 64, "6" * 64)
        with patch.object(self.controld, "_proc_identity", return_value=launcher):
            first = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7601
            )
        self.assertEqual(first["action"], "start")
        with self.store.connection:
            self.store.connection.execute(
                "UPDATE kz_sessions SET launcher_pid=NULL,launcher_start=NULL,"
                " launcher_cgroup=NULL WHERE task_id=? AND attempt=?",
                (state.task_id, state.attempt),
            )
        with patch.object(self.controld, "_proc_identity", return_value=launcher):
            bound = self.store.kz_bind(
                {
                    "task_id": state.task_id, "attempt": state.attempt,
                    "nonce": first["nonce"], "session_id": "s-adopted",
                    "provider_pid": provider[0], "provider_start": provider[1],
                    "provider_cgroup": provider[2],
                    "provider_audit_session": 86_001,
                },
                peer_pid=7601,
            )
        self.assertTrue(bound["ok"])
        row = self.store.connection.execute(
            "SELECT state,launcher_pid,launcher_start,launcher_cgroup"
            " FROM kz_sessions WHERE task_id=? AND attempt=?",
            (state.task_id, state.attempt),
        ).fetchone()
        self.assertEqual(tuple(row), ("bound", *launcher))

    @unittest.skipUnless(COORDINATOR_GROK in LANES, "requires a coordinator Grok lane")
    def test_capability_start_records_the_launcher_identity(self):
        # A managed start must persist the authenticated launcher so the bind
        # fence has a real identity to compare; NULL identity plus a later
        # fence would refuse every bind.
        engine, state = self.running(
            mode="review", target_agent="grok", target_host=COORDINATOR,
            source_agent="claude", source_host=COORDINATOR, delegation_origin="owner",
        )
        request = self.managed_run_request(engine, state)
        launcher = (7701, "7" * 64, "8" * 64)
        with patch.object(self.controld, "_proc_identity", return_value=launcher):
            first = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7701
            )
        self.assertEqual(first["action"], "start")
        row = self.store.connection.execute(
            "SELECT launcher_pid,launcher_start,launcher_cgroup"
            " FROM kz_sessions WHERE task_id=? AND attempt=?",
            (state.task_id, state.attempt),
        ).fetchone()
        self.assertEqual(tuple(row), launcher)

    @unittest.skipUnless(COORDINATOR_GROK in LANES, "requires a coordinator Grok lane")
    def test_bound_procfs_uncertainty_retains_the_exact_provider(self):
        engine, state = self.running(
            mode="review", target_agent="grok", target_host=COORDINATOR,
            source_agent="claude", source_host=COORDINATOR, delegation_origin="owner",
        )
        request = self.managed_run_request(engine, state)
        launcher = (7501, "5" * 64, "6" * 64)
        contender = (7502, "7" * 64, "8" * 64)
        provider = (8501, "9" * 64, "a" * 64)
        with patch.object(
            self.controld, "_proc_identity", return_value=launcher
        ):
            first = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7501
            )
        with patch.object(
            self.controld, "_proc_identity", return_value=launcher
        ):
            self.store.kz_bind(
                {
                    "task_id": state.task_id, "attempt": state.attempt,
                    "nonce": first["nonce"], "session_id": "s-bound-uncertain",
                    "provider_pid": provider[0], "provider_start": provider[1],
                    "provider_cgroup": provider[2],
                    "provider_audit_session": 85_001,
                },
                peer_pid=7501,
            )

        for error in (
            OSError(errno.EIO, "transient procfs failure"),
            PermissionError(errno.EACCES, "procfs unreadable"),
            ValueError("malformed stat"),
            ForbiddenError("incomplete proc identity"),
        ):
            def inspect(pid, *, inspection_error=error):
                if pid == 7502:
                    return contender
                if pid == 8501:
                    raise inspection_error
                raise AssertionError(f"unexpected PID {pid}")

            with self.subTest(error=type(error).__name__), patch.object(
                self.controld, "_proc_identity", side_effect=inspect
            ):
                deferred = self.store.kz_begin(
                    request, engine.registry, b"k" * 32, peer_pid=7502
                )
                self.assertEqual(deferred["action"], "pending")
                self.assertIs(deferred["inspection_deferred"], True)
                self.assertNotIn("recovered", deferred)
                row = self.store.connection.execute(
                    "SELECT state,session_id,provider_pid,provider_start,provider_cgroup,"
                    " launcher_pid FROM kz_sessions WHERE task_id=? AND attempt=?",
                    (state.task_id, state.attempt),
                ).fetchone()
                self.assertEqual(
                    tuple(row), ("bound", "s-bound-uncertain", *provider, launcher[0])
                )

        self.store.connection.execute(
            "UPDATE kz_sessions SET provider_start='malformed'"
            " WHERE task_id=? AND attempt=?",
            (state.task_id, state.attempt),
        )
        with patch.object(
            self.controld, "_proc_identity", return_value=contender
        ):
            malformed = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7502
            )
        self.assertEqual(malformed["action"], "pending")
        self.assertIs(malformed["inspection_deferred"], True)
        self.assertNotIn("recovered", malformed)

    def test_cancel_fences_pending_managed_reservation_without_ledger_session(self):
        engine, state = self.running(
            mode="review", target_agent="claude", target_host=COORDINATOR,
            source_agent="owner", source_host="local", delegation_origin="owner",
        )
        first = self.store.kz_begin(
            self.managed_run_request(engine, state), engine.registry, b"k" * 32
        )
        engine.cancel(state.task_id, "cancel in the reserved pre-bind window")
        self.sync(engine)
        cancelling = engine.task(state.task_id)
        operands = expected_operands(cancelling, engine.registry, "cancel-task")
        request = capability_request(
            state=cancelling, registry=engine.registry, verb="cancel-task",
            operands=operands, payload=b"",
        )
        authorization = self.store.kz_begin(request, engine.registry, b"k" * 32)
        self.assertEqual(authorization["reservation_state"], "pending")
        self.assertIs(authorization["managed_agent"], True)
        released = self.store.kz_release(
            {
                "task_id": state.task_id, "attempt": state.attempt,
                "nonce": first["nonce"],
            }
        )
        self.assertTrue(released["released"])
        row = self.store.connection.execute(
            "SELECT state FROM kz_sessions WHERE task_id=? AND attempt=?",
            (state.task_id, state.attempt),
        ).fetchone()
        self.assertIsNone(row)
        self.assertFalse(
            any(
                record["event"] == "session_started"
                for record in engine.ledger.read_verified()
                if record["task_id"] == state.task_id
            )
        )

    def test_cancel_marks_absent_managed_reservation_without_provider_inspection(self):
        engine, state = self.running(
            mode="review", target_agent="claude", target_host=COORDINATOR,
            source_agent="owner", source_host="local", delegation_origin="owner",
        )
        engine.cancel(state.task_id, "cancel before managed reservation")
        self.sync(engine)
        cancelling = engine.task(state.task_id)
        operands = expected_operands(cancelling, engine.registry, "cancel-task")
        request = capability_request(
            state=cancelling, registry=engine.registry, verb="cancel-task",
            operands=operands, payload=b"",
        )
        authorization = self.store.kz_begin(request, engine.registry, b"k" * 32)
        self.assertEqual(authorization["reservation_state"], "absent")
        self.assertIs(authorization["managed_agent"], True)

    def test_terminal_cleanup_marks_bound_managed_session_without_provider_inspection(self):
        engine, state = self.running(
            mode="review", target_agent="claude", target_host=COORDINATOR,
            source_agent="owner", source_host="local", delegation_origin="owner",
        )
        first = self.store.kz_begin(
            self.managed_run_request(engine, state), engine.registry, b"k" * 32
        )
        session_id = "s-managed-terminal-cleanup"
        self.store.kz_bind(
            {
                "task_id": state.task_id,
                "attempt": state.attempt,
                "nonce": first["nonce"],
                "session_id": session_id,
                "provider_pid": 8242,
                "provider_start": "e" * 64,
                "provider_cgroup": "f" * 64,
                "provider_audit_session": 82_424,
            }
        )
        self.store.append(
            event="session_started",
            task_id=state.task_id,
            payload={
                "adapter": SessionAdapter.name,
                "session_id": session_id,
                "workdir": str(engine.execution_workdir(state)),
                "plan_sha256": state.lease["plan_sha256"],
                "executor": "fake",
                "result_generation": 1,
            },
            idempotency_key="fixture-managed-session",
            peer_uid=0,
            role="unrestricted",
        )
        self.store.append(
            event="task_failed",
            task_id=state.task_id,
            payload={
                "reason": "fixture terminal provider",
                "stage": "provider",
                "exit_code": 1,
                "result_id": None,
                "attempt": state.attempt,
            },
            idempotency_key="fixture-managed-terminal-cleanup",
            peer_uid=0,
            role="unrestricted",
        )
        terminal = self.store.agent_states()[state.task_id]
        operands = expected_operands(terminal, engine.registry, "terminal-cleanup")
        request = capability_request(
            state=terminal,
            registry=engine.registry,
            verb="terminal-cleanup",
            operands=operands,
            payload=b"",
        )
        authorization = self.store.kz_begin(request, engine.registry, b"k" * 32)
        self.assertIs(authorization["managed_agent"], True)
        self.assertEqual(authorization["provider_process"]["pid"], 8242)

    def test_bound_process_without_ledger_session_is_adopted_or_relaunched_exactly(self):
        engine, state = self.running(
            mode="review", target_agent="claude", target_host=COORDINATOR,
            source_agent="owner", source_host="local", delegation_origin="owner",
        )
        request = self.managed_run_request(engine, state)
        first = self.store.kz_begin(request, engine.registry, b"k" * 32)
        self.store.kz_bind(
            {
                "task_id": state.task_id, "attempt": state.attempt,
                "nonce": first["nonce"], "session_id": "s-bound-before-ledger",
                "provider_pid": 8201, "provider_start": "e" * 64,
                "provider_cgroup": "f" * 64,
                "provider_audit_session": 82_001,
            }
        )
        with patch.object(self.store, "_kz_exact_process_alive", return_value=True):
            adopted = self.store.kz_begin(request, engine.registry, b"k" * 32)
        self.assertEqual(adopted["action"], "existing")
        self.assertEqual(adopted["session_id"], "s-bound-before-ledger")

        launcher = (7202, "7" * 64, "8" * 64)
        with patch.object(self.store, "_kz_exact_process_alive", return_value=False), patch.object(
            self.store, "_kz_process_identity", return_value=launcher
        ):
            relaunched = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7202
            )
        self.assertEqual(relaunched["action"], "start")
        self.assertTrue(relaunched["recovered"])
        row = self.store.connection.execute(
            "SELECT state,session_id,provider_pid,launcher_pid FROM kz_sessions"
            " WHERE task_id=? AND attempt=?",
            (state.task_id, state.attempt),
        ).fetchone()
        self.assertEqual(tuple(row), ("pending", None, None, 7202))

    def test_managed_reservation_survives_control_restart_without_duplicate_start(self):
        engine, state = self.running(
            mode="review", target_agent="claude", target_host=COORDINATOR,
            source_agent="owner", source_host="local", delegation_origin="owner",
        )
        request = self.managed_run_request(engine, state)
        identities = {
            7301: (7301, "1" * 64, "2" * 64),
            7302: (7302, "3" * 64, "4" * 64),
        }
        with patch.object(
            self.store, "_kz_process_identity", side_effect=lambda pid: identities[pid]
        ):
            first = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7301
            )
        path = self.store.path
        self.store.close()
        self.store = self.controld.ControlStore(path)

        with patch.object(
            self.store, "_kz_process_identity", side_effect=lambda pid: identities[pid]
        ), patch.object(self.store, "_kz_exact_process_alive", return_value=True):
            competing = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7302
            )
        self.assertEqual(competing["action"], "pending")
        self.assertEqual(competing["nonce"], first["nonce"])

        with patch.object(
            self.store, "_kz_process_identity", side_effect=lambda pid: identities[pid]
        ), patch.object(self.store, "_kz_exact_process_alive", return_value=False):
            recovered = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7302
            )
        self.assertEqual(recovered["action"], "start")
        self.assertTrue(recovered["recovered"])
        self.assertEqual(recovered["nonce"], first["nonce"])

        binding = {
            "task_id": state.task_id, "attempt": state.attempt,
            "nonce": first["nonce"], "session_id": "s-restart-adopted",
            "provider_pid": 8302, "provider_start": "5" * 64,
            "provider_cgroup": "6" * 64,
            "provider_audit_session": 83_002,
        }
        with patch.object(
            self.store, "_kz_process_identity", return_value=identities[7302]
        ):
            self.store.kz_bind(binding, peer_pid=7302)
        self.store.close()
        self.store = self.controld.ControlStore(path)
        with patch.object(
            self.store, "_kz_process_identity", return_value=identities[7301]
        ), patch.object(self.store, "_kz_exact_process_alive", return_value=True):
            adopted = self.store.kz_begin(
                request, engine.registry, b"k" * 32, peer_pid=7301
            )
        self.assertEqual(adopted["action"], "existing")
        self.assertEqual(adopted["session_id"], "s-restart-adopted")
        self.assertIs(adopted["adopt_session"], True)
        self.assertEqual(adopted["provider_process"]["pid"], 8302)

    def test_managed_family_authority_is_process_bound_without_provider_bearer(self):
        engine, state = self.running(
            mode="review",
            target_agent="claude",
            target_host=COORDINATOR,
            source_agent="owner",
            source_host="local",
            delegation_origin="owner",
        )
        key = b"k" * 32
        first = self.store.kz_begin(
            self.start_request(engine, state), engine.registry, key
        )
        self.assertIs(first["managed_agent"], True)
        self.assertNotIn("agent_capability", first)
        binding = {
            "task_id": state.task_id,
            "attempt": state.attempt,
            "nonce": first["nonce"],
            "session_id": "s-managed-process",
            "provider_pid": 4242,
            "provider_start": "a" * 64,
            "provider_cgroup": "b" * 64,
            "provider_audit_session": 42_424,
        }
        self.store.kz_bind(binding)
        with patch.object(
            self.controld,
            "_peer_ancestry_snapshot",
            side_effect=(
                lambda peer: ((4242, "a" * 64, "b" * 64),)
                if peer == 4343 else ()
            ),
        ):
            claims = self.store.managed_claims_for_peer(
                4343, principal=f"claude@{COORDINATOR}"
            )
            self.assertEqual(claims["task_id"], state.task_id)
            self.assertEqual(claims["purpose"], "managed-provider")
            self.assertIsNone(
                self.store.managed_claims_for_peer(
                    4444, principal=f"claude@{COORDINATOR}"
                )
            )
        self.assertIsNone(
            self.store.managed_claims_for_peer(4343, principal=f"codex@{CODEX_MAC}")
        )

    @unittest.skipUnless(COORDINATOR_GROK in LANES, "requires a coordinator Grok lane")
    def test_managed_grok_family_authority_is_bound_to_the_exact_grok_process(self):
        engine = self.engine()
        prepared = engine.prepare(
            mode="review",
            repo="demo",
            base_sha=BASE_SHA,
            prompt="Review the exact bounded source change.",
            target_agent="grok",
            target_host=COORDINATOR,
            lane=COORDINATOR_GROK,
            source_agent="codex",
            source_host=CODEX_MAC,
            delegation_origin="standing-policy",
            inherited_authorize_request_id="grok-standing-root",
            memory_policy="clean",
            worktree_root=self.worktree_root,
        ).task
        self.target_preflight(engine, prepared)
        prepared = engine.finalize_preauthorized(prepared.task_id)
        state = engine.claim(COORDINATOR_GROK, task_id=prepared.task_id)
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        memory = MemoryResult(
            policy="clean", status="disabled", provider="none", reason="policy clean"
        )
        engine._record_memory(state, memory)
        state = engine.task(state.task_id)
        engine._start_execution(
            state, engine.plan_for(state, memory), type("E", (), {"name": "fake"})()
        )
        self.sync(engine)
        state = engine.task(state.task_id)
        payload = build_envelope(
            state.packet, recorded_memory(state), state.packet_sha256, 1
        )
        operands = expected_operands(state, engine.registry, "grok-run")
        request = capability_request(
            state=state,
            registry=engine.registry,
            verb="grok-run",
            operands=operands,
            payload=payload,
        )
        first = self.store.kz_begin(request, engine.registry, b"k" * 32)
        self.assertEqual(first["action"], "start")
        self.assertIs(first["managed_agent"], True)
        self.assertNotIn("agent_capability", first)
        self.store.kz_bind(
            {
                "task_id": state.task_id,
                "attempt": state.attempt,
                "nonce": first["nonce"],
                "session_id": "s-grok-managed",
                "provider_pid": 5242,
                "provider_start": "c" * 64,
                "provider_cgroup": "d" * 64,
                "provider_audit_session": 52_424,
            }
        )
        with patch.object(
            self.controld,
            "_peer_ancestry_snapshot",
            side_effect=(
                lambda peer: ((5242, "c" * 64, "d" * 64),)
                if peer == 5343 else ()
            ),
        ):
            claims = self.store.managed_claims_for_peer(5343, principal=f"grok@{COORDINATOR}")
            self.assertEqual(claims["task_id"], state.task_id)
            self.assertEqual(claims["principal"], f"grok@{COORDINATOR}")
            self.assertIsNone(
                self.store.managed_claims_for_peer(5343, principal=f"claude@{COORDINATOR}")
            )
            self.assertIsNone(
                self.store.managed_claims_for_peer(5344, principal=f"grok@{COORDINATOR}")
            )

    def test_active_managed_binding_survives_token_ttl_and_terminal_state_refuses_rotation(self):
        engine = self.engine()
        prepared = engine.prepare(
            mode="review",
            repo="demo",
            base_sha=BASE_SHA,
            prompt="Review the exact bounded source change.",
            target_agent="claude",
            target_host=COORDINATOR,
            source_agent="codex",
            source_host=CODEX_MAC,
            delegation_origin="standing-policy",
            inherited_authorize_request_id="claude-standing-root",
            memory_policy="clean",
            worktree_root=self.worktree_root,
        ).task
        self.target_preflight(engine, prepared)
        prepared = engine.finalize_preauthorized(prepared.task_id)
        state = engine.claim(COORDINATOR_CLAUDE, task_id=prepared.task_id)
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        memory = MemoryResult(
            policy="clean", status="disabled", provider="none", reason="policy clean"
        )
        engine._record_memory(state, memory)
        state = engine.task(state.task_id)
        engine._start_execution(
            state, engine.plan_for(state, memory), type("E", (), {"name": "fake"})()
        )
        self.sync(engine)
        state = engine.task(state.task_id)
        key = b"t" * 32
        nonce = "e" * 64
        with patch("fleet_marshal.agent_capability.time.time", return_value=1_000):
            token = self.store.agent_mint(
                {
                    "task_id": state.task_id,
                    "packet_sha256": state.packet_sha256,
                    "attempt": state.attempt,
                    "session_nonce": nonce,
                    "ttl_seconds": 60,
                },
                key=key,
            )
        encoded = __import__("base64").b64encode(token).decode("ascii")
        with self.assertRaisesRegex(ForbiddenError, "expired"):
            self.controld._agent_claims(
                {"capability": encoded},
                self.store,
                key,
                principal=f"claude@{COORDINATOR}",
            )
        rotated = self.store.agent_renew(
            {"task_id": state.task_id},
            key=key,
            principal=f"claude@{COORDINATOR}",
            old_capability=encoded,
        )
        self.assertNotEqual(rotated, token)

        # Coordinator providers use the exact kernel process binding for
        # authority, so token expiration cannot interrupt a managed review.
        with self.store.connection:
            self.store.connection.execute(
                "INSERT INTO kz_sessions"
                " (task_id,attempt,state,nonce,session_id,request_sha256,"
                " agent_capability,provider_pid,provider_start,provider_cgroup,"
                " provider_audit_session,created_at,bound_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    state.task_id,
                    state.attempt,
                    "bound",
                    nonce,
                    "s-managed-beyond-ttl",
                    "b" * 64,
                    __import__("base64").b64encode(rotated).decode("ascii"),
                    6242,
                    "f" * 64,
                    "a" * 64,
                    62_424,
                    "2026-08-20T00:00:00Z",
                    "2026-08-20T00:00:00Z",
                ),
            )
        with patch.object(
            self.controld,
            "_peer_ancestry_snapshot",
            return_value=((6242, "f" * 64, "a" * 64),),
        ):
            claims = self.store.managed_claims_for_peer(
                6343, principal=f"claude@{COORDINATOR}"
            )
        self.assertEqual(claims["task_id"], state.task_id)
        self.assertNotIn("capability", claims)

        self.store.append(
            event="task_failed",
            task_id=state.task_id,
            payload={
                "reason": "fixture terminal provider",
                "stage": "provider",
                "exit_code": 1,
                "result_id": None,
                "attempt": state.attempt,
            },
            idempotency_key="fixture-managed-terminal",
            peer_uid=0,
            role="unrestricted",
        )
        fresh = __import__("base64").b64encode(rotated).decode("ascii")
        with self.assertRaisesRegex(ForbiddenError, "inactive"):
            self.store.agent_renew(
                {"task_id": state.task_id},
                key=key,
                principal=f"claude@{COORDINATOR}",
                old_capability=fresh,
            )
        with self.assertRaisesRegex(ForbiddenError, "exact cancelling attempt"):
            self.store.agent_mint(
                {
                    "task_id": state.task_id,
                    "packet_sha256": state.packet_sha256,
                    "attempt": state.attempt,
                    "session_nonce": nonce,
                    "existing_only": True,
                },
                key=key,
            )

    def test_a_same_attempt_reclaim_keeps_only_the_exact_bound_session(self):
        moment = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)
        engine, state = self.running(clock=lambda: moment)
        start = self.store.kz_begin(self.start_request(engine, state), engine.registry)
        session_id = "s-ai-link-reclaimed"
        self.bind(state, start, session_id)
        engine._append(
            state.task_id,
            "session_started",
            {
                "adapter": SessionAdapter.name, "session_id": session_id,
                "workdir": str(engine.execution_workdir(state)),
                "plan_sha256": state.lease["plan_sha256"], "executor": "fake",
            },
            "session:reclaim",
        )
        self.sync(engine)
        old_state = engine.task(state.task_id)
        old_inspect = capability_request(
            state=old_state, registry=engine.registry, verb="inspect",
            operands=[session_id], payload=b"",
        )
        self.assertEqual(self.store.kz_begin(old_inspect, engine.registry)["action"], "allow")

        later = self.engine(
            clock=lambda: moment + dt.timedelta(hours=2), executor_id="scheduler-b"
        )
        later.reap()
        reclaimed = later.claim(COORDINATOR_CLAUDE, task_id=state.task_id)
        self.assertEqual(reclaimed.attempt, state.attempt)
        later._execution_tokens[reclaimed.task_id] = (
            str(reclaimed.lease["lease_id"]), str(reclaimed.lease["lease_owner"])
        )
        later._start_execution(
            reclaimed,
            later.plan_for(reclaimed, recorded_memory(reclaimed)),
            type("E", (), {"name": "fake"})(),
        )
        self.sync(later)
        reclaimed = later.task(reclaimed.task_id)
        inspect = capability_request(
            state=reclaimed, registry=later.registry, verb="inspect",
            operands=[session_id], payload=b"",
        )
        with self.assertRaisesRegex((ValueError, AiLinkError), "stale|lease"):
            self.store.kz_begin(old_inspect, later.registry)
        self.assertEqual(self.store.kz_begin(inspect, later.registry)["action"], "allow")

    def test_result_is_allowed_only_for_the_bound_session(self):
        engine, state = self.running()
        start = self.store.kz_begin(self.start_request(engine, state), engine.registry)
        session_id = "s-ai-link-result"
        self.bind(state, start, session_id)
        engine._append(
            state.task_id,
            "session_started",
            {
                "adapter": SessionAdapter.name,
                "session_id": session_id,
                "workdir": str(engine.execution_workdir(state)),
                "plan_sha256": state.lease["plan_sha256"],
                "executor": "fake",
            },
            "session:result",
        )
        self.sync(engine)
        state = engine.task(state.task_id)
        result = capability_request(
            state=state, registry=engine.registry, verb="result",
            operands=expected_operands(state, engine.registry, "result"), payload=b"",
        )
        self.assertEqual(result["session_id"], session_id)
        self.assertEqual(self.store.kz_begin(result, engine.registry)["action"], "allow")
        with self.assertRaisesRegex((ValueError, AiLinkError), "not durably bound|session"):
            self.store.kz_begin({**result, "session_id": None}, engine.registry)
        with self.assertRaisesRegex((ValueError, AiLinkError), "not durably bound|session"):
            self.store.kz_begin({**result, "session_id": "s-owner-interactive"}, engine.registry)


class SessionActivityTests(unittest.TestCase):
    def test_session_unit_active_keeps_polling_even_if_claude_is_idle(self):
        inspect = {
            "id": "s-20260813-122305-237f",
            "active": True,
            "serviceState": "active",
            "claude": {"status": "idle", "pid": 1},
        }
        self.assertIs(SessionAdapter.session_is_active(json.dumps(inspect).encode()), True)
        inspect["active"] = False
        inspect["serviceState"] = "inactive"
        self.assertIs(SessionAdapter.session_is_active(json.dumps(inspect).encode()), False)


class UnreadyPromptDeliveryTests(TempCase):
    def test_an_unready_claude_prompt_is_retried_instead_of_failed(self):
        engine = self.engine()
        claimed = self.claimed(engine, mode="ask", memory_policy="clean")
        outcome = engine.execute(
            claimed.task_id,
            FakeExecutor(
                responses={
                    "probe-sessions": CommandOutcome(0, b"[]"),
                    "start-session": CommandOutcome(
                        0, b'{"id":"s-20260813-120000-abcd","title":"ai-link"}'
                    ),
                    "deliver-prompt": CommandOutcome(
                        3,
                        b"",
                        b"Claude prompt is unavailable or a modal dialog is open\n",
                    ),
                    "inspect-session": CommandOutcome(0, b'{"active":true}'),
                }
            ),
        )
        state = engine.task(claimed.task_id)
        self.assertEqual(outcome.status, "running")
        self.assertIsNone(state.failure)
        self.assertFalse(state.prompt_delivered)
        self.assertEqual(state.session["session_id"], "s-20260813-120000-abcd")


class SudoersTests(unittest.TestCase):
    def test_only_the_private_extension_grants_exact_programs_without_arguments(self):
        body = SUDOERS.read_text(encoding="utf-8")
        session_profile = json.loads(PRIVATE_SESSION_PROFILE.read_text(encoding="utf-8"))
        remote_endpoints = json.loads((BIN / "private" / "remote-endpoints.json").read_text(encoding="utf-8"))
        linux_endpoint = next(
            transport.endpoint for transport in INSTALLED_TRANSPORTS.values()
            if transport.target_agent == "codex" and transport.host_token == CODEX_LINUX
            and transport.transport == "ssh" and transport.served
        )
        for profile, commands in (
            (None, ()),
            (PRIVATE / "coordinator.json", (
                SESSION.name,
                remote_endpoints[LEGACY_ENDPOINTS[MAC_CODEX]]["helper"],
                remote_endpoints[linux_endpoint]["helper"],
            )),
        ):
            with self.subTest(profile=profile):
                values = VERIFY_MODULE.settings(profile, test_mode=True)
                rendered = VERIFY_MODULE.render(body, values)
                rules = [
                    line for line in rendered.splitlines()
                    if line.strip() and not line.startswith(("#", "Defaults"))
                ]
                self.assertEqual(rules, [
                    f'ai-link-runner ALL=(root) NOPASSWD: /usr/local/libexec/ai-link/{command} ""'
                    for command in commands
                ])
                self.assertNotIn("ALL=(ALL)", rendered)
                self.assertNotIn(f"({session_profile['claude_user']})", rendered)
        roles = json.loads(ROLES.read_text(encoding="utf-8"))["roles"]
        self.assertEqual(roles.get("boundary"), ["root"])
        self.assertEqual(
            load(SESSION, "session_cli_path").session_cli(),
            session_profile["session_cli"],
        )

    def test_the_root_helper_drops_only_exact_tool_children_and_rebuilds_env(self):
        session = load(SESSION, "fleet_marshal_coordinator_session_root_drop")
        session.session_cli = Mock(return_value="/usr/local/bin/provider-session")
        session.GIT_BIN = "/usr/bin/git"
        runtime = {
            "XDG_RUNTIME_DIR": "/run/user/900",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/900/bus",
        }
        with patch.object(session.os, "geteuid", return_value=0), patch.object(
            session, "_agent_runtime_environment", return_value=runtime
        ):
            self.assertEqual(
                session._agent_argv([session.session_cli(), "doctor"]),
                [
                    "/usr/bin/sudo",
                    "-n",
                    "-u",
                    session.CLAUDE_USER,
                    "XDG_RUNTIME_DIR=/run/user/900",
                    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/900/bus",
                    "--",
                    session.session_cli(),
                    "doctor",
                ],
            )
            self.assertEqual(session._agent_argv(["/bin/echo", "x"]), ["/bin/echo", "x"])
            with patch.object(session.subprocess, "run") as invoked:
                invoked.return_value = subprocess.CompletedProcess([], 0, b"", b"")
                with patch.dict(os.environ, {"PATH": "/attacker", "PYTHONPATH": "/attacker"}):
                    session.execute([session.session_cli(), "doctor"], "health")
                environment = invoked.call_args.kwargs["env"]
                self.assertNotIn("PYTHONPATH", environment)
                self.assertNotEqual(environment["PATH"], "/attacker")
                self.assertEqual(environment["XDG_RUNTIME_DIR"], "/run/user/900")
                argv = invoked.call_args.args[0]
                self.assertIn("XDG_RUNTIME_DIR=/run/user/900", argv)

    def test_descriptor_bound_child_bypasses_sudo_but_keeps_drop_and_fd(self):
        session = load(SESSION, "fleet_marshal_coordinator_session_pinned_drop")
        session.session_cli = Mock(return_value="/usr/local/bin/provider-session")
        with tempfile.TemporaryDirectory() as directory:
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(lambda: os.close(descriptor))
            with patch.object(session.os, "geteuid", return_value=0), patch.object(
                session, "_child_setup", return_value=lambda: None
            ) as setup, patch.object(
                session, "_agent_runtime_environment",
                return_value={
                    "XDG_RUNTIME_DIR": "/run/user/900",
                    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/900/bus",
                },
            ) as runtime, patch.object(session.subprocess, "run") as invoked:
                invoked.return_value = subprocess.CompletedProcess([], 0, b"", b"")
                session.execute(
                    [session.session_cli(), "new"], "start",
                    pinned_fds=(descriptor,), cwd_fd=descriptor,
                )
            self.assertEqual(invoked.call_args.args[0], [session.session_cli(), "new"])
            self.assertNotIn(session.SUDO_BIN, invoked.call_args.args[0])
            self.assertEqual(invoked.call_args.kwargs["pass_fds"], (descriptor,))
            setup.assert_called_once_with(descriptor, True)
            runtime.assert_called_once_with()
            self.assertEqual(
                invoked.call_args.kwargs["env"]["DBUS_SESSION_BUS_ADDRESS"],
                "unix:path=/run/user/900/bus",
            )
            self.assertIsNotNone(invoked.call_args.kwargs["preexec_fn"])

    def test_agent_runtime_environment_pins_an_owned_private_socket(self):
        session = load(SESSION, "fleet_marshal_coordinator_session_runtime")
        identity = type(
            "Identity", (),
            {"pw_name": "agent", "pw_uid": os.getuid(), "pw_gid": os.getgid()},
        )()
        with tempfile.TemporaryDirectory() as directory:
            runtime_root = Path(directory)
            runtime = runtime_root / str(identity.pw_uid)
            runtime.mkdir(mode=0o700)
            bus = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(bus.close)
            bus.bind(str(runtime / "bus"))

            environment = session._agent_runtime_environment(identity, runtime_root)

            self.assertEqual(environment["XDG_RUNTIME_DIR"], str(runtime))
            self.assertEqual(
                environment["DBUS_SESSION_BUS_ADDRESS"], f"unix:path={runtime}/bus"
            )

    def test_agent_runtime_environment_fails_closed_without_a_real_bus(self):
        session = load(SESSION, "fleet_marshal_coordinator_session_runtime_refusal")
        identity = type(
            "Identity", (),
            {"pw_name": "agent", "pw_uid": os.getuid(), "pw_gid": os.getgid()},
        )()
        with tempfile.TemporaryDirectory() as directory:
            runtime_root = Path(directory)
            runtime = runtime_root / str(identity.pw_uid)
            runtime.mkdir(mode=0o700)
            (runtime / "bus").write_text("not a socket\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as refusal:
                session._agent_runtime_environment(identity, runtime_root)
            self.assertEqual(refusal.exception.code, 69)

    def test_drop_setup_fchdirs_then_removes_root_credentials(self):
        session = load(SESSION, "fleet_marshal_coordinator_session_drop_order")
        identity = type("Identity", (), {"pw_name": "agent", "pw_uid": 900, "pw_gid": 901})()
        calls = []
        with patch.object(session.pwd, "getpwnam", return_value=identity), patch.object(
            session.os, "fchdir", side_effect=lambda fd: calls.append(("fchdir", fd))
        ), patch.object(
            session.os, "setgroups", side_effect=lambda groups: calls.append(("setgroups", groups))
        ), patch.object(session.os, "setgid", side_effect=lambda gid: calls.append(("setgid", gid))), patch.object(
            session.os, "setuid", side_effect=lambda uid: calls.append(("setuid", uid))
        ), patch.object(session.os, "umask", side_effect=lambda mode: calls.append(("umask", mode))):
            session._child_setup(17, True)()
        self.assertEqual(
            calls,
            [("fchdir", 17), ("setgroups", []), ("setgid", 901),
             ("setuid", 900), ("umask", 0o077)],
        )

    def test_the_installer_validates_the_rule_before_installing_it(self):
        body = (PACKAGE_ROOT / "install" / "install-ai-link-control").read_text(
            encoding="utf-8"
        )
        self.assertIn("visudo -c -f", body, "an invalid sudoers file can lock a machine")
        self.assertIn("ai-link-runner.sudoers", body)
        # And the removal takes the grant with it.
        uninstall = (PACKAGE_ROOT / "install" / "uninstall-ai-link-control").read_text(
            encoding="utf-8"
        )
        self.assertIn("/etc/sudoers.d/ai-link-runner", uninstall)

    def test_the_scripts_are_syntactically_valid_and_executable(self):
        for script in (SESSION, AGENT):
            self.assertTrue(os.access(script, os.X_OK), script)
            self.assertEqual(stat.S_IMODE(script.stat().st_mode) & 0o111, 0o111)
            compile(script.read_bytes(), str(script), "exec")


if __name__ == "__main__":
    unittest.main()
