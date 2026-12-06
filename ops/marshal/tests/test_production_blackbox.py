"""Local black-box acceptance for the installed AI-Link topology.

This is deliberately wider than the unit/e2e-fake tests.  It crosses the same
process and socket boundaries as production, but binds only AF_UNIX sockets in
a private temporary directory and uses deterministic fake provider endpoints::

    OwnerClient -> actual forced gateway executable -> ownerd -> controld
                                                          |          |
                                                        blobd <- runner

No SSH connection, remote host, live agent, owner home, or production service
is touched.  Each server thread has an explicit stop signal and is joined by
``Topology.close``; a passing test therefore also proves that the harness did
not leave an orphan listener behind.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import datetime as dt
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
import uuid
from pathlib import Path
from types import ModuleType
from typing import Callable

from fleet_marshal.adapters import Command, CommandOutcome, FakeExecutor
from fleet_marshal.agent_capability import claims_for_state
from fleet_marshal.blobstore import BlobClient, BlobStore, RequestReceiptStore
from fleet_marshal.broker import BrokerBackend, ControlLedger
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, COORDINATOR_GROK, MAC_CODEX
from fleet_marshal.engine import Engine
from fleet_marshal.errors import UnavailableError
from fleet_marshal.execution_routes import LEGACY_ENDPOINTS, transport_for
from fleet_marshal.gates import FakeGate
from fleet_marshal.gitpreflight import FakeGit
from fleet_marshal.handoff import Bundle, Checkpoint, build_handoff_archive, bundle_bytes
from fleet_marshal.lanes import lane_for
from fleet_marshal.ledger import Store
from fleet_marshal.kz_capability import (
    delegated_base_transfer_allowed,
    kz_result_generation,
    managed_session_id,
)
from fleet_marshal.memory import ClaudeProjectMemory, MemoryResult
from fleet_marshal.naming import task_branch
from fleet_marshal.owner_backend import OwnerBackend
from fleet_marshal.owner_client import (
    OwnerClient,
    OwnerOutbox,
    TransportResult,
    build_submit_request,
)
from fleet_marshal.owner_protocol import build_request
from fleet_marshal.registry import load_registry
from fleet_marshal.roles import RoleMap
from fleet_marshal.scheduler import Scheduler
from fleet_marshal.prompts import build_envelope, build_review_packet
from fleet_marshal.util import canonical_json, hash_object, new_result_id, now_iso

from .harness import (
    BASE_SHA, FAKE_PATCH, OTHER_SHA, PACKAGE_ROOT, require_owner_setgid,
)


def terminal_identity(command) -> tuple[str, str, str]:
    """Return task/attempt/payload from legacy get or versioned manifest."""
    if "manifest" in command.argv:
        index = command.argv.index("manifest")
        _project, task_id, attempt, payload_sha = command.argv[index + 1:index + 5]
        return task_id, attempt, payload_sha
    return tuple(command.argv[-3:])


def codex_acceptance(engine: Engine, task_id: str) -> dict:
    state = engine.task(task_id)
    memory = (
        engine._recorded_memory(state)
        if state.memory
        else MemoryResult(
            policy="clean",
            status="disabled",
            provider="none",
            reason="policy clean: repository instructions at the base SHA only",
        )
    )
    _prompt, _agent_capability, packet = engine._codex_managed_launch(state, memory)
    route = engine.execution_route(state)
    binding = route.binding_fields()
    binding["node_authority_epoch"] = binding.pop("authority_epoch")
    binding = {key: (None if value == "" else value) for key, value in binding.items()}
    capability = {
        **binding,
        "jti": "a" * 64,
        "token_sha256": "b" * 64,
        "lease_id": state.lease["lease_id"],
        "lease_owner": state.lease["lease_owner"],
    }
    plan = {
        "provider": "codex",
        "project": engine.remote_project(state),
        "task_id": task_id,
        "attempt": state.attempt,
        "payload_sha256": hashlib.sha256(packet).hexdigest(),
        "mode": "write" if state.mode == "implement" else "read-only",
        "binding": binding,
    }
    return {
        "state": "accepted",
        "task_id": task_id,
        "project": plan["project"],
        "attempt": state.attempt,
        "payload_sha256": plan["payload_sha256"],
        "plan_sha256": hash_object(plan),
        "acceptance_token": "c" * 64,
        "mode": plan["mode"],
        "host": "mac2",
        "capability": capability,
    }


GATEWAY = PACKAGE_ROOT / "bin" / "ai-link-owner-gateway"
CONTROLD = PACKAGE_ROOT / "install" / "controld.py"
OWNERD = PACKAGE_ROOT / "install" / "ownerd.py"
BLOBD = PACKAGE_ROOT / "install" / "blobd.py"
SESSION = PACKAGE_ROOT / "bin" / "ai-link-session"
EXAMPLE_REPO = "sample-project"
EXAMPLE_ALIAS = "project-alias"
REPO_SLUG = "example-org/demo"
REPO_IDENTITY = f"github.com/{REPO_SLUG}"
REMOTE_HTTPS = f"https://{REPO_IDENTITY}.git"
REMOTE_SSH = f"git@github.com:{REPO_SLUG}.git"
SOURCE_HOST = "node-a"
MAC_GROK = lane_for("grok", CODEX_MAC)
COORDINATOR_CHECKOUT = "coordinator-checkout"
LINUX_CHECKOUT = "linux-node-checkout"
MAC_CHECKOUT = "mac-node-checkout"
RESTARTED_EXECUTOR = "blackbox-coordinator-cancel-restart"
OWNER_UID = 41001
RUNNER_UID = 41002
KEY = b"black-box-owner-key-with-at-least-32-bytes"


def load_script(path: Path, stem: str) -> ModuleType:
    """Import one executable script without relying on package side effects."""

    name = f"ai_link_blackbox_{stem}_{uuid.uuid4().hex}"
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


class GatewayProcessTransport:
    """Run the exact forced-command program locally for every signed frame."""

    def __init__(
        self,
        *,
        key: Path,
        receipts: Path,
        backend: Path,
        blob_socket: Path,
    ) -> None:
        self.argv = [
            sys.executable,
            str(GATEWAY),
            "--key",
            str(key),
            "--receipts",
            str(receipts),
            "--backend",
            str(backend),
            "--blob-socket",
            str(blob_socket),
        ]
        self.frames: list[bytes] = []
        self.results: list[TransportResult] = []

    def send(self, frame: bytes) -> TransportResult:
        self.frames.append(frame)
        environment = os.environ.copy()
        environment.pop("SSH_ORIGINAL_COMMAND", None)
        process = subprocess.run(
            self.argv,
            input=frame,
            capture_output=True,
            shell=False,
            check=False,
            timeout=15,
            env=environment,
        )
        result = TransportResult(process.returncode, process.stdout, process.stderr)
        self.results.append(result)
        return result


class DropFirstReply:
    """Simulate a laptop losing the connection after the coordinator committed the request."""

    def __init__(self, inner: GatewayProcessTransport) -> None:
        self.inner = inner
        self.dropped: bytes | None = None

    def send(self, frame: bytes) -> TransportResult:
        result = self.inner.send(frame)
        if self.dropped is None:
            self.dropped = result.stdout
            return TransportResult(result.returncode, b"", b"simulated reply loss")
        return result


class BlobSocketServer:
    """One joinable socket facade for one kernel-assigned blob role."""

    def __init__(self, module: ModuleType, path: Path, store: BlobStore, peer_uid: int) -> None:
        self.path = path
        self.stop = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        self.listener.listen(16)
        self.listener.settimeout(0.1)
        self.daemon = module.BlobDaemon(store, owner_uid=OWNER_UID, runner_uid=RUNNER_UID)
        self.peer_uid = peer_uid
        self.thread = threading.Thread(
            target=self._serve,
            name=f"blackbox-blob-{peer_uid}",
            daemon=True,
        )
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if self.stop.is_set():
                    return
                raise
            try:
                connection.settimeout(5)
                self.daemon.handle(connection, peer_uid=self.peer_uid)
            finally:
                connection.close()

    def close(self) -> None:
        self.stop.set()
        self.listener.close()
        self.thread.join(3)
        if self.thread.is_alive():
            raise AssertionError(f"blob listener did not stop: {self.path}")
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


class Topology:
    """A real local control/data plane with fake provider execution only."""

    def __init__(self, root: Path) -> None:
        self.root = root
        # AF_UNIX has a small pathname bound on macOS. Keep sockets under a
        # deliberately short /tmp root, and delete it in close().
        self.socket_temp = tempfile.TemporaryDirectory(prefix="ailbb-", dir="/tmp")
        self.sockets = Path(self.socket_temp.name)
        self.control_db = root / "control.sqlite3"
        self.checkout = root / COORDINATOR_CHECKOUT
        self.source_checkout = root / "source-checkout"
        self.mac_checkout = root / MAC_CHECKOUT
        self.linux_checkout = root / LINUX_CHECKOUT
        self.checkout.mkdir()
        self.source_checkout.mkdir()
        self.mac_checkout.mkdir()
        self.linux_checkout.mkdir()
        self.claude_home = root / "claude-home"
        (self.claude_home / "projects").mkdir(parents=True)
        self.registry_path = root / "registry.json"
        self.registry_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "aliases": {EXAMPLE_ALIAS: EXAMPLE_REPO},
                    "repositories": {
                        EXAMPLE_REPO: {
                            "hosts": {
                                COORDINATOR: {"path": str(self.checkout), "remote": REMOTE_SSH},
                                SOURCE_HOST: {
                                    "path": str(self.source_checkout),
                                    "remote": REMOTE_HTTPS,
                                },
                                CODEX_MAC: {
                                    "path": str(self.mac_checkout),
                                    "remote": REMOTE_HTTPS,
                                },
                                CODEX_LINUX: {
                                    "path": str(self.linux_checkout),
                                    "remote": REMOTE_HTTPS,
                                },
                            }
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        self.registry = load_registry(self.registry_path)
        self.git = FakeGit(
            is_work_tree=True,
            toplevel=None,
            remotes={"origin": REMOTE_SSH},
            commits={BASE_SHA, OTHER_SHA},
            head=BASE_SHA,
            dirty=[],
            branches=set(),
            worktrees=[str(self.checkout)],
            default_branch_head=OTHER_SHA,
            ancestry={OTHER_SHA: {BASE_SHA, OTHER_SHA}},
            patch=FAKE_PATCH,
            changed_files=["src/report.ts"],
        )
        self.threads: list[tuple[str, threading.Thread, threading.Event]] = []
        self.blob_servers: list[BlobSocketServer] = []
        self.closed = False

        self.controld = load_script(CONTROLD, "controld")
        self.ownerd = load_script(OWNERD, "ownerd")
        self.blobd = load_script(BLOBD, "blobd")

        self.owner_control = self.sockets / "oc.sock"
        self.runner_control = self.sockets / "rc.sock"
        self.owner_socket = self.sockets / "o.sock"
        self.owner_blob = self.sockets / "ob.sock"
        self.runner_blob = self.sockets / "rb.sock"

        self._start_control(self.owner_control, OWNER_UID, "owner")
        self._start_control(self.runner_control, RUNNER_UID, "runner")

        shared_blobs = BlobStore(root / "cas")
        self.blob_store = shared_blobs
        self.blob_servers.extend(
            [
                BlobSocketServer(self.blobd, self.owner_blob, shared_blobs, OWNER_UID),
                BlobSocketServer(self.blobd, self.runner_blob, shared_blobs, RUNNER_UID),
            ]
        )

        owner_control = BrokerBackend(self.owner_control, role="owner", timeout=5)
        self.owner_engine = Engine(
            store=Store(root / "owner-state"),
            ledger=ControlLedger(owner_control),
            control=owner_control,
            registry=self.registry,
            git=self.git,
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=FakeGate(True, "black-box owner gate"),
            executor_id="blackbox-owner",
            blob_client=BlobClient(self.owner_blob, timeout=5),
        )
        backend = OwnerBackend(
            self.owner_engine,
            receipts=RequestReceiptStore(root / "backend-receipts"),
            blobs=BlobClient(self.owner_blob, timeout=5),
        )
        self._start_ownerd(backend)

        runner_control = BrokerBackend(self.runner_control, role="runner", timeout=5)
        self.runner_engine = Engine(
            store=Store(root / "runner-state"),
            ledger=ControlLedger(runner_control),
            control=runner_control,
            registry=self.registry,
            git=self.git,
            gate=FakeGate(True, "black-box runner gate"),
            executor_id="blackbox-runner",
            blob_client=BlobClient(self.runner_blob, timeout=5),
        )

        self.key_path = root / "owner.key"
        self.key_path.write_bytes(KEY + b"\n")
        self.key_path.chmod(0o400)
        self.gateway_transport = GatewayProcessTransport(
            key=self.key_path,
            receipts=root / "gateway-receipts",
            backend=self.owner_socket,
            blob_socket=self.owner_blob,
        )
        self.outbox = OwnerOutbox(root / "outbox")
        self.client = OwnerClient(
            key_path=self.key_path,
            transport=self.gateway_transport,
            outbox=self.outbox,
        )

    def _start_control(self, path: Path, uid: int, role: str) -> None:
        ready = threading.Event()
        stop = threading.Event()
        role_map = RoleMap({uid: role}, None, f"black-box-{role}")
        thread = threading.Thread(
            target=self.controld.serve,
            args=(path, self.control_db),
            kwargs={
                "ready": ready,
                "stop": stop,
                "resolve_uid": lambda _connection, value=uid: value,
                "role_map": role_map,
                # Managed provider launches receive a task-family capability
                # minted by the same control process in production.  Keep that
                # authority enabled even though this legacy topology fixture
                # does not expose the separate agent socket itself.
                "agent_key": b"k" * 32,
            },
            name=f"blackbox-control-{role}",
            daemon=True,
        )
        thread.start()
        if not ready.wait(5):
            raise AssertionError(f"control service did not start: {role}")
        self.threads.append((f"control-{role}", thread, stop))

    def _start_ownerd(self, backend: OwnerBackend) -> None:
        ready = threading.Event()
        stop = threading.Event()
        thread = threading.Thread(
            target=self.ownerd.serve,
            args=(self.owner_socket, backend),
            kwargs={
                "owner_uid": OWNER_UID,
                "ready": ready,
                "stop": stop,
                "resolve_uid": lambda _connection: OWNER_UID,
            },
            name="blackbox-ownerd",
            daemon=True,
        )
        thread.start()
        if not ready.wait(5):
            raise AssertionError("owner service did not start")
        self.threads.append(("ownerd", thread, stop))

    @staticmethod
    def json(response) -> dict | list:
        if not response.ok:
            raise AssertionError(f"owner RPC failed ({response.code}): {response.error}")
        return json.loads(response.body.decode("utf-8"))

    def source_report(
        self,
        repo: str,
        *,
        mode: str = "review",
        handoff_expected_sha256: str | None = None,
        task_id: str | None = None,
    ) -> dict:
        report = {
            "ok": True,
            "host": SOURCE_HOST,
            "checked_at": "2026-08-12T12:00:00Z",
            "checks": [{"name": "source", "ok": True, "detail": "fixture"}],
            "facts": {
                "repo": repo,
                "repo_path": str(self.source_checkout),
                "registered_identity": REPO_IDENTITY,
                "base_sha": BASE_SHA,
                "canonical_remote": REPO_IDENTITY,
                "base_sha_present": True,
                "worktree_dirty": False,
                "mode": mode,
                "handoff_expected_sha256": handoff_expected_sha256,
            },
        }
        if mode == "implement" and task_id is not None:
            report["facts"]["branch"] = task_branch(task_id)
        return report

    def submit(
        self,
        *,
        repo: str = EXAMPLE_REPO,
        prompt: str = "Review the exact revision and return evidence.",
        dedupe_key: str | None = None,
        client: OwnerClient | None = None,
        source_host: str = SOURCE_HOST,
        target_host: str = COORDINATOR,
        target_agent: str = "claude",
        source_agent: str = "owner",
        mode: str = "review",
        memory_policy: str = "clean",
        fallback_lanes: list[str] | None = None,
        provider_policy: str | None = None,
        handoff_expected_sha256: str | None = None,
        run_when_preflight_passes: bool = False,
        request_id: str | None = None,
        task_id: str | None = None,
    ) -> tuple[object, dict]:
        draft = {
            "repo": repo,
            "base_sha": BASE_SHA,
            "source_host": source_host,
            "target_host": target_host,
            "target_agent": target_agent,
            "source_agent": source_agent,
            "mode": mode,
            "prompt": prompt,
            "memory_policy": memory_policy,
        }
        if fallback_lanes is not None:
            draft["fallback_lanes"] = fallback_lanes
        if provider_policy is not None:
            draft["provider_policy"] = provider_policy
        if handoff_expected_sha256 is not None:
            draft["handoff_expected_sha256"] = handoff_expected_sha256
        request = build_submit_request(
            draft,
            self.source_report(
                repo,
                mode=mode,
                handoff_expected_sha256=handoff_expected_sha256,
                task_id=task_id,
            ),
            dedupe_key=dedupe_key,
            run_when_preflight_passes=run_when_preflight_passes,
            request_id=request_id,
        )
        response = (client or self.client).send(request)
        return request, self.json(response)

    def status(self, task_id: str) -> dict:
        return self.json(self.client.call("status", {"task_id": task_id}))

    def approve(self, task_id: str, executor: FakeExecutor | None = None) -> dict:
        current = self.status(task_id)
        if current["status"] == "prepared":
            # Production ownerd intentionally has no checkout. The runner must
            # bind a target-native receipt before the owner may approve. Call
            # that exact runner operation here rather than a whole scheduler
            # tick: a busy lane resumes accepted work before taking optional
            # new preflight work, and this helper must not fake that provider.
            preflight = self.runner_engine.target_preflight(
                task_id, executor or self.target_preflight_executor(task_id)
            )
            if preflight.exit_code not in (None, 0):
                raise AssertionError(
                    f"target preflight failed: {preflight.detail}"
                )
            current = self.status(task_id)
            if current["status"] != "awaiting_approval":
                raise AssertionError(
                    f"target preflight left {task_id} in {current['status']}"
                )
        return self.json(
            self.client.call(
                "approve",
                {
                    "task_id": task_id,
                    "packet_sha256": current["packet_sha256"],
                    "expected_seq": current["last_seq"],
                    "expected_status": current["status"],
                },
            )
        )

    def target_preflight_executor(
        self,
        task_id: str,
        *,
        handler: Callable[[Command], CommandOutcome | None] | None = None,
    ) -> FakeExecutor:
        """Return target-native evidence bound to the actual durable packet."""

        state = self.runner_engine.task(task_id)
        packet = state.packet
        attempt = state.attempt + 1
        receipt = {
            "protocol_version": 1,
            "task_id": task_id,
            "attempt": attempt,
            "packet_sha256": state.packet_sha256,
            "base_sha": packet["base_sha"],
            "mode": packet["mode"],
            "scope_sha256": hash_object(list(packet["scope"])),
            "repo_identity": packet["repo_identity"],
            "host": packet["target_host"],
            "checked_at": now_iso(),
            "endpoint_sha256": "e" * 64,
            "ok": True,
            "checks": {},
            "facts": {
                "repo_path": str(
                    self.runner_engine.registry.host(
                        packet["repo"],
                        self.runner_engine.effective_target_host(state),
                    )["path"]
                )
            },
        }
        if state.lane == MAC_CODEX:
            receipt.update(
                {
                    "project": self.runner_engine.remote_project(state),
                    "expected_repo_identity": packet["repo_identity"],
                    "branch": (
                        f"ai-link/{task_id.removeprefix('task-')}/attempt-{attempt}"
                    ),
                    "worktree": (
                        f"/tmp/worktrees/{task_id.removeprefix('task-')}/attempt-{attempt}"
                    ),
                }
            )
        payload = canonical_json(receipt)

        def local_preflight(command: Command) -> CommandOutcome | None:
            if command.argv[1:2] == ("preflight",):
                return CommandOutcome(0, payload)
            return handler(command) if handler is not None else None

        return FakeExecutor(
            responses={
                "codex-target-preflight": CommandOutcome(0, payload),
                "grok-remote-preflight": CommandOutcome(0, payload),
            },
            handler=local_preflight,
        )

    def write_result(
        self,
        task,
        report: str = "Black-box provider result.",
        *,
        commit: str | None = None,
    ) -> bytes:
        target = self.checkout / ".ai-link" / "result.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        value = {
            "schema_version": 2,
            "task_id": task.task_id,
            "packet_sha256": task.packet_sha256,
            "generation": (
                kz_result_generation(task)
                if task.lane in {COORDINATOR_CLAUDE, COORDINATOR_GROK}
                else len(task.results) + 1
            ),
            "status": "completed",
            "commit": commit,
            "branch": task.packet["branch"],
            "diff_sha256": None,
            "report": report,
            "questions": [],
            "worker_receipts": [],
            "exit_code": 0,
        }
        data = canonical_json(value)
        target.write_bytes(data)
        return data

    def write_result_with_artifact(
        self,
        task,
        *,
        report: str,
        artifact_path: str,
        artifact: bytes,
    ) -> bytes:
        data = self.write_result(task, report)
        target = self.checkout / artifact_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(artifact)
        return data

    def executor(self, task, *, write_on_delivery: bool = True) -> FakeExecutor:
        def handler(command):
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "managed-claude-run":
                if not write_on_delivery:
                    target = self.checkout / ".ai-link" / "result.json"
                    if target.exists():
                        return CommandOutcome(0, target.read_bytes())
                    return CommandOutcome(
                        66, b"", b"managed Claude result is not ready"
                    )
                return CommandOutcome(0, self.write_result(task))
            if command.purpose == "deliver-prompt" and write_on_delivery:
                self.write_result(task)
                return CommandOutcome(0, b"")
            if command.purpose != "read-result":
                return None
            target = self.checkout / ".ai-link" / "result.json"
            try:
                return CommandOutcome(0, target.read_bytes())
            except FileNotFoundError:
                return CommandOutcome(66, b"", b"no result")

        executor = self.target_preflight_executor(task.task_id, handler=handler)
        executor.responses.update(
            {
                "probe-sessions": CommandOutcome(0, b"[]"),
                "start-session": CommandOutcome(
                    0, b'{"id":"s-20260812-120000-bbox","title":"ai-link"}'
                ),
                "deliver-prompt": CommandOutcome(0, b""),
                "inspect-session": CommandOutcome(
                    0,
                    canonical_json({"active": not write_on_delivery}),
                ),
            },
        )
        return executor

    def restarted_runner(self, *, clock, executor_id: str) -> Engine:
        """A new scheduler process incarnation over the same authority/store."""

        control = BrokerBackend(self.runner_control, role="runner", timeout=5)
        return Engine(
            store=Store(self.root / "runner-state"),
            ledger=ControlLedger(control),
            control=control,
            registry=self.registry,
            git=self.git,
            gate=FakeGate(True, "black-box restarted runner gate"),
            executor_id=executor_id,
            clock=clock,
            blob_client=BlobClient(self.runner_blob, timeout=5),
        )

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        errors: list[str] = []
        # Signal every AF_UNIX service before waiting for any of them.
        for _name, _thread, stop in self.threads:
            stop.set()
        for server in reversed(self.blob_servers):
            try:
                server.close()
            except Exception as error:  # cleanup must report every orphan
                errors.append(str(error))
        for name, thread, _stop in reversed(self.threads):
            thread.join(4)
            if thread.is_alive():
                errors.append(f"thread is still alive: {name}")
        self.socket_temp.cleanup()
        if errors:
            raise AssertionError("; ".join(errors))


class ProductionBlackBoxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="ai-link-blackbox-data-")
        self.topology = Topology(Path(self.temp.name))

    def tearDown(self) -> None:
        try:
            self.topology.close()
        finally:
            self.temp.cleanup()

    def test_owner_to_runner_to_cas_and_back_after_runner_cache_loss(self) -> None:
        _request, submitted = self.topology.submit()
        task_id = submitted["task_id"]
        approved = self.topology.approve(task_id)
        self.assertEqual(approved["status"], "queued")

        state = self.topology.runner_engine.task(task_id)
        scheduler = Scheduler(
            self.topology.runner_engine,
            lambda: self.topology.executor(state),
            lanes=[COORDINATOR_CLAUDE],
        )
        report = scheduler.tick()
        self.assertEqual(report.errors, [])
        owner_status = self.topology.status(task_id)
        self.assertEqual(owner_status["status"], "completed", owner_status)

        completed = self.topology.runner_engine.task(task_id)
        result_id = completed.result["result_id"]
        shutil.rmtree(self.topology.runner_engine.results.task_dir(task_id))

        result = self.topology.json(
            self.topology.client.call("get", {"task_id": task_id})
        )
        self.assertEqual(result["final"], "Black-box provider result.")
        self.assertEqual(result["result_id"], result_id)

        artifacts = self.topology.json(
            self.topology.client.call(
                "artifacts", {"task_id": task_id, "result_id": result_id}
            )
        )
        self.assertEqual([item["path"] for item in artifacts], ["result.json"])
        artifact = self.topology.client.call(
            "artifact",
            {"task_id": task_id, "result_id": result_id, "path": "result.json"},
        )
        self.assertTrue(artifact.ok)
        parsed = json.loads(artifact.body)
        self.assertEqual(parsed["task_id"], task_id)

    def test_a_reply_lost_after_commit_is_retried_as_one_exact_request(self) -> None:
        dropping = DropFirstReply(self.topology.gateway_transport)
        client = OwnerClient(
            key_path=self.topology.key_path,
            transport=dropping,
            outbox=OwnerOutbox(self.topology.root / "dropped-outbox"),
        )
        draft = {
            "repo": EXAMPLE_REPO,
            "base_sha": BASE_SHA,
            "source_host": SOURCE_HOST,
            "target_host": COORDINATOR,
            "target_agent": "claude",
            "source_agent": "owner",
            "mode": "review",
            "prompt": "One durable submission despite a dropped response.",
            "memory_policy": "clean",
        }
        request = build_submit_request(
            draft,
            self.topology.source_report(EXAMPLE_REPO),
            dedupe_key="dropped-reply",
        )
        with self.assertRaises(UnavailableError):
            client.send(request)
        response = client.retry(request.request_id)
        submitted = self.topology.json(response)

        self.assertEqual(len(self.topology.gateway_transport.frames), 2)
        self.assertEqual(
            self.topology.gateway_transport.frames[0],
            self.topology.gateway_transport.frames[1],
        )
        self.assertEqual(dropping.dropped, self.topology.gateway_transport.results[1].stdout)
        listed = self.topology.json(
            self.topology.client.call("list", {"include_terminal": True})
        )
        self.assertEqual([task["task_id"] for task in listed], [submitted["task_id"]])

    def test_owner_preauthorization_runs_once_after_laptop_disconnects(self) -> None:
        """The signed owner decision survives a lost reply and laptop disconnect."""

        request_id = f"req-{uuid.uuid4()}"
        task_id = f"task-{request_id.removeprefix('req-')}"
        draft = {
            "repo": EXAMPLE_REPO,
            "base_sha": BASE_SHA,
            "source_host": SOURCE_HOST,
            "target_host": COORDINATOR,
            "target_agent": "claude",
            "source_agent": "owner",
            "mode": "review",
            "prompt": "Run exactly once after target preflight, even if the laptop disconnects.",
            "memory_policy": "clean",
        }
        request = build_submit_request(
            draft,
            self.topology.source_report(EXAMPLE_REPO),
            dedupe_key="close-the-laptop",
            run_when_preflight_passes=True,
            request_id=request_id,
        )
        dropping = DropFirstReply(self.topology.gateway_transport)
        owner = OwnerClient(
            key_path=self.topology.key_path,
            transport=dropping,
            outbox=OwnerOutbox(self.topology.root / "preauth-outbox"),
        )
        with self.assertRaises(UnavailableError):
            owner.send(request)
        recovered = self.topology.json(owner.retry(request_id))
        self.assertEqual(recovered["task_id"], task_id)
        self.assertEqual(recovered["status"], "prepared")
        self.assertTrue(recovered["run_when_preflight_passes"])
        self.assertEqual(
            self.topology.gateway_transport.frames[-2],
            self.topology.gateway_transport.frames[-1],
            "the lost submit reply must replay one byte-identical owner decision",
        )

        # From here on the OwnerClient is deliberately unused: this is the
        # closed-laptop path. The durable scheduler first binds target evidence
        # and queues from the signed authorization, then executes it once.
        provider = self.topology.executor(self.topology.runner_engine.task(task_id))
        scheduler = Scheduler(
            self.topology.runner_engine,
            lambda: provider,
            lanes=[COORDINATOR_CLAUDE],
        )
        preflight = scheduler.tick()
        self.assertEqual(preflight.errors, [])
        queued = self.topology.runner_engine.task(task_id)
        self.assertEqual(queued.status, "queued")
        self.assertEqual(queued.approval["channel"], "preauthorized")
        executed = scheduler.tick()
        self.assertEqual(executed.errors, [])
        self.assertEqual(self.topology.runner_engine.task(task_id).status, "completed")
        scheduler.tick()
        self.assertEqual(
            [call.purpose for call in provider.calls].count("managed-claude-run"),
            1,
        )
        events = [
            item["event"]
            for item in self.topology.runner_engine.ledger.read_verified()
            if item["task_id"] == task_id
        ]
        self.assertEqual(events.count("task_run_authorized"), 1)
        self.assertEqual(events.count("task_preauthorized_queued"), 1)
        self.assertEqual(events.count("task_claimed"), 1)
        self.assertEqual(events.count("task_completed"), 1)

        # A bit-flipped signed frame is not a second owner decision. In
        # particular it cannot remove or transplant the authorization after
        # the original packet was durably bound.
        header, separator, body = self.topology.gateway_transport.frames[-1].partition(b"\n")
        self.assertEqual(separator, b"\n")
        mutated_header = json.loads(header)
        mutated_header["args"]["run_when_preflight_passes"] = False
        mutation = self.topology.gateway_transport.send(
            canonical_json(mutated_header) + b"\n" + body
        )
        self.assertNotEqual(mutation.returncode, 0)
        self.assertEqual(self.topology.runner_engine.task(task_id).status, "completed")

    def test_an_agent_proposal_cannot_grant_itself_owner_preauthorization(self) -> None:
        _request, submitted = self.topology.submit(
            prompt="Claude proposes a review but cannot approve it.",
            source_agent="claude",
            run_when_preflight_passes=False,
        )
        task_id = submitted["task_id"]
        state = self.topology.runner_engine.task(task_id)
        self.assertIsNone(state.run_authorization)
        forged = {
            "packet_sha256": state.packet_sha256,
            "authorized_by": "owner",
            "request_id": f"req-{uuid.uuid4()}",
            "priority": state.priority,
        }
        with self.assertRaisesRegex(Exception, "runner.*task_run_authorized"):
            with self.topology.runner_engine.ledger.transaction(True) as transaction:
                transaction.append(
                    "task_run_authorized",
                    task_id,
                    forged,
                    "forged-agent-preauthorization",
                )
        unchanged = self.topology.runner_engine.task(task_id)
        self.assertEqual(unchanged.status, "prepared")
        self.assertIsNone(unchanged.run_authorization)

    def test_owner_retry_authorizes_a_legacy_exact_delegation_under_broker_roles(self) -> None:
        prepared = self.topology.owner_engine.prepare(
            mode="implement",
            repo=EXAMPLE_REPO,
            target_host=CODEX_MAC,
            base_sha=BASE_SHA,
            prompt="Recover this unchanged exact domestic delegation.",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            preflight_host=COORDINATOR,
            scope=["src/exact-fix.py"],
        ).task
        self.assertIsNone(prepared.run_authorization)
        with self.topology.runner_engine.ledger.transaction(True) as transaction:
            transaction.append(
                "task_failed",
                prepared.task_id,
                {
                    "reason": "target preflight reports base_present=false",
                    "stage": "target_preflight",
                    "exit_code": None,
                    "result_id": None,
                    "attempt": 0,
                },
                "legacy-missing-base-failure",
            )
        failed = self.topology.status(prepared.task_id)
        response = self.topology.client.call(
            "retry",
            {
                "task_id": prepared.task_id,
                "packet_sha256": failed["packet_sha256"],
                "expected_seq": failed["last_seq"],
                "expected_status": "failed",
                "reason": "recover the already-authorized exact task",
            },
        )
        retried_payload = self.topology.json(response)
        self.assertEqual(retried_payload["status"], "prepared")
        retried = self.topology.runner_engine.task(prepared.task_id)
        self.assertEqual(retried.packet, prepared.packet)
        self.assertEqual(retried.run_authorization["authorized_by"], "owner")
        self.assertTrue(delegated_base_transfer_allowed(retried))
        events = [
            item["event"]
            for item in self.topology.runner_engine.ledger.read_verified()
            if item["task_id"] == prepared.task_id
        ]
        self.assertEqual(events.count("task_run_authorized"), 1)
        self.assertNotIn("task_delegated_authorized", events)

    def test_exact_retry_replay_repairs_crash_after_first_broker_append(self) -> None:
        prepared = self.topology.owner_engine.prepare(
            mode="implement",
            repo=EXAMPLE_REPO,
            target_host=CODEX_MAC,
            base_sha=BASE_SHA,
            prompt="Recover the exact retry after the first durable append.",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            preflight_host=COORDINATOR,
            scope=["src/exact-fix.py"],
        ).task
        with self.topology.runner_engine.ledger.transaction(True) as transaction:
            transaction.append(
                "task_failed",
                prepared.task_id,
                {
                    "reason": "target preflight reports base_present=false",
                    "stage": "target_preflight",
                    "exit_code": None,
                    "result_id": None,
                    "attempt": 0,
                },
                "legacy-crash-window-failure",
            )
        failed = self.topology.status(prepared.task_id)
        request_id = f"req-{uuid.uuid4()}"
        retry_args = {
            "task_id": prepared.task_id,
            "packet_sha256": failed["packet_sha256"],
            "expected_seq": failed["last_seq"],
            "expected_status": "failed",
            "reason": "resume the exact fsynced retry",
        }
        retry_request = build_request("retry", retry_args, request_id=request_id)

        # This is the durable state after controld fsyncs the first append and
        # ownerd dies before appending its packet-bound authorization.
        retry_key = "owner:" + request_id.removeprefix("req-") + ":retry"
        with self.topology.owner_engine.ledger.transaction(True) as transaction:
            transaction.append(
                "task_retry_requested",
                prepared.task_id,
                {
                    "reason": retry_args["reason"],
                    "requested_by": "owner",
                    "attempt": 1,
                    "lane": prepared.lane,
                    "priority": prepared.priority,
                    "delegated_implement_intent": True,
                },
                retry_key,
            )
        gap = self.topology.runner_engine.task(prepared.task_id)
        self.assertEqual(gap.status, "prepared")
        self.assertIsNone(gap.run_authorization)
        self.assertNotIn(
            prepared.task_id,
            [
                state.task_id
                for state in self.topology.runner_engine.preflightable(MAC_CODEX)
            ],
        )

        replayed = self.topology.json(self.topology.client.send(retry_request))
        self.assertEqual(replayed["status"], "prepared")
        repaired = self.topology.runner_engine.task(prepared.task_id)
        self.assertEqual(repaired.packet, prepared.packet)
        self.assertEqual(repaired.run_authorization["authorized_by"], "owner")
        self.assertTrue(delegated_base_transfer_allowed(repaired))
        self.assertIn(
            prepared.task_id,
            [
                state.task_id
                for state in self.topology.runner_engine.preflightable(MAC_CODEX)
            ],
        )
        events = [
            item["event"]
            for item in self.topology.runner_engine.ledger.read_verified()
            if item["task_id"] == prepared.task_id
        ]
        self.assertEqual(events.count("task_retry_requested"), 1)
        self.assertEqual(events.count("task_run_authorized"), 1)

    def test_preauthorized_handoff_waits_for_the_exact_semantic_archive(self) -> None:
        request_id = f"req-{uuid.uuid4()}"
        task_id = f"task-{request_id.removeprefix('req-')}"
        checkpoint = Checkpoint(
            goal="Continue only after the semantic handoff is durable.",
            done="The owner approved execution after exact target preflight.",
            remaining="Restore the immutable archive and perform the bounded task.",
            next_step="Verify the checkpoint before touching the worktree.",
            repo=EXAMPLE_REPO,
            base_sha=BASE_SHA,
            head_sha=BASE_SHA,
            branch="main",
            source_thread_id="codex-preauth-blackbox",
        )
        archive = build_handoff_archive(
            task_id=task_id,
            checkpoint=checkpoint,
            bundle=Bundle(base_sha=BASE_SHA),
        )
        _request, submitted = self.topology.submit(
            prompt=checkpoint.prompt(),
            source_host=SOURCE_HOST,
            target_host=CODEX_MAC,
            target_agent="codex",
            source_agent="codex",
            mode="implement",
            memory_policy="clean",
            handoff_expected_sha256=archive.blob_sha256,
            run_when_preflight_passes=True,
            request_id=request_id,
            task_id=task_id,
        )
        self.assertEqual(submitted["status"], "prepared")
        self.assertIsNotNone(
            self.topology.runner_engine.task(task_id).run_authorization
        )
        target = self.topology.runner_engine.target_preflight(
            task_id, self.topology.target_preflight_executor(task_id)
        )
        self.assertEqual(target.status, "prepared")
        self.assertEqual(
            self.topology.runner_engine.task(task_id).status,
            "prepared",
            "preauthorization must not bypass the handoff digest gate",
        )

        current = self.topology.status(task_id)
        uploaded = self.topology.json(
            self.topology.client.call(
                "upload_handoff",
                {
                    "task_id": task_id,
                    "packet_sha256": current["packet_sha256"],
                    "expected_seq": current["last_seq"],
                    "expected_status": current["status"],
                    "blob_sha256": archive.blob_sha256,
                    "bundle_sha256": archive.bundle_sha256,
                    "tree_sha256": archive.tree_sha256,
                    "base_sha": BASE_SHA,
                    "checkpoint_sha256": archive.checkpoint_sha256,
                    "source_head_sha": BASE_SHA,
                    "source_branch": "main",
                    "repository": EXAMPLE_REPO,
                },
                body=archive.data,
                content_type="application/vnd.ai-link.handoff+json",
            )
        )
        self.assertEqual(
            uploaded["status"],
            "prepared",
            "the owner records the archive but may not impersonate the runner",
        )
        finalized = Scheduler(
            self.topology.runner_engine,
            FakeExecutor,
            lanes=[MAC_CODEX],
        ).tick()
        self.assertEqual(finalized.errors, [])
        runnable = self.topology.runner_engine.task(task_id)
        self.assertEqual(runnable.status, "queued")
        self.assertEqual(runnable.approval["channel"], "preauthorized")
        events = [
            item["event"]
            for item in self.topology.runner_engine.ledger.read_verified()
            if item["task_id"] == task_id
        ]
        self.assertLess(events.index("task_run_authorized"), events.index("target_preflight_recorded"))
        self.assertLess(events.index("target_preflight_recorded"), events.index("handoff_uploaded"))
        self.assertLess(events.index("handoff_uploaded"), events.index("task_preauthorized_queued"))

    def test_a_busy_lane_keeps_the_second_task_visible_and_runs_it_later(self) -> None:
        _first_request, first_submit = self.topology.submit(prompt="First long review.")
        first_id = first_submit["task_id"]
        self.topology.approve(first_id)
        first = self.topology.runner_engine.task(first_id)
        first_scheduler = Scheduler(
            self.topology.runner_engine,
            lambda: self.topology.executor(first, write_on_delivery=False),
            lanes=[COORDINATOR_CLAUDE],
        )
        first_report = first_scheduler.tick()
        self.assertEqual(first_report.outcomes[0].status, "running")

        _second_request, second_submit = self.topology.submit(prompt="Second queued review.")
        second_id = second_submit["task_id"]
        self.topology.approve(second_id)
        queue = self.topology.json(
            self.topology.client.call("queue", {"lane": COORDINATOR_CLAUDE})
        )
        self.assertEqual(queue[COORDINATOR_CLAUDE][0]["task_id"], second_id)
        self.assertEqual(queue[COORDINATOR_CLAUDE][0]["position"], 1)
        lanes = self.topology.json(self.topology.client.call("lanes"))
        lane = next(item for item in lanes if item["lane"] == COORDINATOR_CLAUDE)
        self.assertEqual((lane["in_flight"], lane["queued"]), (1, 1))

        self.topology.write_result(first, "First finished.")
        second = self.topology.runner_engine.task(second_id)

        def executor_factory() -> FakeExecutor:
            # The resumed first task only reads its already-written result. The
            # newly claimed second task gets its own result at prompt delivery.
            current = self.topology.runner_engine.task(first_id)
            return self.topology.executor(
                first if not current.is_terminal else second,
                write_on_delivery=current.is_terminal,
            )

        second_scheduler = Scheduler(
            self.topology.runner_engine,
            executor_factory,
            lanes=[COORDINATOR_CLAUDE],
        )
        second_report = second_scheduler.tick()
        self.assertEqual(second_report.errors, [])
        self.assertEqual(self.topology.status(first_id)["status"], "completed")
        self.assertEqual(self.topology.status(second_id)["status"], "completed")

    def test_alias_is_canonical_before_it_reaches_the_durable_packet(self) -> None:
        _request, submitted = self.topology.submit(repo=EXAMPLE_ALIAS)
        state = self.topology.status(submitted["task_id"])
        self.assertEqual(state["repo"], EXAMPLE_REPO)
        self.assertEqual(state["repo_identity"], REPO_IDENTITY)
        self.assertEqual(state["target"], f"claude@{COORDINATOR}")

    def test_scheduler_restart_reclaims_a_stale_lease_without_adopting_old_writes(self) -> None:
        moment = dt.datetime.now(dt.timezone.utc)
        first = self.topology.restarted_runner(
            clock=lambda: moment,
            executor_id="blackbox-before-restart",
        )
        # Target preflight is owned by this first incarnation as well.
        original = self.topology.runner_engine
        self.topology.runner_engine = first
        try:
            _request, submitted = self.topology.submit(prompt="Survive scheduler restart.")
            task_id = submitted["task_id"]
            self.topology.approve(task_id)
        finally:
            self.topology.runner_engine = original
        claimed = first.claim(COORDINATOR_CLAUDE, lease_seconds=30)
        self.assertIsNotNone(claimed)
        assert claimed is not None
        self.assertEqual(
            first.execute(claimed.task_id, self.topology.executor(claimed, write_on_delivery=False)).status,
            "running",
        )

        after_restart = self.topology.restarted_runner(
            clock=lambda: moment + dt.timedelta(hours=2),
            executor_id="blackbox-after-restart",
        )
        recovered = after_restart.reap()
        self.assertEqual(recovered, [task_id])
        self.assertEqual(after_restart.task(task_id).status, "queued")

        reclaimed = after_restart.claim(COORDINATOR_CLAUDE, lease_seconds=30)
        self.assertIsNotNone(reclaimed)
        assert reclaimed is not None
        self.assertEqual(reclaimed.status, "claimed", reclaimed.summary())
        self.assertEqual(reclaimed.lease["lease_owner"], "blackbox-after-restart")
        with self.assertRaisesRegex(Exception, "fenced to executor"):
            first.execute(task_id, self.topology.executor(claimed))

        self.topology.write_result(reclaimed, "Recovered after scheduler restart.")
        outcome = after_restart.execute(
            task_id, self.topology.executor(reclaimed, write_on_delivery=False)
        )
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(self.topology.status(task_id)["status"], "completed")

    def test_grok_quota_is_durable_and_moves_only_to_a_preapproved_fallback(self) -> None:
        if MAC_GROK not in LEGACY_ENDPOINTS:
            self.skipTest("requires a remote Grok endpoint on the macOS node")
        _request, submitted = self.topology.submit(
            prompt="Independently review the exact revision.",
            target_host=CODEX_MAC,
            target_agent="grok",
            source_agent="codex",
            fallback_lanes=[COORDINATOR_CLAUDE],
            provider_policy="fallback",
        )
        task_id = submitted["task_id"]
        self.topology.approve(
            task_id,
            self.topology.target_preflight_executor(task_id),
        )
        claimed = self.topology.runner_engine.claim(MAC_GROK, task_id=task_id)
        self.assertIsNotNone(claimed)
        assert claimed is not None
        quota = canonical_json(
            {
                "version": "0.2.118",
                "version_rc": 0,
                "models": "You have reached your credit limit",
                "models_rc": 1,
            }
        )
        outcome = self.topology.runner_engine.execute(
            task_id,
            FakeExecutor(
                responses={"grok-remote-health": CommandOutcome(0, quota)}
            ),
        )
        self.assertEqual(outcome.status, "queued")

        state = self.topology.status(task_id)
        self.assertEqual(state["status"], "queued")
        self.assertEqual(state["lane"], COORDINATOR_CLAUDE)
        self.assertEqual(state["attempt"], 0, "provider quota must refund the attempt")
        self.assertEqual(state["deferrals"][-1]["classification"], "quota")
        self.assertEqual(state["requested_provider"], "grok")
        self.assertEqual(state["actual_provider"], "claude")

        preflight = self.topology.runner_engine.target_preflight(
            task_id, self.topology.target_preflight_executor(task_id)
        )
        self.assertEqual(preflight.status, "queued")
        fallback = self.topology.runner_engine.claim(COORDINATOR_CLAUDE, task_id=task_id)
        self.assertIsNotNone(fallback)
        assert fallback is not None
        fallback_claims = claims_for_state(fallback, session_nonce="f" * 64)
        self.assertEqual(fallback_claims["principal"], f"claude@{COORDINATOR}")
        self.assertEqual(fallback_claims["provider"], "claude")
        self.assertEqual(fallback_claims["host"], COORDINATOR)
        executor = self.topology.executor(fallback)
        completed = self.topology.runner_engine.execute(task_id, executor)
        self.assertEqual(completed.status, "completed")
        finished = self.topology.runner_engine.task(task_id)
        history = sorted(
            finished.results.values(),
            key=lambda item: finished.result_seq[item["result_id"]],
        )
        self.assertEqual(
            [(item["result_id"], item["lane"]) for item in history],
            [
                (new_result_id(task_id, 1, 1), MAC_GROK),
                (new_result_id(task_id, 1, 2), COORDINATOR_CLAUDE),
            ],
            "the deferred diagnostic stays in global history before the coordinator result",
        )
        trusted = json.loads(
            (
                self.topology.runner_engine.results.run_dir(
                    task_id, history[-1]["result_id"]
                )
                / "artifacts"
                / "result.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(trusted["generation"], 1)
        started = next(
            call for call in executor.calls if call.purpose == "managed-claude-run"
        )
        self.assertEqual(
            Path(started.argv[3]).resolve(),
            self.topology.runner_engine.execution_workdir(fallback).resolve(),
            "a review fallback must use its isolated exact-base coordinator context",
        )
        self.assertNotEqual(Path(started.argv[3]).resolve(), self.topology.checkout.resolve())

    def test_handoff_upload_and_restore_are_exactly_once_across_lost_replies_and_polls(self) -> None:
        request_id = f"req-{uuid.uuid4()}"
        task_id = f"task-{request_id.removeprefix('req-')}"
        checkpoint = Checkpoint(
            goal="Continue the bounded implementation on the macOS node.",
            done="The contract and failing regression are written.",
            remaining="Implement the narrow fix and run the focused suite.",
            next_step="Read the regression first.",
            repo=EXAMPLE_REPO,
            base_sha=BASE_SHA,
            head_sha=BASE_SHA,
            branch="main",
            source_thread_id="codex-blackbox-thread",
        )
        bundle = Bundle(base_sha=BASE_SHA)
        archive = build_handoff_archive(
            task_id=task_id,
            checkpoint=checkpoint,
            bundle=bundle,
        )
        _request, submitted = self.topology.submit(
            prompt=checkpoint.prompt(),
            source_host=SOURCE_HOST,
            target_host=CODEX_MAC,
            target_agent="codex",
            source_agent="codex",
            mode="implement",
            memory_policy="clean",
            handoff_expected_sha256=archive.blob_sha256,
            request_id=request_id,
            task_id=task_id,
        )
        self.assertEqual(submitted["status"], "prepared")

        state = self.topology.status(task_id)
        upload_id = f"req-{uuid.uuid4()}"
        upload_args = {
            "task_id": task_id,
            "packet_sha256": state["packet_sha256"],
            "expected_seq": state["last_seq"],
            "expected_status": state["status"],
            "blob_sha256": archive.blob_sha256,
            "bundle_sha256": archive.bundle_sha256,
            "tree_sha256": archive.tree_sha256,
            "base_sha": BASE_SHA,
            "checkpoint_sha256": archive.checkpoint_sha256,
            "source_head_sha": BASE_SHA,
            "source_branch": "main",
            "repository": EXAMPLE_REPO,
        }
        dropping = DropFirstReply(self.topology.gateway_transport)
        upload_client = OwnerClient(
            key_path=self.topology.key_path,
            transport=dropping,
            outbox=OwnerOutbox(self.topology.root / "handoff-outbox"),
        )
        with self.assertRaises(UnavailableError):
            upload_client.call(
                "upload_handoff",
                upload_args,
                body=archive.data,
                content_type="application/vnd.ai-link.handoff+json",
                request_id=upload_id,
            )
        uploaded = self.topology.json(upload_client.retry(upload_id))
        self.assertEqual(uploaded["handoff"]["blob_sha256"], archive.blob_sha256)
        self.assertEqual(
            self.topology.gateway_transport.frames[-2],
            self.topology.gateway_transport.frames[-1],
            "lost upload reply must replay byte-for-byte, never create a second handoff",
        )
        handoff_events = [
            item
            for item in self.topology.runner_engine.ledger.read_verified()
            if item["task_id"] == task_id and item["event"] == "handoff_uploaded"
        ]
        self.assertEqual(len(handoff_events), 1)

        self.topology.approve(
            task_id,
            self.topology.target_preflight_executor(task_id),
        )
        claimed = self.topology.runner_engine.claim(MAC_CODEX, task_id=task_id)
        self.assertIsNotNone(claimed)
        assert claimed is not None

        restore_receipts: list[bytes] = []

        def first_handler(command):
            if command.purpose == "codex-restore":
                project, bound_task, attempt, payload_sha, archive_sha, bundle_sha, document_sha = command.argv[-7:]
                self.assertEqual(project, self.topology.mac_checkout.name)
                self.assertEqual(bound_task, task_id)
                self.assertEqual(command.stdin, bundle_bytes(bundle))
                receipt = canonical_json(
                    {
                        "task_id": task_id,
                        "attempt": int(attempt),
                        "payload_sha256": payload_sha,
                        "archive_sha256": archive_sha,
                        "bundle_sha256": bundle_sha,
                        "bundle_document_sha256": document_sha,
                    }
                )
                restore_receipts.append(receipt)
                return CommandOutcome(0, receipt)
            return None

        first_executor = FakeExecutor(
            responses={
                "codex-health": CommandOutcome(0, b'{"codex_rc":0,"busy":false}'),
                "codex-prepare": CommandOutcome(0, b"{}"),
                "codex-start": CommandOutcome(
                    0, canonical_json(codex_acceptance(self.topology.runner_engine, task_id))
                ),
                "codex-get": CommandOutcome(66, b"", b"not ready"),
                "codex-status": CommandOutcome(
                    0,
                    canonical_json(
                        {
                            "state": "running",
                            "acceptance": codex_acceptance(
                                self.topology.runner_engine, task_id
                            ),
                        }
                    ),
                ),
            },
            handler=first_handler,
        )
        self.assertEqual(
            self.topology.runner_engine.execute(task_id, first_executor).status,
            "running",
        )
        self.assertEqual(len(restore_receipts), 1)
        self.assertEqual(
            sorted(self.topology.runner_engine.task(task_id).handoff_restores),
            [1],
        )

        def completed_handler(command):
            if command.purpose != "codex-get":
                return None
            bound_task, attempt, payload_sha = terminal_identity(command)
            value = {
                "meta": {
                    "task_id": bound_task,
                    "attempt": int(attempt),
                    "payload_sha256": payload_sha,
                    "acceptance_token": "c" * 64,
                    "exit_code": 0,
                    "mode": "write",
                    "base": BASE_SHA,
                    "base_is_ancestor": True,
                    "worktree_dirty": False,
                    "commit": OTHER_SHA,
                    "branch_matches": True,
                    "commit_count": 1,
                    "single_non_merge_commit": True,
                    "exact_base_parent": True,
                    "scope_ok": True,
                    "scope_violations": [],
                    "changed_paths": ["README.md"],
                    "changed_path_count": 1,
                    "changed_paths_complete": True,
                    "committed_generated_paths": [],
                    "recovery_patch_complete": True,
                    "finalizer_preserved_patch": True,
                    "diff_sha256": hashlib.sha256(b"").hexdigest(),
                },
                "final": "Handoff finished once.",
                "stdout": "",
                "stderr": "",
                "patch": "",
            }
            return CommandOutcome(0, canonical_json(value))

        second_executor = FakeExecutor(handler=completed_handler)
        self.assertEqual(
            self.topology.runner_engine.execute(task_id, second_executor).status,
            "completed",
        )
        self.assertEqual(
            [call.purpose for call in second_executor.calls],
            ["codex-get"],
            "a poll of an accepted attempt must not prepare, restore, or start again",
        )
        restored_events = [
            item
            for item in self.topology.runner_engine.ledger.read_verified()
            if item["task_id"] == task_id and item["event"] == "handoff_restored"
        ]
        self.assertEqual(len(restored_events), 1)

    def test_remote_providers_reclaim_the_same_accepted_attempt_after_scheduler_crash(self) -> None:
        for agent, lane in (("codex", MAC_CODEX), ("grok", MAC_GROK)):
            with self.subTest(agent=agent):
                if agent == "grok" and lane not in LEGACY_ENDPOINTS:
                    self.skipTest("requires a remote Grok endpoint on the macOS node")
                _request, submitted = self.topology.submit(
                    prompt=f"Durable {agent} review across scheduler restart.",
                    target_host=CODEX_MAC,
                    target_agent=agent,
                    source_agent="owner",
                )
                task_id = submitted["task_id"]
                self.topology.approve(
                    task_id,
                    self.topology.target_preflight_executor(task_id),
                )
                claimed = self.topology.runner_engine.claim(
                    lane,
                    task_id=task_id,
                    # The first provider drive crosses the real local socket
                    # topology.  Give it honest wall-clock headroom; the
                    # restarted engine advances two hours below, so the test
                    # still deterministically exercises lease expiry rather
                    # than occasionally expiring during its own setup.
                    lease_seconds=30,
                )
                self.assertIsNotNone(claimed)
                assert claimed is not None

                common = {
                    ("codex-health" if agent == "codex" else "grok-remote-health"): (
                        CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
                        if agent == "codex"
                        else CommandOutcome(
                            0,
                            canonical_json(
                                {
                                    "version": "0.2.118",
                                    "version_rc": 0,
                                    "models": "grok-4",
                                    "models_rc": 0,
                                }
                            ),
                        )
                    ),
                    ("codex-start" if agent == "codex" else "grok-remote-start"): CommandOutcome(
                        0,
                        canonical_json(
                            codex_acceptance(self.topology.runner_engine, task_id)
                        )
                        if agent == "codex"
                        else b'{"state":"accepted"}',
                    ),
                    ("codex-get" if agent == "codex" else "grok-remote-get"): CommandOutcome(
                        66, b"", b"not ready"
                    ),
                    ("codex-status" if agent == "codex" else "grok-remote-status"): CommandOutcome(
                        0,
                        canonical_json(
                            {
                                "state": "running",
                                "acceptance": codex_acceptance(
                                    self.topology.runner_engine, task_id
                                ),
                            }
                        )
                        if agent == "codex"
                        else b'{"state":"running"}',
                    ),
                }
                before = FakeExecutor(responses=common)
                self.assertEqual(
                    self.topology.runner_engine.execute(task_id, before).status,
                    "running",
                )
                start_purpose = "codex-start" if agent == "codex" else "grok-remote-start"
                first_start = next(call for call in before.calls if call.purpose == start_purpose)
                identity_index = first_start.argv.index(task_id)
                first_identity = tuple(first_start.argv[identity_index : identity_index + 3])
                self.assertEqual(int(first_identity[1]), 1)

                restarted = self.topology.restarted_runner(
                    clock=lambda: dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2),
                    executor_id=f"blackbox-{agent}-after-crash",
                )
                self.assertIn(task_id, restarted.reap())
                reclaimed = restarted.claim(lane, task_id=task_id, lease_seconds=30)
                self.assertIsNotNone(reclaimed)
                assert reclaimed is not None
                self.assertEqual(reclaimed.attempt, 1)
                self.assertEqual(reclaimed.lease["lease_owner"], f"blackbox-{agent}-after-crash")
                with self.assertRaisesRegex(Exception, "fenced to executor"):
                    self.topology.runner_engine.execute(task_id, FakeExecutor())

                get_purpose = "codex-get" if agent == "codex" else "grok-remote-get"

                def completed(command, provider=agent, expected_task=task_id):
                    if command.purpose != get_purpose:
                        return None
                    bound_task, attempt, payload_sha = terminal_identity(command)
                    self.assertEqual(bound_task, expected_task)
                    meta = {
                        "task_id": bound_task,
                        "attempt": int(attempt),
                        "payload_sha256": payload_sha,
                        "acceptance_token": "a" * 64,
                        "exit_code": 0,
                    }
                    if provider == "codex":
                        value = {
                            "meta": meta,
                            "final": "Recovered Codex result.",
                            "stdout": "",
                            "stderr": "",
                        }
                    else:
                        value = {
                            "meta": meta,
                            "stdout": json.dumps(
                                {
                                    "text": "Recovered Grok result.",
                                    "stopReason": "stop",
                                    "sessionId": "grok-blackbox",
                                }
                            ),
                            "stderr": "",
                        }
                    return CommandOutcome(0, canonical_json(value))

                after = FakeExecutor(handler=completed)
                self.assertEqual(restarted.execute(task_id, after).status, "completed")
                self.assertEqual([call.purpose for call in after.calls], [get_purpose])
                fetched = next(call for call in after.calls if call.purpose == get_purpose)
                self.assertEqual(
                    terminal_identity(fetched),
                    first_identity,
                    "recovery must poll the already accepted provider identity",
                )

    def test_secret_shaped_result_reaches_real_cas_without_quarantine(self) -> None:
        _request, submitted = self.topology.submit(prompt="Return a safe review only.")
        task_id = submitted["task_id"]
        self.topology.approve(task_id)
        claimed = self.topology.runner_engine.claim(COORDINATOR_CLAUDE, task_id=task_id)
        self.assertIsNotNone(claimed)
        assert claimed is not None
        secret = "AKIA" + "IOSFODNN7EXAMPLE"

        def handler(command):
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "managed-claude-run":
                return CommandOutcome(
                    0, self.topology.write_result(
                        claimed, f"Accidentally returned {secret}"
                    )
                )
            return None

        executor = FakeExecutor(handler=handler)
        outcome = self.topology.runner_engine.execute(task_id, executor)
        self.assertEqual(outcome.status, "completed")
        state = self.topology.runner_engine.task(task_id)
        self.assertTrue(state.results)
        self.assertFalse(state.open_questions())

        quarantine_files = list(
            self.topology.runner_engine.results.task_dir(task_id).rglob("quarantine.json")
        )
        self.assertEqual(quarantine_files, [])
        self.assertTrue(
            [path for path in (self.topology.root / "cas").rglob("*") if path.is_file()],
        )
        get = self.topology.client.call("get", {"task_id": task_id})
        self.assertTrue(get.ok)

    def test_remote_cancel_survives_lost_owner_reply_and_scheduler_restart(self) -> None:
        """A cancel is durable before its exact provider acknowledges it.

        The two provider answers cover both useful races: a still-running job
        that is stopped now, and a job that finished remotely before the
        scheduler could fetch and publish its result.  Neither may commit a
        late result after the owner has fenced the lease.
        """

        for agent, lane, remote_state in (
            ("codex", MAC_CODEX, "cancelled"),
            ("grok", MAC_GROK, "already-done"),
        ):
            with self.subTest(agent=agent, remote_state=remote_state):
                if agent == "grok" and lane not in LEGACY_ENDPOINTS:
                    self.skipTest("requires a remote Grok endpoint on the macOS node")
                _request, submitted = self.topology.submit(
                    prompt=f"Long-running {agent} review which the owner will cancel.",
                    target_host=CODEX_MAC,
                    target_agent=agent,
                    source_agent="owner",
                )
                task_id = submitted["task_id"]
                self.topology.approve(
                    task_id,
                    self.topology.target_preflight_executor(task_id),
                )
                claimed = self.topology.runner_engine.claim(
                    lane, task_id=task_id, lease_seconds=30
                )
                self.assertIsNotNone(claimed)
                assert claimed is not None

                health = "codex-health" if agent == "codex" else "grok-remote-health"
                start = "codex-start" if agent == "codex" else "grok-remote-start"
                get = "codex-get" if agent == "codex" else "grok-remote-get"
                status = "codex-status" if agent == "codex" else "grok-remote-status"
                responses = {
                    health: (
                        CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
                        if agent == "codex"
                        else CommandOutcome(
                            0,
                            canonical_json(
                                {
                                    "version": "0.2.118",
                                    "version_rc": 0,
                                    "models": "grok-4",
                                    "models_rc": 0,
                                }
                            ),
                        )
                    ),
                    start: CommandOutcome(
                        0,
                        canonical_json(
                            codex_acceptance(self.topology.runner_engine, task_id)
                        )
                        if agent == "codex"
                        else b'{"state":"accepted"}',
                    ),
                    get: CommandOutcome(66, b"", b"not ready"),
                    status: CommandOutcome(
                        0,
                        canonical_json(
                            {
                                "state": "running",
                                "acceptance": codex_acceptance(
                                    self.topology.runner_engine, task_id
                                ),
                            }
                        )
                        if agent == "codex"
                        else b'{"state":"running"}',
                    ),
                }
                active_executor = FakeExecutor(responses=responses)
                self.assertEqual(
                    self.topology.runner_engine.execute(task_id, active_executor).status,
                    "running",
                )
                started = next(
                    command for command in active_executor.calls if command.purpose == start
                )
                identity_index = started.argv.index(task_id)
                provider_identity = tuple(started.argv[identity_index : identity_index + 3])

                # The owner connection dies after ownerd commits. Retrying the
                # exact signed frame must return the one durable cancellation.
                dropping = DropFirstReply(self.topology.gateway_transport)
                cancel_client = OwnerClient(
                    key_path=self.topology.key_path,
                    transport=dropping,
                    outbox=OwnerOutbox(
                        self.topology.root / f"cancel-{agent}-outbox"
                    ),
                )
                current = self.topology.status(task_id)
                cancel_request_id = f"req-{uuid.uuid4()}"
                with self.assertRaises(UnavailableError):
                    cancel_client.call(
                        "cancel",
                        {
                            "task_id": task_id,
                            "packet_sha256": current["packet_sha256"],
                            "reason": "owner changed direction",
                            "expected_seq": current["last_seq"],
                            "expected_status": current["status"],
                        },
                        request_id=cancel_request_id,
                    )
                cancelled_request = self.topology.json(
                    cancel_client.retry(cancel_request_id)
                )
                self.assertEqual(cancelled_request["status"], "cancelling")
                self.assertEqual(
                    self.topology.gateway_transport.frames[-2],
                    self.topology.gateway_transport.frames[-1],
                )

                # The old executor is fenced immediately, even when it now has
                # a perfectly formed late provider result to offer.
                def late_result(command):
                    if command.purpose != get:
                        return None
                    bound_task, attempt, payload_sha = terminal_identity(command)
                    meta = {
                        "task_id": bound_task,
                        "attempt": int(attempt),
                        "payload_sha256": payload_sha,
                        "acceptance_token": "d" * 64,
                        "exit_code": 0,
                    }
                    if agent == "codex":
                        payload = {
                            "meta": meta,
                            "final": "This result arrived too late.",
                            "stdout": "",
                            "stderr": "",
                        }
                    else:
                        payload = {
                            "meta": meta,
                            "stdout": json.dumps(
                                {
                                    "text": "This Grok result arrived too late.",
                                    "stopReason": "stop",
                                    "sessionId": "grok-cancel-race",
                                }
                            ),
                            "stderr": "",
                        }
                    return CommandOutcome(0, canonical_json(payload))

                with self.assertRaises(Exception):
                    self.topology.runner_engine.execute(
                        task_id, FakeExecutor(handler=late_result)
                    )
                self.assertEqual(
                    self.topology.runner_engine.task(task_id).results,
                    {},
                    "a fenced provider completion must never publish a result",
                )

                # A replacement scheduler reconciles the exact accepted
                # provider identity before considering any other lane work.
                restarted = self.topology.restarted_runner(
                    clock=lambda: dt.datetime.now(dt.timezone.utc),
                    executor_id=f"blackbox-{agent}-cancel-restart",
                )
                cancel_purpose = (
                    "codex-cancel" if agent == "codex" else "grok-remote-cancel"
                )
                cancellation_executor = FakeExecutor(
                    responses={
                        cancel_purpose: CommandOutcome(
                            0, canonical_json({"state": remote_state})
                        )
                    }
                )
                scheduler = Scheduler(
                    restarted,
                    lambda: cancellation_executor,
                    lanes=[lane],
                )
                report = scheduler.tick()
                self.assertEqual(report.errors, [])
                self.assertEqual(restarted.task(task_id).status, "cancelled")
                cancel_command = next(
                    command
                    for command in cancellation_executor.calls
                    if command.purpose == cancel_purpose
                )
                self.assertEqual(tuple(cancel_command.argv[-3:]), provider_identity)
                scheduler.tick()
                self.assertEqual(
                    [
                        command.purpose
                        for command in cancellation_executor.calls
                        if command.purpose == cancel_purpose
                    ],
                    [cancel_purpose],
                    "a reconciled cancellation must not hit the provider twice",
                )
                events = [
                    event["event"]
                    for event in restarted.ledger.read_verified()
                    if event["task_id"] == task_id
                    and event["event"].startswith("task_cancel")
                ]
                self.assertEqual(
                    events, ["task_cancel_requested", "task_cancel_reconciled"]
                )
                result = self.topology.client.call("get", {"task_id": task_id})
                self.assertFalse(result.ok)
                self.assertIn("no persisted result", result.error)

    def test_coordinator_managed_cancel_uses_the_exact_bound_process_session(self) -> None:
        _request, submitted = self.topology.submit(
            prompt="Keep working until the owner cancels this coordinator task."
        )
        task_id = submitted["task_id"]
        self.topology.approve(task_id)
        claimed = self.topology.runner_engine.claim(
            COORDINATOR_CLAUDE, task_id=task_id, lease_seconds=30
        )
        self.assertIsNotNone(claimed)
        assert claimed is not None
        active_executor = self.topology.executor(claimed, write_on_delivery=False)
        original_handler = active_executor.handler

        def bound_start(command):
            if command.purpose == "managed-claude-run":
                state = self.topology.runner_engine.task(task_id)
                exact = {
                    "attempt": state.attempt,
                    "result_generation": len(state.results) + 1,
                    "session_id": managed_session_id(state),
                    "state": "running",
                    "task_id": task_id,
                }
                return CommandOutcome(
                    0, canonical_json({**exact, "receipt_id": hash_object(exact)})
                )
            assert original_handler is not None
            return original_handler(command)

        active_executor.handler = bound_start
        active_executor.name = "live"
        self.assertEqual(
            self.topology.runner_engine.execute(task_id, active_executor).status,
            "running",
        )
        running = self.topology.runner_engine.task(task_id)
        assert running.session is not None
        session_id = str(running.session["session_id"])
        self.assertTrue(session_id.startswith("s-claude-managed-"))
        boundary = transport_for(LEGACY_ENDPOINTS[COORDINATOR_CLAUDE])
        boundary_program = Path(boundary.wrapper).name

        current = self.topology.status(task_id)
        requested = self.topology.json(
            self.topology.client.call(
                "cancel",
                {
                    "task_id": task_id,
                    "packet_sha256": current["packet_sha256"],
                    "reason": "the owner is done with this task",
                    "expected_seq": current["last_seq"],
                    "expected_status": current["status"],
                },
            )
        )
        self.assertEqual(requested["status"], "cancelling")

        def cancellation_handler(command):
            if command.purpose != "cancel-task":
                return None
            self.assertEqual(command.argv[:2], (boundary_program, "cancel-task"))
            self.assertEqual(len(command.argv), 5)
            self.assertEqual(tuple(command.argv[-2:]), (task_id, session_id))
            return CommandOutcome(0, canonical_json({"state": "stopped"}))

        executor = FakeExecutor(handler=cancellation_handler)
        restarted = self.topology.restarted_runner(
            clock=lambda: dt.datetime.now(dt.timezone.utc),
            executor_id=RESTARTED_EXECUTOR,
        )
        report = Scheduler(
            restarted, lambda: executor, lanes=[COORDINATOR_CLAUDE]
        ).tick()
        self.assertEqual(report.errors, [])
        self.assertEqual(restarted.task(task_id).status, "cancelled")
        self.assertEqual(
            [command.purpose for command in executor.calls],
            ["cancel-task", "terminal-cleanup"],
        )

    def test_managed_claude_is_isolated_from_interactive_session_inventory(self) -> None:
        """Interactive session inventory cannot redirect the dedicated managed boundary."""

        for label, probe in (
            (
                "full",
                canonical_json(
                    [{"id": f"s-interactive-{index}"} for index in range(8)]
                ),
            ),
            ("malformed", b"not-json"),
        ):
            with self.subTest(probe=label):
                _request, submitted = self.topology.submit(
                    prompt=f"Coordinator capacity black-box {label}."
                )
                task_id = submitted["task_id"]
                self.topology.approve(task_id)
                claimed = self.topology.runner_engine.claim(
                    COORDINATOR_CLAUDE, task_id=task_id, lease_seconds=30
                )
                self.assertIsNotNone(claimed)
                assert claimed is not None
                executor = self.topology.executor(claimed, write_on_delivery=False)
                executor.responses["probe-sessions"] = CommandOutcome(0, probe)
                outcome = self.topology.runner_engine.execute(task_id, executor)
                self.assertEqual(outcome.status, "running")
                self.assertNotIn(
                    "start-session", [command.purpose for command in executor.calls]
                )
                self.assertNotIn(
                    "probe-sessions", [command.purpose for command in executor.calls]
                )
                self.assertIn(
                    "managed Claude process", outcome.detail
                )

        _request, submitted = self.topology.submit(
            prompt="Coordinator capacity black-box one slot available."
        )
        task_id = submitted["task_id"]
        self.topology.approve(task_id)
        claimed = self.topology.runner_engine.claim(
            COORDINATOR_CLAUDE, task_id=task_id, lease_seconds=30
        )
        self.assertIsNotNone(claimed)
        assert claimed is not None
        executor = self.topology.executor(claimed, write_on_delivery=False)
        executor.responses["probe-sessions"] = CommandOutcome(
            0,
            canonical_json(
                [{"id": f"s-interactive-{index}"} for index in range(7)]
            ),
        )
        outcome = self.topology.runner_engine.execute(task_id, executor)
        self.assertEqual(outcome.status, "running")
        purposes = [command.purpose for command in executor.calls]
        self.assertNotIn("start-session", purposes)
        self.assertNotIn("probe-sessions", purposes)
        self.assertIn("managed-claude-run", purposes)

    def test_split_uid_coordinator_memory_exports_only_curated_bytes_and_binds_add_dir(self) -> None:
        marker = "CANARY-boundary-memory-4f21"
        credential_marker = "SHOULD-NEVER-CROSS-CREDENTIAL"
        session_marker = "SHOULD-NEVER-CROSS-SESSION"
        encoded = ClaudeProjectMemory.encode(self.topology.checkout)
        agent_home = self.topology.root / "agent-home"
        profile = json.loads(SESSION.with_name("session.example.json").read_text(encoding="utf-8"))
        profile.update(
            host=COORDINATOR,
            claude_home=str(agent_home),
            grok_home=str(self.topology.root / "grok-home"),
            review_home=str(self.topology.root / "review-home"),
            session_cli=str(self.topology.root / "provider-session"),
            preflight_adapter="session-preflight-v1",
        )
        (self.topology.root / "session.json").write_text(json.dumps(profile), encoding="utf-8")
        memory = agent_home / ".claude" / "projects" / encoded / "memory"
        memory.mkdir(parents=True)
        (memory / "MEMORY.md").write_text("- [Current](current.md)\n", encoding="utf-8")
        (memory / "current.md").write_text(marker + "\n", encoding="utf-8")
        (memory / "unreferenced.md").write_text("NOT-CURATED\n", encoding="utf-8")
        project_state = memory.parent
        (agent_home / ".claude" / ".credentials.json").write_text(
            credential_marker,
            encoding="utf-8",
        )
        (project_state / f"{uuid.uuid4()}.jsonl").write_text(
            session_marker,
            encoding="utf-8",
        )

        request_id = f"req-{uuid.uuid4()}"
        expected_task_id = f"task-{request_id.removeprefix('req-')}"
        _request, submitted = self.topology.submit(
            prompt="Implement the bounded change using target-native project memory.",
            target_host=COORDINATOR,
            target_agent="claude",
            source_agent="codex",
            mode="implement",
            memory_policy="project_readonly",
            request_id=request_id,
            task_id=expected_task_id,
        )
        task_id = submitted["task_id"]
        self.assertEqual(task_id, expected_task_id)
        self.topology.approve(task_id)
        claimed = self.topology.runner_engine.claim(COORDINATOR_CLAUDE, task_id=task_id)
        self.assertIsNotNone(claimed)
        assert claimed is not None
        require_owner_setgid(self, self.topology.runner_engine.store.snapshots)

        boundary_outputs: list[bytes] = []

        def handler(command):
            if command.purpose == "capture-memory":
                loader = textwrap.dedent("""\
                    import importlib.machinery
                    import importlib.util
                    import sys
                    from pathlib import Path

                    loader = importlib.machinery.SourceFileLoader("memory_boundary_blackbox", sys.argv[1])
                    spec = importlib.util.spec_from_loader(loader.name, loader)
                    module = importlib.util.module_from_spec(spec)
                    module.PRIVATE_PROFILE_DIR = Path(sys.argv[2])
                    loader.exec_module(module)
                    module.ALLOWED_ROOTS = (sys.argv[2],)
                    module.authorize_capability = lambda *args, **kwargs: ({}, {"ok": True, "action": "allow"})

                    def capture(operands):
                        archive = module._agent_memory_capture(Path(operands[0]), operands[1])
                        sys.stdout.buffer.write(archive)
                        return 0

                    module._agent_memory_child = capture
                    raise SystemExit(module.main())
                    """)
                environment = os.environ.copy()
                environment["HOME"] = str(agent_home)
                environment["PYTHONPATH"] = str(PACKAGE_ROOT)
                from fleet_marshal.kz_capability import capability_request, encode_request
                authority = self.topology.runner_engine.task(task_id)
                operands = [str(self.topology.checkout), task_id]
                capability = encode_request(
                    capability_request(
                        state=authority,
                        registry=self.topology.runner_engine.registry,
                        verb="memory-snapshot",
                        operands=operands,
                        payload=b"",
                    )
                )
                process = subprocess.run(
                    [
                        sys.executable, "-c", loader, str(SESSION), str(self.topology.root),
                    ],
                    input=(
                        f"memory-snapshot {capability} {self.topology.checkout} {task_id}\n"
                    ).encode("ascii"),
                    capture_output=True,
                    check=False,
                    timeout=15,
                    env=environment,
                )
                boundary_outputs.append(process.stdout)
                return CommandOutcome(process.returncode, process.stdout, process.stderr)
            if command.purpose == "deliver-prompt":
                # The canary is deliberately not in the prompt: Claude reads it
                # only through the bound --add-dir snapshot.
                self.assertNotIn(marker, command.stdin.decode("utf-8"))
                self.topology.write_result(claimed, commit=OTHER_SHA)
                return CommandOutcome(0, b"")
            if command.purpose == "read-result":
                return CommandOutcome(
                    0,
                    (self.topology.checkout / ".ai-link" / "result.json").read_bytes(),
                )
            return None

        executor = FakeExecutor(
            responses={
                "prepare-worktree": CommandOutcome(0, b"{}"),
                "probe-sessions": CommandOutcome(0, b"[]"),
                "start-session": CommandOutcome(
                    0, b'{"id":"s-20260812-231500-memory","title":"ai-link"}'
                ),
                "inspect-session": CommandOutcome(0, b'{"active":false}'),
            },
            handler=handler,
        )
        outcome = self.topology.runner_engine.execute(task_id, executor)
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(len(boundary_outputs), 1)
        wire = boundary_outputs[0].decode("utf-8")
        archive_value = json.loads(wire)
        import base64

        exported = {
            item["path"]: base64.b64decode(item["data"]).decode("utf-8")
            for item in archive_value["files"]
        }
        self.assertEqual(exported["current.md"].strip(), marker)
        self.assertEqual(set(exported), {"MEMORY.md", "current.md"})
        exported_text = json.dumps(exported)
        for forbidden in (credential_marker, session_marker, "NOT-CURATED", ".jsonl"):
            self.assertNotIn(forbidden, exported_text)

        start = next(call for call in executor.calls if call.purpose == "start-session")
        snapshot = Path(start.argv[-1])
        self.assertEqual(start.argv[-2], task_id)
        self.assertEqual((snapshot / "current.md").read_text().strip(), marker)
        self.assertEqual(
            {path.name for path in snapshot.rglob("*") if path.is_file()},
            {"MEMORY.md", "current.md"},
        )
        self.assertEqual((snapshot / "current.md").stat().st_mode & 0o777, 0o440)
        ledger_text = json.dumps(
            [
                item
                for item in self.topology.runner_engine.ledger.read_verified()
                if item["task_id"] == task_id
            ]
        )
        for forbidden in (marker, credential_marker, session_marker, "current.md"):
            self.assertNotIn(forbidden, ledger_text)


if __name__ == "__main__":
    unittest.main()
