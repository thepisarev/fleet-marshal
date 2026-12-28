"""Owner-workstation CLI routing with a local fixture authority."""

from __future__ import annotations

import argparse
import io
import hashlib
import importlib.machinery
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch

from fleet_marshal import cli
from fleet_marshal.blobstore import RequestReceiptStore
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, PROFILE
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.errors import ConflictError, ControlTransportError, UsageError
from fleet_marshal.kz_capability import delegated_implement_shape
from fleet_marshal.lanes import lane_for
from fleet_marshal.owner_backend import OwnerBackend, parse_backend_request
from fleet_marshal.owner_client import OwnerClient, OwnerOutbox, TransportResult
from fleet_marshal.owner_protocol import (
    MUTATIONS,
    READS,
    build_response,
    decode_request,
    encode_response,
)
from fleet_marshal.state import TaskState
from fleet_marshal.util import canonical_json

from .harness import GitRepoCase


ALINK = (
    importlib.machinery.SourceFileLoader(
        "fleet_marshal_short_owner_ux",
        str(Path(__file__).resolve().parents[1] / "bin" / "alink"),
    ).load_module()
)

OWNER_E2E_KEY = b"owner-e2e-key-with-at-least-32-bytes"
DISPATCHER_PROFILES = {
    profile["name"] for profile in PROFILE.node_profiles
    if profile["agent"] == "worker" and profile["platform"] == "any"
}
WORKER_DISPATCH = next(
    (lane for lane in PROFILE.lanes if lane["profile"] in DISPATCHER_PROFILES), None,
)
LOCAL_GROK = next(
    (lane for lane in PROFILE.lanes if (lane["agent"], lane["host"]) == ("grok", "local")), None,
)


class BackendLoopbackTransport:
    """The authenticated wire and real backend with only SSH removed."""

    def __init__(self, backend: OwnerBackend) -> None:
        self.backend = backend
        self.frames: list[bytes] = []

    def send(self, frame: bytes) -> TransportResult:
        self.frames.append(frame)
        request = decode_request(frame, OWNER_E2E_KEY)
        body_storage = "inline" if request.body else "none"
        backend_header = {
            "schema_version": 1,
            "request_id": request.request_id,
            "request_sha256": request.fingerprint(OWNER_E2E_KEY),
            "operation": request.operation,
            "recovery_only": False,
            "recovery_probe": False,
            "args": request.args,
            "body_storage": body_storage,
            "body": request.body_spec.to_json(),
            "wire_bytes": len(request.body),
        }
        backend_request = parse_backend_request(
            canonical_json(backend_header),
            request.body,
        )
        raw = self.backend.handle(backend_request)
        raw_header, body = raw.split(b"\n", 1)
        header = json.loads(raw_header)
        response = build_response(
            request.request_id,
            ok=header["ok"],
            code=header["code"],
            error=header["error"],
            body=body,
            content_type=header["body"]["content_type"],
        )
        return TransportResult(
            header["code"],
            encode_response(response, OWNER_E2E_KEY),
            b"",
        )


class OwnerFollowTests(unittest.TestCase):
    task_id = "task-11111111-1111-4111-8111-111111111111"

    def state(self, status, seq):
        return {"task_id": self.task_id, "status": status, "last_seq": seq,
                "lane": MAC_CODEX, "mode": "implement", "repo": "demo"}

    def watch(self, status, seq):
        return {"task": self.state(status, seq), "next_seq": seq, "events": []}

    def run_follow(self, replies, *, as_json=False):
        requests = []
        pending = iter(replies)

        def send(frame):
            request = decode_request(frame, OWNER_E2E_KEY)
            requests.append((request.operation, request.args))
            reply = next(pending)
            if isinstance(reply, Exception):
                raise reply
            if isinstance(reply, TransportResult):
                return reply
            if "error" in reply:
                response = build_response(request.request_id, ok=False,
                                          code=reply["code"], error=reply["error"])
            else:
                response = build_response(request.request_id, ok=True,
                                          body=canonical_json(reply))
            return TransportResult(0, encode_response(response, OWNER_E2E_KEY), b"")

        output, errors = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "owner.key"
            key.write_bytes(OWNER_E2E_KEY + b"\n")
            key.chmod(0o400)
            owner = OwnerClient(key_path=key, transport=SimpleNamespace(send=send),
                                outbox=OwnerOutbox(root / "outbox"))
            argv = ["follow", self.task_id] + (["--json"] if as_json else [])
            with (patch.object(cli, "build_owner_client", return_value=owner),
                  patch.object(cli.time, "sleep") as sleep,
                  redirect_stdout(output), redirect_stderr(errors)):
                code = cli.run_cli(argv)
            self.assertEqual(list(owner.outbox.pending.iterdir()), [])
        return code, output.getvalue(), errors.getvalue(), requests, sleep.call_args_list

    def test_follow_reconnects_from_last_cursor_without_duplicate_output(self):
        code, output, errors, requests, sleeps = self.run_follow([
            self.watch("running", 7),
            TransportResult(255, b"", b"connection closed"),
            self.state("running", 12),
            self.watch("running", 12),
            self.watch("completed", 13),
        ])
        self.assertEqual(code, 0)
        self.assertEqual([op for op, _ in requests],
                         ["watch", "watch", "status", "watch", "watch"])
        self.assertEqual([args["since_seq"] for op, args in requests if op == "watch"],
                         [0, 7, 7, 12])
        self.assertEqual(output.count("running"), 1)
        self.assertEqual(output.count("completed"), 1)
        self.assertEqual(sleeps, [call(2)])
        self.assertIn("reconnecting", errors)

    def test_follow_retries_failed_status_and_keeps_json_output_clean(self):
        code, output, _, requests, sleeps = self.run_follow([
            TransportResult(255, b"", b""),
            ControlTransportError("owner SSH connection timed out"),
            self.state("completed", 9),
            self.watch("completed", 9),
        ], as_json=True)
        self.assertEqual(code, 0)
        self.assertEqual([op for op, _ in requests], ["watch", "status", "status", "watch"])
        self.assertEqual(requests[-1][1]["since_seq"], 0)
        self.assertEqual(json.loads(output)["status"], "completed")
        self.assertEqual(sleeps, [call(2), call(4)])

    def test_follow_does_not_retry_signed_semantic_refusals(self):
        for error, code in (("task not found", 65), ("permission denied", 77),
                            ("backend unavailable", 69)):
            with self.subTest(error=error):
                result, _, errors, requests, sleeps = self.run_follow([
                    {"error": error, "code": code},
                ])
                self.assertEqual(result, 65)  # Existing owner RPC refusal exit.
                self.assertIn(error, errors)
                self.assertEqual(len(requests), 1)
                self.assertEqual(sleeps, [])

    def test_follow_does_not_retry_semantic_refusal_during_reconnect(self):
        result, _, errors, requests, sleeps = self.run_follow([
            TransportResult(255, b"", b""),
            {"error": "task not found", "code": 65},
        ])
        self.assertEqual(result, 65)
        self.assertIn("task not found", errors)
        self.assertEqual([op for op, _ in requests], ["watch", "status"])
        self.assertEqual(sleeps, [call(2)])

    def test_follow_does_not_retry_invalid_signed_response_even_on_exit_255(self):
        response = build_response("req-11111111-1111-4111-8111-111111111111",
                                  ok=True, body=b"{}")
        result, _, _, requests, sleeps = self.run_follow([
            TransportResult(255, encode_response(response, b"wrong-test-key-at-least-32-bytes"), b""),
        ])
        self.assertEqual(result, 77)
        self.assertEqual(len(requests), 1)
        self.assertEqual(sleeps, [])

    def test_follow_exhaustion_preserves_transport_exit_code(self):
        result, _, errors, requests, sleeps = self.run_follow([
            TransportResult(255, b"", b"connection closed") for _ in range(6)
        ])
        self.assertEqual(result, 69)
        self.assertIn("could not reconnect after 5 attempts", errors)
        self.assertIn("the task keeps running", errors)
        self.assertEqual([op for op, _ in requests], ["watch"] + ["status"] * 5)
        self.assertEqual(sleeps, [call(delay) for delay in (2, 4, 8, 16, 30)])

    def test_follow_retry_budget_is_bounded_across_recovered_connections(self):
        replies = [self.watch("running", 1)]
        for seq in range(2, 7):
            replies.extend([TransportResult(255, b"", b""),
                            self.state("running", seq), self.watch("running", seq)])
        replies.append(TransportResult(255, b"", b""))
        result, output, _, requests, sleeps = self.run_follow(replies)
        self.assertEqual(result, 69)
        self.assertEqual(output.count("running"), 1)
        self.assertEqual(sum(op == "status" for op, _ in requests), 5)
        self.assertEqual(sleeps, [call(delay) for delay in (2, 4, 8, 16, 30)])


class FakeOwnerClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.reads: list[tuple[str, dict]] = []

    def _response(self, operation, args=None):
        from fleet_marshal.owner_protocol import build_response

        if operation == "ping":
            payload: object = {"pong": True, "authority": "owner-service"}
        elif operation == "lanes":
            payload = [{"lane": COORDINATOR_CLAUDE, "queued": 0, "in_flight": 0}]
        elif operation == "list":
            payload = []
        elif operation == "artifacts":
            payload = [{"path": "report.txt", "bytes": len(b"artifact-bytes"),
                        "sha256": hashlib.sha256(b"artifact-bytes").hexdigest()}]
        else:
            payload = {
                "task_id": "task-11111111-1111-4111-8111-111111111111",
                "packet_sha256": "a" * 64,
                "last_seq": 7,
                "status": "awaiting_approval" if operation == "status" else "queued",
                "lane": COORDINATOR_CLAUDE,
                "mode": "review",
                "repo": "demo",
            }
        body = (
            b"artifact-bytes"
            if operation == "artifact"
            else json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        )
        return build_response(
            "req-11111111-1111-4111-8111-111111111111",
            ok=True,
            body=body,
        )

    def call(self, operation, args=None, **_kwargs):
        self.calls.append((operation, dict(args or {})))
        return self._response(operation, args)

    def read(self, operation, args=None, **_kwargs):
        self.reads.append((operation, dict(args or {})))
        return self._response(operation, args)


class OwnerCliTests(unittest.TestCase):
    def test_rescue_uses_existing_authority_and_never_starts_model(self):
        for agent in (True, False):
            for artifact in ("result.patch", "preserved-work.patch", "rejected-result.patch"):
                result = {"result_id": "r-existing", "artifacts": [{"path": artifact}]}
                response = result
                with self.subTest(agent=agent, artifact=artifact), \
                     patch.object(ALINK, "agent_context", return_value=agent), \
                     patch.object(ALINK, "capture", side_effect=(
                         [json.dumps({"task": {"status": "failed"}}), json.dumps(response)] if agent else [json.dumps(response)]
                     )) as read, \
                     patch.object(ALINK, "run_cli", return_value=0) as download:
                    self.assertEqual(ALINK.main(["rescue", "task-id", "--output", "saved.patch"]), 0)
                    self.assertEqual(read.call_args.args[0], ["agent-artifacts" if agent else "get", "task-id", "--json"])
                    download.assert_called_once_with([
                        "artifact", "task-id", "r-existing", artifact, "--output", "saved.patch",
                    ])

    def test_rescue_without_patch_does_not_retry_or_download(self):
        with patch.object(ALINK, "agent_context", return_value=True), \
             patch.object(ALINK, "capture", side_effect=[json.dumps({"task": {"status": "failed"}}), json.dumps({"result": {"artifacts": []}})]), \
             patch.object(ALINK, "run_cli") as download:
            with self.assertRaises(SystemExit):
                ALINK.rescue("task-id", "saved.patch")
            download.assert_not_called()

    def test_rescue_queues_only_transfer_and_returns_without_downloading(self):
        with patch.object(ALINK, "agent_context", return_value=True), \
             patch.object(ALINK, "capture", return_value=json.dumps({"task": {"status": "REMOTE_TERMINAL_TRANSFER_PENDING"}})) as read, \
             patch.object(ALINK, "run_cli") as download:
            self.assertEqual(ALINK.rescue("task-id", "saved.patch"), 75)
            read.assert_called_once_with(["agent-rescue", "task-id", "--json"])
            download.assert_not_called()

    def test_cancel_routes_agent_to_existing_family_authority(self):
        args = cli.build_parser().parse_args(["cancel", "task", "--reason", "withdraw"])
        with patch.object(cli, "build_owner_client", return_value=None), \
             patch.object(cli, "load_config", return_value=SimpleNamespace(agent={})), \
             patch.object(cli, "_agent_capability", return_value=None), \
             patch.object(cli, "_agent_client") as client, \
             patch.object(cli, "build_engine") as engine:
            client.return_value.call.return_value = {"task": {"task_id": "task", "status": "cancelling"}}
            self.assertEqual(cli.command_cancel(args), 0)
            client.return_value.call.assert_called_once_with(
                "family_cancel", {"task_id": "task", "reason": "withdraw"}, capability=None)
            engine.assert_not_called()

    def test_owner_cancel_failure_never_falls_back_to_agent(self):
        args = cli.build_parser().parse_args(["cancel", "task"])
        with patch.object(cli, "build_owner_client", return_value=object()), \
             patch.object(cli, "_owner_state", side_effect=UsageError("refused")), \
             patch.object(cli, "command_agent_cancel") as family:
            with self.assertRaises(UsageError):
                cli.command_cancel(args)
            family.assert_not_called()

    def test_agent_cancel_refusal_never_falls_back_to_local_engine(self):
        args = cli.build_parser().parse_args(["cancel", "task"])
        with patch.object(cli, "build_owner_client", return_value=None), \
             patch.object(cli, "load_config", return_value=SimpleNamespace(agent={})), \
             patch.object(cli, "command_agent_cancel", side_effect=UsageError("refused")), \
             patch.object(cli, "build_engine") as engine:
            with self.assertRaises(UsageError):
                cli.command_cancel(args)
            engine.assert_not_called()

    def test_owner_spelling_downloads_agent_artifact_with_parsed_arguments(self):
        import base64
        data = b"preserved patch\n"
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "result.patch"
            args = cli.build_parser().parse_args([
                "artifact", "task", "result", "rejected-result.patch", "--output", str(target)
            ])
            response = {"body": base64.b64encode(data).decode(), "bytes": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "task_id": "task", "result_id": "result",
                        "path": "rejected-result.patch"}
            manifest = {"result_id": "result", "artifacts": [{
                "path": response["path"], "bytes": len(data), "sha256": response["sha256"]}]}
            with patch.object(cli, "build_owner_client", return_value=None), \
                 patch.object(cli, "_agent_family_call", return_value=manifest) as family, \
                 patch.object(cli, "_agent_client") as client, \
                 patch.object(cli, "_agent_capability", return_value="fixture-capability"):
                client.return_value.call.return_value = response
                self.assertEqual(cli.command_artifact(args), 0)
                family.assert_called_once_with(args, "family_artifacts")
                client.return_value.call.assert_called_once_with(
                    "family_artifact", {"task_id": "task", "result_id": "result",
                                        "path": "rejected-result.patch"},
                    capability="fixture-capability")
                self.assertEqual(target.read_bytes(), data)

    def test_artifact_commands_use_existing_family_authority_for_agents(self):
        args = SimpleNamespace(task_id="task", result_id="result", path="rejected-result.patch", output="unused")
        for command, handler in ((cli.command_artifact, "command_agent_artifact"),
                                 (cli.command_artifacts, "command_agent_artifacts")):
            with patch.object(cli, "build_owner_client", return_value=None), \
                 patch.object(cli, handler, return_value=0) as family:
                self.assertEqual(command(args), 0)
                family.assert_called_once_with(args)

    def _delegated_submit_args(self):
        return cli.build_parser().parse_args(
            [
                "submit",
                "--mode",
                "implement",
                "--repo",
                "demo",
                "--source-host",
                COORDINATOR,
                "--target-host",
                CODEX_MAC,
                "--target-agent",
                "codex",
                "--lane",
                MAC_CODEX,
                "--base-sha",
                "b" * 40,
                "--prompt",
                "Implement the bounded change.",
                "--actor",
                "claude",
                "--memory",
                "clean",
                "--provider-policy",
                "ask",
                "--max-attempts",
                "2",
                "--json",
                "--request-id",
                "req-11111111-1111-4111-8111-111111111111",
            ]
        )

    def _delegated_source_report(self):
        return {
            "ok": True,
            "host": COORDINATOR,
            "checked_at": "2026-08-18T12:00:00Z",
            "checks": [{"name": "source", "ok": True, "detail": ""}],
            "facts": {
                "repo": "demo",
                "repo_path": "/srv/demo",
                "base_sha": "b" * 40,
                "canonical_remote": "github.com/example-org/demo",
                "registered_identity": "github.com/example-org/demo",
                "base_sha_present": True,
                "worktree_dirty": False,
                "mode": "implement",
                "branch": "ai-link/11111111-1111-4111-8111-111111111111/attempt-1",
                "handoff_expected_sha256": None,
            },
        }

    def test_owner_submit_auto_delegates_the_exact_domestic_shape(self) -> None:
        from fleet_marshal.owner_protocol import build_response

        class SendClient:
            request = None

            def send(self, request):
                self.request = request
                return build_response(
                    request.request_id,
                    ok=True,
                    body=json.dumps(
                        {
                            "task_id": "task-11111111-1111-4111-8111-111111111111",
                            "status": "prepared",
                            "phase": "preflighting",
                            "lane": MAC_CODEX,
                            "packet_sha256": "a" * 64,
                            "run_authorization": {"authorized_by": "claude"},
                        }
                    ).encode("ascii"),
                )

        client = SendClient()
        report = SimpleNamespace(ok=True, to_payload=self._delegated_source_report)
        registry = SimpleNamespace(
            locate=lambda _path: ("demo", COORDINATOR),
            canonical_name=lambda name: name,
        )
        with (
            patch.object(
                cli,
                "load_config",
                return_value=SimpleNamespace(
                    registry=Path("/registry.json"),
                    client_role="claude",
                    control={"backend": "broker"},
                    owner=None,
                ),
            ),
            patch.object(cli, "load_registry", return_value=registry),
            patch.object(cli, "run_preflight", return_value=report) as preflight,
        ):
            self.assertEqual(cli.command_submit_owner(self._delegated_submit_args(), client), 0)
        self.assertTrue(client.request.args["delegate_authorize"])
        self.assertIs(client.request.args["run_when_preflight_passes"], False)
        self.assertIs(preflight.call_args.kwargs["allow_dirty_source"], True)

    def test_owner_submit_refuses_a_lost_delegated_authorization(self) -> None:
        from fleet_marshal.owner_protocol import build_response

        class SendClient:
            def send(self, request):
                return build_response(
                    request.request_id,
                    ok=True,
                    body=json.dumps(
                        {
                            "task_id": "task-11111111-1111-4111-8111-111111111111",
                            "status": "prepared",
                            "phase": "preflighting",
                            "lane": MAC_CODEX,
                            "packet_sha256": "a" * 64,
                            "run_authorization": None,
                        }
                    ).encode("ascii"),
                )

        report = SimpleNamespace(ok=True, to_payload=self._delegated_source_report)
        registry = SimpleNamespace(
            locate=lambda _path: ("demo", COORDINATOR),
            canonical_name=lambda name: name,
        )
        with (
            patch.object(
                cli,
                "load_config",
                return_value=SimpleNamespace(
                    registry=Path("/registry.json"),
                    client_role="claude",
                    control={"backend": "broker"},
                    owner=None,
                ),
            ),
            patch.object(cli, "load_registry", return_value=registry),
            patch.object(cli, "run_preflight", return_value=report),
            self.assertRaisesRegex(ConflictError, "delegated authorization was not recorded"),
        ):
            cli.command_submit_owner(self._delegated_submit_args(), SendClient())

    def test_local_submit_refuses_a_non_atomic_delegated_authorization(self) -> None:
        state = SimpleNamespace(run_authorization=None)
        engine = SimpleNamespace(
            registry=SimpleNamespace(locate=lambda _path: ("demo", COORDINATOR)),
            delegated_implement_shape=delegated_implement_shape,
            prepare=lambda **_kwargs: SimpleNamespace(task=state),
        )
        config = SimpleNamespace(
            registry=Path("/registry.json"),
            client_role="claude",
            control={"backend": "broker"},
            owner=None,
        )
        with (
            patch.object(cli, "load_config", return_value=config),
            patch.object(cli, "build_owner_client", return_value=None),
            patch.object(cli, "build_engine", return_value=engine),
            self.assertRaisesRegex(ConflictError, "not recorded atomically"),
        ):
            cli.command_submit(self._delegated_submit_args())

    def test_node_authority_doctor_fails_closed_on_metadata_links_and_corruption(self) -> None:
        from fleet_marshal.errors import AiLinkError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "nodes.jsonl"
            lock = root / "nodes.lock"
            log.write_text("", encoding="ascii")
            lock.write_text("", encoding="ascii")
            log.chmod(0o640)
            lock.chmod(0o600)
            # The temporary files may inherit their directory's group.
            ownership = {
                "expected_uid": os.getuid(),
                "expected_gid": log.stat().st_gid,
                "expected_lock_gid": lock.stat().st_gid,
            }
            result = cli.inspect_node_authority(root, **ownership)
            self.assertEqual(result["files"]["nodes.lock"]["mode"], "0600")

            alias = root / "nodes.alias"
            os.link(log, alias)
            with self.assertRaisesRegex(AiLinkError, "hardlink"):
                cli.inspect_node_authority(root, **ownership)

            alias.unlink()
            log.unlink()
            log.symlink_to(root / "missing")
            with self.assertRaisesRegex(AiLinkError, "symlink"):
                cli.inspect_node_authority(root, **ownership)
            log.unlink()
            log.write_text("", encoding="ascii")
            log.chmod(0o640)
            log.write_text("{corrupt}\n", encoding="ascii")
            with self.assertRaisesRegex(AiLinkError, "not JSON"):
                cli.inspect_node_authority(root, **ownership)

    def test_broker_doctor_uses_control_attestation_not_the_private_lock(self) -> None:
        class Broker:
            authority = "control-service"

            def head(self):
                return {"records": 0, "tasks": 0, "head_sha256": "0" * 64}

            def ping(self):
                return {
                    "uid": os.getuid(),
                    "role": "owner",
                    "enforcing": True,
                    "node_authority": {
                        "verified": True,
                        "path": "/var/lib/ai-link",
                        "head_sha256": "a" * 64,
                    },
                }

        engine = SimpleNamespace(
            store=SimpleNamespace(root=Path("/var/lib/ai-link")),
            registry=SimpleNamespace(
                source=Path("/etc/ai-link/registry.json"), repositories={}
            ),
            ledger=SimpleNamespace(
                digest=lambda: {
                    "records": 0,
                    "tasks": 0,
                    "head_sha256": "0" * 64,
                }
            ),
            snapshot=lambda: {},
            cooldowns=lambda: {},
        )
        config = SimpleNamespace(
            source="/etc/ai-link/config.json",
            trust_environment=False,
            control={"backend": "broker"},
            node_state_dir=Path("/var/lib/ai-link"),
        )
        with (
            patch.object(cli, "build_owner_client", return_value=None),
            patch.object(cli, "_diagnostics", return_value=engine),
            patch.object(cli, "load_config", return_value=config),
            patch.object(cli, "backend_for", return_value=Broker()),
            patch.object(
                cli,
                "inspect_node_authority",
                side_effect=AssertionError("agent opened private lifecycle files"),
            ),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(cli.command_doctor(argparse.Namespace(json=True)), 0)
        payload = json.loads(output.getvalue())
        self.assertTrue(payload["node_authority"]["verified"])
        self.assertEqual(payload["node_authority"]["head_sha256"], "a" * 64)
        self.assertEqual(payload["node_authority"]["verification"], "broker-ping")
    def test_broker_node_authority_attestation_is_exact_and_lowercase(self) -> None:
        valid = {
            "node_authority": {
                "verified": True,
                "path": "/var/lib/ai-link",
                "head_sha256": "b" * 64,
            }
        }
        self.assertEqual(
            cli.inspect_broker_node_authority(valid, Path("/var/lib/ai-link")),
            {"head_sha256": "b" * 64, "verification": "broker-ping"},
        )
        invalid = (
            ({}, Path("/var/lib/ai-link")),
            (
                {
                    "node_authority": {
                        "verified": True,
                        "path": "/tmp/ai-link",
                        "head_sha256": "b" * 64,
                    }
                },
                Path("/var/lib/ai-link"),
            ),
            (
                {
                    "node_authority": {
                        "verified": True,
                        "path": "/var/lib/ai-link",
                        "head_sha256": "A" * 64,
                    }
                },
                Path("/var/lib/ai-link"),
            ),
            (valid, Path("/tmp/ai-link")),
        )
        for identity, node_root in invalid:
            with self.subTest(identity=identity, node_root=node_root), self.assertRaises(
                cli.AiLinkError
            ):
                cli.inspect_broker_node_authority(identity, node_root)

    def test_node_stage_sends_exact_bytes_for_validation_and_never_activates(self) -> None:
        from fleet_marshal.owner_protocol import build_response

        class StageClient:
            def __init__(self) -> None:
                self.seen = None

            def call(self, operation, args=None, **kwargs):
                self.seen = (operation, dict(args or {}), kwargs)
                return build_response(
                    "req-11111111-1111-4111-8111-111111111111",
                    ok=True,
                    body=json.dumps(
                        {
                            "generation_id": "generation-2",
                            "staged": True,
                            "activated": False,
                        }
                    ).encode("ascii"),
                )

        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "inventory.json"
            body = b'{"generation_id":"generation-2"}\n'
            candidate.write_bytes(body)
            client = StageClient()
            args = argparse.Namespace(
                node_command="stage",
                source=str(candidate),
                state_dir=None,
                inventory=None,
                json=True,
            )
            with patch.object(cli, "load_config", return_value=SimpleNamespace()), patch.object(
                cli, "build_owner_client", return_value=client
            ):
                self.assertEqual(cli.command_node(args), 0)
        operation, payload, kwargs = client.seen
        self.assertEqual(operation, "node_stage")
        self.assertEqual(payload["inventory_sha256"], hashlib.sha256(body).hexdigest())
        self.assertFalse(payload["activate"])
        self.assertEqual(kwargs["body"], body)
        self.assertEqual(
            kwargs["content_type"], "application/vnd.ai-link.inventory+json"
        )

    def test_node_stage_refuses_a_hardlinked_source_before_owner_rpc(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "inventory.json"
            alias = Path(directory) / "inventory-alias.json"
            candidate.write_text("{}\n", encoding="ascii")
            os.link(candidate, alias)
            args = argparse.Namespace(
                node_command="stage",
                source=str(candidate),
                state_dir=None,
                inventory=None,
                json=True,
            )
            with patch.object(cli, "load_config", return_value=SimpleNamespace()), patch.object(
                cli, "build_owner_client", return_value=FakeOwnerClient()
            ):
                with self.assertRaisesRegex(Exception, "bounded regular file"):
                    cli.command_node(args)

    def test_approve_makes_exactly_one_owner_mutation(self) -> None:
        client = FakeOwnerClient()
        args = argparse.Namespace(
            task_id="task-11111111-1111-4111-8111-111111111111",
            sha="a" * 64,
            priority=5,
            json=True,
        )
        config = SimpleNamespace(control={"backend": "owner-rpc-only"})
        with patch.object(cli, "load_config", return_value=config), patch.object(
            cli, "build_owner_client", return_value=client
        ):
            self.assertEqual(cli.command_approve(args), 0)
        self.assertEqual([operation for operation, _args in client.reads], ["status"])
        self.assertEqual([operation for operation, _args in client.calls], ["approve"])
        self.assertEqual(client.calls[0][1]["expected_seq"], 7)

    def test_wrong_approval_sha_is_a_conflict_not_a_name_error(self) -> None:
        client = FakeOwnerClient()
        args = argparse.Namespace(
            task_id="task-11111111-1111-4111-8111-111111111111",
            sha="0" * 64,
            priority=5,
            json=True,
        )
        config = SimpleNamespace(control={"backend": "owner-rpc-only"})
        with patch.object(cli, "load_config", return_value=config), patch.object(
            cli, "build_owner_client", return_value=client
        ), self.assertRaises(ConflictError):
            cli.command_approve(args)
        self.assertEqual(client.calls, [])

    def test_doctor_uses_owner_rpc_and_never_opens_a_local_engine(self) -> None:
        client = FakeOwnerClient()
        config = SimpleNamespace(
            source="/tmp/config.json",
            trust_environment=False,
            state_dir=Path("/tmp/state"),
            registry=Path("/tmp/registry.json"),
            control={"backend": "owner-rpc-only"},
            owner={"backend": "rpc", "outbox": "/tmp/outbox"},
        )
        registry = SimpleNamespace(source=Path("/tmp/registry.json"), repositories=["demo"])
        args = argparse.Namespace(json=True)
        with (
            patch.object(cli, "build_owner_client", return_value=client),
            patch.object(cli, "load_config", return_value=config),
            patch.object(cli, "load_registry", return_value=registry),
            patch.object(cli, "build_engine", side_effect=AssertionError("local engine")),
        ):
            self.assertEqual(cli.command_doctor(args), 0)
        self.assertEqual(
            [operation for operation, _args in client.reads],
            ["ping", "lanes", "list"],
        )
        self.assertEqual(client.calls, [])

    def test_read_vocabulary_never_uses_durable_owner_call(self) -> None:
        client = FakeOwnerClient()
        json_reads = READS - {"artifact"}
        for operation in sorted(json_reads):
            cli._owner_json(client, operation, {})
        self.assertEqual(
            [operation for operation, _args in client.reads],
            sorted(json_reads),
        )
        self.assertEqual(client.calls, [])

    def test_mutation_vocabulary_never_uses_ephemeral_read(self) -> None:
        client = FakeOwnerClient()
        for operation in sorted(MUTATIONS):
            cli._owner_json(client, operation, {})
        self.assertEqual(
            [operation for operation, _args in client.calls],
            sorted(MUTATIONS),
        )
        self.assertEqual(client.reads, [])

    def test_artifact_download_uses_ephemeral_read_not_durable_call(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "artifact.bin"
            client = FakeOwnerClient()
            args = argparse.Namespace(
                task_id="task-11111111-1111-4111-8111-111111111111",
                result_id="result-11111111-1111-4111-8111-111111111111",
                path="report.txt",
                output=str(target),
                json=False,
            )
            with patch.object(cli, "build_owner_client", return_value=client):
                self.assertEqual(cli.command_artifact(args), 0)
            self.assertEqual(target.read_bytes(), b"artifact-bytes")
            self.assertEqual([item[0] for item in client.reads], ["artifacts", "artifact"])
            self.assertEqual(client.calls, [])

    def test_artifact_download_retries_short_writes_until_exact_bytes_are_stored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "artifact.bin"
            client = FakeOwnerClient()
            args = argparse.Namespace(
                task_id="task-11111111-1111-4111-8111-111111111111",
                result_id="result-11111111-1111-4111-8111-111111111111",
                path="report.txt",
                output=str(target),
                json=False,
            )
            real_write = os.write
            writes = []

            def short_write(descriptor, data):
                chunk = bytes(data[: max(1, len(data) // 2)])
                writes.append(chunk)
                return real_write(descriptor, chunk)

            with patch.object(cli, "build_owner_client", return_value=client), patch.object(
                cli.os, "write", side_effect=short_write
            ):
                self.assertEqual(cli.command_artifact(args), 0)
            self.assertGreater(len(writes), 1)
            self.assertEqual(target.read_bytes(), b"artifact-bytes")

    def test_short_owner_yes_becomes_one_preauthorization_on_submit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            seen = []
            extra = ["--yes"]
            with patch.object(
                ALINK, "here", return_value=("demo", "owner-node", Path(directory))
            ), patch.object(ALINK, "git", return_value="b" * 40 + "\n"), patch.object(
                ALINK, "build_owner_client", return_value=object()
            ), patch.object(
                ALINK,
                "capture",
                side_effect=lambda arguments: seen.append(arguments)
                or json.dumps(
                    {
                        "task_id": "task-11111111-1111-4111-8111-111111111111",
                        "status": "prepared",
                        "lane": MAC_CODEX,
                    }
                ),
            ):
                self.assertEqual(ALINK.submit("codex", "Review it.", extra), 0)
        self.assertEqual(seen[0].count("--approve"), 1)
        self.assertNotIn("--yes", seen[0])

    def test_short_agent_install_cannot_turn_yes_into_owner_authority(self) -> None:
        extra = ["--yes"]
        with self.assertRaises(SystemExit) as stopped:
            ALINK.requested_run(extra, "exact task", owner=False)
        self.assertEqual(stopped.exception.code, 77)

    @unittest.skipUnless(LOCAL_GROK, "requires the private local review lane")
    def test_grok_alias_chooses_the_route_for_each_client(self) -> None:
        for managed, host in ((False, LOCAL_GROK["host"]), (True, ALINK.CLAUDE_HOST)):
            with self.subTest(managed=managed), patch.object(
                ALINK, "agent_context", return_value=managed
            ), patch.object(ALINK, "submit_shape", return_value=0) as submit_shape:
                self.assertEqual(ALINK.dispatch(["grok", "Review it."]), 0)
                submit_shape.assert_called_once_with(
                    "grok", {"mode": "review", "target_agent": "grok", "target_host": host},
                    "Review it.", [],
                )

    @unittest.skipUnless(WORKER_DISPATCH, "requires the private worker dispatch lane")
    def test_build_alias_selects_the_installed_dispatcher(self) -> None:
        seen = []
        with patch.object(ALINK, "build_owner_client", return_value=object()), patch.object(
            ALINK,
            "submit_shape",
            side_effect=lambda verb, shape, text, extra: seen.append(
                (verb, dict(shape), text, list(extra))
            )
            or 0,
        ):
            self.assertEqual(ALINK.dispatch(["build", "npm test"]), 0)
        self.assertIn("alink build", ALINK.USAGE)
        self.assertEqual(
            seen,
            [
                (
                    "build",
                    {"mode": "build", "target_agent": "worker", "target_host": WORKER_DISPATCH["host"]},
                    "npm test",
                    [],
                )
            ],
        )

    @unittest.skipUnless(WORKER_DISPATCH, "requires the private worker dispatch lane")
    def test_worker_default_lane_is_the_installed_dispatcher(self) -> None:
        self.assertEqual(lane_for("worker", WORKER_DISPATCH["host"]), WORKER_DISPATCH["name"])

    @unittest.skipUnless(WORKER_DISPATCH, "requires the private worker dispatch lane")
    def test_build_alias_does_not_expand_managed_agent_authority(self) -> None:
        with patch.object(ALINK, "build_owner_client", return_value=None), patch.object(
            ALINK, "submit_shape"
        ) as submit_shape:
            with self.assertRaises(SystemExit) as stopped:
                ALINK.submit_alias("build", "npm test", [])
        self.assertEqual(stopped.exception.code, 77)
        submit_shape.assert_not_called()

    @unittest.skipUnless(WORKER_DISPATCH, "requires the private worker dispatch lane")
    def test_build_alias_emits_the_exact_owner_submission_shape(self) -> None:
        seen = []
        with tempfile.TemporaryDirectory() as directory, patch.object(
            ALINK, "here", return_value=("demo", "owner-node", Path(directory))
        ), patch.object(ALINK, "git", return_value="b" * 40 + "\n"), patch.object(
            ALINK, "build_owner_client", return_value=object()
        ), patch.object(ALINK, "requested_run", return_value=False), patch.object(
            ALINK,
            "capture",
            side_effect=lambda arguments: seen.append(arguments)
            or json.dumps(
                {
                    "task_id": "task-11111111-1111-4111-8111-111111111111",
                    "status": "awaiting_approval",
                    "lane": WORKER_DISPATCH["name"],
                }
            ),
        ):
            self.assertEqual(ALINK.submit_alias("build", "npm test", []), 0)
        self.assertEqual(
            seen[0][:10],
            [
                "submit",
                "--mode",
                "build",
                "--target-agent",
                "worker",
                "--target-host",
                WORKER_DISPATCH["host"],
                "--prompt",
                "npm test",
                "--json",
            ],
        )
        self.assertNotIn("--lane", seen[0])

    def test_noninteractive_owner_does_not_preauthorize_without_explicit_yes(self) -> None:
        with patch.object(ALINK, "confirm", return_value=False):
            self.assertFalse(ALINK.requested_run([], "exact task", owner=True))


class OwnerBuildEndToEndTests(GitRepoCase):
    def setUp(self) -> None:
        super().setUp()
        self.key_path = self.root / "owner.key"
        self.key_path.write_bytes(OWNER_E2E_KEY + b"\n")
        self.key_path.chmod(0o400)
        self.backend = OwnerBackend(
            self.engine(),
            receipts=RequestReceiptStore(self.root / "backend-receipts"),
        )
        self.transport = BackendLoopbackTransport(self.backend)
        self.owner = OwnerClient(
            key_path=self.key_path,
            transport=self.transport,
            outbox=OwnerOutbox(self.root / "owner-outbox"),
        )
        self.config = SimpleNamespace(
            registry=self.registry_path,
            client_role=None,
            control={"backend": "local-ledger"},
            owner={"key": str(self.key_path)},
            state_dir=self.root / "unused-state",
            node_state_dir=None,
            agent=None,
            trust_environment=True,
        )

    def submit_alias(self, verb: str, prompt: str, extra: list[str]) -> str:
        output = io.StringIO()
        with (
            patch.object(ALINK, "here", return_value=("demo", COORDINATOR, self.checkout)),
            patch.object(ALINK, "build_owner_client", return_value=self.owner),
            patch.object(cli, "build_owner_client", return_value=self.owner),
            patch.object(cli, "load_config", return_value=self.config),
            redirect_stdout(output),
        ):
            self.assertEqual(ALINK.submit_alias(verb, prompt, extra), 0)
        return output.getvalue()

    @unittest.skipUnless(WORKER_DISPATCH, "requires the private worker dispatch lane")
    def test_alink_build_crosses_signed_owner_protocol_to_dispatcher(self) -> None:
        dispatcher_lane = WORKER_DISPATCH["name"]
        output = self.submit_alias("build", "true", [])

        self.assertEqual(len(self.transport.frames), 1)
        signed = decode_request(self.transport.frames[0], OWNER_E2E_KEY)
        envelope = json.loads(signed.body)
        self.assertEqual(envelope["draft"]["mode"], "build")
        self.assertEqual(envelope["draft"]["execution_profile"], "packet-review")
        self.assertEqual(envelope["draft"]["target_agent"], "worker")
        self.assertEqual(envelope["draft"]["target_host"], WORKER_DISPATCH["host"])

        states = self.backend.engine.snapshot()
        self.assertEqual(len(states), 1)
        state = next(iter(states.values()))
        self.assertEqual(state.status, "prepared")
        self.assertEqual(state.lane, dispatcher_lane)
        self.assertEqual(state.summary()["execution_profile"], "packet-review")
        self.assertNotIn("execution_profile", state.packet)
        self.assertIn(dispatcher_lane, output)

    def test_scoped_review_can_discuss_patch_without_an_embedded_diff(self) -> None:
        self.submit_alias("codex", "Проверь обработку patch в парсере.", ["--scope", "ops/marshal"])
        signed = decode_request(self.transport.frames[0], OWNER_E2E_KEY)
        draft = json.loads(signed.body)["draft"]
        self.assertEqual(draft["execution_profile"], "sol62-investigate-v1")
        self.assertEqual(draft["scope"], ["ops/marshal"])

    def test_nondefault_profile_survives_the_signed_owner_boundary(self) -> None:
        output = self.submit_alias(
            "codex",
            "Investigate the exact revision read-only.",
            [
                "--execution-profile", "investigate-readonly",
                "--scope", "ops/marshal",
            ],
        )

        self.assertEqual(len(self.transport.frames), 1)
        signed = decode_request(self.transport.frames[0], OWNER_E2E_KEY)
        envelope = json.loads(signed.body)
        self.assertEqual(envelope["draft"]["mode"], "review")
        self.assertEqual(
            envelope["draft"]["execution_profile"],
            "investigate-readonly",
        )
        self.assertEqual(envelope["draft"]["target_agent"], "codex")
        self.assertEqual(envelope["draft"]["target_host"], CODEX_MAC)

        states = self.backend.engine.snapshot()
        self.assertEqual(len(states), 1)
        state = next(iter(states.values()))
        self.assertEqual(state.status, "prepared")
        self.assertEqual(state.lane, MAC_CODEX)
        self.assertEqual(
            state.summary()["execution_profile"],
            "investigate-readonly",
        )
        self.assertEqual(state.packet["execution_profile"], "investigate-readonly")
        self.assertIn(MAC_CODEX, output)


class AuthenticatedActorTests(unittest.TestCase):
    def test_coordinator_broker_packet_actor_comes_from_root_owned_role(self) -> None:
        config = SimpleNamespace(
            control={"backend": "broker"}, client_role="claude", owner=None
        )
        with patch.object(cli, "load_config", return_value=config):
            self.assertEqual(cli.configured_source_actor(None), "claude")
            with self.assertRaisesRegex(cli.UsageError, "conflicts"):
                cli.configured_source_actor("owner")

    def test_runner_cannot_originate_a_task(self) -> None:
        config = SimpleNamespace(
            control={"backend": "broker"}, client_role="runner", owner=None
        )
        with patch.object(cli, "load_config", return_value=config):
            with self.assertRaisesRegex(cli.UsageError, "cannot originate"):
                cli.configured_source_actor(None)


if __name__ == "__main__":
    unittest.main()
