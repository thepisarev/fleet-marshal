from __future__ import annotations

import datetime as dt
import importlib.machinery
import importlib.util
import os
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.blobstore import RequestReceiptStore
from fleet_marshal.errors import AiLinkError, ConflictError, ControlTransportError, UnavailableError
from fleet_marshal.handoff import Bundle, Checkpoint, build_handoff_archive
from fleet_marshal.owner_client import (
    OwnerClient,
    OwnerOutbox,
    PinnedSSHTransport,
    TransportResult,
)
from fleet_marshal.owner_protocol import (
    build_request,
    build_response,
    decode_response,
    encode_request,
    encode_response,
)
from fleet_marshal.util import sha256


HERE = Path(__file__).resolve().parents[1]
GATEWAY_PATH = HERE / "bin" / "ai-link-owner-gateway"
KEY = b"owner-test-key-32-bytes-minimum-value"
TASK = "task-12345678-1234-4234-8234-123456789abc"


def load_gateway():
    loader = importlib.machinery.SourceFileLoader("fleet_marshal_test_owner_gateway", str(GATEWAY_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


def key_file(root: Path) -> Path:
    path = root / "owner.key"
    path.write_bytes(KEY + b"\n")
    path.chmod(0o400)
    return path


class FakeTransport:
    def __init__(self, key: bytes, *, code: int = 0, wrong_id: str | None = None):
        self.key = key
        self.code = code
        self.wrong_id = wrong_id
        self.frames: list[bytes] = []

    def send(self, frame: bytes) -> TransportResult:
        self.frames.append(frame)
        from fleet_marshal.owner_protocol import decode_request

        request = decode_request(frame, self.key, allow_expired=True)
        request_id = self.wrong_id or request.request_id
        response = (
            build_response(request_id, ok=True, body=b"{}")
            if self.code == 0
            else build_response(request_id, ok=False, code=self.code, error="unavailable")
        )
        return TransportResult(0, encode_response(response, self.key), b"")


class OwnerSSHMuxTests(unittest.TestCase):
    def test_private_mux_preserves_payload_target_and_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".ssh").mkdir(mode=0o700)
            target = "owner-test@coordinator.example"
            identity = root / ".ssh/owner-identity"
            known_hosts = root / ".ssh/owner-known-hosts"
            control = root / ".ssh/ai-link-owner-mux"
            socket_name = "owner-test"
            gate_fields = "\n".join(map(str, (target, identity, known_hosts, control, socket_name, 22)))
            (root / "owner_workstation_profile.py").write_text(
                f"import sys\nassert sys.argv[1:] == ['gate']\nprint({gate_fields!r})\n"
            )
            fake = root / "ssh"
            fake.write_text(f"#!{sys.executable}\nimport json,sys\n"
                "print(json.dumps(sys.argv[1:]),file=sys.stderr)\n"
                "sys.stdout.buffer.write(sys.stdin.buffer.read())\nsys.exit(255)\n")
            fake.chmod(0o700)
            wrapper = root / "gate"
            source = (HERE / "install/ai-link-owner-ssh").read_text()
            wrapper.write_text(source.replace('/usr/bin/ssh', str(fake)))
            command = ["bash", str(wrapper), target]
            payload = os.urandom(1024 * 1024)
            for _ in range(2):
                result = subprocess.run(command, input=payload, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 255, result.stderr)
                self.assertEqual(result.stdout, payload)
                argv = json.loads(result.stderr)
                self.assertIn("ControlMaster=auto", argv)
                self.assertIn("ControlPersist=60", argv)
                self.assertIn(f"ControlPath={control / socket_name}", argv)
                self.assertIn(f"UserKnownHostsFile={known_hosts}", argv)
                self.assertEqual(argv[argv.index("-i") + 1], str(identity))
                self.assertEqual(argv[-1], target)
            control.chmod(0o755)
            result = subprocess.run(command, input=payload, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 77)
            self.assertEqual(result.stdout, b"")
            control.rmdir()
            control.symlink_to(root, target_is_directory=True)
            result = subprocess.run(command, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 77)
            result = subprocess.run(command[:-1]+["other-host"], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 64)
            control.unlink()
            (root / ".ssh").rmdir()
            (root / ".ssh").write_text("not a writable directory")
            result = subprocess.run(command, input=payload, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 255)
            self.assertEqual(result.stdout, payload)
            self.assertIn("ControlPath=none", json.loads(result.stderr))


class OwnerClientTests(unittest.TestCase):
    def test_ssh_timeout_is_a_retryable_transport_error(self):
        transport = PinnedSSHTransport()
        with (patch.object(transport, "_validate_gate"),
              patch("fleet_marshal.owner_client.subprocess.run",
                    side_effect=subprocess.TimeoutExpired("test-owner-gate", 180))):
            with self.assertRaises(ControlTransportError) as caught:
                transport.send(b"test frame")
        self.assertEqual(caught.exception.exit_code, 69)

    def test_request_is_staged_before_transport_and_exact_retry_is_reused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            class Broken:
                def send(self, frame: bytes) -> TransportResult:
                    raise UnavailableError("offline")

            request = build_request("ping")
            outbox = OwnerOutbox(root / "outbox")
            client = OwnerClient(key_path=key_file(root), transport=Broken(), outbox=outbox)
            with self.assertRaises(UnavailableError):
                client.send(request)
            self.assertEqual(outbox.request(request.request_id), encode_request(request, KEY))

            transport = FakeTransport(KEY)
            resumed = OwnerClient(
                key_path=root / "owner.key", transport=transport, outbox=outbox
            ).retry(request.request_id)
            self.assertTrue(resumed.ok)
            self.assertEqual(transport.frames, [encode_request(request, KEY)])

    def test_retryable_signed_failure_is_not_cached(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = build_request("ping")
            transport = FakeTransport(KEY, code=69)
            client = OwnerClient(
                key_path=key_file(root),
                transport=transport,
                outbox=OwnerOutbox(root / "outbox"),
            )
            self.assertEqual(client.send(request).code, 69)
            self.assertEqual(client.retry(request.request_id).code, 69)
            self.assertEqual(len(transport.frames), 2)

    def test_wrong_signed_request_id_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = build_request("ping")
            client = OwnerClient(
                key_path=key_file(root),
                transport=FakeTransport(
                    KEY, wrong_id="req-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
                ),
                outbox=OwnerOutbox(root / "outbox"),
            )
            with self.assertRaises(ConflictError):
                client.send(request)

    def test_generic_call_uses_the_same_durable_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            transport = FakeTransport(KEY)
            outbox = OwnerOutbox(root / "outbox")
            client = OwnerClient(
                key_path=key_file(root), transport=transport, outbox=outbox
            )
            response = client.call("lanes")
            self.assertTrue(response.ok)
            self.assertEqual(len(transport.frames), 1)
            from fleet_marshal.owner_protocol import decode_request

            request = decode_request(transport.frames[0], KEY)
            self.assertEqual(request.operation, "lanes")
            self.assertEqual(outbox.request(request.request_id), transport.frames[0])

    def test_ephemeral_read_is_signed_but_never_staged_and_rejects_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            transport = FakeTransport(KEY)
            outbox = OwnerOutbox(root / "outbox")
            client = OwnerClient(
                key_path=key_file(root), transport=transport, outbox=outbox
            )
            self.assertTrue(client.read("ping").ok)
            self.assertEqual(len(transport.frames), 1)
            self.assertEqual(list(outbox.pending.iterdir()), [])
            self.assertEqual(list(outbox.responses.iterdir()), [])
            with self.assertRaisesRegex(AiLinkError, "read operations"):
                client.read("approve", {})
            self.assertEqual(len(transport.frames), 1)

    def test_ssh_target_and_unsafe_gate_fail_closed(self) -> None:
        with self.assertRaises(AiLinkError):
            PinnedSSHTransport(target="root@example.invalid")
        with tempfile.TemporaryDirectory() as directory:
            gate = Path(directory) / "gate"
            gate.write_text("#!/bin/sh\nexit 0\n")
            gate.chmod(0o777)
            with self.assertRaises(UnavailableError):
                PinnedSSHTransport(gate=gate).send(b"frame")


class FakeBackend:
    def __init__(self, module, *, unavailable: bool = False):
        self.module = module
        self.unavailable = unavailable
        self.calls: list[tuple[str, str]] = []

    def call(
        self,
        request,
        *,
        body_storage: str,
        recovery_only: bool = False,
        recovery_probe: bool = False,
    ):
        self.calls.append(
            (request.operation, body_storage, recovery_only, recovery_probe)
        )
        if self.unavailable:
            raise UnavailableError("backend offline")
        if recovery_probe:
            return self.module.BackendResponse(
                True,
                0,
                None,
                self.module.canonical_json(
                    {"request_sha256": request.fingerprint(KEY)}
                ),
                self.module.RECOVERY_CLAIM_CONTENT_TYPE,
            )
        return self.module.BackendResponse(True, 0, None, b'{"accepted":true}', "application/json")


class FakeBlobs:
    def __init__(self):
        self.calls: list[tuple[str, bytes, str]] = []

    def put(self, kind: str, data: bytes, *, expected_sha256: str):
        self.calls.append((kind, data, expected_sha256))
        return SimpleNamespace(ok=True, error=None)


class RefusingRecoveryProbe(FakeBackend):
    def call(self, request, **kwargs):
        result = super().call(request, **kwargs)
        if kwargs.get("recovery_probe"):
            return self.module.BackendResponse(
                False,
                64,
                "expired owner mutation has no durable backend claim",
                b"",
                "application/json",
            )
        return result


class OwnerGatewayTests(unittest.TestCase):
    def gateway(self, root: Path, backend=None, blobs=None):
        module = load_gateway()
        backend = backend or FakeBackend(module)
        blobs = blobs or FakeBlobs()
        value = module.OwnerGateway(
            key=KEY,
            receipts=RequestReceiptStore(root / "rpc"),
            backend=backend,
            blobs=blobs,
        )
        return module, value, backend, blobs

    @staticmethod
    def approval_request(*, request_id: str | None = None, operation: str = "approve"):
        args = {
            "task_id": TASK,
            "packet_sha256": "a" * 64,
            "expected_seq": 7,
            "expected_status": "awaiting_approval" if operation == "approve" else "running",
        }
        if operation == "cancel":
            args["reason"] = "cancel"
        return build_request(operation, args, request_id=request_id)

    def test_duplicate_request_runs_backend_once_and_returns_exact_frame(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            module, gateway, backend, _ = self.gateway(Path(directory))
            request = self.approval_request()
            first = gateway.handle(request)
            second = gateway.handle(request)
            self.assertEqual(first, second)
            self.assertEqual(backend.calls, [("approve", "none", False, False)])
            self.assertTrue(decode_response(first, KEY).ok)

    def test_expired_exact_request_can_recover_existing_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            module, gateway, backend, _ = self.gateway(root)
            issued = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).isoformat()
            request = build_request(
                "approve",
                {
                    "task_id": TASK,
                    "packet_sha256": "a" * 64,
                    "expected_seq": 7,
                    "expected_status": "awaiting_approval",
                },
                issued_at=issued,
                ttl_seconds=60,
            )
            expected = encode_response(build_response(request.request_id, ok=True, body=b"old"), KEY)
            gateway.receipts.remember(request.request_id, request.fingerprint(KEY), expected)
            self.assertEqual(gateway.handle(request), expected)
            self.assertEqual(backend.calls, [])

    def test_unavailable_response_is_not_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            module = load_gateway()
            backend = FakeBackend(module, unavailable=True)
            _, gateway, _, _ = self.gateway(Path(directory), backend=backend)
            request = build_request("ping")
            self.assertEqual(decode_response(gateway.handle(request), KEY).code, 69)
            self.assertEqual(decode_response(gateway.handle(request), KEY).code, 69)
            self.assertEqual(len(backend.calls), 2)
            self.assertIsNone(gateway.receipts.get(request.request_id))

    def test_same_request_id_with_new_bytes_is_refused_without_second_action(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _, gateway, backend, _ = self.gateway(Path(directory))
            request = self.approval_request()
            gateway.handle(request)
            changed = self.approval_request(
                request_id=request.request_id, operation="cancel"
            )
            response = decode_response(gateway.handle(changed), KEY)
            self.assertFalse(response.ok)
            self.assertEqual(response.code, 75)
            self.assertEqual(len(backend.calls), 1)

    def test_reads_never_create_gateway_receipts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _, gateway, backend, _ = self.gateway(Path(directory))
            first = build_request("ping")
            second = build_request("ping")
            self.assertTrue(decode_response(gateway.handle(first), KEY).ok)
            self.assertTrue(decode_response(gateway.handle(second), KEY).ok)
            self.assertEqual(
                backend.calls,
                [("ping", "none", False, False), ("ping", "none", False, False)],
            )
            self.assertEqual(
                [path for path in gateway.receipts.root.rglob("*") if path.is_file()],
                [],
            )

    def test_handoff_is_put_in_cas_before_backend_reference(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _, gateway, backend, blobs = self.gateway(Path(directory))
            archive = build_handoff_archive(
                task_id=TASK,
                checkpoint=Checkpoint(
                    goal="continue",
                    done="prepared",
                    remaining="implement",
                    next_step="work",
                    repo="demo-repo",
                    base_sha="1" * 40,
                    head_sha="2" * 40,
                    branch="feature/source",
                ),
                bundle=Bundle(base_sha="1" * 40),
            )
            body = archive.data
            request = build_request(
                "upload_handoff",
                {
                    "task_id": TASK,
                    "packet_sha256": "a" * 64,
                    "expected_seq": 2,
                    "expected_status": "prepared",
                    "blob_sha256": sha256(body),
                    "bundle_sha256": archive.bundle_sha256,
                    "tree_sha256": archive.tree_sha256,
                    "base_sha": "1" * 40,
                    "checkpoint_sha256": archive.checkpoint_sha256,
                    "source_head_sha": "2" * 40,
                    "source_branch": "feature/source",
                    "repository": "demo-repo",
                },
                body=body,
                content_type="application/vnd.ai-link.handoff+json",
            )
            response = decode_response(gateway.handle(request), KEY)
            self.assertTrue(response.ok)
            self.assertEqual(blobs.calls, [("handoff", body, sha256(body))])
            self.assertEqual(backend.calls, [("upload_handoff", "cas", False, False)])

    def test_expired_mutation_is_forwarded_recovery_only_not_run_as_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _, gateway, backend, _ = self.gateway(Path(directory))
            issued = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).isoformat()
            request = build_request(
                "approve",
                {
                    "task_id": TASK,
                    "packet_sha256": "a" * 64,
                    "expected_seq": 7,
                    "expected_status": "awaiting_approval",
                },
                issued_at=issued,
                ttl_seconds=60,
            )
            self.assertTrue(decode_response(gateway.handle(request), KEY).ok)
            self.assertEqual(backend.calls, [("approve", "none", True, False)])

    def test_brand_new_expired_handoff_is_refused_before_cas_put(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            module = load_gateway()
            backend = RefusingRecoveryProbe(module)
            blobs = FakeBlobs()
            _, gateway, _, _ = self.gateway(
                Path(directory), backend=backend, blobs=blobs
            )
            archive = build_handoff_archive(
                task_id=TASK,
                checkpoint=Checkpoint(
                    goal="continue",
                    done="prepared",
                    remaining="implement",
                    next_step="work",
                    repo="demo-repo",
                    base_sha="1" * 40,
                    head_sha="2" * 40,
                    branch="feature/source",
                ),
                bundle=Bundle(base_sha="1" * 40),
            )
            issued = (
                dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
            ).isoformat()
            request = build_request(
                "upload_handoff",
                {
                    "task_id": TASK,
                    "packet_sha256": "a" * 64,
                    "expected_seq": 2,
                    "expected_status": "prepared",
                    "blob_sha256": archive.blob_sha256,
                    "bundle_sha256": archive.bundle_sha256,
                    "tree_sha256": archive.tree_sha256,
                    "base_sha": "1" * 40,
                    "checkpoint_sha256": archive.checkpoint_sha256,
                    "source_head_sha": "2" * 40,
                    "source_branch": "feature/source",
                    "repository": "demo-repo",
                },
                body=archive.data,
                content_type="application/vnd.ai-link.handoff+json",
                issued_at=issued,
                ttl_seconds=60,
            )
            response = decode_response(gateway.handle(request), KEY)
            self.assertFalse(response.ok)
            self.assertEqual(response.code, 64)
            self.assertEqual(blobs.calls, [])
            self.assertEqual(
                backend.calls,
                [("upload_handoff", "cas", True, True)],
            )


if __name__ == "__main__":
    unittest.main()
