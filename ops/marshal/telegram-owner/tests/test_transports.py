from __future__ import annotations

import http.client
import io
import json
import os
import socket
import socketserver
import tempfile
import threading
import time
import traceback
import unittest
import urllib.error
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest import mock

from fleet_marshal.errors import ConflictError, UnavailableError
from fleet_marshal.blobstore import RequestReceiptStore
from fleet_marshal.handoff import Bundle, Checkpoint, build_handoff_archive
from fleet_marshal.owner_client import OwnerClient, OwnerOutbox
from fleet_marshal.owner_protocol import build_request, build_response, encode_response, load_owner_key
from fleet_marshal.util import parse_iso
from fleet_marshal_telegram_owner.app import OwnerBot
from fleet_marshal_telegram_owner.config import Config
from fleet_marshal_telegram_owner.rpc import LocalGatewayTransport, RPC
from fleet_marshal_telegram_owner.store import Store
from fleet_marshal_telegram_owner.telegram import TelegramAPI, TelegramError
from tests.harness import BASE_SHA
from tests.test_production_blackbox import Topology


def wait_until_expired(expires_at: str) -> None:
    deadline = parse_iso(expires_at, "request.expires_at").timestamp()
    time.sleep(max(0.0, deadline - time.time() + 0.05))


KEY = b"owner-test-key-32-bytes-minimum-value"


class BotHandler(BaseHTTPRequestHandler):
    calls = []
    updates = []
    drop_send_reply = False

    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        method = self.path.rsplit("/", 1)[-1]
        self.__class__.calls.append((method, payload))
        if method == "getMe":
            result = {"id": 77, "username": "ExampleOwnerBot"}
        elif method == "getWebhookInfo":
            result = {"url": ""}
        elif method == "getUpdates":
            result = list(self.__class__.updates)
            self.__class__.updates = []
        elif method == "sendMessage":
            result = {"message_id": 99}
            if self.__class__.drop_send_reply:
                # Telegram accepted the logical send, but the HTTP reply was
                # lost.  The client cannot distinguish this from a pre-send
                # disconnect and therefore must never retry automatically.
                self.__class__.drop_send_reply = False
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
        else:
            result = True
        raw = json.dumps({"ok": True, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


class TelegramTransportTests(unittest.TestCase):
    def setUp(self):
        BotHandler.calls = []
        BotHandler.updates = []
        BotHandler.drop_send_reply = False
        self.server = ThreadedServer(("127.0.0.1", 0), BotHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.api = TelegramAPI("123:test-secret", base_url=f"http://127.0.0.1:{self.server.server_address[1]}")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def test_actual_bot_api_http_identity_poll_and_send(self):
        identity = self.api.identity()
        self.assertEqual((identity.bot_id, identity.username), (77, "ExampleOwnerBot"))
        self.api.assert_no_webhook()
        BotHandler.updates = [{"update_id": 9, "message": {}}]
        self.assertEqual(self.api.updates(None, 20, 1)[0]["update_id"], 9)
        self.assertEqual(self.api.send_message({"chat_id": 1, "text": "hello"}), 99)
        self.assertEqual([item[0] for item in BotHandler.calls], ["getMe", "getWebhookInfo", "getUpdates", "sendMessage"])
        self.assertNotIn("test-secret", repr(BotHandler.calls))

    def test_dropped_send_reply_is_uncertain_across_restart_not_duplicated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg = Config(
                token_file=root / "token",
                expected_bot_id=77,
                expected_username="ExampleOwnerBot",
                allowed_user_ids=frozenset({1}),
                allowed_chat_ids=frozenset({1}),
                state_path=root / "state.sqlite3",
                owner_key=root / "key",
                owner_gateway=root / "gateway",
                owner_outbox=root / "rpc",
            )
            store = Store(cfg.state_path)
            bot = OwnerBot(cfg, api=self.api, rpc=object(), store=store)
            bot.queue("lost-reply", 1, "exactly once or uncertain")
            BotHandler.drop_send_reply = True
            bot.drain_outbox()
            state = store.db.execute("SELECT state FROM outbox").fetchone()[0]
            self.assertEqual(state, "uncertain")
            self.assertNotIn("test-secret", repr(store.db.execute("SELECT payload FROM outbox").fetchone()[0]))
            store.close()

            restarted = Store(cfg.state_path)
            bot2 = OwnerBot(cfg, api=self.api, rpc=object(), store=restarted)
            bot2.drain_outbox()
            sends = [item for item in BotHandler.calls if item[0] == "sendMessage"]
            self.assertEqual(len(sends), 1)
            self.assertEqual(restarted.db.execute("SELECT state FROM outbox").fetchone()[0], "uncertain")
            restarted.close()

    def test_http_failure_traceback_does_not_contain_bot_token(self):
        secret = "123:do-not-log-this"
        api = TelegramAPI(secret)
        failure = urllib.error.HTTPError(
            f"https://api.telegram.org/bot{secret}/getMe",
            401,
            "Unauthorized",
            {},
            io.BytesIO(b'{"ok":false,"error_code":401}'),
        )
        with mock.patch("urllib.request.urlopen", side_effect=failure):
            try:
                api.identity()
            except TelegramError as error:
                rendered = "".join(
                    traceback.format_exception(type(error), error, error.__traceback__)
                )
            else:  # pragma: no cover
                self.fail("TelegramError was not raised")
        self.assertNotIn(secret, rendered)


class TelegramURLTests(unittest.TestCase):
    def assert_safe_url_error(self, api, secret):
        try:
            api.identity()
        except TelegramError as error:
            self.assertEqual(str(error), "Invalid Telegram request URL for getMe")
            self.assertNotIn(secret, "".join(traceback.format_exception(error)))
        else:
            self.fail("TelegramError was not raised")

    def test_invalid_url_traceback_does_not_contain_bot_token(self):
        secret = "123:do-not-log-this"
        for base_url in ("invalid-url", "https://[invalid"):
            with self.subTest(base_url=base_url):
                self.assert_safe_url_error(TelegramAPI(secret, base_url=base_url), secret)

    def test_http_client_url_error_does_not_contain_bot_token(self):
        secret = "123:do-not-log-this"
        failure = http.client.InvalidURL(f"invalid request path: /bot{secret}/getMe")
        with mock.patch("urllib.request.urlopen", side_effect=failure):
            self.assert_safe_url_error(TelegramAPI(secret), secret)


class LocalOwnerRPCTransportTests(unittest.TestCase):
    @staticmethod
    def _gateway_client(root: Path, topology: Topology) -> OwnerClient:
        actual_gateway = (
            Path(__file__).resolve().parents[2] / "bin/ai-link-owner-gateway"
        )
        wrapper = root / "installed-gateway"
        wrapper.write_text(
            "#!/bin/sh\n"
            "exec " + repr(os.sys.executable) + " " + repr(str(actual_gateway))
            + " --key " + repr(str(topology.key_path))
            + " --receipts " + repr(str(root / "gateway-receipts"))
            + " --backend " + repr(str(topology.owner_socket))
            + " --blob-socket " + repr(str(topology.owner_blob)) + "\n"
        )
        wrapper.chmod(0o700)
        return OwnerClient(
            key_path=topology.key_path,
            transport=LocalGatewayTransport(
                wrapper, trusted_uids=frozenset({os.getuid()})
            ),
            outbox=OwnerOutbox(root / "outbox"),
        )

    def test_signed_response_exit_codes_keep_retry_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "key"
            key.write_bytes(KEY + b"\n")
            key.chmod(0o400)

            class SignedClient:
                def __init__(self, code):
                    self.code = code

                def call(self, _operation, _args, request_id=None):
                    del request_id
                    return build_response(
                        "req-00000000-0000-4000-8000-000000000001",
                        ok=False,
                        code=self.code,
                        error="signed refusal",
                    )

            rpc = RPC.__new__(RPC)
            rpc.client = SignedClient(69)
            with self.assertRaises(UnavailableError):
                rpc.call("ping", {})
            rpc.client = SignedClient(75)
            with self.assertRaises(ConflictError):
                rpc.call("ping", {})

    def test_owner_client_crosses_actual_gateway_ownerd_and_controld(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            topology_root = root / "topology"
            topology_root.mkdir()
            topology = Topology(topology_root)
            try:
                client = self._gateway_client(root, topology)
                for _ in range(3):
                    ping = client.read("ping", {})
                    self.assertTrue(ping.ok)
                    body = json.loads(ping.body)
                    self.assertTrue(body["authority"])
                    self.assertIs(body["pong"], True)
                    self.assertEqual(body["operations"], ["tell", "messages", "interrupt"])
                    self.assertEqual(json.loads(client.read("list", {"state": None, "lane": None, "include_terminal": True}).body), [])

                client_files = [path for path in (root / "outbox").rglob("*") if path.is_file()]
                gateway_files = [path for path in (root / "gateway-receipts").rglob("*") if path.is_file()]
                backend_files = [path for path in (topology_root / "backend-receipts").rglob("*") if path.is_file()]
                self.assertEqual(client_files, [])
                self.assertEqual(gateway_files, [])
                self.assertEqual(backend_files, [])

                _request, submitted = topology.submit(client=client)
                self.assertTrue(any(path.is_file() for path in (root / "outbox").rglob("*")))
                self.assertTrue(any(path.is_file() for path in (root / "gateway-receipts").rglob("*")))
                self.assertTrue(any(path.is_file() for path in (topology_root / "backend-receipts").rglob("*")))
                topology.runner_engine.target_preflight(submitted["task_id"], topology.target_preflight_executor(submitted["task_id"]))
                current = json.loads(client.read("status", {"task_id": submitted["task_id"]}).body)
                approved = client.call("approve", {
                    "task_id": current["task_id"],
                    "packet_sha256": current["packet_sha256"],
                    "expected_seq": current["last_seq"],
                    "expected_status": current["status"],
                })
                self.assertEqual(json.loads(approved.body)["status"], "queued")
                records = topology.owner_engine.ledger.read_verified()
                self.assertIn("task_approved", [record["event"] for record in records])
            finally:
                topology.close()

    def test_expired_exact_mutation_recovers_after_both_response_receipts_are_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            topology_root = root / "topology"
            topology_root.mkdir()
            topology = Topology(topology_root)
            try:
                client = self._gateway_client(root, topology)
                _submit, submitted = topology.submit(client=client)
                topology.runner_engine.target_preflight(
                    submitted["task_id"],
                    topology.target_preflight_executor(submitted["task_id"]),
                )
                current = json.loads(
                    client.read("status", {"task_id": submitted["task_id"]}).body
                )
                request = build_request(
                    "approve",
                    {
                        "task_id": current["task_id"],
                        "packet_sha256": current["packet_sha256"],
                        "expected_seq": current["last_seq"],
                        "expected_status": current["status"],
                    },
                    ttl_seconds=20,
                )
                first = client.send(request)
                self.assertTrue(first.ok, first.error)
                self.assertEqual(json.loads(first.body)["status"], "queued")

                # Simulate commit + loss of every response-side artifact.  The
                # immutable request and backend claim remain, exactly as after
                # a crash between authority commit and gateway delivery.
                (root / "gateway-receipts" / "receipts" / request.request_id[-2:] / f"{request.request_id}.json").unlink()
                (topology_root / "backend-receipts" / "receipts" / request.request_id[-2:] / f"{request.request_id}.json").unlink()
                (root / "outbox" / "responses" / f"{request.request_id}.frame").unlink()
                wait_until_expired(request.expires_at)

                recovered = client.retry(request.request_id)
                self.assertTrue(recovered.ok)
                self.assertEqual(json.loads(recovered.body)["status"], "queued")
                events = [
                    record["event"]
                    for record in topology.owner_engine.ledger.read_verified()
                    if record["task_id"] == submitted["task_id"]
                ]
                self.assertEqual(events.count("task_approved"), 1)
                self.assertEqual(events.count("task_queued"), 1)
            finally:
                topology.close()

    def test_brand_new_expired_handoff_has_zero_cas_or_authority_side_effect(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            topology_root = root / "topology"
            topology_root.mkdir()
            topology = Topology(topology_root)
            try:
                client = self._gateway_client(root, topology)
                task_id = f"task-{uuid.uuid4()}"
                repo = next(iter(topology.registry.repositories))
                archive = build_handoff_archive(
                    task_id=task_id,
                    checkpoint=Checkpoint(
                        goal="continue",
                        done="prepared",
                        remaining="implement",
                        next_step="work",
                        repo=repo,
                        base_sha=BASE_SHA,
                        head_sha=BASE_SHA,
                        branch="main",
                    ),
                    bundle=Bundle(base_sha=BASE_SHA),
                )
                _submit, submitted = topology.submit(
                    client=client,
                    task_id=task_id,
                    request_id="req-" + task_id.removeprefix("task-"),
                    handoff_expected_sha256=archive.blob_sha256,
                    mode="implement",
                    repo=repo,
                )
                state = topology.status(submitted["task_id"])
                request = build_request(
                    "upload_handoff",
                    {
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
                        "repository": repo,
                    },
                    body=archive.data,
                    content_type="application/vnd.ai-link.handoff+json",
                    issued_at=(datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat(timespec="seconds"),
                    ttl_seconds=2,
                )
                response = client.send(request)
                self.assertFalse(response.ok)
                self.assertEqual(response.code, 64)
                self.assertFalse(topology.blob_store.path(archive.blob_sha256).exists())
                self.assertIsNone(
                    RequestReceiptStore(
                        topology_root / "backend-receipts" / "claims"
                    ).get(request.request_id)
                )
                events = [
                    item["event"]
                    for item in topology.owner_engine.ledger.read_verified()
                    if item["task_id"] == task_id
                ]
                self.assertNotIn("handoff_uploaded", events)
            finally:
                topology.close()

    def test_exact_claimed_handoff_recovers_after_expiry_without_duplicate_event(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            topology_root = root / "topology"
            topology_root.mkdir()
            topology = Topology(topology_root)
            try:
                client = self._gateway_client(root, topology)
                task_id = f"task-{uuid.uuid4()}"
                repo = next(iter(topology.registry.repositories))
                archive = build_handoff_archive(
                    task_id=task_id,
                    checkpoint=Checkpoint(
                        goal="continue",
                        done="prepared",
                        remaining="implement",
                        next_step="work",
                        repo=repo,
                        base_sha=BASE_SHA,
                        head_sha=BASE_SHA,
                        branch="main",
                    ),
                    bundle=Bundle(base_sha=BASE_SHA),
                )
                _submit, submitted = topology.submit(
                    client=client,
                    task_id=task_id,
                    request_id="req-" + task_id.removeprefix("task-"),
                    handoff_expected_sha256=archive.blob_sha256,
                    mode="implement",
                    repo=repo,
                )
                state = topology.status(submitted["task_id"])
                request = build_request(
                    "upload_handoff",
                    {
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
                        "repository": repo,
                    },
                    body=archive.data,
                    content_type="application/vnd.ai-link.handoff+json",
                    ttl_seconds=20,
                )
                first = client.send(request)
                self.assertTrue(first.ok, first.error)
                (root / "gateway-receipts" / "receipts" / request.request_id[-2:] / f"{request.request_id}.json").unlink()
                (topology_root / "backend-receipts" / "receipts" / request.request_id[-2:] / f"{request.request_id}.json").unlink()
                (root / "outbox" / "responses" / f"{request.request_id}.frame").unlink()
                wait_until_expired(request.expires_at)
                recovered = client.retry(request.request_id)
                self.assertTrue(recovered.ok)
                events = [
                    item["event"]
                    for item in topology.owner_engine.ledger.read_verified()
                    if item["task_id"] == task_id
                ]
                self.assertEqual(events.count("handoff_uploaded"), 1)
            finally:
                topology.close()

    def test_dropped_reply_restarts_with_exact_staged_frame(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "key"
            key.write_bytes(KEY + b"\n")
            key.chmod(0o400)
            source_root = Path(__file__).resolve().parents[2]
            counter, first, second = root / "count", root / "first", root / "second"
            gateway = root / "gateway"
            gateway.write_text(
                "#!/usr/bin/env python3\n"
                "import pathlib,sys\n"
                f"sys.path.insert(0,{str(source_root)!r})\n"
                "from fleet_marshal.owner_protocol import decode_request,build_response,encode_response\n"
                f"key={KEY!r}\n"
                "raw=sys.stdin.buffer.read(); c=pathlib.Path(" + repr(str(counter)) + ")\n"
                "n=int(c.read_text()) if c.exists() else 0; c.write_text(str(n+1))\n"
                "pathlib.Path(" + repr(str(first)) + " if n==0 else " + repr(str(second)) + ").write_bytes(raw)\n"
                "if n==0: raise SystemExit(69)\n"
                "req=decode_request(raw,key,allow_expired=True)\n"
                "sys.stdout.buffer.write(encode_response(build_response(req.request_id,ok=True,body=b'{}'),key))\n"
            )
            gateway.chmod(0o700)
            transport = LocalGatewayTransport(gateway, trusted_uids=frozenset({os.getuid()}))
            outbox = OwnerOutbox(root / "outbox")
            client = OwnerClient(key_path=key, transport=transport, outbox=outbox)
            request = build_request("ping")
            with self.assertRaises(UnavailableError):
                client.send(request)

            restarted = OwnerClient(key_path=key, transport=transport, outbox=OwnerOutbox(root / "outbox"))
            self.assertTrue(restarted.retry(request.request_id).ok)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(first.read_bytes(), outbox.request(request.request_id))


if __name__ == "__main__":
    unittest.main()
