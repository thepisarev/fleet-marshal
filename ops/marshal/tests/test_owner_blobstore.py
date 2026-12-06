from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from fleet_marshal.blobstore import (
    BlobClient,
    BlobStore,
    RequestReceiptStore,
    parse_blob_request,
)
from fleet_marshal.errors import AiLinkError, ConflictError
from fleet_marshal.owner_protocol import build_response, encode_response
from fleet_marshal.util import canonical_json, sha256


HERE = Path(__file__).resolve().parents[1]
BLOBD_PATH = HERE / "install" / "blobd.py"
REQUEST_ID = "req-12345678-1234-4234-8234-123456789abc"


def load_blobd():
    loader = importlib.machinery.SourceFileLoader("fleet_marshal_test_blobd", str(BLOBD_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


class BlobStoreTests(unittest.TestCase):
    def test_cas_is_immutable_typed_and_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = BlobStore(Path(directory) / "store")
            data = b"one immutable bundle"
            digest = sha256(data)
            first = store.put(data, expected_sha256=digest)
            second = store.put(data, expected_sha256=digest)
            self.assertFalse(first.duplicate)
            self.assertTrue(second.duplicate)
            store.bind_kind(digest, "handoff")
            self.assertTrue(store.has_kind(digest, "handoff"))
            self.assertFalse(store.has_kind(digest, "result"))
            self.assertEqual(store.get(digest), data)
            self.assertEqual(first.path.stat().st_nlink, 1)

    def test_wrong_hash_symlink_and_hardlink_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = BlobStore(Path(directory) / "store")
            with self.assertRaises(AiLinkError):
                store.put(b"bad", expected_sha256="0" * 64)
            data = b"safe"
            digest = sha256(data)
            receipt = store.put(data, expected_sha256=digest)
            alias = receipt.path.with_name("alias")
            os.link(receipt.path, alias)
            try:
                with self.assertRaisesRegex(AiLinkError, "hard link"):
                    store.get(digest)
            finally:
                alias.unlink()

    def test_request_receipt_is_exact_and_conflict_safe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = RequestReceiptStore(Path(directory) / "rpc")
            response = encode_response(
                build_response(REQUEST_ID, ok=True, body=b"{}"), b"k" * 32
            )
            first = store.remember(REQUEST_ID, "1" * 64, response)
            second = store.remember(REQUEST_ID, "1" * 64, response)
            self.assertEqual(first.response, second.response)
            with self.assertRaises(ConflictError):
                store.lookup(REQUEST_ID, "2" * 64)
            with self.assertRaises(ConflictError):
                store.remember(REQUEST_ID, "1" * 64, response + b"x")

    def test_concurrent_identical_receipt_has_one_value(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = RequestReceiptStore(Path(directory) / "rpc")
            response = b"signed response"
            outputs: list[bytes] = []
            errors: list[Exception] = []

            def writer() -> None:
                try:
                    outputs.append(store.remember(REQUEST_ID, "3" * 64, response).response)
                except Exception as error:  # pragma: no cover - assertion below
                    errors.append(error)

            threads = [threading.Thread(target=writer) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(errors, [])
            self.assertEqual(outputs, [response] * 8)


class BlobWireTests(unittest.TestCase):
    def test_parser_refuses_noncanonical_truncated_and_trailing(self) -> None:
        data = b"blob"
        header = {
            "schema_version": 1,
            "op": "put",
            "kind": "handoff",
            "sha256": sha256(data),
            "bytes": len(data),
        }
        self.assertEqual(parse_blob_request(io.BytesIO(canonical_json(header) + b"\n" + data))[1], data)
        with self.assertRaises(AiLinkError):
            parse_blob_request(io.BytesIO(b" " + canonical_json(header) + b"\n" + data))
        with self.assertRaises(AiLinkError):
            parse_blob_request(io.BytesIO(canonical_json(header) + b"\n" + data[:-1]))
        with self.assertRaises(AiLinkError):
            parse_blob_request(io.BytesIO(canonical_json(header) + b"\n" + data + b"x"))

    def test_daemon_roles_and_client_round_trip(self) -> None:
        module = load_blobd()
        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "blob.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(socket_path))
            listener.listen(4)
            daemon = module.BlobDaemon(
                BlobStore(Path(directory) / "store"), owner_uid=1001, runner_uid=1002
            )
            roles = [1001, 1002, 1001, 1002]

            def serve() -> None:
                for role in roles:
                    connection, _ = listener.accept()
                    try:
                        daemon.handle(connection, peer_uid=role)
                    finally:
                        connection.close()

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                client = BlobClient(socket_path)
                data = b"handoff bytes"
                digest = sha256(data)
                put = client.put("handoff", data, expected_sha256=digest)
                self.assertTrue(put.ok)
                self.assertEqual(put.bytes, 0)
                self.assertEqual(put.stored_bytes, len(data))
                get = client.get(digest, "handoff")
                self.assertTrue(get.ok)
                self.assertEqual(get.bytes, len(data))
                self.assertEqual(get.stored_bytes, len(data))
                denied = client.put("artifact", b"x", expected_sha256=sha256(b"x"))
                self.assertFalse(denied.ok)
                self.assertEqual(denied.code, 77)
                wrong_kind = client.get(digest, 'result')
                self.assertFalse(wrong_kind.ok)
                self.assertIn('not registered as kind result', wrong_kind.error)
                thread.join(timeout=5)
            finally:
                listener.close()
            self.assertFalse(thread.is_alive())

    def test_runner_can_verify_saved_results_but_cannot_delete_or_publish_handoffs(self):
        daemon = load_blobd().BlobDaemon
        for kind in ('result', 'artifact'):
            daemon._authorize('runner', 'get', kind)
        for operation, kind in (('delete', 'result'), ('list', 'artifact'), ('put', 'handoff')):
            with self.assertRaisesRegex(Exception, 'runner may not'):
                daemon._authorize('runner', operation, kind)
        for role in ('claude', 'codex', 'agent', 'unknown'):
            for kind in ('result', 'artifact'):
                with self.assertRaisesRegex(Exception, 'may not'):
                    daemon._authorize(role, 'get', kind)


if __name__ == "__main__":
    unittest.main()
