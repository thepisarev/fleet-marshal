from __future__ import annotations

import importlib.machinery
import importlib.util
import socket
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

from fleet_marshal.blobstore import RequestReceiptStore
from fleet_marshal.owner_backend import OwnerBackend
from fleet_marshal.util import canonical_json

from .harness import PACKAGE_ROOT, TempCase


OWNERD = PACKAGE_ROOT / "install" / "ownerd.py"


def load_ownerd():
    loader = importlib.machinery.SourceFileLoader("fleet_marshal_test_ownerd", str(OWNERD))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


class OwnerDaemonTests(TempCase):
    def test_non_owner_peer_is_refused_before_parsing(self) -> None:
        module = load_ownerd()
        backend = OwnerBackend(self.engine(), receipts=RequestReceiptStore(self.root / "rpc"))
        left, right = socket.socketpair()
        right.sendall(b"not even a request\n")
        right.shutdown(socket.SHUT_WR)
        thread = threading.Thread(
            target=module.handle,
            args=(left, backend),
            kwargs={"owner_uid": 1001, "resolve_uid": lambda _socket: 1002},
        )
        thread.start()
        response = right.recv(8192)
        thread.join(timeout=2)
        right.close()
        self.assertIn(b"ForbiddenError", response)
        self.assertEqual(backend.engine.snapshot(), {})

    def test_caller_hanging_up_before_the_response_is_not_a_crash(self) -> None:
        # A caller can disconnect while the backend is preparing its response.
        module = load_ownerd()

        class SlowBackend:
            def handle(self, _request):
                right.close()  # the caller gives up while the backend works
                return b'{"ok":true}\n'

        left, right = socket.socketpair()
        errors = []
        original_hook = threading.excepthook
        threading.excepthook = lambda args: errors.append(args.exc_type)
        try:
            with unittest.mock.patch.object(module, "read_request", return_value={}):
                thread = threading.Thread(
                    target=module.handle, args=(left, SlowBackend()),
                    kwargs={"owner_uid": 1001, "resolve_uid": lambda _socket: 1001},
                )
                thread.start()
                thread.join(timeout=5)
        finally:
            threading.excepthook = original_hook
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
