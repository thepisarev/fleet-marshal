"""ownerd must read the shared node lifecycle log, not its private store.

Regression for 17.12: ownerd could not read the root-owned config, fell back to
/var/lib/ai-link-owner/client and listed a disabled node as active, so every
second lifecycle decision from the owner client was refused as stale.
"""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fleet_marshal.engine import Engine
from fleet_marshal.errors import AiLinkError
from fleet_marshal.ledger import Store

OWNERD = Path(__file__).resolve().parents[1] / "install" / "ownerd.py"


class OwnerdNodeLogTests(unittest.TestCase):
    def test_explicit_dir_wins_even_when_config_is_unreadable(self):
        with tempfile.TemporaryDirectory() as root:
            shared = Path(root) / "shared"
            engine = Engine(store=Store(Path(root) / "private"), registry=Mock(), topology=Mock(), node_state_dir=shared)
            with patch("fleet_marshal.config.load_config", side_effect=AiLinkError("denied")):
                self.assertEqual(engine._node_state_dir(), shared)

    def test_ownerd_defaults_to_the_shared_directory(self):
        spec = importlib.util.spec_from_file_location("ownerd_under_test", OWNERD)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        seen = {}

        class Recorder(Exception):
            pass

        def fake_engine(**kwargs):
            seen.update(kwargs)
            raise Recorder

        args = type("A", (), {"state": tempfile.mkdtemp(), "control": "/nonexistent.sock",
                              "registry": "/nonexistent.json", "receipts": tempfile.mkdtemp(),
                              "blob": "/nonexistent.sock", "node_state": "/var/lib/ai-link"})()
        with patch.object(module, "Engine", side_effect=fake_engine), \
                patch.object(module, "LiveRegistry", return_value=None), \
                patch.object(module, "BrokerBackend", return_value=None), \
                patch.object(module, "ControlLedger", return_value=None):
            with self.assertRaises(Recorder):
                module.build_backend(args)
        self.assertEqual(seen["node_state_dir"], Path("/var/lib/ai-link"))


if __name__ == "__main__":
    unittest.main()
