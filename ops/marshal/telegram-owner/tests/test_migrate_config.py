from __future__ import annotations

import http.client
import io
import json
import os
import tempfile
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


MIGRATOR = Path(__file__).resolve().parents[1] / "cutover/migrate_config.py"
spec = spec_from_file_location("telegram_owner_migrate_config", MIGRATOR)
migrate = module_from_spec(spec)
spec.loader.exec_module(migrate)


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config_path = self.root / "telegram-owner.json"
        self.token_path = self.root / "telegram-owner.token"
        self.enterContext(mock.patch.object(migrate.os, "geteuid", return_value=0))
        self.enterContext(mock.patch.object(
            migrate.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        ))
        # The portable fixture uses a user-owned directory in place of /etc/ai-link.
        self.enterContext(mock.patch.object(
            migrate, "open_destination_directory", side_effect=lambda path: os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        ))

    def run_import(self, token, ids, *options):
        payload = json.dumps({"token": token, "allowed_user_ids": ids}).encode()
        argv = [
            str(MIGRATOR), "import-owner", "--config", str(self.config_path),
            "--token", str(self.token_path), "--expected-username", "ExampleBot", *options,
        ]
        with mock.patch.object(migrate.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(payload))), mock.patch.object(
            migrate.sys, "argv", argv
        ), mock.patch.object(migrate.sys, "stdout", io.StringIO()):
            return migrate.main()

    def test_repeated_import_preserves_both_allowlists_and_custom_settings(self):
        identity = {"id": 123, "username": "ExampleBot"}
        with mock.patch.object(migrate, "telegram_identity", return_value=identity) as get_identity:
            self.assertEqual(self.run_import("123:initial", [20, 10]), 0)
            config = json.loads(self.config_path.read_bytes())
            self.assertEqual(config["allowed_user_ids"], [10, 20])
            self.assertEqual(config["allowed_chat_ids"], [10, 20])
            config.update(allowed_user_ids=[22], allowed_chat_ids=[33], watch_interval=11, poll_timeout=15)
            customized = json.dumps(config, indent=4).encode() + b"\n"
            self.config_path.chmod(0o600)
            self.config_path.write_bytes(customized)

            with self.assertRaisesRegex(SystemExit, "--replace-existing"):
                self.run_import("123:retry", [55])

            get_identity.assert_called_once_with("123:initial")
            self.assertEqual(self.config_path.read_bytes(), customized)
            self.assertEqual(self.token_path.read_bytes(), b"123:initial\n")

            self.assertEqual(self.run_import("123:retry", [55], "--replace-existing"), 0)
            config = json.loads(self.config_path.read_bytes())
            self.assertEqual(config["allowed_user_ids"], [55])
            self.assertEqual(config["allowed_chat_ids"], [55])
            self.assertEqual(config["watch_interval"], 5)
            self.assertEqual(self.token_path.read_bytes(), b"123:retry\n")

    def test_import_rechecks_destination_after_identity_lookup(self):
        def complete_other_import(_token):
            self.config_path.write_bytes(b'{"allowed_user_ids":[22], "allowed_chat_ids":[33]}\n')
            self.token_path.write_bytes(b"123:other-import\n")
            return {"id": 123, "username": "ExampleBot"}

        with mock.patch.object(migrate, "telegram_identity", side_effect=complete_other_import):
            with self.assertRaisesRegex(SystemExit, "--replace-existing"):
                self.run_import("123:retry", [55])
        self.assertEqual(json.loads(self.config_path.read_bytes()), {"allowed_user_ids": [22], "allowed_chat_ids": [33]})
        self.assertEqual(self.token_path.read_bytes(), b"123:other-import\n")

    def test_malformed_identity_url_never_exposes_token(self):
        secret = "123:never-print-this"
        for method, failure in (
            ("Request", ValueError(f"invalid request for {secret}")),
            ("urlopen", http.client.InvalidURL(f"invalid request for {secret}")),
        ):
            with self.subTest(method=method), mock.patch.object(migrate.urllib.request, method, side_effect=failure):
                with self.assertRaisesRegex(SystemExit, "cannot validate Telegram bot identity") as caught:
                    migrate.telegram_identity(secret)
                self.assertNotIn(secret, str(caught.exception))
                self.assertTrue(caught.exception.__suppress_context__)
