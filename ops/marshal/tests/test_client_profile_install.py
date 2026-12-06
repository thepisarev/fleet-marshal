"""A node gets this installation's client routing only when its profile names it (P3)."""

import importlib.machinery
import importlib.util
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
HELPER = PACKAGE_ROOT / "install" / "pro-endpoint-transaction.py"
CLIENT_DIR = "fixture/client-profile"
CLIENT_FILES = {
    f"{CLIENT_DIR}/installation-marker": b"require client routing\n",
    f"{CLIENT_DIR}/client.json": b"{}\n",
}


def load_helper():
    loader = importlib.machinery.SourceFileLoader("pro_transaction_client_profile", str(HELPER))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    spec.loader.exec_module(module)
    return module


class ClientProfileSourceTests(unittest.TestCase):
    def setUp(self):
        self.helper = load_helper()
        self.read = []

    def sources(self, **profile):
        def read_source(path, _uid):
            relative = Path(path).relative_to(PACKAGE_ROOT.parent.parent).as_posix()
            self.read.append(relative)
            if relative in CLIENT_FILES:
                return CLIENT_FILES[relative]
            return Path(path).read_bytes()

        arguments = SimpleNamespace(
            repo_root=str(PACKAGE_ROOT.parent.parent), test_mode=True,
            install_profile={"registry_source": "ops/marshal/registry.example.json", **profile})
        return self.helper.agent_client_sources(arguments, read_source)

    def test_without_a_client_profile_no_routing_is_installed(self):
        _alink, marker, client, *_ = self.sources()
        self.assertIsNone(marker)
        self.assertIsNone(client)
        self.assertTrue(CLIENT_FILES.keys().isdisjoint(self.read))

    def test_a_named_client_profile_is_read_from_the_checkout(self):
        with patch("install_profile.checkout_profile", side_effect=AssertionError):
            _alink, marker, client, *_ = self.sources(client_profile_dir=CLIENT_DIR)
        self.assertEqual(client, CLIENT_FILES[f"{CLIENT_DIR}/client.json"])
        self.assertEqual(marker, CLIENT_FILES[f"{CLIENT_DIR}/installation-marker"])

    def test_a_legacy_profile_without_the_field_keeps_its_routing(self):
        with patch("install_profile.checkout_profile", return_value={"client_profile_dir": CLIENT_DIR}):
            _alink, marker, client, *_ = self.sources(legacy_runtime=True)
        self.assertEqual(client, CLIENT_FILES[f"{CLIENT_DIR}/client.json"])
        self.assertEqual(marker, CLIENT_FILES[f"{CLIENT_DIR}/installation-marker"])

    def test_legacy_profile_refuses_to_drop_routing_when_defaults_are_absent(self):
        with patch("install_profile.checkout_profile", return_value={}), self.assertRaisesRegex(
                self.helper.Refusal, "legacy mac-node profile requires client_profile_dir"):
            self.sources(legacy_runtime=True)

    def test_the_directory_must_stay_inside_the_checkout(self):
        for bad in ("/etc", "ops/../../etc", "ops//x", 7):
            with self.subTest(bad=bad), self.assertRaisesRegex(
                    self.helper.Refusal, "checkout-relative directory"):
                self.sources(client_profile_dir=bad)


if __name__ == "__main__":
    unittest.main()
