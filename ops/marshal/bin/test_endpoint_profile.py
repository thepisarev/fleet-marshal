import json
import runpy
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class EndpointProfileTests(unittest.TestCase):
    def setUp(self):
        self.module = runpy.run_path(str(Path(__file__).with_name("ai-link-remote")))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.directory = root / "bin"
        self.directory.mkdir()
        profile = Path("fleet_marshal/profiles/public.py")
        (root / profile).parent.mkdir(parents=True)
        shutil.copyfile(Path(__file__).resolve().parents[1] / profile, root / profile)
        self.config = self.directory / "private"
        self.path = self.config / "remote-endpoints.json"
        self.load = self.module["installed_endpoints"]
        catalog = patch.dict(self.load.__globals__, load_linux_nodes=lambda **_: {},
                             installation_visible=lambda: True)
        catalog.start()
        self.addCleanup(catalog.stop)

    def install(self):
        self.config.mkdir()
        self.row = {"provider": "codex", "host": "mac-node", "helper": "ai-link-node-transport"}
        self.save()

    def save(self):
        self.path.write_text(json.dumps({"selected-endpoint": self.row}))

    def test_exact_pins(self):
        self.assertEqual(list(self.load(self.directory)), ["mac-node-direct"])
        self.install()
        table = self.load(self.directory)
        self.assertEqual(list(table), ["selected-endpoint"])
        self.assertEqual(table["selected-endpoint"]["gate"], (
            "/usr/bin/sudo", "/usr/local/libexec/ai-link/ai-link-node-transport"))

    def test_rejects_malformed_pins(self):
        self.install()
        for field, value in (("provider", "unknown"), ("host", "../example"),
                             ("helper", "/usr/bin/other")):
            with self.subTest(field=field):
                old = self.row[field]
                self.row[field] = value
                self.save()
                with self.assertRaises(ValueError):
                    self.load(self.directory)
                self.row[field] = old

    def test_refuses_writable_and_indirect_profiles(self):
        self.install()
        for path in (self.config, self.path):
            with self.subTest(path=path):
                original = path.stat().st_mode
                path.chmod(original | 0o020)
                with self.assertRaises(ValueError):
                    self.load(self.directory)
                path.chmod(original)
                target = path.with_suffix(".original")
                path.rename(target)
                path.symlink_to(target)
                with self.assertRaises(ValueError):
                    self.load(self.directory)
                path.unlink()
                target.rename(path)


if __name__ == "__main__":
    unittest.main()
