"""Maintenance regression tests using only a local, disposable installation tree."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from unittest.mock import Mock

from fleet_marshal.linux_node_catalog import (
    CATALOG_PATH, LEGACY_DIRECTORY, LEGACY_ENDPOINT, LEGACY_HOST, LINUX_GATE, LINUX_HELPER,
    FORCED_COMMAND, LinuxNode, catalog_document, load_linux_nodes,
)

INSTALL = Path(__file__).resolve().parents[1] / "install"
sys.path.insert(0, str(INSTALL))
from marshal_upgrade import InstallError, Maintenance, Snapshot, reversible


class MaintenanceCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.uid = os.geteuid()
        self.route = {
            "host": "legacy.example.invalid", "port": 22, "user": "ai-link-codex",
            "identity": "/etc/ai-link/transport.key", "known_hosts": "/etc/ai-link/known_hosts",
        }
        self.write(LEGACY_DIRECTORY / (LINUX_HELPER + ".json"), json.dumps({
            "host": LEGACY_HOST, "default_endpoint": LEGACY_ENDPOINT, "endpoint": FORCED_COMMAND,
            "gates": {LEGACY_ENDPOINT: LINUX_GATE},
        }), 0o600)
        self.write(LEGACY_DIRECTORY / (LINUX_GATE + ".json"), json.dumps(self.route), 0o600)

    def write(self, path, content, mode=0o644):
        target = self.root / Path(path).relative_to("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
        target.chmod(mode)
        return target

    def catalog(self):
        return load_linux_nodes(root=self.root, expected_uid=self.uid)

    def test_legacy_route_and_data_survive_upgrade_and_rollback_after_enrollment(self):
        legacy = self.catalog()[LEGACY_HOST]
        if self.uid != 0:
            # On an unprivileged test host the legacy reader only returns
            # transport metadata, just as it does for the runtime service UID.
            self.assertEqual(legacy.endpoint_id, LEGACY_ENDPOINT)
            legacy = LinuxNode(LEGACY_HOST, self.route)
        inventory = self.write("/etc/ai-link/inventory.json", "legacy node and instance IDs")
        registry = self.write("/etc/ai-link/registry.json", "legacy project registry")
        floor = self.write("/etc/ai-link/node-identity-floor.json", "original identity history")
        results = self.write("/var/lib/ai-link/results", "result before upgrade")
        key = self.write("/etc/ai-link/transport.key", "original transport key", 0o600)
        catalog = self.root / CATALOG_PATH.relative_to("/")
        paths = (inventory, registry, catalog)
        older = Snapshot.capture(self.root / "legacy", paths, root=self.root)
        self.write(CATALOG_PATH, json.dumps(catalog_document({LEGACY_HOST: legacy})))
        upgraded = self.catalog()[LEGACY_HOST]
        self.assertEqual((upgraded.lane_id, upgraded.endpoint_id, upgraded.ssh),
                         (legacy.lane_id, legacy.endpoint_id, self.route))
        second = LinuxNode("build", dict(self.route, host="build.example.invalid",
                                        identity="/etc/ai-link/build.key", known_hosts="/etc/ai-link/build.pin"))
        self.write(CATALOG_PATH, json.dumps(catalog_document({LEGACY_HOST: legacy, "build": second})))
        inventory.write_text("legacy plus second node")
        registry.write_text("legacy plus second checkout")
        floor.write_text("identity history for both nodes")
        results.write_text("results before and after upgrade")
        newer = Snapshot.capture(self.root / "current", paths, root=self.root)
        older.apply()

        self.assertFalse(catalog.exists())
        self.assertEqual(self.catalog()[LEGACY_HOST].endpoint_id, LEGACY_ENDPOINT)
        self.assertEqual(inventory.read_text(), "legacy node and instance IDs")
        self.assertEqual(registry.read_text(), "legacy project registry")
        self.assertEqual(floor.read_text(), "identity history for both nodes")
        self.assertEqual(results.read_text(), "results before and after upgrade")
        self.assertEqual(key.read_text(), "original transport key")
        newer.apply()
        self.assertEqual(set(self.catalog()), {LEGACY_HOST, "build"})
        self.assertEqual(inventory.read_text(), "legacy plus second node")

    def test_partial_upgrade_restores_changed_and_new_files(self):
        marker = self.write("/etc/ai-link/linux-node-endpoint.json", "legacy marker", 0o600)
        wrapper = self.write("/usr/local/libexec/ai-link/forced-command", "legacy wrapper", 0o755)
        package = self.root / "usr/local/lib/ai-link/fleet_marshal"
        package.parent.mkdir(parents=True)
        results = self.write("/var/lib/results", "original")
        before = Snapshot.capture(self.root / "legacy", (marker, wrapper, package), root=self.root)

        with self.assertRaisesRegex(RuntimeError, "installer failed"):
            with reversible(before):
                marker.write_text("current marker")
                wrapper.write_text("current wrapper")
                self.write("/usr/local/lib/ai-link/fleet_marshal/__init__.py", "current package")
                results.write_text("new task result")
                raise RuntimeError("installer failed")

        self.assertEqual(marker.read_text(), "legacy marker")
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(wrapper.read_text(), "legacy wrapper")
        self.assertEqual(wrapper.stat().st_mode & 0o777, 0o755)
        self.assertFalse(package.exists())
        self.assertFalse(before.directory.exists())
        self.assertEqual(results.read_text(), "new task result")

    def test_refuses_busy_journal_without_stopping_services(self):
        task = b"task-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        run = Mock(return_value=subprocess.CompletedProcess(
            [], 1, b"", b"journal incompatible: " + task + b" (running)\n",
        ))
        from contextlib import redirect_stderr
        from io import StringIO

        diagnostic = StringIO()
        with redirect_stderr(diagnostic), self.assertRaises(InstallError):
            with Maintenance(run, self.root).frozen_control():
                self.fail("busy installation entered maintenance")
        self.assertIn(task.decode(), diagnostic.getvalue())
        self.assertEqual(run.call_count, 1)
        self.assertIn("--require-idle", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()


class InventoryGroupCase(unittest.TestCase):
    """The first release wrote inventory files root:root; upgrade adopts the ai-link group."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.files = tuple(self.directory / name for name in ("inventory.json", "node-identity-floor.json"))
        import marshal_upgrade
        self.module = marshal_upgrade
        patcher = unittest.mock.patch.object(marshal_upgrade, "INVENTORY_GROUP_FILES", self.files)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.group = Mock(gr_gid=4242)
        patcher = unittest.mock.patch("grp.getgrnam", return_value=self.group)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stat(self, uid=0, gid=0, mode=0o100644, nlink=1):
        return Mock(st_uid=uid, st_gid=gid, st_mode=mode, st_nlink=nlink)

    def adopt(self, info):
        for path in self.files:
            path.write_text("{}")
        with unittest.mock.patch.object(self.module.os, "fstat", return_value=info), \
                unittest.mock.patch.object(self.module.os, "fchown") as fchown:
            self.module.adopt_inventory_group()
        return fchown

    def test_root_group_files_move_to_ai_link(self):
        fchown = self.adopt(self.stat())
        self.assertEqual([call.args[1:] for call in fchown.call_args_list], [(0, 4242), (0, 4242)])

    def test_already_adopted_files_are_left_alone(self):
        self.adopt(self.stat(gid=4242)).assert_not_called()

    def test_missing_files_are_skipped(self):
        with unittest.mock.patch.object(self.module.os, "fchown") as fchown:
            self.module.adopt_inventory_group()
        fchown.assert_not_called()

    def test_unexpected_owner_mode_or_links_refuse(self):
        for info in (self.stat(uid=1000), self.stat(mode=0o100664), self.stat(gid=7), self.stat(nlink=2)):
            with self.subTest(info=info), self.assertRaises(InstallError):
                self.adopt(info)
