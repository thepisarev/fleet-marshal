"""Coordinator enrollment with a disposable journal and substituted system commands."""

import base64
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from fleet_marshal.inventory import load_inventory
from fleet_marshal.inventory_source import agent_entry
from fleet_marshal.linux_node_catalog import parse_linux_nodes
from fleet_marshal.node_add_protocol import InstallError, host_pin, receipt_bytes

SOURCE = Path(__file__).resolve().parents[1] / "install/marshal_node_add.py"
SPEC = importlib.util.spec_from_file_location("marshal_node_add", SOURCE)
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)


def public_key(byte):
    fields = (b"ssh-ed25519", byte * 32)
    wire = b"".join(struct.pack(">I", len(field)) + field for field in fields)
    return b"ssh-ed25519 " + base64.b64encode(wire)


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        constants = {
            name: self.root / filename
            for name, filename in {
                "CATALOG_PATH": "linux-nodes.json", "REGISTRY": "registry.json",
                "SYSTEM_SERVED_LANES_PATH": "served-lanes.json",
                "SYSTEM_INVENTORY_PATH": "inventory.json",
                "SYSTEM_ACTIVATION_JOURNAL_PATH": "activation.json",
                "DESCRIPTOR": "node-add.json", "SSH_DIR": "ssh",
                "PROFILE": "coordinator-install.json",
                "PENDING_CATALOG_PATH": "pending-catalog.json",
            }.items()
        }
        constants["SSH_DIR"].mkdir()
        replacements = patch.multiple(PUBLISH, **constants)
        replacements.start()
        self.addCleanup(replacements.stop)
        PUBLISH.write_file(PUBLISH.DESCRIPTOR, PUBLISH.json_bytes({"release_sha": "a" * 40}), 0o644)
        PUBLISH.write_file(PUBLISH.PROFILE, PUBLISH.json_bytes({"hosts": {"mac_host": "custom-mac"}}), 0o644)
        PUBLISH.write_file(PUBLISH.REGISTRY, PUBLISH.json_bytes({
            "schema_version": 1,
            "repositories": {"demo": {"hosts": {"operator-src": {
                "path": "/home/marshal-operator/projects/demo",
                "remote": "https://github.com/example/demo.git",
            }}}},
        }), 0o644)
        PUBLISH.write_file(PUBLISH.SYSTEM_SERVED_LANES_PATH,
                           PUBLISH.json_bytes({"schema_version": 1, "lanes": []}), 0o644)
        earlier = agent_entry(route="saved-route", transport="ssh", endpoint="earlier-ssh",
                              description="existing executor", capacity=3)
        earlier["authority_epoch"] = 3
        self.previous = {"schema_version": 2, "generation": 4,
                         "nodes": {"earlier": {"platform": "linux", "agents": {"codex": earlier}}}}
        PUBLISH.write_file(PUBLISH.SYSTEM_INVENTORY_PATH, PUBLISH.json_bytes(self.previous), 0o644)
        patches = patch.multiple(
            PUBLISH,
            load_linux_nodes=lambda **options: parse_linux_nodes(json.loads(PUBLISH.CATALOG_PATH.read_bytes()), **options)
            if PUBLISH.CATALOG_PATH.exists() else {},
        )
        patches.start()
        self.addCleanup(patches.stop)
        self.commands = []
        self.units = {PUBLISH.CONTROL, PUBLISH.OWNER_SOCKET, PUBLISH.RUNNER}
        self.coordinator = PUBLISH.Coordinator(state=self.state)
        self.coordinator.call = self.call
        self.coordinator.stage_command = self.stage
        self.coordinator.active_units = lambda: [unit for unit in PUBLISH.UNITS if unit in self.units]
        self.coordinator.health = lambda node: self.commands.append(("health", node.endpoint_id))
        self.coordinator.credentials = self.credentials
        self.coordinator.keypair = lambda path, **kw: public_key(b"s" if path.name == "signing" else b"t")

    def request(self, name, *, key=b"h"):
        host = f"{name}.example.invalid"
        return {
            "name": name, "host": host, "port": 2222, "login": "admin",
            "release_sha": "a" * 40,
            "repo": ["demo", "https://github.com/example/demo.git", "b" * 40],
            "known_hosts": host_pin(host, 2222, public_key(key)).decode(),
        }

    def invoke(self, action, request, **items):
        with PUBLISH.locked(self.state):
            return self.coordinator.dispatch({"action": action, "request": request, **items})

    def credentials(self, request, node, journal):
        self.coordinator.ensure_file(Path(node.ssh["known_hosts"]), request["known_hosts"].encode(), 0o600)

    def call(self, args):
        command, action, *units = args
        self.assertEqual(command, "systemctl")
        self.commands.append(tuple(args))
        if action == "stop":
            if PUBLISH.RUNNER in units:
                self.assertIn(PUBLISH.CONTROL, self.units)
            self.units.difference_update(units)
        elif action == "is-active":
            self.assertEqual(units[0], "--quiet")
            self.assertIn(units[1], self.units)
        else:
            self.assertEqual(action, "start")
            self.units.update(units)

    def stage(self, *args):
        if args == ("source",):
            return json.loads(PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes())
        if args[0] == "--candidate-catalog":
            _, catalog, action, source = args
            parse_linux_nodes(json.loads(catalog.read_bytes()))
            self.commands.append((action, source))
            if action == "stage":
                inventory = load_inventory(source)
                return {"staged": str(source), "generation_id": inventory.generation_id}
            self.assertEqual(action, "validate")
            return {}
        action, source, expect, previous = args
        self.assertEqual((action, expect), ("activate", "--expect-live"))
        self.assertEqual(self.units, set())
        self.assertEqual(load_inventory(PUBLISH.SYSTEM_INVENTORY_PATH).generation_id, previous)
        self.assertTrue(PUBLISH.CATALOG_PATH.exists())
        restored = Path(source).read_bytes()
        PUBLISH.write_file(PUBLISH.SYSTEM_INVENTORY_PATH, restored, 0o644)
        return {}

    def receipt(self, request, *, key=b"h"):
        result = self.invoke("prepare", request)
        return PUBLISH.encode(receipt_bytes(
            request["host"], request["port"], public_key(key), node_name=request["name"],
            release_sha=request["release_sha"], enrollment_sha=result["enrollment_sha"],
            platform=request.get("platform", "linux"),
        ))

    def test_rejects_wrong_pin_and_changed_inputs(self):
        request = self.request("office")
        receipt = self.receipt(request, key=b"x")
        with self.assertRaisesRegex(InstallError, "differs from the approved SSH pin"):
            self.invoke("publish", request, receipt=receipt)
        with self.assertRaisesRegex(InstallError, "inputs differ"):
            self.invoke("prepare", self.request("office", key=b"x"))
        self.assertFalse(PUBLISH.CATALOG_PATH.exists())
        self.assertEqual(self.commands, [])

    def test_custom_control_hosts_are_reserved_before_enrollment(self):
        with self.assertRaisesRegex(ValueError, "collides with installed name"):
            self.invoke("prepare", self.request("custom-mac"))
        self.assertEqual(self.commands, [])

    def test_publication_retry_keeps_candidate_and_restores_prior_services(self):
        previous_node = self.coordinator.route(self.request("earlier"))
        catalog_before = PUBLISH.json_bytes({
            "schema_version": 1, "nodes": {"earlier": previous_node.ssh},
        })
        PUBLISH.write_file(PUBLISH.CATALOG_PATH, catalog_before, 0o644)
        request = self.request("office")
        receipt = self.receipt(request)
        live_before = PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes()
        registry_before = PUBLISH.REGISTRY.read_bytes()
        units_before = self.units.copy()
        actual_write = PUBLISH.write_file

        def fail_registry_once(path, data, mode, **kwargs):
            if path == PUBLISH.REGISTRY:
                raise OSError("injected publication failure")
            actual_write(path, data, mode, **kwargs)

        with patch.object(PUBLISH, "write_file", side_effect=fail_registry_once):
            with self.assertRaisesRegex(OSError, "injected publication failure"):
                self.invoke("publish", request, receipt=receipt)

        journal = PUBLISH.Journal(self.state / "office").data
        self.assertEqual(journal["phase"], "receipt-recorded")
        self.assertEqual(PUBLISH.CATALOG_PATH.read_bytes(), catalog_before)
        self.assertEqual(PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes(), live_before)
        self.assertEqual(PUBLISH.REGISTRY.read_bytes(), registry_before)
        self.assertEqual(self.units, units_before)
        self.assertEqual(self.invoke("prepare", request), {"status": "receipt-recorded", "receipt": receipt})

        result = self.invoke("publish", request, receipt=receipt)
        live = json.loads(PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes())
        self.assertEqual(result, {"status": "connected", "generation_id": journal["generation_id"]})
        self.assertEqual(live["generation"], 5)
        self.assertEqual(live["nodes"]["earlier"], self.previous["nodes"]["earlier"])
        self.assertEqual(live["nodes"]["office"]["agents"]["codex"], journal["entry"])
        catalog = json.loads(PUBLISH.CATALOG_PATH.read_bytes())
        self.assertEqual(catalog["schema_version"], 2)
        installed = parse_linux_nodes(catalog)
        self.assertEqual(installed["earlier"].route_digest, previous_node.route_digest)
        self.assertEqual(installed["earlier"].allowed_signers, previous_node.allowed_signers)
        self.assertEqual(installed["earlier"].ssh, previous_node.ssh)
        self.assertEqual(self.units, units_before)
        self.assertEqual(self.invoke("prepare", request), {"status": "already-connected"})
        self.assertEqual(PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes(), PUBLISH.json_bytes(live))

    def test_mac_activation_rolls_back_and_retries_with_same_identity(self):
        request = {**self.request("studio"), "platform": "macos"}
        receipt = self.receipt(request)
        before = {path: path.read_bytes() for path in (
            PUBLISH.REGISTRY, PUBLISH.SYSTEM_SERVED_LANES_PATH, PUBLISH.SYSTEM_INVENTORY_PATH)}
        units = self.units.copy()
        with patch.object(self.coordinator, "stage_command", wraps=self.stage) as stage:
            def fail_activate(*args):
                if args[0] == "activate":
                    raise InstallError("injected activation failure")
                return self.stage(*args)
            stage.side_effect = fail_activate
            with self.assertRaisesRegex(InstallError, "injected activation failure"):
                self.invoke("publish", request, receipt=receipt)
        self.assertFalse(PUBLISH.CATALOG_PATH.exists())
        self.assertEqual({path: path.read_bytes() for path in before}, before)
        self.assertEqual(self.units, units)
        journal = PUBLISH.Journal(self.state / "studio").data
        self.assertEqual(journal["phase"], "receipt-recorded")
        self.assertEqual(self.invoke("publish", request, receipt=receipt)["status"], "connected")
        installed = parse_linux_nodes(json.loads(PUBLISH.CATALOG_PATH.read_bytes()))["studio"]
        self.assertEqual(installed.platform, "macos")
        self.assertEqual(installed.ssh["user"], "marshal")
        self.assertEqual(json.loads(PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes())["nodes"]["studio"],
                         {"platform": "darwin", "agents": {"codex": journal["entry"]}})
        registry = json.loads(PUBLISH.REGISTRY.read_bytes())
        self.assertEqual(registry["repositories"]["demo"]["hosts"]["studio"]["path"],
                         "/private/var/db/marshal/mac-node/projects/demo")
        self.assertEqual(self.invoke("prepare", request), {"status": "already-connected"})
        with self.assertRaisesRegex(InstallError, "already has a named Mac"):
            self.invoke("prepare", {**self.request("second"), "platform": "macos"})

    def test_concurrent_publications_take_distinct_successive_generations(self):
        requests = [self.request("office"), self.request("forge")]
        receipts = [self.receipt(request) for request in requests]
        start = threading.Barrier(len(requests))

        def publish(pair):
            request, receipt = pair
            start.wait(timeout=2)
            return self.invoke("publish", request, receipt=receipt)["generation_id"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            generations = set(pool.map(publish, zip(requests, receipts)))
        self.assertEqual({generation.split("-")[1] for generation in generations}, {"5", "6"})
        live = json.loads(PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes())
        self.assertEqual(set(live["nodes"]), {"earlier", "office", "forge"})
        self.assertEqual(live["nodes"]["earlier"], self.previous["nodes"]["earlier"])

    def test_renamed_coordinator_finishes_pending_enrollment_with_original_receipt(self):
        request = self.request("office")
        receipt = self.receipt(request)
        release = self.root / "ops/ai-link"
        shutil.copytree(SOURCE.parents[1] / "fleet_marshal", release / "ai_link",
                        ignore=shutil.ignore_patterns("__pycache__"))
        helper = release / "install/marshal_node_add.py"
        helper.parent.mkdir()
        helper.write_text(SOURCE.read_text().replace('PACKAGE_NAME = "fleet_marshal"', 'PACKAGE_NAME = "ai_link"'))
        spec = importlib.util.spec_from_file_location("legacy_node_add", helper)
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules), patch.object(sys, "path", list(sys.path)):
            spec.loader.exec_module(module)
            self.assertEqual(module.read_receipt.__module__, "ai_link.node_add_protocol")
            for name in ("DESCRIPTOR", "PROFILE", "REGISTRY", "CATALOG_PATH", "SYSTEM_SERVED_LANES_PATH",
                         "SYSTEM_INVENTORY_PATH", "SYSTEM_ACTIVATION_JOURNAL_PATH", "SSH_DIR",
                         "PENDING_CATALOG_PATH", "load_linux_nodes"):
                setattr(module, name, getattr(PUBLISH, name))
            candidate = module.Coordinator(state=self.state)
            for name in ("call", "stage_command", "active_units", "health", "credentials", "keypair"):
                setattr(candidate, name, getattr(self.coordinator, name))
            current = self.coordinator
            self.coordinator = candidate
            original = self.invoke("prepare", request)
            self.coordinator = current
            self.assertEqual(self.invoke("prepare", request), original)
            self.assertEqual(self.invoke("publish", request, receipt=receipt)["status"], "connected")
        journal = PUBLISH.Journal(self.state / "office").data
        self.assertEqual(journal["request"]["release_sha"], request["release_sha"])
        self.assertEqual(journal["enrollment_sha"], original["enrollment_sha"])
        self.assertEqual(journal["receipt"], receipt)

    def test_completed_enrollment_survives_release_change_without_a_new_generation(self):
        request = self.request("office")
        self.invoke("publish", request, receipt=self.receipt(request))
        catalog = PUBLISH.CATALOG_PATH.read_bytes()
        inventory = PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes()
        journal_path = self.state / "office" / "state.json"
        journal = journal_path.read_bytes()
        new_release = "c" * 40
        PUBLISH.write_file(PUBLISH.DESCRIPTOR, PUBLISH.json_bytes({"release_sha": new_release}), 0o644)
        request = {**request, "release_sha": new_release}
        self.assertEqual(self.invoke("prepare", request), {"status": "already-connected"})
        self.assertEqual(PUBLISH.CATALOG_PATH.read_bytes(), catalog)
        self.assertEqual(PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes(), inventory)
        self.assertEqual(journal_path.read_bytes(), journal)

    def test_health_requires_runner_sudo_and_the_expected_endpoint_identity(self):
        node = self.coordinator.route(self.request("office"))
        coordinator = PUBLISH.Coordinator(state=self.state)

        def call(command, *, input):
            self.assertEqual(command[:7], ["runuser", "-u", "ai-link-runner", "--",
                                          "/usr/bin/sudo", "-n", "--"])
            self.assertEqual(command[-1], f"/usr/local/libexec/ai-link/{PUBLISH.LINUX_HELPER}")
            frame = json.loads(input)
            self.assertTrue(frame["pending_health"])
            self.assertEqual(frame["verb"], "health")
            self.assertEqual(frame["endpoint"], node.endpoint_id)
            self.assertIsNone(frame["capability"])
            catalog = parse_linux_nodes(json.loads(PUBLISH.PENDING_CATALOG_PATH.read_bytes()))
            self.assertEqual(catalog, {node.host_id: node})
            return PUBLISH.json_bytes({"host": node.host_id, "endpoint": "different-ssh", "codex_rc": 0})

        coordinator.call = call
        with self.assertRaisesRegex(InstallError, "expected Codex executor"):
            coordinator.health(node)
        self.assertFalse(PUBLISH.PENDING_CATALOG_PATH.exists())

    def test_lost_activation_response_uses_the_live_generation(self):
        request = self.request("office")
        receipt = self.receipt(request)
        active = self.units.copy()

        def stage(*args):
            result = self.stage(*args)
            if args[0] == "activate":
                raise InstallError("lost activation response")
            return result

        self.coordinator.stage_command = stage
        result = self.invoke("publish", request, receipt=receipt)
        self.assertEqual(result["generation_id"], load_inventory(PUBLISH.SYSTEM_INVENTORY_PATH).generation_id)
        self.assertEqual(self.units, active)
        self.assertEqual(self.invoke("prepare", request), {"status": "already-connected"})


if __name__ == "__main__":
    unittest.main()
