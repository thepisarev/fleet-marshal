"""Coordinator enrollment with a disposable journal and substituted system commands."""

import base64
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fleet_marshal import agent_node_grants
from fleet_marshal.inventory import load_inventory, to_agents_document
from fleet_marshal.inventory_source import agent_entry
from fleet_marshal.linux_node_catalog import parse_linux_nodes
from fleet_marshal.node_add import diagnostic
from fleet_marshal.node_add_protocol import InstallError, host_pin, parse_enrollment, receipt_bytes
from fleet_marshal.nodes import NodeAdmin, NodeLog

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
                "SYSTEM_SERVED_LANES_PATH": "served-lanes.json", "NODE_AGENT_LANES_PATH": "node-agent-lanes.json",
                "SYSTEM_INVENTORY_PATH": "inventory.json",
                "SYSTEM_ACTIVATION_JOURNAL_PATH": "activation.json",
                "DESCRIPTOR": "node-add.json", "SSH_DIR": "ssh",
                "PROFILE": "coordinator-install.json",
                "PENDING_CATALOG_PATH": "pending-catalog.json", "QUALIFICATIONS": "qualifications",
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
        self.coordinator.health = lambda node: self.commands.append(("health", next(iter(node.routes.values())).endpoint_id))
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

    def test_test_stand_floor_is_bound_to_the_prepared_enrollment(self):
        request = self.request("worker")
        for invalid in (None, True, 255, "256"):
            with self.subTest(invalid=invalid), self.assertRaises(InstallError):
                self.invoke("prepare", {**request, "min_mem_available_mib": invalid})
        request["min_mem_available_mib"] = 256
        prepared = self.invoke("prepare", request)
        enrollment = parse_enrollment(base64.b64decode(prepared["enrollment"]))
        self.assertEqual(enrollment.min_mem_available_mib, 256)
        self.assertEqual(self.invoke("prepare", request), prepared)
        with self.assertRaisesRegex(InstallError, "differ from the recorded request"):
            self.invoke("prepare", {**request, "min_mem_available_mib": 512})

    def test_claude_test_api_and_admin_identity_survive_prepare(self):
        request = {**self.request("office"), "agent": "claude", "fake_api": True}
        with self.assertRaisesRegex(InstallError, "requires a Linux Claude test stand"):
            self.invoke("prepare", request)
        request["min_mem_available_mib"] = 256
        prepared = self.invoke("prepare", request, admin_identity="/tmp/original.key")
        enrollment = parse_enrollment(base64.b64decode(prepared["enrollment"]))
        self.assertTrue(enrollment.fake_api)
        self.assertEqual(enrollment.min_mem_available_mib, 256)
        with self.assertRaisesRegex(InstallError, "differ from the recorded request"):
            self.invoke("prepare", {k: v for k, v in request.items() if k != "fake_api"})
        cancel = {"action": "abandon-prepare", "name": "office"}
        attempt = self.coordinator.dispatch(cancel)
        self.assertEqual(attempt["request"]["admin_identity"], "/tmp/original.key")
        finish = {"action": "abandon-finish", "name": "office", "ticket": attempt["ticket"]}
        with self.assertRaisesRegex(InstallError, "Node cleanup must be verified"):
            self.coordinator.dispatch({**finish, "node_cleanup": "different-enrollment"})
        journal = self.state / "office.claude"
        self.assertEqual(PUBLISH.Journal(journal).data["phase"], "abandoning")
        self.assertEqual(self.coordinator.dispatch(cancel), attempt)
        self.assertEqual(self.coordinator.dispatch({**finish, "node_cleanup": "removed"}), {"status": "abandoned"})

    def credentials(self, request, node, journal):
        self.coordinator.ensure_file(Path(node.route(request.get("agent", "codex")).ssh["known_hosts"]), request["known_hosts"].encode(), 0o600)

    def call(self, args):
        command, action, *units = args
        self.assertEqual(command, "systemctl")
        self.commands.append(tuple(args))
        if action == "stop":
            if PUBLISH.RUNNER in units:
                self.assertIn(PUBLISH.CONTROL, self.units)
            self.units.difference_update(units)
            if {PUBLISH.CONTROL, PUBLISH.OWNER_SOCKET}.intersection(units):
                self.units.discard(PUBLISH.TELEGRAM_OWNER)
        elif action == "is-active":
            self.assertEqual(units[0], "--quiet")
            self.assertIn(units[1], self.units)
        else:
            self.assertEqual(action, "start")
            if PUBLISH.TELEGRAM_OWNER in units:
                self.assertTrue({PUBLISH.CONTROL, PUBLISH.OWNER_SOCKET} <= self.units)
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
            platform=request.get("platform", "linux"), agent=request.get("agent", "codex"),
        ))

    def test_prepared_claude_can_retry_with_cli_install(self):
        request = {**self.request("office"), "agent": "claude", "share_login": "alice"}
        first = self.invoke("prepare", request)
        retry = self.invoke("prepare", {**request, "install_cli": True})
        self.assertNotEqual(first["enrollment_sha"], retry["enrollment_sha"])
        self.assertEqual(self.coordinator.dispatch({"action": "claude-admin", "name": "office"}),
                         {k: request[k] for k in ("host", "port", "login", "known_hosts", "share_login")})
        with self.assertRaisesRegex(InstallError, "differ"):
            self.invoke("prepare", {**request, "share_login": "bob", "install_cli": True})

    def test_codex_install_retry_and_publication_preserve_existing_claude_pair(self):
        name = "office"
        request = self.request(name)
        claude_request = {**request, "agent": "claude", "source_history": True}
        self.invoke("publish", claude_request, receipt=self.receipt(claude_request))
        claude = PUBLISH.load_linux_nodes()[name].route("claude")
        claude_paths = [Path(claude.ssh["known_hosts"]), self.state / "office.claude/state.json"]
        before = {path: path.read_bytes() for path in claude_paths}

        codex_request = {**request, "install_cli": True}
        lookup = {"action": "lookup", **{key: request[key] for key in ("name", "host", "port")}}
        self.assertEqual(self.coordinator.dispatch(lookup)["known_hosts"], request["known_hosts"])
        prepared = self.invoke("prepare", codex_request)
        self.assertTrue(parse_enrollment(base64.b64decode(prepared["enrollment"])).install_cli)
        admin = self.coordinator.dispatch({"action": "codex-admin", "name": name})
        self.assertEqual(admin["login"], request["login"])
        self.assertEqual(admin["known_hosts"], request["known_hosts"])
        self.assertEqual(self.invoke("prepare", codex_request), prepared)
        self.invoke("publish", codex_request, receipt=self.receipt(codex_request))

        node = PUBLISH.load_linux_nodes()[name]
        self.assertEqual(node.route("claude"), claude)
        self.assertEqual({path: path.read_bytes() for path in claude_paths}, before)
        location = PUBLISH.load_registry(PUBLISH.REGISTRY).host("demo", name)
        self.assertEqual(location["path"], "/var/lib/ai-link-codex/projects/demo")
        self.assertEqual(location["source_pack_agents"], ["claude"])

        def health(single):
            agent, = single.agents
            route = single.route(agent)
            return {"host": name, "endpoint": route.endpoint_id, "last_sweep": {"removed": 1, "bytes": 42}}

        with patch.object(self.coordinator, "routed_health", side_effect=health):
            report = self.coordinator.dispatch({"action": "sweep-status", "name": name})
        self.assertEqual(set(report["agents"]), {"codex", "claude"})
        self.assertEqual(report["agents"]["claude"]["last_sweep"], {"removed": 1, "bytes": 42})

    def test_closed_agents_preserve_codex_inventory_and_signer(self):
        request = self.request("office")
        self.invoke("publish", request, receipt=self.receipt(request))
        self.assertEqual(self.coordinator.dispatch({"action": "address", "name": "office"}),
                         {"host": request["host"], "port": request["port"]})
        codex = PUBLISH.load_linux_nodes()["office"].route("codex")
        before = {path: path.read_bytes() for path in (
            PUBLISH.REGISTRY, PUBLISH.SYSTEM_SERVED_LANES_PATH, PUBLISH.SYSTEM_INVENTORY_PATH)}
        commands = list(self.commands)
        for agent in ("antigravity",):
            lookup = {field: request[field] for field in ("name", "host", "port")}
            lookup.update(action="lookup", agent=agent)
            self.assertEqual(self.coordinator.dispatch(lookup),
                             {"status": "recorded", "known_hosts": request["known_hosts"]})
            with self.assertRaisesRegex(InstallError, "differs from the installed route"):
                self.coordinator.dispatch({**lookup, "port": 22})
            pair = {**request, "agent": agent}
            self.assertEqual(self.invoke("publish", pair, receipt=self.receipt(pair))["status"], "enrolled-closed")
            self.assertEqual(self.invoke("prepare", pair)["status"], "enrolled-closed")
            node = PUBLISH.load_linux_nodes()["office"]
            route = node.route(agent)
            self.assertEqual(node.route("codex"), codex)
            self.assertEqual(route.ssh["user"], "ai-link-" + agent)
            self.assertNotEqual(route.ssh["identity"], codex.ssh["identity"])
            self.assertEqual(route.endpoint_id, f"office-{agent}-ssh")
            self.assertEqual(route.forced_command, f"ai-link-{agent}-linux-task")
            self.assertEqual({path: path.read_bytes() for path in before}, before)
        self.assertEqual(self.commands, commands)

    def test_claude_publication_requires_forced_command_smoke(self):
        request = self.request("office")
        self.invoke("publish", request, receipt=self.receipt(request))
        codex = PUBLISH.load_linux_nodes()["office"].route("codex")
        pair = {**request, "agent": "claude"}
        receipt = self.receipt(pair)
        probe = PUBLISH.Coordinator()
        response = dict(host="office", endpoint="office-claude-ssh", protocol="claude-linux-v1",
                        agent="claude", claude_rc=0, cli_version=PUBLISH.CLAUDE_CLI_VERSION, auth_api_smoke=True,
                        features={"node_execution_profile": 1}, isolation_profile="strict",
                        modes=["ask", "review", "implement"])

        def call(command, *, input):
            frame = json.loads(input)
            self.assertTrue(frame["pending_health"])
            self.assertEqual((frame["endpoint"], frame["provider"]), ("office-claude-ssh", "claude"))
            return SimpleNamespace(returncode=0, stdout=PUBLISH.json_bytes(response), stderr=b"")

        probe.run = call
        with patch.dict(response, login_profile="share-login", login_user="alice", login_uid=1001):
            with self.assertRaisesRegex(InstallError, "differs from the enrolled"):
                probe.health(self.coordinator.route(pair), share_login="bob")
            with self.assertRaisesRegex(InstallError, "Unexpected shared"):
                probe.health(self.coordinator.route(pair))
        with self.assertRaisesRegex(InstallError, "test stand API mode"):
            probe.health(self.coordinator.route(pair), fake_api=True)
        with patch.dict(response, fake_api=True):
            with self.assertRaisesRegex(InstallError, "test stand API mode"):
                probe.health(self.coordinator.route(pair))
        self.coordinator.health = probe.health
        for field, invalid in (("protocol", "v0"), ("claude_rc", 1), ("cli_version", "old"), ("auth_api_smoke", False),
                               ("agent", "codex"), ("modes", ["ask"]), ("isolation_profile", "none"),
                               ("features", {}), ("endpoint", "office-ssh")):
            with self.subTest(field=field), patch.dict(response, {field: invalid}):
                with self.assertRaisesRegex(InstallError, "enrollment requires"):
                    self.invoke("publish", pair, receipt=receipt)
                self.assertEqual(PUBLISH.load_linux_nodes()["office"].agents, ("codex",))
                self.assertFalse(PUBLISH.QUALIFICATIONS.exists())
                self.assertFalse(PUBLISH.PENDING_CATALOG_PATH.exists())
        for status, message in (("busy", "busy with a Claude task"), ("login_copy_invalid", "Sign in again"),
                                ("login_copy_missing", "Sign in again")):
            with self.subTest(status=status), patch.dict(response, claude_login_status=status, auth_api_smoke=False):
                with self.assertRaisesRegex(InstallError, message):
                    self.invoke("publish", pair, receipt=receipt)
        stage = self.coordinator.stage_command
        def fail_activate(*args):
            if args[0] == "activate":
                self.assertTrue((PUBLISH.QUALIFICATIONS / "office-claude-ssh.json").is_file())
                raise InstallError("pair activation failed")
            return stage(*args)
        with patch.object(self.coordinator, "stage_command", side_effect=fail_activate):
            with self.assertRaisesRegex(InstallError, "pair activation failed"):
                self.invoke("publish", pair, receipt=receipt)
        self.assertFalse((PUBLISH.QUALIFICATIONS / "office-claude-ssh.json").exists())
        journal = PUBLISH.Journal(self.state / "office.claude")
        path, old, _ = journal.data["qualification"]
        stale = PUBLISH.json_bytes({"cli_version": "old", "route_digest": "old", "protocol": "claude-linux-v1"})
        journal.save(qualification=[path, old, PUBLISH.encode(stale)])
        PUBLISH.write_file(Path(path), stale, 0o644)  # interrupted after applying the earlier mark
        self.assertEqual(PUBLISH.load_linux_nodes()["office"].agents, ("codex",))
        self.assertEqual(self.invoke("publish", pair, receipt=receipt)["status"], "connected")
        self.assertEqual(self.invoke("prepare", pair)["status"], "already-connected")
        node = PUBLISH.load_linux_nodes()["office"]
        self.assertEqual(node.route("codex"), codex)
        mark = json.loads((PUBLISH.QUALIFICATIONS / "office-claude-ssh.json").read_bytes())
        self.assertEqual(mark["route_digest"], node.route("claude").route_digest)
        self.assertEqual(mark["cli_version"], PUBLISH.CLAUDE_CLI_VERSION)
        lanes = json.loads(PUBLISH.SYSTEM_SERVED_LANES_PATH.read_bytes())["lanes"]
        self.assertEqual(lanes, ["office-codex"])
        self.assertEqual(json.loads(PUBLISH.NODE_AGENT_LANES_PATH.read_bytes())["lanes"], ["office-claude"])

    def test_claude_test_stand_health_passes_with_fake_api_and_no_login(self):
        request = {**self.request("office"), "agent": "claude", "fake_api": True,
                   "min_mem_available_mib": 256}
        receipt = self.receipt(request)
        del self.coordinator.health  # Use the real qualification logic for this enrollment.
        response = dict(host="office", endpoint="office-claude-ssh", protocol="claude-linux-v1",
                        agent="claude", claude_rc=0, cli_version=PUBLISH.CLAUDE_CLI_VERSION, auth_api_smoke=True,
                        features={"node_execution_profile": 1}, isolation_profile="strict", fake_api=True,
                        modes=["ask", "review", "implement"])
        with patch.object(self.coordinator, "routed_health", return_value=response):
            self.assertEqual(self.invoke("publish", request, receipt=receipt)["status"], "connected")

    def test_owner_grant_checks_active_enrollment_and_atomically_records_decision(self):
        name = "office"
        request = {**self.request(name), "agent": "claude"}
        node = self.coordinator.route(request)
        PUBLISH.write_file(PUBLISH.CATALOG_PATH, PUBLISH.json_bytes(self.coordinator.candidate_catalog(node)), 0o644)
        policy_path = self.root / agent_node_grants.POLICY_PATH.relative_to("/")
        policy_path.parent.mkdir(parents=True)
        entry = agent_entry(route="primary", transport="ssh", endpoint=node.route("claude").endpoint_id,
                            description="Claude")
        entry["state"] = "active"
        _, inventory = self.coordinator.inventory_with_node(node, "claude", entry)
        PUBLISH.write_file(PUBLISH.SYSTEM_INVENTORY_PATH, PUBLISH.render(inventory), 0o644)
        node_id = entry["node_id"]
        log = NodeLog(self.root)
        admin = NodeAdmin(inventory, log)
        allow = {"action": "allow-agents", "name": name, "reason": "Review access", "write": True}
        deny = {"action": "deny-agents", "name": name, "reason": "Review ended"}

        def load_policy():
            return agent_node_grants.load_policy(root=self.root, expected_uid=os.getuid(),
                                                 expected_gid=policy_path.parent.stat().st_gid)

        original_write = PUBLISH.write_file
        health = {"host": name, "endpoint": node.route("claude").endpoint_id, "agent": "claude"}

        def write_policy(path, data, mode, *, uid, gid):
            self.assertEqual((path, mode, uid, gid), (policy_path, 0o644, 0, 0))
            original_write(path, data, mode)

        with (patch.object(PUBLISH, "POLICY_PATH", policy_path),
              patch.object(PUBLISH, "load_policy", side_effect=load_policy),
              patch.object(PUBLISH, "write_file", side_effect=write_policy),
              patch.object(PUBLISH.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())),
              patch.object(PUBLISH.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getegid())),
              patch.object(self.coordinator, "routed_health", return_value=health),
              patch("fleet_marshal.nodes.NodeLog", return_value=log)):
            with self.assertRaisesRegex(InstallError, "enrolled.*active"):
                self.coordinator.dispatch({**allow, "name": "missing"})
            self.assertEqual(self.coordinator.dispatch(deny)["status"], "denied")
            self.assertFalse(policy_path.exists())
            with self.assertRaisesRegex(InstallError, "Update the node"):
                self.coordinator.dispatch(allow)
            self.assertFalse(policy_path.exists())
            self.assertEqual(self.coordinator.dispatch({**allow, "write": False})["status"], "allowed")
            self.assertFalse(load_policy()[name]["write"])
            health["features"] = {"node_write_scope_enforcement": 1}
            for transition in (admin.drain, admin.disable):
                self.assertEqual(self.coordinator.dispatch(allow)["status"], "allowed")
                self.assertEqual(load_policy()[name],
                                 {"allow": True, "write": True, "agent": "claude", "reason": "Review access",
                                  "node_id": node_id})
                transition(node_id)
                with self.assertRaisesRegex(InstallError, "enrolled.*active"):
                    self.coordinator.dispatch(allow)
                self.assertEqual(self.coordinator.dispatch(deny)["status"], "denied")
                admin.enable(node_id)
                self.assertTrue(admin.effective()[node_id].authorized)
                self.assertNotIn(name, load_policy())

            self.assertEqual(self.coordinator.dispatch(allow)["status"], "allowed")
            admin.drain(node_id)
            admin.revoke(node_id)
            admin.remove(node_id)
            original_write(PUBLISH.CATALOG_PATH, PUBLISH.json_bytes({"schema_version": 2, "nodes": {}}), 0o644)
            self.assertEqual(self.coordinator.dispatch(deny)["status"], "denied")
            self.assertNotIn(name, load_policy())
            policy_path.chmod(0o666)
            with self.assertRaisesRegex(InstallError, "unsafe"):
                self.coordinator.dispatch(allow)

    def test_deny_agent_grant_at_policy_size_limit(self):
        policy_path = self.root / agent_node_grants.POLICY_PATH.relative_to("/")
        policy_path.parent.mkdir(parents=True)
        office = {"agent": "claude", "node_id": "nd-" + "a" * 32,
                  "allow": True, "write": True, "reason": "A"}
        other = {**office, "node_id": "nd-" + "b" * 32, "reason": "разрешено" * 25}
        many = {f"node{i}": {**office, "node_id": f"nd-{i:032x}"} for i in range(200)}
        policy = {"schema_version": agent_node_grants.SCHEMA_VERSION,
                  "nodes": {"office": office, "other": other, **many}}
        deny = {"action": "deny-agents", "name": "office", "reason": office["reason"]}

        def load_policy():
            return agent_node_grants.load_policy(root=self.root, expected_uid=os.getuid(),
                                                 expected_gid=policy_path.parent.stat().st_gid)

        write = PUBLISH.write_file
        for data in (PUBLISH.json_bytes(policy), json.dumps(
            policy, ensure_ascii=False, separators=(",", ":"),
        ).encode()):
            with (self.subTest(size=len(data)),
                  patch.object(PUBLISH, "POLICY_PATH", policy_path),
                  patch.object(PUBLISH, "POLICY_LIMIT", len(data)),
                  patch.object(agent_node_grants, "POLICY_LIMIT", len(data)),
                  patch.object(PUBLISH, "load_policy", side_effect=load_policy),
                  patch.object(PUBLISH, "write_file", side_effect=lambda path, data, mode, **_: write(path, data, mode))):
                write(policy_path, data, 0o644)
                self.assertEqual(load_policy(), {"office": office, "other": other, **many})
                self.assertEqual(policy_path.read_bytes(), data)
                self.assertEqual(self.coordinator.dispatch(deny), {"status": "denied"})
                self.assertEqual(load_policy(), {"other": other, **many})
                self.assertLess(policy_path.stat().st_size, len(data))
                self.assertEqual(self.coordinator.dispatch(deny), {"status": "denied"})

    def test_agent_grant_policy_must_be_utf8(self):
        policy_path = self.root / agent_node_grants.POLICY_PATH.relative_to("/")
        policy_path.parent.mkdir(parents=True)
        policy = {"schema_version": agent_node_grants.SCHEMA_VERSION, "nodes": {}}
        policy_path.write_bytes(json.dumps(policy).encode("utf-16"))
        policy_path.chmod(0o644)
        with self.assertRaises(ValueError):
            agent_node_grants.load_policy(root=self.root, expected_uid=os.getuid(),
                                          expected_gid=policy_path.parent.stat().st_gid)

    def test_enrollment_publishes_source_history_only_for_the_approved_pair(self):
        request = {**self.request("office"), "source_history": True}
        self.invoke("publish", request, receipt=self.receipt(request))
        self.assertEqual(PUBLISH.load_registry(PUBLISH.REGISTRY).host("demo", "office")["source_pack_agents"],
                         ["codex"])
        claude = {**request, "agent": "claude"}
        del claude["source_history"]
        candidate = self.coordinator.candidate_registry(self.coordinator.route(claude), claude["repo"])
        self.assertEqual(candidate["repositories"]["demo"]["hosts"]["office"]["source_pack_agents"], ["codex"])

    def test_closed_claude_pair_upgrades_using_original_keys(self):
        request = self.request("office")
        self.invoke("publish", request, receipt=self.receipt(request))
        pair = {**request, "agent": "claude"}
        self.receipt(pair)
        node = self.coordinator.route(pair)
        journal = PUBLISH.Journal(self.state / "office.claude")
        self.credentials(pair, node, journal)
        catalog = self.coordinator.candidate_catalog(node, request["known_hosts"])
        PUBLISH.write_file(PUBLISH.CATALOG_PATH, PUBLISH.json_bytes(catalog), 0o644)
        del journal.data["entry"]
        journal.save(phase="completed", receipt="old")
        pair = {**pair, "release_sha": "c" * 40}
        PUBLISH.write_file(PUBLISH.DESCRIPTOR, PUBLISH.json_bytes({"release_sha": pair["release_sha"]}), 0o644)
        with patch.object(self.coordinator, "keypair", wraps=self.coordinator.keypair) as keypair:
            prepared = self.invoke("prepare", pair)
            self.assertEqual(prepared["status"], "prepared")
            self.assertTrue(all(call.kwargs["required"] for call in keypair.call_args_list))
        self.assertNotIn("office-claude", json.loads(PUBLISH.SYSTEM_SERVED_LANES_PATH.read_bytes())["lanes"])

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

    def test_telegram_bot_restores_last_after_failed_and_successful_cutover(self):
        self.units.add(PUBLISH.TELEGRAM_OWNER)
        request = self.request("office")
        receipt = self.receipt(request)

        def fail_activation(*args):
            if args[0] == "activate":
                self.assertNotIn(PUBLISH.TELEGRAM_OWNER, self.units)
                raise InstallError("injected activation failure")
            return self.stage(*args)

        with patch.object(self.coordinator, "stage_command", side_effect=fail_activation):
            with self.assertRaisesRegex(InstallError, "injected activation failure"):
                self.invoke("publish", request, receipt=receipt)
        self.assertIn(PUBLISH.TELEGRAM_OWNER, self.units)
        self.assertEqual(self.invoke("publish", request, receipt=receipt)["status"], "connected")
        self.assertIn(PUBLISH.TELEGRAM_OWNER, self.units)
        starts = [command[2] for command in self.commands if command[:2] == ("systemctl", "start")]
        self.assertEqual(starts, [PUBLISH.CONTROL, PUBLISH.OWNER_SOCKET, PUBLISH.RUNNER, PUBLISH.TELEGRAM_OWNER] * 2)

    def test_restoration_continues_and_reports_all_unit_failures(self):
        for rollback in (False, True):
            with self.subTest(rollback=rollback):
                self.commands.clear()
                self.units = set(PUBLISH.UNITS)
                request = self.request("rollback" if rollback else "office")
                receipt = self.receipt(request)

                def activate(*args):
                    if rollback and args[0] == "activate":
                        raise InstallError("injected activation failure")
                    return self.stage(*args)

                def failing_systemctl(args):
                    if args == ["systemctl", "is-active", "--quiet", PUBLISH.OWNER]:
                        self.units.remove(PUBLISH.OWNER)
                        raise InstallError("injected inactive owner")
                    if args == ["systemctl", "start", PUBLISH.RUNNER]:
                        self.commands.append(tuple(args))
                        raise OSError("injected runner start error")
                    self.call(args)

                with patch.object(self.coordinator, "stage_command", side_effect=activate), \
                     patch.object(self.coordinator, "call", side_effect=failing_systemctl):
                    with self.assertRaises(InstallError) as raised:
                        self.invoke("publish", request, receipt=receipt)
                starts = [cmd[2] for cmd in self.commands if cmd[:2] == ("systemctl", "start")]
                restored = self.units.copy()
                self.assertEqual(self.invoke("publish", request, receipt=receipt)["status"], "connected")
                self.assertEqual(self.units, set(PUBLISH.UNITS))

                message = diagnostic(f"Fleet Marshal: {raised.exception}\n".encode())
                self.assertIn(f"{PUBLISH.OWNER} (is-active) failed with injected inactive owner", message)
                self.assertIn(f"{PUBLISH.RUNNER} (start) failed with injected runner start error", message)
                self.assertEqual(starts, list(PUBLISH.UNITS))
                self.assertEqual(restored, set(PUBLISH.UNITS) - {PUBLISH.OWNER, PUBLISH.RUNNER})

    def test_service_snapshot_accepts_a_coordinator_without_the_optional_bot(self):
        def systemctl(args, *, input):
            if args[-1] == PUBLISH.TELEGRAM_OWNER:
                return SimpleNamespace(returncode=4, stdout=b"unknown\n")
            return SimpleNamespace(returncode=0, stdout=b"active\n")

        coordinator = PUBLISH.Coordinator(run=systemctl)
        self.assertEqual(coordinator.active_units(),
                         [PUBLISH.CONTROL, PUBLISH.OWNER_SOCKET, PUBLISH.OWNER, PUBLISH.RUNNER])

    def test_retry_with_reformatted_registry_refuses_before_service_drain(self):
        request = self.request("office")
        receipt = self.receipt(request)
        with patch.object(self.coordinator, "cutover", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.invoke("publish", request, receipt=receipt)
        journal = PUBLISH.Journal(self.state / "office")
        self.assertEqual(journal.data["phase"], "publishing")
        before, after = map(PUBLISH.decode, journal.data["publication"][str(PUBLISH.REGISTRY)])
        reformatted = (json.dumps(json.loads(before), sort_keys=True) + "\n").encode()
        self.assertNotIn(reformatted, (before, after))
        PUBLISH.write_file(PUBLISH.REGISTRY, reformatted, 0o644)
        commands = self.commands.copy()
        with self.assertRaisesRegex(InstallError, "registry.json changed during publication"):
            self.invoke("publish", request, receipt=receipt)
        self.assertEqual(self.commands, commands)
        self.assertFalse(PUBLISH.CATALOG_PATH.exists())
        self.assertEqual(PUBLISH.REGISTRY.read_bytes(), reformatted)

        # A prior process can have published some files before exiting.
        PUBLISH.write_file(PUBLISH.REGISTRY, after, 0o644)
        self.assertEqual(self.invoke("publish", request, receipt=receipt)["status"], "connected")

    def test_rollback_file_conflict_still_restores_services(self):
        request = self.request("office")
        receipt = self.receipt(request)
        units = self.units.copy()

        def conflict(*args):
            if args[0] == "activate":
                PUBLISH.write_file(PUBLISH.REGISTRY, b"{}\n", 0o644)
                raise InstallError("injected activation failure")
            return self.stage(*args)

        with patch.object(self.coordinator, "stage_command", side_effect=conflict):
            with self.assertRaisesRegex(InstallError, "registry.json changed during publication"):
                self.invoke("publish", request, receipt=receipt)
        self.assertEqual(self.units, units)
        self.assertEqual(PUBLISH.Journal(self.state / "office").data["phase"], "publishing")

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
        live_bytes = PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes()
        live = to_agents_document(load_inventory(PUBLISH.SYSTEM_INVENTORY_PATH))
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
        self.assertEqual(PUBLISH.SYSTEM_INVENTORY_PATH.read_bytes(), live_bytes)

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
        self.assertEqual(to_agents_document(load_inventory(PUBLISH.SYSTEM_INVENTORY_PATH))["nodes"]["studio"],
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
        live = to_agents_document(load_inventory(PUBLISH.SYSTEM_INVENTORY_PATH))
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

    def test_health_preserves_node_memory_refusal(self):
        node = self.coordinator.route({**self.request("office"), "agent": "claude"})
        result = SimpleNamespace(returncode=69, stdout=b"", stderr=b"ai-link-codex-task: worker low on memory 69\n")
        coordinator = PUBLISH.Coordinator(lambda *args, **kwargs: result, state=self.state)
        with self.assertRaisesRegex(InstallError, "worker low on memory") as error:
            coordinator.health(node)
        self.assertEqual(error.exception.code, 69)
        self.assertFalse(PUBLISH.PENDING_CATALOG_PATH.exists())

    def test_mismatched_claude_retry_names_the_abandon_command(self):
        request = {**self.request("office"), "agent": "claude"}
        self.invoke("prepare", request)
        with self.assertRaisesRegex(InstallError, "marshal node abandon office"):
            self.invoke("prepare", {**request, "login": "another-admin"})

    def test_abandon_refuses_published_claude_pair(self):
        request = {**self.request("office"), "agent": "claude"}
        self.coordinator.health = lambda node: None
        self.invoke("publish", request, receipt=self.receipt(request))
        journal = self.state / "office.claude/state.json"
        before = journal.read_bytes()
        with self.assertRaisesRegex(InstallError, "published.*replace or remove"):
            self.coordinator.dispatch({"action": "abandon-prepare", "name": "office"})
        self.assertEqual(journal.read_bytes(), before)

    def test_abandon_receipt_recorded_enrollment_cleans_credentials_and_allows_retry(self):
        request = {**self.request("office"), "agent": "claude"}
        receipt = self.receipt(request)
        node = self.coordinator.route(request)
        route = node.route("claude")
        journal = self.state / "office.claude"
        keys = self.root / "remote-signing-keys"
        keys.mkdir(mode=0o700)
        signers = self.root / "signers"
        signers.mkdir(mode=0o755)
        PUBLISH.write_file(journal / "transport", b"transport fixture", 0o600)
        PUBLISH.write_file(journal / "signing", b"signing fixture", 0o600)
        with patch.object(PUBLISH, "KEYS", keys), patch.object(PUBLISH, "SIGNERS_DIR", signers), \
                patch.object(type(route), "allowed_signers", signers / "office-claude"), \
                patch.object(PUBLISH.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())), \
                patch.object(PUBLISH.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=keys.stat().st_gid)), \
                patch.object(self.coordinator, "credentials", PUBLISH.Coordinator.credentials.__get__(self.coordinator)), \
                patch.object(self.coordinator, "health", side_effect=InstallError("worker low on memory", 69)):
            with self.assertRaisesRegex(InstallError, "worker low on memory"):
                self.invoke("publish", request, receipt=receipt)
            credentials = [Path(route.ssh["identity"]), Path(route.ssh["known_hosts"]),
                           route.allowed_signers, keys / "office-claude.ed25519"]
            self.assertTrue(all(path.exists() for path in credentials))
            # An interrupted enrollment from the previous release has these
            # exact files but no per-file ownership list.
            document = PUBLISH.Journal(journal).data
            owned = document.pop("owned_credentials", None)
            if owned is not None:
                self.assertEqual(set(owned), set(map(str, credentials)))
                PUBLISH.write_file(journal / "state.json", PUBLISH.json_bytes(document), 0o600)
            prepared = self.coordinator.dispatch({"action": "abandon-prepare", "name": "office"})
            with self.assertRaisesRegex(InstallError, "marshal node abandon office"):
                self.invoke("publish", request, receipt=receipt)
            self.coordinator.dispatch({"action": "abandon-finish", "name": "office", "ticket": prepared["ticket"],
                                       "node_cleanup": "removed"})
            self.assertFalse(any(path.exists() for path in credentials))
            self.assertFalse(journal.exists())
            self.assertEqual(self.invoke("prepare", {**request, "login": "another-admin"})["status"], "prepared")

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
            return SimpleNamespace(returncode=0, stdout=PUBLISH.json_bytes(
                {"host": node.host_id, "endpoint": "different-ssh", "codex_rc": 0}), stderr=b"")

        coordinator.run = call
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
