import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from dataclasses import replace

from fleet_marshal.adapters.codex_pro import NodeAgentAdapter
from fleet_marshal.errors import AiLinkError
from fleet_marshal.execution_routes import installed_transports
from fleet_marshal.linux_node_catalog import (
    CATALOG_PATH,
    FORCED_COMMAND,
    LEGACY_DIRECTORY,
    LEGACY_ENDPOINT,
    LEGACY_HOST,
    LINUX_GATE,
    LINUX_HELPER,
    MACOS_FORCED_COMMAND,
    ROUTE_DIGEST_ENV,
    QUALIFICATIONS,
    qualified_claude_route,
    catalog_document,
    codex_node_for_endpoint,
    linux_node_for_endpoint,
    load_linux_nodes,
    parse_linux_nodes,
    valid_ssh_host,
)
from fleet_marshal.remote_capability import HEALTH_OPERANDS, mint, mint_health, verify
from fleet_marshal.util import hash_object, sha256


BIN = Path(__file__).resolve().parents[1] / "bin"


class LinuxCatalogTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.path = self.root / CATALOG_PATH.relative_to("/")
        self.route_a = self.route("forge-a", 22)
        self.route_b = self.route("forge-b", 2202)
        self.nodes = {"forge-a": self.route_a, "forge-b": self.route_b}

    def route(self, name, port):
        return {"host": f"{name}.example", "user": "executor", "port": port,
                "identity": str(self.root / f"{name}-identity"),
                "known_hosts": str(self.root / f"{name}-pins")}

    def write(self, path, data, mode):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        path.chmod(mode)

    def install(self):
        self.write(self.path, {"schema_version": 1, "nodes": self.nodes}, 0o644)

    def load(self, **options):
        return load_linux_nodes(root=self.root, expected_uid=os.geteuid(), **options)

    def test_two_independent_entries(self):
        self.install()
        nodes = self.load()
        self.assertEqual(
            [(node.host_id, node.endpoint_id, node.lane_id, node.allowed_signers.name, node.ssh)
             for node in nodes.values()],
            [("forge-a", "forge-a-ssh", "forge-a-codex", "forge-a.allowed_signers", self.route_a),
             ("forge-b", "forge-b-ssh", "forge-b-codex", "forge-b.allowed_signers", self.route_b)],
        )

    def test_schema_one_round_trip_preserves_codex_routes(self):
        self.install()
        old_nodes = self.load()
        document = catalog_document(old_nodes)
        self.assertEqual(document["schema_version"], 2)
        self.assertEqual(document["nodes"]["forge-a"], {
            "platform": "linux", "host": self.route_a["host"], "agents": ["codex"],
            "routes": {"codex": {field: value for field, value in self.route_a.items() if field != "host"}},
        })
        self.write(self.path, document, 0o644)
        self.assertEqual(old_nodes, self.load())
        self.assertEqual(old_nodes["forge-a"].route_digest, self.load()["forge-a"].route_digest)

    def test_catalog_binds_routes_per_agent_and_holds_codex_digest(self):
        self.install()
        nodes = self.load()
        document = catalog_document(nodes)
        entry = document["nodes"]["forge-a"]
        entry["agents"].append("claude")
        entry["routes"]["claude"] = {field: value for field, value in self.route("claude", 2222).items()
                                     if field != "host"}
        updated = parse_linux_nodes(document)
        node = updated["forge-a"]
        self.assertEqual(node.agents, ("codex", "claude"))
        claude = node.route("claude")
        self.assertEqual(claude.lane_id, "forge-a-claude")
        self.assertEqual(claude.allowed_signers.name, "forge-a-claude.allowed_signers")
        self.assertEqual(claude.ssh, {**self.route("claude", 2222), "host": self.route_a["host"]})
        self.assertEqual(nodes["forge-a"].route("codex"), node.route("codex"))
        self.assertEqual(nodes["forge-a"].route_digest, node.route_digest)
        self.assertFalse(installed_transports(linux_nodes=updated)[claude.endpoint_id].served)
        from fleet_marshal.node_contract import CLAUDE_CLI_VERSION
        marker = self.root / QUALIFICATIONS.relative_to("/") / (claude.endpoint_id + ".json")
        qualification = {"route_digest": claude.route_digest, "cli_version": CLAUDE_CLI_VERSION,
                         "protocol": "claude-linux-v1"}
        self.write(marker, qualification, 0o644)
        self.assertTrue(qualified_claude_route(claude, root=self.root, owner=os.getuid()))
        self.write(marker, {**qualification, "route_digest": "0" * 64}, 0o644)
        self.assertFalse(qualified_claude_route(claude, root=self.root, owner=os.getuid()))
        with self.assertRaises(ValueError):
            linux_node_for_endpoint(updated, claude.endpoint_id)

        entry["routes"]["claude"]["identity"] = entry["routes"]["codex"]["identity"]
        with self.assertRaisesRegex(ValueError, "distinct transport identity"):
            parse_linux_nodes(document)

    def test_unknown_agent_with_a_well_formed_route_is_refused(self):
        self.install()
        document = catalog_document(self.load())
        entry = document["nodes"]["forge-a"]
        entry["agents"] = ["experimental"]
        entry["routes"] = {"experimental": entry["routes"]["codex"]}
        with self.assertRaisesRegex(ValueError, "invalid node agent list"):
            parse_linux_nodes(document)

    def test_node_protocol_is_bound_to_each_pair(self):
        self.install()
        doc = catalog_document(self.load())
        entry = doc["nodes"]["forge-a"]
        for agent in ("claude", "antigravity"):
            entry["agents"].append(agent)
            entry["routes"][agent] = {k: v for k, v in self.route(agent, 22).items() if k != "host"}
        nodes = parse_linux_nodes(doc)
        table = installed_transports(linux_nodes=nodes)
        remote = runpy.run_path(str(BIN / "ai-link-remote"))
        helper = runpy.run_path(str(BIN / "ai-link-node-transport"))["read_frame"]
        for agent, pair in nodes["forge-a"].routes.items():
            record = table[pair.endpoint_id]
            with self.subTest(agent=agent):
                self.assertEqual(record.served, agent == "codex")
                # Exercise the transport contract independently of live admission.
                with mock.patch("fleet_marshal.adapters.codex_pro.transport_for",
                                return_value=replace(record, served=True, **(
                                    {"supported_modes": frozenset({"review"})} if agent != "codex" else {}))):
                    adapter = NodeAgentAdapter(agent, pair.endpoint_id, "review")
                    self.assertEqual(adapter.health().argv[1:3], (agent, pair.endpoint_id))
                    task = "task-00000000-0000-4000-8000-000000000000"
                    args = ["project", task, "1", "a" * 64]
                    command = adapter.fetch_manifest("project", task, 1, "a" * 64)
                    self.assertEqual(list(command.argv[3:]), ["manifest", *args, "1"])
                    remote["validate"](agent, "manifest", [*args, "1"], record.protocol)
                    remote["validate"](agent, "get", args, record.protocol)
                    self.assertEqual(remote["verbs_for"](agent, record.protocol), remote["VERBS"]["codex"])
                with mock.patch("fleet_marshal.adapters.codex_pro.transport_for",
                                return_value=replace(record, served=True, protocol="read-agent-v1")):
                    with self.assertRaises(AiLinkError):
                        NodeAgentAdapter(agent, pair.endpoint_id, "review")

                frame = dict(provider=agent, host="forge-a", endpoint=pair.endpoint_id, verb="health",
                             capability=None, operands=[], payload_bytes=0, payload_sha256=sha256(b""))
                def parse(frame):
                    stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(frame).encode() + b"\n"))
                    with mock.patch.object(sys, "stdin", stdin):
                        return helper(nodes)
                self.assertEqual(parse(frame)[0], frame)
                self.assertEqual(helper.__globals__["ALLOWED_SIGNERS"], pair.allowed_signers)
                with self.assertRaises(SystemExit), mock.patch.object(sys, "stderr", io.StringIO()):
                    parse({**frame, "provider": "another-agent"})

                key = self.root / f"{agent}-signing"
                subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                               check=True)
                principal = "forge-a" if agent == "codex" else pair.lane_id
                allowed = self.root / pair.allowed_signers.name
                allowed.write_text(f"ai-link-control:{principal} " + key.with_suffix(".pub").read_text())
                claims = dict(schema_version=1, provider=agent, host="forge-a", verb="start",
                              endpoint=pair.endpoint_id, task_id=task, attempt=1, packet_sha256="a" * 64,
                              operands_sha256=hash_object(args), payload_sha256="a" * 64,
                              lease_id="lease", lease_owner="runner",
                              node_execution_profile="strict", node_execution_profile_sha256="b" * 64)
                checked = verify(mint(claims, key), allowed, provider=agent, host="forge-a",
                                 endpoint=pair.endpoint_id, verb="start", operands=args,
                                 payload_sha256="a" * 64, project_operands=True)
                self.assertEqual(checked["node_execution_profile_sha256"], "b" * 64)

    def test_pack_streams_for_each_node_protocol(self):
        main = runpy.run_path(str(BIN / "ai-link-remote"))["main"]
        task = "task-00000000-0000-4000-8000-000000000000"
        prefix = ["project", task, "1", "a" * 64, "c" * 40, "github.com/example/demo"]
        for agent in ("codex", "claude", "antigravity"):
            endpoint = agent + "-fixture"
            rows = {endpoint: {"provider": agent, "host": "forge", "protocol": f"{agent}-linux-v1",
                               "gate": ("/usr/bin/sudo", "pinned-helper")}}
            imported, exported = mock.Mock(return_value=0), mock.Mock(return_value=0)
            with (self.subTest(agent=agent),
                  mock.patch.dict(main.__globals__, ENDPOINT_TRANSPORTS=rows,
                                  stream_import=imported, run_transport=exported,
                                  remote_capability=mock.Mock(return_value="token")),
                  mock.patch.object(Path, "exists", return_value=True)):
                self.assertEqual(main([agent, endpoint, "import-base", *prefix, "9", "b" * 64]), 0)
                _, frame, size, digest = imported.call_args.args
                self.assertEqual((frame["provider"], size, digest), (agent, 9, "b" * 64))
                self.assertEqual(main([agent, endpoint, "export-base", *prefix]), 0)
                self.assertEqual(exported.call_args.args[-1], main.__globals__["MAX_EXPORT_STDOUT"])

    def test_macos_has_a_read_only_darwin_route(self):
        self.install()
        document = catalog_document(self.load())
        entry = document["nodes"]["forge-a"]
        del entry["agents"]
        entry["platform"] = "macos"
        nodes = parse_linux_nodes(document)
        node = nodes["forge-a"]
        self.assertEqual((node.platform, node.agents), ("macos", ("codex",)))
        transport = installed_transports(linux_nodes=nodes)[node.endpoint_id]
        self.assertEqual((transport.host_token, transport.profiles, transport.owner_read_only),
                         (node.host_id, ("codex-darwin",), True))
        self.assertEqual(codex_node_for_endpoint(nodes, node.endpoint_id), node)
        self.assertNotEqual(self.load()[node.host_id].route_digest, node.route_digest)
        with self.assertRaises(ValueError):
            linux_node_for_endpoint(nodes, node.endpoint_id)

    def test_named_mac_health_uses_pinned_ssh_and_exact_signer(self):
        self.install()
        document = catalog_document(self.load())
        document["nodes"]["forge-a"]["platform"] = "macos"
        node = parse_linux_nodes(document)["forge-a"]
        gate = runpy.run_path(str(BIN / LINUX_GATE))["main"]
        helper = runpy.run_path(str(BIN / "ai-link-node-transport"))["main"]
        key = self.root / "mac-signer"
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        signer = self.root / "allowed_signers"
        signer.write_text(f"ai-link-control:{node.host_id} " + key.with_suffix(".pub").read_text())
        Path(node.ssh["known_hosts"]).write_text(f"{node.ssh['host']} ssh-ed25519 AAAA\n")
        uid = os.geteuid()
        digest = sha256(b"")
        frame = dict(provider="codex", host=node.host_id, endpoint=node.endpoint_id, verb="health",
                     capability=None, operands=[], payload_bytes=0, payload_sha256=digest,
                     pending_health=True)
        stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(frame).encode() + b"\n"))
        catalog = {node.host_id: node}
        token = mint_health(node.host_id, node.endpoint_id, key)

        def reach_gate(command, payload, environment):
            with (
                mock.patch.dict(gate.__globals__, load_candidate_catalog=lambda _: catalog,
                                trusted_file=lambda path, **kw: path),
                mock.patch.object(sys, "argv", command),
                mock.patch.dict(os.environ, environment, clear=True),
                mock.patch.object(os, "geteuid", return_value=0),
                mock.patch.object(os, "execve") as launch,
            ):
                gate()
            ssh = launch.call_args.args[1]
            self.assertEqual(ssh[-3:], [f"/usr/local/libexec/ai-link/{MACOS_FORCED_COMMAND}", "health", token])
            for host, endpoint in (("another-mac", node.endpoint_id), (node.host_id, "another-ssh")):
                with self.assertRaises(AiLinkError):
                    verify(token, signer, provider="codex", host=host, endpoint=endpoint,
                           verb="health", operands=list(HEALTH_OPERANDS), payload_sha256=digest)
            self.assertEqual(verify(token, signer, provider="codex", host=node.host_id,
                                    endpoint=node.endpoint_id, verb="health", operands=list(HEALTH_OPERANDS),
                                    payload_sha256=digest)["endpoint"], node.endpoint_id)
            return 0

        with (
            mock.patch.dict(helper.__globals__, PROGRAM=LINUX_HELPER, ROOT_UID=uid,
                            load_linux_nodes=dict, load_candidate_catalog=lambda _: catalog,
                            trusted_file=mock.Mock(), run_control=reach_gate,
                            signed_health=mock.Mock(return_value=token)),
            mock.patch.object(sys, "argv", [LINUX_HELPER]),
            mock.patch.object(sys, "stdin", stdin),
        ):
            self.assertEqual(helper(), 0)

    def test_pair_names_can_collide_even_with_different_hosts_and_agents(self):
        self.install()
        document = catalog_document(self.load())
        entry = document["nodes"]["forge-a"]
        entry["agents"] = ["claude"]
        entry["routes"]["claude"] = entry["routes"].pop("codex")
        document["nodes"]["forge-a-claude"] = document["nodes"].pop("forge-b")
        with self.assertRaisesRegex(ValueError, "forge-a-claude"):
            parse_linux_nodes(document)

    def test_refuses_collisions_and_names_that_cannot_fit_a_lane(self):
        for nodes, reserved in (
            ({"coordinator": self.route_a}, {}),
            ({"mac-node": self.route_a}, {}),
            ({"local": self.route_a}, {}),
            ({"forge-a": self.route_a}, {"reserved_endpoints": ["forge-a-ssh"]}),
            ({"forge-a": self.route_a, "forge-a-ssh": self.route_b}, {}),
            ({"forge-a": self.route_a, "forge-a-codex": self.route_b}, {}),
            ({"forge-a": self.route_a, "forge-b": self.route_a}, {}),
            ({"a" * 58: self.route_a}, {}),
        ):
            with self.subTest(nodes=tuple(nodes), reserved=reserved), self.assertRaises(ValueError):
                parse_linux_nodes({"schema_version": 1, "nodes": nodes}, **reserved)
        nodes = parse_linux_nodes({"schema_version": 1, "nodes": {"a" * 57: self.route_a}})
        self.assertEqual(len(next(iter(nodes.values())).lane_id), 63)

    def test_refuses_duplicate_names_and_unsafe_catalog_files(self):
        self.install()
        self.path.write_text('{"schema_version":1,"nodes":{"forge-a":{},"forge-a":{}}}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.load()
        self.install()
        self.path.chmod(0o664)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            self.load()
        self.path.chmod(0o644)
        self.path.parent.chmod(0o775)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            self.load()
        self.path.parent.chmod(0o755)
        alias = self.path.with_name("alias")
        self.path.rename(alias)
        self.path.symlink_to(alias)
        with self.assertRaises(OSError):
            self.load()

    def test_reads_legacy_route_without_renaming_or_exposing_root_only_files(self):
        directory = self.root / LEGACY_DIRECTORY.relative_to("/")
        self.write(directory / f"{LINUX_GATE}.json", self.route_a, 0o600)
        self.write(directory / f"{LINUX_HELPER}.json", {
            "host": LEGACY_HOST, "default_endpoint": LEGACY_ENDPOINT, "endpoint": FORCED_COMMAND,
            "gates": {LEGACY_ENDPOINT: LINUX_GATE},
        }, 0o600)
        node, = self.load().values()
        self.assertEqual((node.host_id, node.endpoint_id, node.lane_id, node.ssh),
                         (LEGACY_HOST, LEGACY_ENDPOINT, "linux-node-codex", self.route_a))
        expected_uid = os.geteuid()
        with mock.patch("fleet_marshal.linux_node_catalog.os.geteuid", return_value=expected_uid + 1):
            public, = load_linux_nodes(root=self.root, expected_uid=expected_uid).values()
        self.assertEqual(public.host_id, node.host_id)
        self.assertEqual(public.allowed_signers, node.allowed_signers)
        self.assertIsNone(public.ssh)
        self.assertEqual((public.platform, public.agents), ("linux", ("codex",)))
        document = catalog_document({LEGACY_HOST: node})
        self.write(self.path, document, 0o644)
        migrated = self.load()[LEGACY_HOST]
        self.assertEqual(migrated, node)
        self.assertEqual(migrated.route_digest, node.route_digest)
        self.nodes = {}
        self.install()
        self.assertEqual(self.load(), {})

    def test_gate_uses_each_nodes_own_transport_and_rejects_a_foreign_pin(self):
        self.route_b["host"] = "2001:db8::5"
        self.install()
        nodes = self.load()
        gate = runpy.run_path(str(BIN / LINUX_GATE))["main"]
        for route in self.nodes.values():
            host, port = route["host"], route["port"]
            pin_host = host if port == 22 else f"[{host}]:{port}"
            Path(route["known_hosts"]).write_text(f"{pin_host} ssh-ed25519 AAAA\n")
        launch = mock.Mock()
        with (
            mock.patch.dict(gate.__globals__, load_linux_nodes=lambda: nodes, trusted_file=lambda path, **kw: path),
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(os, "execve", launch),
            mock.patch.object(sys, "stderr", io.StringIO()),
        ):
            for node in nodes.values():
                with (
                    mock.patch.object(sys, "argv", [LINUX_GATE, node.endpoint_id, "health"]),
                    mock.patch.dict(os.environ, {ROUTE_DIGEST_ENV: node.route_digest}),
                ):
                    gate()
                args = launch.call_args.args[1]
                self.assertEqual(args[-3:], [f"executor@{node.ssh['host']}",
                                              f"/usr/local/libexec/ai-link/{FORCED_COMMAND}", "health"])
                self.assertIn(node.ssh["identity"], args)
            Path(self.route_b["known_hosts"]).write_text(Path(self.route_a["known_hosts"]).read_text())
            for endpoint in ("forge-b-ssh", "unknown-ssh"):
                launch.reset_mock()
                with (
                    mock.patch.object(sys, "argv", [LINUX_GATE, endpoint, "health"]),
                    mock.patch.dict(os.environ, {ROUTE_DIGEST_ENV: nodes["forge-b"].route_digest}),
                ):
                    self.assertEqual(gate(), 69)
                launch.assert_not_called()

    def test_ssh_host_validation_accepts_literal_ipv6(self):
        for address in ("::1", "2001:db8::5", "::ffff:192.0.2.7"):
            with self.subTest(address=address):
                self.assertTrue(valid_ssh_host(address))
        for address in ("[2001:db8::5]", "2001:db8:::5", "fe80::1%eth0", "host:2222"):
            with self.subTest(address=address):
                self.assertFalse(valid_ssh_host(address))

    def test_gate_rejects_catalog_change_after_helper_selects_route(self):
        self.install()
        helper = runpy.run_path(str(BIN / "ai-link-node-transport"))["main"]
        gate = runpy.run_path(str(BIN / LINUX_GATE))["main"]
        launch = mock.Mock()
        frame = dict(provider="codex", host="forge-a", endpoint="forge-a-ssh", verb="health",
                     capability=None, operands=[], payload_bytes=0, payload_sha256=sha256(b""))
        stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(frame).encode() + b"\n"))
        uid = os.geteuid()

        def changed_gate(command, payload, environment):
            self.nodes["forge-a"] = {**self.route_a, "host": "replacement.example"}
            self.install()
            with (
                mock.patch.object(sys, "argv", command),
                mock.patch.dict(os.environ, environment, clear=True),
                mock.patch.object(os, "geteuid", return_value=0),
                mock.patch.dict(gate.__globals__, load_linux_nodes=lambda: load_linux_nodes(
                    root=self.root, expected_uid=uid)),
            ):
                return gate()

        with (
            mock.patch.dict(helper.__globals__, PROGRAM=LINUX_HELPER, ROOT_UID=uid,
                            load_linux_nodes=self.load, trusted_file=mock.Mock(), run_control=changed_gate),
            mock.patch.object(sys, "argv", [LINUX_HELPER]),
            mock.patch.object(sys, "stdin", stdin),
            mock.patch.object(sys, "stderr", io.StringIO()) as stderr,
            mock.patch.object(os, "execve", launch),
        ):
            self.assertEqual(helper(), 69)
        self.assertIn("Linux node SSH route changed", stderr.getvalue())
        launch.assert_not_called()

    def test_helper_refuses_wrong_host_endpoint_and_signing_key_before_admission(self):
        self.install()
        nodes = self.load()
        helper = runpy.run_path(str(BIN / "ai-link-node-transport"))["main"]
        keys = {}
        signers = {}
        for name, node in nodes.items():
            key = self.root / f"{name}-key"
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            policy = self.root / node.allowed_signers.name
            policy.write_text(f"ai-link-control:{name} " + key.with_suffix(".pub").read_text())
            keys[name] = key
            signers[node.allowed_signers] = policy

        digest = sha256(b"")
        operands = ["demo", "task-example", "1", digest]
        claims = dict(schema_version=1, provider="codex", host="forge-a", verb="get",
                      endpoint="forge-a-ssh", task_id=operands[1], attempt=1, packet_sha256=digest,
                      operands_sha256=hash_object(operands), payload_sha256=digest,
                      lease_id="lease", lease_owner="runner")
        right = mint(claims, keys["forge-a"])
        wrong_key = mint(claims, keys["forge-b"])
        wrong_endpoint = mint({**claims, "endpoint": "forge-b-ssh"}, keys["forge-a"])
        no_endpoint = mint({key: value for key, value in claims.items() if key != "endpoint"}, keys["forge-a"])
        launch = mock.Mock(return_value=0)
        admit = mock.Mock()
        with (
            mock.patch.dict(helper.__globals__, PROGRAM=LINUX_HELPER, ROOT_UID=os.geteuid(),
                            load_linux_nodes=lambda: nodes, trusted_file=mock.Mock(),
                            open_policy=lambda path: os.open(signers[path], os.O_RDONLY),
                            broker_admit=admit, run_control=launch),
            mock.patch.object(sys, "argv", [LINUX_HELPER]),
            mock.patch.object(sys, "stderr", io.StringIO()),
        ):
            for endpoint, host, token, valid in (
                ("forge-a-ssh", "forge-a", right, True),
                ("forge-a-ssh", "forge-b", right, False),
                ("forge-b-ssh", "forge-b", right, False),
                ("unknown-ssh", "forge-a", right, False),
                ("forge-a-ssh", "forge-a", wrong_key, False),
                ("forge-a-ssh", "forge-a", wrong_endpoint, False),
                ("forge-a-ssh", "forge-a", no_endpoint, False),
            ):
                launch.reset_mock()
                admit.reset_mock()
                frame = dict(provider="codex", host=host, endpoint=endpoint, verb="get", capability=token,
                             operands=operands, payload_bytes=0, payload_sha256=digest)
                stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(frame).encode() + b"\n"))
                with self.subTest(endpoint=endpoint, host=host, valid=valid), mock.patch.object(sys, "stdin", stdin):
                    if valid:
                        self.assertEqual(helper(), 0)
                        self.assertEqual(launch.call_args.args[0][1:3], [endpoint, "get"])
                        self.assertEqual(launch.call_args.args[2][ROUTE_DIGEST_ENV], nodes[host].route_digest)
                        admit.assert_called_once()
                    else:
                        with self.assertRaises(SystemExit) as refused:
                            helper()
                        self.assertEqual(refused.exception.code, 65)
                        admit.assert_not_called()
                        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
