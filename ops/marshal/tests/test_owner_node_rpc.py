"""Signed owner requests update the coordinator's authoritative node log.

The gateway forwards each request to the owner backend. Mutations check the
listed generation and state, and replaying a request after a lost reply must
produce a single event. Health observations cannot change authorization state.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from .harness import TempCase

from fleet_marshal.blobstore import RequestReceiptStore  # noqa: E402
from fleet_marshal.broker import BrokerBackend  # noqa: E402
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX  # noqa: E402
from fleet_marshal.errors import ConflictError  # noqa: E402
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS  # noqa: E402
from fleet_marshal.inventory import (  # noqa: E402
    new_instance_id,
    new_node_id,
    parse_inventory,
    render,
)
from fleet_marshal.nodes import NodeLog  # noqa: E402
from fleet_marshal.owner_backend import (  # noqa: E402
    BackendRequest,
    OwnerBackend,
    parse_backend_request,
)
from fleet_marshal.owner_client import OwnerClient, OwnerOutbox, TransportResult  # noqa: E402
from fleet_marshal.owner_protocol import (  # noqa: E402
    NODE_MUTATIONS,
    NODE_OBSERVATIONS,
    OwnerProtocolError,
    build_request,
    decode_request,
    encode_request,
)
from fleet_marshal.roles import RoleMap  # noqa: E402
from fleet_marshal.topology import build_topology, legacy_projection  # noqa: E402
from fleet_marshal.util import canonical_json, sha256  # noqa: E402


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
GATEWAY_PATH = PACKAGE_ROOT / "bin" / "ai-link-owner-gateway"
CONTROLD_PATH = PACKAGE_ROOT / "install" / "controld.py"
KEY = b"owner-test-key-32-bytes-minimum-value"
ALTERNATE_ENDPOINT = "node-direct-ssh"


def load_gateway():
    loader = importlib.machinery.SourceFileLoader(
        "fleet_marshal_test_owner_node_gateway", str(GATEWAY_PATH)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


def load_controld():
    loader = importlib.machinery.SourceFileLoader(
        "fleet_marshal_test_owner_node_controld", str(CONTROLD_PATH)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


class BackendBridge:
    """The AF_UNIX hop between the gateway and ownerd, without a socket.

    Exactly the frame the gateway would write, parsed by exactly the parser
    ownerd uses.  `drops` makes the reply disappear *after* the backend has
    committed, which is the interleaving the request-id replay exists for.
    """

    def __init__(self, module, backend: OwnerBackend) -> None:
        self.module = module
        self.backend = backend
        self.drops = 0
        self.calls = 0

    def call(self, request, *, body_storage="none", recovery_only=False,
             recovery_probe=False):
        body = request.body if body_storage == "inline" else b""
        header = {
            "schema_version": 1,
            "request_id": request.request_id,
            "request_sha256": request.fingerprint(KEY),
            "operation": request.operation,
            "recovery_only": recovery_only,
            "recovery_probe": recovery_probe,
            "args": request.args,
            "body_storage": body_storage,
            "body": {
                "sha256": request.body_spec.sha256,
                "bytes": request.body_spec.bytes,
                "content_type": request.body_spec.content_type,
            },
            "wire_bytes": len(body),
        }
        parsed = parse_backend_request(canonical_json(header), body)
        raw = self.backend.handle(parsed)
        self.calls += 1
        if self.drops > 0:
            self.drops -= 1
            raise self.module.UnavailableError("the reply was lost on the way back")
        head, _, tail = raw.partition(b"\n")
        value = json.loads(head)
        return self.module.BackendResponse(
            value["ok"], value["code"], value["error"], tail,
            value["body"]["content_type"],
        )


class GatewayTransport:
    """`OwnerClient`'s transport, wired to the real gateway object."""

    def __init__(self, gateway) -> None:
        self.gateway = gateway
        self.frames: list[bytes] = []

    def send(self, frame: bytes) -> TransportResult:
        self.frames.append(frame)
        request = decode_request(frame, KEY, allow_expired=True)
        return TransportResult(0, self.gateway.handle(request), b"")


class OwnerNodeRpcCase(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.node_log = NodeLog(self.state_dir)
        # A declared alternate exercises relocation and staging on either profile.
        primary = INSTALLED_TRANSPORTS[LEGACY_ENDPOINTS[MAC_CODEX]]
        alternate = replace(primary, endpoint=ALTERNATE_ENDPOINT, served=False)
        transports = patch.dict(INSTALLED_TRANSPORTS, {ALTERNATE_ENDPOINT: alternate})
        transports.start()
        self.addCleanup(transports.stop)
        self.inventory = self._inventory()
        self.inventory_path = self.root / "inventory.json"
        self.inventory_path.write_bytes(render(self.inventory))
        self.topology = build_topology(self.inventory, state_dir=self.state_dir)
        self.mac_node = next(
            node.node_id
            for node in self.inventory.nodes.values()
            if node.lane == MAC_CODEX
        )
        self.module = load_gateway()
        self.controld = load_controld()
        self.socket_dir = tempfile.TemporaryDirectory(prefix="ail-node-")
        self.addCleanup(self.socket_dir.cleanup)
        self.control_socket = Path(self.socket_dir.name) / "control.sock"
        self.control_stop = threading.Event()
        ready = threading.Event()
        self.control_thread = threading.Thread(
            target=self.controld.serve,
            args=(self.control_socket, self.root / "control.sqlite3"),
            kwargs={
                "ready": ready,
                "stop": self.control_stop,
                "resolve_uid": lambda _connection: os.getuid(),
                "role_map": RoleMap({os.getuid(): "owner"}, None, "node-test"),
                "topology": self.topology,
            },
            daemon=True,
        )
        self.control_thread.start()
        self.assertTrue(ready.wait(5), "controld did not start")
        self.addCleanup(self._stop_control)
        self.engine_instance = self.engine(topology=self.topology)
        self.engine_instance.control = BrokerBackend(self.control_socket, role="owner")
        self.backend = OwnerBackend(
            self.engine_instance,
            receipts=RequestReceiptStore(self.root / "backend-rpc"),
        )
        self.bridge = BackendBridge(self.module, self.backend)
        self.gateway = self.module.OwnerGateway(
            key=KEY,
            receipts=RequestReceiptStore(self.root / "gateway-rpc"),
            backend=self.bridge,
            blobs=None,
        )
        self.owner_key = self.root / "owner.key"
        self.owner_key.write_bytes(KEY + b"\n")
        self.owner_key.chmod(0o400)
        self.outbox_root = self.root / "owner-outbox"
        self.client = OwnerClient(
            key_path=self.owner_key,
            transport=GatewayTransport(self.gateway),
            outbox=OwnerOutbox(self.outbox_root),
        )

    def _stop_control(self) -> None:
        self.control_stop.set()
        self.control_thread.join(5)
        self.assertFalse(self.control_thread.is_alive(), "controld did not stop")

    def _inventory(self):
        base = legacy_projection()
        value = json.loads(render(base).decode("utf-8"))
        mac_node = next(
            node_id
            for node_id, node in value["nodes"].items()
            if node["lane"] == MAC_CODEX
        )
        value["nodes"][mac_node]["routes"]["direct"] = {
            "transport": "ssh",
            "endpoint": ALTERNATE_ENDPOINT,
            "preference": 2,
        }
        return parse_inventory(value, source="test")

    # -- helpers -------------------------------------------------------

    def listing(self) -> dict:
        response = self.client.read("node_list", {})
        self.assertTrue(response.ok, response.error)
        return json.loads(response.body.decode("utf-8"))

    def node_args(self, node_id: str, **extra) -> dict:
        listing = self.listing()
        entry = next(
            (item for item in listing["nodes"] if item["node_id"] == node_id), None
        )
        lifecycle = entry.get("lifecycle") if entry else None
        return {
            "node_id": node_id,
            "reason": "",
            "expected_generation": listing["inventory_generation"],
            "expected_state": lifecycle["state"] if lifecycle else None,
            "expected_epoch": lifecycle["authority_epoch"] if lifecycle else None,
            **extra,
        }

    def events(self) -> list[dict]:
        return self.node_log.read_verified()


class OwnerNodeRpcTests(OwnerNodeRpcCase):
    def test_the_whole_chain_writes_the_authoritative_coordinator_node_log(self):
        """OwnerClient -> gateway -> backend -> the log the scheduler reads."""
        self.assertEqual(self.events(), [])
        response = self.client.call("node_drain", self.node_args(self.mac_node))
        self.assertTrue(response.ok, response.error)
        value = json.loads(response.body.decode("utf-8"))
        self.assertEqual(value["record"]["event"], "node_drained")
        self.assertEqual(value["node"]["state"], "draining")

        # And it really is the file the scheduler consults, not a copy.
        events = self.events()
        self.assertEqual(
            [record["event"] for record in events], ["node_adopted", "node_drained"]
        )
        self.assertEqual(
            build_topology(self.inventory, state_dir=self.state_dir)
            .nodes[self.mac_node]
            .state,
            "draining",
        )

    def test_the_owner_machine_grows_no_authoritative_node_log(self):
        self.client.call("node_drain", self.node_args(self.mac_node))
        for path in sorted(self.outbox_root.rglob("*")):
            self.assertNotIn("nodes.jsonl", path.name)
        self.assertFalse((self.outbox_root / "nodes.jsonl").exists())
        # The outbox holds exactly the signed frames and their signed replies.
        names = {path.name for path in self.outbox_root.rglob("*") if path.is_file()}
        self.assertTrue(all(name.endswith(".frame") for name in names), names)

    def test_a_dropped_reply_replayed_by_request_id_produces_one_event(self):
        request = build_request("node_drain", self.node_args(self.mac_node))
        self.bridge.drops = 1
        lost = self.client.send(request)
        # 69 is "no decision reached me", which is exactly what the owner sees
        # when the reply dies in transit — and it is deliberately not cached.
        self.assertFalse(lost.ok)
        self.assertEqual(lost.code, 69)
        # The backend committed; the reply was lost on the way home.
        self.assertEqual(
            [record["event"] for record in self.events()],
            ["node_adopted", "node_drained"],
        )
        replayed = self.client.retry(request.request_id)
        self.assertTrue(replayed.ok, replayed.error)
        self.assertEqual(
            [record["event"] for record in self.events()],
            ["node_adopted", "node_drained"],
        )
        self.assertEqual(
            json.loads(replayed.body.decode("utf-8"))["record"]["event"], "node_drained"
        )

    def test_a_stale_generation_or_state_produces_no_event(self):
        stale_generation = self.node_args(self.mac_node)
        stale_generation["expected_generation"] = "gen-9-000000000000"
        response = self.client.call("node_drain", stale_generation)
        self.assertFalse(response.ok)
        self.assertIn("stale", response.error)
        self.assertEqual(self.events(), [])

        stale_state = self.node_args(self.mac_node)
        stale_state["expected_state"] = "draining"
        response = self.client.call("node_drain", stale_state)
        self.assertFalse(response.ok)
        self.assertIn("stale", response.error)
        self.assertEqual(self.events(), [])

        # A real drain, and then a second one typed against the pre-drain view.
        self.assertTrue(self.client.call("node_drain", self.node_args(self.mac_node)).ok)
        before = [record["record_sha256"] for record in self.events()]
        repeated = self.client.call(
            "node_drain",
            {
                **self.node_args(self.mac_node),
                "expected_state": None,
                "expected_epoch": None,
            },
        )
        self.assertFalse(repeated.ok)
        self.assertEqual(
            [record["record_sha256"] for record in self.events()], before
        )

    def test_relocate_and_revoke_travel_the_same_chain(self):
        self.assertTrue(
            self.client.call(
                "node_relocate", self.node_args(self.mac_node, route="direct")
            ).ok
        )
        live = build_topology(self.inventory, state_dir=self.state_dir)
        self.assertEqual(live.nodes[self.mac_node].active_route, "direct")
        self.assertEqual(live.nodes[self.mac_node].route().endpoint, ALTERNATE_ENDPOINT)
        self.assertEqual(live.nodes[self.mac_node].route_generation, 2)

        # Revoking an active node is refused; drain first, exactly as the
        # lifecycle table says, and the refusal crosses the RPC unchanged.
        refused = self.client.call("node_revoke", self.node_args(self.mac_node))
        self.assertFalse(refused.ok)
        self.assertTrue(self.client.call("node_drain", self.node_args(self.mac_node)).ok)
        self.assertTrue(self.client.call("node_revoke", self.node_args(self.mac_node)).ok)
        live = build_topology(self.inventory, state_dir=self.state_dir)
        self.assertEqual(live.nodes[self.mac_node].state, "revoked")

    def test_replacement_over_rpc_fences_the_previous_incarnation(self):
        before = build_topology(self.inventory, state_dir=self.state_dir).nodes[self.mac_node]
        self.assertTrue(self.client.call("node_drain", self.node_args(self.mac_node)).ok)
        replacement = new_instance_id()
        self.assertTrue(
            self.client.call(
                "node_replace", self.node_args(self.mac_node, instance_id=replacement)
            ).ok
        )
        after = build_topology(self.inventory, state_dir=self.state_dir).nodes[self.mac_node]
        self.assertEqual(after.instance_id, replacement)
        self.assertGreater(after.authority_epoch, before.authority_epoch)

    def test_health_observation_is_narrow_and_cannot_name_an_authorization(self):
        from fleet_marshal.nodes import NODE_STATES

        for word in NODE_STATES:
            with self.subTest(word=word), self.assertRaises(OwnerProtocolError):
                build_request(
                    "node_observe_health",
                    self.node_args(self.mac_node, status=word, ttl_seconds=900),
                )
        response = self.client.call(
            "node_observe_health",
            self.node_args(self.mac_node, status="offline", ttl_seconds=900),
        )
        self.assertTrue(response.ok, response.error)
        live = build_topology(self.inventory, state_dir=self.state_dir)
        # The observation stops new claims and leaves the owner's word alone.
        self.assertEqual(live.nodes[self.mac_node].state, "active")
        self.assertFalse(live.nodes[self.mac_node].schedulable)

    def test_node_stage_validates_a_generation_and_refuses_to_activate_it(self):
        body = render(self.inventory)
        response = self.client.call(
            "node_stage",
            {"inventory_sha256": sha256(body), "activate": False},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        self.assertTrue(response.ok, response.error)
        value = json.loads(response.body.decode("utf-8"))
        self.assertTrue(value["staged"])
        self.assertFalse(value["activated"])
        self.assertEqual(value["retained_by"], "install/stage-inventory.py --stage")
        self.assertEqual(value["generation_id"], self.inventory.generation_id)

        refused = self.client.call(
            "node_stage",
            {"inventory_sha256": sha256(body), "activate": True},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        self.assertFalse(refused.ok)
        self.assertIn("restart boundary", refused.error)

    def test_node_stage_reads_a_schema_two_body_as_the_same_generation(self):
        """The RPC takes a schema-2 source like stage-inventory does."""
        from fleet_marshal.inventory import to_agents_document

        verdicts = []
        for body in (render(self.inventory), canonical_json(to_agents_document(self.inventory))):
            response = self.client.call(
                "node_stage",
                {"inventory_sha256": sha256(body), "activate": False},
                body=body,
                content_type="application/vnd.ai-link.inventory+json",
            )
            self.assertTrue(response.ok, response.error)
            value = json.loads(response.body.decode("utf-8"))
            verdicts.append((value["generation_id"], value["content_sha256"], value["nodes"],
                             value["provisional_identity_floor_sha256"]))
        self.assertEqual(verdicts[0], verdicts[1])
        self.assertEqual(verdicts[1][0], self.inventory.generation_id)

    def test_an_unservable_generation_is_refused_at_staging(self):
        value = json.loads(render(self.inventory).decode("utf-8"))
        value["nodes"][self.mac_node]["routes"]["direct"]["endpoint"] = "unknown-node-endpoint"
        body = canonical_json(value)
        response = self.client.call(
            "node_stage",
            {"inventory_sha256": sha256(body), "activate": False},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        self.assertFalse(response.ok)
        self.assertIn("not an installed transport", response.error)

    def test_a_missing_served_lane_is_refused_by_owner_stage(self):
        value = json.loads(render(self.inventory).decode("utf-8"))
        missing = next(
            node_id
            for node_id, node in value["nodes"].items()
            if node["lane"] == COORDINATOR_CLAUDE
        )
        value["nodes"].pop(missing)
        body = canonical_json(value)
        response = self.client.call(
            "node_stage",
            {"inventory_sha256": sha256(body), "activate": False},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        self.assertFalse(response.ok)
        self.assertIn(COORDINATOR_CLAUDE, response.error)
        self.assertIn("missing", response.error)

    def test_an_active_default_route_must_be_served_at_owner_stage(self):
        value = json.loads(render(self.inventory).decode("utf-8"))
        value["nodes"][self.mac_node]["default_route"] = "direct"
        body = canonical_json(value)
        response = self.client.call(
            "node_stage",
            {"inventory_sha256": sha256(body), "activate": False},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        self.assertFalse(response.ok)
        self.assertIn("declared but not served", response.error)

    def test_owner_stage_refuses_unadopted_identity_repurpose_and_instance_edit(self):
        base = json.loads(render(self.inventory).decode("utf-8"))
        other_id = next(
            node_id for node_id, node in base["nodes"].items()
            if node["lane"] == COORDINATOR_CLAUDE
        )
        original = base["nodes"][self.mac_node]
        other = base["nodes"].pop(other_id)
        base["nodes"][self.mac_node] = {**other, "instance_id": new_instance_id()}
        base["nodes"][new_node_id()] = {
            **original,
            "instance_id": new_instance_id(),
        }
        base["generation"] = 2
        body = canonical_json(base)
        response = self.client.call(
            "node_stage",
            {"inventory_sha256": sha256(body), "activate": False},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        self.assertFalse(response.ok)
        self.assertIn("permanently pinned", response.error)

        value = json.loads(render(self.inventory).decode("utf-8"))
        value["nodes"][self.mac_node]["instance_id"] = new_instance_id()
        value["generation"] = 2
        body = canonical_json(value)
        response = self.client.call(
            "node_stage",
            {"inventory_sha256": sha256(body), "activate": False},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        self.assertFalse(response.ok)
        self.assertIn("verified broker node_replaced", response.error)

    def test_owner_stage_reports_the_lifecycle_and_provisional_floor_digests(self):
        body = render(self.inventory)
        response = self.client.call(
            "node_stage",
            {"inventory_sha256": sha256(body), "activate": False},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        self.assertTrue(response.ok, response.error)
        result = json.loads(response.body.decode("utf-8"))
        self.assertRegex(result["lifecycle_head"], r"^[0-9a-f]{64}$")
        self.assertRegex(
            result["provisional_identity_floor_sha256"],
            r"^[0-9a-f]{64}$",
        )


class NodeRpcSurfaceTests(unittest.TestCase):
    def test_every_node_mutation_is_a_mutation_and_no_read_can_write(self):
        from fleet_marshal.owner_protocol import MUTATIONS, READS

        self.assertTrue(NODE_MUTATIONS.issubset(MUTATIONS))
        self.assertTrue(NODE_OBSERVATIONS.issubset(MUTATIONS))
        self.assertFalse(NODE_MUTATIONS & READS)
        self.assertFalse(NODE_OBSERVATIONS & READS)
        # Reads are allowed on the ephemeral path; mutations are not, so a node
        # drain cannot be sent without a durable outbox entry.
        self.assertIn("node_list", READS)
        self.assertIn("node_status", READS)

    def test_the_ephemeral_read_path_refuses_a_node_mutation(self):
        client = OwnerClient.__new__(OwnerClient)
        with self.assertRaises(Exception):
            OwnerClient.read(client, "node_drain", {})


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
