"""Mobility v2: identity apart from address, and every way that can go wrong.

These are the negatives that decide whether the separation is real.  A parser
that accepts an inventory naming an unknown profile, a drain that loses a race
with a claim, a relocation that quietly moves an in-flight task to another
machine, a revoked node that still holds a capability, a restored authority that
coexists with the original — each of those turns a portable contour back into a
fixed one, silently.

Everything here is deterministic.  No clock is slept on, no host is contacted,
and the two "race" tests interleave the two operations by hand at the exact
point where the outcome is decided, rather than starting threads and hoping.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from .harness import PACKAGE_ROOT, REMOTE_HTTPS, REMOTE_SSH, TempCase

from fleet_marshal.authority import (  # noqa: E402
    Authority,
    assert_fenced_for_restore,
    assert_restore_target,
    establish,
    fence,
    load_authority,
)
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE  # noqa: E402
from fleet_marshal.delegation import COORDINATOR_CLAUDE, COORDINATOR_GROK, MAC_CODEX  # noqa: E402
from fleet_marshal.errors import AiLinkError, ConflictError, UsageError  # noqa: E402
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS  # noqa: E402
from fleet_marshal.inventory import (  # noqa: E402
    Inventory,
    load_inventory,
    new_instance_id,
    new_node_id,
    parse_inventory,
    render,
)
from fleet_marshal.lanes import INVENTORY_ONLY_LANES, LANES, SERVED_LIVE_LANES, lane_for  # noqa: E402
from fleet_marshal.nodes import NodeAdmin, NodeLog, effective_nodes, project  # noqa: E402
from fleet_marshal.scheduler import Scheduler  # noqa: E402
from fleet_marshal.state import project as project_tasks  # noqa: E402
from fleet_marshal.topology import (  # noqa: E402
    build_topology,
    compatibility_violations,
    current_topology,
    legacy_projection,
)


STAGE_TOOL = PACKAGE_ROOT / "install" / "stage-inventory.py"
COORDINATOR_CAPACITY = PROFILE.lane(COORDINATOR_CLAUDE)["concurrency"]
MAC_ALTERNATE_ENDPOINT = "mac-alternate"
MAC_PROFILE = PROFILE.lane(MAC_CODEX)["profile"]
NON_COORDINATOR_GROK_LANES = {
    lane["name"] for lane in PROFILE.lanes
    if lane["agent"] == "grok" and lane["host"] in ("local", CODEX_MAC, CODEX_LINUX)
}
HAS_COORDINATOR_GROK = any(lane["name"] == COORDINATOR_GROK for lane in PROFILE.lanes)
STANDBY_WORKER = next(
    (
        route for route in PROFILE.transports
        if route["agent"] == "worker" and route["worker_pin"] and not route["served"]
    ),
    None,
)


def document(inventory: Inventory) -> dict:
    return json.loads(render(inventory).decode("utf-8"))


def mutate(inventory: Inventory, node_id: str, **changes) -> dict:
    value = document(inventory)
    value["nodes"][node_id].update(changes)
    return value


def lane_node(inventory: Inventory, lane: str):
    return next(node for node in inventory.nodes.values() if node.lane == lane)


def add_standby_worker(value: dict, *, state: str = "active") -> str:
    """Add one slot on the declared standby worker transport."""
    lane = lane_for("worker", STANDBY_WORKER["host"])
    primary = next(node for node in value["nodes"].values() if node["lane"] == lane)
    value["nodes"][new_node_id()] = {
        **primary,
        "capacity": 1,
        "instance_id": new_instance_id(),
        "exclusive_write": False,
        "state": state,
        "routes": {
            "primary": {
                "transport": STANDBY_WORKER["transport"],
                "endpoint": STANDBY_WORKER["endpoint"],
                "preference": 1,
            },
        },
    }
    return lane


def provisioned_worker():
    """Model provisioning the standby worker boundary."""
    endpoint = STANDBY_WORKER["endpoint"]
    return patch.dict(
        INSTALLED_TRANSPORTS, {endpoint: replace(INSTALLED_TRANSPORTS[endpoint], served=True)}
    )


def mac_alternate_transport():
    primary = INSTALLED_TRANSPORTS[LEGACY_ENDPOINTS[MAC_CODEX]]
    return replace(primary, endpoint=MAC_ALTERNATE_ENDPOINT, served=False)


class MobilityCase(TempCase):
    def write_registry(self) -> None:
        mac_checkout = self.root / "mac-checkout"
        mac_checkout.mkdir()
        super().write_registry({
            "demo": {
                "hosts": {
                    COORDINATOR: {"path": str(self.checkout), "remote": REMOTE_SSH},
                    CODEX_MAC: {"path": str(mac_checkout), "remote": REMOTE_HTTPS},
                }
            },
        })


# ---------------------------------------------------------------------------
# the parser
# ---------------------------------------------------------------------------


class InventoryParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.inventory = legacy_projection()
        self.mac_node = lane_node(self.inventory, MAC_CODEX).node_id

    def parse(self, value: dict):
        return parse_inventory(value, source="test")

    def test_the_legacy_projection_round_trips_and_is_compatible(self):
        again = self.parse(document(self.inventory))
        self.assertEqual(again.content_sha256, self.inventory.content_sha256)
        self.assertEqual(compatibility_violations(build_topology(again).lanes), [])

    @unittest.skipUnless(STANDBY_WORKER, "profile has no standby worker transport")
    def test_an_unprovisioned_worker_does_not_change_legacy_capacity(self):
        lane = lane_for("worker", STANDBY_WORKER["host"])
        self.assertFalse(INSTALLED_TRANSPORTS[STANDBY_WORKER["endpoint"]].served)
        topology = build_topology(self.inventory)
        self.assertEqual(topology.capacity(lane), PROFILE.lane(lane)["concurrency"])

    def test_a_node_id_derived_from_a_hostname_is_refused(self):
        for candidate in ("node-a-codex-1", "codex-mac2-1", "nd-node-a", "mac-mini", "vps-1"):
            value = document(self.inventory)
            entry = value["nodes"].pop(self.mac_node)
            value["nodes"][candidate] = entry
            with self.assertRaises(AiLinkError) as caught:
                self.parse(value)
            self.assertIn("opaque random identity", str(caught.exception))

    def test_an_unknown_profile_is_refused_rather_than_guessed(self):
        with self.assertRaises(AiLinkError) as caught:
            self.parse(mutate(self.inventory, self.mac_node, profile="codex-plan9"))
        self.assertIn("not a known node profile", str(caught.exception))

    def test_an_unknown_field_is_refused(self):
        with self.assertRaises(AiLinkError) as caught:
            self.parse(mutate(self.inventory, self.mac_node, ssh_port=2222))
        self.assertIn("unknown fields", str(caught.exception))

    def test_a_top_level_unknown_field_is_refused(self):
        value = document(self.inventory)
        value["discovery"] = True
        with self.assertRaises(AiLinkError):
            self.parse(value)

    def test_a_duplicate_key_is_refused_instead_of_last_write_wins(self):
        text = render(self.inventory).decode("utf-8")
        doubled = text.replace('"generation":1', '"generation":1,"generation":2', 1)
        with self.assertRaises(AiLinkError) as caught:
            from fleet_marshal.inventory import _no_duplicate_keys

            json.loads(doubled, object_pairs_hook=_no_duplicate_keys)
            raise AiLinkError("unreachable")
        self.assertIn("duplicate key", str(caught.exception))

    def test_an_address_cannot_be_smuggled_in_as_an_endpoint(self):
        for endpoint in (
            "agent@node-a.example",
            "node-a.example",
            "node-a:2222",
            "/usr/bin/ssh",
            "node-a.example:22",
            "-oProxyCommand=sh",
        ):
            value = document(self.inventory)
            value["nodes"][self.mac_node]["routes"]["primary"]["endpoint"] = endpoint
            with self.assertRaises(AiLinkError) as caught:
                self.parse(value)
            self.assertIn("pinned endpoint name", str(caught.exception))

    def test_a_wrapper_under_a_user_writable_prefix_is_refused(self):
        for path in (
            "/home/agent/bin/route",
            "/tmp/route",
            str(Path("/Users", "agent", "route")),
        ):
            value = document(self.inventory)
            value["nodes"][self.mac_node]["routes"]["primary"]["wrapper_path"] = path
            with self.assertRaises(AiLinkError):
                self.parse(value)

    def test_a_relative_or_traversing_wrapper_path_is_refused(self):
        for path in ("usr/local/bin/x", "/usr/local/libexec/ai-link/../../x"):
            value = document(self.inventory)
            value["nodes"][self.mac_node]["routes"]["primary"]["wrapper_path"] = path
            with self.assertRaises(AiLinkError):
                self.parse(value)

    def test_two_routes_with_the_same_preference_are_ambiguous(self):
        value = document(self.inventory)
        value["nodes"][self.mac_node]["routes"]["backup"] = {
            "transport": "ssh",
            "endpoint": MAC_ALTERNATE_ENDPOINT,
            "preference": 1,
        }
        with self.assertRaises(AiLinkError) as caught:
            self.parse(value)
        self.assertIn("ambiguous", str(caught.exception))

    def test_two_nodes_cannot_pin_the_same_endpoint(self):
        value = document(self.inventory)
        other = lane_node(self.inventory, COORDINATOR_CLAUDE).node_id
        value["nodes"][other]["routes"]["primary"]["endpoint"] = value["nodes"][self.mac_node][
            "routes"
        ]["primary"]["endpoint"]
        with self.assertRaises(AiLinkError) as caught:
            self.parse(value)
        self.assertIn("one endpoint reaches one node", str(caught.exception))

    def test_two_nodes_cannot_share_an_incarnation(self):
        value = document(self.inventory)
        other = lane_node(self.inventory, COORDINATOR_CLAUDE).node_id
        value["nodes"][other]["instance_id"] = value["nodes"][self.mac_node]["instance_id"]
        with self.assertRaises(AiLinkError) as caught:
            self.parse(value)
        self.assertIn("same instance_id", str(caught.exception))

    def test_a_default_route_must_be_one_of_its_own_routes(self):
        with self.assertRaises(AiLinkError):
            self.parse(mutate(self.inventory, self.mac_node, default_route="elsewhere"))

    def test_a_second_writer_on_one_lane_is_refused(self):
        value = document(self.inventory)
        clone = dict(value["nodes"][self.mac_node])
        clone["instance_id"] = new_instance_id()
        clone["routes"] = {
            "primary": {"transport": "ssh", "endpoint": "mac-secondary", "preference": 1}
        }
        value["nodes"][new_node_id()] = clone
        with self.assertRaises(AiLinkError) as caught:
            self.parse(value)
        self.assertIn("exactly one fenced owner", str(caught.exception))

    @unittest.skipUnless(STANDBY_WORKER, "profile has no standby worker transport")
    def test_an_unserved_read_profile_cannot_claim_capacity(self):
        value = document(self.inventory)
        add_standby_worker(value)
        parsed = self.parse(value)
        with self.assertRaisesRegex(AiLinkError, "declared but not served"):
            build_topology(parsed)

    @unittest.skipUnless(STANDBY_WORKER, "profile has no standby worker transport")
    def test_a_disabled_unserved_profile_preserves_legacy_capacity(self):
        value = document(self.inventory)
        lane = add_standby_worker(value, state="disabled")
        topology = build_topology(self.parse(value))
        self.assertEqual(topology.capacity(lane), PROFILE.lane(lane)["concurrency"])
        self.assertEqual(compatibility_violations(topology.lanes), [])

    def test_key_material_in_the_inventory_is_refused(self):
        directory = Path(os.environ.get("TMPDIR", "/tmp"))
        target = directory / f"inventory-{os.getpid()}.json"
        value = document(self.inventory)
        key_type = "OPENSSH PRIVATE KEY"
        value["nodes"][self.mac_node]["description"] = (
            f"-----BEGIN {key_type}-----\nabc\n-----END {key_type}-----"
        )
        target.write_text(json.dumps(value), encoding="utf-8")
        os.chmod(target, 0o644)
        self.addCleanup(target.unlink)
        with self.assertRaises(AiLinkError) as caught:
            load_inventory(target)
        self.assertIn("credential", str(caught.exception).lower())

    def test_a_field_named_like_a_credential_is_refused(self):
        value = document(self.inventory)
        value["nodes"][self.mac_node]["routes"]["primary"]["identity_file"] = "/root/id"
        with self.assertRaises(AiLinkError):
            self.parse(value)

    def test_a_world_writable_inventory_is_not_an_authority(self):
        directory = Path(os.environ.get("TMPDIR", "/tmp"))
        target = directory / f"inventory-loose-{os.getpid()}.json"
        target.write_bytes(render(self.inventory))
        self.addCleanup(target.unlink)
        os.chmod(target, 0o666)  # explicit: this is the failure being asserted
        with self.assertRaises(AiLinkError) as caught:
            load_inventory(target)
        self.assertIn("world-writable", str(caught.exception))

    def test_a_symlinked_inventory_is_refused(self):
        directory = Path(os.environ.get("TMPDIR", "/tmp"))
        real = directory / f"inventory-real-{os.getpid()}.json"
        link = directory / f"inventory-link-{os.getpid()}.json"
        real.write_bytes(render(self.inventory))
        os.chmod(real, 0o644)
        link.symlink_to(real)
        self.addCleanup(real.unlink)
        self.addCleanup(link.unlink)
        with self.assertRaises(AiLinkError) as caught:
            load_inventory(link)
        self.assertIn("symlink", str(caught.exception))

    def test_malformed_json_is_a_refusal_not_an_empty_park(self):
        directory = Path(os.environ.get("TMPDIR", "/tmp"))
        target = directory / f"inventory-broken-{os.getpid()}.json"
        target.write_text("{ this is not json", encoding="utf-8")
        os.chmod(target, 0o644)
        self.addCleanup(target.unlink)
        with self.assertRaises(AiLinkError) as caught:
            load_inventory(target)
        self.assertIn("invalid inventory JSON", str(caught.exception))


# ---------------------------------------------------------------------------
# lifecycle
# ---------------------------------------------------------------------------


class NodeLifecycleTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.inventory = legacy_projection()
        self.mac_node = lane_node(self.inventory, MAC_CODEX).node_id
        self.log = NodeLog(self.state_dir)
        self.admin = NodeAdmin(self.inventory, self.log)

    def topology(self):
        # `state_dir` is what makes the projection refreshable: every decision
        # this topology is used for re-reads the lifecycle log through it, so a
        # drain committed after the engine started is seen by the next claim.
        return build_topology(self.inventory, state_dir=self.state_dir)

    def test_drain_stops_placement_without_touching_the_lane(self):
        self.assertTrue(self.topology().placement(MAC_CODEX).ok)
        self.admin.drain(self.mac_node, reason="moving the machine")
        placement = self.topology().placement(MAC_CODEX)
        self.assertFalse(placement.ok)
        self.assertIn("already admitted work keeps running", placement.detail)
        self.assertIn(MAC_CODEX, self.topology().lanes)
        self.assertEqual(self.topology().capacity(MAC_CODEX), 0)

    def test_re_enable_restores_placement(self):
        self.admin.drain(self.mac_node)
        self.admin.enable(self.mac_node)
        self.assertTrue(self.topology().placement(MAC_CODEX).ok)

    def test_revoking_an_active_node_is_refused_until_it_is_drained(self):
        with self.assertRaises(AiLinkError) as caught:
            self.admin.revoke(self.mac_node)
        self.assertIn("not allowed from active", str(caught.exception))
        self.admin.drain(self.mac_node)
        self.admin.revoke(self.mac_node)
        self.assertEqual(self.log.lifecycles()[self.mac_node].state, "revoked")

    def test_a_revoked_node_can_never_be_re_enabled(self):
        self.admin.drain(self.mac_node)
        self.admin.revoke(self.mac_node)
        for operation in (self.admin.enable, self.admin.drain, self.admin.disable):
            with self.assertRaises(AiLinkError):
                operation(self.mac_node)

    def test_revocation_raises_the_authority_epoch(self):
        before = self.log.lifecycles().get(self.mac_node)
        self.admin.drain(self.mac_node)
        self.admin.revoke(self.mac_node)
        self.assertGreater(self.log.lifecycles()[self.mac_node].authority_epoch, 1)
        self.assertIsNone(before)

    def test_a_re_uploaded_inventory_cannot_un_revoke_a_node(self):
        self.admin.drain(self.mac_node)
        self.admin.revoke(self.mac_node)
        # The owner edits the file back to `active` and re-stages it.
        optimistic = parse_inventory(
            mutate(self.inventory, self.mac_node, state="active"), source="test"
        )
        nodes = effective_nodes(optimistic, self.log.lifecycles())
        self.assertEqual(nodes[self.mac_node].state, "revoked")

    def test_relocate_only_selects_a_pinned_route(self):
        with self.assertRaises(UsageError) as caught:
            self.admin.relocate(self.mac_node, "wireguard")
        self.assertIn("relocation chooses", str(caught.exception))

    def test_relocate_changes_the_route_and_nothing_else(self):
        self.enterContext(
            patch.dict(
                INSTALLED_TRANSPORTS,
                {MAC_ALTERNATE_ENDPOINT: replace(mac_alternate_transport(), served=True)},
            )
        )
        value = document(self.inventory)
        value["nodes"][self.mac_node]["routes"]["direct"] = {
            "transport": "ssh",
            "endpoint": MAC_ALTERNATE_ENDPOINT,
            "preference": 2,
        }
        self.inventory = parse_inventory(value, source="test")
        self.admin = NodeAdmin(self.inventory, self.log)
        before = self.topology().binding_for(MAC_CODEX)
        self.admin.relocate(self.mac_node, "direct", reason="moved to the new flat")
        after = self.topology().binding_for(MAC_CODEX)
        self.assertEqual(before.node_id, after.node_id)
        self.assertEqual(before.instance_id, after.instance_id)
        self.assertEqual(before.authority_epoch, after.authority_epoch)
        self.assertNotEqual(before.route, after.route)
        self.assertEqual(after.endpoint, MAC_ALTERNATE_ENDPOINT)

    def test_an_identity_only_in_the_log_is_never_schedulable(self):
        stranger = new_node_id()
        self.admin.enroll(
            stranger,
            profile=MAC_PROFILE,
            fingerprints=["SHA256:" + "A" * 43],
        )
        self.assertNotIn(stranger, self.topology().nodes)
        status = self.admin.status(stranger)
        self.assertFalse(status["schedulable"])
        self.assertIn("no inventory generation admits it", status["detail"])

    def test_approval_must_name_an_enrolled_fingerprint(self):
        stranger = new_node_id()
        self.admin.enroll(
            stranger, profile=MAC_PROFILE, fingerprints=["SHA256:" + "A" * 43]
        )
        with self.assertRaises(AiLinkError) as caught:
            self.admin.approve(stranger, "SHA256:" + "B" * 43)
        self.assertIn("never enrolled", str(caught.exception))
        self.admin.approve(stranger, "SHA256:" + "A" * 43)
        self.assertTrue(self.admin.lifecycles()[stranger].approved)

    def test_the_log_is_chained_and_detects_an_edit(self):
        self.admin.drain(self.mac_node)
        records = self.log.read_verified()
        self.assertEqual(len(records), 2)
        lines = self.log.path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[-1])
        tampered["payload"]["reason"] = "something else"
        lines[-1] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
        self.log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(AiLinkError) as caught:
            self.log.read_verified()
        self.assertIn("hash mismatch", str(caught.exception))

    def test_an_epoch_may_not_move_backwards(self):
        """A later record carrying a smaller epoch would undo a fence."""
        self.admin.drain(self.mac_node)
        self.admin.revoke(self.mac_node)
        records = self.log.read_verified()
        replayed = {
            **records[-1],
            "seq": records[-1]["seq"] + 1,
            "event": "node_removed",
            "authority_epoch": 1,
            "payload": {"reason": "forged"},
        }
        with self.assertRaises(AiLinkError) as caught:
            project([*records, replayed])
        self.assertIn("backwards", str(caught.exception))

    def test_an_unknown_identity_cannot_be_operated_on_at_all(self):
        """Neither declared nor enrolled is a typo, not a node."""
        with self.assertRaises(UsageError) as caught:
            self.admin.drain(new_node_id())
        self.assertIn("nor enrolled", str(caught.exception))

    def test_an_undeclared_node_cannot_be_relocated(self):
        """Relocation needs the pinned routes, which only the inventory has."""
        stranger = new_node_id()
        self.admin.enroll(
            stranger, profile=MAC_PROFILE, fingerprints=["SHA256:" + "D" * 43]
        )
        with self.assertRaises(UsageError) as caught:
            self.admin.relocate(stranger, "primary")
        self.assertIn("not declared by inventory generation", str(caught.exception))

    def test_the_state_vocabularies_of_the_two_layers_agree(self):
        """The inventory word set and the overlay ordering describe one world."""
        from fleet_marshal.nodes import assert_states_known

        assert_states_known()

    def test_every_lifecycle_event_has_a_transition_rule(self):
        from fleet_marshal.nodes import EVENT_SOURCES, EVENT_TARGETS

        self.assertEqual(set(EVENT_SOURCES), set(EVENT_TARGETS))

    def test_an_enrolled_only_identity_can_be_revoked_where_it_stands(self):
        stranger = new_node_id()
        self.admin.enroll(
            stranger, profile=MAC_PROFILE, fingerprints=["SHA256:" + "C" * 43]
        )
        self.admin.approve(stranger, "SHA256:" + "C" * 43)
        self.admin.drain(stranger)
        self.admin.revoke(stranger, reason="candidate rejected")
        self.assertEqual(self.admin.lifecycles()[stranger].state, "revoked")


# ---------------------------------------------------------------------------
# scheduling
# ---------------------------------------------------------------------------


class PlacementTests(MobilityCase):
    """The scheduler side: capacity, drain races, relocation, disappearance."""

    def setUp(self) -> None:
        super().setUp()
        self.enterContext(
            patch.dict(INSTALLED_TRANSPORTS, {MAC_ALTERNATE_ENDPOINT: mac_alternate_transport()})
        )
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.inventory = self._inventory()
        self.log = NodeLog(self.state_dir)
        self.admin = NodeAdmin(self.inventory, self.log)
        self.coordinator_node = lane_node(self.inventory, COORDINATOR_CLAUDE).node_id
        self.mac_node = lane_node(self.inventory, MAC_CODEX).node_id

    def _inventory(self) -> Inventory:
        base = legacy_projection()
        value = document(base)
        mac_node = lane_node(base, MAC_CODEX).node_id
        value["nodes"][mac_node]["routes"]["direct"] = {
            "transport": "ssh",
            "endpoint": MAC_ALTERNATE_ENDPOINT,
            "preference": 2,
        }
        return parse_inventory(value, source="test")

    def topology(self):
        # `state_dir` is what makes the projection refreshable: every decision
        # this topology is used for re-reads the lifecycle log through it, so a
        # drain committed after the engine started is seen by the next claim.
        return build_topology(self.inventory, state_dir=self.state_dir)

    def engine_on(self, **kwargs):
        return self.engine(topology=self.topology(), **kwargs)

    # -- drain vs claim -------------------------------------------------

    def test_a_claim_that_commits_before_a_drain_runs_to_completion(self):
        engine = self.engine_on()
        outcome = self.approved(engine, target_host=COORDINATOR)
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        self.assertEqual(claimed.status, "claimed")
        # The drain lands after the claim. The admitted task keeps its lease and
        # its route binding; nothing about it changes.
        self.admin.drain(self.coordinator_node)
        after = engine.task(outcome.task.task_id)
        self.assertEqual(after.status, "claimed")
        self.assertEqual(after.route_binding["node_id"], self.coordinator_node)
        # A *second* task on the same lane is not admitted.
        second = self.approved(engine, target_host=COORDINATOR, dedupe_key="second")
        drained = self.engine_on()
        self.assertIsNone(drained.claim(COORDINATOR_CLAUDE, task_id=second.task.task_id))
        self.assertEqual(drained.task(second.task.task_id).status, "queued")

    def test_a_drain_that_commits_first_prevents_the_claim_entirely(self):
        engine = self.engine_on()
        outcome = self.approved(engine, target_host=COORDINATOR)
        self.admin.drain(self.coordinator_node)
        drained = self.engine_on()
        self.assertIsNone(drained.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id))
        state = drained.task(outcome.task.task_id)
        self.assertEqual(state.status, "queued")
        self.assertIsNone(state.route_binding)
        self.assertIsNotNone(state.approval)

    def test_draining_one_lane_never_blocks_another(self):
        engine = self.engine_on()
        mac_task = self.approved(
            engine,
            target_host=CODEX_MAC,
            target_agent="codex",
            mode="review",
            source_host=COORDINATOR,
        )
        self.admin.drain(self.mac_node)
        after = self.engine_on()
        self.assertIsNone(after.claim(MAC_CODEX, task_id=mac_task.task.task_id))
        coordinator_task = self.approved(after, target_host=COORDINATOR, dedupe_key="coordinator-one")
        claimed = after.claim(COORDINATOR_CLAUDE, task_id=coordinator_task.task.task_id)
        self.assertEqual(claimed.status, "claimed")

    # -- relocation ------------------------------------------------------

    def test_an_admitted_task_keeps_its_node_through_a_relocation(self):
        engine = self.engine_on()
        outcome = self.approved(engine, target_host=COORDINATOR)
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        original = dict(claimed.route_binding)
        self.admin.drain(self.mac_node)
        self.admin.relocate(self.mac_node, "direct", reason="new flat")
        self.admin.enable(self.mac_node)
        reloaded = self.engine_on().task(outcome.task.task_id)
        self.assertEqual(reloaded.route_binding, original)

    def test_a_re_claim_after_relocation_keeps_the_node_and_takes_the_new_route(self):
        # The alternate transport can accept a new claim once it is provisioned.
        self.enterContext(
            patch.dict(
                INSTALLED_TRANSPORTS,
                {MAC_ALTERNATE_ENDPOINT: replace(mac_alternate_transport(), served=True)},
            )
        )
        engine = self.engine_on()
        outcome = self.approved(
            engine,
            target_host=CODEX_MAC,
            target_agent="codex",
            mode="review",
            source_host=COORDINATOR,
        )
        first = engine.claim(MAC_CODEX, task_id=outcome.task.task_id)
        bound = dict(first.route_binding)
        self.assertEqual(bound["route"], "primary")
        # The lease expires while the machine is being moved.
        engine.ledger.transaction  # documentation: the reap path below writes it
        expired = self._expire_lease(engine, outcome.task.task_id)
        self.assertEqual(expired.status, "queued")
        self.admin.relocate(self.mac_node, "direct", reason="new flat")
        moved = self.engine_on()
        again = moved.claim(MAC_CODEX, task_id=outcome.task.task_id)
        self.assertIsNotNone(again)
        self.assertEqual(again.route_binding["node_id"], bound["node_id"])
        self.assertEqual(again.route_binding["instance_id"], bound["instance_id"])
        self.assertEqual(again.route_binding["route"], "direct")
        self.assertEqual(again.route_history[-1]["route"], "primary")

    def _expire_lease(self, engine, task_id):
        state = engine.task(task_id)
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "lease_expired",
                task_id,
                {
                    "lease_id": state.lease["lease_id"],
                    "observed_at": state.lease["expires_at"],
                    "reason": "test expiry",
                    "attempt": state.attempt,
                },
                "expire:test",
            )
        return engine.task(task_id)

    # -- fencing ---------------------------------------------------------

    def test_a_replaced_incarnation_fences_the_task_bound_to_the_old_one(self):
        engine = self.engine_on()
        outcome = self.approved(
            engine,
            target_host=CODEX_MAC,
            target_agent="codex",
            mode="review",
            source_host=COORDINATOR,
        )
        engine.claim(MAC_CODEX, task_id=outcome.task.task_id)
        self._expire_lease(engine, outcome.task.task_id)
        self.admin.drain(self.mac_node)
        self.admin.replace_instance(self.mac_node, new_instance_id(), reason="new Mac")
        self.admin.enable(self.mac_node)
        fenced = self.engine_on()
        self.assertIsNone(fenced.claim(MAC_CODEX, task_id=outcome.task.task_id))
        self.assertEqual(fenced.task(outcome.task.task_id).status, "queued")

    def test_a_revoked_node_never_receives_another_claim(self):
        engine = self.engine_on()
        outcome = self.approved(
            engine,
            target_host=CODEX_MAC,
            target_agent="codex",
            mode="review",
            source_host=COORDINATOR,
        )
        self.admin.drain(self.mac_node)
        self.admin.revoke(self.mac_node)
        after = self.engine_on()
        self.assertIsNone(after.claim(MAC_CODEX, task_id=outcome.task.task_id))
        self.assertFalse(after.placement(MAC_CODEX).ok)

    def test_a_node_that_disappears_does_not_block_an_independent_lane(self):
        """The macOS node is removed from the generation entirely."""
        engine = self.engine_on()
        mac_task = self.approved(
            engine,
            target_host=CODEX_MAC,
            target_agent="codex",
            mode="review",
            source_host=COORDINATOR,
        )
        engine.claim(MAC_CODEX, task_id=mac_task.task.task_id)
        self._expire_lease(engine, mac_task.task.task_id)
        value = document(self.inventory)
        value["nodes"].pop(self.mac_node)
        value["generation"] = 2
        self.inventory = parse_inventory(value, source="test")
        # Activation rejects this generation because a served lane vanished.
        # Construct the defensive runtime projection explicitly: the claim
        # fence must still do the right thing if such a snapshot is presented.
        shrunk = self.engine(
            topology=build_topology(
                self.inventory,
                state_dir=self.state_dir,
                require_compatible=False,
            )
        )
        # The bound task refuses to move.
        self.assertIsNone(shrunk.claim(MAC_CODEX, task_id=mac_task.task.task_id))
        # The coordinator can still claim its task.
        coordinator_task = self.approved(shrunk, target_host=COORDINATOR, dedupe_key="coordinator-independent")
        self.assertEqual(
            shrunk.claim(COORDINATOR_CLAUDE, task_id=coordinator_task.task.task_id).status, "claimed"
        )

    def test_offline_is_an_observation_and_clears_without_an_owner_decision(self):
        """Blocker 7: a blip must not need an `enable` to undo.

        The old design wrote `offline` into the same word as `draining` and
        `disabled`, so a transient probe failure demoted the node's *owner
        authorization* and only an owner could restore it. Here the observation
        stops claims while it is fresh, the authorization word never moves, and
        an `online` observation puts the lane straight back into service.
        """
        engine = self.engine_on()
        outcome = self.approved(
            engine,
            target_host=CODEX_MAC,
            target_agent="codex",
            mode="review",
            source_host=COORDINATOR,
        )
        self.admin.observe_health(self.mac_node, "offline", reason="probe timed out")
        self.assertIsNone(self.engine_on().claim(MAC_CODEX, task_id=outcome.task.task_id))

        lifecycle = self.log.lifecycles()[self.mac_node]
        self.assertEqual(lifecycle.state, "active")
        self.assertEqual(lifecycle.health.status, "offline")
        self.assertNotIn(
            "node_disabled", [entry["event"] for entry in lifecycle.history]
        )

        self.admin.observe_health(self.mac_node, "online", reason="answered")
        recovered = self.engine_on()
        claimed = recovered.claim(MAC_CODEX, task_id=outcome.task.task_id)
        self.assertEqual(claimed.status, "claimed")

    def test_a_stale_offline_observation_expires_on_its_own(self):
        """Nothing has to remember to clear it, which is why it has an expiry."""
        engine = self.engine_on()
        outcome = self.approved(
            engine,
            target_host=CODEX_MAC,
            target_agent="codex",
            mode="review",
            source_host=COORDINATOR,
        )
        self.admin.observe_health(
            self.mac_node, "offline", reason="probe timed out", ttl_seconds=60
        )
        self.assertIsNone(self.engine_on().claim(MAC_CODEX, task_id=outcome.task.task_id))
        nodes = effective_nodes(
            self.inventory,
            self.log.lifecycles(),
            now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=120),
        )
        self.assertEqual(nodes[self.mac_node].health, "unknown")
        self.assertTrue(nodes[self.mac_node].schedulable)

    def test_an_observer_may_not_name_an_authorization_state(self):
        with self.assertRaises(UsageError):
            self.admin.observe_health(self.mac_node, "disabled")

    # -- capacity ---------------------------------------------------------

    def test_mac_parallel_claims_are_not_limited_by_node_capacity(self):
        engine = self.engine_on()
        for index in range(3):
            outcome = self.approved(engine, target_host=CODEX_MAC, target_agent="codex",
                                    mode="review", source_host=COORDINATOR, prompt=f"Review {index}")
            self.assertIsNotNone(engine.claim(MAC_CODEX, task_id=outcome.task.task_id))
        self.admin.drain(self.mac_node)
        self.assertFalse(engine.placement(MAC_CODEX).ok)

    @unittest.skipUnless(STANDBY_WORKER, "profile has no standby worker transport")
    def test_capacity_comes_from_the_generation_not_from_the_lane_constant(self):
        value = document(self.inventory)
        lane = add_standby_worker(value)
        self.inventory = parse_inventory(value, source="test")
        with provisioned_worker():
            self.assertEqual(self.topology().capacity(lane), PROFILE.lane(lane)["concurrency"] + 1)

    def test_a_scheduler_serves_the_lanes_of_the_generation_it_started_with(self):
        engine = self.engine_on()
        scheduler = Scheduler(engine)
        self.assertEqual(sorted(scheduler.lanes), sorted(engine.topology.lanes))
        for lane in SERVED_LIVE_LANES:
            if lane in INVENTORY_ONLY_LANES:
                self.assertNotIn(lane, scheduler.lanes)
            else:
                self.assertIn(lane, scheduler.lanes)

    def test_a_scheduler_restart_re_reads_the_generation(self):
        self.admin.drain(self.mac_node)
        engine = self.engine_on()
        self.assertFalse(engine.placement(MAC_CODEX).ok)
        self.admin.enable(self.mac_node)
        restarted = self.engine_on()
        self.assertTrue(restarted.placement(MAC_CODEX).ok)


# ---------------------------------------------------------------------------
# backward compatibility
# ---------------------------------------------------------------------------


class LegacyCompatibilityTests(MobilityCase):
    def test_no_inventory_means_the_legacy_generation(self):
        topology = current_topology(inventory_path=None, state_dir=None)
        self.assertTrue(topology.legacy)
        self.assertEqual(
            topology.lanes,
            {name: lane for name, lane in LANES.items() if name not in INVENTORY_ONLY_LANES},
        )
        self.assertEqual(topology.generation_id, "gen-legacy")

    def test_the_legacy_generation_records_no_route_binding(self):
        engine = self.engine()
        outcome = self.approved(engine, target_host=COORDINATOR)
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        self.assertIsNone(claimed.route_binding)

    def test_a_legacy_ledger_replays_unchanged_under_a_projected_generation(self):
        """Tasks accepted before Mobility v2 keep loading and keep running."""
        engine = self.engine()
        outcome = self.approved(engine, target_host=COORDINATOR)
        engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        records = engine.ledger.read_verified()
        # The same history, projected by a process that now has an inventory.
        states = project_tasks(records)
        self.assertIn(outcome.task.task_id, states)
        self.assertIsNone(states[outcome.task.task_id].route_binding)
        with_inventory = self.engine(topology=build_topology(legacy_projection()))
        self.assertEqual(
            with_inventory.task(outcome.task.task_id).status, "claimed"
        )

    def test_a_task_claimed_under_the_legacy_generation_is_still_claimable(self):
        engine = self.engine()
        outcome = self.approved(engine, target_host=COORDINATOR)
        engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        self._expire(engine, outcome.task.task_id)
        moved = self.engine(topology=build_topology(legacy_projection()))
        again = moved.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        self.assertIsNotNone(again)
        self.assertIsNotNone(again.route_binding)

    def _expire(self, engine, task_id):
        state = engine.task(task_id)
        with engine.ledger.transaction(True) as txn:
            txn.append(
                "lease_expired",
                task_id,
                {
                    "lease_id": state.lease["lease_id"],
                    "observed_at": state.lease["expires_at"],
                    "reason": "test expiry",
                    "attempt": state.attempt,
                },
                "expire:legacy",
            )

    def test_a_binding_may_not_be_swapped_for_another_node_on_replay(self):
        engine = self.engine(topology=build_topology(legacy_projection()))
        outcome = self.approved(engine, target_host=COORDINATOR)
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        records = engine.ledger.read_verified()
        forged = []
        for record in records:
            if record["event"] == "task_claimed":
                record = json.loads(json.dumps(record))
                record["payload"]["route"]["node_id"] = new_node_id()
            forged.append(record)
        # A single forged claim still projects; a *second* claim naming another
        # node is what the rule refuses.
        second = json.loads(json.dumps(forged[-1]))
        second["seq"] = forged[-1]["seq"] + 1
        second["event"] = "task_claimed"
        with self.assertRaises(AiLinkError):
            project_tasks([*records, second])
        self.assertIsNotNone(claimed.route_binding)

    def test_every_legacy_lane_has_a_profile(self):
        from fleet_marshal.topology import LEGACY_PROFILES

        self.assertEqual(set(LEGACY_PROFILES), set(LANES))

    def test_the_projection_of_the_legacy_table_is_compatible_with_it(self):
        topology = build_topology(legacy_projection())
        self.assertEqual(compatibility_violations(topology.lanes), [])
        for name in SERVED_LIVE_LANES:
            if name in INVENTORY_ONLY_LANES:
                self.assertNotIn(name, topology.lanes)
                continue
            self.assertEqual(topology.lanes[name].host, LANES[name].host)
            self.assertEqual(
                topology.lanes[name].target_agent, LANES[name].target_agent
            )
            self.assertGreaterEqual(
                topology.capacity(name), LANES[name].concurrency
            )

    @unittest.skipUnless(NON_COORDINATOR_GROK_LANES, "profile has no non-coordinator Grok lanes")
    def test_non_coordinator_grok_stays_unserved_where_declared(self):
        topology = build_topology(legacy_projection())
        self.assertEqual(NON_COORDINATOR_GROK_LANES.difference(topology.lanes), set())
        self.assertEqual(NON_COORDINATOR_GROK_LANES.intersection(SERVED_LIVE_LANES), set())

    def test_an_incompatible_generation_is_refused_before_activation(self):
        base = legacy_projection()
        value = document(base)
        coordinator_node = lane_node(base, COORDINATOR_CLAUDE).node_id
        value["nodes"][coordinator_node]["capacity"] = COORDINATOR_CAPACITY - 1
        candidate = parse_inventory(value, source="test")
        with self.assertRaises(AiLinkError) as caught:
            build_topology(candidate)
        self.assertIn("reduces concurrency", str(caught.exception))

    def test_a_missing_served_lane_is_not_masked_by_the_legacy_table(self):
        base = legacy_projection()
        value = document(base)
        missing = lane_node(base, COORDINATOR_CLAUDE).node_id
        value["nodes"].pop(missing)
        candidate = parse_inventory(value, source="test")

        # Rendering/diff tooling intentionally skips compatibility, but its
        # projection must remain truthful so stage validation sees the hole.
        projected = build_topology(candidate, require_compatible=False)
        self.assertNotIn(COORDINATOR_CLAUDE, projected.lanes)
        self.assertTrue(
            any(
                COORDINATOR_CLAUDE in problem and "missing" in problem
                for problem in compatibility_violations(projected.lanes)
            )
        )
        with self.assertRaisesRegex(AiLinkError, f"{COORDINATOR_CLAUDE}.*missing"):
            build_topology(candidate)

    @unittest.skipUnless(
        HAS_COORDINATOR_GROK, "profile has no coordinator Grok lane"
    )
    def test_an_installed_pre_grok_generation_remains_compatible(self):
        """Adding the served coordinator Grok lane does not brick an older inventory."""
        base = legacy_projection()
        value = document(base)
        missing = lane_node(base, COORDINATOR_GROK).node_id
        value["nodes"].pop(missing)
        candidate = parse_inventory(value, source="pre-coordinator-grok")

        topology = build_topology(candidate)
        self.assertNotIn(COORDINATOR_GROK, topology.lanes)
        self.assertFalse(topology.placement(COORDINATOR_GROK).ok)
        self.assertIn("not in generation", topology.placement(COORDINATOR_GROK).detail)
        self.assertTrue(topology.placement(COORDINATOR_CLAUDE).ok)
        self.assertTrue(topology.placement(MAC_CODEX).ok)
        self.assertEqual(compatibility_violations(topology.lanes), [])

    @unittest.skipUnless(
        HAS_COORDINATOR_GROK, "profile has no coordinator Grok lane"
    )
    def test_a_new_projection_registers_the_coordinator_grok_transport(self):
        topology = build_topology(legacy_projection())
        placement = topology.placement(COORDINATOR_GROK)
        self.assertTrue(placement.ok)
        binding = topology.binding_for(COORDINATOR_GROK)
        self.assertEqual(binding.endpoint, PROFILE.lane(COORDINATOR_GROK)["endpoint"])

    def test_a_generation_that_moves_a_lane_to_another_provider_is_refused(self):
        base = legacy_projection()
        value = document(base)
        mac_node = lane_node(base, MAC_CODEX).node_id
        value["nodes"][mac_node]["profile"] = PROFILE.lane(COORDINATOR_CLAUDE)["profile"]
        candidate = parse_inventory(value, source="test")
        with self.assertRaises(AiLinkError) as caught:
            build_topology(candidate)
        self.assertIn("changes provider", str(caught.exception))


# ---------------------------------------------------------------------------
# authority fencing and restore
# ---------------------------------------------------------------------------


class AuthorityFencingTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.authority_path = self.root / "authority.json"

    def test_establish_then_fence_raises_the_epoch(self):
        first = establish(self.authority_path, reason="install")
        self.assertEqual(first.epoch, 1)
        second = fence(self.authority_path, reason="cold restore drill")
        self.assertEqual(second.epoch, 2)
        self.assertEqual(second.authority_id, first.authority_id)
        self.assertNotEqual(second.instance_id, first.instance_id)

    def test_an_epoch_may_not_be_lowered(self):
        establish(self.authority_path, reason="install")
        fence(self.authority_path, reason="restore")
        current = load_authority(self.authority_path)
        with self.assertRaises(ConflictError):
            from fleet_marshal.authority import write_authority

            write_authority(
                Authority(
                    current.authority_id, 1, current.instance_id,
                    current.established_at, "rollback", str(self.authority_path),
                ),
                self.authority_path,
            )

    def test_a_second_authority_cannot_overwrite_the_record_of_the_first(self):
        establish(self.authority_path, reason="install")
        from fleet_marshal.authority import new_authority_id, new_authority_instance, write_authority

        with self.assertRaises(ConflictError) as caught:
            write_authority(
                Authority(
                    new_authority_id(), 5, new_authority_instance(),
                    "2026-08-13T00:00:00Z", "impostor", str(self.authority_path),
                ),
                self.authority_path,
            )
        self.assertIn("fenced restore", str(caught.exception))

    # -- the protected sink ---------------------------------------------

    def test_restore_refuses_to_overwrite_a_live_store(self):
        store = self.root / "control.sqlite3"
        store.write_bytes(b"SQLite format 3\x00")
        with self.assertRaises(ConflictError) as caught:
            assert_restore_target(store)
        self.assertIn("never overwrites a live authority store", str(caught.exception))
        assert_restore_target(self.root / "absent.sqlite3")

    def test_replacing_a_store_with_an_open_wal_is_refused(self):
        store = self.root / "control.sqlite3"
        store.write_bytes(b"SQLite format 3\x00")
        (self.root / "control.sqlite3-wal").write_bytes(b"")
        with self.assertRaises(ConflictError) as caught:
            assert_restore_target(store, allow_replace=True)
        self.assertIn("may still have a writer", str(caught.exception))

    def test_a_restored_authority_must_be_fenced_before_it_serves(self):
        establish(self.authority_path, reason="restored from snapshot")
        with self.assertRaises(ConflictError) as caught:
            assert_fenced_for_restore(self.authority_path)
        self.assertIn("still at epoch 1", str(caught.exception))
        fence(self.authority_path, reason="cold restore")
        self.assertEqual(assert_fenced_for_restore(self.authority_path).epoch, 2)

    def test_a_restore_without_an_authority_record_is_refused(self):
        with self.assertRaises(AiLinkError) as caught:
            assert_fenced_for_restore(self.authority_path)
        self.assertIn("no authority record", str(caught.exception))

    def test_a_restore_with_only_an_epoch_bump_is_not_fenced(self):
        establish(self.authority_path, reason="restored from snapshot")
        fence(self.authority_path, reason="epoch only")
        record = json.loads(self.authority_path.read_text(encoding="utf-8"))
        record.pop("key_id", None)
        self.authority_path.write_text(
            json.dumps(record, sort_keys=True) + "\n", encoding="utf-8"
        )
        with self.assertRaises(AiLinkError) as caught:
            assert_fenced_for_restore(self.authority_path)
        self.assertIn("key_id", str(caught.exception))


class RemoteCapabilityEpochTests(unittest.TestCase):
    """The claim shape stays loadable in both directions during the rollout."""

    def base_claims(self) -> dict:
        return {
            "schema_version": 1,
            "provider": "codex",
            "host": CODEX_MAC,
            "verb": "start",
            "task_id": "task-" + "0" * 8 + "-0000-4000-8000-" + "0" * 12,
            "attempt": 1,
            "packet_sha256": "a" * 64,
            "operands_sha256": "b" * 64,
            "payload_sha256": "c" * 64,
            "lease_id": "lease",
            "lease_owner": "owner",
            "jti": "d" * 64,
            "issued_at": 1,
            "expires_at": 2,
        }

    def test_a_claim_without_an_epoch_is_still_valid(self):
        from fleet_marshal.remote_capability import validate_claim_shape

        validate_claim_shape(self.base_claims())

    def test_a_claim_with_an_epoch_is_valid(self):
        from fleet_marshal.remote_capability import validate_claim_shape

        validate_claim_shape({**self.base_claims(), "authority_epoch": 4})

    def test_a_malformed_epoch_is_refused(self):
        from fleet_marshal.remote_capability import validate_claim_shape

        for bad in (0, -1, "3", True, 2**31):
            with self.assertRaises(AiLinkError):
                validate_claim_shape({**self.base_claims(), "authority_epoch": bad})

    def test_exact_authority_identity_is_valid(self):
        from fleet_marshal.remote_capability import validate_claim_shape

        validate_claim_shape({**self.base_claims(), "authority_epoch": 2,
                             "authority_id": "au-" + "a" * 32,
                             "authority_key_id": "ak-" + "b" * 32})

    def test_malformed_authority_identity_is_refused(self):
        from fleet_marshal.remote_capability import validate_claim_shape

        for field in ("authority_id", "authority_key_id"):
            for bad in (True, 2, "", "old", "au-" + "x" * 32):
                with self.subTest(field=field, bad=bad), self.assertRaises(AiLinkError):
                    validate_claim_shape({**self.base_claims(), field: bad})

    def test_an_unknown_claim_key_is_still_refused(self):
        from fleet_marshal.remote_capability import validate_claim_shape

        with self.assertRaises(AiLinkError):
            validate_claim_shape({**self.base_claims(), "anything": 1})


# ---------------------------------------------------------------------------
# staging, activation and rollback
# ---------------------------------------------------------------------------


class StagingTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.inventory_dir = self.root / "inventory.d"
        self.live = self.root / "inventory.json"
        self.identity_floor = self.root / "node-identity-floor.json"
        self.activation_journal = self.root / "inventory-activation.json"

    def stage(self, *args: str):
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(PACKAGE_ROOT)
        return subprocess.run(
            [
                sys.executable,
                str(STAGE_TOOL),
                "--inventory-dir",
                str(self.inventory_dir),
                "--live",
                str(self.live),
                "--identity-floor",
                str(self.identity_floor),
                "--activation-journal",
                str(self.activation_journal),
                "--state-dir",
                str(self.state_dir),
                *args,
            ],
            capture_output=True,
            text=True,
            env=environment,
        )

    def staged_generation(self) -> str:
        result = self.stage("stage", "--from-legacy")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["generation_id"]

    def test_system_stage_checks_log_against_the_installed_control_identity(self):
        from importlib import util as import_util
        from types import SimpleNamespace
        from contextlib import redirect_stdout
        from io import StringIO

        spec = import_util.spec_from_file_location("stage_inventory_node_log", STAGE_TOOL)
        staging = import_util.module_from_spec(spec)
        spec.loader.exec_module(staging)

        self.state_dir.mkdir(exist_ok=True)
        log = self.state_dir / "nodes.jsonl"
        log.touch(mode=0o640)
        log_inode = log.stat().st_ino
        real_fstat = os.fstat
        unit = self.root / "ai-link-control.service"
        template = STAGE_TOOL.with_name(unit.name).read_text(encoding="utf-8")
        unit.write_text(template.replace("User=ai-link-control", "User=custom-control").replace(
            "--socket-group ai-link-control-client", "--socket-group custom-control-client"
        ), encoding="utf-8")
        args = [
            "--inventory-dir", str(self.inventory_dir), "--live", str(self.live),
            "--identity-floor", str(self.identity_floor), "--state-dir", str(self.state_dir),
            "stage", "--from-legacy",
        ]

        for uid, gid, error in (
            (999, 997, None), (998, 997, "expected authority uid 999"),
            (999, 996, "expected client gid 997"),
        ):
            with self.subTest(uid=uid, gid=gid):
                def log_fstat(fd):
                    info = real_fstat(fd)
                    if info.st_ino != log_inode:
                        return info
                    return SimpleNamespace(
                        st_mode=info.st_mode, st_nlink=info.st_nlink,
                        st_size=info.st_size, st_uid=uid, st_gid=gid,
                    )

                output = StringIO()
                with (
                    patch.object(staging, "SYSTEM_NODE_STATE_DIR", self.state_dir),
                    patch.object(staging, "CONTROL_UNIT", unit),
                    patch("pwd.getpwnam", side_effect={"custom-control": SimpleNamespace(pw_uid=999)}.__getitem__),
                    patch("grp.getgrnam", side_effect={"custom-control-client": SimpleNamespace(gr_gid=997)}.__getitem__),
                    patch("os.getgroups", return_value=[]),
                    patch("os.fstat", side_effect=log_fstat),
                    redirect_stdout(output),
                ):
                    status = staging.main(args)
                result = json.loads(output.getvalue())
                if error is None:
                    self.assertEqual(status, 0, result)
                    self.assertTrue(result["compatible"])
                else:
                    self.assertEqual(status, 65, result)
                    self.assertFalse(result["compatible"])
                    self.assertTrue(any(error in problem for problem in result["problems"]), result)

    def test_system_activate_refuses_live_writer_sockets(self):
        from argparse import Namespace
        from importlib import util as import_util

        spec = import_util.spec_from_file_location(
            "stage_inventory_under_test", STAGE_TOOL
        )
        staging = import_util.module_from_spec(spec)
        spec.loader.exec_module(staging)

        sock = self.root / "control.sock"
        sock.write_text("", encoding="utf-8")
        args = Namespace(live=str(staging.SYSTEM_INVENTORY_PATH))
        with patch.object(staging, "WRITER_SOCKETS", (sock,)):
            with self.assertRaises(staging.StagingError) as refused:
                staging._assert_writers_stopped(args)
        self.assertIn("writer sockets still exist", str(refused.exception))
        staging._assert_writers_stopped(Namespace(live=str(self.live)))

    def test_system_writer_probe_is_bounded_and_technical_failures_refuse(self):
        from argparse import Namespace
        from importlib import util as import_util

        spec = import_util.spec_from_file_location(
            "stage_inventory_probe_under_test", STAGE_TOOL
        )
        staging = import_util.module_from_spec(spec)
        spec.loader.exec_module(staging)
        args = Namespace(live=str(staging.SYSTEM_INVENTORY_PATH))
        with patch.object(staging, "WRITER_SOCKETS", ()), patch.object(
            staging.subprocess, "run", side_effect=subprocess.TimeoutExpired("systemctl", 5)
        ) as run:
            with self.assertRaisesRegex(staging.StagingError, "cannot prove"):
                staging._assert_writers_stopped(args)
        self.assertEqual(run.call_args.kwargs["timeout"], 5)
        with patch.object(staging, "WRITER_SOCKETS", ()), patch.object(
            staging.subprocess, "run", side_effect=FileNotFoundError("systemctl")
        ):
            with self.assertRaisesRegex(staging.StagingError, "cannot prove"):
                staging._assert_writers_stopped(args)

    def test_rollback_uses_the_same_writer_stop_fence_as_activation(self):
        from argparse import Namespace
        from importlib import util as import_util

        spec = import_util.spec_from_file_location(
            "stage_inventory_rollback_under_test", STAGE_TOOL
        )
        staging = import_util.module_from_spec(spec)
        spec.loader.exec_module(staging)
        with patch.object(
            staging, "_assert_writers_stopped",
            side_effect=staging.StagingError("writer fence sentinel"),
        ) as fence:
            with self.assertRaisesRegex(staging.StagingError, "writer fence sentinel"):
                staging.command_rollback(Namespace())
        fence.assert_called_once()

    def test_stage_validate_activate_list_round_trip(self):
        generation = self.staged_generation()
        candidate = self.inventory_dir / f"{generation}.json"
        self.assertEqual(self.stage("validate", str(candidate)).returncode, 0)
        activated = self.stage("activate", str(candidate))
        self.assertEqual(activated.returncode, 0, activated.stderr)
        listing = json.loads(self.stage("list").stdout)
        self.assertEqual(listing["live"], generation)
        self.assertIn(generation, listing["retained"])

    def test_the_activated_generation_is_what_the_engine_reads(self):
        generation = self.staged_generation()
        self.stage("activate", str(self.inventory_dir / f"{generation}.json"))
        topology = current_topology(
            inventory_path=self.live,
            state_dir=self.state_dir,
            identity_floor_path=self.identity_floor,
            activation_journal_path=self.activation_journal,
            identity_expected_uid=os.getuid(),
        )
        self.assertFalse(topology.legacy)
        self.assertTrue(topology.generation_id.startswith("gen-1-"))
        self.assertEqual(compatibility_violations(topology.lanes), [])

    def test_an_incompatible_generation_is_refused_before_the_live_path_moves(self):
        generation = self.staged_generation()
        candidate = self.inventory_dir / f"{generation}.json"
        self.stage("activate", str(candidate))
        before = self.live.read_bytes()
        value = json.loads(candidate.read_text(encoding="utf-8"))
        coordinator_node = next(
            node_id
            for node_id, entry in value["nodes"].items()
            if entry["lane"] == COORDINATOR_CLAUDE
        )
        value["nodes"][coordinator_node]["capacity"] = COORDINATOR_CAPACITY - 1
        value["generation"] = 2
        broken = self.root / "broken.json"
        broken.write_text(json.dumps(value), encoding="utf-8")
        os.chmod(broken, 0o644)
        result = self.stage("activate", str(broken))
        self.assertEqual(result.returncode, 65)
        self.assertIn("refusing to activate", result.stderr)
        self.assertEqual(self.live.read_bytes(), before)

    def test_force_cannot_repurpose_an_unadopted_node_identity(self):
        generation = self.staged_generation()
        first = self.inventory_dir / f"{generation}.json"
        activated = self.stage("activate", str(first))
        self.assertEqual(activated.returncode, 0, activated.stderr)
        before_live = self.live.read_bytes()
        before_floor = self.identity_floor.read_bytes()
        value = json.loads(first.read_text(encoding="utf-8"))
        mac_node = next(
            node_id for node_id, node in value["nodes"].items()
            if node["lane"] == MAC_CODEX
        )
        coordinator_node = next(
            node_id for node_id, node in value["nodes"].items()
            if node["lane"] == COORDINATOR_CLAUDE
        )
        old_mac = value["nodes"][mac_node]
        coordinator = value["nodes"].pop(coordinator_node)
        value["nodes"][mac_node] = {**coordinator, "instance_id": new_instance_id()}
        value["nodes"][new_node_id()] = {
            **old_mac,
            "instance_id": new_instance_id(),
        }
        value["generation"] = 2
        hostile = self.root / "repurposed.json"
        hostile.write_text(json.dumps(value), encoding="utf-8")
        hostile.chmod(0o644)

        result = self.stage("activate", str(hostile), "--force")
        self.assertEqual(result.returncode, 65)
        self.assertIn("permanently pinned", result.stderr)
        self.assertEqual(self.live.read_bytes(), before_live)
        self.assertEqual(self.identity_floor.read_bytes(), before_floor)

    def test_force_cannot_replace_an_instance_by_inventory_edit(self):
        generation = self.staged_generation()
        first = self.inventory_dir / f"{generation}.json"
        self.assertEqual(self.stage("activate", str(first)).returncode, 0)
        value = json.loads(first.read_text(encoding="utf-8"))
        mac_node = next(
            node_id for node_id, node in value["nodes"].items()
            if node["lane"] == MAC_CODEX
        )
        value["nodes"][mac_node]["instance_id"] = new_instance_id()
        value["generation"] = 2
        hostile = self.root / "instance-edit.json"
        hostile.write_text(json.dumps(value), encoding="utf-8")
        hostile.chmod(0o644)

        result = self.stage("activate", str(hostile), "--force")
        self.assertEqual(result.returncode, 65)
        self.assertIn("verified broker node_replaced", result.stderr)

    def test_rollback_selects_an_exact_retained_generation(self):
        first = self.staged_generation()
        self.stage("activate", str(self.inventory_dir / f"{first}.json"))
        original = self.live.read_bytes()
        value = json.loads(self.live.read_text(encoding="utf-8"))
        if STANDBY_WORKER:
            lane = add_standby_worker(value, state="disabled")
        else:
            lane = MAC_CODEX
            mac_node = next(node for node in value["nodes"].values() if node["lane"] == lane)
            mac_node["description"] = "Updated node description"
        value["generation"] = 2
        second = self.root / "second.json"
        second.write_text(json.dumps(value), encoding="utf-8")
        os.chmod(second, 0o644)
        self.assertEqual(self.stage("activate", str(second)).returncode, 0)
        self.assertEqual(
            current_topology(inventory_path=self.live, state_dir=None).capacity(lane),
            PROFILE.lane(lane)["concurrency"],
        )
        rolled = self.stage("rollback", first)
        self.assertEqual(rolled.returncode, 0, rolled.stderr)
        self.assertEqual(self.live.read_bytes(), original)

    def test_rollback_to_an_unretained_generation_is_refused(self):
        result = self.stage("rollback", "gen-9-deadbeefdead")
        self.assertEqual(result.returncode, 65)
        self.assertIn("never reconstructs one", result.stderr)

    def test_retention_prunes_numeric_generations_not_lexical_filenames(self):
        value = json.loads(render(legacy_projection()).decode("utf-8"))
        activated = []
        for generation in range(1, 13):
            value["generation"] = generation
            source = self.root / f"source-{generation}.json"
            source.write_text(json.dumps(value), encoding="utf-8")
            os.chmod(source, 0o644)
            staged = self.stage("stage", str(source))
            self.assertEqual(staged.returncode, 0, staged.stderr)
            generation_id = json.loads(staged.stdout)["generation_id"]
            activated.append(generation_id)
            result = self.stage(
                "activate", str(self.inventory_dir / f"{generation_id}.json")
            )
            self.assertEqual(result.returncode, 0, result.stderr)

        listing = json.loads(self.stage("list").stdout)
        self.assertEqual(listing["retained"], activated[-10:])
        self.assertFalse(any(self.inventory_dir.glob("gen-1-*.json")))
        self.assertFalse(any(self.inventory_dir.glob("gen-2-*.json")))

    def test_activating_an_older_generation_needs_rollback_not_activate(self):
        first = self.staged_generation()
        candidate = self.inventory_dir / f"{first}.json"
        value = json.loads(candidate.read_text(encoding="utf-8"))
        value["generation"] = 5
        newer = self.root / "newer.json"
        newer.write_text(json.dumps(value), encoding="utf-8")
        os.chmod(newer, 0o644)
        self.assertEqual(self.stage("activate", str(newer)).returncode, 0)
        result = self.stage("activate", str(candidate))
        self.assertEqual(result.returncode, 65)
        self.assertIn("use rollback", result.stderr)

    def test_diff_reports_what_activation_would_change(self):
        generation = self.staged_generation()
        candidate = self.inventory_dir / f"{generation}.json"
        payload = json.loads(self.stage("diff", str(candidate)).stdout)
        self.assertEqual(payload["live_generation"], "gen-legacy")
        self.assertEqual(payload["problems"], [])

    def test_staging_never_touches_a_sqlite_store(self):
        store = self.root / "control.sqlite3"
        store.write_bytes(b"SQLite format 3\x00")
        digest = store.read_bytes()
        generation = self.staged_generation()
        self.stage("activate", str(self.inventory_dir / f"{generation}.json"))
        self.stage("rollback", generation)
        self.assertEqual(store.read_bytes(), digest)


# ---------------------------------------------------------------------------
# the CLI surface
# ---------------------------------------------------------------------------


class NodeCliTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.inventory_path = self.root / "inventory.json"
        self.inventory_path.write_bytes(render(legacy_projection()))
        os.chmod(self.inventory_path, 0o644)
        self.inventory = load_inventory(self.inventory_path)
        self.mac_node = lane_node(self.inventory, MAC_CODEX).node_id

    def run_node(self, *args: str):
        from fleet_marshal.cli import run_cli

        config_path = self.root / "owner-config.json"
        config_path.write_text(json.dumps({
            "schema_version": 1,
            "state_dir": str(self.state_dir),
            "client_role": "owner",
            "control": {"backend": "local-ledger"},
            "trust_environment": False,
        }), encoding="utf-8")
        with patch("fleet_marshal.config.config_path", return_value=config_path):
            return run_cli(
                [
                    "node",
                    *args,
                    "--inventory",
                    str(self.inventory_path),
                    "--state-dir",
                    str(self.state_dir),
                ]
            )

    def test_generate_id_produces_opaque_identities(self):
        from fleet_marshal.inventory import INSTANCE_ID_RE, NODE_ID_RE

        self.assertTrue(NODE_ID_RE.fullmatch(new_node_id()))
        self.assertTrue(INSTANCE_ID_RE.fullmatch(new_instance_id()))

    def test_list_and_drain_and_status_work_through_the_cli(self):
        self.assertEqual(self.run_node("list", "--json"), 0)
        self.assertEqual(self.run_node("drain", self.mac_node, "--reason", "moving"), 0)
        self.assertEqual(self.run_node("status", self.mac_node, "--json"), 0)
        log = NodeLog(self.state_dir)
        self.assertEqual(log.lifecycles()[self.mac_node].state, "draining")

    def test_relocating_onto_an_unpinned_route_fails_closed(self):
        self.assertEqual(
            self.run_node("relocate", self.mac_node, "--route", "wireguard"),
            UsageError.exit_code,
        )


class AuthorityAgreesWithSchedulerTests(TempCase):
    """The broker and the scheduler must answer "may this lane claim?" alike.

    They are separate processes with separate copies of the rule, which is the
    point — but if they resolve *different* generations, the scheduler makes a
    claim the authority refuses for a reason nothing surfaces, and the lane
    looks stuck for no visible cause.
    """

    def setUp(self) -> None:
        super().setUp()
        self.controld = self._load_controld()

    @staticmethod
    def _load_controld():
        from importlib import util as import_util

        spec = import_util.spec_from_file_location(
            "controld_under_test", PACKAGE_ROOT / "install" / "controld.py"
        )
        module = import_util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def inventory_with_extra_capacity(self):
        value = document(legacy_projection())
        lane = add_standby_worker(value)
        self.enterContext(provisioned_worker())
        return parse_inventory(value, source="test"), lane

    def store(self, topology):
        return self.controld.ControlStore(
            self.root / f"control-{id(topology)}.sqlite3", topology=topology
        )

    def test_the_legacy_capacity_is_unchanged_without_an_inventory(self):
        store = self.store(None)
        self.addCleanup(store.close)
        for lane in PROFILE.lanes:
            with self.subTest(lane=lane["name"]):
                self.assertEqual(store.lane_capacity(lane["name"]), lane["concurrency"])
        self.assertIsNone(store.lane_capacity("nonsense-lane"))

    @unittest.skipUnless(STANDBY_WORKER, "profile has no standby worker transport")
    def test_the_authority_honours_capacity_a_generation_added(self):
        inventory, lane = self.inventory_with_extra_capacity()
        topology = build_topology(inventory)
        store = self.store(topology)
        self.addCleanup(store.close)
        self.assertEqual(store.lane_capacity(lane), PROFILE.lane(lane)["concurrency"] + 1)
        self.assertEqual(store.lane_capacity(lane), topology.capacity(lane))

    def test_the_authority_and_the_engine_agree_lane_by_lane(self):
        inventory = self.inventory_with_extra_capacity()[0] if STANDBY_WORKER else legacy_projection()
        topology = build_topology(inventory)
        store = self.store(topology)
        self.addCleanup(store.close)
        engine = self.engine(topology=topology)
        for lane in sorted(topology.lanes):
            self.assertEqual(
                store.lane_capacity(lane),
                engine.topology.capacity(lane),
                f"authority and scheduler disagree about {lane}",
            )

    @unittest.skipUnless(STANDBY_WORKER, "profile has no standby worker transport")
    def test_a_drained_node_takes_the_lane_to_zero_on_both_sides(self):
        inventory, lane = self.inventory_with_extra_capacity()
        log = NodeLog(self.state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        admin = NodeAdmin(inventory, log)
        for node in inventory.nodes.values():
            if node.lane == lane:
                admin.drain(node.node_id)
        topology = build_topology(inventory, log.lifecycles())
        store = self.store(topology)
        self.addCleanup(store.close)
        self.assertEqual(store.lane_capacity(lane), 0)
        self.assertFalse(topology.placement(lane).ok)

    def test_a_missing_inventory_path_is_the_legacy_generation_not_a_failure(self):
        self.assertFalse(self.controld._inventory_present(str(self.root / "absent.json")))
        inventory_path = self.root / "inventory.json"
        inventory_path.write_bytes(render(legacy_projection()))
        self.assertTrue(self.controld._inventory_present(str(inventory_path)))


class SharedLifecycleLogTests(TempCase):
    """A drain the scheduler cannot see stops nothing."""

    def test_the_config_can_name_one_shared_lifecycle_log(self):
        from fleet_marshal.config import load_config

        target = self.root / "config.json"
        target.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": str(self.state_dir),
                    "node_state_dir": "/var/lib/ai-link",
                    "client_role": "runner",
                    "control": {"backend": "local-ledger"},
                    "trust_environment": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(target, 0o600)
        config = load_config(target)
        self.assertEqual(str(config.node_state_dir), "/var/lib/ai-link")
        self.assertNotEqual(config.node_state_dir, config.state_dir)

    def test_a_relative_node_state_dir_is_refused(self):
        from fleet_marshal.config import load_config

        target = self.root / "config.json"
        target.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": str(self.state_dir),
                    "node_state_dir": "var/lib/ai-link",
                    "control": {"backend": "local-ledger"},
                    "trust_environment": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(target, 0o600)
        with self.assertRaises(AiLinkError) as caught:
            load_config(target)
        self.assertIn("must be an absolute lexical path", str(caught.exception))

    def test_a_config_without_it_falls_back_to_the_state_dir(self):
        from fleet_marshal.config import load_config

        target = self.root / "config.json"
        target.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": str(self.state_dir),
                    "control": {"backend": "local-ledger"},
                    "trust_environment": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(target, 0o600)
        self.assertIsNone(load_config(target).node_state_dir)

    def test_the_installer_points_both_clients_at_the_same_log(self):
        body = (PACKAGE_ROOT / "install" / "install-ai-link-control").read_text(
            encoding="utf-8"
        )
        self.assertIn("state_dir_logical=$state_dir", body)
        self.assertEqual(body.count('"node_state_dir": "$state_dir_logical"'), 2)
        unit = (PACKAGE_ROOT / "install" / "ai-link-control.service").read_text(
            encoding="utf-8"
        )
        self.assertIn("--node-state-dir /var/lib/ai-link", unit)
        self.assertIn("--inventory /etc/ai-link/inventory.json", unit)


class ConformanceHarnessTests(TempCase):
    """A node is not conformant because nothing objected."""

    def setUp(self) -> None:
        super().setUp()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.inventory_path = self.root / "inventory.json"
        self.inventory_path.write_bytes(render(legacy_projection()))
        os.chmod(self.inventory_path, 0o644)
        self.inventory = load_inventory(self.inventory_path)
        self.mac_node = lane_node(self.inventory, MAC_CODEX).node_id

    def conformance(self, *args: str):
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(PACKAGE_ROOT)
        result = subprocess.run(
            [
                sys.executable,
                str(PACKAGE_ROOT / "install" / "node-conformance.py"),
                *args,
                "--inventory",
                str(self.inventory_path),
                "--state-dir",
                str(self.state_dir),
            ],
            capture_output=True,
            text=True,
            env=environment,
        )
        return result

    def test_an_unattested_node_is_not_conformant(self):
        result = self.conformance(self.mac_node)
        self.assertEqual(result.returncode, 65)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["conformant"])
        self.assertEqual(payload["failed"], [])
        self.assertEqual(len(payload["pending"]), 12)
        self.assertIn("not proven yet", payload["verdict"])

    def test_a_full_attestation_makes_a_node_conformant(self):
        from importlib import util as import_util

        spec = import_util.spec_from_file_location(
            "node_conformance", PACKAGE_ROOT / "install" / "node-conformance.py"
        )
        module = import_util.module_from_spec(spec)
        spec.loader.exec_module(module)
        attestation = {
            "schema_version": 1,
            "node_id": self.mac_node,
            "checks": {
                name: {"result": "pass", "evidence": f"operator ran {command}"}
                for name, _description, command in module.LIVE_CHECKS
            },
        }
        target = self.root / "attest.json"
        target.write_text(json.dumps(attestation), encoding="utf-8")
        result = self.conformance(self.mac_node, "--attest", str(target))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["conformant"])

    def test_an_attestation_without_evidence_is_refused(self):
        attestation = {
            "schema_version": 1,
            "node_id": self.mac_node,
            "checks": {"read-only-task": {"result": "pass", "evidence": ""}},
        }
        target = self.root / "attest.json"
        target.write_text(json.dumps(attestation), encoding="utf-8")
        result = self.conformance(self.mac_node, "--attest", str(target))
        self.assertEqual(result.returncode, 65)
        self.assertIn("records no evidence", result.stderr)

    def test_an_attestation_for_another_node_does_not_transfer(self):
        other = lane_node(self.inventory, COORDINATOR_CLAUDE).node_id
        attestation = {
            "schema_version": 1,
            "node_id": other,
            "checks": {
                "read-only-task": {"result": "pass", "evidence": "ran it on the other"}
            },
        }
        target = self.root / "attest.json"
        target.write_text(json.dumps(attestation), encoding="utf-8")
        result = self.conformance(self.mac_node, "--attest", str(target))
        self.assertEqual(result.returncode, 65)
        self.assertIn("attestation-binds-node", json.loads(result.stdout)["failed"])

    def test_a_revoked_node_is_never_conformant(self):
        log = NodeLog(self.state_dir)
        admin = NodeAdmin(self.inventory, log)
        admin.drain(self.mac_node)
        admin.revoke(self.mac_node)
        payload = json.loads(self.conformance(self.mac_node).stdout)
        self.assertIn("lifecycle", payload["failed"])

    def test_an_undeclared_node_is_refused_immediately(self):
        payload = json.loads(self.conformance(new_node_id()).stdout)
        self.assertEqual(payload["failed"], ["declared"])


if __name__ == "__main__":
    unittest.main()
