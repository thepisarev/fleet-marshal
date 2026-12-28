"""A node identity remains meaningful after inventory generations are pruned."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from .harness import TempCase

from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX  # noqa: E402
from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.identity_floor import (  # noqa: E402
    FLOOR_MODE,
    advance_floor,
    assert_monotonic_floor,
    begin_activation,
    bootstrap_floor,
    coherent_floor_for_live,
    finish_activation,
    floor_bytes,
    load_floor,
)
from fleet_marshal.inventory import (  # noqa: E402
    new_instance_id,
    new_node_id,
    parse_inventory,
    render,
)
from fleet_marshal.nodes import NodeAdmin, NodeLog  # noqa: E402
from fleet_marshal.topology import legacy_projection  # noqa: E402
from fleet_marshal.topology import current_topology  # noqa: E402


def document(inventory):
    return json.loads(render(inventory).decode("utf-8"))


def lane_node(inventory, lane: str):
    return next(node for node in inventory.nodes.values() if node.lane == lane)


class IdentityFloorTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.state_dir.mkdir(parents=True)
        self.log = NodeLog(self.state_dir)
        self.live = legacy_projection(generation=1)
        self.mac_node_id = lane_node(self.live, MAC_CODEX).node_id
        self.floor = bootstrap_floor(self.live)

    def candidate(self, change, *, generation: int = 2):
        value = document(self.live)
        change(value)
        value["generation"] = generation
        return parse_inventory(value, source="identity-floor-test")

    def records(self):
        return self.log.read_verified()

    def test_the_confirmed_unadopted_repurpose_is_refused(self):
        """Lane totals remain compatible; the opaque id itself still cannot move."""
        old_coordinator = lane_node(self.live, COORDINATOR_CLAUDE).node_id

        def repurpose(value):
            old_mac = value["nodes"][self.mac_node_id]
            coordinator = value["nodes"].pop(old_coordinator)
            value["nodes"][self.mac_node_id] = {
                **coordinator,
                "instance_id": new_instance_id(),
            }
            value["nodes"][new_node_id()] = {
                **old_mac,
                "instance_id": new_instance_id(),
            }

        candidate = self.candidate(repurpose)
        with self.assertRaisesRegex(AiLinkError, "permanently pinned.*allocate a new"):
            advance_floor(self.floor, self.live, candidate)

    def test_an_inventory_edit_cannot_replace_an_instance(self):
        replacement = new_instance_id()
        candidate = self.candidate(
            lambda value: value["nodes"][self.mac_node_id].update(instance_id=replacement)
        )
        with self.assertRaisesRegex(AiLinkError, "without a newer verified.*replaced"):
            advance_floor(self.floor, self.live, candidate)

    def test_only_a_verified_broker_replace_advances_the_instance(self):
        admin = NodeAdmin(self.live, self.log)
        replacement = new_instance_id()
        admin.drain(self.mac_node_id)
        admin.replace_instance(self.mac_node_id, replacement)
        candidate = self.candidate(
            lambda value: value["nodes"][self.mac_node_id].update(instance_id=replacement)
        )

        advanced = advance_floor(
            self.floor, self.live, candidate, self.records()
        )
        pinned = advanced["nodes"][self.mac_node_id]
        self.assertEqual(pinned["current_instance"], replacement)
        self.assertEqual(pinned["instances"], [
            self.live.nodes[self.mac_node_id].instance_id,
            replacement,
        ])
        self.assertGreater(pinned["instance_event_seq"], 0)
        self.assertGreater(
            pinned["instance_authority_epoch"],
            self.floor["nodes"][self.mac_node_id]["instance_authority_epoch"],
        )
        self.assertGreater(
            pinned["route_generation"],
            self.floor["nodes"][self.mac_node_id]["route_generation"],
        )

    def test_post_replace_rollback_never_moves_the_floor_backwards(self):
        admin = NodeAdmin(self.live, self.log)
        replacement = new_instance_id()
        admin.drain(self.mac_node_id)
        admin.replace_instance(self.mac_node_id, replacement)
        candidate = self.candidate(
            lambda value: value["nodes"][self.mac_node_id].update(instance_id=replacement)
        )
        advanced = advance_floor(self.floor, self.live, candidate, self.records())

        with self.assertRaisesRegex(AiLinkError, "previous generation.*authorize only"):
            advance_floor(advanced, candidate, self.live, self.records())
        rolled = advance_floor(
            advanced, candidate, self.live, self.records(), rollback=True
        )
        self.assertEqual(rolled["nodes"][self.mac_node_id]["current_instance"], replacement)

    def _with_direct_route(self, value):
        value["nodes"][self.mac_node_id]["routes"]["direct"] = {
            "transport": "ssh",
            "endpoint": "alternate-endpoint",
            "preference": 2,
        }

    def test_default_route_cannot_change_without_relocate(self):
        def mutate(value):
            self._with_direct_route(value)
            value["nodes"][self.mac_node_id]["default_route"] = "direct"

        candidate = self.candidate(mutate)
        with self.assertRaisesRegex(AiLinkError, "without a newer verified.*relocated"):
            advance_floor(self.floor, self.live, candidate)

    def test_only_a_verified_relocate_advances_route_selection(self):
        routed = self.candidate(self._with_direct_route)
        floor_with_route = advance_floor(self.floor, self.live, routed)
        admin = NodeAdmin(routed, self.log)
        admin.relocate(self.mac_node_id, "direct")
        value = document(routed)
        value["nodes"][self.mac_node_id]["default_route"] = "direct"
        value["generation"] = 3
        candidate = parse_inventory(value, source="after-relocate")

        advanced = advance_floor(
            floor_with_route, routed, candidate, self.records()
        )
        pinned = advanced["nodes"][self.mac_node_id]
        self.assertEqual(pinned["selected_route"], "direct")
        self.assertEqual(pinned["selected_routes"], ["primary", "direct"])
        self.assertGreater(pinned["route_event_seq"], 0)

    def test_a_route_name_cannot_change_endpoint_or_transport(self):
        def mutate(value):
            value["nodes"][self.mac_node_id]["routes"]["primary"].update(
                endpoint="alternate-endpoint"
            )

        candidate = self.candidate(mutate)
        with self.assertRaisesRegex(AiLinkError, "route name 'primary'.*new route name"):
            advance_floor(self.floor, self.live, candidate)

    def test_a_route_name_cannot_change_other_executable_fields(self):
        for field, value in (
            ("preference", 9),
            ("wrapper_path", "/usr/local/libexec/ai-link/another-gate"),
            ("via", "another-hop"),
        ):
            with self.subTest(field=field):
                candidate = self.candidate(
                    lambda document, field=field, value=value: document["nodes"][
                        self.mac_node_id
                    ]["routes"]["primary"].update({field: value})
                )
                with self.assertRaisesRegex(AiLinkError, "route name 'primary'"):
                    advance_floor(self.floor, self.live, candidate)

    def test_raw_inventory_epoch_cannot_advance_or_regress(self):
        for epoch in (2,):
            candidate = self.candidate(
                lambda value, epoch=epoch: value["nodes"][self.mac_node_id].update(
                    authority_epoch=epoch
                )
            )
            with self.assertRaisesRegex(AiLinkError, "raw inventory authority_epoch"):
                advance_floor(self.floor, self.live, candidate)

    def test_removed_route_history_survives_and_refuses_redefinition(self):
        with_direct = self.candidate(self._with_direct_route)
        floor_two = advance_floor(self.floor, self.live, with_direct)
        value = document(with_direct)
        value["nodes"][self.mac_node_id]["routes"].pop("direct")
        value["generation"] = 3
        without = parse_inventory(value, source="without-route")
        floor_three = advance_floor(floor_two, with_direct, without)
        self.assertIn("direct", floor_three["nodes"][self.mac_node_id]["routes"])

        value = document(without)
        value["nodes"][self.mac_node_id]["routes"]["direct"] = {
            "transport": "ssh",
            "endpoint": "replacement-endpoint",
            "preference": 2,
        }
        value["generation"] = 4
        redefined = parse_inventory(value, source="redefined-route")
        with self.assertRaisesRegex(AiLinkError, "route name 'direct'.*new route name"):
            advance_floor(floor_three, without, redefined)

    def test_removed_node_history_survives_and_refuses_repurpose(self):
        value = document(self.live)
        old = value["nodes"].pop(self.mac_node_id)
        value["nodes"][new_node_id()] = {**old, "instance_id": new_instance_id()}
        value["generation"] = 2
        removed = parse_inventory(value, source="removed")
        floor_two = advance_floor(self.floor, self.live, removed)
        self.assertIn(self.mac_node_id, floor_two["nodes"])

        value = document(removed)
        coordinator = lane_node(removed, COORDINATOR_CLAUDE)
        value["nodes"][self.mac_node_id] = {
            **value["nodes"][coordinator.node_id],
            "instance_id": self.live.nodes[self.mac_node_id].instance_id,
            "routes": {
                "replacement": {
                    "transport": "local",
                    "endpoint": coordinator.route().endpoint,
                    "preference": 1,
                }
            },
            "default_route": "replacement",
        }
        value["nodes"].pop(coordinator.node_id)
        value["generation"] = 3
        reused = parse_inventory(value, source="reused")
        with self.assertRaisesRegex(AiLinkError, "permanently pinned"):
            advance_floor(floor_two, removed, reused)


class IdentityAuthorityFileTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.floor = bootstrap_floor(legacy_projection())
        self.path = self.root / "floor.json"
        self.path.write_bytes(floor_bytes(self.floor))
        self.path.chmod(FLOOR_MODE)

    def test_reader_requires_exact_owner_mode_regular_and_single_link(self):
        self.assertEqual(
            load_floor(self.path, expected_uid=os.getuid()), self.floor
        )
        self.path.chmod(0o664)
        with self.assertRaisesRegex(AiLinkError, "mode"):
            load_floor(self.path, expected_uid=os.getuid())
        self.path.chmod(FLOOR_MODE)
        hardlink = self.root / "hard-floor.json"
        os.link(self.path, hardlink)
        with self.assertRaisesRegex(AiLinkError, "hard links"):
            load_floor(self.path, expected_uid=os.getuid())

    def test_reader_refuses_symlink_corruption_and_missing_floor(self):
        link = self.root / "floor-link.json"
        link.symlink_to(self.path)
        with self.assertRaises(AiLinkError):
            load_floor(link, expected_uid=os.getuid())
        with self.assertRaisesRegex(AiLinkError, "missing"):
            load_floor(self.root / "absent.json", expected_uid=os.getuid())
        self.path.write_text("{broken", encoding="utf-8")
        with self.assertRaisesRegex(AiLinkError, "JSON"):
            load_floor(self.path, expected_uid=os.getuid())

    def test_a_floor_cannot_forget_a_removed_identity_or_history(self):
        smaller = json.loads(json.dumps(self.floor))
        smaller["revision"] += 1
        smaller["nodes"].pop(next(iter(smaller["nodes"])))
        with self.assertRaisesRegex(AiLinkError, "may not forget removed node"):
            assert_monotonic_floor(self.floor, smaller)

    @unittest.skipIf(os.getuid() == 0, "root owns the fixture already")
    def test_production_default_requires_exact_root_owner(self):
        with self.assertRaisesRegex(AiLinkError, "exact root authority uid 0"):
            load_floor(self.path)


class ActivationJournalTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.old_inventory = legacy_projection(generation=1)
        value = document(self.old_inventory)
        value["generation"] = 2
        self.new_inventory = parse_inventory(value, source="next")
        self.old_floor = bootstrap_floor(self.old_inventory)
        self.new_floor = advance_floor(
            self.old_floor, self.old_inventory, self.new_inventory
        )
        self.old_live = render(self.old_inventory)
        self.new_live = render(self.new_inventory)

    def world(self, name: str):
        root = self.root / name
        root.mkdir()
        live = root / "inventory.json"
        floor = root / "floor.json"
        journal = root / "journal.json"
        live.write_bytes(self.old_live)
        live.chmod(FLOOR_MODE)
        floor.write_bytes(floor_bytes(self.old_floor))
        floor.chmod(FLOOR_MODE)
        return live, floor, journal

    def begin(self, live: Path, floor: Path, journal: Path):
        begin_activation(
            journal,
            previous_live=self.old_live,
            next_live=self.new_live,
            previous_floor=self.old_floor,
            next_floor=self.new_floor,
            expected_uid=os.getuid(),
        )

    def test_each_replace_crash_has_a_coherent_runtime_view_and_recovers(self):
        for point in ("journal", "floor", "live"):
            with self.subTest(point=point):
                live, floor, journal = self.world(point)
                self.begin(live, floor, journal)
                if point != "journal":
                    with self.assertRaisesRegex(RuntimeError, "injected crash"):
                        finish_activation(
                            live, floor, journal,
                            expected_uid=os.getuid(), fail_after=point,
                        )
                visible = live.read_bytes()
                coherent = coherent_floor_for_live(
                    visible, floor, journal, expected_uid=os.getuid()
                )
                self.assertEqual(
                    coherent,
                    self.old_floor if visible == self.old_live else self.new_floor,
                )
                finish_activation(
                    live, floor, journal, expected_uid=os.getuid()
                )
                self.assertEqual(live.read_bytes(), self.new_live)
                self.assertEqual(
                    load_floor(floor, expected_uid=os.getuid()), self.new_floor
                )
                self.assertFalse(journal.exists())
                self.assertFalse(list(live.parent.glob("*.tmp")))

    def test_reformatted_floor_keeps_a_coherent_view_and_allows_activation(self):
        live, floor, journal = self.world("reformatted")
        floor.write_text(json.dumps(self.old_floor, indent=2), encoding="utf-8")
        self.assertEqual(load_floor(floor, expected_uid=os.getuid()), self.old_floor)
        self.begin(live, floor, journal)
        self.assertEqual(
            coherent_floor_for_live(live.read_bytes(), floor, journal, expected_uid=os.getuid()),
            self.old_floor,
        )

        with self.assertRaisesRegex(RuntimeError, "injected crash"):
            finish_activation(live, floor, journal, expected_uid=os.getuid(), fail_after="live")

        floor.write_text(json.dumps(self.new_floor, indent=2), encoding="utf-8")
        self.assertEqual(
            coherent_floor_for_live(live.read_bytes(), floor, journal, expected_uid=os.getuid()),
            self.new_floor,
        )
        finish_activation(live, floor, journal, expected_uid=os.getuid())
        self.assertEqual(live.read_bytes(), self.new_live)
        self.assertEqual(floor.read_bytes(), floor_bytes(self.new_floor))
        self.assertFalse(journal.exists())

    def test_tampering_with_either_side_is_not_recovered(self):
        for changed in ("live", "floor"):
            with self.subTest(changed=changed):
                live, floor, journal = self.world(changed)
                self.begin(live, floor, journal)
                if changed == "live":
                    live.write_bytes(b"not either generation\n")
                else:
                    floor.write_bytes(floor_bytes({**self.new_floor, "revision": self.new_floor["revision"] + 1}))
                with self.assertRaisesRegex(AiLinkError, "differs from both"):
                    finish_activation(live, floor, journal, expected_uid=os.getuid())

    def test_initial_activation_can_crash_before_live_exists(self):
        root = self.root / "initial"
        root.mkdir()
        live = root / "inventory.json"
        floor = root / "floor.json"
        journal = root / "journal.json"
        begin_activation(
            journal,
            previous_live=None,
            next_live=self.old_live,
            previous_floor=None,
            next_floor=self.old_floor,
            expected_uid=os.getuid(),
        )
        with self.assertRaises(RuntimeError):
            finish_activation(
                live, floor, journal, expected_uid=os.getuid(), fail_after="floor"
            )
        self.assertFalse(live.exists())
        finish_activation(live, floor, journal, expected_uid=os.getuid())
        self.assertEqual(live.read_bytes(), self.old_live)

    def test_runtime_requires_and_enforces_floor_for_an_installed_inventory(self):
        live, floor, journal = self.world("runtime")
        topology = current_topology(
            inventory_path=live,
            state_dir=self.state_dir,
            identity_floor_path=floor,
            activation_journal_path=journal,
            identity_expected_uid=os.getuid(),
        )
        self.assertEqual(topology.identity_floor, self.old_floor)

        floor.unlink()
        with self.assertRaisesRegex(AiLinkError, "missing"):
            current_topology(
                inventory_path=live,
                state_dir=self.state_dir,
                identity_floor_path=floor,
                activation_journal_path=journal,
                identity_expected_uid=os.getuid(),
            )

    def test_runtime_uses_the_old_coherent_pair_after_a_floor_first_crash(self):
        live, floor, journal = self.world("runtime-crash")
        self.begin(live, floor, journal)
        with self.assertRaises(RuntimeError):
            finish_activation(
                live, floor, journal,
                expected_uid=os.getuid(), fail_after="floor",
            )
        topology = current_topology(
            inventory_path=live,
            state_dir=self.state_dir,
            identity_floor_path=floor,
            activation_journal_path=journal,
            identity_expected_uid=os.getuid(),
        )
        self.assertEqual(topology.identity_floor, self.old_floor)

    def test_runtime_refuses_direct_inventory_identity_tampering(self):
        live, floor, journal = self.world("runtime-tamper")
        value = document(self.old_inventory)
        value["nodes"][next(iter(value["nodes"]))]["instance_id"] = new_instance_id()
        tampered = parse_inventory(value, source="tampered")
        live.write_bytes(render(tampered))
        with self.assertRaises(AiLinkError):
            current_topology(
                inventory_path=live,
                state_dir=self.state_dir,
                identity_floor_path=floor,
                activation_journal_path=journal,
                identity_expected_uid=os.getuid(),
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
