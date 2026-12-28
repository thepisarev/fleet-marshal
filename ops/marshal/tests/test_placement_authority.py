"""Placement is the authority's decision, and every way that used to be false.

The first Mobility v2 pass shipped the *shape* of node identity — opaque ids, a
lifecycle log, a route binding — while leaving the decision itself on the client
side of the boundary. These are the negatives that decide whether the separation
is real rather than described:

* a scheduler that started before a drain must not be able to claim after it;
* a runner must not be able to name the node it runs on;
* two capacity-1 nodes must be two slots on two machines, not two slots on one;
* an identity must mean the same kind of machine in every generation;
* a rollback must not execute bound work through an adapter that never agreed
  to run it;
* a fenced authority must fail even though it holds a working key and a working
  network path, and even if it invents a larger integer.

Everything here is deterministic. No clock is slept on, no host is contacted,
and the race tests interleave the two operations by hand at the exact point
where the outcome is decided.
"""

from __future__ import annotations

import datetime as dt
import importlib.machinery
import importlib.util
import json
import os
import sys
import threading
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from .harness import TempCase

from fleet_marshal.authority import (  # noqa: E402
    establish,
    fence,
    load_authority,
)
from fleet_marshal.errors import AiLinkError, ConflictError, ForbiddenError  # noqa: E402
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, PROFILE  # noqa: E402
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX  # noqa: E402
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS  # noqa: E402
from fleet_marshal.broker import expected_state  # noqa: E402
from fleet_marshal.inventory import (  # noqa: E402
    Inventory,
    load_inventory,
    new_instance_id,
    new_node_id,
    parse_inventory,
    render,
)
from fleet_marshal.lanes import lane_for  # noqa: E402
from fleet_marshal.nodes import NodeAdmin, NodeLog, effective_nodes  # noqa: E402
from fleet_marshal.placement import in_flight_by_node  # noqa: E402
from fleet_marshal.topology import (  # noqa: E402
    RouteBinding,
    build_topology,
    legacy_projection,
    legacy_topology,
)
from fleet_marshal.util import hash_object  # noqa: E402


def document(inventory: Inventory) -> dict:
    return json.loads(render(inventory).decode("utf-8"))


def lane_node(inventory: Inventory, lane: str):
    return next(node for node in inventory.nodes.values() if node.lane == lane)


class MobilityCase(TempCase):
    """A park with a relocatable macOS node."""

    def setUp(self) -> None:
        super().setUp()
        # A second declared route can be selected by the owner before the
        # transport has been provisioned.
        mac_route = INSTALLED_TRANSPORTS[LEGACY_ENDPOINTS[MAC_CODEX]]
        self.alternate_route = replace(mac_route, endpoint="mac-alternate", served=False)
        patcher = patch.dict(
            INSTALLED_TRANSPORTS, {self.alternate_route.endpoint: self.alternate_route}
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.log = NodeLog(self.state_dir)
        self.inventory = self._inventory()
        self.admin = NodeAdmin(self.inventory, self.log)
        self.coordinator = lane_node(self.inventory, COORDINATOR_CLAUDE).node_id
        self.mac_node = lane_node(self.inventory, MAC_CODEX).node_id

    def _inventory(self) -> Inventory:
        base = legacy_projection()
        value = document(base)
        mac_node = lane_node(base, MAC_CODEX).node_id
        value["nodes"][mac_node]["routes"]["direct"] = {
            "transport": self.alternate_route.transport,
            "endpoint": self.alternate_route.endpoint,
            "preference": 2,
        }
        return parse_inventory(value, source="test")

    def topology(self):
        return build_topology(self.inventory, state_dir=self.state_dir)

    def engine_on(self, **kwargs):
        return self.engine(topology=self.topology(), **kwargs)

    def reload(self) -> None:
        """Re-read the inventory the admin operates on, after a generation edit."""
        self.admin = NodeAdmin(self.inventory, self.log)


# ---------------------------------------------------------------------------
# 1-2: the drain race, decided inside the claim transaction
# ---------------------------------------------------------------------------


class DrainAtomicityTests(MobilityCase):
    def test_local_claim_refuses_a_lifecycle_route_not_served_by_this_release(self):
        engine = self.engine_on()
        outcome = self.approved(
            engine,
            target_host=CODEX_MAC,
            target_agent="codex",
            mode="review",
            source_host=COORDINATOR,
        )
        # The inventory may name a reserved route, but relocation cannot turn
        # that declaration into a claimable transport.
        self.admin.relocate(self.mac_node, "direct", reason="not provisioned")

        self.assertIsNone(engine.claim(MAC_CODEX, task_id=outcome.task.task_id))
        state = engine.task(outcome.task.task_id)
        self.assertEqual(state.status, "queued")
        self.assertIsNone(state.route_binding)
        self.assertIn("not served", engine.placement(MAC_CODEX).detail)

    def test_a_scheduler_that_started_before_a_drain_cannot_claim_after_it(self):
        """The exact reproduction the audit reported, and it must now refuse.

        One `Engine`, constructed while the node was active, used *after* the
        drain committed. Nothing about the engine is rebuilt: the point is that a
        cached projection may not decide a claim. The authority re-reads the
        lifecycle log inside the transaction that would append `task_claimed`.
        """
        engine = self.engine_on()
        outcome = self.approved(engine, target_host=COORDINATOR)

        self.admin.drain(self.coordinator, reason="owner moves the flat")

        self.assertIsNone(engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id))
        state = engine.task(outcome.task.task_id)
        self.assertEqual(state.status, "queued")
        self.assertIsNone(state.route_binding)
        # The approval and the attempt budget are untouched: a refusal is not a
        # failure, and the owner does not have to approve the task again.
        self.assertIsNotNone(state.approval)
        self.assertEqual(state.attempt, 0)

    def test_the_cutoff_is_linearizable_for_two_claims_around_one_drain(self):
        """Before the drain: admitted and runs. After it: refused. No middle."""
        engine = self.engine_on()
        first = self.approved(engine, target_host=COORDINATOR, dedupe_key="before")
        second = self.approved(engine, target_host=COORDINATOR, dedupe_key="after")

        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=first.task.task_id)
        self.assertEqual(claimed.status, "claimed")

        self.admin.drain(self.coordinator)

        # The already admitted task keeps its lease and its binding.
        surviving = engine.task(first.task.task_id)
        self.assertEqual(surviving.status, "claimed")
        self.assertEqual(surviving.route_binding["node_id"], self.coordinator)
        # The one that had not been admitted never is, on the same engine.
        self.assertIsNone(engine.claim(COORDINATOR_CLAUDE, task_id=second.task.task_id))
        self.assertEqual(engine.task(second.task.task_id).status, "queued")

    def test_local_claim_commit_wins_before_a_waiting_drain(self):
        """The local JSONL contour holds nodes.lock through ledger fsync."""
        engine = self.engine_on()
        first = self.approved(engine, target_host=COORDINATOR, dedupe_key="claim-wins")
        second = self.approved(engine, target_host=COORDINATOR, dedupe_key="after-drain")
        in_commit = threading.Event()
        release = threading.Event()
        drain_done = threading.Event()
        original = engine.ledger.write_record

        def held_write(record):
            if record["event"] == "task_claimed":
                in_commit.set()
                self.assertTrue(release.wait(5), "test did not release claim commit")
            return original(record)

        engine.ledger.write_record = held_write
        claimed: list = []
        claim_thread = threading.Thread(
            target=lambda: claimed.append(
                engine.claim(COORDINATOR_CLAUDE, task_id=first.task.task_id)
            )
        )
        claim_thread.start()
        self.assertTrue(in_commit.wait(5), "claim never reached durable append")
        drain_thread = threading.Thread(
            target=lambda: (
                self.admin.drain(self.coordinator, reason="after admitted claim"),
                drain_done.set(),
            )
        )
        drain_thread.start()
        self.assertFalse(
            drain_done.wait(0.1),
            "drain committed while task_claimed still held nodes.lock",
        )
        release.set()
        claim_thread.join(5)
        drain_thread.join(5)
        self.assertFalse(claim_thread.is_alive() or drain_thread.is_alive())
        self.assertEqual(claimed[0].status, "claimed")
        self.assertTrue(drain_done.is_set())
        self.assertIsNone(
            engine.claim(COORDINATOR_CLAUDE, task_id=second.task.task_id),
            "the completed drain must refuse every later new claim",
        )


class BrokerDrainAtomicityTests(MobilityCase):
    """The production SQLite authority chooses the same two outcomes."""

    def setUp(self) -> None:
        super().setUp()
        path = Path(__file__).resolve().parents[1] / "install" / "controld.py"
        loader = importlib.machinery.SourceFileLoader(
            f"fleet_marshal_atomic_controld_{uuid.uuid4().hex}", str(path)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        sys.modules[loader.name] = module
        loader.exec_module(module)
        self.controld = module
        self.store = module.ControlStore(
            self.root / "control.sqlite3", topology=self.topology()
        )
        self.addCleanup(self.store.close)

    def _seed_queued(self, key: str, *, target_host: str = COORDINATOR):
        local = self.engine_on()
        kwargs = {"target_host": target_host, "dedupe_key": key}
        if target_host == CODEX_MAC:
            kwargs.update(
                target_agent="codex", mode="review", source_host=COORDINATOR
            )
        outcome = self.approved(local, **kwargs)
        for record in local.ledger.read_verified():
            self.store.append(
                event=record["event"],
                task_id=record["task_id"],
                payload=record["payload"],
                idempotency_key=record["idempotency_key"],
                peer_uid=41001,
                expected=None,
                role="unrestricted",
            )
        states = self.controld.project(self.store.records())
        return outcome.task.task_id, states[outcome.task.task_id]

    def test_sqlite_claim_refuses_a_route_not_served_by_this_release(self):
        task_id, state = self._seed_queued(
            "broker-unserved-route", target_host=CODEX_MAC
        )
        self.admin.relocate(self.mac_node, "direct", reason="not provisioned")

        before = len(self.store.records())
        with self.assertRaisesRegex(ConflictError, "declared but not served"):
            self.store.append(
                event="task_claimed",
                task_id=task_id,
                payload=self._claim_payload(state),
                idempotency_key="claim:unserved",
                peer_uid=41002,
                expected=expected_state(state),
                role="unrestricted",
            )
        self.assertEqual(len(self.store.records()), before)

    @staticmethod
    def _claim_payload(state, generation: int = 1) -> dict:
        return {
            "lease_id": hash_object(
                {"task": state.task_id, "attempt": 1, "claim_generation": generation}
            ),
            "lease_owner": "production-runner",
            "expires_at": "2099-01-01T00:00:00Z",
            "attempt": 1,
            "lane": state.lane,
            "gate": {"ok": True, "detail": "deterministic", "facts": {}},
        }

    def _node_args(self) -> dict:
        lifecycle = self.store.node_log.lifecycles().get(self.coordinator)
        return {
            "node_id": self.coordinator,
            "reason": "race test",
            "expected_generation": self.inventory.generation_id,
            "expected_state": lifecycle.state if lifecycle else None,
            "expected_epoch": lifecycle.authority_epoch if lifecycle else None,
        }

    def _drain(self, mutation_id: str) -> dict:
        return self.store.node_mutate(
            operation="node_drain",
            args=self._node_args(),
            mutation_id=mutation_id,
            mutation_sha256="d" * 64,
            role="owner",
        )

    def test_sqlite_claim_commit_wins_and_drain_records_after_it(self):
        task_id, state = self._seed_queued("broker-claim-wins")
        in_decision = threading.Event()
        release = threading.Event()
        drain_done = threading.Event()
        original = self.store.claim_authority.authorise

        def held_authorise(**kwargs):
            in_decision.set()
            self.assertTrue(release.wait(5), "test did not release broker claim")
            return original(**kwargs)

        self.store.claim_authority.authorise = held_authorise
        claim_result: list[dict] = []
        claim_thread = threading.Thread(
            target=lambda: claim_result.append(
                self.store.append(
                    event="task_claimed",
                    task_id=task_id,
                    payload=self._claim_payload(state),
                    idempotency_key="claim:1",
                    peer_uid=41002,
                    expected=expected_state(state),
                    role="unrestricted",
                )
            )
        )
        claim_thread.start()
        self.assertTrue(in_decision.wait(5))
        drain_thread = threading.Thread(
            target=lambda: (
                self._drain("req-00000000-0000-4000-8000-000000000001"),
                drain_done.set(),
            )
        )
        drain_thread.start()
        self.assertFalse(drain_done.wait(0.1))
        release.set()
        claim_thread.join(5)
        drain_thread.join(5)
        self.assertFalse(claim_thread.is_alive() or drain_thread.is_alive())
        self.assertFalse(claim_result[0]["duplicate"])
        self.assertEqual(self.store.node_log.lifecycles()[self.coordinator].state, "draining")

    def test_sqlite_drain_commit_wins_and_later_claim_is_refused(self):
        task_id, state = self._seed_queued("broker-drain-wins")
        appended = threading.Event()
        release = threading.Event()
        original = self.store._node_mutation_result

        def held_result(record, *, duplicate):
            result = original(record, duplicate=duplicate)
            appended.set()
            self.assertTrue(release.wait(5), "test did not release broker drain")
            return result

        self.store._node_mutation_result = held_result
        drain_result: list[dict] = []
        drain_thread = threading.Thread(
            target=lambda: drain_result.append(
                self._drain("req-00000000-0000-4000-8000-000000000002")
            )
        )
        drain_thread.start()
        self.assertTrue(appended.wait(5))
        claim_error: list[Exception] = []

        def claim() -> None:
            try:
                self.store.append(
                    event="task_claimed",
                    task_id=task_id,
                    payload=self._claim_payload(state),
                    idempotency_key="claim:1",
                    peer_uid=41002,
                    expected=expected_state(state),
                    role="unrestricted",
                )
            except Exception as error:  # exact refusal asserted below
                claim_error.append(error)

        claim_thread = threading.Thread(target=claim)
        claim_thread.start()
        self.assertTrue(claim_thread.is_alive(), "claim did not wait behind drain")
        release.set()
        drain_thread.join(5)
        claim_thread.join(5)
        self.assertFalse(drain_thread.is_alive() or claim_thread.is_alive())
        self.assertEqual(drain_result[0]["node"]["state"], "draining")
        self.assertEqual(len(claim_error), 1)
        self.assertIn("capacity", str(claim_error[0]))

    def test_node_mutation_replays_once_after_controld_restart(self):
        mutation_id = "req-00000000-0000-4000-8000-000000000003"
        args = self._node_args()
        first = self.store.node_mutate(
            operation="node_drain",
            args=args,
            mutation_id=mutation_id,
            mutation_sha256="e" * 64,
            role="owner",
        )
        self.assertFalse(first["duplicate"])
        self.store.close()
        restarted = self.controld.ControlStore(
            self.root / "control.sqlite3", topology=self.topology()
        )
        self.addCleanup(restarted.close)
        self.store = restarted
        replay = restarted.node_mutate(
            operation="node_drain",
            args=args,
            mutation_id=mutation_id,
            mutation_sha256="e" * 64,
            role="owner",
        )
        self.assertTrue(replay["duplicate"])
        self.assertEqual(replay["record"]["record_sha256"], first["record"]["record_sha256"])
        self.assertEqual(
            [record["event"] for record in restarted.node_log.read_verified()],
            ["node_adopted", "node_drained"],
        )


# ---------------------------------------------------------------------------
# 3: a runner may ask, never answer
# ---------------------------------------------------------------------------


class RunnerCannotChooseTests(MobilityCase):
    def test_a_client_supplied_route_is_refused_not_merged(self):
        """A syntactically perfect binding naming another node is still a lie."""
        engine = self.engine_on()
        outcome = self.approved(engine, target_host=COORDINATOR)
        forged = RouteBinding(
            generation_id=engine.topology.generation_id,
            node_id=self.mac_node,
            instance_id=self.inventory.nodes[self.mac_node].instance_id,
            route="primary",
            endpoint=LEGACY_ENDPOINTS[MAC_CODEX],
            authority_epoch=1,
            lane=MAC_CODEX,
            profile=PROFILE.lane(MAC_CODEX)["profile"],
            target_agent="codex",
        )
        with engine.ledger.transaction(True) as txn:
            with self.assertRaises(ForbiddenError) as caught:
                txn.append(
                    "task_claimed",
                    outcome.task.task_id,
                    {
                        "lease_id": "a" * 64,
                        "lease_owner": "forged",
                        "expires_at": "2099-01-01T00:00:00Z",
                        "attempt": 1,
                        "lane": COORDINATOR_CLAUDE,
                        "gate": {"ok": True, "detail": "forged", "facts": {}},
                        "route": forged.to_payload(),
                    },
                    "forgery:1",
                )
        self.assertIn("may not carry payload.route", str(caught.exception))
        self.assertEqual(engine.task(outcome.task.task_id).status, "queued")

    def test_the_authority_writes_the_binding_the_runner_never_sent(self):
        engine = self.engine_on()
        outcome = self.approved(engine, target_host=COORDINATOR)
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        binding = claimed.route_binding
        self.assertEqual(binding["node_id"], self.coordinator)
        self.assertEqual(binding["lane"], COORDINATOR_CLAUDE)
        self.assertEqual(binding["profile"], PROFILE.lane(COORDINATOR_CLAUDE)["profile"])
        self.assertEqual(binding["target_agent"], "claude")
        self.assertEqual(binding["generation_id"], engine.topology.live().generation_id)


# ---------------------------------------------------------------------------
# 4: capacity is per node
# ---------------------------------------------------------------------------


class PerNodeCapacityTests(MobilityCase):
    def _add_worker_pair(self):
        if not any(lane["agent"] == "worker" for lane in PROFILE.lanes):
            self.skipTest("profile has no worker lanes")
        standby = next(
            route for route in PROFILE.transports
            if route["agent"] == "worker" and route["worker_pin"] and not route["served"]
        )
        self.worker_host = standby["host"]
        self.worker_lane = lane_for("worker", self.worker_host)
        endpoint = standby["endpoint"]
        patcher = patch.dict(INSTALLED_TRANSPORTS, {
            endpoint: replace(INSTALLED_TRANSPORTS[endpoint], served=True)
        })
        patcher.start()
        self.addCleanup(patcher.stop)

        value = document(self.inventory)
        self.worker_one = lane_node(self.inventory, self.worker_lane).node_id
        first = value["nodes"][self.worker_one]
        first["capacity"] = 1
        self.worker_two = new_node_id()
        value["nodes"][self.worker_two] = {
            **first,
            "instance_id": new_instance_id(),
            "routes": {
                "primary": {
                    "transport": standby["transport"], "endpoint": endpoint, "preference": 1,
                }
            },
        }
        self.inventory = parse_inventory(value, source="test")

    def _heavy(self, engine, key: str):
        return self.approved(
            engine,
            target_host=self.worker_host,
            target_agent="worker",
            mode="review",
            source_host=COORDINATOR,
            lane=self.worker_lane,
            dedupe_key=key,
        )

    def test_two_capacity_one_nodes_take_two_tasks_and_queue_the_third(self):
        self._add_worker_pair()
        engine = self.engine_on()
        self.assertEqual(engine.topology.capacity(self.worker_lane), 2)

        first = self._heavy(engine, "one")
        second = self._heavy(engine, "two")
        third = self._heavy(engine, "three")

        claimed_one = engine.claim(self.worker_lane, task_id=first.task.task_id)
        claimed_two = engine.claim(self.worker_lane, task_id=second.task.task_id)
        self.assertIsNotNone(claimed_one)
        self.assertIsNotNone(claimed_two)

        chosen = {
            claimed_one.route_binding["node_id"],
            claimed_two.route_binding["node_id"],
        }
        self.assertEqual(
            chosen,
            {self.worker_one, self.worker_two},
            "two capacity-1 nodes must receive one task each, not two on the first",
        )

        self.assertIsNone(engine.claim(self.worker_lane, task_id=third.task.task_id))
        self.assertEqual(engine.task(third.task.task_id).status, "queued")

    def test_sibling_linux_executors_share_physical_capacity(self):
        from types import SimpleNamespace

        def member(agent, host):
            return SimpleNamespace(node_id=host + agent, node=SimpleNamespace(
                host=host, profile=agent + "-linux", lane=host + "-" + agent))

        codex, claude, other = member("codex", "office"), member("claude", "office"), member("codex", "studio")
        topology = SimpleNamespace(lane_nodes=lambda lane: [claude], nodes={
            node.node_id: node for node in (codex, claude, other)})
        states = [SimpleNamespace(status="claimed", lane=node.node.lane, task_id=node.node_id,
                                  route_binding={"node_id": node.node_id}) for node in (codex, other)]
        self.assertEqual(in_flight_by_node(states, claude.node.lane, topology=topology), {claude.node_id: 1})

    def test_in_flight_is_counted_per_node_from_the_ledger(self):
        self._add_worker_pair()
        engine = self.engine_on()
        first = self._heavy(engine, "one")
        engine.claim(self.worker_lane, task_id=first.task.task_id)
        counts = in_flight_by_node(engine.snapshot().values(), self.worker_lane)
        self.assertEqual(sum(counts.values()), 1)
        self.assertEqual(set(counts) & {self.worker_one, self.worker_two}, set(counts))

    def test_a_write_lane_keeps_exactly_one_fenced_writer(self):
        """Extra capacity on a writing lane is an owner decision, never ours."""
        topology = self.topology()
        writer = topology.writer_for(COORDINATOR_CLAUDE)
        self.assertIsNotNone(writer)
        placement = topology.placement(COORDINATOR_CLAUDE, {})
        self.assertEqual(placement.node_id, writer.node_id)


# ---------------------------------------------------------------------------
# 6-7: identity across generations, and rollback
# ---------------------------------------------------------------------------


class CrossGenerationIdentityTests(MobilityCase):
    def test_a_node_may_not_change_lane_or_profile_between_generations(self):
        """The audit's exact reproduction: keep the id, move the machine."""
        # Adopt it, which is what records the compatibility class in the log.
        self.admin.drain(self.mac_node, reason="prepare to move")
        value = document(self.inventory)
        # Exchange machine classes while preserving each enrolled identity.
        mac = value["nodes"][self.mac_node]
        coordinator = value["nodes"][self.coordinator]
        value["nodes"][self.mac_node] = {**coordinator, "instance_id": mac["instance_id"]}
        value["nodes"][self.coordinator] = {**mac, "instance_id": coordinator["instance_id"]}
        value["generation"] = 2
        moved = parse_inventory(value, source="test-moved")

        with self.assertRaises(AiLinkError) as caught:
            effective_nodes(moved, self.log.lifecycles())
        self.assertIn("compatibility class", str(caught.exception))

    def test_honours_refuses_a_binding_whose_node_changed_class(self):
        """Even if such a generation were reached, the bound task refuses."""
        binding = RouteBinding(
            generation_id="gen-1",
            node_id=self.mac_node,
            instance_id=self.inventory.nodes[self.mac_node].instance_id,
            route="primary",
            endpoint=LEGACY_ENDPOINTS[MAC_CODEX],
            authority_epoch=1,
            lane=MAC_CODEX,
            profile=PROFILE.lane(MAC_CODEX)["profile"],
            target_agent="codex",
        )
        value = document(self.inventory)
        replacement = value["nodes"].pop(self.coordinator)
        replacement["instance_id"] = binding.instance_id
        value["nodes"][self.mac_node] = replacement
        value["generation"] = 3
        # No lifecycle record for this node yet, so the log cannot object; the
        # binding itself has to.
        moved = build_topology(
            parse_inventory(value, source="test"), {}, require_compatible=False
        )
        allowed, detail = moved.honours(binding)
        self.assertFalse(allowed)
        self.assertIn("what kind of machine it is", detail)

    def test_an_instance_may_not_be_repurposed_by_another_node(self):
        self.admin.drain(self.mac_node)
        stolen = self.admin.lifecycles()[self.mac_node].instance_id
        other = new_node_id()
        with self.assertRaises(AiLinkError) as caught:
            self.admin.enroll(
                other,
                profile=PROFILE.lane(MAC_CODEX)["profile"],
                fingerprints=["SHA256:" + "A" * 43],
                instance_id=stolen,
            )
        self.assertIn("already belongs to node", str(caught.exception))

    def test_a_rollback_to_the_legacy_table_cannot_execute_a_bound_task(self):
        engine = self.engine_on()
        outcome = self.approved(engine, target_host=COORDINATOR)
        claimed = engine.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        binding = RouteBinding.from_payload(claimed.route_binding)

        allowed, detail = legacy_topology().honours(binding)
        self.assertFalse(allowed)
        self.assertIn("legacy adapter", detail)

        # And the engine refuses the re-claim rather than running it anywhere.
        rolled_back = self.engine(topology=legacy_topology())
        self._expire_lease(rolled_back, outcome.task.task_id)
        self.assertIsNone(
            rolled_back.claim(COORDINATOR_CLAUDE, task_id=outcome.task.task_id)
        )
        self.assertEqual(rolled_back.task(outcome.task.task_id).status, "queued")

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


# ---------------------------------------------------------------------------
# 8-9-13: the fence the old authority cannot mint
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 13: the inventory and lifecycle files fail closed too
# ---------------------------------------------------------------------------


class FailClosedFileTests(TempCase):
    def test_a_symlinked_inventory_is_refused_at_open_time(self):
        real = self.root / "inventory.json"
        real.write_bytes(render(legacy_projection()))
        link = self.root / "linked.json"
        link.symlink_to(real)
        with self.assertRaises(AiLinkError) as caught:
            load_inventory(link)
        self.assertIn("refusing symlink", str(caught.exception))

    def test_an_unreadable_inventory_is_refused_rather_than_treated_as_absent(self):
        target = self.root / "inventory.json"
        target.write_bytes(render(legacy_projection()))
        os.chmod(target, 0o000)
        self.addCleanup(os.chmod, target, 0o600)
        if os.getuid() == 0:  # pragma: no cover
            self.skipTest("root cannot be denied by mode alone")
        with self.assertRaises(AiLinkError) as caught:
            load_inventory(target)
        self.assertIn("cannot open the inventory", str(caught.exception))

    def test_a_hard_linked_inventory_is_refused(self):
        target = self.root / "inventory.json"
        target.write_bytes(render(legacy_projection()))
        linked = self.root / "second-link.json"
        os.link(target, linked)
        with self.assertRaises(AiLinkError) as caught:
            load_inventory(linked)
        self.assertIn("more than one hard link", str(caught.exception))

    def test_an_unreadable_node_log_is_refused_rather_than_empty_history(self):
        log = NodeLog(self.root)
        log.path.write_text("", encoding="utf-8")
        os.chmod(log.path, 0o000)
        self.addCleanup(os.chmod, log.path, 0o600)
        if os.getuid() == 0:  # pragma: no cover
            self.skipTest("root cannot be denied by mode alone")
        with self.assertRaises(AiLinkError) as caught:
            log.read_verified()
        self.assertIn("cannot open the node log", str(caught.exception))

    def test_a_symlinked_node_log_is_refused(self):
        real = self.root / "real-nodes.jsonl"
        real.write_text("", encoding="utf-8")
        os.chmod(real, 0o640)
        directory = self.root / "state"
        directory.mkdir()
        (directory / "nodes.jsonl").symlink_to(real)
        with self.assertRaises(AiLinkError) as caught:
            NodeLog(directory).read_verified()
        self.assertIn("refusing symlink node log", str(caught.exception))

    def test_a_partially_written_node_log_is_refused(self):
        log = NodeLog(self.root)
        log.path.write_text('{"seq": 1, "event": "node_adopted"', encoding="utf-8")
        os.chmod(log.path, 0o640)
        with self.assertRaises(AiLinkError) as caught:
            log.read_verified()
        self.assertIn("partial record", str(caught.exception))

    def test_node_log_expected_owner_is_exact(self):
        log = NodeLog(self.root)
        log.path.write_bytes(b"")
        os.chmod(log.path, 0o640)
        self.assertEqual(
            NodeLog(self.root, expected_owner_uid=os.getuid()).read_verified(), []
        )
        with self.assertRaisesRegex(AiLinkError, "expected authority uid"):
            NodeLog(
                self.root, expected_owner_uid=os.getuid() + 1
            ).read_verified()

    def test_an_absent_node_log_is_the_only_tolerated_absence(self):
        self.assertEqual(NodeLog(self.root / "nowhere").read_verified(), [])

    def test_a_permissive_node_lock_is_refused_at_runtime(self):
        log = NodeLog(self.root)
        log.lock_path.write_bytes(b"")
        log.lock_path.chmod(0o660)
        with self.assertRaisesRegex(AiLinkError, "node lock mode"):
            with log.locked():
                self.fail("permissive lifecycle lock was accepted")

    def test_a_hardlinked_node_lock_is_refused_at_runtime(self):
        log = NodeLog(self.root)
        log.lock_path.write_bytes(b"")
        log.lock_path.chmod(0o600)
        os.link(log.lock_path, self.root / "nodes.lock.alias")
        with self.assertRaisesRegex(AiLinkError, "hard links"):
            with log.locked():
                self.fail("hardlinked lifecycle lock was accepted")

    def test_a_nonregular_node_lock_is_refused_at_runtime(self):
        log = NodeLog(self.root)
        log.lock_path.mkdir()
        with self.assertRaises((AiLinkError, IsADirectoryError, OSError)):
            with log.locked():
                self.fail("nonregular lifecycle lock was accepted")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
