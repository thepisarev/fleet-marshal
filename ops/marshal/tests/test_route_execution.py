"""The transport uses the route binding selected when the authority claims a task.

Relocating a node changes the command for the next claim. Running attempts
keep their original route. The inventory, adapter and transport programs
reject unregistered endpoints, wrappers and hosts. A lane must have an
end-to-end route before it can accept a task.

The broker checks node lifecycle state in the same transaction as each
remote operation so that a drain, revocation, replacement or relocation
takes effect on the next operation.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import runpy
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from .harness import REMOTE_HTTPS, TempCase

from fleet_marshal.adapters.codex_pro import CodexProAdapter  # noqa: E402
from fleet_marshal.core_profile import (  # noqa: E402
    CODEX_LINUX, CODEX_MAC, COORDINATOR, MAC_TRANSPORT_HELPER, PROFILE, TRANSPORT_PROFILES,
)
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX  # noqa: E402
from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.execution_routes import (  # noqa: E402
    INSTALLED_TRANSPORTS,
    LEGACY_ENDPOINTS,
    acceptance_problems,
    assert_supported,
    legacy_route,
    route_for_binding,
    transport_for,
)
from fleet_marshal.inventory import (  # noqa: E402
    Inventory,
    new_instance_id,
    new_node_id,
    parse_inventory,
    render,
)
from fleet_marshal.lanes import LANES, lane_for  # noqa: E402
from fleet_marshal.linux_node_catalog import LINUX_HELPER, parse_linux_nodes  # noqa: E402
from fleet_marshal.nodes import NodeAdmin, NodeLog  # noqa: E402
from fleet_marshal.remote_capability import (  # noqa: E402
    execution_binding,
    expected_remote_request,
    validate_mint_request,
)
from fleet_marshal.topology import (  # noqa: E402
    RouteBinding,
    build_topology,
    legacy_projection,
)


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
REMOTE = PACKAGE_ROOT / "bin" / "ai-link-remote"

MAC_ENDPOINT = LEGACY_ENDPOINTS[MAC_CODEX]
COORDINATOR_ENDPOINT = LEGACY_ENDPOINTS[COORDINATOR_CLAUDE]
MAC_PROFILE = PROFILE.lane(MAC_CODEX)["profile"]
SPARE_ENDPOINT = "test-mac-spare"

MINT_REQUEST_FIELDS = (
    "provider", "host", "endpoint", "verb", "task_id", "attempt", "operands",
    "payload_sha256",
)


def document(inventory: Inventory) -> dict:
    return json.loads(render(inventory).decode("utf-8"))


def lane_node(inventory: Inventory, lane: str):
    return next(node for node in inventory.nodes.values() if node.lane == lane)


def mint_request(expected: dict) -> dict:
    return {field: expected[field] for field in MINT_REQUEST_FIELDS}


class RouteCase(TempCase):
    """A macOS node with two pinned endpoints and a spare transport."""

    def setUp(self) -> None:
        super().setUp()
        # Model a provisioned alternate route. Profiles without one use a
        # synthetic transport, and the tests only inspect argv.
        primary = INSTALLED_TRANSPORTS[MAC_ENDPOINT]
        alternate = next(
            (route for route in INSTALLED_TRANSPORTS.values()
             if route.host_token == CODEX_MAC and route.transport == "ssh"
             and MAC_PROFILE in route.profiles and not route.served),
            replace(primary, endpoint="test-mac-alternate", wrapper="/test/bin/mac-alternate"),
        )
        self.alternate_endpoint = alternate.endpoint
        patcher = patch.dict(INSTALLED_TRANSPORTS, {
            self.alternate_endpoint: replace(alternate, served=True),
            SPARE_ENDPOINT: replace(primary, endpoint=SPARE_ENDPOINT, wrapper="/test/bin/mac-spare"),
        })
        patcher.start()
        self.addCleanup(patcher.stop)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.log = NodeLog(self.state_dir)
        self.inventory = self._inventory()
        self.admin = NodeAdmin(self.inventory, self.log)
        self.mac_node_id = lane_node(self.inventory, MAC_CODEX).node_id

    def _inventory(self) -> Inventory:
        base = legacy_projection()
        value = document(base)
        node_id = lane_node(base, MAC_CODEX).node_id
        value["nodes"][node_id]["routes"]["direct"] = {
            "transport": "ssh",
            "endpoint": self.alternate_endpoint,
            "preference": 2,
        }
        # Two slots on the one macOS node, so a second task can be claimed while
        # the first is still in flight.  That is what makes "the *next* task uses
        # the moved endpoint" a statement about placement rather than about
        # whichever task happened to finish first.
        value["nodes"][node_id]["capacity"] = 2
        return parse_inventory(value, source="test")

    def topology(self):
        return build_topology(self.inventory, state_dir=self.state_dir)

    def engine_on(self, **kwargs):
        return self.engine(topology=self.topology(), **kwargs)

    def running_codex(self, engine):
        """One macOS Codex task, claimed and started, exactly as the runner does."""
        from fleet_marshal.memory import MemoryResult

        state = self.claimed(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=CODEX_MAC, memory_policy="clean",
        )
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        memory = MemoryResult("clean", "disabled", "none", "policy clean")
        engine._record_memory(state, memory)
        state = engine.task(state.task_id)
        engine._start_execution(
            state, engine.plan_for(state, memory), SimpleNamespace(name="fake")
        )
        state = engine.task(state.task_id)
        # The endpoint session record the capability verbs are bound to.  The
        # runner writes this after the endpoint accepts; the tests need it
        # because `start`/`status`/`get` are refused without an exact binding.
        engine._append(
            state.task_id,
            "session_started",
            {
                "adapter": "heavy-codex",
                "session_id": state.task_id,
                "workdir": "demo",
                "plan_sha256": state.lease["plan_sha256"],
                "executor": "fake",
            },
            f"session:{state.task_id}",
        )
        return engine.task(state.task_id)

    def plan_of(self, engine, state):
        from fleet_marshal.memory import MemoryResult

        return engine.plan_for(
            state, MemoryResult("clean", "disabled", "none", "policy clean")
        )


# ---------------------------------------------------------------------------
# 1: the route selects the transport
# ---------------------------------------------------------------------------


class RouteSelectsTheTransportTests(RouteCase):
    def test_relocating_the_node_changes_the_invoked_argv(self):
        """The whole point, stated as the one assertion that used to fail."""
        engine = self.engine_on()
        before = self.running_codex(engine)
        first = self.plan_of(engine, before)
        self.assertIn(MAC_ENDPOINT, first.steps[0].argv)

        # The owner moves the macOS node onto its other pinned endpoint. A *new* task is
        # claimed afterwards and must go down the other wrapper.
        self.admin.relocate(self.mac_node_id, "direct", reason="chassis moved to the flat")
        later = self.engine_on()
        after = self.running_codex(later)
        second = self.plan_of(later, after)
        self.assertIn(self.alternate_endpoint, second.steps[0].argv)
        self.assertNotIn(MAC_ENDPOINT, second.steps[0].argv)
        # The endpoints select distinct wrappers in the transport table.
        self.assertNotEqual(
            INSTALLED_TRANSPORTS[MAC_ENDPOINT].wrapper,
            INSTALLED_TRANSPORTS[self.alternate_endpoint].wrapper,
        )

    def test_a_moved_node_is_used_by_the_next_task_at_every_verb(self):
        self.admin.relocate(self.mac_node_id, "direct", reason="moved")
        engine = self.engine_on()
        state = self.running_codex(engine)
        adapter = engine._codex_adapter(state)  # noqa: SLF001 - the wiring is the point
        for command in (
            adapter.health(),
            adapter.status("demo", state.task_id, 1, "a" * 64),
            adapter.fetch("demo", state.task_id, 1, "a" * 64),
            adapter.cancel("demo", state.task_id, 1, "a" * 64),
        ):
            self.assertEqual(command.argv[2], self.alternate_endpoint, command.purpose)

    def test_a_fabricated_route_wrapper_or_hostname_is_refused(self):
        for hostile in (
            "root@node-a.example",
            INSTALLED_TRANSPORTS[MAC_ENDPOINT].wrapper,
            "../../usr/bin/ssh",
            CODEX_MAC,
            f"{MAC_ENDPOINT} ",
            "",
            None,
        ):
            with self.subTest(endpoint=hostile):
                with self.assertRaises(AiLinkError):
                    transport_for(hostile)
                with self.assertRaises(AiLinkError):
                    CodexProAdapter(hostile)

    def test_an_inventory_naming_an_uninstalled_endpoint_is_refused_at_staging(self):
        value = document(self.inventory)
        value["nodes"][self.mac_node_id]["routes"]["direct"]["endpoint"] = "unknown-endpoint"
        candidate = parse_inventory(value, source="hostile")
        problems = acceptance_problems(candidate)
        self.assertTrue(any("not an installed transport" in item for item in problems))
        with self.assertRaisesRegex(AiLinkError, "not an installed transport"):
            assert_supported(candidate)
        # And the same refusal happens when the generation is projected, so a
        # file that bypassed the staging tool still cannot be activated.
        with self.assertRaisesRegex(AiLinkError, "cannot be served end to end"):
            build_topology(candidate, state_dir=self.state_dir)
        # ``require_compatible=False`` is used by stage/diff/activate tooling;
        # it skips lane compatibility only, never endpoint acceptance.
        with self.assertRaisesRegex(AiLinkError, "not an installed transport"):
            build_topology(
                candidate,
                state_dir=self.state_dir,
                require_compatible=False,
            )

    def test_an_active_default_endpoint_must_be_served_before_activation(self):
        current = INSTALLED_TRANSPORTS[self.alternate_endpoint]
        INSTALLED_TRANSPORTS[self.alternate_endpoint] = replace(current, served=False)
        value = document(self.inventory)
        value["nodes"][self.mac_node_id]["default_route"] = "direct"
        candidate = parse_inventory(value, source="unserved-default")

        problems = acceptance_problems(candidate)
        self.assertTrue(
            any("declared but not served" in problem for problem in problems),
            problems,
        )
        with self.assertRaisesRegex(AiLinkError, "declared but not served"):
            build_topology(candidate, require_compatible=False)

    def test_an_endpoint_that_reaches_another_provider_is_refused(self):
        value = document(self.inventory)
        value["nodes"][self.mac_node_id]["routes"]["direct"]["endpoint"] = COORDINATOR_ENDPOINT
        # The coordinator endpoint is already pinned, so the inventory's own
        # one-endpoint-one-node rule fires first; assert the acceptance check
        # separately on a park where that rule is not in the way.
        with self.assertRaisesRegex(AiLinkError, "pinned by both"):
            parse_inventory(value, source="hostile")

        binding = RouteBinding(
            generation_id="gen-1-abc", node_id=self.mac_node_id,
            instance_id=new_instance_id(), route="direct", endpoint=COORDINATOR_ENDPOINT,
            authority_epoch=1, lane=MAC_CODEX, profile=MAC_PROFILE,
            target_agent="codex",
        )
        with self.assertRaisesRegex(AiLinkError, "never change which provider"):
            route_for_binding(binding)

    def test_a_profiled_endpoint_refuses_an_empty_profile_binding(self):
        binding = RouteBinding(
            generation_id="gen-1-abc", node_id=self.mac_node_id,
            instance_id=new_instance_id(), route="primary", endpoint=MAC_ENDPOINT,
            authority_epoch=1, lane=MAC_CODEX, profile="",
            target_agent="codex",
        )
        with self.assertRaisesRegex(AiLinkError, "serves profiles"):
            route_for_binding(binding)

    def test_an_unsupported_dynamic_lane_is_refused_before_enqueue(self):
        """The documented boundary, asserted rather than described."""
        value = document(self.inventory)
        node_id = new_node_id()
        unknown_lane = lane_for("codex", "node-a")
        value["nodes"][node_id] = {
            "profile": MAC_PROFILE,
            "lane": unknown_lane,
            "host": CODEX_MAC,
            "capacity": 1,
            "state": "active",
            "authority_epoch": 1,
            "instance_id": new_instance_id(),
            "exclusive_write": True,
            "routes": {
                "primary": {
                    "transport": "ssh", "endpoint": SPARE_ENDPOINT, "preference": 1
                }
            },
            "default_route": "primary",
            "fingerprints": [],
            "description": "a lane nothing downstream knows how to serve",
        }
        candidate = parse_inventory(value, source="hostile")
        problems = acceptance_problems(candidate)
        self.assertTrue(
            any("not supported end to end" in item for item in problems), problems
        )
        with self.assertRaisesRegex(AiLinkError, unknown_lane):
            build_topology(candidate, state_dir=self.state_dir)
        # And the legacy path names the same boundary rather than crashing.
        with self.assertRaisesRegex(AiLinkError, "not supported end to end"):
            legacy_route(unknown_lane)

    def test_the_legacy_generation_still_resolves_the_shipped_endpoint(self):
        route = legacy_route(MAC_CODEX)
        self.assertEqual(route.endpoint, MAC_ENDPOINT)
        self.assertTrue(route.legacy)
        self.assertEqual(route.node_id, "")
        engine = self.engine()  # no topology: the legacy lane table
        state = self.running_codex(engine)
        self.assertIsNone(state.route_binding)
        self.assertEqual(engine.execution_route(state).endpoint, MAC_ENDPOINT)


class InstalledTransportTests(unittest.TestCase):
    def test_every_installed_endpoint_reaches_a_lane_the_queue_knows(self):
        for lane, endpoint in LEGACY_ENDPOINTS.items():
            self.assertIn(lane, LANES, lane)
            self.assertIn(endpoint, INSTALLED_TRANSPORTS, endpoint)
            self.assertEqual(
                INSTALLED_TRANSPORTS[endpoint].target_agent, LANES[lane].target_agent
            )

    def test_the_two_transport_programs_know_the_same_endpoints(self):
        """Every remote route must agree with its fixed or installer-rendered gate."""
        remote = runpy.run_path(str(REMOTE))["ENDPOINT_TRANSPORTS"]
        gates = {endpoint: (row["host"], wrapper, helper)
                 for helper, row in TRANSPORT_PROFILES.items()
                 for endpoint, wrapper in row["gates"].items()}
        if PROFILE.name == "public":
            # The configurable Mac helper uses the same gate as the fixed
            # compatibility binary, whose basename keys TRANSPORT_PROFILES.
            host, wrapper, _ = gates[MAC_ENDPOINT]
            gates[MAC_ENDPOINT] = (host, wrapper, MAC_TRANSPORT_HELPER)
        if any(lane["host"] == CODEX_LINUX and lane["inventory_only"] for lane in PROFILE.lanes):
            install = PACKAGE_ROOT / "install"
            with patch.object(sys, "path", [str(install), *sys.path]):
                coordinator = runpy.run_path(str(install / "coordinator_profile.py"))
                settings = coordinator["settings"](
                    install / "coordinator-install.example.json", test_mode=True,
                )
            helper = Path(coordinator["LINUX_TRANSPORT"])
            policy = json.loads(settings["linux_node_transport_json"])
            for endpoint, wrapper in policy["gates"].items():
                gates[endpoint] = (policy["host"], str(helper.with_name(wrapper)), helper.name)
        for name, record in INSTALLED_TRANSPORTS.items():
            if record.transport == "ssh" and (record.served or record.target_agent == "codex"):
                self.assertIn(name, remote, name)
            if record.target_agent == "codex":
                host, wrapper, helper = gates[name]
                self.assertEqual((host, wrapper), (record.host_token, record.wrapper), name)
                self.assertEqual(remote[name]["host"], host, name)
                self.assertEqual(Path(remote[name]["gate"][1]).name, helper, name)


class NamedLinuxRoutingTests(TempCase):
    def setUp(self):
        super().setUp()
        names = ("lab-first", "lab-second")
        self.nodes = parse_linux_nodes({
            "schema_version": 1,
            "nodes": {
                name: {
                    "host": f"{name}.example",
                    "user": "transport",
                    "port": 2222,
                    "identity": f"/etc/ai-link/transports/{name}.key",
                    "known_hosts": f"/etc/ai-link/transports/{name}.pin",
                }
                for name in names
            },
        })
        reader = patch("fleet_marshal.execution_routes.load_linux_nodes", return_value=self.nodes)
        reader.start()
        self.addCleanup(reader.stop)
        value = document(legacy_projection())
        registry = json.loads(self.registry_path.read_text())
        for node in self.nodes.values():
            value["nodes"][new_node_id()] = {
                "profile": "codex-linux",
                "lane": node.lane_id,
                "host": node.host_id,
                "capacity": 1,
                "state": "active",
                "authority_epoch": 1,
                "instance_id": new_instance_id(),
                "exclusive_write": True,
                "routes": {
                    "primary": {"transport": "ssh", "endpoint": node.endpoint_id, "preference": 1},
                },
                "default_route": "primary",
            }
            registry["repositories"]["demo"]["hosts"][node.host_id] = {
                "path": str(self.root / node.host_id), "remote": REMOTE_HTTPS,
            }
        self.inventory = parse_inventory(value, source="named Linux nodes")
        self.topology = build_topology(self.inventory, state_dir=self.state_dir)
        self.registry_path.write_text(json.dumps(registry), encoding="utf-8")

    def test_named_routes_bind_independent_preflight_capabilities(self):
        engine = self.engine(topology=self.topology)
        for node, other in ((self.nodes["lab-first"], self.nodes["lab-second"]),
                            (self.nodes["lab-second"], self.nodes["lab-first"])):
            with self.subTest(host=node.host_id):
                state = self.submit(
                    engine, mode="review", target_host=node.host_id, target_agent="codex",
                    source_host=COORDINATOR, lane=node.lane_id,
                ).task
                route = engine.execution_route(state)
                self.assertEqual((route.host_token, route.endpoint), (node.host_id, node.endpoint_id))
                self.assertEqual(CodexProAdapter.for_route(route).health().argv[2], node.endpoint_id)
                self.assertEqual(self.topology.kind(node.lane_id).transports(), (transport_for(node.endpoint_id),))
                request = mint_request(
                    expected_remote_request(state, engine.registry, "preflight", self.topology)
                )
                self.assertEqual((request["host"], request["endpoint"], request["operands"][0]),
                                 (node.host_id, node.endpoint_id, node.host_id))
                claims = validate_mint_request(request, state, engine.registry, self.topology)
                self.assertEqual(claims["lane"], node.lane_id)
                for field, wrong in (("host", other.host_id), ("endpoint", other.endpoint_id)):
                    with self.assertRaisesRegex(AiLinkError, f"{field} differs"):
                        validate_mint_request(
                            {**request, field: wrong}, state, engine.registry, self.topology,
                        )

    def test_unknown_and_foreign_endpoints_cannot_resolve_a_binding(self):
        first, second = self.nodes.values()
        binding = self.topology.binding_for(first.lane_id)
        with self.assertRaisesRegex(AiLinkError, "not an installed transport"):
            route_for_binding(replace(binding, endpoint="uninstalled-ssh"))
        with self.assertRaisesRegex(AiLinkError, "does not match lane"):
            route_for_binding(replace(binding, endpoint=second.endpoint_id))
        source = document(self.inventory)
        member = lane_node(self.inventory, first.lane_id)
        del source["nodes"][lane_node(self.inventory, second.lane_id).node_id]
        source["nodes"][member.node_id]["routes"]["primary"]["endpoint"] = second.endpoint_id
        with self.assertRaisesRegex(AiLinkError, "declares host token"):
            build_topology(parse_inventory(source, source="foreign endpoint"))

    def test_remote_uses_the_fixed_no_argument_helper_for_both_endpoints(self):
        with patch("fleet_marshal.linux_node_catalog.load_linux_nodes", return_value=self.nodes):
            remote = runpy.run_path(str(REMOTE))
        main = remote["main"]
        frames = []

        def record_transport(command, verb, blocks, stdout_limit):
            self.assertEqual(verb, "health")
            frames.append((command, json.loads(next(blocks))))
            return 0

        with patch.dict(main.__globals__, {
            "run_transport": record_transport,
            "Path": lambda _path: SimpleNamespace(exists=lambda: True),
        }):
            for node in self.nodes.values():
                self.assertEqual(main(["codex", node.endpoint_id, "health"]), 0)
                command, header = frames[-1]
                self.assertEqual(command, ["/usr/bin/sudo", "-n", f"/usr/local/libexec/ai-link/{LINUX_HELPER}"])
                self.assertEqual((header["host"], header["endpoint"]), (node.host_id, node.endpoint_id))


# ---------------------------------------------------------------------------
# 2: the authority fences every execution operation
# ---------------------------------------------------------------------------


class ExecutionFencingTests(RouteCase):
    def bound(self, state) -> RouteBinding:
        return RouteBinding.from_payload(state.route_binding)

    def test_the_capability_binds_the_exact_incarnation_and_endpoint(self):
        engine = self.engine_on()
        state = self.running_codex(engine)
        binding = execution_binding(state, self.topology())
        node = self.topology().nodes[self.mac_node_id]
        self.assertEqual(binding["node_id"], self.mac_node_id)
        self.assertEqual(binding["instance_id"], node.instance_id)
        self.assertEqual(binding["lane"], MAC_CODEX)
        self.assertEqual(binding["profile"], MAC_PROFILE)
        self.assertEqual(binding["target_agent"], "codex")
        self.assertEqual(binding["endpoint"], MAC_ENDPOINT)
        self.assertEqual(binding["route_generation"], 1)
        self.assertEqual(binding["node_authority_epoch"], node.authority_epoch)
        self.assertTrue(binding["inventory_generation"].startswith("gen-"))

        claims = validate_mint_request(
            mint_request(
                expected_remote_request(state, engine.registry, "start", self.topology())
            ),
            state,
            engine.registry,
            self.topology(),
        )
        for field, value in binding.items():
            self.assertEqual(claims[field], value, field)

    def test_preclaim_preflight_uses_live_placement_not_legacy_route(self):
        """Inventory generations fence by node; preflight happens before claim."""
        engine = self.engine_on()
        state = self.submit(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=CODEX_MAC, memory_policy="clean",
        ).task
        self.assertIsNone(state.route_binding)
        binding = execution_binding(state, self.topology())
        node = self.topology().nodes[self.mac_node_id]
        self.assertEqual(binding["node_id"], self.mac_node_id)
        self.assertEqual(binding["instance_id"], node.instance_id)
        self.assertEqual(binding["endpoint"], MAC_ENDPOINT)
        self.assertEqual(binding["lane"], MAC_CODEX)
        request = expected_remote_request(
            state, engine.registry, "preflight", self.topology()
        )
        self.assertEqual(request["endpoint"], MAC_ENDPOINT)
        self.assertEqual(request["host"], CODEX_MAC)

    def test_a_stale_runner_cannot_forge_the_binding(self):
        engine = self.engine_on()
        state = self.running_codex(engine)
        request = mint_request(
            expected_remote_request(state, engine.registry, "start", self.topology())
        )
        for field, forged in (
            ("endpoint", self.alternate_endpoint),
            ("endpoint", SPARE_ENDPOINT),
            ("host", CODEX_LINUX),
            ("provider", "grok"),
        ):
            with self.subTest(field=field, forged=forged):
                with self.assertRaisesRegex(
                    AiLinkError, "differs from authoritative state"
                ):
                    validate_mint_request(
                        {**request, field: forged}, state, engine.registry,
                        self.topology(),
                    )
        # And a binding field the runner *adds* is refused as malformed rather
        # than merged: the request shape is exact.
        with self.assertRaisesRegex(AiLinkError, "malformed"):
            validate_mint_request(
                {**request, "node_id": new_node_id()}, state, engine.registry,
                self.topology(),
            )

    def test_drain_lets_bound_work_finish_and_stops_new_claims(self):
        """The two halves of `drain`, decided by two different questions."""
        engine = self.engine_on()
        state = self.running_codex(engine)
        self.admin.drain(self.mac_node_id, reason="migrating to the new chassis")
        live = self.topology()

        allowed, detail = live.permits_execution(self.bound(state))
        self.assertTrue(allowed, detail)
        # Every remaining verb of the in-flight attempt still mints.
        for verb in ("start", "status", "get"):
            validate_mint_request(
                mint_request(expected_remote_request(state, engine.registry, verb, live)),
                state, engine.registry, live,
            )
        # And nothing new is placed on it.
        honoured, _ = live.honours(self.bound(state))
        self.assertFalse(honoured)
        self.assertFalse(live.placement(MAC_CODEX).ok)

    def test_revoke_between_mint_and_admit_refuses_the_admission(self):
        engine = self.engine_on()
        state = self.running_codex(engine)
        request = mint_request(
            expected_remote_request(state, engine.registry, "start", self.topology())
        )
        # Mint succeeds against the live park...
        validate_mint_request(request, state, engine.registry, self.topology())
        # ...and then the owner drains and revokes the node. The admission,
        # which reprojects, must refuse the token the runner is still holding.
        self.admin.drain(self.mac_node_id, reason="retiring the chassis")
        self.admin.revoke(self.mac_node_id, reason="keys removed")
        with self.assertRaisesRegex(AiLinkError, "fenced"):
            validate_mint_request(request, state, engine.registry, self.topology())

    def test_replacement_between_admit_and_result_fences_the_old_incarnation(self):
        engine = self.engine_on()
        state = self.running_codex(engine)
        before = self.bound(state)
        self.admin.drain(self.mac_node_id, reason="chassis failed")
        self.admin.replace_instance(self.mac_node_id, new_instance_id(), reason="new chassis")
        live = self.topology()
        allowed, detail = live.permits_execution(before)
        self.assertFalse(allowed)
        self.assertIn("was replaced", detail)
        # A late `get` from the old machine is refused rather than overwriting a
        # result, and the refusal names the fence rather than the transport.
        with self.assertRaisesRegex(AiLinkError, "was replaced"):
            expected_remote_request(state, engine.registry, "get", live)

    def test_a_relocate_under_a_running_attempt_never_swaps_the_route(self):
        engine = self.engine_on()
        state = self.running_codex(engine)
        before = self.bound(state)
        self.admin.relocate(self.mac_node_id, "direct", reason="moved mid-flight")
        live = self.topology()
        allowed, detail = live.permits_execution(before)
        self.assertFalse(allowed)
        self.assertIn("never migrates in place", detail)
        # The recorded binding is untouched: the ledger still says which wire the
        # attempt was admitted on.
        self.assertEqual(engine.task(state.task_id).route_binding, before.to_payload())

    def test_reclaim_on_the_exact_draining_incarnation_is_refused_but_survives(self):
        """A draining node keeps its work and takes no new claim, including a re-claim."""
        engine = self.engine_on()
        state = self.running_codex(engine)
        self.admin.drain(self.mac_node_id, reason="draining")
        live = self.topology()
        honoured, detail = live.honours(self.bound(state))
        self.assertFalse(honoured)
        self.assertIn("not admitting work", detail)
        # The task is not moved and not failed; its binding is intact.
        self.assertEqual(engine.task(state.task_id).route_binding, state.route_binding)
        self.assertTrue(live.permits_execution(self.bound(state))[0])

    def test_a_disabled_node_may_not_even_finish_its_bound_work(self):
        engine = self.engine_on()
        state = self.running_codex(engine)
        self.admin.disable(self.mac_node_id, reason="owner pulled it out of service")
        allowed, detail = self.topology().permits_execution(self.bound(state))
        self.assertFalse(allowed)
        self.assertIn("disabled", detail)

    def test_health_observation_never_fences_durable_work(self):
        """An expired probe must not make a finished result unrecoverable."""
        engine = self.engine_on()
        state = self.running_codex(engine)
        self.admin.observe_health(self.mac_node_id, "offline", reason="missed a probe")
        live = self.topology()
        self.assertFalse(live.placement(MAC_CODEX).ok)
        self.assertTrue(live.permits_execution(self.bound(state))[0])


# ---------------------------------------------------------------------------
# 2b: the broker's durable admission, at the real interleaving points
# ---------------------------------------------------------------------------


class BrokerAdmissionFencingTests(RouteCase):
    def broker(self):
        loader = importlib.machinery.SourceFileLoader(
            "fleet_marshal_controld_route_tests",
            str(PACKAGE_ROOT / "install" / "controld.py"),
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        return module

    def test_the_admission_row_carries_the_binding_and_a_replay_returns_it_once(self):
        module = self.broker()
        if module.BINDING_CLAIM_KEYS is None:  # pragma: no cover - mismatched install
            self.skipTest("the importable fleet_marshal package predates route binding")
        store = module.ControlStore(self.root / "control.sqlite3", topology=self.topology())
        self.addCleanup(store.close)
        columns = {
            row[1]
            for row in store.connection.execute(
                "PRAGMA table_info(remote_admissions)"
            ).fetchall()
        }
        self.assertIn("binding_json", columns)

        # A stored admission whose incarnation is still current replays to the
        # same receipt; one whose incarnation was replaced is refused instead.
        node = self.topology().nodes[self.mac_node_id]
        binding = {
            "node_id": self.mac_node_id,
            "instance_id": node.instance_id,
            "lane": MAC_CODEX,
            "profile": MAC_PROFILE,
            "target_agent": "codex",
            "endpoint": MAC_ENDPOINT,
            "inventory_generation": self.topology().generation_id,
            "route_generation": 1,
            "node_authority_epoch": node.authority_epoch,
        }
        store._assert_binding_current(binding)

        self.admin.drain(self.mac_node_id, reason="retiring")
        self.admin.replace_instance(self.mac_node_id, new_instance_id(), reason="new chassis")
        store.topology = self.topology()
        with self.assertRaisesRegex(ValueError, "replay is fenced"):
            store._assert_binding_current(binding)

    def test_a_legacy_admission_row_replays_without_a_binding(self):
        module = self.broker()
        store = module.ControlStore(self.root / "legacy.sqlite3", topology=self.topology())
        self.addCleanup(store.close)
        store._assert_binding_current({})


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
