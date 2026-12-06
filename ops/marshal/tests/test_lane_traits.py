"""Executor-kind behaviour follows agent x platform, not the lane's name."""

from unittest.mock import patch

from .harness import TempCase

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, PROFILE  # noqa: E402
from fleet_marshal.delegation import COORDINATOR_CLAUDE, COORDINATOR_GROK, LINUX_CODEX, MAC_CODEX  # noqa: E402
from fleet_marshal.execution_routes import LEGACY_ENDPOINTS, READ_AGENT_PROTOCOL  # noqa: E402
from fleet_marshal.lanes import LANES, lane_for  # noqa: E402
from fleet_marshal.topology import LEGACY_PROFILES, build_topology, legacy_projection  # noqa: E402


def expected_kinds():
    """Classify the installation's lane declarations independently of the engine."""
    nodes = {node["name"]: node for node in PROFILE.node_profiles}
    transports = {route["endpoint"]: route for route in PROFILE.transports}
    kinds = {key: set() for key in ("darwin", "remote_codex", "remote_read", "boundary",
                                     "boundary_claude", "boundary_grok", "inventory_only")}
    for lane in PROFILE.lanes:
        name = lane["name"]
        node = nodes[lane["profile"]]
        route = transports.get(lane["endpoint"])
        if node["agent"] == "codex":
            if node["platform"] == "darwin":
                kinds["darwin"].add(name)
            if (route and route["transport"] == "ssh") or (not route and lane["inventory_only"]):
                kinds["remote_codex"].add(name)
        if route and route["transport"] == "ssh" and route.get("protocol") == READ_AGENT_PROTOCOL:
            kinds["remote_read"].add(name)
        if lane["host"] == COORDINATOR and lane["agent"] in {"claude", "grok"}:
            kinds["boundary"].add(name)
            kinds["boundary_" + lane["agent"]].add(name)
        if lane["inventory_only"]:
            kinds["inventory_only"].add(name)
    return kinds


class LaneProfilesTests(TempCase):
    def test_legacy_topology_reports_the_builtin_profile_of_every_lane(self):
        topology = self.engine().topology
        for lane in LANES:
            with self.subTest(lane=lane):
                self.assertEqual(topology.lane_profiles(lane), {LEGACY_PROFILES[lane]})

    def test_an_inventory_reports_the_profiles_of_its_nodes(self):
        topology = build_topology(legacy_projection(), require_compatible=False)
        for lane in PROFILE.lanes:
            with self.subTest(lane=lane["name"]):
                self.assertEqual(topology.lane_profiles(lane["name"]), {lane["profile"]})
        self.assertEqual(topology.lane_profiles("no-such-lane"), frozenset())


class CodexOnDarwinTests(TempCase):
    """The retry batch: long cleanup backoff, capacity waits, resource defers."""

    def test_it_holds_for_exactly_the_codex_lanes_on_darwin(self):
        engine = self.engine()
        darwin = {lane for lane in LANES if engine._codex_on_darwin(lane)}
        self.assertEqual(darwin, expected_kinds()["darwin"])

    def test_it_follows_the_profile_not_the_name(self):
        engine = self.engine()
        profiles = {LINUX_CODEX: frozenset({"codex-darwin"}),
                    MAC_CODEX: frozenset({"codex-linux"})}
        with patch.object(type(engine.topology), "lane_profiles",
                          lambda _self, lane: profiles.get(lane, frozenset())):
            self.assertTrue(engine._codex_on_darwin(LINUX_CODEX))
            self.assertFalse(engine._codex_on_darwin(MAC_CODEX))
            self.assertFalse(engine._codex_on_darwin("unknown"))

    def test_mixed_profiles_in_one_lane_do_not_qualify(self):
        engine = self.engine()
        with patch.object(type(engine.topology), "lane_profiles",
                          lambda _self, lane: frozenset({"codex-darwin", "codex-linux"})):
            self.assertFalse(engine._codex_on_darwin(MAC_CODEX))


class AdmissionKindsTests(TempCase):
    """The admission batch: which target preflight a lane needs and how."""

    def kinds(self, engine):
        return {
            "remote_codex": {lane for lane in LANES if engine._remote_codex(lane)},
            "remote_read": {lane for lane in LANES if engine._remote_read_endpoint(lane)},
            "boundary": {lane for lane in LANES if engine._agent_boundary(lane)},
            "boundary_claude": {lane for lane in LANES if engine._agent_boundary(lane, "claude")},
            "boundary_grok": {lane for lane in LANES if engine._agent_boundary(lane, "grok")},
            "inventory_only": {lane for lane in LANES if engine._inventory_only(lane)},
        }

    def assert_admission_kinds(self, engine):
        expected = expected_kinds()
        kinds = self.kinds(engine)
        self.assertEqual(kinds, {key: expected[key] for key in kinds})

    def test_each_kind_matches_the_installation_profile(self):
        self.assert_admission_kinds(self.engine())

    def test_an_inventory_generation_gives_the_same_kinds(self):
        engine = self.engine(topology=build_topology(legacy_projection(), require_compatible=False))
        self.assert_admission_kinds(engine)

    def test_kinds_follow_endpoints_not_names(self):
        engine = self.engine()
        remote = lane_for("grok", CODEX_MAC)
        if remote not in LEGACY_ENDPOINTS or COORDINATOR_GROK not in LEGACY_ENDPOINTS:
            self.skipTest("requires local and remote Grok endpoints")
        endpoints = {remote: {LEGACY_ENDPOINTS[COORDINATOR_GROK]},
                     COORDINATOR_GROK: {LEGACY_ENDPOINTS[remote]}}
        with patch.object(type(engine.topology), "lane_endpoints",
                          lambda _self, lane: endpoints.get(lane, frozenset())):
            self.assertTrue(engine._agent_boundary(remote, "grok"))
            self.assertFalse(engine._agent_boundary(COORDINATOR_GROK))
            self.assertTrue(engine._remote_read_endpoint(COORDINATOR_GROK))
            self.assertFalse(engine._remote_read_endpoint(remote))

    def test_unknown_endpoints_never_qualify(self):
        engine = self.engine()
        with patch.object(type(engine.topology), "lane_endpoints",
                          lambda _self, lane: frozenset({"not-installed"})):
            self.assertFalse(engine._agent_boundary(COORDINATOR_CLAUDE))
            self.assertFalse(engine._remote_read_endpoint(MAC_CODEX))


class GatewayKindsTests(TempCase):
    """The routing batch: adapter, plan and cleanup routes by executor kind."""

    def test_linux_codex_endpoint_is_exactly_the_lane_refusing_delegation(self):
        engine = self.engine()
        linux_codex = {lane for lane in LANES
                       if engine._remote_codex(lane) and not engine._codex_on_darwin(lane)}
        expected = expected_kinds()
        self.assertEqual(linux_codex, expected["remote_codex"] - expected["darwin"])

    def test_a_local_codex_endpoint_is_never_remote(self):
        engine = self.engine()
        local = LEGACY_ENDPOINTS[COORDINATOR_CLAUDE]
        for endpoints in ({local}, {local, LEGACY_ENDPOINTS[MAC_CODEX]}):
            with self.subTest(endpoints=endpoints), patch.object(
                type(engine.topology), "lane_endpoints", return_value=frozenset(endpoints)
            ):
                self.assertFalse(engine._remote_codex(MAC_CODEX))


class RecordedKindTests(TempCase):
    """Ledger replay judges a task by its own recorded binding, never the live inventory."""

    def test_without_a_binding_kinds_match_the_installation_profile(self):
        from fleet_marshal.topology import recorded_kind

        kinds = {
            "darwin": {lane for lane in LANES if recorded_kind(lane).codex_on_darwin()},
            "remote_codex": {lane for lane in LANES if recorded_kind(lane).remote_codex()},
            "remote_read": {lane for lane in LANES if recorded_kind(lane).remote_read_endpoint()},
            "boundary": {lane for lane in LANES if recorded_kind(lane).agent_boundary()},
        }
        expected = expected_kinds()
        self.assertEqual(kinds, {key: expected[key] for key in kinds})

    def test_the_recorded_binding_decides_not_the_lane_name(self):
        from fleet_marshal.topology import recorded_kind

        mac = {"profile": "codex-darwin", "endpoint": LEGACY_ENDPOINTS[MAC_CODEX]}
        self.assertTrue(recorded_kind("mac2-codex", mac).codex_on_darwin())
        self.assertTrue(recorded_kind("mac2-codex", mac).remote_codex())
        linux_endpoint = next(route["endpoint"] for route in PROFILE.transports
                              if "codex-linux" in route["profiles"] and route["transport"] == "ssh")
        linux = {"profile": "codex-linux", "endpoint": linux_endpoint}
        self.assertFalse(recorded_kind(MAC_CODEX, linux).codex_on_darwin())
        self.assertFalse(recorded_kind("unknown-lane").remote_codex())

    def test_a_result_from_another_lane_is_not_judged_by_this_tasks_binding(self):
        """Intentional: the task's binding describes only its own lane.

        A result recorded for another lane falls back to the builtin table, so a
        lane missing from it has no kind at all rather than borrowing this one."""
        from types import SimpleNamespace

        from fleet_marshal.state import _recorded_kind

        state = SimpleNamespace(lane="mac2-codex",
                                route_binding={"profile": "codex-darwin", "endpoint": LEGACY_ENDPOINTS[MAC_CODEX]})
        self.assertTrue(_recorded_kind(state).codex_on_darwin())
        self.assertTrue(_recorded_kind(state, MAC_CODEX).codex_on_darwin())
        self.assertFalse(_recorded_kind(state, LINUX_CODEX).codex_on_darwin())
        stranger = _recorded_kind(state, "mac3-codex")
        self.assertEqual((stranger.codex_on_darwin(), stranger.remote_codex(),
                          stranger.remote_read_endpoint(), stranger.agent_boundary()),
                         (False, False, False, False))

    def test_live_and_recorded_kinds_agree_for_builtin_lanes(self):
        from fleet_marshal.topology import recorded_kind

        topology = self.engine().topology
        for lane in LANES:
            with self.subTest(lane=lane):
                self.assertEqual(topology.kind(lane), recorded_kind(lane))


class GateKindsTests(TempCase):
    """Capacity gates follow the executor kind of their lane."""

    def test_only_the_macos_codex_pool_admits_past_lane_concurrency(self):
        from fleet_marshal.gates import FakeGate, LaneCapacityGate

        admitted = {lane for lane in LANES
                    if LaneCapacityGate(lane, 1, 1, FakeGate(True)).check().ok}
        self.assertEqual(admitted, expected_kinds()["darwin"])
        self.assertFalse(LaneCapacityGate(MAC_CODEX, 0, 0, FakeGate(True)).check().ok)

    def test_only_coordinator_claude_gets_the_host_gate(self):
        from fleet_marshal.gates import KzHostGate, gate_for_lane

        hosted = {lane for lane in LANES if isinstance(gate_for_lane(lane, 1, 0).inner, KzHostGate)}
        self.assertEqual(hosted, expected_kinds()["boundary_claude"])


class PlacementKindTests(TempCase):
    """Placement admits past a node's slots only for Codex on macOS (provider pool)."""

    def full(self, topology, lane):
        node = topology.lane_nodes(lane)[0]
        return topology.placement(lane, {node.node_id: node.node.capacity})

    def test_codex_on_darwin_admits_past_node_slots_and_others_do_not(self):
        topology = build_topology(legacy_projection(), require_compatible=False)
        self.assertTrue(self.full(topology, MAC_CODEX).ok)
        self.assertFalse(self.full(topology, COORDINATOR_CLAUDE).ok)

    def test_it_follows_the_profile_not_the_name(self):
        topology = build_topology(legacy_projection(), require_compatible=False)
        with patch.object(type(topology), "lane_profiles",
                          lambda _self, lane: frozenset({"codex-linux"})):
            self.assertFalse(self.full(topology, MAC_CODEX).ok)
