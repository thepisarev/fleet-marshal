"""Lane behaviour and its recorded executor bindings."""

from itertools import product
from types import SimpleNamespace
from unittest import TestCase

from fleet_marshal.core_profile import COORDINATOR, PROFILE
from fleet_marshal.delegation import (
    COORDINATOR_CLAUDE,
    COORDINATOR_GROK,
    LINUX_CODEX,
    MAC_CODEX,
    remote_quota_full,
)
from fleet_marshal.errors import AiLinkError
from fleet_marshal.execution_routes import LEGACY_ENDPOINTS
from fleet_marshal.kz_capability import (
    capability_request,
    expected_operands,
    managed_session_id,
    validate_request,
)
from fleet_marshal.lanes import LANES, lane_for
from fleet_marshal.state import TaskState


MANAGED_PROVIDERS = {
    lane["name"]: lane["agent"]
    for lane in PROFILE.lanes
    if lane["host"] == COORDINATOR and lane["agent"] in {"claude", "grok"}
}
DARWIN_CODEX_PROFILES = {
    node["name"] for node in PROFILE.node_profiles
    if node["agent"] == "codex" and node["platform"] == "darwin"
}
DARWIN_CODEX_LANES = {
    lane["name"] for lane in PROFILE.lanes if lane["profile"] in DARWIN_CODEX_PROFILES
}


def task(
    lane, *, task_id="task-01234567-89ab-cdef-0123-456789abcdef",
    status="running", route_binding=None,
):
    return TaskState(
        task_id=task_id,
        status=status,
        packet={
            "lane": lane,
            "mode": "review",
            "source_agent": "claude",
            "source_host": COORDINATOR,
            "delegation_authority": {"root_task_id": "task-root"},
        },
        packet_sha256="a" * 64,
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
        attempt=1,
        route_binding=route_binding,
    )


class CapabilityLaneKindsTests(TestCase):
    def setUp(self):
        self.registry = SimpleNamespace(source_for_packet=lambda _packet: {"path": "/repo"})

    def test_managed_session_provider_by_lane(self):
        expected_ids = {
            "claude": "s-claude-managed-01234567-89ab-cd-a1-g2",
            "grok": "s-grok-01234567-89ab-cd-a1-g2",
        }
        for lane in LANES:
            with self.subTest(lane=lane):
                state = task(lane)
                provider = MANAGED_PROVIDERS.get(lane)
                if provider is not None:
                    self.assertEqual(managed_session_id(state, 2), expected_ids[provider])
                else:
                    with self.assertRaisesRegex(AiLinkError, "no dedicated managed .* session"):
                        managed_session_id(state, 2)

    def test_run_operands_by_lane_and_verb(self):
        for lane, provider in product(LANES, ("claude", "grok")):
            verb = f"{provider}-run"
            with self.subTest(lane=lane, verb=verb):
                state = task(lane)
                if MANAGED_PROVIDERS.get(lane) == provider:
                    operands = expected_operands(state, self.registry, verb)
                    self.assertEqual(operands[1:], [state.task_id, "1", "1"])
                else:
                    with self.assertRaisesRegex(AiLinkError, f"{verb} is limited to"):
                        expected_operands(state, self.registry, verb)

    def test_session_and_run_operands_follow_binding_without_granting_capability(self):
        if COORDINATOR_GROK not in LEGACY_ENDPOINTS:
            self.skipTest("requires a managed Grok endpoint")
        state = task(lane_for("grok", "node-a"), route_binding={
            "profile": PROFILE.lane(COORDINATOR_GROK)["profile"],
            "endpoint": LEGACY_ENDPOINTS[COORDINATOR_GROK],
        })
        self.assertEqual(managed_session_id(state), "s-grok-01234567-89ab-cd-a1")
        operands = expected_operands(state, self.registry, "grok-run")
        self.assertEqual(operands[1:], [state.task_id, "1", "1"])
        request = capability_request(
            state=state, registry=self.registry, verb="grok-run", operands=operands, payload=b"",
        )
        with self.assertRaisesRegex(AiLinkError, "not assigned to a managed .* provider lane"):
            validate_request(request, state, self.registry)


class RemoteQuotaLaneKindsTests(TestCase):
    def quota_full(self, candidate, active):
        root = task(COORDINATOR_CLAUDE, task_id="task-root", status="completed")
        states = {state.task_id: state for state in (root, candidate, active)}
        return remote_quota_full(states, candidate, {f"claude@{COORDINATOR}": {"max_concurrent": 1}})

    def test_candidate_and_occupant_by_lane(self):
        for candidate_lane, active_lane in product(LANES, repeat=2):
            with self.subTest(candidate_lane=candidate_lane, active_lane=active_lane):
                candidate = task(candidate_lane, task_id="task-candidate", status="queued")
                active = task(active_lane, task_id="task-active")
                self.assertEqual(
                    self.quota_full(candidate, active),
                    candidate_lane in DARWIN_CODEX_LANES and active_lane in DARWIN_CODEX_LANES,
                )

    def test_quota_follows_both_recorded_profiles(self):
        mac = {"profile": PROFILE.lane(MAC_CODEX)["profile"], "endpoint": LEGACY_ENDPOINTS[MAC_CODEX]}
        linux_profile = PROFILE.lane(LINUX_CODEX)["profile"]
        linux = {
            "profile": linux_profile,
            "endpoint": next(
                route["endpoint"] for route in PROFILE.transports
                if route["transport"] == "ssh" and linux_profile in route["profiles"]
            ),
        }
        candidate = task(
            LINUX_CODEX, task_id="task-candidate", status="queued", route_binding=mac,
        )
        active = task(LINUX_CODEX, task_id="task-active", route_binding=mac)
        self.assertTrue(self.quota_full(candidate, active))

        candidate = task(
            MAC_CODEX, task_id="task-candidate", status="queued", route_binding=linux,
        )
        self.assertFalse(self.quota_full(candidate, active))

        candidate = task(MAC_CODEX, task_id="task-candidate", status="queued")
        active = task(MAC_CODEX, task_id="task-active", route_binding=linux)
        self.assertFalse(self.quota_full(candidate, active))
