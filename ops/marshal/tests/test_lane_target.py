"""A lane's agent and host come from its name, not only the built-in table."""

import argparse
import unittest
from unittest.mock import patch

from .harness import TempCase

from fleet_marshal.cli import lane_argument  # noqa: E402
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, PROFILE  # noqa: E402
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX  # noqa: E402
from fleet_marshal.errors import UsageError  # noqa: E402
from fleet_marshal.lanes import LANES, REFUSED_LANES, Lane, lane_for, lane_target, resolve_lane  # noqa: E402
from fleet_marshal.resultfile import execution_result_channel  # noqa: E402


class LaneTargetTests(unittest.TestCase):
    def test_builtin_lanes_answer_from_their_table(self):
        for name, lane in LANES.items():
            with self.subTest(lane=name):
                self.assertEqual(lane_target(name), (lane.target_agent, lane.host))

    def test_any_other_lane_is_the_inverse_of_lane_for(self):
        for agent in sorted({lane["agent"] for lane in PROFILE.lanes}):
            for host in ("mac2", "build-box", "x"):
                with self.subTest(agent=agent, host=host):
                    self.assertEqual(lane_target(lane_for(agent, host)), (agent, host))

    def test_a_name_that_is_no_agent_on_a_host_has_no_target(self):
        for name in ("node-a", "node-a-gemini", "-codex", "codex", "node-a-worker"):
            with self.subTest(lane=name):
                self.assertIsNone(lane_target(name))

    def test_the_result_boundary_follows_the_durable_lane_not_the_packet(self):
        """A lane outside the table used to fall back to the packet's target."""
        def channel(lane, target_agent, target_host):
            return execution_result_channel(
                packet_channel=None, mode="ask", target_agent=target_agent,
                target_host=target_host, delegation_authority=None, lane=lane)

        self.assertEqual(channel(COORDINATOR_CLAUDE, "codex", CODEX_MAC), "broker-submit")
        self.assertIsNone(channel("mac2-codex", "claude", COORDINATOR))


class SubmittableLanesTests(TempCase):
    """Which lanes exist is the running generation's answer, not argparse's."""

    def test_the_legacy_generation_submits_exactly_the_builtin_table(self):
        self.assertEqual(self.engine().submittable_lanes(), LANES)

    def test_a_lane_the_generation_serves_resolves_and_others_are_refused(self):
        mac2 = Lane("mac2-codex", "mac2", "codex", 1, "second Mac")
        served = {**LANES, mac2.name: mac2}
        self.assertEqual(resolve_lane("mac2-codex", "codex", "mac2", served), mac2)
        with self.assertRaisesRegex(UsageError, "unknown lane: mac2-codex"):
            resolve_lane("mac2-codex", "codex", "mac2")
        refused = lane_for("worker", "node-a")
        with patch.dict(REFUSED_LANES, {refused: "fixture refusal"}):
            with self.assertRaisesRegex(UsageError, "not selectable: fixture refusal"):
                resolve_lane(refused, "worker", "node-a", served)
        for name in PROFILE.refused_lanes:
            with self.subTest(lane=name), self.assertRaisesRegex(UsageError, "not selectable"):
                resolve_lane(name, "worker", "node-a", served)
        with self.assertRaisesRegex(UsageError, "runs codex, not claude"):
            resolve_lane("mac2-codex", "claude", "mac2", served)

    def test_the_cli_checks_only_the_shape_of_a_lane_name(self):
        for name in (MAC_CODEX, "mac2-codex", "node-a-worker"):
            with self.subTest(lane=name):
                self.assertEqual(lane_argument(name), name)
        for name in ("Node-Codex", "-codex", "x", "node codex"):
            with self.subTest(lane=name), self.assertRaises(argparse.ArgumentTypeError):
                lane_argument(name)


if __name__ == "__main__":
    unittest.main()
