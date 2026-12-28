"""A lane is served live only when the generation defines it AND this host enables it."""

import json
import os
from types import SimpleNamespace
from unittest.mock import patch

from .harness import TempCase

from fleet_marshal import cli  # noqa: E402
from fleet_marshal.core_profile import PROFILE  # noqa: E402
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX  # noqa: E402
from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.execution_routes import unsupported_lanes  # noqa: E402
from fleet_marshal.host_lanes import host_served_lanes, served_now  # noqa: E402
from fleet_marshal.lanes import LANES, SERVED_LIVE_LANES  # noqa: E402

DEFAULT_LIVE_LANES = [lane["name"] for lane in PROFILE.lanes if lane["served_live"]]


class HostListTests(TempCase):
    def write(self, value, mode=0o644):
        path = self.root / "served-lanes.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def test_without_a_list_the_host_serves_the_profile_defaults(self):
        self.assertEqual(list(host_served_lanes(self.root / "absent.json")), DEFAULT_LIVE_LANES)
        self.assertEqual(list(SERVED_LIVE_LANES), DEFAULT_LIVE_LANES)

    def test_a_list_names_what_this_host_serves_in_its_order(self):
        path = self.write({"schema_version": 1, "lanes": [MAC_CODEX, "mac2-codex"]})
        self.assertEqual(host_served_lanes(path), (MAC_CODEX, "mac2-codex"))
        self.assertEqual(served_now(["mac2-codex", MAC_CODEX, COORDINATOR_CLAUDE], path),
                         [MAC_CODEX, "mac2-codex"])
        self.assertEqual(served_now(LANES, path), [MAC_CODEX])

    def test_step_a_reads_only_original_host_lanes(self):
        path = self.write({"schema_version": 1, "lanes": [MAC_CODEX]})
        extended = path.with_name("node-agent-lanes.json")
        extended.write_text(json.dumps({"schema_version": 1, "lanes": ["forge-claude"]}))
        extended.chmod(0o644)
        with (patch("fleet_marshal.host_lanes.installation_visible", return_value=True),
              patch("fleet_marshal.host_lanes.SYSTEM_SERVED_LANES_PATH", path),
              patch("fleet_marshal.host_lanes.NODE_AGENT_LANES_PATH", extended)):
            self.assertEqual(host_served_lanes(path), (MAC_CODEX,))
            self.assertEqual(host_served_lanes(), (MAC_CODEX, "forge-claude"))

    def test_a_malformed_or_writable_list_is_a_refusal_not_the_default(self):
        cases = {
            "not an agent-on-host": {"schema_version": 1, "lanes": ["frankfurt"]},
            "unique": {"schema_version": 1, "lanes": [MAC_CODEX, MAC_CODEX]},
            "schema_version must be 1": {"schema_version": 1.0, "lanes": []},
            "exactly": {"lanes": []},
        }
        for pattern, value in cases.items():
            with self.subTest(pattern=pattern), self.assertRaisesRegex(AiLinkError, pattern):
                host_served_lanes(self.write(value))
        writable = self.write({"schema_version": 1, "lanes": []}, mode=0o664)
        with self.assertRaisesRegex(AiLinkError, "group- or world-writable"):
            host_served_lanes(writable)

    def test_a_refused_lane_cannot_be_enabled_by_the_host_list(self):
        lane = "node-a-codex"
        path = self.write({"schema_version": 1, "lanes": [lane]})
        with patch.dict("fleet_marshal.host_lanes.REFUSED_LANES", {lane: "disabled by policy"}):
            with self.assertRaisesRegex(AiLinkError, "is refused: disabled by policy"):
                host_served_lanes(path)

    def test_profile_refusals_apply_to_the_host_list(self):
        for lane in PROFILE.refused_lanes:
            with self.subTest(lane=lane), self.assertRaisesRegex(AiLinkError, "is refused"):
                host_served_lanes(self.write({"schema_version": 1, "lanes": [lane]}))


class RunnerLanesTests(TempCase):
    def test_without_a_host_list_the_runner_serves_exactly_the_profile_defaults(self):
        with patch("fleet_marshal.host_lanes.installation_visible", return_value=False):
            self.assertEqual(cli.runner_live_lanes(self.engine()), DEFAULT_LIVE_LANES)

    def test_a_host_lane_the_generation_does_not_define_is_skipped(self):
        path = self.root / "served-lanes.json"
        path.write_text(json.dumps({"schema_version": 1,
                                    "lanes": [COORDINATOR_CLAUDE, "mac2-codex"]}), encoding="utf-8")
        os.chmod(path, 0o644)
        with patch("fleet_marshal.host_lanes.installation_visible", return_value=True), \
                patch("fleet_marshal.host_lanes.SYSTEM_SERVED_LANES_PATH", path), \
                patch("builtins.print") as printed:
            self.assertEqual(cli.runner_live_lanes(self.engine()), [COORDINATOR_CLAUDE])
        self.assertIn("mac2-codex", printed.call_args.args[0])


class RunnerLanesCommandTests(TempCase):
    def run_cli(self, path):
        import contextlib
        import io

        output = io.StringIO()
        args = cli.build_parser().parse_args(["runner", "lanes", "--json"])
        with patch("fleet_marshal.host_lanes.installation_visible", return_value=True), \
                patch("fleet_marshal.host_lanes.SYSTEM_SERVED_LANES_PATH", path), \
                patch.object(cli, "build_engine", return_value=self.engine()), \
                contextlib.redirect_stdout(output):
            code = cli.command_runner(args)
        return code, output.getvalue()

    def test_it_shows_what_serve_would_serve(self):
        code, output = self.run_cli(self.root / "absent.json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["served_live"], DEFAULT_LIVE_LANES)

    def test_a_broken_list_is_one_error_naming_the_file(self):
        path = self.root / "served-lanes.json"
        path.write_text("{", encoding="utf-8")
        os.chmod(path, 0o644)
        with self.assertRaisesRegex(AiLinkError, f"invalid served-lanes JSON: {path}"):
            self.run_cli(path)


class StagingVocabularyTests(TempCase):
    @staticmethod
    def inventory(*nodes):
        return SimpleNamespace(nodes={
            f"n{index}": SimpleNamespace(lane=lane, target_agent=agent, host=host)
            for index, (lane, agent, host) in enumerate(nodes)})

    def test_an_agent_on_host_lane_is_accepted(self):
        self.assertEqual(unsupported_lanes(self.inventory(
            ("mac2-codex", "codex", "mac2"), ("mac2-codex", "codex", "mac2"),
            ("build-heavy", "worker", "build")), LANES), [])

    def test_a_free_form_or_disagreeing_lane_is_refused(self):
        for nodes in ((("frankfurt-codex", "codex", "node-a"),),
                      (("mac2-codex", "codex", "mac2"), ("mac2-codex", "codex", "mac3")),
                      (("mac2-claude", "codex", "mac2"),)):
            with self.subTest(nodes=nodes):
                problems = unsupported_lanes(self.inventory(*nodes), LANES)
                self.assertEqual(len(problems), 1)
                self.assertIn("not supported end to end", problems[0])


class TopologyReportTests(TempCase):
    def test_the_report_marks_served_lanes_from_one_read_of_the_host_list(self):
        from fleet_marshal.topology import build_topology, legacy_projection

        topology = build_topology(legacy_projection(), require_compatible=False)
        with patch("fleet_marshal.host_lanes.host_served_lanes",
                   return_value=(MAC_CODEX,)) as read:
            report = topology.describe()
        self.assertEqual(read.call_count, 1)
        served = {lane["lane"] for lane in report["lanes"] if lane["served_live"]}
        self.assertEqual(served, {MAC_CODEX})
        self.assertEqual({lane["lane"] for lane in report["lanes"]}, set(topology.lanes))
