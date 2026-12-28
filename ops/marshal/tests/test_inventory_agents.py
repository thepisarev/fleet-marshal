"""Inventory version 2: nodes carry agents, and a lane is node x agent."""

import copy
import importlib.util
import json
import os
import re
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from .harness import PACKAGE_ROOT, TempCase

from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE  # noqa: E402
from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.inventory import (  # noqa: E402
    NodeProfile,
    PROFILES,
    parse_inventory,
    profile_for,
    render,
    to_agents_document,
)
from fleet_marshal.lanes import lane_for  # noqa: E402
from fleet_marshal.topology import build_topology, generation_digest, legacy_projection  # noqa: E402


EXAMPLES = PACKAGE_ROOT / "install" / "inventory-examples"


def example(name):
    return json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8"))


def as_schema_one(value):
    """The same generation written as schema 1 (what stage-inventory serves)."""
    return json.loads(render(parse_inventory(value, source="v2")).decode("utf-8"))


class BuiltinLanesTests(unittest.TestCase):
    """builtin-lanes.json illustrates the built-in layout with fictional nodes."""

    def setUp(self):
        self.value = example("builtin-lanes")

    def test_supported_inventory_has_the_same_topology_in_both_schemas(self):
        document = json.loads(render(legacy_projection()).decode("utf-8"))
        for node in document["nodes"].values():
            node["state"] = "disabled"
        inventory = parse_inventory(document, source="v1")
        v1 = build_topology(inventory, require_compatible=False)
        v2 = build_topology(parse_inventory(to_agents_document(inventory), source="v2"),
                            require_compatible=False)
        self.assertEqual(list(v2.lanes.items()), list(v1.lanes.items()))
        self.assertEqual(generation_digest(v2), generation_digest(v1))
        self.assertEqual({name: v2.capacity(name) for name in v2.lanes},
                         {name: v1.capacity(name) for name in v1.lanes})
        self.assertEqual({v2.capacity(name) for name in inventory.lanes()}, {0})

    def test_example_has_the_same_inventory_in_both_schemas(self):
        v2 = parse_inventory(self.value, source="v2")
        v1 = parse_inventory(as_schema_one(self.value), source="v1")
        self.assertEqual(v2.nodes, v1.nodes)
        self.assertEqual(v2.content_sha256, v1.content_sha256)
        self.assertEqual(v2.generation_id, v1.generation_id)

    def test_its_lanes_use_the_fictional_node_names_and_descriptions(self):
        lanes = parse_inventory(self.value, source="v2").lanes()
        derived = [(name, members[0].host, members[0].target_agent,
                    sum(node.capacity for node in members), members[0].description)
                   for name, members in sorted(lanes.items())]
        expected = [
            ("builder-codex", "builder", "codex", 1, "Codex CLI through the executor gateway"),
            ("node-a-claude", "node-a", "claude", 8, "persistent Claude Code sessions on the coordinator"),
            ("node-b-codex", "node-b", "codex", 1, "Codex CLI through the Linux executor endpoint"),
        ]
        self.assertEqual(derived, expected)

    def test_it_can_never_serve_work(self):
        inventory = parse_inventory(self.value, source="v2")
        self.assertEqual({node.state for node in inventory.nodes.values()}, {"disabled"})
        self.assertTrue(all(node.node_id.startswith("nd-" + "0" * 24)
                            for node in inventory.nodes.values()))
        with self.assertRaisesRegex(AiLinkError, "not an installed transport"):
            build_topology(inventory, require_compatible=False)

    def test_examples_validate_and_derive_node_x_agent_lanes(self):
        expected = {
            "single-machine": {"local-claude": ("local", "claude", 2),
                               "local-codex": ("local", "codex", 1)},
            "two-servers": {"hub-claude": ("hub", "claude", 2),
                            "builder-codex": ("builder", "codex", 2)},
        }
        for name, lanes in expected.items():
            with self.subTest(example=name):
                derived = parse_inventory(example(name), source=name).lanes()
                self.assertEqual({lane: (members[0].host, members[0].target_agent,
                                         sum(node.capacity for node in members))
                                  for lane, members in derived.items()}, lanes)


STAGE_TOOL = PACKAGE_ROOT / "install" / "stage-inventory.py"


class StagingSchemaTwoTests(TempCase):
    """Schema 2 is a source format; /etc/ai-link only ever holds schema 1."""

    def setUp(self):
        super().setUp()
        self.inventory_dir = self.root / "inventory.d"
        self.live = self.root / "inventory.json"

    def stage(self, *args):
        environment = dict(os.environ, PYTHONPATH=str(PACKAGE_ROOT))
        return subprocess.run(
            [sys.executable, str(STAGE_TOOL), "--inventory-dir", str(self.inventory_dir),
             "--live", str(self.live), "--identity-floor", str(self.root / "floor.json"),
             "--activation-journal", str(self.root / "journal.json"),
             "--state-dir", str(self.state_dir), *args],
            capture_output=True, text=True, env=environment)

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_stage_and_activate_write_schema_one_for_a_schema_two_source(self):
        original = legacy_projection()
        source = self.write("v2.json", to_agents_document(original))
        staged = self.stage("stage", str(source))
        self.assertEqual(staged.returncode, 0, staged.stderr)
        retained = self.inventory_dir / f"{original.generation_id}.json"
        self.assertEqual(retained.read_bytes(), render(original))
        activated = self.stage("activate", str(source))
        self.assertEqual(activated.returncode, 0, activated.stderr)
        self.assertEqual(json.loads(self.live.read_text())["schema_version"], 1)
        self.assertEqual(self.live.read_bytes(), render(original))

    def test_activation_sets_both_authority_files_to_the_profile_group(self):
        spec = importlib.util.spec_from_file_location("stage_inventory", STAGE_TOOL)
        stage = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stage)
        source = self.write("candidate.json", to_agents_document(legacy_projection()))
        socket = self.root / "ai-link-blob.socket"
        socket.write_text("[Socket]\nSocketGroup=custom-blob\n")
        floor = self.root / "floor.json"
        gid = os.getgid()
        argv = [
            "--live", str(self.live), "--inventory-dir", str(self.inventory_dir),
            "--identity-floor", str(floor), "--activation-journal", str(self.root / "journal.json"),
            "--state-dir", str(self.state_dir), "activate", str(source),
        ]
        with (
            patch.multiple(stage, SYSTEM_INVENTORY_PATH=self.live, BLOB_SOCKET=socket),
            patch.object(stage, "_assert_writers_stopped"),
            patch.object(stage.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=gid)) as group,
            patch.object(os, "fchown", wraps=os.fchown) as set_owner,
            patch("sys.stdout"),
        ):
            self.assertEqual(stage.main(argv), 0)
        group.assert_called_once_with("custom-blob")
        self.assertEqual([call.args[2] for call in set_owner.call_args_list if call.args[2] != -1], [gid, gid])
        for path in (self.live, floor):
            self.assertEqual(path.stat().st_gid, gid)
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_migrating_a_canonical_generation_restages_the_same_file(self):
        original = legacy_projection()
        canonical = self.root / "v1.json"
        canonical.write_bytes(render(original))
        self.assertEqual(self.stage("stage", str(canonical)).returncode, 0)
        again = self.stage("stage", str(self.write("v2.json", to_agents_document(original))))
        self.assertEqual(again.returncode, 0, again.stderr)

    def test_migrating_a_hand_written_generation_needs_a_new_generation(self):
        original = legacy_projection()
        self.assertEqual(self.stage("stage", str(self.write(
            "v1.json", json.loads(render(original))))).returncode, 0)
        document = to_agents_document(original)
        refused = self.stage("stage", str(self.write("v2.json", document)))
        self.assertEqual(refused.returncode, 65)
        self.assertIn("already holds different bytes", refused.stderr)
        document["generation"] += 1
        raised = self.stage("stage", str(self.write("v2-next.json", document)))
        self.assertEqual(raised.returncode, 0, raised.stderr)

    def test_a_schema_two_generation_rolls_back_to_a_schema_one_one(self):
        """Stage -> activate -> rollback across v1 and v2 sources."""
        first = legacy_projection()
        v1 = self.write("v1.json", json.loads(render(first)))
        for command in ("stage", "activate"):
            result = self.stage(command, str(v1))
            self.assertEqual(result.returncode, 0, result.stderr)
        document = to_agents_document(first)
        document["generation"] += 1
        document["nodes"][COORDINATOR]["agents"]["claude"]["capacity"] += 1
        v2 = self.write("v2.json", document)
        for command in ("stage", "activate"):
            result = self.stage(command, str(v2))
            self.assertEqual(result.returncode, 0, result.stderr)
        second = parse_inventory(document, source="v2")
        self.assertEqual(self.live.read_bytes(), render(second))

        rolled = self.stage("rollback", first.generation_id)
        self.assertEqual(rolled.returncode, 0, rolled.stderr)
        # Rollback restores the exact retained artifact: the schema-1 bytes staged first.
        self.assertEqual(self.live.read_bytes(), v1.read_bytes())
        listed = json.loads(self.stage("list").stdout)
        self.assertEqual(listed["live"], first.generation_id)
        self.assertEqual(set(listed["retained"]), {first.generation_id, second.generation_id})
        for path in (self.live, *self.inventory_dir.iterdir()):
            self.assertEqual(json.loads(path.read_text())["schema_version"], 1, path)

    def test_an_edit_starts_from_the_printed_source_not_the_live_file(self):
        original = legacy_projection()
        source = self.write("v2.json", to_agents_document(original))
        self.assertEqual(self.stage("stage", str(source)).returncode, 0)
        self.assertEqual(self.stage("activate", str(source)).returncode, 0)
        for args in ((), (original.generation_id,)):
            with self.subTest(args=args):
                printed = self.stage("source", *args)
                self.assertEqual(printed.returncode, 0, printed.stderr)
                self.assertEqual(json.loads(printed.stdout), to_agents_document(original))
        edited = json.loads(self.stage("source").stdout)
        edited["generation"] += 1
        edited["nodes"][CODEX_MAC]["agents"]["codex"]["capacity"] += 1
        staged = self.stage("stage", str(self.write("next.json", edited)))
        self.assertEqual(staged.returncode, 0, staged.stderr)
        missing = self.stage("source", "no-such-generation")
        self.assertEqual(missing.returncode, 65)
        self.assertIn("no such generation", missing.stderr)

    def test_reference_placeholders_are_refused(self):
        for name in ("builtin-lanes", "single-machine"):
            with self.subTest(example=name):
                result = self.stage("stage", str(EXAMPLES / f"{name}.json"))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("placeholder identity", result.stderr)
                self.assertFalse(self.inventory_dir.exists() and any(self.inventory_dir.iterdir()))


class MigrationTests(unittest.TestCase):
    def test_version_one_migrates_without_changing_identity_or_generation(self):
        original = legacy_projection()
        document = to_agents_document(original)
        self.assertEqual(document["schema_version"], 2)
        migrated = parse_inventory(document, source="migrated")
        self.assertEqual(migrated.content_sha256, original.content_sha256)
        self.assertEqual(migrated.generation_id, original.generation_id)
        self.assertEqual(migrated.nodes, original.nodes)
        self.assertEqual(render(migrated), render(original))
        self.assertEqual(migrated.raw, document)

    def test_migration_refuses_a_lane_that_is_not_node_x_agent(self):
        value = json.loads(render(legacy_projection()).decode())
        node_id = next(key for key, node in value["nodes"].items() if node["lane"] == lane_for("claude", COORDINATOR))
        value["nodes"][node_id]["lane"] = "claude-special"
        with self.assertRaisesRegex(AiLinkError, "always node x agent"):
            to_agents_document(parse_inventory(value, source="custom"))

    def test_migration_refuses_mixed_platforms_on_one_node(self):
        value = as_schema_one(example("single-machine"))
        codex = next(node for node in value["nodes"].values() if node["lane"] == "local-codex")
        codex["profile"] = profile_for("codex", "darwin")
        with self.assertRaisesRegex(AiLinkError, "node local mixes"):
            to_agents_document(parse_inventory(value, source="mixed"))


class ProfileTests(unittest.TestCase):
    def test_profile_is_derived_from_agent_and_platform(self):
        for entry in PROFILE.node_profiles:
            with self.subTest(agent=entry["agent"], platform=entry["platform"]):
                transport = "ssh" if entry["name"] in {"claude-linux", "antigravity-linux"} else None
                self.assertEqual(profile_for(entry["agent"], entry["platform"], transport), entry["name"])
                if entry["platform"] == "any" and not any(
                    other["agent"] == entry["agent"] and other["platform"] == "linux"
                    for other in PROFILE.node_profiles
                ):
                    self.assertEqual(profile_for(entry["agent"], "linux"), entry["name"])

    def test_unknown_agent_and_missing_platform_profile_are_refused(self):
        with self.assertRaisesRegex(AiLinkError, "unknown agent 'gemini'"):
            profile_for("gemini", "linux")
        with self.assertRaisesRegex(AiLinkError, "claude has no profile for platform darwin"):
            profile_for("claude", "darwin")


class RefusalTests(unittest.TestCase):
    def setUp(self):
        self.value = example("single-machine")
        self.agent = self.value["nodes"]["local"]["agents"]["claude"]

    def refused(self, pattern, value=None):
        with self.assertRaisesRegex(AiLinkError, pattern):
            parse_inventory(value or self.value, source="test")

    def test_derived_fields_cannot_be_written(self):
        for name, item in (("lane", "local-claude"), ("profile", "sample-profile"), ("host", "local")):
            with self.subTest(field=name):
                value = copy.deepcopy(self.value)
                value["nodes"]["local"]["agents"]["claude"][name] = item
                self.refused("unknown fields: " + name, value)

    def test_node_shape_is_strict(self):
        cases = {
            "unknown fields: description": lambda node: node.update(description="x"),
            "platform must be one of": lambda node: node.update(platform="windows"),
            "agents must be a non-empty object": lambda node: node.update(agents={}),
        }
        for pattern, change in cases.items():
            with self.subTest(pattern=pattern):
                value = copy.deepcopy(self.value)
                change(value["nodes"]["local"])
                self.refused(pattern, value)

    def test_node_names_are_host_tokens(self):
        value = copy.deepcopy(self.value)
        value["nodes"]["Local Box"] = value["nodes"].pop("local")
        self.refused("lowercase host token", value)

    def test_one_executor_identity_cannot_serve_two_agents(self):
        value = copy.deepcopy(self.value)
        agents = value["nodes"]["local"]["agents"]
        agents["codex"]["node_id"] = agents["claude"]["node_id"]
        self.refused("declared twice", value)

    def test_secrets_are_refused_in_version_two_as_well(self):
        value = copy.deepcopy(self.value)
        value["nodes"]["local"]["agents"]["claude"]["token"] = "x"
        self.refused(r"inventory.nodes.local.agents.claude.token is refused", value)

    def test_schema_version_must_be_an_integer(self):
        for version in (2.0, "2", True, 1.0, None):
            with self.subTest(version=version):
                value = copy.deepcopy(self.value)
                value["schema_version"] = version
                self.refused("as an integer", value)
        one = as_schema_one(self.value)
        one["schema_version"] = 1.0
        self.refused("as an integer", one)

    def worker_on(self, node, platform):
        value = copy.deepcopy(self.value)
        agent = value["nodes"]["local"]["agents"].pop("codex")
        value["nodes"][node] = {"platform": platform, "agents": {"worker": agent}}
        return value

    def test_auto_is_the_heavy_dispatcher_and_only_auto_is(self):
        self.refused("needs platform any", self.worker_on("auto", "linux"))
        self.refused("needs darwin or linux", self.worker_on("builder", "any"))
        if "heavy-dispatch" not in PROFILES:
            self.refused("unknown agent 'worker'", self.worker_on("auto", "any"))
            return
        lanes = parse_inventory(self.worker_on("auto", "any"), source="test").lanes()
        self.assertEqual(lanes[lane_for("worker", "auto")][0].profile, "heavy-dispatch")
        lanes = parse_inventory(self.worker_on("builder", "linux"), source="test").lanes()
        self.assertEqual(lanes["builder-heavy"][0].profile, "heavy-linux")

    def test_a_refused_lane_is_refused_with_its_reason(self):
        lane = lane_for("worker", CODEX_LINUX)
        if lane not in PROFILE.refused_lanes:
            self.skipTest("profile has no refusal for the Linux worker lane")
        reason = PROFILE.refused_lanes[lane]
        self.refused(re.escape(f"lane {lane} is refused: {reason}"),
                     self.worker_on(CODEX_LINUX, "linux"))

    def test_a_node_name_too_long_for_its_lane_names_the_node(self):
        value = copy.deepcopy(self.value)
        name = "n" * 60
        value["nodes"][name] = value["nodes"].pop("local")
        self.refused(f"node name '{name}' is too long for agent (claude|codex)", value)
        fits = "n" * (63 - len("-claude"))
        value = copy.deepcopy(self.value)
        del value["nodes"]["local"]["agents"]["codex"]
        value["nodes"][fits] = value["nodes"].pop("local")
        self.assertIn(f"{fits}-claude", parse_inventory(value, source="test").lanes())


class ExecutorListTests(unittest.TestCase):
    """Several executors of one agent on one node."""

    def setUp(self):
        self.value = example("two-servers")
        # A read-only profile can scale to several executors on the same lane.
        profile = NodeProfile("heavy-linux", "worker", "linux", False, False, "build jobs")
        profiles = patch.dict(PROFILES, {profile.name: profile})
        profiles.start()
        self.addCleanup(profiles.stop)
        worker = self.value["nodes"]["builder"]["agents"].pop("codex")
        worker.update(capacity=1, exclusive_write=False)
        worker["routes"]["primary"]["endpoint"] = "builder-worker"
        second = copy.deepcopy(worker)
        second.update(node_id="nd-" + "0" * 30 + "6a", instance_id="in-" + "0" * 30 + "6a",
                      capacity=2)
        second["routes"]["primary"]["endpoint"] = "builder-worker-2"
        self.workers = [second, worker]  # deliberately not in node_id order
        self.value["nodes"]["builder"]["agents"]["worker"] = self.workers

    def test_a_list_is_one_lane_with_summed_capacity(self):
        inventory = parse_inventory(self.value, source="list")
        members = inventory.lanes()["builder-heavy"]
        self.assertEqual(len(members), 2)
        self.assertEqual({node.profile for node in members}, {"heavy-linux"})
        self.assertEqual(sum(node.capacity for node in members), 3)

    def test_migration_orders_by_node_id_and_round_trips(self):
        inventory = parse_inventory(self.value, source="list")
        document = to_agents_document(inventory)
        listed = document["nodes"]["builder"]["agents"]["worker"]
        self.assertEqual([entry["node_id"] for entry in listed],
                         sorted(entry["node_id"] for entry in self.workers))
        again = parse_inventory(document, source="migrated")
        self.assertEqual(again.generation_id, inventory.generation_id)
        self.assertEqual(again.content_sha256, inventory.content_sha256)

    def test_a_single_executor_migrates_to_the_object_form(self):
        self.value["nodes"]["builder"]["agents"]["worker"] = [self.workers[1]]
        document = to_agents_document(parse_inventory(self.value, source="one"))
        self.assertIsInstance(document["nodes"]["builder"]["agents"]["worker"], dict)
        self.assertEqual(to_agents_document(parse_inventory(document, source="obj")), document)

    def test_two_writers_in_one_list_are_refused_at_schema_two(self):
        for entry in self.workers:
            entry["exclusive_write"] = True
        with self.assertRaisesRegex(AiLinkError, r"agents.worker: 2 executors claim exclusive_write"):
            parse_inventory(self.value, source="two-writers")

    def test_an_empty_list_is_refused(self):
        self.value["nodes"]["builder"]["agents"]["worker"] = []
        with self.assertRaisesRegex(AiLinkError, "non-empty list"):
            parse_inventory(self.value, source="empty")


if __name__ == "__main__":
    unittest.main()
