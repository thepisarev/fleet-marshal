import contextlib
import datetime as dt
import io
import json
import subprocess
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fleet_marshal import node_execution_profiles as profiles
from fleet_marshal.errors import AiLinkError, ConflictError, ForbiddenError, UsageError
from fleet_marshal.util import hash_object

from .harness import CODEX_RESULT_PURPOSES, TempCase, terminal_reply


class NodeExecutionProfileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "etc/ai-link").mkdir(parents=True)
        self.marker = self.root / "etc/ai-link/deployment.json"
        self.marker.write_text("{}")
        self.marker.chmod(0o640)
        uid = os.getuid()
        for p in (patch.object(profiles, "ROOT", self.root), patch.object(profiles, "OWNER", uid),
                  patch.object(profiles, "_audit"), patch.object(profiles.os, "geteuid", return_value=0)):
            p.start()
            self.addCleanup(p.stop)
        self.task = "task-11111111-1111-4111-a111-111111111111"

    def test_pair_defaults_and_old_codex_capability(self):
        self.assertEqual(profiles.check_endpoint_profile("work", "codex", {}, mode="review"), {})
        with self.assertRaisesRegex(AiLinkError, "only for the Codex"):
            profiles.check_endpoint_profile("work", "claude", {}, mode="review")

    def test_memory_floor_requires_a_trusted_pair_declaration(self):
        path = self.root / "etc/ai-link/node-execution-capabilities/work.codex.resources.json"
        path.parent.mkdir()
        floor = profiles.declared_mem_available_floor
        self.assertIsNone(floor("work", "codex"))
        path.write_text('{"min_mem_available_mib": 256}')
        path.chmod(0o644)
        self.assertEqual(floor("work", "codex"), 256)
        self.assertIsNone(floor("work", "claude"))
        self.assertIsNone(floor("other", "codex"))
        path.chmod(0o664)
        self.assertIsNone(floor("work", "codex"))
        path.chmod(0o644)
        with patch.object(profiles, "OWNER", os.getuid() + 1):
            self.assertIsNone(floor("work", "codex"))
        path.parent.chmod(0o777)
        self.assertIsNone(floor("work", "codex"))
        path.parent.chmod(0o755)
        for content in ('{}', '{"min_mem_available_mib": 255}', '{"min_mem_available_mib": true}',
                        '{"min_mem_available_mib": 256.0}', '{"min_mem_available_mib": "256"}',
                        '{"min_mem_available_mib": 256, "min_mem_available_mib": 384}', '{'):
            with self.subTest(content=content):
                path.write_text(content)
                self.assertIsNone(floor("work", "codex"))
        target = path.with_suffix(".saved")
        path.rename(target)
        target.write_text('{"min_mem_available_mib": 256}')
        path.symlink_to(target.name)
        self.assertIsNone(floor("work", "codex"))

    def test_signed_settings_must_fit_independent_root_owned_node_declaration(self):
        folder = self.root / "etc/ai-link/node-execution-capabilities"
        folder.mkdir()
        path = folder / "work.claude.json"
        settings = profiles.strict_settings("claude")
        path.write_text(json.dumps([settings]))
        path.chmod(0o644)
        binding = profiles.resolve_profile("work", "claude")
        with self.assertRaisesRegex(AiLinkError, "cannot enforce"):
            profiles.check_endpoint_profile("work", "claude", binding, mode="review")
        # The center signs settings granting full network. Only provider API
        # access exists in the local declaration.
        broader = profiles._settings("claude", {**settings, "cli_network": "full"})
        with self.assertRaisesRegex(AiLinkError, "exceeds the node capability declaration"):
            profiles.check_endpoint_profile("work", "claude", {
                **binding, "node_execution_profile_sha256": profiles.hash_object(broader)
            }, mode="review")
        path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            profiles.check_endpoint_profile("work", "claude", binding, mode="review")

    def test_claude_model_allowlist_and_legacy_declaration(self):
        from fleet_marshal.node_contract import CLAUDE_MODEL, CLAUDE_MODELS

        folder = self.root / "etc/ai-link/node-execution-capabilities"
        folder.mkdir()
        path = folder / "work.claude.json"
        settings = profiles.strict_settings("claude")
        binding = profiles.resolve_profile("work", "claude")
        path.write_text(json.dumps([settings]))
        path.chmod(0o644)
        with patch.object(profiles.subprocess, "run"):
            for model in CLAUDE_MODELS.values():
                verified = profiles.check_endpoint_profile("work", "claude", {**binding, "model": model},
                                                           mode="review")
                self.assertEqual(verified["model"], model)
            extra = "claude-opus-6-0"
            with self.assertRaisesRegex(AiLinkError, f"{extra} is not allowed"):
                profiles.check_endpoint_profile("work", "claude", {**binding, "model": extra}, mode="review")
            path.write_text(json.dumps({"profiles": [settings], "models": [extra]}))
            self.assertEqual(profiles.check_endpoint_profile("work", "claude", binding,
                                                            mode="health")["model"], extra)
            with self.assertRaisesRegex(AiLinkError, f"{CLAUDE_MODEL} is not allowed"):
                profiles.check_endpoint_profile("work", "claude", binding, mode="review")
            verified = profiles.check_endpoint_profile("work", "claude", {**binding, "model": extra},
                                                       mode="implement")
            self.assertEqual(verified["model"], extra)

    def test_linux_endpoint_returns_empty_binding_for_legacy_codex(self):
        repo_ops = Path(__file__).resolve().parents[2]
        endpoint = (repo_ops / "codex-worker/ai-link-codex-task").read_text()
        helper = endpoint.split("checked_node_profile() {", 1)[1].split("\n}", 1)[0]
        script = ('ai_link_package_root="$1"; endpoint_host=work; export AI_LINK_PACKAGE_NAME=fleet_marshal\n'
                  'checked_node_profile() {' + helper + '\n}\nchecked_node_profile "$2" review "$3"')
        def run(claims):
            return subprocess.run(["bash", "-c", script, "endpoint", str(repo_ops / "marshal"),
                                   json.dumps(claims), self.task], capture_output=True, text=True)

        result = run({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {})
        result = run({"node_execution_profile": "bad/name", "node_execution_profile_sha256": "f" * 64})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid node execution profile name", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_packet_grant_rejects_replacement_with_same_task_id(self):
        settings = {"credentials": "visible", "outer": "bwrap-relaxed", "read_only_binds": ["/opt/sdk"]}
        args = ("work", "claude", "sdk", settings, "per-task")
        with patch.object(profiles, "_audit") as audit:
            profiles.set_profile(*args, reason="register SDK")
            with self.assertRaisesRegex(ForbiddenError, "disabled"):
                profiles.submission_binding("work", "claude", "sdk", "implement")
            profiles.enable_profiles("migration complete")
            binding = profiles.submission_binding("work", "claude", "sdk", "implement")
            packet = dict(task_id=self.task, target_host="work", target_agent="claude",
                          prompt="update documentation", **binding)
            digest = profiles.hash_object(packet)
            with self.assertRaisesRegex(ForbiddenError, digest):
                profiles.queue_grant(packet, digest)
            profiles.set_profile(*args, packet_sha=digest, reason="checked documentation change")
            self.assertTrue(profiles.queue_grant(packet, digest))
            replacement = {**packet, "prompt": "different instructions"}
            with self.assertRaises(ForbiddenError):
                profiles.queue_grant(replacement, profiles.hash_object(replacement))
            self.assertEqual(audit.call_count, 3)
        journal = profiles._journal("work", "claude")
        self.assertTrue(journal[-1]["actor"])
        self.assertEqual(journal[-1]["reason"], "checked documentation change")
        self.assertEqual(journal[-1]["packet_sha256"], digest)
        path = self.root / profiles._path("work", "claude").relative_to("/")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        grant, = path.parent.glob("grant-*")
        self.assertEqual(grant.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(digest, (path.parent / "work.claude.definitions.json").read_text())
        profiles.set_profile("work", "claude", "sdk", {"inner": "off"}, "standing", reason="revised")
        with self.assertRaisesRegex(ForbiddenError, "changed"):
            profiles.queue_grant(packet, digest)
        self.marker.unlink()
        with self.assertRaisesRegex(ForbiddenError, "only on the center"):
            profiles.set_profile(*args, reason="from worker")

    def test_disable_between_preparation_and_queue(self):
        from types import SimpleNamespace
        profiles.enable_profiles("accepted release")
        packet = dict(target_host="work", target_agent="claude",
                      **profiles.submission_binding("work", "claude", None, "implement"))
        state = SimpleNamespace(packet=packet, packet_sha256="a" * 64, target_preflight={"ok": True})
        self.assertIsNone(profiles.admission_grant("task_queued", state))
        profiles.set_profiles_enabled(False, "pause new admissions")
        with self.assertRaisesRegex(ForbiddenError, "disabled"):
            profiles.admission_grant("task_queued", state)
        self.assertIsNone(profiles.admission_grant("task_queued", SimpleNamespace(packet={})))
        profiles.enable_profiles("resume new admissions")
        self.assertIsNone(profiles.admission_grant("task_queued", state))

    def test_first_center_edit_migrates_old_private_grants_without_authorizing_them(self):
        directory = self.root / profiles.DIRECTORY.relative_to("/")
        directory.mkdir()
        journal = directory / "work.claude.json"
        journal.write_text(json.dumps([{"name": "old", "approved_tasks": [self.task]}]))
        journal.chmod(0o644)
        profiles.set_profile("work", "claude", "new", {}, "per-task", reason="migrate")
        self.assertEqual(journal.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("approved_tasks", journal.read_text())
        self.assertEqual(list(directory.glob("grant-*")), [])

    def test_invalid_settings_and_immutable_defaults(self):
        for settings in ({"outer": "sometimes"}, {"read_only_binds": ["/tmp"]},
                         {"inner_domains": ["example.com"]}, {"cli_network": ["bad host"]},
                         {"limits": {"tasks": 65}}, {"tools_allow": "Bash"},
                         {"unknown_setting": True}, {"tools_allow": ["WebFetch"]}):
            with self.subTest(settings=settings), self.assertRaises(AiLinkError):
                profiles.set_profile("work", "claude", "example", settings, "standing", reason="test")
        with self.assertRaisesRegex(AiLinkError, "immutable"):
            profiles.set_profile("work", "claude", "strict", {}, "standing", reason="test")
        with self.assertRaisesRegex(AiLinkError, "Antigravity write"):
            profiles.resolve_profile("work", "antigravity", mode="implement")

    def test_cli_list_show_and_nonroot_set(self):
        for command in (["list", "work"], ["show", "work", "codex-legacy"]):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(profiles.main(command), 0)
            self.assertIn("codex-legacy", output.getvalue())
        with patch.object(profiles.os, "geteuid", return_value=1000), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(profiles.main(["set", "work", "weak", "--approval", "standing", "--reason", "test"]), 77)
            with self.assertRaises(ForbiddenError):
                profiles.set_profile("work", "codex", "weak", {"inner": "off"}, "standing", reason="test")

    def test_untrusted_config_is_refused(self):
        profiles.set_profile("work", "claude", "custom", {}, "per-task", reason="test")
        path = self.root / "etc/ai-link/node-execution-profiles/work.claude.definitions.json"
        path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            profiles.resolve_profile("work", "claude", "custom")
        path.unlink()
        path.symlink_to(self.root / "fake")
        with self.assertRaises(OSError):
            profiles.resolve_profile("work", "claude", "custom")



class ProfileAdmissionTests(TempCase):
    def claude_topology(self, hosts):
        from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, NODE_MODES, NodeAgentTransport
        from fleet_marshal.inventory import new_node_id, new_instance_id, parse_inventory, render
        from fleet_marshal.lanes import lane_for
        from fleet_marshal.topology import build_topology, legacy_projection

        doc = json.loads(render(legacy_projection()))
        routes = {}
        for host, state in hosts.items():
            lane = lane_for("claude", host)
            endpoint = f"{lane}-ssh"
            routes[endpoint] = NodeAgentTransport(
                endpoint, "claude", "ssh", host, "/test/gate",
                profiles=("claude-linux",), protocol="claude-linux-v1", supported_modes=NODE_MODES,
            )
            doc["nodes"][new_node_id()] = dict(
                profile="claude-linux", host=host, lane=lane, capacity=1, state=state,
                authority_epoch=1, instance_id=new_instance_id(), exclusive_write=True,
                routes={"primary": dict(transport="ssh", endpoint=endpoint, preference=1)},
                default_route="primary", fingerprints=[], description="test",
            )
        self.enterContext(patch.dict(INSTALLED_TRANSPORTS, routes))
        inventory = parse_inventory(doc, source="test")
        return build_topology(inventory, transport_records=dict(INSTALLED_TRANSPORTS))

    def test_manual_standing_policy_snapshot_and_live_revocation(self):
        from fleet_marshal import agent_node_grants
        from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR
        from fleet_marshal.delegation import DOMESTIC_EFFECT_ROUTES, claude_effect_route
        from fleet_marshal.lanes import lane_for
        from fleet_marshal.state import project
        from .harness import BASE_SHA
        from .test_inherited_delegation import _fixture_source_attestation, load_controld

        host = "workstation"
        lane = lane_for("claude", host)
        other = CODEX_LINUX
        inactive = "retired"
        topology = self.claude_topology({host: "active", other: "active", inactive: "disabled"})
        controld = load_controld()
        deployment = controld.ControlDeployment(
            coordinator_host=COORDINATOR, mac_host=CODEX_MAC,
            node_agent_keys={lane_for("claude", item) for item in (host, other, inactive)},
        )
        store = controld.ControlStore(self.root / "standing-nodes.sqlite3", topology=topology,
                                      registry=self.engine().registry, deployment=deployment)
        self.addCleanup(store.close)
        self.enterContext(patch.object(profiles, "require_enabled"))
        policy = {}
        self.enterContext(patch.object(agent_node_grants, "load_policy", return_value=policy))

        def set_policy(node, *, allow=True, write=False):
            node_id = topology.lane_nodes(lane_for("claude", node))[0].node_id
            policy[node] = dict(agent="claude", node_id=node_id, allow=allow, write=write, reason="test")

        def reserve(request_id, *, target=host, agent="claude", mode="review", parent=None,
                    scope=("ops/marshal",)):
            intent = dict(mode=mode, target_agent=agent, target_host=target,
                          prompt="Review the bounded source change.", dedupe_key=request_id)
            if scope is not None:
                intent["scope"] = list(scope)
            claims = None
            if parent is None:
                intent.update(standing_root=True, repo="demo", base_sha=BASE_SHA)
            else:
                claims = {"task_id": parent.task_id, "purpose": "managed-provider"}
            return store.agent_submit_prepared(
                {"intent": intent, "request_id": request_id}, peer_uid=0, claims=claims, key=b"x" * 32,
                source_principal=deployment.standing_principal,
            )

        def complete(claimed):
            packet = claimed["packet_draft"]
            return store.agent_admission_complete(
                task_id=packet["task_id"], claim_nonce=claimed["claim_nonce"],
                attestation=_fixture_source_attestation({
                    **packet, "repo_path": store.agent_registry.host("demo", COORDINATOR)["path"],
                }),
            )

        def submit(request_id, **kwargs):
            response = reserve(request_id, **kwargs)
            if response.get("admission_pending"):
                response = complete(store.agent_admission_claim(source_host=COORDINATOR))
            return store.agent_state(response["task"]["task_id"], required=True)

        with self.assertRaisesRegex(ForbiddenError, f"marshal node allow-agents {host}"):
            submit("ungranted-root")
        previous = submit("coordinator-before", target=COORDINATOR)
        previous_grant = previous.packet["delegation_authority"]
        self.assertEqual(previous_grant["allowed_effect_routes"], sorted(DOMESTIC_EFFECT_ROUTES))
        set_policy(host)
        set_policy(inactive)
        with self.assertRaisesRegex(ForbiddenError, f"marshal node allow-agents {other}"):
            submit("other", target=other)
        with self.assertRaisesRegex(ForbiddenError, f"{inactive} must be active"):
            submit("disabled", target=inactive)
        root = submit("coordinator-with-read", target=COORDINATOR)
        read_grant = root.packet["delegation_authority"]
        self.assertEqual(read_grant["allowed_effect_routes"],
                         sorted([*DOMESTIC_EFFECT_ROUTES, claude_effect_route(host, "review")]))
        self.assertEqual(set(read_grant["allowed_lanes"]) - set(previous_grant["allowed_lanes"]), {lane})
        self.assertEqual(set(read_grant["allowed_target_hosts"]) - set(previous_grant["allowed_target_hosts"]), {host})
        for field in set(previous_grant) - {
            "allowed_effect_routes", "allowed_lanes", "allowed_target_hosts", "root_task_id",
        }:
            self.assertEqual(read_grant[field], previous_grant[field], field)
        with patch.object(store, "agent_source_attestor", None):
            direct_read = submit("direct-read")
        task = submit("child-read", parent=root)
        for read in (direct_read, task):
            self.assertEqual(read.lane, lane)
            self.assertEqual(read.packet["execution_profile"], "investigate-readonly")
            self.assertEqual(read.packet["node_execution_profile"], "strict")
            self.assertTrue(read.run_authorization)
        with self.assertRaisesRegex(ForbiddenError, "Start a new standing root"):
            submit("old-family-read", parent=previous)
        with self.assertRaisesRegex(ForbiddenError, f"marshal node allow-agents {host} --write"):
            submit("read-only-write", mode="implement")

        set_policy(host, write=True)
        writing = submit("direct-write", mode="implement")
        self.assertEqual(writing.lane, lane)
        self.assertIn(claude_effect_route(host, "implement"),
                      writing.packet["delegation_authority"]["allowed_effect_routes"])
        write_root = submit("coordinator-with-write", target=COORDINATOR)
        self.assertEqual(submit("child-write", mode="implement", parent=write_root).lane, lane)
        for parent in (None, write_root):
            for scope, message in ((None, "explicit --scope"), ((), "explicit --scope"), ((".",), "scope")):
                with self.subTest(child=parent is not None, scope=scope), self.assertRaisesRegex(AiLinkError, message):
                    submit("unscoped-write", mode="implement", parent=parent, scope=scope)

        full = {"name": "full", "approval": "standing", "settings": profiles._settings("claude", {
            "command_network": "full", "cli_network": "full", "permission_mode": "bypassPermissions"})}
        with patch.object(profiles, "_definitions", return_value={"full": full}):
            policy[host]["profile"] = "full"
            open_task = submit("direct-full", mode="implement")
            self.assertEqual(open_task.packet["node_execution_profile"], "full")
            self.assertEqual(open_task.packet["node_execution_profile_sha256"], hash_object(full["settings"]))
            with patch.object(store, "agent_source_attestor", None):
                pending = reserve("profile-changed", mode="implement")
                claimed = store.agent_admission_claim(source_host=COORDINATOR)
                del policy[host]["profile"]  # the owner returns the node to strict before admission
                refused = complete(claimed)
                self.assertEqual(refused["task"]["status"], "refused")
                self.assertIn("now runs agent tasks under profile strict", refused["refusal"])
                self.assertIsNone(store.agent_state(pending["task"]["task_id"]))

        with patch.object(store, "agent_source_attestor", None):
            for request_id, mode, parent in (
                ("pending-root", "review", None),
                ("pending-child", "review", root),
                ("pending-write", "implement", write_root),
            ):
                with self.subTest(request=request_id):
                    set_policy(host, write=True)
                    pending = reserve(request_id, mode=mode, parent=parent)
                    self.assertTrue(pending["admission_pending"])
                    task_id = pending["task"]["task_id"]
                    claimed = store.agent_admission_claim(source_host=COORDINATOR)
                    self.assertEqual(claimed["packet_draft"]["task_id"], task_id)
                    # Downgrading to read-only must also revoke a pending write.
                    set_policy(host, allow=mode == "implement")
                    refused = complete(claimed)
                    self.assertEqual(refused["task"]["status"], "refused")
                    self.assertIn(f"marshal node allow-agents {host}", refused["refusal"])
                    self.assertIsNone(store.agent_state(task_id))
                    set_policy(host, write=True)
                    self.assertEqual(complete(claimed), refused)
                    self.assertEqual(reserve(request_id, mode=mode, parent=parent), refused)

            task_id = reserve("legacy-pending-write", mode="implement")["task"]["task_id"]
            raw, = store.connection.execute(
                "SELECT packet_draft FROM agent_admissions WHERE task_id=?", (task_id,),
            ).fetchone()
            draft = json.loads(raw)
            draft["scope"] = draft["delegation_authority"]["scope"] = []
            store.connection.execute(
                "UPDATE agent_admissions SET packet_draft=? WHERE task_id=?", (json.dumps(draft), task_id),
            )
            refused = complete(store.agent_admission_claim(source_host=COORDINATOR))
            self.assertEqual(refused["task"]["status"], "refused")
            self.assertIn("explicit --scope", refused["refusal"])
            self.assertIsNone(store.agent_state(task_id))
        self.assertEqual(submit("codex", target=CODEX_MAC, agent="codex").lane, lane_for("codex", CODEX_MAC))
        grok_lane = lane_for("grok", COORDINATOR)
        if grok_lane in topology.lanes:
            self.assertEqual(submit("grok", target=COORDINATOR, agent="grok").lane, grok_lane)
        else:
            with self.assertRaisesRegex(UsageError, f"unknown lane: {grok_lane}"):
                submit("grok", target=COORDINATOR, agent="grok")
        with self.assertRaisesRegex(AiLinkError, "target_agent"):
            submit("heavy", target=host, agent="worker")

        set_policy(host, allow=False)
        for parent in (None, root):
            with self.assertRaisesRegex(ForbiddenError, f"marshal node allow-agents {host}"):
                submit("new-after-deny", parent=parent)
        self.assertEqual(submit("child-read", parent=root).task_id, task.task_id)
        set_policy(host)
        removed = self.claude_topology({other: "active"})
        with patch.object(topology, "live", return_value=removed):
            with self.assertRaisesRegex(ForbiddenError, f"{host} must be active"):
                submit("new-after-removal", parent=root)
        policy[host].update(allow=True, node_id="nd-" + "0" * 32)
        with self.assertRaisesRegex(ForbiddenError, f"marshal node allow-agents {host}"):
            submit("old-node-id")
        replay = project(store.records(0))
        for state in (previous, root, task, writing):
            self.assertEqual(replay[state.task_id].packet_sha256, state.packet_sha256)
            self.assertEqual(replay[state.task_id].packet, state.packet)

    def test_claude_dedupe_refuses_different_target_in_local_and_authority_backends(self):
        from fleet_marshal.core_profile import CODEX_LINUX, COORDINATOR
        from .test_control_plane import load_controld

        topology = self.claude_topology({CODEX_LINUX: "active", "workstation": "active"})
        engine = self.engine(topology=topology)
        authority = load_controld().ControlStore(self.root / "dedupe.sqlite3", topology=topology)
        self.addCleanup(authority.close)
        with patch.object(profiles, "require_enabled"):
            for label, control in (("local", engine.control), ("authority", authority)):
                with self.subTest(backend=label), patch.object(engine, "control", control):
                    args = dict(mode="review", target_agent="claude", source_host=COORDINATOR,
                                model="claude-sonnet-5-5", dedupe_key=f"same-{label}")
                    first = self.submit(engine, target_host=CODEX_LINUX, **args)
                    reuse = self.submit(engine, target_host=CODEX_LINUX, **args)
                    self.assertFalse(reuse.created)
                    self.assertEqual(reuse.task.task_id, first.task.task_id)
                    with self.assertRaises(ConflictError):
                        self.submit(engine, target_host="workstation", **args)

    def test_managed_claude_admission_requires_enrolled_active_lane_and_binds_exact_model(self):
        from fleet_marshal.core_profile import CODEX_LINUX, COORDINATOR
        from fleet_marshal.delegation import COORDINATOR_CLAUDE, root_grant
        from fleet_marshal.investigator import profile_for
        from fleet_marshal.lanes import lane_for
        from fleet_marshal.remote_capability import expected_remote_request, validate_mint_request
        from fleet_marshal.state import project
        from fleet_marshal.util import hash_object
        from .test_inherited_delegation import InheritedAuthorityTests, load_controld
        from .test_spark_apply import mint_request

        read_only_host = "workstation"
        read_only_lane = lane_for("claude", read_only_host)
        topology = self.claude_topology({CODEX_LINUX: "active", read_only_host: "active"})
        engine = self.engine(topology=topology)
        controld = load_controld()
        key = b"x" * 32
        lane = lane_for("claude", CODEX_LINUX)

        def make_root(request_id, *, named=False, frozen=False):
            def issue_grant(**kwargs):
                grant = root_grant(**kwargs)
                grant["allowed_execution_profiles"] = ["investigate-readonly", "packet-review"]
                if named:
                    grant["allowed_target_hosts"] = sorted(
                        set(grant["allowed_target_hosts"]) | {read_only_host, CODEX_LINUX}
                    )
                    grant["allowed_lanes"] = sorted([*grant["allowed_lanes"], lane, read_only_lane])
                    grant["allowed_effect_routes"] = sorted([
                        *grant["allowed_effect_routes"],
                        f"repo_read_only:claude@{CODEX_LINUX}:{lane}",
                        f"repo_write_scoped:claude@{CODEX_LINUX}:{lane}",
                        f"repo_read_only:claude@{read_only_host}:{read_only_lane}",
                    ])
                if frozen:
                    for field in ("allowed_target_hosts", "allowed_lanes", "allowed_effect_routes"):
                        del grant[field]
                return grant

            with patch("fleet_marshal.engine.root_grant", side_effect=issue_grant):
                return InheritedAuthorityTests.make_root(
                    self, engine, memory_policy="clean", inherited_authorize_request_id=request_id,
                )

        root = make_root("named-authority", named=True)
        domestic = make_root("domestic-authority")
        legacy_grant = make_root("frozen-authority", frozen=True)
        store = controld.ControlStore(
            self.root / "family.sqlite3", registry=engine.registry, topology=topology,
            deployment=controld.ControlDeployment(
                coordinator_host=COORDINATOR, node_agent_keys={lane, read_only_lane},
            ),
        )
        self.addCleanup(store.close)
        for record in engine.ledger.read_verified():
            store.append(event=record["event"], task_id=record["task_id"], payload=record["payload"],
                         idempotency_key=record["idempotency_key"], peer_uid=0, role="unrestricted")

        def submit(request_id, *, parent=root, **overrides):
            intent = {
                "mode": "ask", "target_agent": "claude", "target_host": CODEX_LINUX,
                "prompt": "Check the bounded source change.", "scope": ["ops/marshal"],
                "model": "claude-sonnet-5-5", "dedupe_key": request_id, **overrides,
            }
            return store.agent_submit_prepared(
                {"intent": intent, "request_id": request_id},
                peer_uid=0, claims={"task_id": parent.task_id, "purpose": "managed-provider"},
                source_principal=f"claude@{COORDINATOR}", key=key,
            )

        with patch.object(profiles, "require_enabled"):
            for mode in ("ask", "implement"):
                with self.subTest(ungranted_mode=mode):
                    with self.assertRaisesRegex(ForbiddenError, "execution lane"):
                        submit(f"ungranted-{mode}", parent=domestic, mode=mode)
                    with self.assertRaisesRegex(ForbiddenError, "target this host"):
                        submit(f"frozen-{mode}", parent=legacy_grant, mode=mode)
            with self.assertRaisesRegex(ForbiddenError, "effect class"):
                submit("read-only-node-write", mode="implement", target_host=read_only_host)
            for mode in ("ask", "review", "implement"):
                with self.subTest(mode=mode):
                    reply = submit(mode, mode=mode)
                    state = store.agent_state(reply["task"]["task_id"], required=True)
                    self.assertEqual(state.lane, lane)
                    self.assertEqual(state.packet["mode"], mode)
                    self.assertTrue(state.run_authorization)
                    self.assertEqual(state.packet["model"], "claude-sonnet-5-5")
                    self.assertEqual(state.packet["fallback_lanes"], [])
                    self.assertEqual(profile_for(state.packet),
                                     "packet-review" if mode == "implement" else "investigate-readonly")
                    for field, value in profiles.resolve_profile(CODEX_LINUX, "claude").items():
                        self.assertEqual(state.packet[field], value)
                    request = mint_request(expected_remote_request(state, engine.registry, "preflight", topology))
                    claims = validate_mint_request(request, state, engine.registry, topology)
                    self.assertEqual(claims["model"], state.packet["model"])
                    self.assertEqual(submit(mode, mode=mode)["task"]["task_id"], state.task_id)
                    scope_sha = hash_object(state.packet["scope"])
                    branch = f"ai-link/{state.task_id[5:]}/attempt-1"
                    receipt = dict(
                        protocol_version=1, task_id=state.task_id, attempt=1,
                        packet_sha256=state.packet_sha256, base_sha=state.packet["base_sha"],
                        mode=mode, scope_sha256=scope_sha, repo_identity=state.packet["repo_identity"],
                        expected_repo_identity=state.packet["repo_identity"], ok=True, host=CODEX_LINUX,
                        endpoint_sha256="a" * 64, checked_at=engine._clock().isoformat(),
                        project=engine.remote_project(state), branch=branch, worktree=f"/tmp/{branch}",
                        features={"node_execution_profile": 1, "claude_model_selection": 1,
                                  "investigate_readonly": 1},
                        execution_profile=profile_for(state.packet), model=state.packet["model"],
                        facts={}, checks={}, **profiles.resolve_profile(CODEX_LINUX, "claude"),
                    )
                    if mode == "implement":
                        with self.assertRaisesRegex(AiLinkError, "Update the node"):
                            engine._validate_target_receipt(state, receipt, 1, scope_sha)
                        receipt["features"]["node_write_scope_enforcement"] = 1
                    engine._validate_target_receipt(state, receipt, 1, scope_sha)
            for field, value in (("model", "gpt-6.2-sol"), ("model", "family:sol"),
                                 ("execution_profile", "sol62-investigate-v1"), ("target_host", "unknown"),
                                 ("target_agent", "grok"), ("scope", ["README.md"]),
                                 ("node_execution_profile", "custom"), ("fallback_lanes", [read_only_lane])):
                with self.subTest(field=field, value=value), self.assertRaises(AiLinkError):
                    submit("invalid", **{field: value})
            with self.assertRaisesRegex(ForbiddenError, "different content"):
                submit("ask", target_host=read_only_host)
            with patch.object(store.deployment, "node_agent_keys", frozenset({lane})):
                with self.assertRaisesRegex(ForbiddenError, "enrolled"):
                    submit("missing-catalog-entry", target_host=read_only_host)
            inactive = self.claude_topology({CODEX_LINUX: "disabled"})
            with patch.object(topology, "live", return_value=inactive):
                with self.assertRaisesRegex(ForbiddenError, "active"):
                    submit("disabled")
            legacy = submit("legacy", target_host=COORDINATOR, model=None)
            self.assertEqual(legacy["task"]["lane"], COORDINATOR_CLAUDE)
        self.assertEqual(project(store.records(0))[state.task_id].packet, state.packet)

    def test_claude_finalizer_model_refusal_fails_and_retains_recovery_binding(self):
        self.check_claude_finalizer(["README.md"], ["README.md"], starts=2)

    def test_claude_finalizer_refuses_out_of_scope_paths_before_restart(self):
        self.check_claude_finalizer(
            ["README.md"], ["README.md", "README.md.bak"], starts=1, reason="authorized scope",
        )

    def test_claude_finalizer_requires_complete_paths_before_restart(self):
        self.check_claude_finalizer(
            ["README.md"], ["README.md"], starts=1, reason="complete changed-path evidence",
            paths_complete=False,
        )

    def test_accepted_legacy_claude_finalizer_refuses_empty_scope(self):
        self.check_claude_finalizer([], ["README.md"], starts=0, reason="explicit --scope")

    def test_lost_write_ack_resends_and_honors_terminal_node_scope_refusal(self):
        self.check_claude_finalizer(
            ["README.md"], ["README.md.bak"], starts=2, lost_ack=True,
            reason="Claude node refused finalization under the signed write scope",
        )

    def check_claude_finalizer(self, scope, changed_paths, *, starts, reason=None, paths_complete=True,
                              lost_ack=False):
        from fleet_marshal.adapters import CommandOutcome, FakeExecutor
        from fleet_marshal.core_profile import CODEX_LINUX, COORDINATOR
        from fleet_marshal.memory import MemoryResult
        from fleet_marshal.remote_capability import expected_remote_request, validate_mint_request
        from fleet_marshal.util import canonical_json, hash_object
        from .test_spark_apply import mint_request

        lane = f"{CODEX_LINUX}-claude"
        engine = self.engine(topology=self.claude_topology({CODEX_LINUX: "active"}))
        (self.root / "third-checkout").mkdir()
        model = "claude-sonnet-5-5"
        prepare = engine._prepare

        def prepare_legacy(**kwargs):
            kwargs["scope"] = []
            return prepare(**kwargs)

        legacy = patch.object(engine, "_prepare", side_effect=prepare_legacy) if not scope else contextlib.nullcontext()
        with patch.object(profiles, "require_enabled"):
            # Replay a packet issued before named Claude implementations required scope.
            with legacy:
                task = self.submit(engine, mode="implement", target_agent="claude", target_host=CODEX_LINUX,
                                   source_host=COORDINATOR, scope=scope or ["README.md"], model=model).task
            branch = f"{task.packet['branch']}/attempt-1"
            features = {"node_execution_profile": 1, "claude_model_selection": 1}
            receipt = dict(
                protocol_version=1, task_id=task.task_id, attempt=1, packet_sha256=task.packet_sha256,
                base_sha=task.packet["base_sha"], mode="implement", scope_sha256=hash_object(task.packet["scope"]),
                repo_identity=task.packet["repo_identity"], expected_repo_identity=task.packet["repo_identity"],
                ok=True, host=CODEX_LINUX, endpoint_sha256="a" * 64, checked_at=engine._clock().isoformat(),
                project=engine.remote_project(task), branch=branch, worktree=f"/tmp/{branch}",
                features=features, execution_profile="packet-review", model=model, facts={}, checks={},
                **profiles.resolve_profile(CODEX_LINUX, "claude"),
            )
            engine.target_preflight(task.task_id, FakeExecutor(responses={
                "codex-health": CommandOutcome(0, canonical_json({"features": features})),
                "codex-target-preflight": CommandOutcome(0, canonical_json(receipt)),
            }))
            engine.approve(task.task_id, task.packet_sha256)
            claimed = engine.claim(lane, task_id=task.task_id)
            acceptance = None
            running = True
            resent = False
            recovery = dict(
                work_preserved=True, worktree=receipt["worktree"], branch=task.packet["branch"],
                base=task.packet["base_sha"], head=task.packet["base_sha"], patch_sha256="d" * 64,
                recovery_patch_complete=True, final_sha256="e" * 64, changed_paths=changed_paths,
                changed_paths_complete=paths_complete, changed_path_count=len(changed_paths),
                generated_paths=[], finalizer_attempts=0,
            )
            refusal = f"Claude model {model} is not allowed by the node capability declaration"

            def accepted(current, payload_sha, plan_sha):
                binding = engine.execution_route(current).binding_fields()
                binding["node_authority_epoch"] = binding.pop("authority_epoch")
                return dict(
                    state="accepted", task_id=task.task_id, project=receipt["project"], attempt=1,
                    payload_sha256=payload_sha, mode="write", model=model,
                    plan_sha256=plan_sha, acceptance_token="c" * 64,
                    capability={**binding, "jti": "a" * 64, "token_sha256": "b" * 64,
                                "lease_id": current.lease["lease_id"], "lease_owner": current.lease["lease_owner"]},
                )

            def handler(command):
                nonlocal acceptance, resent
                if command.purpose == "codex-prepare":
                    return CommandOutcome(0, b'{"state":"created"}')
                if command.purpose == "codex-health":
                    return CommandOutcome(0, b'{"available":1}')
                if command.purpose == "codex-get":
                    return CommandOutcome(69)
                if command.purpose == "codex-status":
                    if lost_ack and not resent:
                        return CommandOutcome(255)
                    if lost_ack:
                        return CommandOutcome(0, canonical_json(dict(
                            state="write_scope_refused", acceptance=acceptance, work_preserved=True,
                        )))
                    return CommandOutcome(0, canonical_json(dict(
                        state="needs_finalize", running=running, acceptance=acceptance, recovery=recovery,
                    )))
                if command.purpose == "codex-start":
                    if acceptance is not None:
                        if lost_ack:
                            self.assertEqual(command.argv[7], acceptance["payload_sha256"])
                            resent = True
                            return CommandOutcome(0, canonical_json(dict(
                                state="write_scope_refused", acceptance=acceptance, work_preserved=True,
                            )))
                        return CommandOutcome(65, b"", refusal.encode())
                    current = engine.task(task.task_id)
                    acceptance = accepted(current, command.argv[7], current.session["acceptance_plan_sha256"])
                    if lost_ack:
                        return CommandOutcome(255)
                    return CommandOutcome(0, canonical_json(acceptance))
                raise AssertionError(command.purpose)

            executor = FakeExecutor(handler=handler)
            if not scope:
                engine._execution_tokens[task.task_id] = (claimed.lease["lease_id"], claimed.lease["lease_owner"])
                memory = MemoryResult("clean", "disabled", "none", "policy clean")
                engine._record_memory(claimed, memory)
                plan = engine.plan_for(claimed, memory)
                engine._start_execution(claimed, plan, executor)
                current = engine.task(task.task_id)
                adapter = engine._codex_adapter(current)
                engine._append(task.task_id, "session_started", dict(
                    adapter=adapter.name, session_id=task.task_id, workdir=receipt["project"],
                    plan_sha256=plan.sha256(), executor=executor.name,
                ), "test-legacy-session")
                current = engine.task(task.task_id)
                expected = expected_remote_request(current, engine.registry, "start", engine.topology)
                payload_sha = expected["payload_sha256"]
                plan_sha = adapter.acceptance_plan_sha256(
                    project=receipt["project"], task_id=task.task_id, attempt=1,
                    payload_sha256=payload_sha, mode="write", model=model,
                    execution_binding=expected["binding"],
                )
                acceptance = accepted(current, payload_sha, plan_sha)
                engine._record_provider_acceptance(current, adapter, payload_sha, canonical_json(acceptance))
            pending = engine.execute(task.task_id, executor)
            self.assertEqual(pending.status, "running" if lost_ack else "needs_finalize")
            finalizing = engine.task(task.task_id)
            self.assertEqual(bool(finalizing.prompt_accepted), not lost_ack)
            if lost_ack:
                later = engine._clock() + dt.timedelta(seconds=30)
                engine._clock = lambda: later
            running = False
            outcome = engine.execute(task.task_id, executor)
        self.assertEqual(outcome.status, "failed", outcome.detail)
        self.assertEqual(outcome.exit_code, 65)
        self.assertIn(reason or refusal, engine.load_result(task.task_id)["final"])
        terminal = engine.task(task.task_id)
        if lost_ack:
            self.assertIsNone(terminal.finalization)
        else:
            self.assertEqual(terminal.finalization["patch_sha256"], recovery["patch_sha256"])
            self.assertEqual(terminal.finalization["finalizer_attempts"], 0)
        self.assertEqual([cmd.purpose for cmd in executor.calls].count("codex-start"), starts)
        self.assertEqual(engine.resumable(lane), [])
        if not scope:
            with self.assertRaisesRegex(AiLinkError, "explicit --scope"):
                validate_mint_request(mint_request(expected), finalizing, engine.registry, engine.topology)

    def test_explicit_profile_requires_matching_target_receipt_before_queue(self):
        from fleet_marshal.core_profile import CODEX_LINUX, COORDINATOR
        from fleet_marshal.execution_routes import TransportRecord
        from fleet_marshal.lanes import lane_for
        from fleet_marshal.topology import ExecutorKind
        from fleet_marshal.util import hash_object

        center = self.root / "etc/ai-link"
        center.mkdir(parents=True)
        marker = center / "deployment.json"
        marker.write_text("{}")
        marker.chmod(0o640)
        for item in (patch.object(profiles, "ROOT", self.root), patch.object(profiles, "OWNER", os.getuid()),
                     patch.object(profiles, "_audit"), patch.object(profiles.os, "geteuid", return_value=0)):
            item.start()
            self.addCleanup(item.stop)
        engine = self.engine()
        lane = lane_for("codex", CODEX_LINUX)
        route = TransportRecord("test-ssh", "codex", "ssh", CODEX_LINUX,
                                "/test/gate", profiles=("codex-linux",))
        kind = ExecutorKind(frozenset(route.profiles), frozenset({route.endpoint}), (route,))
        original = engine.topology.kind
        with patch.object(engine.topology, "kind", side_effect=lambda name: kind if name == lane else original(name)):
            state = self.submit(engine, mode="review", target_agent="codex", target_host=CODEX_LINUX,
                                source_host=COORDINATOR, node_execution_profile="codex-legacy").task
            self.assertNotIn("node_execution_profile", state.packet)
            with self.assertRaisesRegex(ForbiddenError, "disabled"):
                self.submit(engine, mode="review", target_agent="codex", target_host=CODEX_LINUX,
                            source_host=COORDINATOR, node_execution_profile="strict")
            profiles.enable_profiles("staged rollback boundary")
            profiles.set_profile(CODEX_LINUX, "codex", "strict", {}, "per-task", reason="define profile")
            state = self.submit(engine, mode="review", target_agent="codex", target_host=CODEX_LINUX,
                                source_host=COORDINATOR, node_execution_profile="strict").task
            binding = profiles.resolve_profile(CODEX_LINUX, "codex", "strict")
            scope = hash_object(state.packet["scope"])
            branch = f"ai-link/{state.task_id[5:]}/attempt-1"
            receipt = dict(
                protocol_version=1, task_id=state.task_id, attempt=1, packet_sha256=state.packet_sha256,
                base_sha=state.packet["base_sha"], mode=state.mode, scope_sha256=scope,
                repo_identity=state.packet["repo_identity"], expected_repo_identity=state.packet["repo_identity"],
                ok=True, host=CODEX_LINUX, endpoint_sha256="a" * 64, checked_at=engine._clock().isoformat(),
                project=engine.remote_project(state), branch=branch, worktree="/tmp/" + branch,
            )
            with self.assertRaisesRegex(AiLinkError, "узел не поддерживает профили исполнения"):
                engine._validate_target_receipt(state, receipt, 1, scope)
            receipt.update(features={"node_execution_profile": 1}, **binding)
            accepted = engine._validate_target_receipt(state, receipt, 1, scope)
            self.assertEqual(accepted["node_execution_profile_sha256"], binding["node_execution_profile_sha256"])
            self._check_real_queue_admission(engine, state, receipt)
            receipt["node_execution_profile_sha256"] = "0" * 64
            with self.assertRaisesRegex(AiLinkError, "differs"):
                engine._validate_target_receipt(state, receipt, 1, scope)

            from fleet_marshal.adapters import CommandOutcome, FakeExecutor
            from fleet_marshal.adapters.codex_pro import CodexProAdapter
            try:
                from .test_kt_codex import LINUX_ENDPOINT
            except ImportError:  # private test module is not in the public export
                self.skipTest("old-node refusal needs the private Linux endpoint fixture")
            old_task = self.submit(engine, mode="review", target_agent="codex", target_host=CODEX_LINUX,
                                   source_host=COORDINATOR, node_execution_profile="strict").task
            old_node = FakeExecutor(responses={"codex-health": CommandOutcome(0, b'{"available":1}')})
            with patch.object(engine, "_codex_adapter", return_value=CodexProAdapter(LINUX_ENDPOINT)):
                engine.target_preflight(old_task.task_id, old_node)
            refused = engine.task(old_task.task_id)
            self.assertEqual(refused.status, "failed")
            self.assertIn("узел не поддерживает профили исполнения", refused.failure["reason"])
            self.assertEqual([call.purpose for call in old_node.calls], ["codex-health"])


    def test_scoped_claude_review_from_preparation_through_start(self):
        from fleet_marshal.adapters import CommandOutcome, FakeExecutor
        from fleet_marshal.adapters.codex_pro import NodeAgentAdapter
        from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR
        from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, NODE_MODES, NodeAgentTransport
        from fleet_marshal.inventory import new_node_id, new_instance_id, parse_inventory, render
        from fleet_marshal.node_contract import CLAUDE_MODEL
        from fleet_marshal.remote_capability import (
            execution_payload, expected_remote_request, mint, validate_mint_request, verify,
        )
        from .test_endpoints import signing_material
        from .test_spark_apply import mint_request
        from fleet_marshal.topology import build_topology, legacy_projection
        from fleet_marshal.util import hash_object, sha256

        endpoint = CODEX_LINUX + "-claude-ssh"
        route = NodeAgentTransport(endpoint, "claude", "ssh", CODEX_LINUX, "/test/gate",
                                   profiles=("claude-linux",), protocol="claude-linux-v1",
                                   supported_modes=NODE_MODES)
        doc = json.loads(render(legacy_projection()))
        lane = CODEX_LINUX + "-claude"
        doc["nodes"][new_node_id()] = dict(
            profile="claude-linux", host=CODEX_LINUX, lane=lane, capacity=1, state="active",
            authority_epoch=1, instance_id=new_instance_id(), exclusive_write=True,
            routes={"primary": dict(transport="ssh", endpoint=endpoint, preference=1)},
            default_route="primary", fingerprints=[], description="test")
        with (patch.dict(INSTALLED_TRANSPORTS, {endpoint: route}),
              patch.object(profiles, "require_enabled")):
            inventory = parse_inventory(doc, source="test")
            topology = build_topology(inventory, transport_records=INSTALLED_TRANSPORTS)
            engine = self.engine(topology=topology)
            (self.checkout / "README.md").write_text("read fixture")
            state = self.submit(engine, mode="review", target_agent="claude", target_host=CODEX_LINUX,
                                source_host=COORDINATOR, scope=["README.md"]).task
            self.assertEqual(state.packet["execution_profile"], "investigate-readonly")
            self.assertEqual(state.packet["model"], CLAUDE_MODEL)
            selected_model = "claude-sonnet-5-5"
            selected = self.submit(engine, mode="review", target_agent="claude", target_host=CODEX_LINUX,
                                   source_host=COORDINATOR, scope=["README.md"], model=selected_model).task
            old_probe = FakeExecutor(responses={
                "codex-health": CommandOutcome(0, b'{"features":{"node_execution_profile":1}}')})
            outcome = engine.target_preflight(selected.task_id, old_probe)
            refusal = engine.task(selected.task_id).target_preflight
            self.assertFalse(refusal["ok"], outcome)
            self.assertIn("node release too old", refusal["detail"])
            self.assertIn("remove the Claude pair and re-enroll it", refusal["detail"])
            self.assertEqual([call.purpose for call in old_probe.calls], ["codex-health"])
            self.assertEqual(selected.summary()["model"], selected_model)
            for agent, host, model, profile, detail in (
                ("codex", CODEX_MAC, selected_model, "packet-review", "Claude model selectors"),
                ("claude", CODEX_LINUX, None, "sol62-investigate-v1", "Codex model selectors"),
            ):
                with self.assertRaisesRegex(AiLinkError, detail):
                    self.submit(engine, mode="review", target_agent=agent, target_host=host,
                                scope=["README.md"], model=model, execution_profile=profile)
            key, allowed = signing_material(self.root / "signing", lane)
            for task, expected in ((state, None), (selected, selected_model)):
                request = mint_request(expected_remote_request(task, engine.registry, "preflight", topology))
                claims = validate_mint_request(request, task, engine.registry, topology)
                token = mint(claims, key)
                verified = verify(token, allowed, provider="claude", host=CODEX_LINUX,
                                  endpoint=endpoint, verb="preflight", operands=request["operands"],
                                  payload_sha256=request["payload_sha256"], project_operands=True)
                self.assertEqual(verified["packet_sha256"], task.packet_sha256)
                self.assertEqual(verified.get("model"), expected)
            packet = state.packet
            branch = f"ai-link/{state.task_id[5:]}/attempt-1"
            receipt = dict(protocol_version=1, task_id=state.task_id, attempt=1,
                           packet_sha256=state.packet_sha256, base_sha=packet["base_sha"],
                           mode="review", scope_sha256=hash_object(packet["scope"]),
                           repo_identity=packet["repo_identity"], expected_repo_identity=packet["repo_identity"],
                           ok=True, host=CODEX_LINUX, endpoint_sha256="a" * 64, checked_at=engine._clock().isoformat(),
                           project=engine.remote_project(state), branch=branch, worktree="/tmp/" + branch,
                           features={"node_execution_profile": 1, "investigate_readonly": 1},
                           login_profile="share-login", login_user="alice", login_uid=1010,
                           execution_profile="investigate-readonly", model=CLAUDE_MODEL, facts={}, checks={},
                           **profiles.resolve_profile(CODEX_LINUX, "claude"))
            selected_branch = f"ai-link/{selected.task_id[5:]}/attempt-1"
            selected_receipt = {**receipt, "task_id": selected.task_id, "packet_sha256": selected.packet_sha256,
                                "branch": selected_branch, "worktree": "/tmp/" + selected_branch,
                                "features": {**receipt["features"], "claude_model_selection": 1},
                                "model": selected_model}
            scope_digest = receipt["scope_sha256"]
            engine._validate_target_receipt(selected, selected_receipt, 1, scope_digest)
            with self.assertRaisesRegex(AiLinkError, "model differs"):
                engine._validate_target_receipt(selected, {**selected_receipt, "model": CLAUDE_MODEL}, 1,
                                                scope_digest)
            probe = FakeExecutor(responses={
                "codex-health": CommandOutcome(0, b'{"features":{"node_execution_profile":1}}'),
                "codex-target-preflight": CommandOutcome(0, json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode())})
            outcome = engine.target_preflight(state.task_id, probe)
            self.assertTrue((engine.task(state.task_id).target_preflight or {}).get("ok"), outcome)
            summary = engine.task(state.task_id).summary()
            for key in ("login_profile", "login_user", "login_uid"):
                self.assertEqual(summary[key], receipt[key])
                self.assertEqual(summary["target_preflight"]["binding_facts"][key], receipt[key])
            with self.assertRaisesRegex(AiLinkError, "shared Claude login"):
                engine._validate_target_receipt(state, {**receipt, "login_uid": 0}, 1, receipt["scope_sha256"])
            self.assertEqual(probe.calls[-1].argv[-1], "investigate-readonly")
            engine.approve(state.task_id, state.packet_sha256)
            state = engine.claim(lane, task_id=state.task_id)
            self.assertIsNotNone(state)
            adapter = NodeAgentAdapter.for_route(engine.execution_route(state), "review")
            payload = execution_payload(state, "claude", project_operands=True)
            self.assertIn(b"\ndeclared read scope: README.md\n", payload)
            cmd = adapter.start(engine.remote_project(state), state.task_id, payload, attempt=1,
                                payload_sha256=sha256(payload), write=False, base_sha=packet["base_sha"],
                                execution_profile="investigate-readonly")
            self.assertEqual(cmd.argv[1:4], ("claude", endpoint, "start"))
            self.assertEqual(cmd.argv[-1], "investigate-readonly")
            meta = dict(task_id=state.task_id, attempt=1, payload_sha256=sha256(payload),
                        acceptance_token="f" * 64, execution_profile="investigate-readonly", model=CLAUDE_MODEL)
            adapter.verify_endpoint_identity(meta, task_id=state.task_id, attempt=1,
                                             payload_sha256=sha256(payload), execution_profile="investigate-readonly")
            selected_meta = {**meta, "model": selected_model}
            context = dict(task_id=state.task_id, attempt=1, payload_sha256=sha256(payload),
                           execution_profile="investigate-readonly", model=selected_model)
            adapter.verify_endpoint_identity(selected_meta, **context)
            with self.assertRaisesRegex(AiLinkError, "different model"):
                adapter.verify_endpoint_identity(meta, **context)

    def test_claude_scope_wire_identity_survives_center_upgrade(self):
        from fleet_marshal.adapters import CommandOutcome, FakeExecutor
        from fleet_marshal.core_profile import CODEX_LINUX, COORDINATOR
        from fleet_marshal.node_contract import CLAUDE_MODEL
        from fleet_marshal.prompts import build_investigation_packet
        from fleet_marshal.remote_capability import expected_remote_request, validate_mint_request
        from fleet_marshal.util import canonical_json, hash_object, sha256
        from .test_spark_apply import mint_request

        lane = f"{CODEX_LINUX}-claude"
        topology = self.claude_topology({CODEX_LINUX: "active"})
        (self.root / "third-checkout").mkdir()
        for index, (mode, modern_node, historical, model) in enumerate((
            ("ask", False, None, CLAUDE_MODEL),
            ("review", False, None, CLAUDE_MODEL),
            ("implement", False, None, CLAUDE_MODEL),
            ("review", True, None, "claude-sonnet-5-5"),
            ("review", True, "text", CLAUDE_MODEL),  # old center accepted by a modern node
            ("review", False, "json", CLAUDE_MODEL),  # start from the model-selection release, bound before receiving a reply
        )):
            with (self.subTest(mode=mode, modern_node=modern_node, historical=historical),
                  patch.object(self, "state_dir", self.state_dir / str(index)),
                  patch.object(profiles, "require_enabled")):
                engine = self.engine(topology=topology)
                task = self.submit(engine, mode=mode, target_agent="claude", target_host=CODEX_LINUX,
                                   source_host=COORDINATOR, scope=["AGENTS.md", "README.md"], model=model).task
                profile = task.packet.get("execution_profile", "packet-review")
                branch = f"ai-link/{task.task_id[5:]}/attempt-1"
                features = {"node_execution_profile": 1, "investigate_readonly": 1}
                if modern_node:
                    features["claude_model_selection"] = 1
                receipt = dict(
                    protocol_version=1, task_id=task.task_id, attempt=1, packet_sha256=task.packet_sha256,
                    base_sha=task.packet["base_sha"], mode=mode, scope_sha256=hash_object(task.packet["scope"]),
                    repo_identity=task.packet["repo_identity"], expected_repo_identity=task.packet["repo_identity"],
                    ok=True, host=CODEX_LINUX, endpoint_sha256="a" * 64, checked_at=engine._clock().isoformat(),
                    project=engine.remote_project(task), branch=branch, worktree=f"/tmp/{branch}",
                    features=features, execution_profile=profile, model=model, facts={}, checks={},
                    **profiles.resolve_profile(CODEX_LINUX, "claude"),
                )
                if not modern_node and mode == "ask":
                    with self.assertRaisesRegex(AiLinkError, "cannot be represented"):
                        unrepresentable = self.submit(
                            engine, mode=mode, target_agent="claude", target_host=CODEX_LINUX,
                            source_host=COORDINATOR, scope=["a, b"],
                        ).task
                        packet = unrepresentable.packet
                        refused_branch = f"ai-link/{unrepresentable.task_id[5:]}/attempt-1"
                        refused = {**receipt, "task_id": unrepresentable.task_id,
                                   "packet_sha256": unrepresentable.packet_sha256,
                                   "scope_sha256": hash_object(packet["scope"]),
                                   "branch": refused_branch, "worktree": f"/tmp/{refused_branch}"}
                        engine._validate_target_receipt(unrepresentable, refused, 1, refused["scope_sha256"])
                engine.target_preflight(task.task_id, FakeExecutor(responses={
                    "codex-health": CommandOutcome(0, canonical_json({"features": features})),
                    "codex-target-preflight": CommandOutcome(0, canonical_json(receipt)),
                }))
                engine.approve(task.task_id, task.packet_sha256)
                self.assertIsNotNone(engine.claim(lane, task_id=task.task_id))
                acceptance = None
                payload_digest = None
                collecting = False
                starts = 0

                def handler(command):
                    nonlocal acceptance, payload_digest, starts
                    purpose = command.purpose
                    argv = command.argv
                    if purpose == "codex-health":
                        return CommandOutcome(0, canonical_json({"features": features}))
                    if purpose == "codex-prepare":
                        return CommandOutcome(0, b'{"state":"created"}')
                    current = engine.task(task.task_id)
                    if purpose == "codex-start":
                        starts += 1
                        if mode == "implement":
                            self.assertIn(b"\ndeclared scope: AGENTS.md, README.md\n", command.stdin)
                        else:
                            use_json = historical == "json" or (modern_node and not historical)
                            header = (b'declared read scope json: ["AGENTS.md", "README.md"]'
                                      if use_json else b"declared read scope: AGENTS.md, README.md")
                            self.assertIn(b"\n" + header + b"\n", command.stdin)
                        digest = sha256(command.stdin)
                        self.assertEqual(argv[7], digest)
                        if payload_digest:
                            self.assertEqual(digest, payload_digest)
                        payload_digest = digest
                        if historical == "json" and not collecting:
                            return CommandOutcome(69)
                        if historical is None or collecting:
                            request = expected_remote_request(current, engine.registry, "start", topology)
                            self.assertEqual(request["payload_sha256"], digest)
                            self.assertEqual(request["operands"], list(argv[4:]))
                            claims = validate_mint_request(mint_request(request), current, engine.registry, topology)
                            self.assertEqual(claims.get("model"), None if model == CLAUDE_MODEL else model)
                        binding = engine.execution_route(current).binding_fields()
                        binding["node_authority_epoch"] = binding.pop("authority_epoch")
                        acceptance = dict(
                            state="accepted", task_id=task.task_id, project=receipt["project"], attempt=1,
                            payload_sha256=digest, mode="write" if mode == "implement" else "read-only",
                            execution_profile=profile, model=model,
                            plan_sha256=current.session["acceptance_plan_sha256"], acceptance_token="c" * 64,
                            capability={**binding, "jti": "a" * 64, "token_sha256": "b" * 64,
                                        "lease_id": current.lease["lease_id"], "lease_owner": current.lease["lease_owner"]},
                        )
                        return CommandOutcome(0, canonical_json(acceptance))
                    self.assertIn(purpose, CODEX_RESULT_PURPOSES | {"codex-status"})
                    self.assertEqual(argv[7], payload_digest)
                    if purpose in CODEX_RESULT_PURPOSES:
                        if collecting or mode == "implement":
                            meta = {**acceptance, "state": "done", "exit_code": 0}
                            if mode == "implement":
                                meta.update(state="failed", exit_code=70)
                            return terminal_reply(command, meta=meta, final="fixture result")
                        return CommandOutcome(69)
                    if acceptance is None:
                        return CommandOutcome(69)
                    return CommandOutcome(0, canonical_json(dict(state="running", acceptance=acceptance)))

                executor = FakeExecutor(handler=handler)
                with contextlib.ExitStack() as stack:
                    if historical:
                        stack.enter_context(patch("fleet_marshal.engine.investigation_prompt", side_effect=lambda state:
                            build_investigation_packet(state.packet, state.packet_sha256, json_scope=historical == "json")))
                    outcome = engine.execute(task.task_id, executor)
                if mode == "implement":
                    self.assertEqual(starts, 1)
                    self.assertTrue(engine.task(task.task_id).prompt_accepted, outcome.detail)
                    continue
                self.assertEqual(outcome.status, "running", outcome.detail)
                collecting = True
                engine = self.engine(topology=topology)  # reconstruct the task from the journal
                replayed = engine.task(task.task_id)
                self.assertEqual(replayed.prompt_accepted, historical != "json")
                for verb in ("status", "manifest"):
                    request = expected_remote_request(replayed, engine.registry, verb, topology)
                    self.assertEqual(request["operands"][3], payload_digest)
                if historical == "json":
                    request = expected_remote_request(replayed, engine.registry, "start", topology)
                    self.assertEqual(request["payload_sha256"], payload_digest)
                    continue  # The signed resume identity was reconstructed before acceptance.
                outcome = engine.execute(task.task_id, executor)
                self.assertEqual(outcome.status, "completed", outcome.detail)
                self.assertEqual(starts, 1)

    def _check_real_queue_admission(self, engine, state, receipt):
        from .test_control_plane import load_controld
        from fleet_marshal.util import hash_object

        task_id = state.task_id
        digest = state.packet_sha256
        node = state.packet["target_host"]
        payload = dict(attempt=1, packet_sha256=digest, target_host=node, provider="codex",
                       ok=True, checked_at=receipt["checked_at"], receipt_sha256=hash_object(receipt),
                       receipt=receipt, binding_facts=engine._target_binding(receipt), detail="")
        with engine.ledger.transaction(True) as txn:
            txn.append("target_preflight_recorded", task_id, payload, "test:receipt")
        with self.assertRaisesRegex(ForbiddenError, digest):
            engine.approve(task_id, digest)
        store = load_controld().ControlStore(self.root / "authority.sqlite3", topology=engine.topology)
        self.addCleanup(store.close)
        for record in engine.ledger.read_verified():
            if record["task_id"] == task_id:
                store.append(event=record["event"], task_id=task_id, payload=record["payload"],
                             idempotency_key=record["idempotency_key"], peer_uid=0, role="unrestricted")
        queue = dict(event="task_queued", task_id=task_id, idempotency_key="test:queue", peer_uid=0,
                     role="unrestricted", payload=dict(lane=state.lane, attempt=1, reason="approved", priority=1))
        with self.assertRaisesRegex(ForbiddenError, digest):
            store.append(**queue)
        profiles.set_profile(node, "codex", "strict", {}, "per-task", digest, reason="approve reviewed packet")
        engine.approve(task_id, digest)
        def interrupt_write(_record):
            raise RuntimeError("interrupted after queue insertion")

        with self.assertRaisesRegex(RuntimeError, "interrupted after queue insertion"):
            store.append(**queue, post_insert=interrupt_write)
        self.assertFalse(store.append(**queue)["duplicate"])
        self.assertTrue(store.append(**queue)["duplicate"])
        self.assertEqual(store.connection.execute("SELECT COUNT(*) FROM used_profile_grants").fetchone()[0], 1)
