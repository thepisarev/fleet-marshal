import datetime as dt
import hashlib
import json
import os
import subprocess
from dataclasses import replace
from unittest import mock

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import LINUX_CODEX, MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS
from fleet_marshal.inventory import new_instance_id, new_node_id, parse_inventory, profile_for, render
from fleet_marshal.pro_retention import (
    check_transfers, discard_inventory, discarded_work_gone, expire_attempts, remove_discarded_files,
)
from fleet_marshal.remote_capability import expected_remote_request, token_claims, validate_mint_request
from fleet_marshal.state import pro_expiry_due, pro_result_delivered, VERIFIED_PRO_STDOUT, VERIFIED_PRO_STDOUT_SHA
from fleet_marshal.topology import build_topology, legacy_projection
from .harness import TempCase
from . import test_endpoints as endpoint_fixtures
from .test_endpoints import mint_request


class ProRetentionTests(TempCase):
    def test_salvage_replay_requires_durable_archive_before_destructive_claim(self):
        initial = self.engine()
        state = self.claimed(initial, mode="review", target_agent="codex", target_host=CODEX_MAC,
                             source_host=CODEX_MAC, memory_policy="clean")
        with initial.ledger.transaction(True) as txn:
            txn.append("task_failed", state.task_id, dict(
                reason="failed before start", stage="provider-start", exit_code=69,
                result_id=None, attempt=state.attempt), "test:failed")
        engine = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
        state = engine._ensure_terminal_cleanup_requested(state.task_id)
        refusal = (f"refusing to clean up preserved Codex work; owner salvage is required: "
                   f"ai-link salvage {state.task_id} or use the owner console").encode()
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, CommandOutcome(69, b"", refusal))
        requested = engine.salvage_terminal_cleanup(state.task_id, idempotency_prefix="owner-request")
        old_wrapper = FakeExecutor(responses={"codex-health": CommandOutcome(0, b"{}")})
        self.assertEqual(engine.reconcile_terminal_cleanup(state.task_id, old_wrapper).exit_code, 69)
        self.assertEqual([call.purpose for call in old_wrapper.calls], ["codex-health"])
        self.assertIs(engine.task(state.task_id).terminal_cleanup["salvage"], True)
        replay = engine.salvage_terminal_cleanup(state.task_id, idempotency_prefix="owner-request")
        self.assertEqual(requested.terminal_cleanup["request_seq"], replay.terminal_cleanup["request_seq"])
        request = mint_request(expected_remote_request(replay, engine.registry, "cleanup"))
        self.assertIs(validate_mint_request(request, replay, engine.registry)["salvage"], True)
        self.assertGreater(engine._verified_node_cleanup_command(replay).timeout, 3300)
        with self.assertRaises(AiLinkError):
            validate_mint_request({**request, "salvage": [{"archive_path": "/foreign"}]}, replay, engine.registry)
        archives = [dict(attempt=1, archive_path="/retention/attempt-1.tar", archive_sha256="a"*64, archive_size=234)]
        receipt = dict(state="archived", task_id=state.task_id, archives=archives)
        for field, value in (("archive_sha256", "bad"), ("archive_size", 0), ("attempt", 2)):
            bad = dict(receipt, archives=[{**archives[0], field: value}])
            with self.assertRaises(AiLinkError):
                engine._finish_terminal_cleanup(replay, replay.terminal_cleanup, CommandOutcome(0, json.dumps(bad).encode()))
        self.assertIs(engine.task(state.task_id).terminal_cleanup["salvage"], True)
        _, store = endpoint_fixtures.RemoteCapabilityAuthorityTests._control_store(self)
        key, _ = endpoint_fixtures.signing_material(self.root / "signing", CODEX_MAC)
        with mock.patch.object(store, "agent_state", return_value=replay):
            token = store.remote_mint(request, engine.registry, {CODEX_MAC: key})
            frame = dict(request, jti=token_claims(token)["jti"],
                         token_sha256=hashlib.sha256(token.encode()).hexdigest())
            self.assertEqual(store.remote_admit(frame, engine.registry)["action"], "admit")
        archive_reply = CommandOutcome(0, json.dumps(receipt).encode())
        engine._finish_terminal_cleanup(replay, replay.terminal_cleanup, archive_reply)
        after = self.engine().task(state.task_id)
        self.assertEqual(engine.ledger.read_verified()[-1]["event"], "terminal_cleanup_salvaged")
        self.assertEqual(after.terminal_cleanup["state"], "pending")
        with mock.patch.object(store, "agent_state", return_value=after), self.assertRaisesRegex(ValueError, "revoked"):
            store.remote_admit(frame, engine.registry)

        self.assertEqual(validate_mint_request(request, after, engine.registry)["salvage"], archives)
        self.assertEqual(engine._finish_terminal_cleanup(replay, replay.terminal_cleanup, archive_reply).exit_code, 75)
        engine._finish_terminal_cleanup(after, after.terminal_cleanup, CommandOutcome(0, json.dumps(dict(
            state="cleaned", identity_retained=True,
            branch_kept=f"ai-link/{state.task_id[5:]}/attempt-1")).encode()))
        self.assertEqual(engine.task(state.task_id).terminal_cleanup["state"], "completed")
        retried = engine.retry_terminal_cleanup(state.task_id)
        self.assertEqual(retried.terminal_cleanup["salvage"], archives)
        engine._finish_terminal_cleanup(retried, retried.terminal_cleanup, CommandOutcome(0, json.dumps(dict(
            state="cleaned", identity_retained=True,
            branch_kept=f"ai-link/{state.task_id[5:]}/attempt-1")).encode()))
        expiry = engine._ensure_terminal_cleanup_requested(state.task_id)
        self.assertTrue(expiry.terminal_cleanup["expire_attempts"])
        self.assertEqual(expiry.terminal_cleanup["salvage"], archives)
        expiry.failure["failed_at"] = "2000-01-01T00:00:00Z"
        claims = validate_mint_request(request, expiry, engine.registry)
        self.assertEqual(claims["salvage"], archives)
        self.assertIn("expire_attempts", claims)

        # The ledger normally summarizes terminal rows after seven days. Keep
        # the recovery path and digest discoverable while the archive is held.
        engine.ledger.compact(execute=True, now=initial._clock() + dt.timedelta(days=15))
        saved = engine.task(state.task_id)
        self.assertFalse(saved.compacted)
        self.assertEqual(saved.terminal_cleanup["salvage"], archives)

    def test_ledger_revisits_historical_receipt_and_requires_expiry_ack(self):
        initial = self.engine()
        state = self.claimed(initial, mode="review", target_agent="codex", target_host=CODEX_MAC,
                             source_host=CODEX_MAC, memory_policy="clean")
        with initial.ledger.transaction(True) as txn:
            txn.append("task_failed", state.task_id, dict(
                reason="failed before start", stage="provider-start", exit_code=69,
                result_id=None, attempt=state.attempt), "test:failed")
        engine = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
        state = engine._ensure_terminal_cleanup_requested(state.task_id)
        receipt = dict(state="cleaned", identity_retained=True,
                       branch_kept=f"ai-link/{state.task_id[5:]}/attempt-1")
        reply = CommandOutcome(0, json.dumps(receipt).encode())
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, reply)
        flag = self.root / "disable-retention"
        flag.touch()
        with mock.patch("fleet_marshal.retention.DISABLE_FLAG", flag):
            self.assertEqual(engine.terminal_cleanup_pending(MAC_CODEX), [])
        self.assertEqual([item.task_id for item in engine.terminal_cleanup_pending(MAC_CODEX)], [state.task_id])
        state = engine._ensure_terminal_cleanup_requested(state.task_id)
        self.assertTrue(state.terminal_cleanup["expire_attempts"])
        with self.assertRaisesRegex(AiLinkError, "malformed receipt"):
            engine._finish_terminal_cleanup(state, state.terminal_cleanup, reply)
        # The issuer has its own wall clock, independent of the scheduler.
        state.failure["failed_at"] = "2000-01-01T00:00:00Z"
        request = mint_request(expected_remote_request(state, engine.registry, "cleanup"))
        self.assertEqual(validate_mint_request(request, state, engine.registry)["expire_attempts"], {})
        with self.assertRaisesRegex(AiLinkError, "unfinished"):
            validate_mint_request(request, replace(state, unfinished_transfers={1}), engine.registry)
        with mock.patch("fleet_marshal.retention.DISABLE_FLAG", flag), self.assertRaises(AiLinkError):
            validate_mint_request(request, state, engine.registry)
        _, store = endpoint_fixtures.RemoteCapabilityAuthorityTests._control_store(self)
        key, _ = endpoint_fixtures.signing_material(self.root / "signing", CODEX_MAC)
        with mock.patch.object(store, "agent_state", return_value=state):
            token = store.remote_mint(request, engine.registry, {CODEX_MAC: key})
            frame = dict(request, jti=token_claims(token)["jti"],
                         token_sha256=hashlib.sha256(token.encode()).hexdigest())
            self.assertEqual(store.remote_admit(frame, engine.registry)["action"], "admit")
            self.assertEqual(store.remote_admit(frame, engine.registry)["action"], "retry")
            with mock.patch("fleet_marshal.retention.DISABLE_FLAG", flag), self.assertRaises(AiLinkError):
                store.remote_admit(frame, engine.registry)
        # A blocked endpoint refusal can be retried by the owner. Re-keying
        # the request must keep the expiry disposition and exact ACK contract.
        refusal = CommandOutcome(69, b"", b"owner salvage is required")
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, refusal)
        state = engine.retry_terminal_cleanup(state.task_id)
        self.assertTrue(state.terminal_cleanup["expire_attempts"])
        reply = CommandOutcome(0, json.dumps({**receipt, "identity_retained": False,
                                             "attempts_expired": True}).encode())
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, reply)
        self.assertEqual(engine.terminal_cleanup_pending(MAC_CODEX), [])

    def test_unsupported_expiry_completes_without_another_request(self):
        initial = self.engine()
        engine = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
        for pending_expiry in (False, True):
            with self.subTest(pending_expiry=pending_expiry):
                state = self.claimed(initial, mode="review", target_agent="codex", target_host=CODEX_MAC,
                                     source_host=CODEX_MAC, memory_policy="clean")
                with initial.ledger.transaction(True) as txn:
                    txn.append("task_failed", state.task_id, dict(
                        reason="failed before start", stage="provider-start", exit_code=69,
                        result_id=None, attempt=state.attempt), "test:failed")
                state = engine._ensure_terminal_cleanup_requested(state.task_id)
                receipt = dict(state="cleaned", identity_retained=True, attempts_expired=False,
                               branch_kept=f"ai-link/{state.task_id[5:]}/attempt-1")
                if pending_expiry:
                    engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                                                    CommandOutcome(0, json.dumps(receipt).encode()))
                    state = engine._ensure_terminal_cleanup_requested(state.task_id)
                    self.assertTrue(state.terminal_cleanup["expire_attempts"])
                    with self.assertRaisesRegex(AiLinkError, "malformed receipt"):
                        engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                                                        CommandOutcome(0, json.dumps(receipt).encode()))
                receipt["attempt_expiry"] = "unsupported"
                if pending_expiry:
                    darwin = replace(state, route_binding={"profile": "codex-darwin"})
                    with self.assertRaisesRegex(AiLinkError, "malformed receipt"):
                        engine._finish_terminal_cleanup(darwin, darwin.terminal_cleanup,
                                                        CommandOutcome(0, json.dumps(receipt).encode()))
                engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                                                CommandOutcome(0, json.dumps(receipt).encode()))
                cleanup = engine.task(state.task_id).terminal_cleanup
                self.assertEqual((cleanup["state"], cleanup["attempt_expiry"]), ("completed", "unsupported"))
                self.assertEqual(engine.terminal_cleanup_pending(MAC_CODEX), [])

    def test_legacy_linux_receipt_completes_bound_cleanup(self):
        # The Linux lane needs an explicitly activated inventory node.
        linux_profile = profile_for("codex", "linux")
        transport = next(item for item in INSTALLED_TRANSPORTS.values()
                         if item.target_agent == "codex" and item.host_token == CODEX_LINUX
                         and item.served and linux_profile in item.profiles)
        inventory = json.loads(render(legacy_projection(generation=2)))
        inventory["nodes"][new_node_id()] = {
            "profile": linux_profile,
            "lane": LINUX_CODEX,
            "host": CODEX_LINUX,
            "capacity": 1,
            "state": "active",
            "authority_epoch": 1,
            "instance_id": new_instance_id(),
            "exclusive_write": True,
            "routes": {"primary": {
                "transport": transport.transport,
                "endpoint": transport.endpoint,
                "preference": 1,
            }},
            "default_route": "primary",
        }
        topology = build_topology(parse_inventory(inventory, source="retention test"))
        engine = self.engine(topology=topology)
        with mock.patch.object(engine, "_requires_target_preflight", return_value=False):
            state = self.claimed(engine, mode="review", target_agent="codex", target_host=CODEX_LINUX,
                                 source_host=COORDINATOR, memory_policy="clean")
        self.assertEqual((state.lane, state.route_binding["profile"]), (LINUX_CODEX, linux_profile))
        with engine.ledger.transaction(True) as txn:
            txn.append("execution_started", state.task_id, dict(
                lease_id=state.lease["lease_id"], attempt=state.attempt, executor="fake",
                plan_sha256="a" * 64), "test:start")
            txn.append("session_started", state.task_id, dict(
                adapter="heavy-codex", session_id=state.task_id, workdir="/tmp/linux-worktree",
                plan_sha256="a" * 64, executor="fake"), "test:session")
            txn.append("task_failed", state.task_id, dict(
                reason="provider exited", stage="provider-start", exit_code=69,
                result_id=None, attempt=state.attempt), "test:failed")
            txn.append("terminal_cleanup_requested", state.task_id, dict(
                attempt=state.attempt, lane=state.lane, session_id=state.task_id, worktree="/tmp/linux-worktree",
                terminal_status="failed"), "test:cleanup")
        state = engine.task(state.task_id)
        receipt = dict(state="cleaned", identity_retained=True, attempts_expired=False,
                       branch_kept=f"ai-link/{state.task_id[5:]}/attempt-1")
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, CommandOutcome(0, json.dumps(receipt).encode()))
        cleanup = engine.task(state.task_id).terminal_cleanup
        self.assertEqual((cleanup["state"], cleanup["attempt_expiry"]), ("completed", "unsupported"))
        self.assertEqual(engine.terminal_cleanup_pending(LINUX_CODEX), [])

    def test_age_acceptance_and_unfinished_transfer_from_earlier_attempt(self):
        engine = self.engine()
        state = self.claimed(engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
                             source_host=CODEX_MAC, memory_policy="clean")
        start = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
        late = start + dt.timedelta(days=8)
        state = replace(state, status="completed", result={"result_id": "r", "completed_at": start.isoformat()})
        self.assertFalse(pro_expiry_due(state, late))
        state.accepted_results["r"] = {"accepted_at": start.isoformat()}
        self.assertFalse(pro_expiry_due(state, start + dt.timedelta(days=7)))
        self.assertTrue(pro_expiry_due(state, late))
        self.assertFalse(pro_expiry_due(replace(state, attempt=2, unfinished_transfers={1}), late))
        self.assertFalse(pro_expiry_due(replace(state, status="running"), late))

    def test_diagnostic_at_same_index_is_not_a_transferred_result(self):
        engine = self.engine()
        state = self.claimed(engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
                             source_host=CODEX_MAC, memory_policy="clean")
        state.status = "failed"
        output = {"lane": MAC_CODEX, "result_id": "r", "attempt": 1, "exit_code": 69,
                  "artifacts": [], "blobs": {"stdout": {"sha256": "a" * 64, "bytes": 12}}}
        state.results["r"] = output
        self.assertFalse(pro_result_delivered(state, output))
        output["blobs"]["stdout"] = {"sha256": VERIFIED_PRO_STDOUT_SHA, "bytes": len(VERIFIED_PRO_STDOUT)}
        self.assertFalse(pro_result_delivered(state, output))
        output["artifacts"].append({"path": "executor-final.txt"})
        self.assertTrue(pro_result_delivered(state, output))

    def test_live_pid_unknown_identity_and_pid_reuse(self):
        source = endpoint_fixtures.CODEX_ENDPOINT.read_text()
        function = "require_cleanup_process_stopped() {" + source.split(
            "require_cleanup_process_stopped() {", 1)[1].split("\n}", 1)[0] + "\n}"
        fixture = """
die() { exit 69; }
boot_identity() { echo current-boot; }
process_start_identity() { [[ -n "$observed" ]] && echo "$observed"; }
""" + function + '\nrequire_cleanup_process_stopped "$1" "$2" "$3"'
        child = subprocess.Popen(["sleep", "60"])
        try:
            for saved_boot, saved_start, observed, code in [
                ("current-boot", "same", "same", 69), ("", "same", "same", 69),
                ("current-boot", "", "same", 69), ("current-boot", "same", "", 69),
                ("current-boot", "old", "new", 0), ("prior-boot", "same", "same", 0),
            ]:
                with self.subTest(saved_boot=saved_boot, saved_start=saved_start, observed=observed):
                    result = subprocess.run(["bash", "-c", fixture, "test", str(child.pid),
                                             saved_boot, saved_start], env={**os.environ, "observed": observed})
                    self.assertEqual(result.returncode, code)
        finally:
            child.terminate()
            child.wait()

    def test_undelivered_generation_on_earlier_attempt_survives(self):
        attempt = self.root / "attempt-1"
        attempt.mkdir()
        (attempt / "meta.json").touch()
        (attempt / "terminal-1").mkdir()
        check_transfers(self.root, 2, {"1": [1]})
        with self.assertRaisesRegex(ValueError, "recorded delivery"):
            check_transfers(self.root, 2, {"2": [2]})
        (attempt / "terminal-2").mkdir()
        with self.assertRaisesRegex(ValueError, "recorded delivery"):
            check_transfers(self.root, 2, {"1": [1], "2": [2]})
        self.assertTrue((attempt / "terminal-1").exists())

    def test_discard_inventory_includes_undelivered_results_without_a_worktree(self):
        directory = self.root / "attempt-1"
        snapshot = directory / "terminal-2"
        snapshot.mkdir(parents=True)
        (directory / "meta.json").write_bytes(b"metadata")
        (snapshot / "result.patch").write_bytes(b"patch")
        snapshot.chmod(0o500)
        tree = self.root / "worktree"
        payload = "a" * 64

        with self.assertRaisesRegex(ValueError, "recorded delivery"):
            check_transfers(self.root, 1, {})
        self.assertEqual(check_transfers(self.root, 1, {}, discard=True), ["1"])
        self.assertEqual(discard_inventory(directory, tree, 1, payload), len(b"metadatapatch"))
        self.assertFalse(discarded_work_gone(directory, tree, 1, payload))
        remove_discarded_files(directory, 1, payload, [])
        self.assertFalse((directory / "meta.json").exists())
        self.assertFalse(snapshot.exists())
        self.assertTrue(discarded_work_gone(directory, tree, 1, payload))
        self.assertEqual(discard_inventory(directory, tree, 1, payload), len(b"metadatapatch"))

    def test_discard_keeps_attempt_census_and_terminal_symlink_checks(self):
        directory = self.root / "attempt-1"
        directory.mkdir()
        snapshot = directory / "terminal-2"
        snapshot.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "unsafe terminal generation"):
            check_transfers(self.root, 1, {}, discard=True)
        snapshot.unlink()
        (self.root / "attempt-2").mkdir()
        with self.assertRaisesRegex(ValueError, "attempt list changed"):
            check_transfers(self.root, 1, {}, discard=True)

    def test_discard_only_removes_terminal_generations_missing_from_delivery_records(self):
        directory = self.root / "attempt-1"
        delivered, undelivered = directory / "terminal-1", directory / "terminal-2"
        delivered.mkdir(parents=True)
        undelivered.mkdir()
        (delivered / "final.txt").write_bytes(b"delivered")
        (undelivered / "final.txt").write_bytes(b"undelivered")
        meta = directory / "meta.json"
        meta.write_bytes(b"metadata")
        payload = "a" * 64

        self.assertEqual(discard_inventory(directory, self.root / "worktree", 1, payload, [1]), len(b"undelivered"))
        remove_discarded_files(directory, 1, payload, [1])
        self.assertFalse(undelivered.exists())
        self.assertEqual((delivered / "final.txt").read_bytes(), b"delivered")
        self.assertEqual(meta.read_bytes(), b"metadata")

    def test_discard_removes_a_leftover_terminal_staging_directory(self):
        directory = self.root / "attempt-1"
        delivered, staging = directory / "terminal-1", directory / "terminal-2.tmp"
        delivered.mkdir(parents=True)
        staging.mkdir()
        (delivered / "final.txt").write_bytes(b"delivered")
        (staging / "final.txt").write_bytes(b"partial")
        payload = "a" * 64

        self.assertEqual(discard_inventory(directory, self.root / "worktree", 1, payload, [1]), len(b"partial"))
        remove_discarded_files(directory, 1, payload, [1])
        self.assertFalse(staging.exists())
        self.assertEqual((delivered / "final.txt").read_bytes(), b"delivered")

    def test_filesystem_purge_resumes_and_stays_inside_bound_directories(self):
        task = "task-00000000-0000-4000-8000-000000000001"
        tasks = self.root / "tasks"
        parent = tasks / task
        snapshot = parent / "attempt-2" / "terminal-1"
        snapshot.mkdir(parents=True)
        (snapshot.parent / "cleaned.json").write_text("{}")
        (snapshot / "result.patch").write_text("old patch")
        snapshot.chmod(0o500)
        target = self.root / "other"
        target.mkdir()
        (target / "keep").write_text("safe")
        (snapshot.parent / "link").symlink_to(target)
        (parent / ".expiring-attempt-1").mkdir()
        (parent / "attempt-3").mkdir()
        expire_attempts(tasks, task, 2)
        expire_attempts(tasks, task, 2)
        self.assertEqual([p.name for p in parent.iterdir()], ["attempt-3"])
        self.assertEqual((target / "keep").read_text(), "safe")
        with self.assertRaises(FileNotFoundError):
            expire_attempts(tasks, task, 3)
        (parent / "attempt-3" / "cleaned.json").write_text("{}")
        expire_attempts(tasks, task, 3)
        self.assertFalse(parent.exists())
        expire_attempts(tasks, task, 3)

    def test_discard_inventory_counts_owner_inaccessible_work(self):
        directory = self.root / "attempt-1"
        directory.mkdir()
        tree = self.root / "worktree"
        restricted = tree / "private"
        restricted.mkdir(parents=True)
        (restricted / "work").write_bytes(b"preserved work")
        restricted.chmod(0)
        try:
            # A refusal leaves the inventory unwritten, so retry can count
            # the complete contents after access is restored.
            with mock.patch("fleet_marshal.pro_retention.os.chmod",
                            side_effect=PermissionError("permission denied")):
                with self.assertRaisesRegex(PermissionError, "restore owner access.*private"):
                    discard_inventory(directory, tree, 1, "a" * 64)
            self.assertFalse((directory / "discarded-work.json").exists())
            self.assertEqual(discard_inventory(directory, tree, 1, "a" * 64), len(b"preserved work"))
            self.assertTrue(restricted.stat().st_mode & 0o500 == 0o500)
        finally:
            restricted.chmod(0o700)

    def test_retention_retries_after_a_permission_refusal_in_retired_directory(self):
        task = "task-00000000-0000-4000-8000-000000000001"
        tasks = self.root / "tasks"
        parent = tasks / task
        attempt = parent / "attempt-1"
        restricted = attempt / "private"
        restricted.mkdir(parents=True)
        (attempt / "cleaned.json").write_text("{}")
        (restricted / "work").touch()
        restricted.chmod(0)
        retired = parent / ".expiring-attempt-1" / restricted.name
        try:
            with mock.patch("fleet_marshal.pro_retention.os.chmod",
                            side_effect=PermissionError("permission denied")):
                with self.assertRaisesRegex(PermissionError, "restore owner access.*private"):
                    expire_attempts(tasks, task, 1)
            self.assertTrue(retired.is_dir())
            expire_attempts(tasks, task, 1)
            self.assertFalse(parent.exists())
        finally:
            if retired.exists():
                retired.chmod(0o700)
