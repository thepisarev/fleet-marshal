"""A manual session on the coordinator can read its exact pending or attested standing root."""

from __future__ import annotations

import datetime as dt
import json
import socket
import threading
from unittest import mock

from fleet_marshal.agent_protocol import build_request
from fleet_marshal.control_compaction import compact_control
from fleet_marshal.core_profile import COORDINATOR
from fleet_marshal.errors import ForbiddenError, UsageError
from fleet_marshal.registry import load_registry

from .harness import BASE_SHA, TempCase
from .test_control_plane import load_controld
from .test_inherited_delegation import _fixture_source_attestation


class ManualFastAckTests(TempCase):
    UID = 1001
    PID = 4242
    PRINCIPAL = f"claude@{COORDINATOR}"
    CGROUP = "/manual/session-a"

    def setUp(self):
        super().setUp()
        self.module = load_controld()
        self.store = self.module.ControlStore(
            self.root / "fast-ack.sqlite3", registry=load_registry(self.registry_path),
        )
        self.addCleanup(self.store.close)

    def exchange(self, operation, body, *, cgroup=CGROUP, uid=UID):
        server, client = socket.socketpair()
        with mock.patch.object(self.module, "_standing_principal", return_value=self.PRINCIPAL), \
                mock.patch.object(self.module, "_managed_only_peer", return_value=False), \
                mock.patch.object(self.store, "managed_claims_for_peer", return_value=None), \
                mock.patch.object(self.store, "ordinary_result_claims_for_peer", return_value=None), \
                mock.patch.object(self.store, "_manual_process_binding", return_value=(777, "start", cgroup)):
            thread = threading.Thread(
                target=self.module.handle_agent,
                args=(server, self.store, b"k" * 32,
                      lambda _connection: (self.PID, uid, uid)),
                daemon=True,
            )
            thread.start()
            client.sendall(build_request(operation, body))
            client.shutdown(socket.SHUT_WR)
            response = json.loads(client.makefile("rb").readline())
            client.close()
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            return response

    def submit(self, suffix, *, repo="demo", dedupe_key=None):
        return self.exchange("submit_prepared", {
            "intent": {
                "mode": "review", "target_agent": "claude", "repo": repo,
                "base_sha": BASE_SHA, "standing_root": True,
                "prompt": f"Review independent task {suffix}.",
                **({"dedupe_key": dedupe_key} if dedupe_key is not None else {}),
            },
            "request_id": "areq-" + suffix * 32,
        })

    def complete(self):
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.assertIsNotNone(admission)
        packet = admission["packet_draft"]
        self.store.agent_admission_complete(
            task_id=packet["task_id"], claim_nonce=admission["claim_nonce"],
            attestation=_fixture_source_attestation({
                **packet, "source_host": COORDINATOR,
                "repo_path": str(self.store.agent_registry.host(packet["repo"], COORDINATOR)["path"]),
            }),
        )
        return packet["task_id"]

    def test_implement_without_a_brief_never_enters_source_admission(self):
        result = self.exchange("submit_prepared", {
            "intent": {"mode": "implement", "target_agent": "codex", "repo": "demo",
                       "base_sha": BASE_SHA, "scope": ["src"], "standing_root": True,
                       "prompt": "repository: demo\nscope: src\nmode: implement"},
            "request_id": "areq-" + "a" * 32,
        })
        self.assertFalse(result["ok"])
        self.assertIn("implement requires a task description", result["error"])
        self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))

    def test_spec_only_implementation_requires_source_evidence_to_enter_ledger(self):
        result = self.exchange("submit_prepared", {
            "intent": {"mode": "implement", "target_agent": "codex", "repo": "demo",
                       "base_sha": BASE_SHA, "scope": ["docs"], "standing_root": True,
                       "prompt": "Task: Implement docs/SPEC"},
            "request_id": "areq-" + "a" * 32,
        })
        self.assertTrue(result["server_bound_pending"], result)
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        packet = admission["packet_draft"]
        attestation = _fixture_source_attestation({
            **packet, "source_host": COORDINATOR,
            "repo_path": str(self.store.agent_registry.host(packet["repo"], COORDINATOR)["path"]),
        })
        request = {"task_id": packet["task_id"], "claim_nonce": admission["claim_nonce"],
                   "attestation": attestation}
        with self.assertRaisesRegex(UsageError, "requires a task description"):
            self.store.agent_admission_complete(**request)
        self.assertIsNone(self.store.agent_state(packet["task_id"]))
        attestation["facts"]["brief_spec"] = "docs/SPEC"
        completed = self.store.agent_admission_complete(**request)
        self.assertEqual(completed["task"]["task_id"], packet["task_id"])

    def test_local_compacted_reads_bind_to_original_cgroup_or_same_uid_recovery(self):
        self.submit("a")
        task_id = self.complete()
        self.store.append(event="task_failed", task_id=task_id, idempotency_key="fixture-failure",
                          peer_uid=0, role="runner", payload={"reason": "fixture", "stage": "provider-start",
                                              "exit_code": 69, "result_id": None, "attempt": 0})
        report = compact_control(self.root / "fast-ack.sqlite3", execute=True,
                                 now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8))
        self.assertTrue(report["executed"], report)
        for cgroup, flags in [(self.CGROUP, {}), ("/manual/session-b", {"all_mine": True})]:
            for operation in ("family_status", "family_result", "family_messages"):
                response = self.exchange(operation, {"task_id": task_id, **flags}, cgroup=cgroup)
                self.assertTrue(response["ok"], (operation, response))
            listing = self.exchange("children", {"own_session": True, "prefix": task_id, **flags}, cgroup=cgroup)
            self.assertEqual([row["task_id"] for row in listing["children"]], [task_id])
        for cgroup, uid, flags in [("/manual/session-b", self.UID, {}),
                                   (self.CGROUP, self.UID + 1, {"all_mine": True})]:
            denied = self.exchange("family_status", {"task_id": task_id, **flags}, cgroup=cgroup, uid=uid)
            self.assertFalse(denied["ok"], denied)

    def test_local_all_mine_can_cancel_from_another_cgroup_but_not_another_uid(self):
        task_id = self.submit("a")["task"]["task_id"]
        self.complete()
        request = {"task_id": task_id, "reason": "no longer needed"}
        self.assertFalse(self.exchange("family_cancel", request, cgroup="/manual/session-b")["ok"])
        request["all_mine"] = True
        wrong_uid = self.exchange("family_cancel", request, cgroup="/manual/session-b", uid=self.UID + 1)
        self.assertFalse(wrong_uid["ok"])
        cancelled = self.exchange("family_cancel", request, cgroup="/manual/session-b")
        self.assertTrue(cancelled["ok"], cancelled)
        self.assertEqual(cancelled["task"]["status"], "cancelled")

    def test_local_all_mine_answer_requires_owned_root_and_uses_family_handler(self):
        task_id = self.submit("c")["task"]["task_id"]
        self.complete()
        request = {"task_id": task_id, "question_id": "q-0123456789abcdef",
                   "text": "Use the report builder.", "all_mine": True}
        with mock.patch.object(self.store, "agent_family_answer", return_value={"ok": True}) as answer:
            denied = self.exchange("family_answer", request, cgroup="/manual/session-b", uid=self.UID + 1)
            self.assertFalse(denied["ok"])
            answer.assert_not_called()
            self.assertTrue(self.exchange("family_answer", request, cgroup="/manual/session-b")["ok"])
            body, claims = answer.call_args.args
            self.assertEqual(body, {key: value for key, value in request.items() if key != "all_mine"})
            self.assertEqual((claims["task_id"], claims["purpose"]), (task_id, "standing-submitter"))

    def test_local_all_mine_can_cancel_pending_admission(self):
        task_id = self.submit("b")["task"]["task_id"]
        cancelled = self.exchange("family_cancel", {"task_id": task_id, "all_mine": True},
                                  cgroup="/manual/session-b")
        self.assertTrue(cancelled["server_bound_refused"], cancelled)
        self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))

    def test_own_list_finds_pending_and_older_roots_without_exposing_other_sessions(self):
        first = self.submit("a")["task"]["task_id"]
        request = {"own_session": True, "recursive": True}
        self.assertEqual([t["task_id"] for t in self.exchange("children", request)["children"]], [first])
        self.complete()
        second = self.submit("b")["task"]["task_id"]
        self.assertEqual({t["task_id"] for t in self.exchange("children", request)["children"]}, {first, second})
        self.assertEqual([t["task_id"] for t in self.exchange("children", {
            **request, "search": "independent task b"})["children"]], [second])
        self.complete()
        self.assertEqual({t["task_id"] for t in self.exchange("children", request)["children"]}, {first, second})
        dedupe = self.store.connection.execute(
            "SELECT dedupe_key FROM family_dedupe WHERE task_id=?", (first,),
        ).fetchone()[0]
        recovered = self.exchange("children", {**request, "submitted_by_caller": True,
            "request_id": "areq-" + "a" * 32})["children"]
        self.assertEqual(recovered[0]["submission_request_id"], "areq-" + "a" * 32)
        for selector in ({"search": "INDEPENDENT TASK A"}, {"prefix": first[:15]},
                         {"dedupe_key": dedupe}, {"request_id": "areq-" + "a" * 32}):
            with self.subTest(selector=selector):
                self.assertEqual([t["task_id"] for t in self.exchange(
                    "children", {**request, **selector})["children"]], [first])
                self.assertEqual(self.exchange("children", {**request, **selector},
                    cgroup="/manual/session-b")["children"], [])
        self.assertFalse(self.exchange("children", {**request, "search": ["bad"]})["ok"])
        self.assertEqual(self.exchange("children", request, cgroup="/manual/session-b")["children"], [])
        self.assertEqual(self.exchange("children", request, uid=self.UID + 1)["children"], [])

    def test_pending_status_is_bound_but_get_is_not_ready(self):
        pending = self.submit("a")
        self.assertTrue(pending["server_bound_pending"])
        task_id = pending["task"]["task_id"]
        self.assertEqual(self.store.records(), [])
        status = self.exchange("family_status", {"task_id": task_id})
        self.assertEqual(status["task"]["status"], "preflighting")
        self.assertTrue(status["server_bound_pending"])
        self.assertNotIn("agent_capability", status)
        get = self.exchange("family_result", {"task_id": task_id})
        self.assertFalse(get["ok"])
        self.assertIn("preflighting; no persisted result", get["error"])
        other = self.exchange("family_status", {"task_id": task_id}, cgroup="/manual/session-b")
        self.assertFalse(other["ok"])
        self.assertNotIn("task", other)
        wrong_uid = self.exchange("family_status", {"task_id": task_id}, uid=self.UID + 1)
        self.assertFalse(wrong_uid["ok"])
        self.assertNotIn("task", wrong_uid)
        claim = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.agent_admission_refuse(
            task_id=task_id, claim_nonce=claim["claim_nonce"],
            detail="exact source unavailable",
        )
        refused = self.exchange("family_status", {"task_id": task_id})
        self.assertEqual(refused["task"]["status"], "refused")
        self.assertEqual(refused["refusal"], "exact source unavailable")
        self.assertTrue(refused["server_bound_refused"])
        failed_get = self.exchange("family_result", {"task_id": task_id})
        self.assertIn("admission was refused", failed_get["error"])
        self.assertIn("exact source unavailable", failed_get["error"])

    def test_get_directly_after_attestation_binds_same_session(self):
        pending = self.submit("b")
        task_id = pending["task"]["task_id"]
        self.assertEqual(self.complete(), task_id)
        get = self.exchange("family_result", {"task_id": task_id})
        self.assertFalse(get["ok"])
        self.assertRegex(get["error"], "^UnavailableError: task has no persisted result yet: it is ")
        bound = self.store.connection.execute(
            "SELECT root_task_id FROM agent_manual_bindings"
        ).fetchone()
        self.assertEqual(bound[0], task_id)
        status = self.exchange("family_status", {"task_id": task_id})
        self.assertEqual(status["task"]["task_id"], task_id)

    def test_first_binding_after_attestation_without_family_dedupe_row(self):
        task_id = self.submit("f")["task"]["task_id"]
        self.assertEqual(self.complete(), task_id)
        # Model an older ledger with immutable admission events only.
        with self.store.connection:
            self.store.connection.execute("DELETE FROM family_dedupe WHERE task_id=?", (task_id,))
        request = {"task_id": task_id}
        self.assertFalse(self.exchange("family_status", request, cgroup="/manual/session-b")["ok"])
        self.assertFalse(self.exchange("family_status", request, uid=self.UID + 1)["ok"])
        self.assertEqual(self.store.connection.execute(
            "SELECT root_task_id FROM agent_manual_bindings").fetchall(), [])
        response = self.exchange("family_status", request)
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["task"]["task_id"], task_id)
        self.assertEqual(self.store.connection.execute(
            "SELECT repo,root_task_id FROM agent_manual_bindings").fetchall(), [("demo", task_id)])

    def test_accept_result_reaches_server_bound_manual_claims_only(self):
        task_id = self.submit("g")["task"]["task_id"]
        self.assertEqual(self.complete(), task_id)
        # The first authenticated read binds this manual process to its root.
        self.exchange("family_result", {"task_id": task_id})
        request = {"task_id": task_id, "result_id": "r-12345678-1234567890abcdef"}
        with mock.patch.object(self.store, "agent_family_accept_result", return_value={
            "ok": True, **request, "accepted": True,
        }) as accept:
            response = self.exchange("family_accept_result", request)
            self.assertTrue(response.get("accepted"), response)
            self.assertEqual(accept.call_args.args[0], request)
            self.assertEqual(accept.call_args.args[1]["purpose"], "standing-submitter")
            self.assertEqual(accept.call_args.args[1]["task_id"], task_id)
            self.assertFalse(self.exchange(
                "family_accept_result", request, cgroup="/manual/session-b")["ok"])
            accept.assert_called_once()

    def test_parallel_roots_remain_readable_after_pointer_moves(self):
        first = self.submit("c")["task"]["task_id"]
        self.assertEqual(self.complete(), first)
        self.assertTrue(self.exchange("family_status", {"task_id": first})["ok"])
        second = self.submit("d")["task"]["task_id"]
        pending = self.exchange("family_status", {"task_id": second})
        self.assertEqual(pending["task"]["status"], "preflighting")
        self.assertEqual(self.complete(), second)
        with mock.patch.object(
            self.store, "_manual_process_binding",
            return_value=(777, "start", self.CGROUP),
        ):
            self.assertTrue(self.store.manual_family_recover(
                self.PID, self.UID, principal=self.PRINCIPAL,
                operation="family_status", request={"task_id": second},
            )["ok"])
        pointer = self.store.connection.execute(
            "SELECT root_task_id FROM agent_manual_bindings"
        ).fetchone()
        self.assertEqual(pointer[0], first)
        self.assertTrue(self.exchange("family_status", {"task_id": second})["ok"])
        self.assertTrue(self.exchange("family_status", {"task_id": first})["ok"])
        denied = self.exchange("family_status", {"task_id": second}, cgroup="/manual/session-b")
        self.assertFalse(denied["ok"])

    def test_unknown_root_does_not_project_the_whole_ledger(self):
        with mock.patch.object(
            self.store, "_manual_process_binding",
            return_value=(777, "start", self.CGROUP),
        ), mock.patch.object(self.module, "project", side_effect=AssertionError("full replay")):
            self.assertIsNone(self.store.manual_family_recover(
                self.PID, self.UID, principal=self.PRINCIPAL,
                operation="family_status", request={"task_id": "task-" + "z" * 36},
            ))

    def test_pending_and_attested_identity_survive_broker_restart(self):
        task_id = self.submit("e")["task"]["task_id"]
        self.store.close()
        self.store = self.module.ControlStore(
            self.root / "fast-ack.sqlite3", registry=load_registry(self.registry_path),
        )
        self.addCleanup(self.store.close)
        self.assertEqual(
            self.exchange("family_status", {"task_id": task_id})["task"]["status"],
            "preflighting",
        )
        lookup = {"own_session": True, "recursive": True,
                  "request_id": "areq-" + "e" * 32}
        self.assertEqual([item["task_id"] for item in self.exchange(
            "children", lookup)["children"]], [task_id])
        self.assertEqual(self.complete(), task_id)
        self.store.close()
        self.store = self.module.ControlStore(
            self.root / "fast-ack.sqlite3", registry=load_registry(self.registry_path),
        )
        self.addCleanup(self.store.close)
        self.assertEqual(
            self.exchange("family_status", {"task_id": task_id})["task"]["task_id"],
            task_id,
        )
        for selector in ({"request_id": "areq-" + "e" * 32},
                         {"search": "independent task e"}, {"prefix": task_id[5:13]}):
            query = {"own_session": True, "recursive": True, **selector}
            self.assertEqual([item["task_id"] for item in self.exchange(
                "children", query)["children"]], [task_id])
            self.assertEqual(self.exchange("children", query,
                cgroup="/manual/session-b")["children"], [])
        denied = self.exchange("family_status", {"task_id": task_id}, uid=self.UID + 1)
        self.assertFalse(denied["ok"])

    def test_two_repositories_recover_after_lost_admission_replies(self):
        self.write_registry({"other": {"hosts": {COORDINATOR: {
            "path": str(self.root / "other"), "remote": "git@github.com:example/other.git",
        }}}})
        self.store.agent_registry = load_registry(self.registry_path)
        roots = {}
        for repo, suffix in (("demo", "a"), ("other", "b")):
            response = self.submit(suffix, repo=repo, dedupe_key="shared-key")
            self.assertTrue(response.get("server_bound_pending"), response)
            roots[repo] = response["task"]["task_id"]
        # Both requests reached the broker, but neither final reply was collected.
        self.assertEqual({self.complete(), self.complete()}, set(roots.values()))
        self.store.close()
        self.store = self.module.ControlStore(
            self.root / "fast-ack.sqlite3", registry=load_registry(self.registry_path),
        )
        self.addCleanup(self.store.close)
        for repo, task_id in roots.items():
            with self.subTest(repo=repo):
                for selector in (repo, self.store.agent_registry.identity(repo)):
                    matches = self.exchange("children", {
                        "own_session": True, "dedupe_key": "shared-key", "repo": selector,
                    })["children"]
                    self.assertEqual([item["task_id"] for item in matches], [task_id])
                restored = self.exchange("family_status", {"task_id": task_id})
                self.assertEqual(restored["task"]["task_id"], task_id)
                self.assertEqual(restored["task"]["status"], "prepared")
        self.assertEqual(dict(self.store.connection.execute(
            "SELECT repo,root_task_id FROM agent_manual_bindings"
        )), roots)

    def test_pid_reuse_cannot_bind_a_different_process_scope(self):
        task_id = self.submit("f")["task"]["task_id"]
        self.assertEqual(self.complete(), task_id)
        with mock.patch.object(self.store, "_manual_process_binding", side_effect=[
            (777, "old-start", self.CGROUP),
            (888, "new-start", "/manual/session-b"),
        ]):
            with self.assertRaisesRegex(ForbiddenError, "session changed"):
                self.store.manual_family_recover(
                    self.PID, self.UID, principal=self.PRINCIPAL,
                    operation="family_status", request={"task_id": task_id},
                )
        self.assertIsNone(self.store.connection.execute(
            "SELECT root_task_id FROM agent_manual_bindings"
        ).fetchone())

    def test_managed_boundary_denial_is_not_recovered_as_a_manual_root(self):
        with mock.patch.object(
            self.store, "manual_claims_for_peer",
            side_effect=ForbiddenError("managed cgroup denied"),
        ), mock.patch.object(self.store, "manual_family_recover") as recover:
            response = self.exchange("family_status", {"task_id": "task-" + "a" * 36})
        self.assertFalse(response["ok"])
        self.assertIn("managed cgroup denied", response["error"])
        recover.assert_not_called()

    def test_pending_rechecks_managed_boundary_inside_transaction(self):
        task_id = self.submit("g")["task"]["task_id"]
        with mock.patch.object(
            self.store, "_manual_process_binding",
            return_value=(777, "start", self.CGROUP),
        ), mock.patch.object(
            self.store, "_assert_manual_cgroup_not_managed",
            side_effect=[None, ForbiddenError("managed cgroup appeared")],
        ):
            with self.assertRaisesRegex(ForbiddenError, "managed cgroup appeared"):
                self.store.manual_family_recover(
                    self.PID, self.UID, principal=self.PRINCIPAL,
                    operation="family_status", request={"task_id": task_id},
                )

    def test_raw_same_uid_authorization_cannot_prove_a_manual_root(self):
        task_id = self.submit("h")["task"]["task_id"]
        self.assertEqual(self.complete(), task_id)
        authorized = next(
            record for record in self.store.records()
            if record["event"] == "task_inherited_authorized"
        )
        with self.assertRaises(ForbiddenError):
            self.store.append(
                event="task_inherited_authorized", task_id=task_id,
                payload=authorized["payload"], idempotency_key="raw-agent-forgery",
                peer_uid=self.UID, role="agent",
            )
        self.store.connection.execute(
            "UPDATE events SET peer_role='agent'"
            " WHERE task_id=? AND event='task_inherited_authorized'", (task_id,),
        )
        self.store.connection.commit()
        response = self.exchange("family_status", {"task_id": task_id})
        self.assertFalse(response["ok"])
        self.assertIsNone(self.store.connection.execute(
            "SELECT root_task_id FROM agent_manual_bindings"
        ).fetchone())
