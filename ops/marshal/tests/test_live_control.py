from fleet_marshal.adapters import CommandOutcome
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError

from .test_pro_start_lifecycle import ProStartLifecycleCase
from .test_inherited_delegation import load_controld


class LiveControlTests(ProStartLifecycleCase):
    def test_repeated_terminal_live_does_not_extend_fast_delivery_window(self):
        from datetime import timedelta
        from unittest.mock import patch
        from fleet_marshal.scheduler import Scheduler
        from fleet_marshal.util import parse_iso
        store, task, claims, observation = self.started_store()
        ended = {**observation, "phase": "completed"}
        store.agent_provider_live(ended, claims, peer_uid=1000)
        first = store.agent_state(task.task_id, required=True)
        stamp = first.live["updated_at"]
        with patch.object(store, "append", wraps=store.append) as append:
            store.agent_provider_live(ended, claims, peer_uid=1000)
        append.assert_not_called()
        after = store.agent_state(task.task_id, required=True)
        self.assertEqual(after.live["updated_at"], stamp)
        now = parse_iso(stamp, "updated_at")
        engine = self.engine(executor_id=after.lease["lease_owner"], clock=lambda: now)
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], idle_interval=600)
        self.assertTrue(scheduler._completed_turn_pending(after))
        now += timedelta(seconds=31)
        self.assertFalse(scheduler._completed_turn_pending(after))

    def test_undelivered_answer_and_tell_survive_failure_and_store_reopen(self):
        from fleet_marshal.util import question_id
        store, task, claims, observation = self.started_store()
        store.agent_provider_live(observation, claims, peer_uid=1000)
        coordinator = {**claims, 'purpose': 'standing-submitter'}
        store.agent_family_tell({'task_id': task.task_id, 'text': 'Keep this measurement\n42 ms'},
            coordinator, peer_uid=1000, request_id='areq-' + 'd' * 32)
        question = {'question_id': question_id('Which measurement?', 'crash-round'),
                    'text': 'Which measurement?', 'kind': 'clarification', 'asked_by': 'codex'}
        store.agent_provider_live({**observation, 'phase': 'waiting', 'questions': [question]},
            claims, peer_uid=1000)
        store.agent_family_answer({'task_id': task.task_id, 'question_id': question['question_id'],
            'text': 'Use the measured 42 ms'}, coordinator, peer_uid=1000)
        before = store.agent_family_read('family_messages', {'task_id': task.task_id}, coordinator)
        self.assertEqual(before['messages'][0]['text'], 'Keep this measurement\n42 ms')
        self.assertEqual(before['answers'][0]['answer'], 'Use the measured 42 ms')
        self.assertEqual(before['answers'][0]['delivery'], 'saved')
        store.append(event='task_failed', task_id=task.task_id,
            payload={'reason': 'executor crashed before delivery', 'stage': 'execute',
                     'exit_code': 70, 'result_id': None, 'attempt': task.attempt},
            idempotency_key='failure-before-delivery', peer_uid=0, role='unrestricted')
        reopened = load_controld().ControlStore(self.root / 'live.sqlite3')
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.agent_states()[task.task_id].status, 'failed')
        after = reopened.agent_family_read('family_messages', {'task_id': task.task_id}, coordinator)
        self.assertEqual(after, before)

    def test_question_answer_and_same_thread_continuation(self):
        from fleet_marshal.util import question_id
        store, task, claims, observation = self.started_store()
        store.agent_provider_live(observation, claims, peer_uid=1000)
        q = {"question_id": question_id("Which layout?", "round-1"),
             "text": "Which layout?", "kind": "clarification", "asked_by": "codex"}
        waiting = {**observation, "phase": "waiting", "questions": [q]}
        store.agent_provider_live(waiting, claims, peer_uid=1000)
        store.agent_provider_live(waiting, claims, peer_uid=1000)
        state = store.agent_states()[task.task_id]
        self.assertEqual(state.status, "waiting")
        self.assertIsNotNone(state.lease)
        request = {"task_id": task.task_id, "question_id": q["question_id"], "text": "Layout B"}
        with self.assertRaises(AiLinkError):
            store.agent_family_answer(request, claims, peer_uid=1000)
        coordinator = {**claims, "purpose": "standing-submitter"}
        store.agent_family_answer(request, coordinator, peer_uid=1000)
        store.agent_family_answer(request, coordinator, peer_uid=1000)
        saved = store.agent_family_read("family_messages", {"task_id": task.task_id}, coordinator)
        self.assertEqual(saved["answers"][0]["answer"], "Layout B")
        self.assertEqual(saved["answers"][0]["delivery"], "saved")
        with self.assertRaises(AiLinkError):
            store.agent_family_answer({**request, "text": "Other"}, coordinator, peer_uid=1000)
        response = store.agent_provider_live(waiting, claims, peer_uid=1000)
        self.assertEqual(response["answers"], [{"question_id": q["question_id"], "text": "Layout B"}])
        self.assertEqual(store.agent_states()[task.task_id].status, "running")
        continued = {**observation, "turn_id": "turn-2", "questions": [], "answer_ids": [q["question_id"]]}
        self.assertEqual(store.agent_provider_live(continued, claims, peer_uid=1000)["answers"], [])
        store.agent_provider_live(continued, claims, peer_uid=1000)
        self.assertEqual(store.agent_states()[task.task_id].attempt, task.attempt)
        delivered = store.agent_family_read("family_messages", {"task_id": task.task_id}, coordinator)
        self.assertEqual(delivered["answers"][0]["delivery"], "accepted")
        self.assertGreater(delivered["answers"][0]["delivered_seq"], 0)

    def test_coordinator_cannot_approve_scope_expansion(self):
        from fleet_marshal.util import question_id
        store, task, claims, observation = self.started_store()
        q = {"question_id": question_id("Delete?", "round-1"),
             "text": "Delete?", "kind": "destructive_request", "asked_by": "codex"}
        store.agent_provider_live({**observation, "phase": "waiting", "questions": [q]}, claims, peer_uid=1000)
        with self.assertRaises(AiLinkError):
            store.agent_family_answer({"task_id": task.task_id, "question_id": q["question_id"], "text": "yes"},
                                      {**claims, "purpose": "standing-submitter"}, peer_uid=1000)

    def test_plain_answer_cannot_change_file_scope_or_execution_binding(self):
        import copy
        from fleet_marshal.util import question_id
        store, task, claims, observation = self.started_store()
        before = copy.deepcopy(store.agent_states()[task.task_id].packet)
        q = {'question_id': question_id('May I edit extra.sql?', 'scope-round'),
             'text': 'May I edit extra.sql?', 'kind': 'clarification', 'asked_by': 'codex'}
        waiting = {**observation, 'phase': 'waiting', 'questions': [q]}
        store.agent_provider_live(waiting, claims, peer_uid=1000)
        text = 'Yes, add extra.sql to scope and edit it'
        store.agent_family_answer({'task_id': task.task_id, 'question_id': q['question_id'],
            'text': text}, {**claims, 'purpose': 'standing-submitter'}, peer_uid=1000)
        delivered = store.agent_provider_live(waiting, claims, peer_uid=1000)
        self.assertEqual(delivered['answers'], [{'question_id': q['question_id'], 'text': text}])
        after = store.agent_states()[task.task_id]
        self.assertEqual(after.packet, before)
        self.assertEqual(after.attempt, task.attempt)

    def started_store(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)
        engine.execute(task.task_id, self.executor(**{
            "codex-start": CommandOutcome(0, self.accepted_bytes(engine, task)),
            "codex-get": CommandOutcome(69, b"", b"not ready"),
            "codex-status": CommandOutcome(0, self.running_bytes(engine, task)),
        }))
        task = engine.task(task.task_id)
        self.assertEqual(task.status, "running", task.failure)
        store = load_controld().ControlStore(self.root / "live.sqlite3")
        self.addCleanup(store.close)
        for record in engine.ledger.read_verified():
            store.append(event=record["event"], task_id=record["task_id"], payload=record["payload"],
                         idempotency_key=record["idempotency_key"], peer_uid=0, role="unrestricted")
        claims = {"task_id": task.task_id, "purpose": "managed-provider", "principal": f"codex@{CODEX_MAC}",
                  "attempt": task.attempt, "packet_sha256": task.packet_sha256}
        observation = {"attempt": task.attempt, "thread_id": "thread-1", "turn_id": "turn-1",
                       "phase": "running", "activity": "Starting", "deliveries": {}}
        return store, task, claims, observation

    def test_live_input_delivery_roundtrip_and_late_refusal(self):
        store, task, claims, observation = self.started_store()
        store.agent_provider_live(observation, claims, peer_uid=1000)
        identifier = "areq-" + "a" * 32
        response = store.agent_family_tell({"task_id": task.task_id, "text": "Details\nSecond line"},
                                          claims, peer_uid=1000, request_id=identifier)
        self.assertEqual(response["status"], "saved")
        pending = store.agent_provider_live(observation, claims, peer_uid=1000)
        self.assertEqual(pending["inputs"][0]["request_id"], identifier)
        self.assertFalse(pending["inputs"][0]["initial"])
        observation["deliveries"] = {identifier: "accepted"}
        self.assertEqual(store.agent_provider_live(observation, claims, peer_uid=1000)["inputs"], [])
        observation["deliveries"] = {}
        self.assertEqual(store.agent_provider_live(observation, claims, peer_uid=1000)["inputs"], [])
        self.assertEqual(store.agent_states()[task.task_id].inputs[identifier]["delivery"], "accepted")
        observation["phase"] = "completed"
        store.agent_provider_live(observation, claims, peer_uid=1000)
        with self.assertRaises(AiLinkError):
            store.agent_family_tell({"task_id": task.task_id, "text": "Too late"}, claims,
                                   peer_uid=1000, request_id="areq-" + "b" * 32)
        # Replay of the already saved request remains idempotent even now.
        store.agent_family_tell({"task_id": task.task_id, "text": "Details\nSecond line"},
                               claims, peer_uid=1000, request_id=identifier)

    def test_other_attempt_principal_or_packet_cannot_publish_live_state(self):
        store, task, claims, observation = self.started_store()
        for change in ({"attempt": 99}, {"principal": f"claude@{COORDINATOR}"},
                       {"packet_sha256": "f" * 64}, {"purpose": "child"}):
            with self.assertRaises(AiLinkError):
                store.agent_provider_live(observation, {**claims, **change}, peer_uid=1000)
        self.assertIsNone(store.agent_states()[task.task_id].live)

    def test_interrupt_is_not_cancellation_and_cannot_change_turn(self):
        store, task, claims, observation = self.started_store()
        store.agent_provider_live(observation, claims, peer_uid=1000)
        response = store.agent_family_tell({"task_id": task.task_id}, claims, peer_uid=1000,
                                          request_id="areq-" + "c" * 32, operation="interrupt")
        self.assertEqual(response["message"]["operation"], "interrupt")
        self.assertEqual(store.agent_states()[task.task_id].status, "running")
        with self.assertRaises(AiLinkError):
            store.agent_provider_live({**observation, "turn_id": "other-turn"}, claims, peer_uid=1000)
