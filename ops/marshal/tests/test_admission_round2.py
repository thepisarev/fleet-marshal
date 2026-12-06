"""Admission generation deadlines and non-attempt queue deferrals."""
import datetime as dt
import json
import socket
import threading
from unittest import mock

from fleet_marshal.broker import BrokerBackend
from fleet_marshal.core_profile import COORDINATOR
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import ForbiddenError
from fleet_marshal.registry import load_registry
from fleet_marshal.scheduler import Scheduler
from fleet_marshal.util import canonical_json
from .harness import BASE_SHA, TempCase
from . import test_inherited_delegation as inherited


def stamp(moment):
    return dt.datetime.fromtimestamp(moment, dt.timezone.utc).isoformat()


class AdmissionRoundTwoTests(TempCase):
    def setUp(self):
        super().setUp()
        self.server = inherited.load_controld(pending_admissions=True)
        self.store = self.server.ControlStore(
            self.root / 'round2.sqlite3', registry=load_registry(self.registry_path))
        self.addCleanup(self.store.close)
        self.request = {'intent': {
            'mode': 'review', 'target_agent': 'claude', 'prompt': 'Review admission retry.',
            'repo': 'demo', 'base_sha': BASE_SHA, 'standing_root': True,
            'dedupe_key': 'round-two-admission'}, 'request_id': 'areq-' + 'a' * 32}

    def submit(self, request=None):
        return self.store.agent_submit_prepared(
            request or self.request, peer_uid=1001, claims=None, key=b'k' * 32,
            source_principal=f'claude@{COORDINATOR}')

    def pending(self):
        return self.submit()['task']['task_id']

    def age(self, task, *, created=1800000000, claimed=None, refusal=None):
        self.store.connection.execute(
            'UPDATE agent_admissions SET created_at=?,claimed_at=COALESCE(?,claimed_at),refusal=? WHERE task_id=?',
            (stamp(created), stamp(claimed) if claimed else None, refusal, task))

    def test_reopening_refusal_starts_fresh_deadline_and_keeps_history(self):
        task = self.pending()
        claim = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.agent_admission_refuse(task_id=task, claim_nonce=claim['claim_nonce'], detail='old refusal')
        self.age(task)
        with mock.patch.object(self.server.time, 'time', return_value=1800003600), \
                mock.patch.object(self.server, 'now_iso', return_value=stamp(1800003600)):
            response = self.submit({**self.request, 'request_id': 'areq-' + 'b' * 32})
            self.assertTrue(response['rearmed'])
            claim = self.store.agent_admission_claim(source_host=COORDINATOR)
            deferred = self.store.agent_admission_defer(
                task_id=task, claim_nonce=claim['claim_nonce'], detail='temporary outage')
        self.assertEqual(deferred['state'], 'pending')
        self.assertEqual(self.submit()['refusal'], 'old refusal')
        self.assertEqual(self.store.connection.execute(
            'SELECT detail FROM agent_admission_refusals WHERE task_id=?', (task,)).fetchall(), [('old refusal',)])

    def test_non_attempt_defer_preserves_reason_and_does_not_expire(self):
        for index, reason in enumerate((None, 'source connection refused')):
            with self.subTest(reason=reason):
                self.request['intent']['dedupe_key'] = f'non-attempt-{index}'
                self.request['request_id'] = f'non-attempt-{index}'
                task = self.pending()
                claim = self.store.agent_admission_claim(source_host=COORDINATOR)
                self.assertEqual(claim['task_id'], task)
                self.age(task, refusal=reason)
                with mock.patch.object(self.server.time, 'time', return_value=1800003600):
                    result = self.store.agent_admission_defer(
                        task_id=task, claim_nonce=claim['claim_nonce'],
                        detail='scheduler stopped', attempted=False)
                self.assertEqual(result['state'], 'pending')
                self.assertEqual(self.store.connection.execute(
                    'SELECT refusal FROM agent_admissions WHERE task_id=?', (task,)).fetchone()[0], reason)
                self.assertEqual(self.store.connection.execute(
                    'SELECT COUNT(*) FROM agent_admission_refusals WHERE task_id=?', (task,)).fetchone()[0], 0)

    def test_expired_claim_past_deadline_records_final_refusal(self):
        for index, reason in enumerate(('last source outage', None)):
            with self.subTest(reason=reason):
                self.request['intent']['dedupe_key'] = f'expired-{index}'
                self.request['request_id'] = f'expired-{index}'
                task = self.pending()
                claim = self.store.agent_admission_claim(source_host=COORDINATOR)
                self.assertEqual(claim['task_id'], task)
                self.age(task, claimed=1800000200, refusal=reason)
                with mock.patch.object(self.server.time, 'time', return_value=1800003600), \
                        mock.patch.object(self.server, 'now_iso', return_value=stamp(1800003600)):
                    self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))
                state, detail = self.store.connection.execute(
                    'SELECT state,refusal FROM agent_admissions WHERE task_id=?', (task,)).fetchone()
                self.assertEqual(state, 'refused')
                self.assertEqual(detail, reason or 'source attestation claim expired')
                self.assertEqual(self.submit()['refusal'], detail)
                self.assertEqual(self.store.connection.execute(
                    'SELECT detail FROM agent_admission_refusals WHERE task_id=?', (task,)).fetchall(), [(detail,)])

    def test_expired_claim_within_deadline_remains_pending(self):
        task = self.pending()
        self.store.agent_admission_claim(source_host=COORDINATOR)
        self.age(task, claimed=1800000001, refusal='last source outage')
        with mock.patch.object(self.server.time, 'time', return_value=1800000400), \
                mock.patch.object(self.server, 'now_iso', return_value=stamp(1800000400)):
            self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))
        self.assertEqual(self.store.connection.execute(
            'SELECT state,refusal FROM agent_admissions WHERE task_id=?', (task,)).fetchone(),
            ('pending', 'last source outage'))

    def test_non_attempt_defer_still_checks_nonce(self):
        task = self.pending()
        self.store.agent_admission_claim(source_host=COORDINATOR)
        with self.assertRaises(ForbiddenError):
            self.store.agent_admission_defer(
                task_id=task, claim_nonce='stale', detail='scheduler stopped', attempted=False)

    def test_server_preserves_non_attempt_flag_and_last_source_reason(self):
        task = self.pending()
        claim = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.age(task, created=946684800, refusal='last source outage')
        client, server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        worker = threading.Thread(target=self.server._serve_connection,
            args=(server, self.store, 1001, 'runner', None, None))
        worker.start()
        try:
            client.sendall(canonical_json({'op': 'agent_admission_defer',
                'task_id': task, 'claim_nonce': claim['claim_nonce'],
                'detail': 'scheduler stopped', 'attempted': False}) + b'\n')
            client.shutdown(socket.SHUT_WR)
            with client.makefile('rb') as stream:
                result = json.loads(stream.readline())
        finally:
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result['state'], 'pending')
        self.assertEqual(self.store.connection.execute(
            'SELECT refusal FROM agent_admissions WHERE task_id=?', (task,)).fetchone()[0],
            'last source outage')

    def test_broker_transports_non_attempt_flag(self):
        broker = BrokerBackend(self.root / 'unused.sock', role='runner')
        with mock.patch.object(broker, '_call', return_value={'ok': True}) as call:
            broker.defer_agent_admission('task', 'nonce', 'scheduler stopped', attempted=False)
        self.assertIs(call.call_args.args[0]['attempted'], False)


class AdmissionSchedulerRoundTwoTests(TempCase):
    def test_thread_start_failure_is_not_an_attestation_attempt(self):
        engine = self.engine()
        engine.control = BrokerBackend(self.root / 'unused.sock', role='runner')
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], interval=0)
        with mock.patch.object(engine.control, 'claim_agent_admission',
                               return_value={'task_id': 'task', 'claim_nonce': 'nonce'}), \
                mock.patch.object(engine.control, 'defer_agent_admission') as defer, \
                mock.patch('fleet_marshal.scheduler.threading.Thread.start', side_effect=RuntimeError('no thread')), \
                mock.patch.object(scheduler, '_coalesced_snapshot', return_value={}), \
                mock.patch.object(scheduler, '_record'):
            scheduler._agent_admission_loop(COORDINATOR, 1)
        defer.assert_called_once_with('task', 'nonce', 'source scheduler could not start attestation', attempted=False)
