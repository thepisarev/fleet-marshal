"""Source admission failures remain bounded, visible and retryable."""
import datetime as dt
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlunsplit

from fleet_marshal.adapters import CommandOutcome
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.engine import Engine
from fleet_marshal.errors import AiLinkError, ForbiddenError, UnavailableError
from .harness import TempCase
from . import test_inherited_delegation as inherited
from .test_endpoints import load_agent_gateway
from . import test_remote_sessions as remote
from .test_inherited_delegation import FakeExecutor


AUTHENTICATED_FIXTURE_URL = urlunsplit(('https', 'username:password@example.com', '/repo', '', ''))


class AdmissionRetryTests(TempCase):
    def setUp(self):
        super().setUp()
        remote.configure_remote_registry(self)
        self.server = inherited.load_controld()
        self.store = self.server.ControlStore(self.root / 'remote.sqlite3', registry=self.registry)
        self.addCleanup(self.store.close)
        self.gateway = load_agent_gateway()
        self.key = b'fixture-key' * 4

    call = remote.RemoteSessionTests.call
    submit = remote.RemoteSessionTests.submit

    def pending(self):
        self.store.agent_source_attestor = None
        self.pending_count = getattr(self, "pending_count", 0) + 1
        response = self.submit(prompt=f"Admission {self.pending_count}")
        self.assertTrue(response['ok'], response)
        return response['task']['task_id']

    def engine(self):
        engine = object.__new__(Engine)
        engine.registry = self.registry
        engine.control = SimpleNamespace(
            refuse_agent_admission=lambda task, nonce, detail: self.store.agent_admission_refuse(
                task_id=task, claim_nonce=nonce, detail=detail),
            defer_agent_admission=lambda task, nonce, detail: self.store.agent_admission_defer(
                task_id=task, claim_nonce=nonce, detail=detail))
        return engine

    def test_endpoint_failures_keep_last_stderr_line_without_url_credentials(self):
        for code in (65, 255):
            with self.subTest(code=code):
                task = self.pending()
                admission = self.store.agent_admission_claim(source_host=COORDINATOR)
                stderr = f'earlier output\n  fatal: {AUTHENTICATED_FIXTURE_URL} unreachable\n \n'.encode()
                executor = FakeExecutor(handler=lambda _: CommandOutcome(code, stderr=stderr))
                if code == 65:
                    outcome = self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
                    self.assertEqual(outcome.status, 'refused')
                else:
                    with self.assertRaises(UnavailableError):
                        self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
                response = self.call('family_status', {'task_id': task})
                self.assertEqual(response['refusal'], 'fatal: https://example.com/repo unreachable')

    def test_endpoint_reason_is_one_line_at_most_256_utf8_bytes(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        executor = FakeExecutor(handler=lambda _: CommandOutcome(65, stderr=('first\n' + 'я' * 200 + '\n').encode()))
        self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
        reason = self.call('family_status', {'task_id': task})['refusal']
        self.assertEqual(reason, 'я' * 128)

    def test_source_lookup_failure_records_refusal(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        with mock.patch.object(self.registry, 'admission_source', side_effect=AiLinkError('source mapping disappeared')):
            outcome = self.engine().process_agent_admission(COORDINATOR, admission=admission)
        self.assertEqual(outcome.status, 'refused')
        self.assertEqual(self.call('family_status', {'task_id': task})['refusal'], 'source mapping disappeared')

    def test_deferral_after_30_minutes_uses_refusal_history(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.connection.execute("UPDATE agent_admissions SET created_at='2000-01-01T00:00:00Z' WHERE task_id=?", (task,))
        result = self.store.agent_admission_defer(task_id=task, claim_nonce=admission['claim_nonce'], detail='last source failure')
        self.assertEqual(result['state'], 'refused')
        self.assertEqual(self.store.connection.execute('SELECT detail FROM agent_admission_refusals WHERE task_id=?', (task,)).fetchone()[0], 'last source failure')
        self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))

    def test_defer_timeout_is_returned_as_terminal_engine_outcome(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.connection.execute("UPDATE agent_admissions SET created_at='2000-01-01T00:00:00Z' WHERE task_id=?", (task,))
        executor = FakeExecutor(handler=lambda _: CommandOutcome(255, stderr=b'connection refused'))
        result = self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
        self.assertEqual(result.status, 'refused')
        self.assertEqual(result.detail, 'connection refused')

    def test_retry_backoff_is_5_10_20_40_60_seconds(self):
        task = self.pending()
        start = 1800000000
        stamp = lambda value: dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat()
        self.store.connection.execute('UPDATE agent_admissions SET created_at=? WHERE task_id=?', (stamp(start), task))
        moment = start
        for delay in (5, 10, 20, 40, 60, 60):
            with self.subTest(delay=delay, moment=moment):
                with mock.patch.object(self.server.time, 'time', return_value=moment), mock.patch.object(self.server, 'now_iso', return_value=stamp(moment)):
                    admission = self.store.agent_admission_claim(source_host=COORDINATOR)
                    self.assertIsNotNone(admission)
                    self.store.agent_admission_defer(task_id=task, claim_nonce=admission['claim_nonce'], detail='unavailable')
                with mock.patch.object(self.server.time, 'time', return_value=moment + delay - 1), mock.patch.object(self.server, 'now_iso', return_value=stamp(moment + delay - 1)):
                    self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))
                moment += delay

    def test_stale_defer_cannot_refuse_new_claim(self):
        task = self.pending()
        self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.connection.execute("UPDATE agent_admissions SET created_at='2000-01-01T00:00:00Z' WHERE task_id=?", (task,))
        with self.assertRaises(ForbiddenError):
            self.store.agent_admission_defer(task_id=task, claim_nonce='wrong', detail='stale')
        self.assertEqual(self.call('family_status', {'task_id': task})['task']['status'], 'preflighting')

    def test_pending_get_explains_source_check_with_reason(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.agent_admission_defer(task_id=task, claim_nonce=admission['claim_nonce'], detail='source offline')
        response = self.call('family_result', {'task_id': task})
        self.assertFalse(response['ok'])
        self.assertIn('задача ещё на проверке источника', response['error'])
        self.assertIn('source offline', response['error'])
        foreign = self.call('family_result', {'task_id': task}, nonce='b' * 64)
        self.assertNotIn('source offline', foreign['error'])
        self.assertIn('--all-mine', foreign['error'])

    def test_list_includes_pending_refusal(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.agent_admission_defer(task_id=task, claim_nonce=admission['claim_nonce'], detail='source offline')
        response = self.call('children', {'own_session': True})
        self.assertEqual(response['children'][0]['refusal'], 'source offline')

    def test_redaction_happens_before_byte_limit(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        prefix = 'я' * 110 + ' '
        reason = f'{prefix}{AUTHENTICATED_FIXTURE_URL} unavailable'
        executor = FakeExecutor(handler=lambda _: CommandOutcome(65, stderr=reason.encode()))
        self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
        actual = self.call('family_status', {'task_id': task})['refusal']
        expected = (prefix + 'https://example.com/repo unavailable').encode()[:256].decode('utf-8', 'ignore')
        self.assertEqual(actual, expected)
        self.assertNotIn('username', actual)
        self.assertNotIn('password', actual)

    def test_child_list_includes_pending_refusal(self):
        root = self.submit()['task']['task_id']
        self.store.agent_source_attestor = None
        response = self.call('submit_prepared', {'request_id': 'pending-child', 'intent': {
            'parent_task_id': root, 'mode': 'review', 'target_agent': 'codex', 'target_host': CODEX_MAC,
            'execution_profile': 'sol6-investigate-v1', 'scope': ['src'], 'prompt': 'Review child'}})
        self.assertTrue(response['ok'], response)
        task = response['task']['task_id']
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.agent_admission_defer(task_id=task, claim_nonce=admission['claim_nonce'], detail='source offline')
        listed = self.call('children', {'task_id': root})
        child = next(item for item in listed['children'] if item['task_id'] == task)
        self.assertEqual(child['refusal'], 'source offline')

    def test_refused_get_explains_final_reason(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.agent_admission_refuse(task_id=task, claim_nonce=admission['claim_nonce'], detail='invalid base')
        response = self.call('family_result', {'task_id': task})
        self.assertFalse(response['ok'])
        self.assertIn('подача задачи отклонена: invalid base', response['error'])

    def test_pending_get_sanitizes_historical_diagnostic(self):
        task = self.pending()
        self.store.connection.execute('UPDATE agent_admissions SET refusal=? WHERE task_id=?',
            (f'earlier\nsource\x1b\x07 offline: {AUTHENTICATED_FIXTURE_URL}\n', task))
        response = self.call('family_result', {'task_id': task})
        self.assertIn('source offline: https://example.com/repo', response['error'])
        self.assertNotIn('earlier', response['error'])
        self.assertNotIn('\x1b', response['error'])
        self.assertNotIn('\x07', response['error'])
        self.assertNotIn('password', response['error'])

    def test_endpoint_diagnostic_drops_control_characters(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        executor = FakeExecutor(handler=lambda _: CommandOutcome(65, stderr=b'source\x1b\x07 offline'))
        outcome = self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
        self.assertEqual(outcome.detail, 'source offline')
        self.assertEqual(self.call('family_status', {'task_id': task})['refusal'], 'source offline')
