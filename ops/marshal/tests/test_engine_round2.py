"""Admission execution failures do not consume retries or expose credentials."""
import contextlib
import errno
import json
import subprocess
import sys
import tempfile
from unittest import mock

from fleet_marshal.adapters import CommandOutcome, LiveExecutor
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.engine import admission_failure_detail
from fleet_marshal.errors import UnavailableError
from .harness import TempCase
from . import test_admission_retries as retries
from .test_inherited_delegation import FakeExecutor


class EngineAdmissionRound2Tests(TempCase):
    def setUp(self):
        super().setUp()
        retries.remote.configure_remote_registry(self)
        self.server = retries.inherited.load_controld()
        self.store = self.server.ControlStore(self.root / 'remote.sqlite3', registry=self.registry)
        self.addCleanup(self.store.close)
        self.gateway = retries.load_agent_gateway()
        self.key = b'fixture-key' * 4

    call = retries.AdmissionRetryTests.call
    pending = retries.AdmissionRetryTests.pending
    engine = retries.AdmissionRetryTests.engine

    def submit(self, *, target_host=CODEX_MAC, **overrides):
        return retries.AdmissionRetryTests.submit(self, target_host=target_host, **overrides)

    def test_os_resource_errors_defer_without_refusal_history(self):
        for number in (errno.EAGAIN, errno.ENOMEM, errno.ENOSPC):
            with self.subTest(errno=number):
                task = self.pending()
                admission = self.store.agent_admission_claim(source_host=COORDINATOR)
                executor = mock.Mock()
                executor.run.side_effect = OSError(number, 'source probe resources unavailable')
                with self.assertRaises(UnavailableError):
                    self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
                row = self.store.connection.execute(
                    'SELECT state, refusal FROM agent_admissions WHERE task_id=?', (task,)
                ).fetchone()
                self.assertEqual(row[0], 'pending')
                self.assertIn('source probe resources unavailable', row[1])
                self.assertEqual(self.store.connection.execute(
                    'SELECT count(*) FROM agent_admission_refusals WHERE task_id=?', (task,)
                ).fetchone()[0], 0)

    def test_programming_errors_still_refuse(self):
        for error_type in (KeyError, ValueError, TypeError):
            with self.subTest(error_type=error_type):
                task = self.pending()
                admission = self.store.agent_admission_claim(source_host=COORDINATOR)
                executor = mock.Mock()
                executor.run.side_effect = error_type('invalid source proof')
                result = self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
                self.assertEqual(result.status, 'refused')
                self.assertEqual(self.store.connection.execute(
                    'SELECT count(*) FROM agent_admission_refusals WHERE task_id=?', (task,)
                ).fetchone()[0], 1)

    def test_credential_diagnostics_are_withheld_from_response_and_database(self):
        diagnostics = (
            'Authorization: Bearer abc123',
            'https://host.invalid/repo?access_token=abc123',
            'https://host.invalid/repo?a=1&token=abc123&b=2',
            'token=abc123',
            'user:secret@host.invalid',
            'https://user:sec/ret@host.invalid/repo',
        )
        for code in (65, 255):
            for diagnostic in diagnostics:
                with self.subTest(code=code, diagnostic=diagnostic):
                    task = self.pending()
                    admission = self.store.agent_admission_claim(source_host=COORDINATOR)
                    executor = FakeExecutor(handler=lambda _: CommandOutcome(
                        code, stderr=('fatal: ' + diagnostic).encode()))
                    if code == 65:
                        result = self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
                        detail = result.detail
                        expected = 'source endpoint refused the exact repository/base'
                    else:
                        with self.assertRaises(UnavailableError) as raised:
                            self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
                        detail = str(raised.exception)
                        expected = 'source endpoint attestation is unavailable'
                    self.assertEqual(detail, expected)
                    self.assertEqual(self.call('family_status', {'task_id': task})['refusal'], expected)
                    row = self.store.connection.execute(
                        'SELECT refusal FROM agent_admissions WHERE task_id=?', (task,)
                    ).fetchone()
                    self.assertEqual(row[0], expected)

    def test_secret_detection_precedes_byte_truncation(self):
        diagnostic = 'я' * 128 + ' ?access_token=abc123'
        self.assertEqual(admission_failure_detail(diagnostic),
                         'source endpoint attestation is unavailable')

    def test_transport_cooldown_is_not_a_source_attempt(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        engine = self.engine()
        engine.control.defer_agent_admission = mock.Mock(return_value={'state': 'pending'})
        executor = FakeExecutor(handler=lambda _: CommandOutcome(
            69, stderr=b'shared host transport cooldown', transport_wait=True))
        with self.assertRaises(UnavailableError):
            engine.process_agent_admission(COORDINATOR, executor, admission=admission)
        engine.control.defer_agent_admission.assert_called_once_with(
            task, admission['claim_nonce'], 'shared host transport cooldown', attempted=False)

    def test_oversized_stderr_is_fast_and_wholly_withheld(self):
        script = """
import json
from fleet_marshal.engine import admission_failure_detail
long_line = 'x' * (4 * 1024 * 1024)
values = (long_line, long_line.encode(),
          long_line + ' ?access_token=abc123',
          (long_line + ' ?access_token=abc123').encode())
print(json.dumps([admission_failure_detail(value) for value in values]))
"""
        result = subprocess.run(
            [sys.executable, '-c', script], capture_output=True, text=True,
            timeout=3, check=True)
        self.assertEqual(json.loads(result.stdout),
                         ['source endpoint attestation is unavailable'] * 4)

    def test_old_admission_prelaunch_resource_errors_are_not_attempts(self):
        for stage in ('resolve', 'first_capture', 'second_capture', 'popen'):
            for number in (errno.ENOSPC, errno.EAGAIN, errno.ENOMEM):
                with self.subTest(stage=stage, errno=number):
                    task = self.pending()
                    admission = self.store.agent_admission_claim(source_host=COORDINATOR)
                    self.store.connection.execute(
                        "UPDATE agent_admissions SET created_at='2000-01-01T00:00:00Z',"
                        " refusal='last source outage' WHERE task_id=?", (task,))
                    engine = self.engine()
                    engine.control.defer_agent_admission = lambda task, nonce, detail, **kwargs: (
                        self.store.agent_admission_defer(
                            task_id=task, claim_nonce=nonce, detail=detail, **kwargs))
                    executor = LiveExecutor()
                    error = OSError(number, 'local resources unavailable')
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(mock.patch.object(
                            executor, 'resolve', return_value=sys.executable,
                            side_effect=error if stage == 'resolve' else None))
                        popen = stack.enter_context(mock.patch('fleet_marshal.adapters.base.subprocess.Popen'))
                        capture = None
                        if stage == 'popen':
                            popen.side_effect = error
                        elif stage != 'resolve':
                            if stage == 'second_capture':
                                capture = stack.enter_context(tempfile.TemporaryFile())
                            stack.enter_context(mock.patch(
                                'fleet_marshal.adapters.base.tempfile.TemporaryFile',
                                side_effect=[capture, error] if capture else error))
                        with self.assertRaises(UnavailableError):
                            engine.process_agent_admission(COORDINATOR, executor, admission=admission)
                        if stage != 'popen':
                            popen.assert_not_called()
                        if capture is not None:
                            self.assertTrue(capture.closed)
                    self.assertEqual(self.store.connection.execute(
                        'SELECT state, refusal FROM agent_admissions WHERE task_id=?', (task,)
                    ).fetchone(), ('pending', 'last source outage'))
                    self.assertEqual(self.store.connection.execute(
                        'SELECT count(*) FROM agent_admission_refusals WHERE task_id=?', (task,)
                    ).fetchone()[0], 0)

    def test_old_admission_error_after_launch_remains_an_attempt(self):
        task = self.pending()
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.store.connection.execute(
            "UPDATE agent_admissions SET created_at='2000-01-01T00:00:00Z' WHERE task_id=?", (task,))
        executor = LiveExecutor()
        process = mock.Mock()
        process.wait.side_effect = OSError(errno.ENOMEM, 'wait resources unavailable')
        with mock.patch.object(executor, 'resolve', return_value=sys.executable), \
                mock.patch('fleet_marshal.adapters.base.subprocess.Popen', return_value=process), \
                mock.patch.object(executor, '_terminate') as terminate:
            result = self.engine().process_agent_admission(COORDINATOR, executor, admission=admission)
        terminate.assert_called_once_with(process)
        self.assertEqual(result.status, 'refused')
        self.assertIn('wait resources unavailable', result.detail)
        self.assertEqual(self.store.connection.execute(
            'SELECT count(*) FROM agent_admission_refusals WHERE task_id=?', (task,)
        ).fetchone()[0], 1)
