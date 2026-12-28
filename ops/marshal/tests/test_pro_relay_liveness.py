"""A single failed registration must not strand the listening socket."""
import json
import errno
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import signal
import runpy
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from .test_endpoints import CODEX_ENDPOINT, load_pro_agent_relayd


class RegistrationLivenessTests(unittest.TestCase):
    def test_process_inventory_is_unpublished_before_resolving_waiters(self):
        module = load_pro_agent_relayd()
        for success in (True, False):
            pending = Mock()
            def resolved(*args):
                self.assertIsNone(module._managed_inventory_pending)
            pending.set_result.side_effect = resolved
            pending.set_exception.side_effect = resolved
            with patch.object(module, "Future", return_value=pending), \
                 patch.object(module.subprocess, "run", return_value=Mock(returncode=0 if success else 1, stdout=b"fresh")):
                if success:
                    self.assertEqual(module.managed_process_inventory(), b"fresh")
                    pending.set_result.assert_called_once()
                else:
                    with self.assertRaises(module.AiLinkError):
                        module.managed_process_inventory()
                    pending.set_exception.assert_called_once()

    def test_follower_timeout_is_not_socket_accept_timeout(self):
        module = load_pro_agent_relayd()
        pending = Mock()
        pending.result.side_effect = module.FutureTimeout()
        with patch.object(module, "_managed_inventory_pending", pending), \
             patch.object(module.subprocess, "run") as run:
            with self.assertRaisesRegex(module.AiLinkError, "inventory timed out"):
                module.managed_process_inventory()
            run.assert_not_called()

    def test_overlapping_process_scans_share_one_command_but_next_scan_is_fresh(self):
        module = load_pro_agent_relayd()
        from concurrent.futures import Future, ThreadPoolExecutor
        pending = Future()
        entered, joined, release = threading.Event(), threading.Event(), threading.Event()
        original_result = pending.result
        def follower(*args, **kwargs):
            joined.set()
            return original_result(*args, **kwargs)
        def scan(*args, **kwargs):
            entered.set()
            if not release.wait(3):
                raise AssertionError("scan was not released")
            return Mock(returncode=0, stdout=b"100 1 501\n")
        with patch.object(module, "Future", return_value=pending), \
             patch.object(pending, "result", side_effect=follower), \
             patch.object(module.subprocess, "run", side_effect=scan) as run, \
             ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(module.managed_process_inventory)
            self.assertTrue(entered.wait(2))
            second = pool.submit(module.managed_process_inventory)
            try:
                self.assertTrue(joined.wait(2))
            finally:
                release.set()
            self.assertEqual(first.result(3), second.result(3))
            self.assertEqual(run.call_count, 1)
        self.assertIsNone(module._managed_inventory_pending)
        with patch.object(module.subprocess, "run", return_value=Mock(returncode=0, stdout=b"200 1 501\n")) as run:
            self.assertEqual(module.managed_process_inventory(), b"200 1 501\n")
            run.assert_called_once()

    def test_process_scan_failure_is_not_cached_or_treated_as_empty_inventory(self):
        module = load_pro_agent_relayd()
        with patch.object(module.subprocess, "run", side_effect=[
                Mock(returncode=1, stdout=b""), Mock(returncode=0, stdout=b"fresh")]):
            with self.assertRaises(module.AiLinkError):
                module.managed_process_inventory()
            self.assertIsNone(module._managed_inventory_pending)
            self.assertEqual(module.managed_process_inventory(), b"fresh")

    def test_database_reconciliation_only_cleans_unbound_valid_directories(self):
        module = load_pro_agent_relayd()
        task = 'task-11111111-1111-4111-8111-111111111111'
        relay = module.Relay(Mock(endpoint_uid=501), Mock())
        relay.store.active.return_value = [dict(task_id=task, attempt=2)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in (task + '-attempt-1', task + '-attempt-2', 'unrelated'):
                (root / name).mkdir()
            (root / (task + '-attempt-3')).symlink_to(root / 'unrelated')
            (root / (task + '-attempt-4')).write_text('not a directory')
            with patch('fleet_marshal.pg_test.ROOT', root), \
                 patch('fleet_marshal.pg_test.DatabaseBridge') as bridge, \
                 patch.object(module.STOP, 'is_set', return_value=False):
                relay._cleanup_abandoned_databases()
            bridge.assert_called_once_with(501, task, 1)
            self.assertTrue(bridge.return_value.cleanup_required)
            bridge.return_value.close.assert_called_once_with()

    def test_database_reconciliation_has_single_worker_and_backoff(self):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(endpoint_uid=501), Mock())
        with patch.object(module.threading, 'Thread') as thread, \
             patch.object(module.time, 'monotonic', return_value=100):
            relay.reconcile_databases()
            relay.reconcile_databases()
            thread.assert_called_once()
            thread.return_value.start.assert_called_once_with()
            self.assertEqual(relay.database_cleanup_after, 400)
        with patch.object(module.threading, 'Thread') as thread, \
             patch.object(module.time, 'monotonic', return_value=500):
            relay.reconcile_databases()  # Existing worker still alive.
            thread.assert_not_called()

    def test_database_stop_and_status_survive_gateway_outage_but_start_does_not(self):
        module = load_pro_agent_relayd()
        from fleet_marshal.agent_protocol import build_request
        row = dict(task_id='task-fixture', provider_pid=123, provider_start='birth')
        for action in ('start', 'stop', 'status'):
            with self.subTest(action=action):
                relay = module.Relay(Mock(endpoint_uid=501), Mock())
                relay.store.managed_audit_task.return_value = 'task-fixture'
                connection, database = MagicMock(), Mock()
                database.call.return_value = {'ok': True, 'state': 'stopped'}
                with patch.object(module, 'peer_credentials', return_value=(123, 501, 0)), \
                     patch.object(module, 'descendant', return_value=True), \
                     patch.object(module, 'peer_audit_session', return_value=1), \
                     patch.object(relay, '_renew_managed', side_effect=module.AiLinkError('gateway down')) as renew, \
                     patch.object(module, '_read_line', return_value=build_request('test_database', {'action': action})):
                    relay._managed_connection(connection, row, database)
                self.assertEqual(json.loads(connection.sendall.call_args.args[0])['ok'], action != 'start')
                if action == 'start':
                    database.call.assert_not_called()
                    renew.assert_called_once()
                else:
                    database.call.assert_called_once_with(action)
                    renew.assert_not_called()

    def test_manual_session_cannot_forward_database_request(self):
        module = load_pro_agent_relayd()
        from fleet_marshal.agent_protocol import build_request
        relay = module.Relay(Mock(manual_uid=501), Mock())
        relay.store.managed_audit_task.return_value = None
        relay.store.managed_session.return_value = None
        relay.store.active.return_value = []
        connection = MagicMock()
        with patch.object(module, 'peer_credentials', return_value=(123, 501, 0)), \
             patch.object(module, 'peer_audit_session', return_value=1), \
             patch.object(module, 'session_identity', return_value=(123, 'birth')), \
             patch.object(module, '_read_line', return_value=build_request(
                 'test_database', {'action': 'start'})), \
             patch.object(module, 'forward') as forward, patch.object(relay, '_renew_manual') as renew:
            relay.manual_connection(connection)
        reply = json.loads(connection.sendall.call_args.args[0])
        self.assertFalse(reply['ok'])
        self.assertIn('not a manual session', reply['error'])
        forward.assert_not_called()
        renew.assert_not_called()

    def test_database_routes_only_authenticated_bound_peer_locally(self):
        module = load_pro_agent_relayd()
        from fleet_marshal.agent_protocol import build_request
        row = dict(task_id='task-fixture', provider_pid=123, provider_start='birth')
        for uid, child, audit, allowed in ((501, True, 'task-fixture', True),
                (502, True, 'task-fixture', False), (501, False, 'task-fixture', False),
                (501, True, 'task-other', False)):
            with self.subTest(uid=uid, child=child, audit=audit):
                relay = module.Relay(Mock(endpoint_uid=501), Mock())
                relay.store.managed_audit_task.return_value = audit
                connection, database = MagicMock(), Mock()
                database.call.return_value = {'ok': True, 'state': 'stopped'}
                with patch.object(module, 'peer_credentials', return_value=(123, uid, 0)), \
                     patch.object(module, 'descendant', return_value=child), \
                     patch.object(module, 'peer_audit_session', return_value=1), \
                     patch.object(relay, '_renew_managed', return_value=row), \
                     patch.object(module, '_read_line', return_value=build_request(
                         'test_database', {'action': 'status'})), patch.object(module, 'forward') as forward:
                    relay._managed_connection(connection, row, database)
                self.assertEqual(json.loads(connection.sendall.call_args.args[0])['ok'], allowed)
                if allowed:
                    database.call.assert_called_once_with('status')
                else:
                    database.call.assert_not_called()
                forward.assert_not_called()

    def test_database_rejects_malformed_action_without_calling_helper(self):
        module = load_pro_agent_relayd()
        from fleet_marshal.agent_protocol import build_request
        relay = module.Relay(Mock(endpoint_uid=501), Mock())
        row = dict(task_id='task-fixture', provider_pid=123, provider_start='birth')
        relay.store.managed_audit_task.return_value = 'task-fixture'
        for action in ([], {}, None, 123, 'execute'):
            with self.subTest(action=action):
                connection, database = MagicMock(), Mock()
                with patch.object(module, 'peer_credentials', return_value=(123, 501, 0)), \
                     patch.object(module, 'descendant', return_value=True), \
                     patch.object(module, 'peer_audit_session', return_value=1), \
                     patch.object(relay, '_renew_managed', return_value=row), \
                     patch.object(module, '_read_line', return_value=build_request(
                         'test_database', {'action': action})), patch.object(module, 'forward') as forward:
                    relay._managed_connection(connection, row, database)
                reply = json.loads(connection.sendall.call_args.args[0])
                self.assertFalse(reply['ok'])
                self.assertIn('only start, stop or status', reply['error'])
                database.call.assert_not_called()
                forward.assert_not_called()

    def test_boot_retention_preserves_legacy_and_same_boot_then_clears_credentials(self):
        module = load_pro_agent_relayd()
        first_boot = b'11111111-1111-4111-8111-111111111111'
        next_boot = b'22222222-2222-4222-8222-222222222222'
        with tempfile.TemporaryDirectory() as directory, patch.object(module, 'process_start', return_value='birth'), \
                patch.object(module, 'kernel_boot_identity', return_value=first_boot) as boot:
            path = Path(directory) / 'relay.sqlite3'
            store = module.RelayStore(path)
            store.reserve(task_id='task-fixture', attempt=1, payload='a'*64, project='fixture', token='token')
            store.remember_managed_session(uid=501, sid=12, start='old', task_id='task-fixture')
            store.remember_managed_audit_session(uid=501, audit_session=12, task_id='task-fixture')
            with store.connection:
                store.connection.execute("INSERT INTO manual_bindings VALUES (501,13,'birth','root','token','hash','principal',13,'request',0)")
                store.connection.execute("DELETE FROM relay_secrets WHERE name='kernel-boot-identity'")
            namespace_key = store.manual_namespace_key
            store.close()
            tables = ('managed_bindings', 'manual_bindings', 'managed_session_tombstones', 'managed_audit_tombstones')
            for _ in range(2):  # legacy migration, then daemon restart in same boot
                store = module.RelayStore(path)
                for table in tables:
                    self.assertEqual(store.connection.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0], 1)
                store.close()
            boot.return_value = next_boot
            store = module.RelayStore(path)
            for table in tables:
                self.assertEqual(store.connection.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0], 0)
            self.assertEqual(store.manual_namespace_key, namespace_key)
            self.assertEqual(store.connection.execute("SELECT value FROM relay_secrets WHERE name='kernel-boot-identity'").fetchone()[0], next_boot)
            store.close()

    def test_boot_cleanup_failure_rolls_back_deletes_and_marker(self):
        module = load_pro_agent_relayd()
        old = b'11111111-1111-4111-8111-111111111111'
        new = b'22222222-2222-4222-8222-222222222222'
        with tempfile.TemporaryDirectory() as directory, patch.object(module, 'process_start', return_value='birth'), \
                patch.object(module, 'kernel_boot_identity', return_value=old) as boot:
            path = Path(directory) / 'relay.sqlite3'
            store = module.RelayStore(path)
            store.remember_managed_session(uid=501, sid=12, start='old', task_id='task-fixture')
            store.remember_managed_audit_session(uid=501, audit_session=12, task_id='task-fixture')
            with store.connection:
                store.connection.execute("CREATE TRIGGER fail_cleanup BEFORE DELETE ON managed_audit_tombstones BEGIN SELECT RAISE(ABORT,'fixture'); END")
            boot.return_value = new
            with self.assertRaises(sqlite3.IntegrityError):
                module.RelayStore(path)
            self.assertEqual(store.connection.execute('SELECT COUNT(*) FROM managed_session_tombstones').fetchone()[0], 1)
            self.assertEqual(store.connection.execute("SELECT value FROM relay_secrets WHERE name='kernel-boot-identity'").fetchone()[0], old)
            store.close()

    def test_missing_kernel_boot_identity_does_not_open_store(self):
        module = load_pro_agent_relayd()
        with patch.object(module, 'kernel_boot_identity', side_effect=module.AiLinkError('unavailable')), \
                patch.object(module.sqlite3, 'connect') as connect:
            with self.assertRaises(module.AiLinkError):
                module.RelayStore(Path('/unused'))
            connect.assert_not_called()

    def test_corrupt_stored_boot_does_not_clear_identity_fences(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory() as directory, patch.object(module, 'process_start', return_value='birth'):
            path = Path(directory) / 'relay.sqlite3'
            store = module.RelayStore(path)
            store.remember_managed_session(uid=501, sid=12, start='old', task_id='task-fixture')
            with store.connection:
                store.connection.execute("UPDATE relay_secrets SET value=? WHERE name='kernel-boot-identity'", (b'bad',))
            with self.assertRaises(module.AiLinkError):
                module.RelayStore(path)
            self.assertEqual(store.connection.execute('SELECT COUNT(*) FROM managed_session_tombstones').fetchone()[0], 1)
            store.close()

    def test_watchdog_falls_back_to_exact_child_without_runner(self):
        source = CODEX_ENDPOINT.read_text()
        function = 'expire_stale_runner() {' + source.split('expire_stale_runner() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
        progress = 'actual_progress_delay() {' + source.split('live_progress_delay() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
        for case in ('expired', 'young', 'progress', 'mismatch', 'terminal', 'incomplete', 'live-runner'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name, value in [('runner.pid', '99999999'), ('child.pid', str(os.getpid())),
                                    ('runner.boot', 'boot'), ('runner.start', 'birth'),
                                    ('child.boot', 'boot'), ('child.start', 'birth')]:
                    (root / name).write_text(value)
                if case == 'incomplete':
                    (root / 'runner.start').unlink()
                if case == 'live-runner':
                    (root / 'runner.pid').write_text(str(os.getpid()))
                    (root / 'runner.start').write_text('unproved')
                if case == 'terminal':
                    (root / 'meta.json').write_text('{}')
                script = '''set -euo pipefail
fixture="$1"; own_pid="$2"; scenario="$3"; ai_link_package_root="$4"; ai_link_package_name=fleet_marshal; runtime_limit=-301; finalizer_limit=0
[[ "$scenario" != young ]] || runtime_limit=2147483000
process_matches() { [[ "$1" == "$own_pid" && "$2" == boot && "$3" == birth && "$scenario" != mismatch && ! -f "$fixture/stopped" ]]; }
live_progress_delay() { if [[ "$scenario" == progress ]]; then echo 30; else actual_progress_delay "$@"; fi; }
stop_bound_provider() { touch "$fixture/stopped"; }
kill() { if [[ "$1" == -0 ]]; then builtin kill "$@"; else echo 'unexpected signal' >&2; return 99; fi; }
'''
                run = subprocess.run(['/bin/bash', '-c', script + progress + function +
                    '\nexpire_stale_runner "$fixture"', 'test', directory, str(os.getpid()), case,
                    str(Path(__file__).resolve().parents[1])],
                    capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual((root / 'stopped').exists(), case == 'expired')

    def test_abandoned_reservation_frees_capacity_and_refuses_late_bind(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory() as directory, patch.object(module, 'process_start', return_value='boot'), \
                patch.object(module, 'kernel_boot_identity', return_value=b'00000000-0000-4000-8000-000000000001'):
            store = module.RelayStore(Path(directory) / 'relay.sqlite3')
            self.addCleanup(store.close)
            first = dict(task_id='task-old', attempt=1, payload='a'*64, project='fixture', token='one')
            with patch('time.time', return_value=1000):
                store.reserve(**first)
            with patch('time.time', return_value=1300), patch.object(module, 'MAX_BINDINGS', 1):
                with self.assertRaisesRegex(module.AiLinkError, 'no exact launch reservation'):
                    store.bind(task_id='task-old', attempt=1, payload='a'*64, pid=1234, start='birth',
                               path=Path('/fixture.sock'), uid=501, audit_session=123)
                store.reserve(**dict(first, task_id='task-new'))
                tasks = store.connection.execute('SELECT task_id FROM managed_bindings').fetchall()
                self.assertEqual([row[0] for row in tasks], ['task-new'])

    @patch('fleet_marshal.pg_test.DatabaseBridge')
    def test_newer_reserved_attempt_fences_old_bind_and_release(self, database):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory() as directory, patch.object(module, 'process_start', return_value='boot'):
            store = module.RelayStore(Path(directory) / 'relay.sqlite3')
            try:
                first = dict(task_id='task-fixture', attempt=1, payload='a'*64, project='fixture', token='one')
                store.reserve(**first)
                second = dict(first, attempt=2, payload='b'*64, token='two')
                with patch.object(module, 'MAX_BINDINGS', 0), self.assertRaises(module.AiLinkError):
                    store.reserve(**second)
                self.assertEqual(store.connection.execute('SELECT attempt FROM managed_bindings').fetchone()[0], 1)
                store.reserve(**second)
                store.reserve(**second)
                for invalid in (first, dict(second, token='changed'), dict(second, attempt=3, project='other')):
                    with self.assertRaises(module.AiLinkError):
                        store.reserve(**invalid)
                bind = dict(task_id='task-fixture', attempt=1, payload='a'*64, pid=1234,
                            start='birth', path=Path('/fixture.sock'), uid=501, audit_session=123)
                with self.assertRaises(module.AiLinkError):
                    store.bind(**bind)
                relay = module.Relay(Mock(), store)
                listener = (Mock(), Mock(), Path('/fixture.sock'))
                relay.managed_servers['task-fixture'] = listener
                with self.assertRaises(module.AiLinkError):
                    relay.release('task-fixture', (1, 'a'*64, 'fixture'))
                listener[0].close.assert_not_called()
                self.assertIs(relay.managed_servers['task-fixture'], listener)
                store.bind(**dict(bind, attempt=2, payload='b'*64))
                with self.assertRaises(module.AiLinkError):
                    store.reserve(**dict(second, attempt=3))
                self.assertTrue(store.release('task-fixture', (2, 'b'*64, 'fixture')))
                self.assertEqual(store.active(), [])
                relay.release('task-fixture', (1, 'a'*64, 'fixture'))
                listener[0].close.assert_not_called()
                self.assertIs(relay.managed_servers['task-fixture'], listener)
                store.reserve(**second)
                listener[0].fileno.return_value = 3
                with patch.object(module, 'provider_alive', return_value=False):
                    relay._serve_managed(listener[0], dict(first, payload_sha256='a'*64,
                        provider_pid=1234, provider_start='birth'), Mock())
                remaining = store.connection.execute('SELECT attempt FROM managed_bindings').fetchone()
                self.assertEqual(remaining[0], 2)
            finally:
                store.close()

    def test_readonly_crash_publishes_metadata_without_write_baseline(self):
        package = Path(__file__).resolve().parents[1]
        source = CODEX_ENDPOINT.read_text()
        # The function embeds Python (including unindented braces). Stop at
        # the next shell declaration instead of collecting the endpoint dispatcher.
        start = source.index('write_crash_meta() {')
        function = source[start:source.index('\nobserve_attempt() {', start)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'mode').write_text('read-only\n')
            script = '''set -euo pipefail
assert_terminal_claim() { :; }
worktree_for() { printf '%s/nonexistent' "$fixture"; }
capture_agent_result() { echo 'unexpected capture' >&2; return 99; }
remove_managed_launch_files() { :; }
publish_file_once() { mv "$1" "$2"; }
fixture="$1"; max_output_bytes=1024
'''
            run = subprocess.run(['/bin/bash', '-c', script + function +
                '\nwrite_crash_meta "$fixture" task-fixture project 1 payload token "start refused"',
                'test', directory], env=dict(os.environ, AI_LINK_PACKAGE_ROOT=str(package), AI_LINK_PACKAGE_NAME="fleet_marshal"),
                capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            meta = json.loads((root / 'meta.json').read_text())
            self.assertEqual(meta['state'], 'crashed')
            self.assertEqual(meta['exit_code'], 70)
            self.assertFalse(meta['work_preserved'])
            self.assertEqual((root / 'stderr.log').read_text(), 'start refused\n')
            self.assertEqual((root / 'final.txt').read_text(), 'start refused\n')

    def test_crash_capture_only_reads_write_protocol(self):
        source = CODEX_ENDPOINT.read_text()
        crash = source.split('write_crash_meta() {', 1)[1]
        block = 'capture_rc=0' + crash.split('capture_rc=0', 1)[1].split('\n  # A provider', 1)[0]
        for mode in ('read-only', 'write'):
            with tempfile.TemporaryDirectory() as directory:
                run = subprocess.run(['/bin/bash', '-c',
                    'mode="$1"; directory="$2"; capture_agent_result() { echo invoked; return 70; }; ' + block,
                    'test', mode, directory], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0)
                self.assertEqual(run.stdout.strip(), 'invoked' if mode == 'write' else '')
                log = Path(directory, 'stderr.log')
                self.assertEqual(log.exists(), mode == 'write')
                if mode == 'write':
                    self.assertIn('could not be captured safely', log.read_text())

    def test_filter_preserves_temporary_and_permanent_refusals(self):
        source = CODEX_ENDPOINT.read_text()
        block = 'case "$filter_rc" in' + source.split('case "$filter_rc" in', 1)[1].split('esac', 1)[0] + 'esac'
        for code in (0, 1, 2, 65, 69, 70, 124, 126, 127, 137, 143):
            run = subprocess.run(['/bin/bash', '-c',
                'die() { printf "%s\\n" "$1" >&2; exit "$2"; }; filter_rc="$1"; ' + block,
                'test', str(code)], capture_output=True, text=True)
            self.assertEqual(run.returncode, code if code in (0, 65, 69) else 70)
            self.assertEqual('temporarily unavailable' in run.stderr, code == 69)

    def test_single_digit_day_hash_matches_legacy_whitespace(self):
        module = load_pro_agent_relayd()
        expected = b'Tue Sep  9 08:00:00 2025'
        stamp = time.struct_time((2025, 9, 9, 8, 0, 0, 1, 252, 0))
        with patch.object(module, '_libproc', None), patch.object(module.subprocess, 'run',
                return_value=Mock(returncode=0, stdout=b' '+expected+b'   \n')):
            legacy = module.process_start(123)
        with patch.object(module, '_libproc', Mock()), \
                patch.object(module, '_native_process', return_value=Mock(seconds=1)), \
                patch.object(module.time, 'localtime', return_value=stamp):
            self.assertEqual(module.process_start(123), legacy)
            self.assertEqual(legacy, module.hashlib.sha256(expected).hexdigest())
        with patch.object(module, '_libproc', Mock()), \
                patch.object(module, '_native_process', return_value=Mock(seconds=2**64-1)), \
                patch.object(module.time, 'localtime', side_effect=OverflowError):
            with self.assertRaises(module.AiLinkError):
                module.process_start(123)

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin native process API')
    def test_native_identity_matches_existing_ps_without_subprocess(self):
        module = load_pro_agent_relayd()
        pid = os.getpid()
        baseline = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'lstart='],
                                  capture_output=True, check=True, env=dict(os.environ, LC_ALL='C')).stdout.strip()
        with patch.object(module.subprocess, 'run', side_effect=AssertionError('native query forked ps')):
            self.assertEqual(module.process_start(pid), module.hashlib.sha256(baseline).hexdigest())
            self.assertEqual(module.process_parent(pid), os.getppid())
            self.assertEqual(module.process_uid(pid), os.geteuid())

    def test_native_identity_rejects_truncation_and_pid_mismatch(self):
        module = load_pro_agent_relayd()
        for returned in (0, 135, 137):
            with patch.object(module, '_libproc') as lib:
                lib.proc_pidinfo.return_value = returned
                with self.assertRaises(module.AiLinkError):
                    module._native_process(123)
        with patch.object(module, '_libproc') as lib:
            def wrong_pid(pid, flavor, arg, buffer, size):
                buffer._obj.pid = 124
                buffer._obj.seconds = 1
                return size
            lib.proc_pidinfo.side_effect = wrong_pid
            with self.assertRaises(module.AiLinkError):
                module._native_process(123)
            for pid in (0, -1, True, 2**31, '123'):
                with self.assertRaises(module.AiLinkError):
                    module._native_process(pid)

    def test_stop_bound_provider_kills_real_stopped_group(self):
        source = CODEX_ENDPOINT.read_text()
        function = 'stop_bound_provider() {' + source.split('stop_bound_provider() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
        child = subprocess.Popen([sys.executable, '-c', 'import os,signal; signal.signal(signal.SIGTERM,signal.SIG_IGN); os.kill(os.getpid(),signal.SIGSTOP)'],
                                 start_new_session=True)
        try:
            _, status = os.waitpid(child.pid, os.WUNTRACED)
            self.assertTrue(os.WIFSTOPPED(status))
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name, value in [('child.pid', str(child.pid)), ('child.boot', 'fixture'), ('child.start', 'fixture')]:
                    (root / name).write_text(value)
                # This fixture owns a stopped, unreaped child: PID cannot be reused.
                run = subprocess.run(['/bin/bash', '-c',
                                      'process_matches() { kill -0 "$1"; }\n' + function +
                                      'stop_bound_provider "$1"', 'test', directory],
                                     capture_output=True, timeout=5)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(child.wait(timeout=2), -signal.SIGKILL)
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=2)

    def test_repeated_start_managed_keeps_existing_listener(self):
        module = load_pro_agent_relayd()
        row = {'task_id': 'fixture', 'socket_path': '/fixture.sock'}
        store = Mock()
        store.managed.return_value = row
        relay = module.Relay(Mock(), store)
        existing = (Mock(), Mock(), Path('/fixture.sock'))
        existing[1].is_alive.return_value = True
        existing[0].fileno.return_value = 3
        relay.managed_servers['fixture'] = existing
        with patch.object(module.socket, 'socket') as create:
            relay.start_managed(row)
            relay.start_managed(row)
            create.assert_not_called()
        self.assertIs(relay.managed_servers['fixture'], existing)

    def test_lost_bind_reply_retry_is_idempotent_and_release_is_final(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory() as directory, patch.object(module, 'process_start', return_value='boot'):
            store = module.RelayStore(Path(directory) / 'relay.sqlite3')
            try:
                store.reserve(task_id='task-fixture', attempt=1, payload='a'*64,
                              project='fixture', token='fixture-token')
                args = dict(task_id='task-fixture', attempt=1, payload='a'*64,
                            pid=1234, start='birth', path=Path('/fixture.sock'),
                            uid=501, audit_session=123)
                first = dict(store.bind(**args))
                second = dict(store.bind(**args))
                self.assertEqual(first, second)
                self.assertEqual(len(store.active()), 1)
                self.assertEqual(store.connection.execute('SELECT COUNT(*) FROM managed_audit_tombstones').fetchone()[0], 1)
                with self.assertRaises(module.AiLinkError):
                    store.bind(**{**args, 'pid': 1235})
                store.release('task-fixture')
                with self.assertRaises(module.AiLinkError):
                    store.bind(**args)
                self.assertEqual(store.active(), [])
                self.assertEqual(store.managed_audit_task(uid=501, audit_session=123), 'task-fixture')
            finally:
                store.connection.close()

    def test_dribbling_response_cannot_extend_registration_deadline(self):
        client = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'bin/ai-link-agent-relay'))
        with patch.object(client['socket'], 'socket') as factory, \
                patch.object(client['time'], 'monotonic', side_effect=[0, 1, 2, 3, 15, 31]):
            factory.return_value.recv.return_value = b'{'
            with self.assertRaises(client['UnavailableError']):
                client['call'](Path('/fixture'), b'{}\n')
            self.assertEqual(factory.return_value.recv.call_count, 1)
            self.assertEqual([c.args[0] for c in factory.return_value.settimeout.call_args_list],
                             [29, 28, 27, 15])
            factory.return_value.close.assert_called_once_with()

    def test_transport_failure_classification_and_socket_cleanup(self):
        client = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'bin/ai-link-agent-relay'))
        cases = [(socket.timeout(), 69)] + [
            (OSError(number, 'fixture'), 69)
            for number in (errno.ECONNREFUSED, errno.ECONNRESET, errno.ETIMEDOUT, errno.ENOENT, errno.EPIPE)
        ] + [(PermissionError(errno.EACCES, 'fixture'), 65)]
        for stage in ('connect', 'sendall', 'recv'):
            for error, code in cases:
                with self.subTest(stage=stage, error=error), patch.object(client['socket'], 'socket') as factory:
                    getattr(factory.return_value, stage).side_effect = error
                    with self.assertRaises(client['AiLinkError']) as failure:
                        client['call'](Path('/fixture'), b'{}\n')
                    self.assertEqual(failure.exception.exit_code, code)
                    factory.return_value.close.assert_called_once_with()

    def test_invalid_response_is_not_retryable(self):
        client = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'bin/ai-link-agent-relay'))
        for response in (b'', b'not-json\n', b'{}\n', b'{"ok":false,"error":"unknown"}\n'):
            with self.subTest(response=response), patch.object(client['socket'], 'socket') as factory:
                factory.return_value.recv.return_value = response
                with self.assertRaises(client['AiLinkError']) as failure:
                    client['call'](Path('/fixture'), b'{}\n')
                self.assertEqual(failure.exception.exit_code, 65)

    def test_client_distinguishes_temporary_reply_from_permission_refusal(self):
        client = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'bin/ai-link-agent-relay'))
        for message, code in [('root relay temporarily unavailable', 69), ('endpoint start capability was refused', 65)]:
            with self.subTest(message=message), patch.object(client['socket'], 'socket') as factory:
                factory.return_value.recv.return_value = json.dumps({'ok': False, 'error': message}).encode() + b'\n'
                with self.assertRaises(client['AiLinkError']) as failure:
                    client['call'](Path('/fixture'), b'{}\n')
                self.assertEqual(failure.exception.exit_code, code)

    def test_killed_verifier_is_unavailable_not_signature_refusal(self):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(endpoint_verifier=Path('/fixture')), Mock())
        for returncode, code in [(-9, 69), (1, 65)]:
            with self.subTest(returncode=returncode), patch.object(module.subprocess, 'Popen') as popen:
                popen.return_value.__enter__.return_value.wait.return_value = returncode
                with self.assertRaises(module.AiLinkError) as failure:
                    relay.verify_endpoint('fixture', project='test', task_id='test', attempt=1,
                                          payload='a'*64, write=False, read_only_base=None)
                self.assertEqual(failure.exception.exit_code, code)
    def test_specific_bind_reason_cannot_take_over_existing_terminal_claim(self):
        source = CODEX_ENDPOINT.read_text()
        function = 'write_crash_result() {' + source.split('write_crash_result() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
        with tempfile.TemporaryDirectory() as directory:
            setup = '''claim_terminal() { return 1; }
assert_terminal_claim() { :; }; wait_for_terminal_meta() { return 1; }
terminal_owner_alive() { return 1; }
write_crash_meta() { touch "$1/wrote-meta"; }
'''
            run = subprocess.run(['/bin/bash', '-c', setup + function +
                                  'write_crash_result "$1" task project 1 payload fixture "fixed reason"',
                                  'test', directory], capture_output=True)
            self.assertEqual(run.returncode, 1)
            self.assertFalse((Path(directory) / 'wrote-meta').exists())

    def test_bind_failure_saves_diagnostic_through_terminal_writer(self):
        source = CODEX_ENDPOINT.read_text()
        block = "      relay_bind_rc=69" + source.split("      relay_bind_rc=69", 1)[1].split(
            '      [[ "$returned_relay_socket"', 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = root / "relay"
            helper.write_text("#!/bin/sh\necho 'root relay registration failed' >&2\nexit 65\n")
            helper.chmod(0o700)
            setup = '''directory=$1; agent_relay=$2; relay_args=(); child=999999
task=fixture; project_name=fixture; attempt=1; payload_sha=fixture
release_args=(release); process_matches() { return 0; }
kill() { :; }; wait() { :; }; json_field() { echo 4102444800; }
die() { exit "$2"; }
'''
            writer = 'write_crash_result() { printf "%s\\n" "${!#}" > "$directory/final.txt"; }\n'
            run = subprocess.run(['/bin/bash', '-c', setup + writer + block, 'test', directory, str(helper)], capture_output=True)
            self.assertEqual(run.returncode, 70)
            self.assertIn(b'root relay registration failed', run.stderr)
            self.assertFalse((root / 'stderr.raw').exists())
            self.assertEqual((root / 'final.txt').read_text().strip(),
                             'Codex was not started: managed relay provider binding failed.')
            (root / 'final.txt').unlink()
            run = subprocess.run(['/bin/bash', '-c', setup + 'write_crash_result() { return 1; }\n' + block,
                                  'test', directory, str(helper)], capture_output=True)
            self.assertEqual(run.returncode, 70)
            self.assertFalse((root / 'final.txt').exists())

    def test_bind_retry_reuses_operands_and_honours_cancellation(self):
        source = CODEX_ENDPOINT.read_text()
        block = '      relay_bind_rc=69' + source.split('      relay_bind_rc=69', 1)[1].split(
            '      [[ "$returned_relay_socket"', 1)[0]
        helper_source = '''#!/bin/bash
printf '%s\\n' "$*" >> "$FIXTURE/calls"
[[ "$1" != release ]] || exit 0
n=$(wc -l < "$FIXTURE/calls")
case "$CASE" in
  recovered) [[ "$n" -gt 1 ]] || exit 69;;
  exhausted) exit 69;;
  refused) exit 65;;
  cancelled) touch "$FIXTURE/.terminal"; exit 69;;
  corrupt) ln -s missing "$FIXTURE/.terminal"; exit 69;;
esac
echo /fixture/socket
'''
        for case, expected_count, rc in [('recovered', 2, 0), ('exhausted', 3, 70),
                                          ('refused', 1, 70), ('cancelled', 1, 0),
                                          ('expired', 0, 70), ('corrupt', 1, 70)]:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                helper = root / 'helper'
                helper.write_text(helper_source)
                helper.chmod(0o700)
                setup = '''directory=$1; agent_relay=$2; child=999999
export FIXTURE=$1 CASE=$3
relay_args=(bind --provider-pid 999999 --provider-start fixed); release_args=(release)
process_matches() { return 0; }; sleep() { :; }; kill() { :; }
json_field() { if [[ "$CASE" == expired ]]; then echo 1; else echo 4102444800; fi; }; die() { exit "$2"; }
write_crash_result() { touch "$directory/diagnostic"; }
'''
                run = subprocess.run(['/bin/bash', '-c', setup + block, 'test', directory, str(helper), case],
                                     capture_output=True, timeout=5)
                self.assertEqual(run.returncode, rc, run.stderr)
                calls = (root / 'calls').read_text().splitlines()
                binds = [line for line in calls if line.startswith('bind ')]
                self.assertEqual(len(binds), expected_count)
                self.assertEqual(len(set(binds)), min(expected_count, 1))
                self.assertEqual('release' in calls, case != 'recovered')
                self.assertEqual((root / 'diagnostic').exists(), rc == 70 and case != 'corrupt')

    def test_descendant_inventory_resolves_each_shared_session_once(self):
        module = load_pro_agent_relayd()
        inventory = b"100 1 501\n" + b"".join(
            f"{pid} 100 501\n".encode() for pid in range(101, 201))
        with patch.object(module, "_libproc", None), \
                patch.object(module, "process_start", return_value="birth") as birth, \
                patch.object(module.os, "getsid", return_value=100), \
                patch.object(module.subprocess, "run", return_value=Mock(returncode=0, stdout=inventory)):
            self.assertEqual(module.managed_descendant_sessions(100, "birth", 501), {(100, "birth")})
        self.assertEqual(birth.call_count, 3)  # root fence before/after plus one session, not101 subprocesses

    def test_native_child_listing_retries_full_buffer_and_handles_errors(self):
        module = load_pro_agent_relayd()
        def list_children(pid, buffer, size):
            count = min(len(buffer), 20)
            buffer[:count] = list(range(1, count + 1))
            return count
        with patch.object(module, "_libproc") as lib:
            lib.proc_listchildpids.side_effect = list_children
            self.assertEqual(module._native_children(100), list(range(1, 21)))
            self.assertEqual(lib.proc_listchildpids.call_count, 2)
            lib.proc_listchildpids.side_effect = None
            lib.proc_listchildpids.return_value = 0
            with patch.object(module.ctypes, "get_errno", return_value=errno.ESRCH):
                self.assertEqual(module._native_children(100), [])
            with patch.object(module.ctypes, "get_errno", return_value=errno.EPERM):
                with self.assertRaises(module.AiLinkError):
                    module._native_children(100)

    @unittest.skipUnless(sys.platform == "darwin", "Darwin libproc")
    def test_native_session_inventory_finds_detached_child_without_fork(self):
        module = load_pro_agent_relayd()
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"],
                              start_new_session=True) as child:
            try:
                with patch.object(module.subprocess, "run", side_effect=AssertionError("unexpected fork")):
                    start = module.process_start(os.getpid())
                    sessions = module.managed_descendant_sessions(os.getpid(), start, os.geteuid())
                    self.assertIn((child.pid, module.process_start(child.pid)), sessions)
            finally:
                child.terminate()

    def test_historical_identity_fences_do_not_exhaust_launch_capacity(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory() as directory, patch.object(module, "process_start", return_value="boot"):
            store = module.RelayStore(Path(directory) / "relay.sqlite3")
            try:
                with store.connection:
                    store.connection.executemany(
                        "INSERT INTO managed_session_tombstones VALUES (?,?,?,?,?)",
                        [(501, n, "birth", "old-task", 0) for n in range(1, 4097)])
                    store.connection.executemany(
                        "INSERT INTO managed_audit_tombstones VALUES (?,?,?,?)",
                        [(501, n, "old-task", 0) for n in range(1, 4097)])
                store.remember_managed_session(uid=501, sid=4097, start="new", task_id="new-task")
                store.remember_managed_audit_session(uid=501, audit_session=4097, task_id="new-task")
                self.assertTrue(store.managed_session(uid=501, sid=1, start="birth"))
                self.assertEqual(store.managed_audit_task(uid=501, audit_session=1), "old-task")
                with self.assertRaises(module.AiLinkError):
                    store.remember_managed_session(uid=501, sid=1, start="birth", task_id="other")
                with self.assertRaises(module.AiLinkError):
                    store.remember_managed_audit_session(uid=501, audit_session=1, task_id="other")
            finally:
                store.connection.close()

    def test_restore_snapshot_cannot_resurrect_released_task(self):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(), Mock())
        relay.store.managed.return_value = None
        with patch.object(module.socket, "socket") as socket_factory:
            relay.start_managed({"task_id": "released"})
        socket_factory.assert_not_called()

    def test_failed_restore_does_not_block_other_rows_or_delete_binding(self):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(), Mock())
        relay.store.active.return_value = [{"task_id": "first"}, {"task_id": "second"}]
        with patch.object(relay, "start_managed", side_effect=[OSError("busy"), None]) as start:
            relay.restore()
        self.assertEqual(start.call_count, 2)
        relay.store.release.assert_not_called()

    def test_real_exit_and_failed_ps_are_distinct(self):
        module = load_pro_agent_relayd()
        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait(timeout=5)
        self.assertFalse(module.provider_alive(child.pid, "unused"))
        with patch.object(module, "process_start", side_effect=module.AiLinkError("ps failed")):
            with self.assertRaises(module.AiLinkError):
                module.provider_alive(os.getpid(), "unused")

    @patch('fleet_marshal.pg_test.DatabaseBridge')
    def test_old_listener_cannot_remove_replacement(self, database):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(), Mock())
        server, path, replacement = Mock(), Mock(), (Mock(), Mock(), Mock())
        server.fileno.return_value = -1
        relay.managed_servers["task"] = replacement
        relay._serve_managed(server, {"task_id": "task", "attempt": 1, "provider_pid": 1, "provider_start": "start"}, path)
        self.assertIs(relay.managed_servers["task"], replacement)
        path.unlink.assert_not_called()
        relay.store.release.assert_not_called()
        self.assertTrue(database.return_value.cleanup_required)
        database.return_value.close.assert_called_once_with()

    @patch('fleet_marshal.pg_test.DatabaseBridge', side_effect=RuntimeError('helper unavailable'))
    def test_database_initialization_failure_does_not_strand_managed_socket(self, database):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(), Mock())
        server = Mock()
        server.fileno.return_value = 3
        relay.managed_servers['task'] = (server, Mock(), Mock())
        with patch.object(module, 'provider_alive', return_value=False):
            relay._serve_managed(server, {'task_id': 'task', 'provider_pid': 1,
                'provider_start': 'birth', 'attempt': 1, 'payload_sha256': 'digest',
                'project': 'fixture'}, Mock())
        server.close.assert_called_once_with()
        relay.store.release.assert_called_once_with('task', (1, 'digest', 'fixture'))

    @patch('fleet_marshal.pg_test.DatabaseBridge')
    def test_confirmed_provider_exit_releases_binding(self, database):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(), Mock())
        server = Mock()
        server.fileno.return_value = 3
        relay.managed_servers["task"] = (server, Mock(), Mock())
        with patch.object(module, "provider_alive", return_value=False):
            relay._serve_managed(server, {"task_id": "task", "provider_pid": 1, "provider_start": "start",
                "attempt": 1, "payload_sha256": "digest", "project": "fixture"}, Mock())
        relay.store.release.assert_called_once_with("task", (1, "digest", "fixture"))
        database.return_value.close.assert_called_once_with()

    @patch('fleet_marshal.pg_test.DatabaseBridge')
    def test_managed_identity_timeout_keeps_binding_until_confirmed_exit(self, database):
        module = load_pro_agent_relayd()
        module.STOP.clear()
        relay = module.Relay(Mock(), Mock())
        server, path = Mock(), Mock()
        server.fileno.return_value = 3
        relay.managed_servers["task"] = (server, Mock(), path)
        def stop_accept():
            module.STOP.set()
            raise socket.timeout()
        server.accept.side_effect = stop_accept
        try:
            with patch.object(module, "provider_alive", side_effect=[subprocess.TimeoutExpired("ps", 5), True, True]), patch.object(
                relay, "_remember_managed_descendant_sessions", side_effect=[sqlite3.OperationalError("locked"), None]
            ):
                relay._serve_managed(server, {"task_id": "task", "attempt": 1, "provider_pid": 1, "provider_start": "start"}, path)
            relay.store.release.assert_not_called()
            server.accept.assert_called_once()
        finally:
            module.STOP.clear()

    @patch('fleet_marshal.pg_test.DatabaseBridge')
    def test_accept_resource_error_preserves_binding(self, database):
        module = load_pro_agent_relayd()
        relay = module.Relay(Mock(), Mock())
        server, path = Mock(), Mock()
        server.fileno.side_effect = [3, -1]
        server.accept.side_effect = OSError("temporary resource exhaustion")
        relay.managed_servers["task"] = (server, Mock(), path)
        with patch.object(module, "provider_alive", return_value=True), patch.object(relay, "_remember_managed_descendant_sessions"):
            relay._serve_managed(server, {"task_id": "task", "attempt": 1, "provider_pid": 1, "provider_start": "start"}, path)
        relay.store.release.assert_not_called()
        server.accept.assert_called_once()

    def test_verifier_can_finish_after_old_ten_second_deadline(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            helper = Path(directory) / "verifier"
            helper.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(11)\n")
            helper.chmod(0o700)
            relay = module.Relay(Mock(endpoint_verifier=helper), Mock())
            relay.verify_endpoint("fixture", project="test", task_id="test",
                attempt=1, payload="a" * 64, write=False, read_only_base=None)

    def test_verifier_deadline_kills_its_child_too(self):
        module = load_pro_agent_relayd()
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            helper = Path(directory) / "verifier"
            child_file = Path(directory) / "child.pid"
            helper.write_text(
                f"#!{sys.executable}\nimport subprocess,sys,time\n"
                "from pathlib import Path\n"
                "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(120)'])\n"
                f"Path({str(child_file)!r}).write_text(str(child.pid))\n"
                "time.sleep(60)\n"
            )
            helper.chmod(0o700)
            relay = module.Relay(Mock(endpoint_verifier=helper), Mock())
            child_stopped = False
            try:
                started = time.monotonic()
                with self.assertRaises(subprocess.TimeoutExpired) as failure:
                    relay.verify_endpoint("SENTINEL", project="test", task_id="test",
                        attempt=1, payload="a" * 64, write=False, read_only_base=None)
                self.assertLess(time.monotonic() - started, 22)
                self.assertNotIn("SENTINEL", str(failure.exception))
                child = int(child_file.read_text())
                deadline = time.monotonic() + 3
                while True:
                    state = subprocess.run(["/bin/ps", "-p", str(child), "-o", "stat="],
                        capture_output=True, timeout=2).stdout.strip()
                    if not state or state.startswith(b"Z"):
                        child_stopped = True
                        break
                    self.assertLess(time.monotonic(), deadline, "verifier child survived timeout")
                    time.sleep(0.05)
            finally:
                if child_file.exists() and not child_stopped:
                    try:
                        os.kill(int(child_file.read_text()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_dead_registration_listener_stops_daemon_for_launchd_restart(self):
        module = load_pro_agent_relayd()
        module.STOP.clear()
        manual, registration = Mock(), Mock()
        manual.accept.side_effect = socket.timeout
        registration.accept.side_effect = OSError("listener failed")
        try:
            with tempfile.TemporaryDirectory(dir="/tmp") as directory:
                with patch.object(module, "_bind_listener", side_effect=[manual, registration]):
                    with self.assertRaisesRegex(module.AiLinkError, "registration worker stopped"):
                        module.serve(Mock(), manual_socket=Path(directory) / "m",
                                     registration_socket=Path(directory) / "r", socket_gid=0)
        finally:
            module.STOP.clear()

    def test_verifier_timeout_does_not_kill_registration_thread(self):
        module = load_pro_agent_relayd()
        module.STOP.clear()

        class Relay:
            calls = 0

            def restore(self):
                pass

            def reconcile_databases(self):
                pass

            def register(self, raw, **kwargs):
                self.calls += 1
                if self.calls == 1:
                    raise subprocess.TimeoutExpired(["/bin/ps", "SECRET-SENTINEL"], 5)
                return {"ok": True}

        errors = []
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="relay-") as directory:
            manual, registration = Path(directory) / "m", Path(directory) / "r"

            def serve():
                try:
                    module.serve(Relay(), manual_socket=manual,
                                 registration_socket=registration,
                                 socket_uid=os.getuid(), socket_gid=os.getgid(),
                                 credentials=lambda connection: (os.getpid(), os.getuid(), 0))
                except Exception as error:
                    errors.append(error)

            with patch.object(module, "peer_audit_session", return_value=1), patch.object(module.syslog, "syslog") as log:
                thread = threading.Thread(target=serve)
                thread.start()
                try:
                    deadline = time.monotonic() + 3
                    while not registration.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    responses = []
                    for _ in range(2):
                        with socket.socket(socket.AF_UNIX) as connection:
                            connection.settimeout(2)
                            connection.connect(str(registration))
                            connection.sendall(b"{}\n")
                            responses.append(json.loads(connection.recv(4096)))
                    self.assertEqual(responses[0], {"ok": False, "error": "root relay temporarily unavailable"})
                    self.assertEqual(responses[1], {"ok": True})
                    self.assertTrue(thread.is_alive())
                    log.assert_called_once_with(module.syslog.LOG_ERR,
                        "ai-link relay registration failed: TimeoutExpired stage=ps")
                    self.assertNotIn("SECRET-SENTINEL", str(log.call_args))
                    with socket.socket(socket.AF_UNIX) as idle:
                        idle.settimeout(12)
                        idle.connect(str(registration))
                        self.assertFalse(json.loads(idle.recv(4096))["ok"])
                    with socket.socket(socket.AF_UNIX) as following:
                        following.settimeout(2)
                        following.connect(str(registration))
                        following.sendall(b"{}\n")
                        self.assertEqual(json.loads(following.recv(4096)), {"ok": True})
                finally:
                    module.STOP.set()
                    thread.join(timeout=3)
                    module.STOP.clear()
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
