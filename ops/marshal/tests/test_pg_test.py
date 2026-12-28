"""Pure tests; the live database and sandbox checks are a separate smoke."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
import signal
import fcntl
import os
import tempfile
import threading
import stat
from pathlib import Path
from fleet_marshal.pg_test import Cluster, DatabaseBridge, bootstrap_sql, owned_segments, CLUSTER_LIMIT, FREE_FLOOR, SETTINGS, pg_holders, stop_directory_holders


class DisposablePostgresTests(unittest.TestCase):
    IPC = 'm 123 0x101 --rw------- test staff test staff 0 56 456 456 10:00:00 10:00:01 10:00:00'
    TASK = 'task-11111111-1111-4111-8111-111111111111'

    def test_interpreter_and_parents_must_be_root_protected(self):
        from fleet_marshal.pg_test import trusted_python
        resolved = Path('/protected/python3')
        with patch('fleet_marshal.pg_test.PYTHON') as path, patch.object(Path, 'stat') as metadata, \
             patch('fleet_marshal.pg_test.os.access', return_value=True):
            path.resolve.return_value = resolved
            metadata.return_value = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o755)
            self.assertEqual(trusted_python(), str(resolved))
            for uid, mode in ((501, 0o755), (0, 0o775)):
                metadata.side_effect = lambda p=0, **kw: SimpleNamespace(st_uid=uid, st_mode=stat.S_IFREG | mode)
                with self.assertRaisesRegex(RuntimeError, 'root-protected'):
                    trusted_python()

    def test_retained_cleanup_uses_bounded_backoff_and_names_the_task(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        bridge.cleanup_required = True
        with patch.object(bridge, '_discard', side_effect=RuntimeError('retained')), \
             patch('fleet_marshal.pg_test.time.monotonic', return_value=100), \
             patch('fleet_marshal.pg_test.syslog.syslog') as log:
            delays = []
            for _ in range(7):
                bridge._background_cleanup(None)
                delays.append(bridge.cleanup_retry_at - 100)
            self.assertEqual(delays, [5, 10, 20, 40, 60, 60, 60])
            self.assertIn(self.TASK, log.call_args.args[1])

    def test_backend_fork_during_inventory_gets_fresh_bounded_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with patch('fleet_marshal.pg_test.subprocess.check_output', side_effect=['42', '42 43']) as snapshot, \
                     patch('fleet_marshal.pg_test.pg_identity', side_effect=lambda pid: (100, pid)), \
                     patch('fleet_marshal.pg_test.subprocess.run', return_value=SimpleNamespace(
                         returncode=0, stdout='p43\nf8\n', stderr='')):
                    self.assertEqual(pg_holders(Path(directory), fd), {43: (100, 43)})
                    self.assertEqual(snapshot.call_count, 2)
                with patch('fleet_marshal.pg_test.subprocess.check_output', return_value='42') as snapshot, \
                     patch('fleet_marshal.pg_test.pg_identity', side_effect=lambda pid: (100, pid)), \
                     patch('fleet_marshal.pg_test.subprocess.run', return_value=SimpleNamespace(
                         returncode=0, stdout='p43\nf8\n', stderr='')):
                    with self.assertRaisesRegex(RuntimeError, 'retained'):
                        pg_holders(Path(directory), fd)
                    self.assertEqual(snapshot.call_count, 3)
            finally:
                os.close(fd)

    def test_cleanup_retains_pidfile_evidence_when_ipc_cannot_be_matched(self):
        import pwd
        from fleet_marshal.pg_test import cleanup_named
        owner = pwd.getpwuid(os.geteuid()).pw_name
        valid = self.IPC.split()
        valid[4] = valid[6] = owner
        attached, wrong_pid = valid.copy(), valid.copy()
        attached[8] = '1'
        wrong_pid[10] = '999'
        for inventory in ('m truncated', ' '.join(attached), ' '.join(wrong_pid)):
            with self.subTest(inventory=inventory), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = root / (self.TASK + '-attempt-1')
                (target / 'data').mkdir(parents=True)
                pidfile = target / 'data/postmaster.pid'
                # Simulate the final pidfile being written while PG shuts down.
                def stopped(*_):
                    pidfile.write_text('456\ndata\n0\n5432\n\nlocalhost\n257 123\nready\n')
                with patch('fleet_marshal.pg_test.ROOT', root), \
                     patch('fleet_marshal.pg_test.stop_directory_holders', side_effect=stopped), \
                     patch('fleet_marshal.pg_test.subprocess.check_output', return_value=inventory), \
                     patch('fleet_marshal.pg_test.subprocess.run') as remove:
                    with self.assertRaisesRegex(RuntimeError, 'retained'):
                        cleanup_named(target.name)
                    remove.assert_not_called()
                self.assertTrue(pidfile.exists())

    def test_disk_scan_tolerates_removed_or_replaced_pending_directory(self):
        from fleet_marshal.pg_test import disk_usage
        for error in (FileNotFoundError(), NotADirectoryError()):
            with self.subTest(error=type(error).__name__), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                child = root / 'temporary-fileset'
                child.mkdir()
                (root / 'surviving-file').write_bytes(b'x' * 8192)
                scan = os.scandir
                def disappearing(path):
                    if Path(path) == child:
                        raise error
                    return scan(path)
                with patch('fleet_marshal.pg_test.os.scandir', side_effect=disappearing):
                    self.assertGreaterEqual(disk_usage(root), 8192)
        with patch('fleet_marshal.pg_test.os.scandir', side_effect=PermissionError()), \
             self.assertRaises(PermissionError):
            disk_usage(Path('/unreadable'))

    def test_failed_response_runs_cleaner_once_even_when_cleanup_fails(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        bridge.child = Mock()
        with patch('fleet_marshal.pg_test.select.select', return_value=([1], [], [])), \
             patch('fleet_marshal.pg_test.os.read', return_value=b'{"ok":false,"error":"start failed"}\n'), \
             patch.object(bridge, '_discard', side_effect=RuntimeError('cleanup failed')) as discard:
            with self.assertRaisesRegex(RuntimeError, 'cleanup failed'):
                bridge.call('start')
            discard.assert_called_once_with()

    def test_profile_requires_protected_root_owned_regular_file(self):
        from fleet_marshal.pg_test import trusted_profile
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / 'worker.sb'
            profile.write_text('(version 1)')
            with patch('fleet_marshal.pg_test.PROFILE', profile):
                for uid, mode in ((501, stat.S_IFREG | 0o644), (0, stat.S_IFREG | 0o664),
                                  (0, stat.S_IFIFO | 0o600)):
                    with self.subTest(uid=uid, mode=mode), \
                         patch('fleet_marshal.pg_test.os.fstat', return_value=SimpleNamespace(
                             st_uid=uid, st_mode=mode, st_size=11)), \
                         self.assertRaisesRegex(RuntimeError, 'root-owned and protected'):
                        trusted_profile()
                with patch('fleet_marshal.pg_test.os.fstat', return_value=SimpleNamespace(
                        st_uid=0, st_mode=stat.S_IFREG | 0o644, st_size=11)):
                    self.assertEqual(trusted_profile(), '(version 1)')

    def test_background_cleanup_does_not_block_check_or_duplicate_workers(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        bridge.cleanup_required = True
        entered, release = threading.Event(), threading.Event()
        def slow_cleanup():
            entered.set()
            self.assertTrue(release.wait(timeout=2))
            bridge.cleanup_required = False
        with patch.object(bridge, '_discard', side_effect=slow_cleanup) as discard:
            try:
                bridge.check()
                self.assertTrue(entered.wait(timeout=1))
                worker = bridge.cleanup_thread
                bridge.check()
                self.assertIs(bridge.cleanup_thread, worker)
                self.assertTrue(worker.is_alive())
            finally:
                release.set()
                bridge.cleanup_thread.join(timeout=2)
            discard.assert_called_once_with()

    def test_delayed_background_cleanup_does_not_touch_replacement_child(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        old = Mock()
        bridge.child = Mock()
        with patch.object(bridge, '_discard') as discard:
            bridge._background_cleanup(old)
            discard.assert_not_called()

    def test_busy_bridge_does_not_queue_indefinitely_or_touch_helper(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        bridge.lock = Mock()
        bridge.lock.acquire.return_value = False
        with patch.object(bridge, '_spawn') as spawn:
            with self.assertRaisesRegex(RuntimeError, 'busy; retry shortly'):
                bridge.call('start')
            spawn.assert_not_called()
        bridge.lock.acquire.assert_called_once_with(timeout=1)
        bridge.lock.release.assert_not_called()

    def test_directory_lock_wait_is_bounded(self):
        from fleet_marshal.pg_test import lock_bounded
        with patch('fleet_marshal.pg_test.fcntl.flock', side_effect=BlockingIOError()) as lock, \
             patch('fleet_marshal.pg_test.time.monotonic', side_effect=[100, 111]), \
             patch('fleet_marshal.pg_test.time.sleep') as sleep:
            with self.assertRaisesRegex(RuntimeError, 'lock timed out'):
                lock_bounded(42)
            lock.assert_called_once_with(42, fcntl.LOCK_EX | fcntl.LOCK_NB)
            sleep.assert_not_called()

    def test_clean_helper_exit_never_runs_name_cleanup_again(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        child = Mock(pid=456)
        child.wait.return_value = 0
        bridge.child = child
        with patch('fleet_marshal.pg_test.select.select', return_value=([1], [], [])), \
             patch('fleet_marshal.pg_test.os.read', return_value=b''), \
             patch('fleet_marshal.pg_test.os.killpg') as kill, patch.object(bridge, '_spawn') as spawn:
            bridge.close()
            kill.assert_not_called()
            spawn.assert_not_called()
        self.assertIsNone(bridge.child)
        self.assertTrue(bridge.closed)
        self.assertFalse(bridge.cleanup_required)

    def test_live_replacement_helper_prevents_signals_to_its_database(self):
        with tempfile.TemporaryDirectory() as directory:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with patch('fleet_marshal.pg_test.fcntl.flock', side_effect=BlockingIOError()), \
                     patch('fleet_marshal.pg_test.subprocess.check_output', return_value='42\n43\n'), \
                     patch('fleet_marshal.pg_test.pg_identity', side_effect=lambda pid: (100, 1) if pid == 42 else None), \
                     patch('fleet_marshal.pg_test.subprocess.run', return_value=SimpleNamespace(
                         returncode=0, stdout='p42\nf8\np43\nf9\n', stderr='')), \
                     patch('fleet_marshal.pg_test.os.kill') as kill:
                    with self.assertRaisesRegex(RuntimeError, 'helper or unknown process'):
                        stop_directory_holders(Path(directory), fd)
                    kill.assert_not_called()
            finally:
                os.close(fd)

    def test_stop_preserves_replacement_directory_during_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'cluster'
            target.mkdir()
            cluster = Cluster()
            cluster.directory = target
            cluster.directory_fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
            info = os.fstat(cluster.directory_fd)
            cluster.directory_identity = (info.st_dev, info.st_ino)
            def replace(*args):
                target.rename(root / 'original')
                target.mkdir()
                (target / 'keep').write_text('replacement')
            with patch('fleet_marshal.pg_test.stop_directory_holders', side_effect=replace), \
                 self.assertRaisesRegex(RuntimeError, 'changed before removal'):
                cluster.stop()
            self.assertEqual((target / 'keep').read_text(), 'replacement')
            self.assertTrue((root / 'original').is_dir())
            with patch('fleet_marshal.pg_test.stop_directory_holders') as stop, \
                 self.assertRaisesRegex(RuntimeError, 'was replaced'):
                cluster.stop()
            stop.assert_not_called()

    def test_idle_helper_cleans_postmaster_crash_without_client_request(self):
        from fleet_marshal.pg_test import operations
        cluster = Mock()
        cluster.process.poll.return_value = 1
        with patch('fleet_marshal.pg_test.select.select', return_value=([0], [], [])), \
             patch('fleet_marshal.pg_test.os.read', return_value=b''):
            self.assertEqual(list(operations(cluster)), [])
        cluster.stop.assert_called_once_with()

    def test_closed_binding_cannot_resurrect_helper(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        bridge.close()
        with patch.object(bridge, '_spawn') as spawn:
            for action in ('start', 'stop', 'status'):
                with self.subTest(action=action), self.assertRaisesRegex(RuntimeError, 'binding is closed'):
                    bridge.call(action)
            spawn.assert_not_called()

    def test_holder_exiting_during_inspection_does_not_strand_directory(self):
        with patch('fleet_marshal.pg_test.fcntl.flock', side_effect=[BlockingIOError(), None]), \
             patch('fleet_marshal.pg_test.pg_holders', return_value={}), \
             patch('fleet_marshal.pg_test.os.kill') as kill:
            stop_directory_holders(Path('/fixture'), 123)
            kill.assert_not_called()

    def test_failed_cleanup_retries_without_claiming_stopped_or_starting_model(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        bridge.child = Mock(pid=456)
        failed = SimpleNamespace(wait=lambda **kwargs: 1)
        recovered = SimpleNamespace(wait=lambda **kwargs: 0)
        with patch.object(bridge, '_spawn', side_effect=[failed, failed, recovered]) as spawn, \
             patch('fleet_marshal.pg_test.os.killpg') as kill:
            with self.assertRaisesRegex(RuntimeError, 'cleanup failed'):
                bridge._discard()
            self.assertIsNone(bridge.child)
            self.assertTrue(bridge.cleanup_required)
            with self.assertRaisesRegex(RuntimeError, 'cleanup failed'):
                bridge.call('status')
            bridge.check()
            bridge.cleanup_thread.join(timeout=2)
            self.assertFalse(bridge.cleanup_thread.is_alive())
            self.assertFalse(bridge.cleanup_required)
            self.assertEqual(bridge.call('status'), {'ok': True, 'state': 'stopped'})
            self.assertEqual([call.args[0] for call in spawn.call_args_list], ['--cleanup'] * 3)
            kill.assert_called_once_with(456, signal.SIGKILL)

    def test_readiness_requires_own_pid_data_port_and_ready_state(self):
        cluster = Cluster()
        cluster.directory = Path('/fixture')
        cluster.process = Mock(pid=123)
        valid = ['123', '/fixture/data', '0', '54321', '', '127.0.0.1', '1 2', 'ready   ']
        with patch.object(Path, 'read_text', return_value='\n'.join(valid)):
            self.assertTrue(cluster.ready_pidfile(54321))
        for index, value in ((0, '124'), (1, '/other/data'), (3, '54322'), (7, 'starting')):
            altered = list(valid)
            altered[index] = value
            with self.subTest(index=index), patch.object(Path, 'read_text', return_value='\n'.join(altered)):
                self.assertFalse(cluster.ready_pidfile(54321))
        with patch.object(Path, 'read_text', side_effect=FileNotFoundError):
            self.assertFalse(cluster.ready_pidfile(54321))

    def test_cleanup_rejects_unbound_names_before_filesystem_access(self):
        from fleet_marshal.pg_test import cleanup_named
        with patch('fleet_marshal.pg_test.os.geteuid', return_value=501), \
             patch('fleet_marshal.pg_test.os.open') as opened:
            for name in ('../other', 'task-fixture', self.TASK + '-attempt-0', None):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    cleanup_named(name)
            opened.assert_not_called()

    def test_cleanup_removes_only_named_empty_cluster(self):
        from fleet_marshal.pg_test import cleanup_named
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / (self.TASK + '-attempt-1')
            target.mkdir()
            neighbor = root / (self.TASK + '-attempt-2')
            neighbor.mkdir()
            with patch('fleet_marshal.pg_test.ROOT', root), \
                 patch('fleet_marshal.pg_test.subprocess.run') as command:
                cleanup_named(target.name)
            self.assertFalse(target.exists())
            self.assertTrue(neighbor.is_dir())
            command.assert_not_called()

    def test_cleanup_does_not_follow_named_symlink(self):
        from fleet_marshal.pg_test import cleanup_named
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            neighbor = root / 'preserve'
            neighbor.mkdir()
            target = root / (self.TASK + '-attempt-1')
            target.symlink_to(neighbor, target_is_directory=True)
            with patch('fleet_marshal.pg_test.ROOT', root), self.assertRaisesRegex(RuntimeError, 'symlinked'):
                cleanup_named(target.name)
            self.assertTrue(neighbor.is_dir())
            self.assertTrue(target.is_symlink())

    def test_bridge_failure_discards_channel_before_another_operation(self):
        for error in (RuntimeError('timeout'), BrokenPipeError(), ValueError('bad JSON')):
            bridge = DatabaseBridge(501, self.TASK, 1)
            child = Mock(pid=456)
            bridge.child = child
            order = []
            child.wait.side_effect = lambda **kwargs: order.append('reap')
            with patch.object(bridge, '_exchange', side_effect=error), \
                 patch.object(bridge, '_spawn', return_value=SimpleNamespace(wait=lambda **kwargs: 0)), \
                 patch('fleet_marshal.pg_test.os.killpg', side_effect=lambda *args: order.append('signal')):
                with self.assertRaises(type(error)):
                    bridge.call('status')
            self.assertEqual(order, ['signal', 'reap'])
            self.assertIsNone(bridge.child)
            child.poll.assert_not_called()
            self.assertEqual(bridge.call('status'), {'ok': True, 'state': 'stopped'})

    def test_bridge_rejects_answer_for_another_operation(self):
        bridge = DatabaseBridge(501, self.TASK, 1)
        bridge.child = Mock(pid=456)
        with patch('fleet_marshal.pg_test.select.select', return_value=([1], [], [])), \
             patch('fleet_marshal.pg_test.os.read', return_value=b'{"ok":true,"connection":{}}\n'), \
             patch.object(bridge, '_spawn', return_value=SimpleNamespace(wait=lambda **kwargs: 0)), \
             patch('fleet_marshal.pg_test.os.killpg'):
            with self.assertRaisesRegex(RuntimeError, 'differs from operation'):
                bridge.call('status')
        self.assertIsNone(bridge.child)

    def test_holder_scan_rejects_pid_reused_during_lsof(self):
        with tempfile.TemporaryDirectory() as directory:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with patch('fleet_marshal.pg_test.subprocess.check_output', return_value='42\n'), \
                     patch('fleet_marshal.pg_test.subprocess.run', return_value=SimpleNamespace(
                         returncode=0, stdout='p42\nf8\n', stderr='')), \
                     patch('fleet_marshal.pg_test.pg_identity', side_effect=[(100, 1), (101, 1)]):
                    self.assertEqual(pg_holders(directory, fd), {})
            finally:
                os.close(fd)

    def test_named_cleanup_preserves_directory_held_by_live_helper(self):
        from fleet_marshal.pg_test import cleanup_named
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = root / (self.TASK + '-attempt-1')
            cluster.mkdir()
            evidence = cluster / 'retained.txt'
            evidence.write_text('live helper owns this cluster')
            holder = os.open(cluster, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch('fleet_marshal.pg_test.ROOT', root), \
                     patch('fleet_marshal.pg_test.subprocess.check_output', return_value='42\n'), \
                     patch('fleet_marshal.pg_test.pg_identity', return_value=None), \
                     patch('fleet_marshal.pg_test.subprocess.run', return_value=SimpleNamespace(
                         returncode=0, stdout='p42\nf8\n', stderr='')), \
                     patch('fleet_marshal.pg_test.os.kill') as kill:
                    with self.assertRaisesRegex(RuntimeError, 'helper or unknown process'):
                        cleanup_named(cluster.name)
                kill.assert_not_called()
                self.assertEqual(evidence.read_text(), 'live helper owns this cluster')
            finally:
                os.close(holder)

    def test_holder_signal_requires_fresh_identity(self):
        for fresh, expected in (((100, 1), True), ((101, 1), False), (None, False)):
            with patch('fleet_marshal.pg_test.fcntl.flock', side_effect=[BlockingIOError, None]), \
                 patch('fleet_marshal.pg_test.pg_holders', return_value={42: (100, 1)}) as scan, \
                 patch('fleet_marshal.pg_test.pg_identity', return_value=fresh), \
                 patch('fleet_marshal.pg_test.os.kill') as kill:
                stop_directory_holders('/unused', 10)
                scan.assert_called_once_with('/unused', 10)
            if expected:
                kill.assert_called_once_with(42, signal.SIGQUIT)
            else:
                kill.assert_not_called()

    def test_ipc_selection_requires_exact_creator_size_and_owners(self):
        self.assertEqual(list(owned_segments(self.IPC, 456, 'test')), ['123'])
        for output in (self.IPC.replace(' 56 ', ' 57 '), self.IPC.replace('test', 'other'),
                       self.IPC.replace('456', '789'), self.IPC + ' extra'):
            self.assertEqual(owned_segments(output, 456, 'test'), {})

    def test_ipc_diagnostic_failure_does_not_leave_database_running(self):
        with patch('fleet_marshal.pg_test.os.geteuid', return_value=501):
            cluster = Cluster()
        child = Mock(pid=456)
        child.poll.side_effect = [None, None, 0, 0]
        cluster.process = child
        with patch.object(cluster, 'capture_segments', side_effect=OSError('ipcs failed')), \
             patch.object(cluster, 'remove_own_orphans'), \
             patch('fleet_marshal.pg_test.os.killpg', side_effect=ProcessLookupError):
            with self.assertRaisesRegex(RuntimeError, 'database stopped; IPC inspection failed'):
                cluster.stop()
        child.send_signal.assert_called_once_with(signal.SIGINT)
        child.wait.assert_called_once_with(timeout=10)

    def test_failed_start_cleans_up_before_returning_error(self):
        with patch('fleet_marshal.pg_test.os.geteuid', return_value=501):
            cluster = Cluster()
        with patch.object(cluster, '_start', side_effect=RuntimeError('readiness failed')), \
             patch.object(cluster, 'stop') as stop:
            with self.assertRaisesRegex(RuntimeError, 'readiness failed'):
                cluster.start()
        stop.assert_called_once_with()

    def test_disk_guard_stops_only_own_cluster_on_growth_or_low_free_space(self):
        with patch('fleet_marshal.pg_test.os.geteuid', return_value=501):
            cluster = Cluster()
        cluster.directory = '/test/own-cluster'
        for free, size, must_stop in (
            (FREE_FLOOR, CLUSTER_LIMIT, False),
            (FREE_FLOOR - 1, 0, True),
            (FREE_FLOOR + CLUSTER_LIMIT, CLUSTER_LIMIT + 1, True),
        ):
            with patch('fleet_marshal.pg_test.shutil.disk_usage', return_value=SimpleNamespace(free=free)), \
                 patch('fleet_marshal.pg_test.disk_usage', return_value=size), \
                 patch.object(cluster, 'stop') as stop:
                if must_stop:
                    with self.assertRaisesRegex(RuntimeError, 'disk limit reached'):
                        cluster.enforce_disk()
                    stop.assert_called_once_with()
                else:
                    cluster.enforce_disk()
                    stop.assert_not_called()

    def test_dynamic_memory_stays_in_disposable_directory(self):
        self.assertIn("dynamic_shared_memory_type = 'mmap'", SETTINGS)

    def test_directory_held_by_surviving_backend_is_never_deleted(self):
        with patch('fleet_marshal.pg_test.os.geteuid', return_value=501):
            cluster = Cluster()
        with tempfile.TemporaryDirectory() as temporary:
            cluster.directory = Path(temporary) / 'cluster'
            cluster.directory.mkdir()
            surviving_backend = os.open(cluster.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(surviving_backend, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch('fleet_marshal.pg_test.pg_holders', return_value={}), \
                     self.assertRaisesRegex(RuntimeError, 'descendants still hold directory'):
                    cluster.stop()
                self.assertTrue(cluster.directory.is_dir())
            finally:
                os.close(surviving_backend)
            cluster.stop()
            self.assertFalse((Path(temporary) / 'cluster').exists())

    def test_orphan_removal_is_exact_and_requires_detachment_and_dead_creator(self):
        with patch('fleet_marshal.pg_test.os.geteuid', return_value=501):
            cluster = Cluster()
        cluster.process = SimpleNamespace(pid=456)
        cluster.segments = owned_segments(self.IPC, 456, 'test')
        with patch('fleet_marshal.pg_test.pwd.getpwuid', return_value=SimpleNamespace(pw_name='test')), \
             patch('fleet_marshal.pg_test.os.kill', side_effect=ProcessLookupError), \
             patch.object(cluster, 'ipc_status', return_value=self.IPC) as status, \
             patch('fleet_marshal.pg_test.subprocess.run') as remove:
            cluster.remove_own_orphans()
            self.assertEqual(remove.call_args.args[0], ['/usr/bin/ipcrm', '-m', '123'])
            remove.reset_mock()
            status.return_value = self.IPC.replace('staff 0 56', 'staff 1 56')
            with self.assertRaisesRegex(RuntimeError, 'still attached'):
                cluster.remove_own_orphans()
            remove.assert_not_called()
            status.return_value = self.IPC.replace('0x101', '0x202')
            cluster.remove_own_orphans()
            remove.assert_not_called()
        with patch('fleet_marshal.pg_test.os.kill', return_value=None):
            with self.assertRaisesRegex(RuntimeError, 'live or reused'):
                cluster.remove_own_orphans()

    def test_bootstrap_has_no_sql_superuser_or_role_admin(self):
        sql = bootstrap_sql('a' * 64)
        self.assertIn('NOSUPERUSER CREATEDB NOCREATEROLE', sql)
        self.assertIn('NOREPLICATION NOBYPASSRLS', sql)
        self.assertNotIn('ADMIN OPTION', sql)
        self.assertNotIn('pg_execute_server_program', sql)
        self.assertIn('CREATE ROLE service_role NOLOGIN BYPASSRLS;', sql)
        self.assertTrue(all(statement.endswith(';') for statement in sql.strip().split('\n\n')))

    def test_bootstrap_rejects_caller_sql_and_passwords(self):
        for value in ('', 'a' * 63, "'" * 64, 'A' * 64, 'a' * 65):
            with self.subTest(value=value), self.assertRaises(ValueError):
                bootstrap_sql(value)

    def test_root_execution_refused_before_any_database_work(self):
        with patch('fleet_marshal.pg_test.os.geteuid', return_value=0):
            with self.assertRaisesRegex(RuntimeError, 'must not run as root'):
                Cluster()

    def test_process_environment_has_no_inherited_credentials_or_loader_hooks(self):
        with patch('fleet_marshal.pg_test.os.geteuid', return_value=501), \
             patch.dict('os.environ', {'PGPASSWORD': 'secret', 'DYLD_INSERT_LIBRARIES': '/tmp/injected'}):
            cluster = Cluster()
        self.assertEqual(set(cluster.env), {'PATH', 'LC_ALL'})
        cluster.stop()
