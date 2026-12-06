import hashlib
import importlib.util
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


if not (Path(__file__).resolve().parents[1] / "fleet_marshal" / "private" / "backup").is_dir():
    # The backup implementation is an optional installation extension.
    raise unittest.SkipTest("the optional AI-Link backup integration is not installed")
SPEC = importlib.util.spec_from_file_location(
    'dr_receive', Path(__file__).resolve().parents[1] / 'install/dr-receive.py')
receiver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(receiver)
NOW = datetime(2026, 10, 14, 12, 1, tzinfo=timezone.utc).timestamp()
FINGERPRINT = 'A' * 40


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.inbox = self.root / 'inbox'
        self.private = self.root / 'private'
        self.mount = self.root / 'mount'
        self.magic = self.mount / 'ai-link-backups'
        for path in (self.inbox, self.private, self.mount, self.magic):
            path.mkdir(mode=0o700)
        self.public = self.root / 'public.gpg'
        self.public.write_bytes(b'public key fixture')
        self.verify = patch.object(receiver.backup, 'verify', side_effect=self.fake_verify)
        self.encrypt = patch.object(receiver.archive, 'encrypt', side_effect=self.fake_encrypt)
        self.verify.start()
        self.encrypt_mock = self.encrypt.start()
        self.addCleanup(self.verify.stop)
        self.addCleanup(self.encrypt.stop)

    def snapshot(self, second):
        path = self.inbox / f'snapshot-20261014T1200{second:02d}.000000Z'
        path.mkdir(mode=0o700, exist_ok=True)
        manifest = path / 'manifest.json'
        if not manifest.exists():
            manifest.write_bytes(b'{"total_bytes":42,"tag":"one"}\n')
            manifest.chmod(0o600)
        return path

    @staticmethod
    def archive_name(snapshot):
        return snapshot.name + '.' + receiver.backup.digest(snapshot / 'manifest.json') + receiver.SUFFIX

    @staticmethod
    def fake_verify(snapshot):
        return json.loads((snapshot / 'manifest.json').read_text())

    @staticmethod
    def fake_encrypt(snapshot, public, fingerprint, output, *, verify):
        before = verify(snapshot)
        data = b'ciphertext:' + snapshot.name.encode()
        output.write_bytes(data)
        output.chmod(0o600)
        if verify(snapshot) != before:
            raise ValueError('changed during encryption')
        return hashlib.sha256(data).hexdigest()

    def run_receive(self):
        with patch.object(receiver, '_mount', return_value=self.magic):
            return receiver.receive(self.inbox, self.private, self.mount, self.magic,
                                    self.public, FINGERPRINT, now=NOW)

    def run_locked_receive(self):
        descriptor = os.open(self.private, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with patch.object(receiver, '_mount', return_value=self.magic):
                return receiver.receive(self.inbox, self.private, self.mount, self.magic,
                                        self.public, FINGERPRINT, now=NOW,
                                        lock_fd=descriptor, cleanup_plaintext=True)
        finally:
            os.close(descriptor)

    def test_normal_and_repeat_reuses_immutable_private_ciphertext(self):
        snapshot = self.snapshot(30)
        first = self.run_receive()
        filename = self.archive_name(snapshot)
        private = self.private / filename
        magic = self.magic / filename
        inode = private.stat().st_ino
        self.assertEqual(first['sha256'], receiver.archive.digest(private))
        self.assertEqual(magic.read_bytes(), private.read_bytes())
        self.assertEqual(first['ciphertext_bytes'], len(private.read_bytes()))
        self.assertTrue(first['verified'])
        self.assertEqual(first['manifest_sha256'], receiver.backup.digest(snapshot / 'manifest.json'))
        self.assertEqual(self.run_receive(), first)
        self.assertEqual(private.stat().st_ino, inode)
        self.assertEqual(self.encrypt_mock.call_count, 1)
        self.assertFalse(list(self.private.glob('.ai-link-*')))

    def test_same_name_new_valid_manifest_cannot_reuse_old_ciphertext(self):
        snapshot = self.snapshot(30)
        self.run_receive()
        old_name = self.archive_name(snapshot)
        old_private = (self.private / old_name).read_bytes()
        old_magic = (self.magic / old_name).read_bytes()
        manifest = snapshot / 'manifest.json'
        manifest.write_bytes(b'{"total_bytes":42,"tag":"two"}\n')
        self.assertNotEqual(old_name, self.archive_name(snapshot))
        with self.assertRaises(ValueError):
            self.run_receive()
        self.assertEqual((self.private / old_name).read_bytes(), old_private)
        self.assertEqual((self.magic / old_name).read_bytes(), old_magic)
        self.assertEqual(self.encrypt_mock.call_count, 1)

    def test_manifest_change_during_encryption_never_publishes(self):
        snapshot = self.snapshot(30)

        def mutate(snapshot, public, fingerprint, output, *, verify):
            digest = self.fake_encrypt(snapshot, public, fingerprint, output, verify=verify)
            (snapshot / 'manifest.json').write_bytes(b'{"total_bytes":42,"tag":"two"}\n')
            return digest

        with patch.object(receiver.archive, 'encrypt', side_effect=mutate):
            with self.assertRaises(ValueError):
                self.run_receive()
        self.assertFalse(list(self.private.iterdir()))
        self.assertFalse(list(self.magic.iterdir()))

    def test_guest_mode_magic_copy_is_accepted_when_hash_matches(self):
        snapshot = self.snapshot(30)
        self.run_receive()
        magic = self.magic / self.archive_name(snapshot)
        magic.chmod(0o666)
        self.assertTrue(self.run_receive()['verified'])
        self.assertEqual(self.encrypt_mock.call_count, 1)

    def test_fixed_rrsync_runs_under_shared_lock_then_receives(self):
        self.snapshot(30)
        latest = receiver._latest
        with patch.object(receiver, 'INBOX', self.inbox), \
                patch.object(receiver, '_mount', return_value=self.magic), \
                patch.object(receiver, '_latest', side_effect=lambda inbox, _: latest(inbox, NOW)), \
                patch.object(receiver.subprocess, 'run') as run:
            result = receiver.receive_upload(self.inbox, self.private, self.mount,
                                             self.magic, self.public, FINGERPRINT)
        self.assertTrue(result['verified'])
        run.assert_called_once_with(['/usr/bin/rrsync', str(self.inbox)], check=True)

    def test_forced_mode_json_uses_stderr_only(self):
        output, errors = io.StringIO(), io.StringIO()
        reply = {'verified': True, 'snapshot': 'snapshot-20261014T120030.000000Z',
                 'total_bytes': 42, 'manifest_sha256': 'b' * 64,
                 'ciphertext_bytes': 7, 'sha256': 'a' * 64}
        with patch.object(sys, 'argv', ['dr-receive', '--receive', '--public-key',
                                        str(self.public), '--fingerprint', FINGERPRINT]), \
                patch.object(receiver, 'load_profile', return_value={
                    'schema_version': 1, 'role': 'dr-receive', 'mountpoint': str(self.mount),
                }) as load, \
                patch.object(receiver, 'receive_upload', return_value=reply) as receive, \
                redirect_stdout(output), redirect_stderr(errors):
            self.assertEqual(receiver.main(), 0)
        load.assert_called_once_with(receiver.PROFILE, 'dr-receive')
        receive.assert_called_once_with(receiver.INBOX, receiver.PRIVATE, self.mount,
                                        self.mount / 'ai-link-backups', self.public, FINGERPRINT)
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(json.loads(errors.getvalue()), reply)

    def test_failed_rrsync_does_not_process_snapshot(self):
        self.snapshot(30)
        with patch.object(receiver, 'INBOX', self.inbox), \
                patch.object(receiver, '_mount', return_value=self.magic), \
                patch.object(receiver.subprocess, 'run',
                             side_effect=subprocess.CalledProcessError(23, 'rrsync')):
            with self.assertRaises(subprocess.CalledProcessError):
                receiver.receive_upload(self.inbox, self.private, self.mount,
                                        self.magic, self.public, FINGERPRINT)
        self.encrypt_mock.assert_not_called()
        self.assertFalse(list(self.private.iterdir()))

    def test_inherited_lock_fd_must_match_private_root(self):
        self.snapshot(30)
        descriptor = os.open(self.inbox, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with patch.object(receiver, '_mount', return_value=self.magic):
                with self.assertRaises(ValueError):
                    receiver.receive(self.inbox, self.private, self.mount, self.magic,
                                     self.public, FINGERPRINT, now=NOW, lock_fd=descriptor)
        finally:
            os.close(descriptor)
        self.encrypt_mock.assert_not_called()

    def test_corrupt_snapshot_never_encrypts_or_publishes(self):
        self.snapshot(30)
        with patch.object(receiver.backup, 'verify', side_effect=ValueError('corrupt')):
            with self.assertRaises(ValueError):
                self.run_receive()
        self.encrypt_mock.assert_not_called()
        self.assertFalse(list(self.private.iterdir()))
        self.assertFalse(list(self.magic.iterdir()))

    def test_disconnect_keeps_private_and_retry_does_not_reencrypt(self):
        snapshot = self.snapshot(30)
        with patch.object(receiver, '_publish_magic', side_effect=OSError('disconnected')):
            with self.assertRaises(OSError):
                self.run_receive()
        private = self.private / self.archive_name(snapshot)
        self.assertTrue(private.is_file())
        self.assertFalse(list(self.magic.iterdir()))
        self.run_receive()
        self.assertEqual(self.encrypt_mock.call_count, 1)
        self.assertEqual((self.magic / private.name).read_bytes(), private.read_bytes())

    def test_missing_mount_rejected_before_any_write(self):
        self.snapshot(30)
        with self.assertRaises(ValueError):
            receiver.receive(self.inbox, self.private, self.mount, self.magic,
                             self.public, FINGERPRINT, now=NOW)
        self.encrypt_mock.assert_not_called()
        self.assertFalse(list(self.private.iterdir()))

    def test_stale_and_future_newest_fail_closed(self):
        for second, now in ((30, NOW + 37 * 3600), (30, NOW - 400)):
            with self.subTest(now=now):
                self.snapshot(second)
                with patch.object(receiver, '_mount', return_value=self.magic):
                    with self.assertRaises(ValueError):
                        receiver.receive(self.inbox, self.private, self.mount, self.magic,
                                         self.public, FINGERPRINT, now=now)
        self.encrypt_mock.assert_not_called()

    def test_retention_keeps_four_checked_pairs_and_legacy_plaintext(self):
        names = []
        for second in range(30, 35):
            names.append(self.snapshot(second).name)
            self.run_receive()
        self.assertFalse((self.private / self.archive_name(self.inbox / names[0])).exists())
        self.assertFalse((self.magic / self.archive_name(self.inbox / names[0])).exists())
        for name in names[1:]:
            archive_name = self.archive_name(self.inbox / name)
            self.assertEqual((self.private / archive_name).read_bytes(),
                             (self.magic / archive_name).read_bytes())
        for name in names:
            self.assertTrue((self.inbox / name).is_dir())

    def test_missing_retained_pair_blocks_all_deletion(self):
        names = []
        for second in range(30, 34):
            names.append(self.snapshot(second).name)
            self.run_receive()
        missing = self.magic / self.archive_name(self.inbox / names[2])
        missing.unlink()
        self.snapshot(34)
        with self.assertRaises(ValueError):
            self.run_receive()
        self.assertTrue((self.private / self.archive_name(self.inbox / names[0])).exists())
        self.assertTrue((self.magic / self.archive_name(self.inbox / names[0])).exists())

    def test_crash_between_pair_unlinks_repairs_old_orphan_on_retry(self):
        names = []
        for second in range(30, 34):
            names.append(self.archive_name(self.snapshot(second)))
            self.run_receive()
        self.snapshot(34)
        original_unlink = os.unlink
        old_unlinks = 0

        def interrupted_unlink(path, *args, **kwargs):
            nonlocal old_unlinks
            if path == names[0]:
                old_unlinks += 1
                if old_unlinks == 2:
                    raise OSError('simulated crash after Magic unlink')
            return original_unlink(path, *args, **kwargs)

        with patch.object(receiver.os, 'unlink', side_effect=interrupted_unlink):
            with self.assertRaises(OSError):
                self.run_receive()
        self.assertFalse((self.magic / names[0]).exists())
        self.assertTrue((self.private / names[0]).exists())
        self.run_receive()
        self.assertFalse((self.private / names[0]).exists())

    def test_shared_lock_removes_only_old_verified_bound_plaintext(self):
        legacy = self.snapshot(20)
        old = self.snapshot(30)
        old_name = self.archive_name(old)
        for second in range(30, 34):
            self.snapshot(second)
            self.run_receive()
        self.snapshot(34)
        self.run_locked_receive()
        self.assertFalse(old.exists())
        self.assertFalse((self.private / old_name).exists())
        self.assertTrue(legacy.exists())

    def test_changed_old_plaintext_blocks_scoped_cleanup(self):
        old = self.snapshot(30)
        old_name = self.archive_name(old)
        for second in range(30, 34):
            self.snapshot(second)
            self.run_receive()
        (old / 'manifest.json').write_bytes(b'{"total_bytes":42,"tag":"two"}\n')
        self.snapshot(34)
        diagnostics = io.StringIO()
        with redirect_stderr(diagnostics):
            self.assertTrue(self.run_locked_receive()['verified'])
        self.assertIn('preserving unverified old snapshot', diagnostics.getvalue())
        self.assertTrue(old.exists())
        self.assertTrue((self.private / old_name).exists())
        self.assertTrue((self.magic / old_name).exists())

    def test_interrupted_plaintext_removal_does_not_block_next_backup(self):
        old = self.snapshot(30)
        old_name = self.archive_name(old)
        for second in range(30, 34):
            self.snapshot(second)
            self.run_receive()
        self.snapshot(34)

        def interrupted_remove(path, parent):
            (path / 'manifest.json').unlink()
            raise OSError('simulated interruption inside recursive removal')

        diagnostics = io.StringIO()
        with patch.object(receiver.backup, '_remove_tree', side_effect=interrupted_remove), \
                redirect_stderr(diagnostics):
            self.assertTrue(self.run_locked_receive()['verified'])
        self.assertTrue(old.is_dir())
        self.assertFalse((old / 'manifest.json').exists())
        self.assertTrue((self.private / old_name).exists())
        self.assertTrue((self.magic / old_name).exists())
        self.snapshot(35)
        with redirect_stderr(diagnostics):
            result = self.run_locked_receive()
        self.assertTrue(result['verified'])
        self.assertIn('preserving unverified old snapshot', diagnostics.getvalue())
        self.assertTrue((self.private / old_name).exists())
        self.assertTrue((self.magic / old_name).exists())

    def test_mismatched_existing_magic_is_never_overwritten(self):
        snapshot = self.snapshot(30)
        target = self.magic / self.archive_name(snapshot)
        target.write_bytes(b'foreign')
        target.chmod(0o600)
        with self.assertRaises(ValueError):
            self.run_receive()
        self.assertEqual(target.read_bytes(), b'foreign')

    def test_newer_private_archive_blocks_out_of_order_receive(self):
        self.snapshot(30)
        future = self.private / ('snapshot-20261014T120031.000000Z.' + '0' * 64 + receiver.SUFFIX)
        future.write_bytes(b'existing')
        future.chmod(0o600)
        with self.assertRaises(ValueError):
            self.run_receive()
        self.encrypt_mock.assert_not_called()
        self.assertFalse(list(self.magic.iterdir()))

    def test_unsafe_names_and_symlinks_rejected_before_write(self):
        self.snapshot(30)
        bad = self.inbox / 'snapshot-20261014T120031.000000Z-extra'
        bad.mkdir()
        with self.assertRaises(ValueError):
            self.run_receive()
        bad.rmdir()
        link = self.inbox / 'snapshot-20261014T120031.000000Z'
        link.symlink_to(self.inbox / 'snapshot-20261014T120030.000000Z')
        with self.assertRaises(ValueError):
            self.run_receive()
        link.unlink()
        target = self.private / self.archive_name(self.inbox / 'snapshot-20261014T120030.000000Z')
        target.symlink_to(self.public)
        with self.assertRaises((ValueError, OSError)):
            self.run_receive()
        self.assertFalse(list(self.magic.iterdir()))

    def test_private_permissions_and_magic_symlink_fail_closed(self):
        snapshot = self.snapshot(30)
        self.private.chmod(0o755)
        with self.assertRaises(ValueError):
            self.run_receive()
        self.private.chmod(0o700)
        target = self.magic / self.archive_name(snapshot)
        target.symlink_to(self.public)
        with self.assertRaises((ValueError, OSError)):
            self.run_receive()
        self.assertTrue(target.is_symlink())

    def test_older_magic_symlink_blocks_encryption_before_write(self):
        self.snapshot(30)
        link = self.magic / ('snapshot-20261014T120029.000000Z.' + '0' * 64 + receiver.SUFFIX)
        link.symlink_to(self.public)
        with self.assertRaises((ValueError, OSError)):
            self.run_receive()
        self.encrypt_mock.assert_not_called()
        self.assertFalse(list(self.private.iterdir()))

    def test_fifo_ciphertext_rejected_without_blocking(self):
        snapshot = self.snapshot(30)
        fifo = self.magic / self.archive_name(snapshot)
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            self.run_receive()
        self.encrypt_mock.assert_not_called()

    def test_unknown_private_entry_and_symlinked_magic_directory_rejected(self):
        self.snapshot(30)
        unknown = self.private / 'unknown'
        unknown.symlink_to(self.public)
        with self.assertRaises((ValueError, OSError)):
            self.run_receive()
        self.encrypt_mock.assert_not_called()
        unknown.unlink()
        self.magic.rmdir()
        self.magic.symlink_to(self.private)
        with self.assertRaises((ValueError, OSError)):
            self.run_receive()
        self.encrypt_mock.assert_not_called()


if __name__ == '__main__':
    unittest.main()
