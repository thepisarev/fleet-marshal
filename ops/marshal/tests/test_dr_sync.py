import importlib.util
import json
import hashlib
import io
import contextlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

if not (Path(__file__).resolve().parents[1] / "fleet_marshal" / "private" / "backup").is_dir():
    # The backup implementation is an optional installation extension.
    raise unittest.SkipTest("the optional AI-Link backup integration is not installed")
SPEC = importlib.util.spec_from_file_location(
    'dr_sync', Path(__file__).resolve().parents[1] / 'install/dr-sync.py')
sync = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)


class DrSyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'snapshot-20261014T120000.123456Z'
        self.source.mkdir()
        (self.source / 'manifest.json').write_bytes(b'fixture')
        self.manifest_sha256 = hashlib.sha256(b'fixture').hexdigest()
        self.root_patch = patch.object(sync, 'SEAL_ROOT', self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    def test_failed_seal_never_transfers_previous_backup(self):
        with patch.object(sync, 'cleanup', return_value=True), \
                patch.object(sync, 'run_json', side_effect=ValueError('failed')), \
                patch.object(sync.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                sync.transfer()
            run.assert_not_called()

    def test_transfer_does_not_delete_history_and_requires_remote_verification(self):
        replies = [{'snapshot': str(self.source)}, {'total_bytes': 12345}]
        with patch.object(sync, 'cleanup', return_value=True), \
                patch.object(sync, 'run_json', side_effect=replies), \
                patch.object(sync.subprocess, 'run') as run:
            run.return_value.stderr = json.dumps({'verified': True,
                'snapshot': self.source.name, 'total_bytes': 12345,
                'manifest_sha256': self.manifest_sha256,
                'ciphertext_bytes': 234, 'sha256': 'a' * 64})
            result = sync.transfer()
        command = run.call_args.args[0]
        self.assertNotIn('--delete', command)
        self.assertIn('--checksum', command)
        self.assertEqual(result['total_bytes'], 12345)
        self.assertTrue(result['remote_verified'])

    def test_receiver_cleanup_warning_reaches_journal_and_success_notification(self):
        replies = [{'snapshot': str(self.source)}, {'total_bytes': 12345}]
        warning = ('ai-link-dr-receive: preserving unverified old snapshot '
                   'snapshot-20261013T120000.000000Z and ciphertext (BackupError)')
        confirmation = json.dumps({'verified': True, 'snapshot': self.source.name,
            'total_bytes': 12345, 'manifest_sha256': self.manifest_sha256,
            'ciphertext_bytes': 234, 'sha256': 'a' * 64})
        logged = io.StringIO()
        with patch.object(sync, 'cleanup', return_value=True), \
                patch.object(sync, 'run_json', side_effect=replies), \
                patch.object(sync.subprocess, 'run') as run, \
                contextlib.redirect_stderr(logged):
            run.return_value.stderr = warning + '\n' + confirmation
            result = sync.transfer()
        self.assertEqual(result['cleanup_warnings'], 1)
        self.assertIn(warning, logged.getvalue())
        self.assertIn('Очистка старых копий отложена: 1', sync.success_message(result))

    def test_gc_error_or_timeout_warns_but_does_not_suppress_fresh_backup(self):
        confirmed = json.dumps({'verified': True, 'snapshot': self.source.name,
            'total_bytes': 12345, 'manifest_sha256': self.manifest_sha256,
            'ciphertext_bytes': 234, 'sha256': 'a' * 64})
        errors = [subprocess.TimeoutExpired(sync.GC, 120),
                  subprocess.CalledProcessError(7, sync.GC, stderr='fake-tg-token')]
        for error in errors:
            with self.subTest(error=type(error).__name__):
                replies = [{'snapshot': str(self.source)}, {'total_bytes': 12345}]
                rsync = subprocess.CompletedProcess([], 0, '', confirmed)
                logged = io.StringIO()
                with patch.object(sync, 'run_json', side_effect=replies), \
                        patch.object(sync.subprocess, 'run', side_effect=[error, rsync]) as run, \
                        contextlib.redirect_stderr(logged):
                    result = sync.transfer()
                self.assertTrue(result['remote_verified'])
                self.assertTrue(result['gc_warning'])
                self.assertEqual(run.call_args_list[0].args[0], sync.GC)
                self.assertEqual(run.call_args_list[0].kwargs['timeout'], 120)
                self.assertIn('accepted-result GC failed', logged.getvalue())
                self.assertNotIn('fake-tg-token', logged.getvalue())
                self.assertIn('Очистка принятых результатов не удалась',
                              sync.success_message(result))

    def test_remote_confirmation_rejects_missing_wrong_or_ambiguous(self):
        good = {'verified': True, 'snapshot': self.source.name, 'total_bytes': 123,
                'manifest_sha256': self.manifest_sha256,
                'ciphertext_bytes': 20, 'sha256': 'a' * 64}
        valid = json.dumps(good)
        self.assertEqual(sync.confirmation('SSH warning\n' + valid, self.source.name, 123,
                                          self.manifest_sha256), good)
        bad = ['', 'rsync success', valid + '\n' + valid]
        for key, value in [('snapshot', 'wrong'), ('verified', False),
                           ('total_bytes', 124), ('total_bytes', True),
                           ('manifest_sha256', 'b' * 64),
                           ('ciphertext_bytes', 0), ('sha256', 'bad')]:
            bad.append(json.dumps(dict(good, **{key: value})))
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                sync.confirmation(value, self.source.name, 123, self.manifest_sha256)

    def test_bad_path_or_symlink_never_transfers(self):
        link = self.root / 'snapshot-20261014T120001.123456Z'
        link.symlink_to(self.source)
        for source in [link, self.root / '../elsewhere', self.root / 'wrong']:
            with self.subTest(source=source), patch.object(sync, 'cleanup', return_value=True), \
                    patch.object(sync, 'run_json', return_value={'snapshot': str(source)}), \
                    patch.object(sync.subprocess, 'run') as run:
                with self.assertRaises(ValueError):
                    sync.transfer()
                run.assert_not_called()

    def test_transfer_failure_is_not_success(self):
        with patch.object(sync, 'cleanup', return_value=True), \
                patch.object(sync, 'run_json', side_effect=[
                {'snapshot': str(self.source)}, {'total_bytes': 123}]), \
                patch.object(sync.subprocess, 'run',
                             side_effect=subprocess.CalledProcessError(23, 'rsync')):
            with self.assertRaises(subprocess.CalledProcessError):
                sync.transfer()

    def test_verifier_must_confirm_success(self):
        for output in ['{}', '{"verified": false}', '[]', 'invalid']:
            with self.subTest(output=output), patch.object(sync.subprocess, 'run',
                    return_value=subprocess.CompletedProcess([], 0, output, '')):
                with self.assertRaises(ValueError):
                    sync.run_json(['verify'])

    def test_notification_error_never_logs_token(self):
        output = io.StringIO()
        with patch.dict(sync.os.environ, {'TG_TOKEN': 'fake-tg-token', 'TG_CHAT': '123'}), \
                patch.object(sync.urllib.request, 'urlopen',
                             side_effect=OSError('fake-tg-token URL failed')), \
                contextlib.redirect_stderr(output):
            self.assertFalse(sync.notify('failure'))
        self.assertNotIn('fake-tg-token', output.getvalue())

    def test_notification_uses_actual_message_and_checks_response(self):
        with patch.dict(sync.os.environ, {'TG_TOKEN': 'test', 'TG_CHAT': '123'}), \
                patch.object(sync.urllib.request, 'urlopen') as send:
            send.return_value.__enter__.return_value = io.StringIO('{"ok": true}')
            self.assertTrue(sync.notify('Data: 12345 bytes'))
            body = sync.urllib.parse.parse_qs(send.call_args.args[0].data.decode())
            self.assertEqual(body['text'], ['Data: 12345 bytes'])
