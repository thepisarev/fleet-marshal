import importlib.util
import os
from pathlib import Path
import tempfile
import shutil
import subprocess
import tarfile
import unittest
from unittest.mock import patch

if not (Path(__file__).resolve().parents[1] / "fleet_marshal" / "private" / "backup").is_dir():
    # The backup implementation is an optional installation extension.
    raise unittest.SkipTest("the optional AI-Link backup integration is not installed")
SPEC = importlib.util.spec_from_file_location(
    'dr_archive', Path(__file__).resolve().parents[1] / 'install/dr-archive.py')
archive = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(archive)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'source.gpg'
        self.source.write_bytes(b'encrypted fixture')
        self.destination = self.root / 'saved.gpg'
        self.expected = archive.digest(self.source)

    def test_publish_verified_bytes_and_repeat_without_replacing(self):
        archive.publish(self.source, self.destination, self.expected)
        original = self.destination.stat().st_ino
        archive.publish(self.source, self.destination, self.expected)
        self.assertEqual(self.destination.stat().st_ino, original)
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())
        self.assertFalse(list(self.root.glob('*.partial')))

    def test_mismatch_or_existing_foreign_archive_is_preserved(self):
        self.destination.write_bytes(b'previous backup')
        with self.assertRaises((ValueError, OSError)):
            archive.publish(self.source, self.destination, self.expected)
        self.assertEqual(self.destination.read_bytes(), b'previous backup')

    def test_symlink_destination_is_refused(self):
        self.destination.symlink_to(self.source)
        with self.assertRaises((ValueError, OSError)):
            archive.publish(self.source, self.destination, self.expected)

    def test_fifo_destination_is_refused_without_waiting_for_writer(self):
        os.mkfifo(self.destination)
        with self.assertRaises(ValueError):
            archive.publish(self.source, self.destination, self.expected)

    def test_readback_failure_does_not_publish(self):
        with patch.object(archive.shutil, 'copyfileobj', side_effect=lambda src, dst, **kw: dst.write(b'corrupt')):
            with self.assertRaises(ValueError):
                archive.publish(self.source, self.destination, self.expected)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob('*.partial')))

    def test_verification_failure_never_starts_encryption(self):
        with patch.object(archive.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                archive.encrypt(self.root, self.source, 'A' * 40, self.destination,
                                verify=lambda _: (_ for _ in ()).throw(ValueError('corrupt')))
            run.assert_not_called()

    @unittest.skipUnless(shutil.which('gpg'), 'GPG is required for crypto round-trip')
    def test_real_encrypt_copy_decrypt_roundtrip(self):
        home = self.root / 'private-keyring'
        home.mkdir(mode=0o700)
        base = ['gpg', '--homedir', str(home), '--batch']
        self.addCleanup(subprocess.run,
                        ['gpgconf', '--homedir', str(home), '--kill', 'gpg-agent'],
                        capture_output=True, timeout=20)
        subprocess.run(base + ['--pinentry-mode', 'loopback', '--passphrase', '',
                               '--quick-generate-key', 'Backup test', 'rsa2048', 'encr', '0'],
                       check=True, capture_output=True, timeout=60)
        keys = subprocess.run(base + ['--with-colons', '--list-keys'],
                              check=True, capture_output=True, text=True).stdout
        fingerprint = next(line.split(':')[9] for line in keys.splitlines()
                           if line.startswith('fpr:'))
        public = self.root / 'public.gpg'
        public.write_bytes(subprocess.run(base + ['--export', fingerprint],
                                          check=True, capture_output=True).stdout)
        snapshot = self.root / 'snapshot-20261014T120000.123456Z'
        snapshot.mkdir()
        payload = snapshot / 'result.patch'
        payload.write_bytes(b'private result, must survive recovery\n')
        expected_payload = archive.digest(payload)
        encrypted = self.root / 'staged.gpg'
        checksum = archive.encrypt(snapshot, public, fingerprint, encrypted,
                                   verify=lambda _: archive.digest(payload))
        archive.publish(encrypted, self.destination, checksum)
        restored = self.root / 'restored.tar.gz'
        subprocess.run(base + ['--output', str(restored), '--decrypt', str(self.destination)],
                       check=True, capture_output=True, timeout=60)
        with tarfile.open(restored) as tar:
            data = tar.extractfile(f'{snapshot.name}/result.patch').read()
        self.assertEqual(data, payload.read_bytes())
        self.assertEqual(archive.digest(payload), expected_payload)
        self.assertNotIn(payload.read_bytes(), self.destination.read_bytes())
