import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest


RETAIN = runpy.run_path(str(Path(__file__).parents[1] / 'install/retain-install-rollback.py'))['retain']


class InstallRollbackRetentionTests(unittest.TestCase):
    def test_archive_uses_original_paths_and_bounded_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            backup = root / 'old-code.rollback'
            backup.write_bytes(b'previous code')
            store = Path('/var/backups/ai-link-installs')
            destination = root / 'usr/local/bin/ai-link'
            for _ in range(5):
                directory = RETAIN(root, store, [(destination, backup)])
            archives = sorted(directory.glob('install-*.tar.gz'))
            self.assertEqual(len(archives), 3)
            with tarfile.open(archives[-1]) as archive:
                self.assertEqual(archive.getnames(), ['usr/local/bin/ai-link'])
                self.assertEqual(archive.extractfile(archive.getmembers()[0]).read(), b'previous code')
            unrelated = directory / 'notes.txt'
            unrelated.write_text('keep')
            os.utime(archives[0], (1, 1))
            RETAIN(root, store, [])
            self.assertFalse(archives[0].exists())
            self.assertTrue(unrelated.exists())
            self.assertTrue(backup.exists())  # Installer owns discard, not this helper.

    def test_symlink_artifact_or_store_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            backup = root / 'backup'
            backup.symlink_to('/etc/passwd')
            with self.assertRaises(ValueError):
                RETAIN(root, Path('/rollback'), [(root / 'target', backup)])
            (root / 'linked').symlink_to(root / 'rollback')
            with self.assertRaises(ValueError):
                RETAIN(root, Path('/linked/subdir'), [])
