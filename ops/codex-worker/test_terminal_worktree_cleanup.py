"""Task cleanup regression checks using disposable Git repositories; no ps/lsof."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "marshal"))
from fleet_marshal import pro_salvage

SOURCE = Path(__file__).with_name('ai-link-codex-task').read_text()
CLEANUP = SOURCE.split('<<\'PY\' || die "private task cleanup incomplete; preserved identity allows retry" 70\n', 1)[1].split('\nPY\n', 1)[0]
MIGRATE = SOURCE.split("<<'PY_CLEANED_MARKER' || die \"could not retain cleaned task identity\" 70\n", 1)[1].split('\nPY_CLEANED_MARKER', 1)[0]
MARKER = 'isolated_repo_marker_for() {' + SOURCE.split('isolated_repo_marker_for() {', 1)[1].split('\n}', 1)[0] + '\n}'


class TerminalWorktreeCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.project = self.root / 'project'
        self.project.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        self.env.update(HOME=str(self.root), AI_LINK_PACKAGE_ROOT=str(Path(__file__).resolve().parents[1] / "marshal"),
                        AI_LINK_PACKAGE_NAME="fleet_marshal", GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null',
                        GIT_AUTHOR_NAME='Test', GIT_AUTHOR_EMAIL='test@example.invalid',
                        GIT_COMMITTER_NAME='Test', GIT_COMMITTER_EMAIL='test@example.invalid')
        self.git(self.project, 'init', '-q')
        (self.project / 'source').write_text('base\n')
        self.git(self.project, 'add', 'source')
        self.git(self.project, 'commit', '-qm', 'base')
        self.base = self.git(self.project, 'rev-parse', 'HEAD')
        self.task = '00000000-0000-4000-8000-000000000000'
        self.branch = 'ai-link/' + self.task + '/attempt-1'
        self.trees = self.root / 'worktrees'
        self.tree = self.trees / self.task / 'attempt-1'
        self.tree.parent.mkdir(parents=True)
        self.tree.mkdir()
        self.git(self.tree, 'init', '-q')
        (self.tree / '.git/objects/info/alternates').write_text(
            str(self.project / '.git/objects') + '\n')
        self.git(self.tree, 'checkout', '-q', self.base)
        self.git(self.tree, 'checkout', '-qb', self.branch)
        self.attempt = self.root / 'tasks' / ('task-' + self.task) / 'attempt-1'
        self.attempt.mkdir(parents=True)
        self.marker = self.tree.with_suffix('.isolated')
        self.marker.write_text(json.dumps({'base_sha': self.base, 'branch': self.branch}))
        self.verification = self.attempt / 'worktree-state.crash.json'
        self.verification.write_text(json.dumps({'valid': False, 'useful': False,
                                               'head': self.base, 'branch': self.branch}))
        self.patch = self.attempt / 'recovery.patch'
        self.patch.write_text('retained patch')

    def git(self, repo, *args):
        return subprocess.check_output(['/usr/bin/git', '-C', str(repo), *args],
                                       env=self.env, stderr=subprocess.PIPE, text=True).strip()

    def cleanup(self):
        return subprocess.run([sys.executable, '-c', CLEANUP, str(self.tree), str(self.trees),
                               str(self.project), self.branch, str(self.attempt / 'worktree-state.json'),
                               str(self.marker)], env=self.env, capture_output=True, text=True)

    def migrate(self, target=None):
        target = target or self.attempt / 'cleaned-isolated.json'
        return subprocess.run([sys.executable, '-c', MIGRATE, str(self.marker), str(target), str(self.tree)],
                              capture_output=True, text=True)

    def test_unchanged_crash_can_clean_without_a_promoted_result_branch(self):
        refs = self.git(self.project, 'show-ref')
        result = self.cleanup()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.tree.exists())
        self.assertEqual(self.git(self.project, 'show-ref'), refs)
        self.assertEqual(self.patch.read_text(), 'retained patch')
        migrated = self.migrate()
        self.assertEqual(migrated.returncode, 0, migrated.stderr)
        self.tree.parent.rmdir()
        self.assertFalse(self.tree.parent.exists())
        archived = self.attempt / 'cleaned-isolated.json'
        self.assertTrue(archived.exists())
        # Lookup after migration must preserve exact retry identity even though
        # the worktree's parent directory no longer exists.
        shell = 'valid_task_id() { :; }; valid_attempt() { :; };\n' + MARKER + '\n' + 'isolated_repo_marker_for "$1" 1'
        found = subprocess.check_output(['bash', '-c', shell, 'test', 'task-' + self.task],
            env={**self.env, 'tasks': str(self.root / 'tasks'), 'worktrees': str(self.trees)}, text=True)
        self.assertEqual(found.strip(), str(archived))
        self.marker = archived
        self.assertEqual(self.migrate().returncode, 0)

    def test_modified_or_untracked_work_is_preserved_even_if_metadata_says_empty(self):
        (self.tree / '.git/info/exclude').write_text('ignored.patch\n')
        for path in ('source', 'draft.patch', 'ignored.patch'):
            with self.subTest(path=path):
                destination = self.tree / path
                original = destination.read_bytes() if destination.exists() else None
                destination.write_text('new work')
                result = self.cleanup()
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(self.tree.exists())
                self.assertIn('unsaved changes', result.stderr)
                if original is None:
                    destination.unlink()
                else:
                    destination.write_bytes(original)

    def test_unknown_failed_assessment_and_unretained_commits_are_preserved(self):
        self.verification.write_text(json.dumps({'valid': False, 'head': self.base, 'branch': self.branch}))
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.assertTrue(self.tree.exists())
        self.verification.write_text(json.dumps({'valid': False, 'useful': True,
            'head': self.base, 'branch': self.branch}))
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.assertTrue(self.tree.exists())
        self.git(self.tree, 'commit', '--allow-empty', '-qm', 'unverified work')
        self.verification.write_text(json.dumps({'valid': False, 'useful': False,
            'head': self.git(self.tree, 'rev-parse', 'HEAD'), 'branch': self.branch}))
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.assertTrue(self.tree.exists())

    def test_commit_left_only_in_reflog_after_reset_is_preserved(self):
        (self.tree / 'source').write_text('lost work\n')
        self.git(self.tree, 'commit', '-qam', 'work then reset')
        self.git(self.tree, 'reset', '-q', '--hard', self.base)
        result = self.cleanup()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('outside its branch', result.stderr)
        self.assertTrue(self.tree.exists())

    def test_interrupted_base_cleanup_reuses_durable_inode_identity(self):
        info = self.tree.stat()
        marker = json.loads(self.marker.read_text())
        marker['cleanup'] = dict(head=self.base, dev=info.st_dev, ino=info.st_ino)
        self.marker.write_text(json.dumps(marker))
        self.tree.rename(self.tree.with_suffix('.deleting'))
        result = self.cleanup()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.tree.with_suffix('.deleting').exists())
        self.assertEqual(self.patch.read_text(), 'retained patch')

    def test_preserved_work_guard_covers_unfinished_attempts_and_readonly(self):
        function = 'cleanup_has_preserved_tree() {' + SOURCE.split('cleanup_has_preserved_tree() {', 1)[1].split('\n}', 1)[0] + '\n}'
        reader = 'json_field() {' + SOURCE.split('json_field() {', 1)[1].split('\n}', 1)[0] + '\n}\n'
        script = reader + function + '\ncleanup_has_preserved_tree "$1" "$2"'
        # A done attempt's work is its promoted branch (retention is checked
        # before removal); only unfinished work waits for owner salvage.
        for state, guarded in (('done', False), ('failed', True), ('crashed', True)):
            with self.subTest(state=state):
                (self.attempt / 'meta.json').write_text(json.dumps({'state': state, 'work_preserved': True}))
                result = subprocess.run(['bash', '-c', script, 'test', str(self.attempt), str(self.tree)])
                self.assertEqual(result.returncode, 0 if guarded else 1)
        self.tree.rename(self.root / 'saved-tree')
        self.assertEqual(subprocess.run(['bash', '-c', script, 'test', str(self.attempt), str(self.tree)]).returncode, 1)
        (self.attempt / 'review-repo').mkdir()
        self.assertEqual(subprocess.run(['bash', '-c', script, 'test', str(self.attempt), str(self.tree)]).returncode, 0)

    def test_cleanup_without_registered_project_requires_proven_unchanged_base(self):
        self.git(self.tree, 'repack', '-a', '-d')
        (self.tree / '.git/objects/info/alternates').unlink()
        self.project.rename(self.root / 'retired-project')
        (self.tree / 'draft').write_text('untracked')
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.assertTrue(self.tree.exists())
        (self.tree / 'draft').unlink()
        result = self.cleanup()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.tree.exists())

    def test_salvage_bundle_fetches_attempt_commit_into_registered_base(self):
        # Reach a large loose alternate blob outside the prepared base's history.
        # Excluding just ^base would copy this borrowed object into the bundle.
        (self.project / 'borrowed').write_bytes(os.urandom(256 * 1024))
        borrowed = self.git(self.project, 'hash-object', '-w', 'borrowed')
        self.git(self.tree, 'update-index', '--add', '--cacheinfo', '100644', borrowed, 'borrowed')
        (self.tree / 'only-here').write_bytes(b'attempt data')
        self.git(self.tree, 'add', 'only-here')
        self.git(self.tree, 'commit', '-qm', 'only in attempt')
        head = self.git(self.tree, 'rev-parse', 'HEAD')
        with patch.dict(os.environ, self.env):
            record = pro_salvage.archive(self.root, 'example', 'task-' + self.task, 1,
                                         'f' * 64, self.tree, self.attempt, True, self.project)
        with tarfile.open(record['archive_path']) as archive:
            contents = archive.extractfile('work.bundle').read()
        bundle = self.root / 'attempt.bundle'
        bundle.write_bytes(contents)
        header, pack = contents.split(b'\n\n', 1)
        self.assertIn(b'-' + self.base.encode('ascii'), header)
        # Exactly the new commit, tree and blob. The base commit, tree and
        # unchanged blob all live in the alternate object database.
        self.assertEqual(int.from_bytes(pack[8:12], 'big'), 3)
        self.assertLess(len(pack), 256 * 1024)
        self.git(self.project, 'fetch', str(bundle), 'refs/heads/' + self.branch)
        self.assertEqual(self.git(self.project, 'rev-parse', 'FETCH_HEAD'), head)
        self.assertEqual(self.git(self.project, 'show', 'FETCH_HEAD:only-here'), 'attempt data')

    def test_salvage_receipt_binds_restorable_work_before_cleanup(self):
        (self.tree / 'source').write_text('staged\n')
        self.git(self.tree, 'add', 'source')
        (self.tree / 'source').write_text('working copy\n')
        (self.tree / 'draft').write_bytes(b'new file\x00')
        for name in ('meta.json', 'needs-finalize.json'):
            (self.attempt / name).write_text('{"work_preserved":true}')
        task = 'task-' + self.task
        def salvage(claim):
            with patch.dict(os.environ, self.env):
                return pro_salvage.archive(self.root, 'example', task, 1, 'f' * 64,
                                           self.tree, self.attempt, claim, self.project)
        terminal = self.attempt / "terminal-1"
        terminal.mkdir()
        (terminal / "payload").write_bytes(b"undelivered")
        (self.attempt / "final.txt").write_bytes(b"undelivered final")
        record = salvage(True)
        path = Path(record['archive_path'])
        self.assertEqual(record['archive_size'], path.stat().st_size)
        self.assertEqual(record['archive_sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        # Simulate loss of the first reply. The archive and worktree remain.
        self.assertTrue(self.tree.is_dir())
        self.assertEqual(record, salvage(True))
        with tarfile.open(path) as saved:
            self.assertEqual(saved.extractfile("terminal-1/payload").read(), b"undelivered")
            self.assertEqual(saved.extractfile("final.txt").read(), b"undelivered final")
            self.assertEqual(saved.extractfile('worktree/draft').read(), b'new file\x00')
            self.assertIn(b'+working copy', saved.extractfile('work.patch').read())
            self.assertIn(b'+staged', saved.extractfile('staged.patch').read())
            for name in ('meta.json', 'needs-finalize.json'):
                self.assertEqual(saved.extractfile(name).read(), (self.attempt / name).read_bytes())
            bundle = self.root / 'saved.bundle'
            bundle.write_bytes(saved.extractfile('work.bundle').read())
        restored = self.root / 'restored'
        # The attempt borrows the registered base. No project objects are copied
        # into this bundle (there is no new reachable commit in this attempt).
        with bundle.open('rb') as stream:
            header, pack = stream.read().split(b'\n\n', 1)
        self.assertIn(b'-' + self.base.encode('ascii'), header)
        self.assertEqual(pack[:4], b'PACK')
        self.assertEqual(int.from_bytes(pack[8:12], 'big'), 0)
        self.git(self.root, 'clone', '-q', str(self.project), str(restored))
        self.git(restored, 'fetch', str(bundle), 'refs/heads/' + self.branch)
        self.assertEqual(self.git(restored, 'rev-parse', 'FETCH_HEAD'), self.base)
        with self.assertRaisesRegex(ValueError, 'center receipt'):
            salvage([dict(record, archive_sha256='0' * 64)])
        (self.tree / 'later').write_text('new work')
        with self.assertRaisesRegex(ValueError, 'work changed'):
            salvage([record])
        previous = record
        record = salvage(True)
        self.assertNotEqual(previous['archive_path'], record['archive_path'])
        self.assertTrue(path.is_file())
        path = Path(record['archive_path'])
        with path.open('ab') as stream:
            stream.write(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'digest changed'):
            salvage([record])
        self.tree.chmod(0o500)
        rebuilt = salvage(True)
        self.assertNotEqual(rebuilt['archive_path'], record['archive_path'])
        self.assertTrue(path.is_file())
        path = Path(rebuilt['archive_path'])
        self.tree.chmod(0o700)  # crash after chmod immediately before rename
        self.assertEqual(salvage([rebuilt]), rebuilt)
        old = time.time() - 31 * 86400
        os.utime(path, (old, old))
        result = subprocess.run([sys.executable, '-c', CLEANUP, str(self.tree), str(self.trees),
            str(self.project), self.branch, str(self.verification), str(self.marker), 'true'],
            env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.tree.exists())
        (self.attempt / "cleaned.json").write_text('{"state":"cleaned"}')
        (self.attempt / "final.txt").write_bytes(b"changed after archive")
        with self.assertRaisesRegex(ValueError, "unarchived result"):
            pro_salvage.expire_archived_attempts(self.root / "tasks", task, 1, [rebuilt])
        self.assertTrue(self.attempt.is_dir())
        residual = salvage(True)
        self.assertNotEqual(residual["archive_path"], rebuilt["archive_path"])
        with tarfile.open(residual["archive_path"]) as saved:
            self.assertEqual(saved.extractfile("final.txt").read(), b"changed after archive")
        pro_salvage.expire_archived_attempts(self.root / "tasks", task, 1, [residual])
        self.assertFalse(self.attempt.exists())
        pro_salvage.expire(self.root)
        self.assertFalse(path.exists())

    def test_marker_migration_preserves_live_trees_and_conflicts(self):
        self.assertNotEqual(self.migrate().returncode, 0)
        self.assertEqual(self.cleanup().returncode, 0)
        target = self.attempt / 'cleaned-isolated.json'
        for kind in ('file', 'symlink'):
            with self.subTest(kind=kind):
                if kind == 'file':
                    target.write_text('different identity')
                else:
                    target.symlink_to(self.patch)
                result = self.migrate()
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(self.marker.exists())
                self.assertEqual(self.patch.read_text(), 'retained patch')
                target.unlink()
        original = self.marker.read_text()
        self.marker.unlink()
        self.marker.symlink_to(self.patch)
        self.assertNotEqual(self.migrate().returncode, 0)
        self.marker.unlink()
        self.marker.write_text(original)
        self.assertEqual(self.migrate().returncode, 0)


if __name__ == '__main__':
    unittest.main()
