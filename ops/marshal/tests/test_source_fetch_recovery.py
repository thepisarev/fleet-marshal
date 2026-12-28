"""Local subprocess regressions for source admission (no external Git access)."""
import importlib.machinery
import importlib.util
import json
import os
import pwd
import signal
import subprocess
import sys
import time
from contextlib import ExitStack, redirect_stderr
from io import StringIO
from pathlib import Path
from unittest import mock
from urllib.parse import urlunsplit

from fleet_marshal.core_profile import COORDINATOR
from fleet_marshal.engine import admission_failure_detail
from fleet_marshal.errors import AiLinkError
from .harness import BASE_SHA, PACKAGE_ROOT, TempCase, configure_owner_checkout


REPO_IDENTITY = "github.com/example-org/demo"
REMOTE_HTTPS = f"https://{REPO_IDENTITY}.git"


def load_script(path, name, *, profile_dir=None):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_file_location(name, path, loader=loader)
    module = importlib.util.module_from_spec(spec)
    if profile_dir is not None:
        module.PRIVATE_PROFILE_DIR = profile_dir
    loader.exec_module(module)
    return module


def load_session(root):
    profile = {
        "host": COORDINATOR,
        "session_cli": str(root / "session-cli"),
        "preflight_adapter": "fixture-preflight-v1",
    }
    for role in ("claude", "grok", "review"):
        account = f"fixture-{role}"
        profile[f"{role}_user"] = account
        profile[f"{role}_home"] = str(root / account)
    (root / "session.json").write_text(json.dumps(profile))
    return load_script(PACKAGE_ROOT / "bin" / "ai-link-session", "source_session_fixture",
                       profile_dir=root)


def write_source_pack(endpoint, checkout, stream, base):
    with endpoint.host_git.source_history(
        checkout.path, binary=endpoint.GIT_BIN, env=endpoint._pack_environment(),
    ) as (history_git, _):
        endpoint._write_exact_pack(checkout, stream.fileno(), base, history_git)


class SourceFetchRecoveryTests(TempCase):
    def setUp(self):
        super().setUp()
        self.endpoint = load_session(self.root)
        self.source = dict(root=str(self.root / 'sources'), path=str(self.root / 'sources/demo'),
                           remote='git@github.com:example-org/demo.git')
        Path(self.source['root']).mkdir()
        self.clone = Path(self.source['path'])
        self.pack = self.clone / '.git/objects/pack'
        self.account = pwd.getpwuid(os.getuid()).pw_name
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(self.endpoint, 'ALLOWED_ROOTS', (str(self.root),)))
        self.stack.enter_context(mock.patch.object(self.endpoint, 'AGENT_USER', self.account))
        self.stack.enter_context(mock.patch.object(self.endpoint, 'AGENT_HOME', self.root))

    def git(self, *args):
        return subprocess.check_output(['git', *args], stderr=subprocess.DEVNULL).decode().strip()

    def prepare_real_clone(self):
        writer = self.root / 'writer'
        self.git('init', str(writer))
        self.git('-C', str(writer), 'config', 'user.name', 'Fixture')
        self.git('-C', str(writer), 'config', 'user.email', 'fixture@example.invalid')
        (writer / 'file').write_text('source')
        self.git('-C', str(writer), 'add', 'file')
        self.git('-C', str(writer), 'commit', '-m', 'source')
        self.git('-C', str(writer), 'branch', '-M', 'main')
        base = self.git('-C', str(writer), 'rev-parse', 'HEAD')
        self.git('clone', '--no-checkout', str(writer), str(self.clone))
        self.git('-C', str(self.clone), 'remote', 'set-url', 'origin', self.source['remote'])
        self.git('-C', str(self.clone), 'update-ref', '-d', 'refs/heads/main')
        (self.clone / '.git/HEAD').write_text('ref: refs/heads/.invalid\n')
        real_popen = subprocess.Popen

        def local_network(argv, **kwargs):
            argv = list(argv)
            if 'fetch' in argv:
                argv[argv.index('origin')] = str(writer)
                kwargs['env'] = {**kwargs['env'], 'GIT_ALLOW_PROTOCOL': 'file'}
            return real_popen(argv, **kwargs)

        self.stack.enter_context(mock.patch.object(self.endpoint.subprocess, 'Popen', side_effect=local_network))
        return base

    def test_interrupted_invalid_head_clone_exports_without_index_or_worktree(self):
        base = self.prepare_real_clone()
        self.endpoint.fetch_source(self.source, 'main', base)
        checkout = self.endpoint.pin_directory(str(self.clone), 'test source')
        try:
            snapshot = self.endpoint._source_export_snapshot(checkout, 'export-base', REPO_IDENTITY)
            (self.clone / '.git/HEAD').write_text('ref: refs/heads/.invalid\n')
            self.git('-C', str(self.clone), 'update-ref', '-d', 'refs/heads/main')
            self.endpoint.fetch_source(self.source, 'main', base)
            self.assertEqual(snapshot, self.endpoint._source_export_snapshot(checkout, 'export-base', REPO_IDENTITY))
            with (self.root / 'base.pack').open('w+b') as stream:
                write_source_pack(self.endpoint, checkout, stream, base)
                self.assertGreater(stream.tell(), 0)
        finally:
            checkout.close()
        self.assertEqual(snapshot[0], base)
        self.assertEqual(snapshot[1], ('absent',))
        self.assertEqual(self.git('-C', str(self.clone), 'symbolic-ref', 'HEAD'), 'refs/heads/main')
        self.assertEqual(list(self.clone.iterdir()), [self.clone / '.git'])
        self.endpoint.fetch_source(self.source, None, base)

    def test_export_from_registered_checkout_with_owner_config(self):
        base = self.prepare_real_clone()
        self.endpoint.fetch_source(self.source, 'main', base)
        self.git('-C', str(self.clone), 'read-tree', '-u', '--reset', base)
        marker = configure_owner_checkout(self.clone, self.root / 'hooks')
        checkout = self.endpoint.pin_directory(str(self.clone), 'test source')
        try:
            head, _, (status, _) = self.endpoint._source_export_snapshot(
                checkout, 'export-base', REPO_IDENTITY
            )
            self.assertEqual((head, status), (base, b''))
            with (self.root / 'base.pack').open('w+b') as stream:
                write_source_pack(self.endpoint, checkout, stream, base)
                stream.seek(0)
                self.assertEqual(stream.read(4), b'PACK')
        finally:
            checkout.close()
        self.assertFalse(marker.exists())

    def test_head_repair_checks_both_git_exit_codes(self):
        base = self.prepare_real_clone()
        real_popen = self.endpoint.subprocess.Popen
        for failed in ('symbolic-ref', 'update-ref'):
            with self.subTest(failed=failed):
                (self.clone / '.git/HEAD').write_text('ref: refs/heads/.invalid\n')
                def fail_repair(argv, **kwargs):
                    if failed in argv and (failed == 'symbolic-ref' or 'refs/heads/main' in argv):
                        return subprocess.CompletedProcess(argv, 1, b'', b'repair refused')
                    return None
                # Keep a real child for the failed command, so process control is exercised too.
                def intercepted(argv, **kwargs):
                    if fail_repair(argv, **kwargs) is not None:
                        argv = [sys.executable, '-c', 'raise SystemExit(1)']
                    return real_popen(argv, **kwargs)
                with mock.patch.object(self.endpoint.subprocess, 'Popen', side_effect=intercepted), redirect_stderr(StringIO()) as error:
                    with self.assertRaises(SystemExit) as refused:
                        self.endpoint.fetch_source(self.source, 'main', base)
                self.assertEqual(refused.exception.code, 69)
                self.assertIn('HEAD', error.getvalue())

    def fake_network_git(self, clone=False):
        if not clone:
            self.pack.mkdir(parents=True)
            (self.pack / 'tmp_pack_old').write_text('old')
        pidfile = self.root / 'child.pid'
        executable = self.root / 'fake-git'
        executable.write_text(f'''#!{sys.executable}
import os, subprocess, sys, time
from pathlib import Path
args = sys.argv[1:]
if 'clone' in args or 'fetch' in args:
    pack = Path({str(self.pack)!r})
    pack.mkdir(parents=True, exist_ok=True)
    (pack / 'tmp_pack_new').write_text('new')
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    Path({str(pidfile)!r}).write_text(str(child.pid))
    time.sleep(30)
elif 'get-url' in args:
    print({self.source['remote']!r})
elif '--is-shallow-repository' in args:
    print('false')
elif '--verify' in args:
    sys.exit(1)
''')
        executable.chmod(0o755)
        self.stack.enter_context(mock.patch.object(self.endpoint, 'GIT_BIN', str(executable)))
        self.stack.enter_context(mock.patch.dict(self.endpoint.TIMEOUTS, preflight=0.5))
        return pidfile

    def test_network_timeout_kills_descendants_preserves_old_packs_and_gives_command(self):
        for cloning in (False, True):
            with self.subTest(clone=cloning):
                if cloning:
                    self.source['path'] = str(Path(self.source['root']) / 'fresh')
                    self.clone = Path(self.source['path'])
                    self.pack = self.clone / '.git/objects/pack'
                pidfile = self.fake_network_git(clone=cloning)
                with redirect_stderr(StringIO()) as error:
                    with self.assertRaises(SystemExit) as refused:
                        self.endpoint.fetch_source(self.source, 'main', BASE_SHA)
                self.assertEqual(refused.exception.code, 69)
                pid = int(pidfile.read_text())
                try:
                    for _ in range(100):
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            state = ''
                            break
                        state = 'alive'
                        if sys.platform.startswith('linux'):
                            try:
                                state = Path(f'/proc/{pid}/stat').read_text().split(') ', 1)[1]
                            except (FileNotFoundError, ProcessLookupError):  # gone before or during the read
                                state = ''
                                break
                            if state.startswith('Z'):
                                break
                        time.sleep(0.01)
                    self.assertTrue(not state or state.startswith('Z'), 'ssh-like descendant survived timeout')
                finally:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                self.assertFalse((self.pack / 'tmp_pack_new').exists())
                if not cloning:
                    self.assertEqual((self.pack / 'tmp_pack_old').read_text(), 'old')
                detail = error.getvalue()
                self.assertIn('timed out', detail)
                self.assertIn(self.account, detail)
                self.assertIn(str(self.clone), detail)
                self.assertIn('fetch --no-tags origin refs/heads/main', detail)
                self.assertIn(f'flock -n {self.clone.parent}/.{self.clone.name}.fetch.lock git -C', detail)
                self.assertIn('resubmit', detail)
                center_detail = detail.replace(str(self.clone), '/home/agent/sources/demo')
                self.assertEqual(admission_failure_detail(center_detail), center_detail.strip())

    def test_long_hint_is_replaced_not_truncated_into_another_command(self):
        branch = 'b' * 111
        (self.clone / '.git').mkdir(parents=True, exist_ok=True)
        with mock.patch.object(self.endpoint.time, 'monotonic', side_effect=[0, 121]), redirect_stderr(StringIO()) as error:
            with self.assertRaises(SystemExit) as refused:
                self.endpoint.fetch_source(self.source, branch, BASE_SHA)
        self.assertEqual(refused.exception.code, 69)
        detail = admission_failure_detail(error.getvalue())
        self.assertNotIn('flock -n', detail)
        self.assertNotIn(branch[:20], detail)
        self.assertIn('.fetch.lock', detail)
        self.assertIn('resubmit', detail)

    def test_deadline_before_clone_gives_exact_original_transport_command(self):
        self.source['remote'] = REMOTE_HTTPS
        with mock.patch.object(self.endpoint.time, 'monotonic', side_effect=[0, 121]), redirect_stderr(StringIO()) as error:
            with self.assertRaises(SystemExit) as refused:
                self.endpoint.fetch_source(self.source, 'main', BASE_SHA)
        self.assertEqual(refused.exception.code, 69)
        expected = f"git clone --no-checkout -- {REMOTE_HTTPS} {self.clone}"
        self.assertIn(expected, error.getvalue())
        self.assertEqual(admission_failure_detail(error.getvalue()), error.getvalue().strip())

    def test_invalid_branch_and_credential_remote_refuse_before_network(self):
        real_popen = subprocess.Popen
        def only_local(argv, **kwargs):
            self.assertNotIn('clone', argv)
            self.assertNotIn('fetch', argv)
            return real_popen(argv, **kwargs)
        with mock.patch.object(self.endpoint.subprocess, 'Popen', side_effect=only_local):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as refused:
                self.endpoint.fetch_source(self.source, '--unsafe', BASE_SHA)
            self.assertEqual(refused.exception.code, 65)
            self.source['remote'] = urlunsplit(
                ("https", "agent:fixture@github.com", "/example-org/demo.git", "", "")
            )
            with self.assertRaises(AiLinkError):
                self.endpoint.fetch_source(self.source, 'main', BASE_SHA)

    def refused_after_lock(self, code):
        previous = os.umask(0o027)
        self.addCleanup(os.umask, previous)
        with redirect_stderr(StringIO()) as error, self.assertRaises(SystemExit) as refused:
            self.endpoint.fetch_source(self.source, '--unsafe', BASE_SHA)
        self.assertEqual(refused.exception.code, code)
        return error.getvalue()

    def test_lock_is_readable_by_the_manual_command_under_a_strict_umask(self):
        lock = Path(self.source['root']) / '.demo.fetch.lock'
        self.refused_after_lock(65)
        self.assertEqual(lock.stat().st_mode & 0o777, 0o644)

    def test_existing_unreadable_lock_is_repaired(self):
        lock = Path(self.source['root']) / '.demo.fetch.lock'
        lock.touch()
        lock.chmod(0o640)
        self.refused_after_lock(65)
        self.assertEqual(lock.stat().st_mode & 0o777, 0o644)

    def test_lock_that_is_not_a_regular_file_is_refused_and_left_alone(self):
        lock = Path(self.source['root']) / '.demo.fetch.lock'
        os.mkfifo(lock, 0o600)
        self.assertIn('regular file', self.refused_after_lock(69))
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)

    def test_busy_clone_is_deferred_without_starting_git(self):
        lock = Path(self.source['root']) / '.demo.fetch.lock'
        process = subprocess.Popen([sys.executable, '-c',
            'import fcntl,sys,time; f=open(sys.argv[1],"w"); fcntl.flock(f,fcntl.LOCK_EX); print("ready",flush=True); time.sleep(30)', str(lock)], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(process.stdout.readline().strip(), 'ready')
            with mock.patch.object(self.endpoint.subprocess, 'Popen', side_effect=AssertionError('git started while clone busy')) as popen, redirect_stderr(StringIO()) as error:
                with self.assertRaises(SystemExit) as refused:
                    self.endpoint.fetch_source(self.source, 'main', BASE_SHA)
                self.assertEqual(refused.exception.code, 69)
                self.assertIn('источник занят другой загрузкой', error.getvalue())
                popen.assert_not_called()
        finally:
            process.kill()
            process.communicate()
