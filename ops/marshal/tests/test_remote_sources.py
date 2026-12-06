"""Physical source selection is configured, never inferred from an agent name."""
import copy
import json
import os
import pwd
import subprocess
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.registry import load_registry
from fleet_marshal.kz_capability import execution_paths
from .harness import TempCase, PACKAGE_ROOT, BASE_SHA
from .test_source_fetch_recovery import load_script, load_session


class RemoteSourceTests(TempCase):
    def setUp(self):
        super().setUp()
        data = json.loads(self.registry_path.read_text())
        data['agents'] = {'claude@vps-p': {
            'account': 'ai-link-p', 'transport': 'command', 'repositories': ['demo'],
            'source_host': COORDINATOR, 'source_root': str(self.root / 'sources/p')}}
        self.registry_path.write_text(json.dumps(data))
        self.registry = load_registry(self.registry_path)

    def test_remote_source_is_coordinator_clone_not_the_logical_vps_or_owner_checkout(self):
        source = self.registry.resolve_source('demo', principal='claude@vps-p')
        self.assertEqual(source['host'], COORDINATOR)
        self.assertEqual(source['account'], 'ai-link-p')
        self.assertEqual(source['path'], str(self.root / 'sources/p/demo'))
        self.assertEqual(source['remote'], self.registry.host('demo', COORDINATOR)['remote'])
        owner = self.registry.resolve_source('demo', principal=f'claude@{COORDINATOR}')
        self.assertEqual(owner['path'], self.registry.host('demo', COORDINATOR)['path'])
        self.assertNotEqual(owner['path'], source['path'])

    def test_descendant_export_uses_attested_clone_even_when_executor_is_codex(self):
        packet = {'repo': 'demo', 'source_agent': 'codex', 'source_host': CODEX_MAC,
                  'binding_facts': {'repo_path': str(self.root / 'sources/p/demo')}}
        source = self.registry.source_for_packet(packet)
        self.assertEqual(source['account'], 'ai-link-p')
        state = SimpleNamespace(repo='demo', packet=packet, mode='review',
            task_id='task-00000000-0000-4000-8000-000000000000',
            active_provider_identity=lambda: ('codex', CODEX_MAC))
        self.assertEqual(execution_paths(state, self.registry)[0], Path(source['path']))

    def test_unknown_physical_path_cannot_become_a_source_authority(self):
        with self.assertRaises(AiLinkError):
            self.registry.resolve_source('demo', principal='claude@vps-p', attested_path='/etc')
        data = copy.deepcopy(self.registry.raw)
        data['agents']['claude@vps-p']['source_root'] = '/srv/../etc'
        self.registry_path.write_text(json.dumps(data))
        with self.assertRaises(AiLinkError):
            load_registry(self.registry_path)

    def test_revoked_partner_descendant_never_falls_back_to_owner_source(self):
        packet = dict(repo='demo', source_agent='codex', source_host=CODEX_MAC,
                      binding_facts={'repo_path': str(self.root / 'sources/p/demo')},
                      delegation_authority={'origin': 'standing-policy'})
        self.registry.agents.clear()
        with self.assertRaises(AiLinkError):
            self.registry.source_for_packet(packet)

    def test_fetch_pins_pushed_base_and_survives_force_push_and_gc(self):
        endpoint = load_session(self.root)
        remote = self.root / 'remote.git'
        writer = self.root / 'writer'
        def git(*args, cwd=None):
            return subprocess.check_output(['git', *args], cwd=cwd, stderr=subprocess.DEVNULL).decode().strip()
        git('init', '--bare', str(remote))
        git('init', str(writer))
        git('config', 'user.name', 'Fixture', cwd=writer)
        git('config', 'user.email', 'fixture@example.invalid', cwd=writer)
        (writer / 'file').write_text('first')
        (writer / 'nested').mkdir()
        (writer / 'nested/file').write_text('nested')
        git('add', '.', cwd=writer)
        git('commit', '-m', 'first', cwd=writer)
        git('branch', '-M', 'main', cwd=writer)
        first = git('rev-parse', 'HEAD', cwd=writer)
        git('push', str(remote), 'main', cwd=writer)
        git('symbolic-ref', 'HEAD', 'refs/heads/main', cwd=remote)
        source = self.registry.resolve_source('demo', principal='claude@vps-p')
        Path(source['root']).mkdir(parents=True)
        real_run, real_popen = subprocess.run, subprocess.Popen
        observed = []
        def fixture_popen(argv, **kwargs):
            argv = list(argv)
            if 'GIT_SSH_COMMAND' not in kwargs.get('env', {}):
                return real_popen(argv, **kwargs)
            observed.append((argv, kwargs['env']))
            kwargs['env'] = {**kwargs['env'], 'GIT_ALLOW_PROTOCOL': 'file:https:ssh'}
            if 'clone' in argv:
                argv[argv.index('--') + 1] = str(remote)
                result = real_popen(argv, **kwargs)
                result.wait(timeout=10)
                real_run(['git', '-C', source['path'], 'remote', 'set-url', 'origin', source['remote']], check=True)
                return result
            if 'fetch' in argv:
                argv[argv.index('origin')] = str(remote)
            return real_popen(argv, **kwargs)
        account = pwd.getpwuid(os.getuid())
        with mock.patch.object(endpoint, 'ALLOWED_ROOTS', (str(self.root),)), \
             mock.patch.object(endpoint, 'AGENT_USER', account.pw_name), \
             mock.patch.object(endpoint, 'AGENT_HOME', self.root / 'git-home'), \
             mock.patch.object(endpoint.subprocess, 'Popen', side_effect=fixture_popen):
            endpoint.fetch_source(source, 'main', first)
            self.assertEqual(git('rev-parse', 'refs/ai-link/base/' + first, cwd=source['path']), first)
            checkout = endpoint.pin_directory(source['path'], 'fixture clone')
            try:
                self.assertFalse((Path(source['path']) / '.git/index').exists())
                with mock.patch.object(endpoint, 'MAX_DIRTY_SNAPSHOT_ENTRIES', 1):
                    snapshot = endpoint._source_export_snapshot(checkout, 'export-base', first, self.registry.identity('demo'))
                self.assertEqual(snapshot[0], first)
                self.assertEqual(snapshot[1], ('absent',))
                self.assertEqual(snapshot[2][0], b'')
                with (self.root / 'exact.pack').open('w+b') as pack:
                    endpoint._write_exact_pack(checkout, pack.fileno(), first)
                    self.assertGreater(pack.tell(), 0)
                self.assertEqual(snapshot, endpoint._source_export_snapshot(
                    checkout, 'export-base', first, self.registry.identity('demo')))
                git('read-tree', '--empty', cwd=source['path'])
                self.assertNotEqual(snapshot[1], endpoint._source_index_snapshot(checkout))
                index = Path(source['path']) / '.git/index'
                index.unlink()
                index.symlink_to(self.root / 'absent-index')
                with self.assertRaises(SystemExit):
                    endpoint._source_index_snapshot(checkout)
                index.unlink()
                self.assertEqual(endpoint._source_index_snapshot(checkout), ('absent',))
                (Path(source['path']) / 'nested').symlink_to(writer / 'nested')
                with self.assertRaises(SystemExit) as unsafe:
                    endpoint._source_worktree_snapshot(checkout, b' D nested/file\0')
                self.assertEqual(unsafe.exception.code, 65)
                (Path(source['path']) / 'nested').unlink()
            finally:
                checkout.close()
            git('checkout', '--orphan', 'replacement', cwd=writer)
            git('add', 'file', cwd=writer)
            git('commit', '-m', 'replacement', cwd=writer)
            git('push', '--force', str(remote), 'HEAD:main', cwd=writer)
            endpoint.fetch_source(source, 'main', first)
            unknown = 'f' * 40
            with self.assertRaises(SystemExit) as refused:
                endpoint.fetch_source(source, 'main', unknown)
            self.assertEqual(refused.exception.code, 65)
        git('reflog', 'expire', '--expire=now', '--all', cwd=source['path'])
        git('gc', '--prune=now', cwd=source['path'])
        self.assertEqual(git('rev-parse', 'refs/ai-link/base/' + first, cwd=source['path']), first)
        self.assertTrue(all(env['HOME'] == str(self.root / 'git-home') for _, env in observed))

    def test_source_account_is_broker_selected_and_never_root(self):
        endpoint = load_session(self.root)
        source = self.registry.resolve_source('demo', principal='claude@vps-p')
        with mock.patch.object(endpoint.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=0, pw_dir='/root')):
            with self.assertRaises(SystemExit) as refused:
                endpoint.select_source('preflight', [source['path']], {'source': source})
            self.assertEqual(refused.exception.code, 65)
        with self.assertRaises(SystemExit):
            endpoint.select_source('claude-run', [source['path']], {'source': source})
        with mock.patch.object(endpoint.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=778, pw_dir='/nonprivileged')), \
             mock.patch.object(endpoint.os, 'geteuid', return_value=777):
            with self.assertRaises(SystemExit) as refused:
                endpoint.select_source('preflight', [source['path']], {'source': source})
            self.assertEqual(refused.exception.code, 65)

    def test_fetch_has_one_total_deadline_before_admission_reclaim(self):
        endpoint = load_session(self.root)
        source = self.registry.resolve_source('demo', principal='claude@vps-p')
        Path(source['root']).mkdir(parents=True)
        with mock.patch.object(endpoint, 'ALLOWED_ROOTS', (str(self.root),)), \
             mock.patch.object(endpoint.time, 'monotonic', side_effect=[0, 121]), \
             mock.patch.object(endpoint.subprocess, 'run') as run:
            with self.assertRaises(SystemExit) as refused:
                endpoint.fetch_source(source, 'main', BASE_SHA)
            self.assertEqual(refused.exception.code, 69)
            run.assert_not_called()

    def test_remote_client_without_registry_requires_push_and_sends_origin_branch(self):
        client = load_script(PACKAGE_ROOT / 'bin/alink', 'remote_source_client')
        pushed = ['  origin/main\n']
        def git(*args, **kwargs):
            return {('rev-parse', '--show-toplevel'): str(self.root), ('rev-parse', 'HEAD'): BASE_SHA,
                ('remote', 'get-url', 'origin'): 'git@github.com:example/demo.git',
                ('status', '--porcelain'): '', ('branch', '--show-current'): 'main',
                ('branch', '-r', '--contains', 'HEAD'): pushed[0]}[args]
        with mock.patch.object(client, 'load_config', return_value=SimpleNamespace(owner=None,
                agent={'transport': 'command', 'server_bound': True})), \
             mock.patch.object(client, 'build_owner_client', return_value=None), \
             mock.patch.object(client, 'load_registry', side_effect=AssertionError('remote has no registry')), \
             mock.patch.object(client, 'git', side_effect=git), \
             mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(client, 'capture', return_value=json.dumps({'server_bound_pending': True,
                 'task': {'task_id': 'task-demo', 'status': 'preflighting', 'lane': MAC_CODEX}})) as capture, \
             redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(client.submit_alias('codex', 'Review pushed source', ['--scope', 'src']), 0)
            arguments = capture.call_args.args[0]
            self.assertEqual(arguments[arguments.index('--repo') + 1], 'github.com/example/demo')
            self.assertEqual(arguments[arguments.index('--source-branch') + 1], 'main')
            capture.reset_mock()
            pushed[0] = ''
            with self.assertRaises(SystemExit) as refused:
                client.submit_alias('codex', 'Review unpushed source', ['--scope', 'src'])
            self.assertEqual(refused.exception.code, 65)
            capture.assert_not_called()
