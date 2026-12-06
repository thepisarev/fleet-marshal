"""Configured GitHub templates need no registry write or owner credentials."""
import json
import os
import subprocess
from pathlib import Path

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.registry import load_registry
from fleet_marshal.util import sha256
from .harness import TempCase, BASE_SHA
from . import test_inherited_delegation as inherited
from .test_endpoints import (install_test_codex_endpoint, install_endpoint_verifier,
    signing_material, endpoint_token, TASK_ID, ATTEMPT, PAYLOAD_SHA)


COORDINATOR_PRINCIPAL = f"claude@{COORDINATOR}"


class LazySourceTests(TempCase):
    def setUp(self):
        super().setUp()
        data = json.loads(self.registry_path.read_text())
        data['agents'] = {'claude@vps-p': dict(account='ai-link-p', transport='command', repositories=[],
            source_host=COORDINATOR, source_root=str(self.root / 'sources/p'), pro_root=str(self.root / 'projects'),
            repository_patterns=['github.com/example-org/*'])}
        self.registry_path.write_text(json.dumps(data))
        self.registry = load_registry(self.registry_path)

    def test_template_creates_stable_bounded_names_and_rehydrates_without_config_write(self):
        original = self.registry_path.read_bytes()
        identity = 'github.com/example-org/' + 'long-repository-' * 6
        name = self.registry.remote_repository('claude@vps-p', identity)
        self.assertTrue(name.startswith('p-'))
        self.assertLessEqual(len(name), 64)
        source = self.registry.resolve_source(name, principal='claude@vps-p')
        packet = dict(repo=name, repo_identity=identity, source_agent='codex', source_host=CODEX_MAC,
                      binding_facts={'repo_path': source['path']})
        fresh = load_registry(self.registry_path)
        self.assertEqual(fresh.source_for_packet(packet)['path'], source['path'])
        self.assertEqual(Path(fresh.host(name, CODEX_MAC)['path']).name, name)
        self.assertEqual(self.registry_path.read_bytes(), original)
        with self.assertRaises(AiLinkError):
            fresh.remote_repository('claude@vps-p', 'github.com/other-example-org/private')
        fresh.ensure_packet_repository({**packet, 'repo': 'p-forged'})
        self.assertNotIn('p-forged', fresh.repositories)

    def test_explicit_repository_wins_over_hydrated_history_identity(self):
        data = json.loads(self.registry_path.read_text())
        for location in data['repositories']['demo']['hosts'].values():
            location['remote'] = 'https://github.com/example-org/demo.git'
        data['agents']['claude@vps-p']['repositories'] = ['demo']
        self.registry_path.write_text(json.dumps(data))
        registry = load_registry(self.registry_path)
        identity = registry.identity('demo')
        historical = registry._lazy_name(identity)
        registry.ensure_packet_repository({'repo': historical, 'repo_identity': identity})
        self.assertIn(historical, registry.repositories)
        self.assertEqual(registry.remote_repository('claude@vps-p', identity), 'demo')

    def test_two_explicit_repositories_with_same_identity_still_refuse(self):
        data = json.loads(self.registry_path.read_text())
        data['repositories']['duplicate'] = data['repositories']['demo']
        data['agents']['claude@vps-p']['repositories'] = ['demo', 'duplicate']
        self.registry_path.write_text(json.dumps(data))
        registry = load_registry(self.registry_path)
        with self.assertRaisesRegex(AiLinkError, 'not uniquely authorized'):
            registry.remote_repository('claude@vps-p', registry.identity('demo'))

    def test_provider_descendant_preserves_macos_result_source_and_policy_revocation(self):
        identity = 'github.com/example-org/result-project'
        name = self.registry.remote_repository('claude@vps-p', identity)
        mac_source = self.registry.host(name, CODEX_MAC)
        packet = dict(repo=name, repo_identity=identity, source_agent='codex', source_host=CODEX_MAC,
                      parent_task_id='task-result-review', target_host=CODEX_MAC,
                      binding_facts={'repo_path': mac_source['path']})
        fresh = load_registry(self.registry_path)
        self.assertEqual(fresh.admission_source(packet), {**mac_source, 'host': CODEX_MAC})
        for invalid in ({**packet, 'binding_facts': {'repo_path': '/another/project'}},
                        {**packet, 'parent_task_id': None}):
            with self.assertRaises(AiLinkError):
                fresh.admission_source(invalid)
        fresh.agents.clear()
        with self.assertRaises(AiLinkError):
            fresh.admission_source(packet)

    def test_owner_identity_uses_separate_clone_and_bad_history_cannot_poison_projection(self):
        data = json.loads(self.registry_path.read_text())
        for location in data['repositories']['demo']['hosts'].values():
            location['remote'] = 'https://github.com/example-org/demo.git'
        self.registry_path.write_text(json.dumps(data))
        registry = load_registry(self.registry_path)
        self.assertFalse(registry.agent_repository_allowed('claude@vps-p', 'demo'))
        name = registry.remote_repository('claude@vps-p', 'github.com/example-org/demo')
        self.assertNotEqual(registry.host(name, CODEX_MAC)['path'], registry.host('demo', CODEX_MAC)['path'])
        self.assertEqual(registry.identity(name), registry.identity('demo'))
        server = inherited.load_controld()
        path = self.root / 'shared.sqlite3'
        store = server.ControlStore(path, registry=registry)
        intent = dict(mode='review', target_agent='codex', target_host=CODEX_MAC, execution_profile='sol6-investigate-v1',
                      scope=['src'], prompt='Shared', standing_root=True, base_sha=BASE_SHA)
        ids = [store.agent_submit_prepared({'request_id': principal, 'intent': {**intent, 'repo': repo}},
            peer_uid=777, claims=None, key=b'k' * 32, source_principal=principal, manual_session_namespace='a' * 64)['task']['task_id']
            for principal, repo in (('claude@vps-p', 'github.com/example-org/demo'), (COORDINATOR_PRINCIPAL, 'demo'))]
        store.close()
        data['agents']['claude@vps-p']['repository_patterns'] = ['github.com/revoked/*']
        self.registry_path.write_text(json.dumps(data))
        reopened = server.ControlStore(path, registry=load_registry(self.registry_path))
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.agent_state(ids[1]).repo, 'demo')
        self.assertEqual(reopened.agent_state(ids[0]).packet['repo_identity'], registry.identity('demo'))
        data['agents']['claude@vps-p']['repository_patterns'] = ['github.com/example-org/*']
        for packet in ({}, {'repo': None}, dict(repo='p-forged', repo_identity='github.com/example-org/demo'),
                       dict(repo='p-forged', repo_identity='not-an-identity'), dict(repo='p-forged', repo_identity='[bad')):
            registry.ensure_packet_repository(packet)
        self.assertEqual(registry.host('demo', COORDINATOR)['path'], data['repositories']['demo']['hosts'][COORDINATOR]['path'])
        data['repositories']['p-forged'] = data['repositories']['demo']
        self.registry_path.write_text(json.dumps(data))
        with self.assertRaises(AiLinkError):
            load_registry(self.registry_path)
        del data['repositories']['p-forged']
        data['agents']['claude@vps-other'] = {**data['agents']['claude@vps-p'],
            'account': 'ai-link-other', 'source_root': str(self.root / 'other')}
        self.registry_path.write_text(json.dumps(data))
        with self.assertRaises(AiLinkError):
            load_registry(self.registry_path)

    def test_new_repository_admits_and_survives_control_restart(self):
        server = inherited.load_controld()
        path = self.root / 'control.sqlite3'
        store = server.ControlStore(path, registry=self.registry)
        response = store.agent_submit_prepared({'request_id': 'new-repo', 'intent': dict(
            mode='review', target_agent='codex', target_host=CODEX_MAC, execution_profile='sol6-investigate-v1',
            scope=['src'], prompt='Review new repository', standing_root=True,
            repo='github.com/example-org/new-project', base_sha=BASE_SHA, source_branch='main')},
            peer_uid=777, claims=None, key=b'k' * 32, source_principal='claude@vps-p', manual_session_namespace='a' * 64)
        self.assertTrue(response['ok'], response)
        task_id = response['task']['task_id']
        store.close()
        fresh = load_registry(self.registry_path)
        store = server.ControlStore(path, registry=fresh)
        self.addCleanup(store.close)
        state = store.agent_state(task_id)
        self.assertEqual(fresh.identity(state.repo), state.packet['repo_identity'])

    def test_configured_profiles_narrow_the_immutable_root_grant(self):
        self.registry.agents['claude@vps-p']['profiles'] = ['luna6-investigate-v1']
        server = inherited.load_controld()
        store = server.ControlStore(self.root / 'profiles.sqlite3', registry=self.registry)
        self.addCleanup(store.close)
        intent = dict(mode='review', target_agent='codex', target_host=CODEX_MAC, scope=['src'],
            prompt='Review', standing_root=True, repo='github.com/example-org/new-project', base_sha=BASE_SHA)
        def submit(profile):
            return store.agent_submit_prepared({'request_id': profile, 'intent': {**intent, 'execution_profile': profile}},
                peer_uid=777, claims=None, key=b'k' * 32, source_principal='claude@vps-p', manual_session_namespace='a' * 64)
        with self.assertRaises(ForbiddenError):
            submit('sol6-investigate-v1')
        self.assertEqual(store.records(), [])
        response = submit('luna6-investigate-v1')
        self.assertEqual(store.agent_state(response['task']['task_id']).packet['delegation_authority']['allowed_execution_profiles'],
                         ['luna6-investigate-v1'])

    def test_revoked_pending_source_is_refused_without_blocking_owner_admission(self):
        server = inherited.load_controld(pending_admissions=True)
        store = server.ControlStore(self.root / 'revoked.sqlite3', registry=self.registry)
        self.addCleanup(store.close)
        def submit(principal, repo, target, namespace):
            return store.agent_submit_prepared({'request_id': principal, 'intent': dict(
                mode='review', target_agent=target, scope=['src'], prompt='Review', standing_root=True,
                repo=repo, base_sha=BASE_SHA)}, peer_uid=777, claims=None, key=b'k' * 32,
                source_principal=principal, manual_session_namespace=namespace)
        remote = submit('claude@vps-p', 'github.com/example-org/new-project', 'codex', 'a' * 64)['task']['task_id']
        owner = submit(COORDINATOR_PRINCIPAL, 'demo', 'claude', 'b' * 64)['task']['task_id']
        store.connection.execute("UPDATE agent_admissions SET created_at='2000-01-01T00:00:00Z' WHERE task_id=?", (remote,))
        self.registry.agents.clear()
        self.assertEqual(store.agent_admission_claim(source_host=COORDINATOR)['task_id'], owner)
        self.assertEqual(store.connection.execute('SELECT state FROM agent_admissions WHERE task_id=?', (remote,)).fetchone()[0], 'refused')
        self.assertEqual(store.records(), [])


class LazyMacProjectTests(TempCase):
    def test_real_preflight_initializes_only_reserved_project_and_import_preserves_unborn_head(self):
        home, projects = self.root / 'home', self.root / 'projects'
        projects.mkdir()
        key, allowed = signing_material(self.root / 'signing', CODEX_MAC)
        install_endpoint_verifier(home, allowed)
        codex = home / '.local/bin/codex'
        codex.write_text('#!/bin/sh\necho codex-cli-fixture\n')
        codex.chmod(0o700)
        endpoint = install_test_codex_endpoint(self.root, home / '.local/bin/ai-link-verify-capability', projects)
        env = {**os.environ, 'HOME': str(home)}
        source = self.root / 'source'
        subprocess.run(['git', 'init', '-q', str(source)], check=True)
        subprocess.run(['git', '-C', str(source), '-c', 'user.name=Fixture', '-c', 'user.email=f@example.invalid',
                        'commit', '--allow-empty', '-qm', 'base'], check=True)
        base = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
        project, identity = 'p-new-project-123456789abc', 'github.com/example-org/new-project'
        def preflight(name):
            operands = [name, TASK_ID, ATTEMPT, PAYLOAD_SHA, base, 'review', 'b' * 64, identity]
            token = endpoint_token(key, 'codex', CODEX_MAC, 'preflight', operands, b'')
            return subprocess.run([str(endpoint), 'preflight', token, *operands], env=env, capture_output=True)
        # Failed Git initialization must not publish a half-created destination.
        import shutil
        shim = self.root / 'git-shim'
        shim.mkdir()
        real_git = shutil.which('git')
        (shim / 'git').write_text('#!/bin/sh\ncase " $* " in *" init "*) exit 23;; esac\nexec "' + real_git + '" "$@"\n')
        (shim / 'git').chmod(0o700)
        original_endpoint = endpoint.read_text()
        endpoint.write_text(original_endpoint.replace('/usr/bin/env git -C', '"' + str(shim / 'git') + '" -C'))
        self.assertNotEqual(preflight(project).returncode, 0)
        self.assertFalse((projects / project).exists())
        self.assertEqual(list(projects.glob('.ai-link-init.*')), [])
        endpoint.write_text(original_endpoint)
        first = preflight(project)
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        self.assertFalse(json.loads(first.stdout)['checks']['base_present'])
        pack = subprocess.run(['git', '-C', str(source), 'pack-objects', '--stdout', '--revs'],
                              input=(base + '\n').encode(), capture_output=True, check=True).stdout
        operands = [project, TASK_ID, ATTEMPT, PAYLOAD_SHA, base, identity, str(len(pack)), sha256(pack)]
        token = endpoint_token(key, 'codex', CODEX_MAC, 'import-base', operands, pack)
        imported = subprocess.run([str(endpoint), 'import-base', token, *operands], input=pack, env=env, capture_output=True)
        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        self.assertTrue(json.loads(preflight(project).stdout)['checks']['base_present'])
        prepare = [project, TASK_ID, ATTEMPT, PAYLOAD_SHA, base]
        token = endpoint_token(key, 'codex', CODEX_MAC, 'prepare', prepare, b'')
        prepared = subprocess.run([str(endpoint), 'prepare', token, *prepare], env=env, capture_output=True)
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        self.assertNotEqual(preflight('owner-missing').returncode, 0)
        self.assertFalse((projects / 'owner-missing').exists())
        refused = subprocess.run([str(endpoint), 'preflight', 'not-a-capability', 'p-unauthorized', TASK_ID,
            ATTEMPT, PAYLOAD_SHA, base, 'review', 'b' * 64, identity], env=env, capture_output=True)
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse((projects / 'p-unauthorized').exists())
        subprocess.run(['git', '-C', str(projects / project), 'remote', 'set-url', 'origin',
                        'https://github.com/other-example-org/wrong.git'], check=True)
        self.assertFalse(json.loads(preflight(project).stdout)['checks']['repo_identity'])
