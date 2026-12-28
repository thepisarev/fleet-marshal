"""Remote identity is configured by the server, never claimed in a packet."""
import base64
import copy
import datetime as dt
import json
import os
import socket
import subprocess
import threading
import stat
import shlex
from dataclasses import replace
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fleet_marshal.agent_client import (
    SESSION_LAUNCHER, AgentClient, remote_client_session, transport_unavailable, _remote_ancestors,
)
from fleet_marshal.agent_protocol import build_request
from fleet_marshal.agent_capability import claims_for_standing_submitter, claims_for_state, mint, verify
from fleet_marshal.control_compaction import compact_control
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.execution_routes import LEGACY_ENDPOINTS
from fleet_marshal.registry import load_registry
from fleet_marshal.kz_capability import delegated_base_transfer_allowed, expected_operands
from fleet_marshal.lanes import lane_for
from fleet_marshal.util import canonical_json, sha256, hash_object
from .harness import BASE_SHA, REMOTE_HTTPS, REMOTE_SSH, TempCase
from . import test_inherited_delegation as inherited
from .test_endpoints import load_agent_gateway


REMOTE_HOST = 'node-a'
REMOTE_PRINCIPAL = f'claude@{REMOTE_HOST}'
REMOTE_ACCOUNT = 'agent'


def configure_remote_registry(case):
    case.mac_checkout = case.root / 'mac-checkout'
    case.mac_checkout.mkdir()
    coordinator_checkout = {'path': str(case.checkout), 'remote': REMOTE_SSH}
    data = {
        'schema_version': 1,
        'repositories': {'demo': {'hosts': {
            COORDINATOR: coordinator_checkout,
            CODEX_MAC: {'path': str(case.mac_checkout), 'remote': REMOTE_HTTPS},
            CODEX_LINUX: {'path': str(case.root / 'linux-checkout'), 'remote': REMOTE_HTTPS},
            REMOTE_HOST: coordinator_checkout.copy(),
        }}},
        'agents': {REMOTE_PRINCIPAL: {
            'account': REMOTE_ACCOUNT,
            'transport': 'command',
            'repositories': ['demo'],
            'source_host': COORDINATOR,
            'source_root': str(case.root / 'sources' / REMOTE_HOST),
        }},
    }
    case.registry_path.write_text(json.dumps(data))
    case.registry = load_registry(case.registry_path)


class RemoteSessionTests(TempCase):
    def setUp(self):
        super().setUp()
        configure_remote_registry(self)
        self.server = inherited.load_controld()
        self.store = self.server.ControlStore(self.root / 'remote.sqlite3', registry=self.registry)
        self.addCleanup(self.store.close)
        self.gateway = load_agent_gateway()
        self.key = b'fixture-key' * 4

    def call(self, operation, body=None, *, nonce='a' * 64, request_id=None):
        value = json.loads(build_request(operation, body, request_id=request_id))
        value['client_session'] = nonce
        frame = self.gateway.remote_frame(canonical_json(value) + b'\n', REMOTE_PRINCIPAL)
        client, server = socket.socketpair()
        with mock.patch.object(self.server.pwd, 'getpwuid', return_value=SimpleNamespace(pw_name=REMOTE_ACCOUNT)):
            thread = threading.Thread(target=self.server.handle_agent,
                args=(server, self.store, self.key, lambda _: (9999, 777, 777)))
            thread.start()
            try:
                client.sendall(frame)
                client.shutdown(socket.SHUT_WR)
                data = client.makefile('rb').readline()
            finally:
                client.close()
                thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        return json.loads(data)

    def submit(self, **overrides):
        nonce = overrides.pop('nonce', 'a' * 64)
        intent = dict(mode='review', execution_profile='sol6-investigate-v1', target_agent='codex',
                      target_host=CODEX_MAC, scope=['src'], repo='demo', base_sha=BASE_SHA, prompt='Review bounded change.', standing_root=True)
        intent.update(overrides)
        request_id = 'submit-' + sha256(intent['prompt'].encode())[:32]
        return self.call('submit_prepared', dict(intent=intent, request_id=request_id), nonce=nonce)

    def test_gateway_replaces_only_client_nonce_and_refuses_authority_fields(self):
        value = json.loads(build_request('family_status', {'task_id': 'task-demo'}))
        value['client_session'] = 'b' * 64
        received = json.loads(self.gateway.remote_frame(canonical_json(value) + b'\n', REMOTE_PRINCIPAL))
        self.assertNotIn('client_session', received)
        self.assertEqual(received['server_session_namespace'], sha256((f'remote-v1:{REMOTE_PRINCIPAL}:' + 'b' * 64).encode()))
        for field, supplied in [('server_session_namespace', 'c' * 64), ('principal', f'claude@{COORDINATOR}'), ('capability', 'bearer')]:
            with self.subTest(field=field), self.assertRaises(AiLinkError):
                self.gateway.remote_frame(canonical_json({**value, field: supplied}) + b'\n', REMOTE_PRINCIPAL)

    def test_server_bound_command_transport_and_timeouts(self):
        self.assertEqual(AgentClient.from_config(dict(transport='command', command=['ssh', 'fixture'])).timeout, 30)
        client = AgentClient.from_config(dict(transport='command', command=['ssh', 'fixture'], server_bound=True))
        self.assertTrue(client.server_bound)
        self.assertGreater(client.timeout, 75)
        with mock.patch('fleet_marshal.agent_client.remote_client_session', return_value='a' * 64), \
             mock.patch('fleet_marshal.agent_client.subprocess.run', return_value=subprocess.CompletedProcess([], 0, b'{"ok":true}\n', b'')) as run:
            client.call('ping')
        self.assertEqual(json.loads(run.call_args.kwargs['input'])['client_session'], 'a' * 64)

    def test_multiple_roots_and_reconnect_only_see_their_session(self):
        first = self.submit(prompt='First root')
        self.assertTrue(first['ok'], first)
        self.assertTrue(first['server_bound'])
        self.assertNotIn('agent_capability', first)
        second = self.submit(prompt='Second root')
        self.assertTrue(second['ok'], second)
        task_id = first['task']['task_id']
        self.assertNotEqual(task_id, second['task']['task_id'])
        self.assertTrue(self.call('family_status', {'task_id': task_id})['ok'])
        self.assertFalse(self.call('family_status', {'task_id': task_id}, nonce='b' * 64)['ok'])
        listed = self.call('children', {'own_session': True, 'recursive': True})
        self.assertEqual({task['task_id'] for task in listed['children']}, {task_id, second['task']['task_id']})
        self.assertEqual(self.call('children', {'own_session': True}, nonce='b' * 64)['children'], [])

    def test_remote_root_grant_is_macos_codex_only(self):
        response = self.submit()
        self.assertTrue(response['ok'], response)
        grant = self.store.agent_state(response['task']['task_id']).packet['delegation_authority']
        self.assertEqual(grant['allowed_target_agents'], ['codex'])
        self.assertEqual(grant['allowed_target_hosts'], [CODEX_MAC])
        self.assertEqual(grant['allowed_lanes'], [MAC_CODEX])
        for agent, host in [('claude', COORDINATOR), ('grok', COORDINATOR), ('codex', CODEX_LINUX)]:
            self.assertFalse(self.submit(target_agent=agent, target_host=host)['ok'])

    def test_completed_and_failed_roots_keep_remote_result_read_authority(self):
        root = self.submit()['task']['task_id']
        state = self.store.agent_state(root)
        for status in ('completed', 'failed'):
            state.status = status
            with mock.patch.object(self.store, '_projection_unlocked', return_value={root: state}), \
                 mock.patch.object(self.store, 'agent_family_read', return_value={'ok': True}) as read:
                for operation in ('family_result', 'family_artifacts'):
                    self.assertTrue(self.call(operation, {'task_id': root})['ok'])
                    self.assertFalse(self.call(operation, {'task_id': root}, nonce='b' * 64)['ok'])
                self.assertEqual(read.call_count, 2)
        by_identity = self.submit(repo=self.registry.identity('demo'), prompt='Origin rather than local registry')
        self.assertTrue(by_identity['ok'], by_identity)
        self.assertEqual(by_identity['task']['repo'], 'demo')

    def test_child_keeps_codex_grant_and_physical_source_without_caller_repo_or_base(self):
        root = self.submit()['task']['task_id']
        response = self.call('submit_prepared', {'request_id': 'valid-child', 'intent': {
            'parent_task_id': root, 'mode': 'review', 'target_agent': 'codex', 'target_host': CODEX_MAC,
            'execution_profile': 'sol6-investigate-v1', 'scope': ['src'], 'prompt': 'Review child'}})
        self.assertTrue(response['ok'], response)
        self.assertTrue(response['server_bound'])
        child = self.store.agent_state(response['task']['task_id'])
        parent = self.store.agent_state(root)
        self.assertEqual(child.packet['delegation_authority'], parent.packet['delegation_authority'])
        self.assertEqual(child.packet['binding_facts']['repo_path'], parent.packet['binding_facts']['repo_path'])
        self.assertEqual(child.packet['parent_task_id'], root)

    def test_partner_result_review_attests_existing_macos_commit_without_coordinator_fetch(self):
        self.assert_partner_result_followup('review')

    def test_partner_result_implement_attests_existing_macos_commit_without_coordinator_fetch(self):
        self.assert_partner_result_followup('implement')

    def completed_remote_root(self):
        root = self.submit(mode='implement', execution_profile='sol6-apply-v1',
                           scope=['ops/marshal'], prompt='Implement bounded result file output.')['task']['task_id']
        backend = inherited.StoreRunnerBackend(self.store, self.key)
        engine = inherited.Engine(store=inherited.Store(self.root / 'followup-runner'),
            ledger=inherited.ControlLedger(backend), control=backend, registry=self.registry,
            git=self.fake_git(), gate=inherited.FakeGate(True, 'fixture capacity'),
            blob_client=inherited.FakeCas(), executor_id='followup-runner')
        self.target_preflight(engine, engine.task(root))
        engine.finalize_preauthorized(root)
        self.assertIsNotNone(engine.claim(MAC_CODEX, task_id=root))
        self.codex_acceptance = inherited.InheritedAuthorityTests.codex_acceptance
        result = engine.execute(root,
            inherited.InheritedAuthorityTests.codex_implement_executor(self, engine, root))
        self.assertEqual(result.status, 'completed', result.detail)
        return root, engine, backend

    def compact_remote_tasks(self, count):
        report = compact_control(self.root / 'remote.sqlite3', execute=True,
                                 now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=8))
        self.assertTrue(report['executed'], report)
        self.assertEqual(report['compacted_tasks'], count, report)

    def fail_before_execution(self, task_id):
        self.store.append(event='task_failed', task_id=task_id, idempotency_key='fixture-failure',
                          peer_uid=0, role='runner', payload={
                              'reason': 'fixture', 'stage': 'provider-start',
                              'exit_code': 69, 'result_id': None, 'attempt': 0})

    def test_compacted_standing_family_reads_and_new_work(self):
        root, engine, _ = self.completed_remote_root()
        token = mint(claims_for_standing_submitter(self.store.agent_state(root), session_nonce='c' * 64), self.key)
        intent = dict(parent_task_id=root, mode='review', target_agent='codex', target_host=CODEX_MAC,
                      execution_profile='sol6-investigate-v1', scope=['ops/marshal'], prompt='Review changes')
        self.compact_remote_tasks(1)
        states = {root: self.store.agent_state(root)}
        reader = verify(token, self.key, states=states, principal=REMOTE_PRINCIPAL, read_only=True)
        self.assertEqual(reader['task_id'], root)
        with self.assertRaises(ForbiddenError):
            verify(token, self.key, states=states, principal=REMOTE_PRINCIPAL)
        with self.assertRaises(ForbiddenError):
            verify(token, self.key, states=states, principal='claude@other', read_only=True)
        for nonce, flags in [('a' * 64, {}), ('b' * 64, {'all_mine': True})]:
            request = {'task_id': root, **flags}
            status = self.call('family_status', request, nonce=nonce)
            self.assertTrue(status['ok'], status)
            summary = status['task']
            self.assertEqual(summary['status'], 'completed')
            self.assertTrue(summary['compacted'])
            self.assertIs(summary['prompt_available'], False)
            self.assertIs(summary['result_available'], False)
            page = self.call('family_result', {**request, 'part': 'stdout', 'offset': 0}, nonce=nonce)
            self.assertTrue(page['ok'], page)
            self.assertEqual(page['task_id'], root)
            self.assertIsNone(page['result'])
            self.assertEqual(page['task'], summary)
            self.assertTrue(self.call('family_messages', request, nonce=nonce)['ok'])
            for filters in ({}, {'prefix': root, 'submitted_by_caller': True}):
                listing = self.call('children', {'own_session': True, **flags, **filters}, nonce=nonce)
                self.assertEqual([row['task_id'] for row in listing['children']], [root])
        wrong_session = self.call('family_status', {'task_id': root}, nonce='b' * 64)
        self.assertFalse(wrong_session['ok'])
        for operation, body in [('family_status', {'task_id': root}), ('family_result', {'task_id': root}),
                                ('family_messages', {'task_id': root})]:
            frame = {'op': operation, 'request': {**body, 'all_mine': True}, 'server_session_namespace': 'd' * 64}
            with self.assertRaises(ForbiddenError):
                self.store.remote_request(frame, peer_uid=777, principal='claude@other', key=self.key)
        listed = self.store.remote_request({'op': 'children', 'server_session_namespace': 'd' * 64,
            'request': {'own_session': True, 'all_mine': True}}, peer_uid=777, principal='claude@other', key=self.key)
        self.assertEqual(listed['children'], [])
        refused = self.call('submit_prepared', {'request_id': 'new-child', 'intent': intent})
        self.assertFalse(refused['ok'])
        self.assertRegex(refused['error'], r'(?i)compact|сжата')
        with self.assertRaisesRegex(AiLinkError, r'(?i)compact|сжата'):
            engine.retry(root, 'Retry archived task')

    def test_compacted_descendant_can_be_read_but_cannot_anchor_delegation(self):
        root = self.submit()['task']['task_id']
        intent = dict(parent_task_id=root, mode='review', target_agent='codex', target_host=CODEX_MAC,
                      execution_profile='sol6-investigate-v1', scope=['src'], prompt='Review child')
        child = self.call('submit_prepared', {'request_id': 'child', 'intent': intent})['task']['task_id']
        for task in (child, root):
            self.fail_before_execution(task)
        self.compact_remote_tasks(2)
        for nonce, flags in [('a' * 64, {}), ('b' * 64, {'all_mine': True})]:
            status = self.call('family_status', {'task_id': child, **flags}, nonce=nonce)
            self.assertTrue(status['ok'], status)
            self.assertEqual(status['task']['parent_task_id'], root)
            children = self.call('children', {'task_id': root, **flags}, nonce=nonce)
            self.assertEqual([item['task_id'] for item in children['children']], [child])
        refused = self.call('submit_prepared', {'request_id': 'grandchild', 'intent': {
            **intent, 'parent_task_id': child}})
        self.assertFalse(refused['ok'])
        self.assertRegex(refused['error'], r'(?i)compact|сжата')

    def test_compacted_root_rotates_exact_expired_bearer_for_reads_only(self):
        intent = dict(mode='review', execution_profile='sol6-investigate-v1', target_agent='codex',
                      target_host=CODEX_MAC, scope=['src'], repo='demo', base_sha=BASE_SHA,
                      prompt='Review changes.', standing_root=True)
        with mock.patch('fleet_marshal.agent_capability.time.time', return_value=1_000):
            response = self.store.agent_submit_prepared({'request_id': 'relay-root', 'intent': intent},
                peer_uid=777, claims=None, key=self.key, source_principal=REMOTE_PRINCIPAL,
                manual_session_namespace='a' * 64)
        root = response['task']['task_id']
        old = response['agent_capability']
        self.fail_before_execution(root)
        self.compact_remote_tasks(1)
        with self.assertRaisesRegex(ForbiddenError, 'expired'):
            self.server._agent_claims({'capability': old, 'op': 'family_status'}, self.store,
                                      self.key, principal=REMOTE_PRINCIPAL)
        request = {'task_id': root}
        with self.assertRaises(ForbiddenError):
            self.store.agent_renew(request, key=self.key, principal='claude@other', old_capability=old)
        rotated = self.store.agent_renew(request, key=self.key, principal=REMOTE_PRINCIPAL, old_capability=old)
        with self.assertRaises(ForbiddenError):
            self.store.agent_renew(request, key=self.key, principal=REMOTE_PRINCIPAL, old_capability=old)
        frame = {'capability': base64.b64encode(rotated).decode('ascii')}
        claims = self.server._agent_claims({**frame, 'op': 'family_status'}, self.store,
                                          self.key, principal=REMOTE_PRINCIPAL)
        self.assertTrue(self.store.agent_family_read('family_status', request, claims)['task']['compacted'])
        for operation in ('submit_prepared', 'family_rescue', 'family_cancel', 'family_tell'):
            with self.subTest(operation=operation), self.assertRaises(ForbiddenError):
                self.server._agent_claims({**frame, 'op': operation}, self.store,
                                          self.key, principal=REMOTE_PRINCIPAL)

    def assert_partner_result_followup(self, mode):
        # The endpoint result fixture pins OTHER_SHA on the macOS node.
        # The coordinator clone supplied only BASE_SHA and has never fetched the result.
        root, engine, backend = self.completed_remote_root()
        self.store.agent_source_attestor = None
        intent = dict(parent_task_id=root, mode=mode, target_agent='codex', target_host=CODEX_MAC,
                      execution_profile='sol6-apply-v1' if mode == 'implement' else 'sol6-investigate-v1',
                      prompt='Follow up completed commit')
        spoof = self.call('submit_prepared', {'request_id': 'spoof-source', 'intent': {
            **intent, 'binding_facts': {'repo_path': str(self.mac_checkout)}}})
        self.assertFalse(spoof['ok'], spoof)
        response = self.call('submit_prepared', {'request_id': 'review-result', 'intent': intent})
        self.assertTrue(response['ok'], response)
        self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))
        admission = self.store.agent_admission_claim(source_host=CODEX_MAC)
        self.assertIsNotNone(admission)
        packet = admission['packet_draft']
        self.assertEqual(packet['base_sha'], inherited.OTHER_SHA)
        self.assertEqual(packet['source_host'], REMOTE_HOST)
        self.assertEqual(packet['delegation_authority'], engine.task(root).packet['delegation_authority'])
        backend.complete_agent_admission = lambda task_id, nonce, evidence: self.store.agent_admission_complete(
            task_id=task_id, claim_nonce=nonce, attestation=evidence)
        def endpoint(command):
            self.assertEqual(command.purpose, 'codex-target-preflight')
            operands = [self.mac_checkout.name, packet['task_id'], '1', sha256(canonical_json(packet)),
                        inherited.OTHER_SHA, mode, hash_object(packet['scope']), packet['repo_identity']]
            request = dict(provider='codex', host=CODEX_MAC, endpoint=LEGACY_ENDPOINTS[MAC_CODEX],
                           verb='preflight', task_id=packet['task_id'], attempt=1, operands=operands,
                           payload_sha256=sha256(b''))
            claims = self.store._agent_admission_remote_claims(request, self.registry)
            self.assertEqual(claims['packet_sha256'], sha256(canonical_json(packet)))
            evidence = inherited._fixture_source_attestation({**packet, 'source_host': CODEX_MAC,
                                                            'repo_path': str(self.mac_checkout)})
            return inherited.CommandOutcome(0, canonical_json(evidence))
        outcome = engine.process_agent_admission(CODEX_MAC, inherited.FakeExecutor(handler=endpoint), admission=admission)
        self.assertEqual(outcome.exit_code, 0, outcome.detail)
        child = self.store.agent_state(packet['task_id'])
        self.assertEqual(child.preflight['host'], CODEX_MAC)
        self.assertEqual(child.packet['base_sha'], inherited.OTHER_SHA)
        provider_descendant = {**child.packet, 'source_agent': 'codex', 'source_host': CODEX_MAC,
                               'parent_task_id': child.task_id}
        self.assertEqual(self.registry.admission_source(provider_descendant)['host'], CODEX_MAC)
        self.target_preflight(engine, child)
        engine.finalize_preauthorized(child.task_id)
        self.assertIsNotNone(engine.claim(MAC_CODEX, task_id=child.task_id))

    def test_remote_pending_uses_coordinator_runner_and_drops_fetch_branch_before_ledger(self):
        self.store.agent_source_attestor = None
        pending = self.submit(source_branch='main')
        task_id = pending['task']['task_id']
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.assertEqual(admission['task_id'], task_id)
        packet = admission['packet_draft']
        source = self.registry.admission_source(packet)
        operands = [source['path'], packet['base_sha'], packet['mode'], hash_object(packet['scope']),
                    packet['branch'] or '-', packet['worktree'] or '-', packet['repo_identity']]
        authorization = self.store._agent_admission_kz_begin({'schema_version': 1, 'verb': 'preflight',
            'task_id': task_id, 'attempt': 0, 'packet_sha256': sha256(canonical_json(packet)),
            'operands_sha256': hash_object(operands), 'payload_sha256': sha256(b''), 'session_id': None}, self.registry)
        self.assertEqual(authorization['source']['account'], REMOTE_ACCOUNT)
        self.assertEqual(authorization['source_branch'], 'main')
        evidence = inherited._fixture_source_attestation({'repo': packet['repo'], 'repo_path': source['path'],
            'repo_identity': packet['repo_identity'], 'source_host': source['host'], 'base_sha': packet['base_sha'],
            'mode': packet['mode'], 'branch': packet['branch']})
        self.store.agent_admission_complete(task_id=task_id, claim_nonce=admission['claim_nonce'], attestation=evidence)
        self.assertNotIn('source_branch', self.store.agent_state(task_id).packet)
        state = self.store.agent_state(task_id)
        self.assertEqual(state.packet['source_host'], REMOTE_HOST)
        self.assertTrue(delegated_base_transfer_allowed(state))
        self.assertEqual(expected_operands(state, self.registry, 'export-base')[0], source['path'])
        for invalid in (
            replace(state, preflight={**state.preflight, 'host': REMOTE_HOST}),
            replace(state, run_authorization={**state.run_authorization, 'policy': 'unknown'}),
            replace(state, run_authorization={**state.run_authorization, 'authority_root_task_id': None}),
            replace(state,
                run_authorization={**state.run_authorization, 'authority_root_task_id': None},
                packet={**state.packet, 'delegation_authority': {
                    **state.packet['delegation_authority'], 'root_task_id': None}}),
            replace(state, preflight={**state.preflight, 'facts': {
                **state.preflight['facts'], 'repo_path': '/another/clone'}}),
            replace(state, preflight={**state.preflight, 'facts': {
                **state.preflight['facts'], 'base_sha_present': False}}),
        ):
            self.assertFalse(delegated_base_transfer_allowed(invalid))
        for invalid_source in ({**source, 'host': CODEX_MAC}, {**source, 'path': '/another/clone'}):
            with mock.patch.object(self.registry, 'source_for_packet', return_value=invalid_source):
                with self.assertRaises(AiLinkError):
                    expected_operands(state, self.registry, 'export-base')

    def test_standing_root_cannot_bypass_parent_ownership(self):
        root = self.submit()['task']['task_id']
        with mock.patch.object(self.store, 'agent_submit_prepared', return_value={'ok': True}) as submit:
            response = self.submit(parent_task_id=root, nonce='b' * 64)
            self.assertFalse(response['ok'], response)
            submit.assert_not_called()

    def test_own_cancel_and_pending_status_remain_session_scoped(self):
        response = self.submit()
        task_id = response['task']['task_id']
        self.assertFalse(self.call('family_cancel', {'task_id': task_id}, nonce='c' * 64)['ok'])
        self.assertTrue(self.call('family_cancel', {'task_id': task_id})['ok'])
        self.assertTrue(self.call('family_status', {'task_id': task_id})['ok'])
        self.store.agent_source_attestor = None
        pending = self.submit(prompt='Pending root')
        self.assertTrue(pending['server_bound_pending'], pending)
        pending_id = pending['task']['task_id']
        self.assertTrue(self.call('family_status', {'task_id': pending_id})['server_bound_pending'])
        self.assertFalse(self.call('family_status', {'task_id': pending_id}, nonce='d' * 64)['ok'])

    def test_provider_and_authority_operations_are_not_remote_requester_operations(self):
        for operation in ('provider_live', 'provider_result', 'renew', 'test_database', 'evidence_fetch'):
            self.assertFalse(self.call(operation)['ok'], operation)
        root = self.submit()['task']['task_id']
        for agent, host in [('claude', COORDINATOR), ('grok', COORDINATOR)]:
            response = self.call('submit_prepared', {'request_id': 'child-' + agent, 'intent': {
                'parent_task_id': root, 'mode': 'review', 'target_agent': agent,
                'target_host': host, 'prompt': 'Review child', 'scope': ['src'],
                'execution_profile': 'packet-review'}})
            self.assertFalse(response['ok'], response)
        account = self.store.deployment.managed_claude_account
        with mock.patch.object(self.server.pwd, 'getpwuid', return_value=SimpleNamespace(pw_name=account)):
            self.assertIsNone(self.store.remote_principal(777))

    def test_inherited_codex_cannot_expand_remote_grant_and_pending_ids_bind_root(self):
        other_targets = {
            agent: host for agent, host in self.store.deployment.family_targets.items()
            if agent != 'codex' and lane_for(agent, host) in LEGACY_ENDPOINTS
        }
        self.assertIn('claude', other_targets)
        roots = [self.submit(prompt='Provider root ' + str(index))['task']['task_id'] for index in (1, 2)]
        children = []
        for root in roots:
            # Active-state fixture, with the real constructor/MAC verifier;
            # never hand-fill fields the provider may not actually receive.
            provider = copy.deepcopy(self.store.agent_state(root))
            provider.status, provider.attempt = 'running', 1
            token = mint(claims_for_state(provider, session_nonce='d' * 64), self.key)
            claims = verify(token, self.key, states={root: provider}, principal=f'codex@{CODEX_MAC}')
            self.assertEqual(claims['session_nonce'], 'd' * 64)
            intent = dict(parent_task_id=root, mode='review', target_agent='codex', target_host=CODEX_MAC,
                          execution_profile='sol6-investigate-v1', scope=['src'], prompt='Provider child')
            before = len(self.store.records())
            for agent, host in other_targets.items():
                with self.subTest(agent=agent), self.assertRaisesRegex(ForbiddenError, 'delegation cannot target this provider'):
                    self.store.agent_submit_prepared({'request_id': 'same-request', 'intent': {
                        **intent, 'target_agent': agent, 'target_host': host, 'execution_profile': 'packet-review'}}, peer_uid=888,
                        claims=claims, key=self.key, source_principal=f'codex@{CODEX_MAC}')
            self.assertEqual(len(self.store.records()), before)
            self.store.agent_source_attestor = None
            response = self.store.agent_submit_prepared({'request_id': 'same-request', 'intent': intent},
                peer_uid=888, claims=claims, key=self.key, source_principal=f'codex@{CODEX_MAC}')
            child = response['task']['task_id']
            children.append(child)
            self.assertTrue(self.call('family_status', {'task_id': child})['server_bound_pending'])
            self.assertFalse(self.call('family_status', {'task_id': child}, nonce='b' * 64)['ok'])
        self.assertEqual(len(set(children)), 2)

    def test_registry_cannot_override_owner_or_expand_unregistered_repositories(self):
        original = json.loads(self.registry_path.read_text())
        for change in ({'account': 'root'}, {'repositories': ['not-registered']}, {'transport': 'unix'}):
            data = copy.deepcopy(original)
            data['agents'][REMOTE_PRINCIPAL].update(change)
            self.registry_path.write_text(json.dumps(data))
            with self.assertRaises(AiLinkError):
                load_registry(self.registry_path)
        self.registry_path.write_text(json.dumps(original))
        self.assertFalse(self.submit(repo='not-registered')['ok'])

    def test_service_checks_remote_registry_file_authority(self):
        real_stat = os.fstat
        for bad_file, bad_parent in ((False, False), (True, False), (False, True)):
            def checked(fd):
                info = real_stat(fd)
                regular = stat.S_ISREG(info.st_mode)
                return SimpleNamespace(st_uid=777 if bad_file and regular else 0,
                    st_mode=(info.st_mode & ~0o022) | (0o020 if bad_parent and not regular else 0))
            with mock.patch('fleet_marshal.registry.os.fstat', side_effect=checked):
                if bad_file or bad_parent:
                    with self.assertRaisesRegex(AiLinkError, 'root-owned'):
                        load_registry(self.registry_path.resolve(), require_authority=True)
                else:
                    self.assertTrue(load_registry(self.registry_path.resolve(), require_authority=True).agents)
        link = self.root / 'registry-link.json'
        link.symlink_to(self.registry_path)
        with self.assertRaises(AiLinkError):
            load_registry(link.absolute(), require_authority=True)
        fifo = self.root.resolve() / 'registry-pipe'
        os.mkfifo(fifo)
        with self.assertRaisesRegex(AiLinkError, 'regular file'):
            load_registry(fifo, require_authority=True)

    def test_ssh_connection_loss_is_recoverable_but_permission_refusal_is_not(self):
        client = AgentClient(socket_path=None, command=['ssh', 'fixture'])
        for detail, recoverable in ((b'ssh: Connection reset by peer', True),
                (b'kex_exchange_identification: read: Connection reset by peer\nConnection reset by host port 22', True),
                (b'Permission denied (publickey)', False)):
            with mock.patch('fleet_marshal.agent_client.subprocess.run', return_value=subprocess.CompletedProcess([], 255, b'', detail)):
                with self.assertRaises(AiLinkError) as raised:
                    client.call('ping')
                self.assertEqual(str(raised.exception).startswith('agent gateway is unavailable:'), recoverable)
                self.assertEqual(transport_unavailable(str(raised.exception)), recoverable)

    def test_gateway_broker_timeout_is_recoverable_but_refusal_is_not(self):
        client = AgentClient(socket_path=None, command=['ssh', 'fixture'])
        for code, detail, expected in ((69, b'ai-link-agent-gateway: agent family backend is unavailable: timed out\n', True),
                                 (1, b'ai-link: agent broker is unavailable: timed out\n', True),
                                 (69, b'ai-link-agent-gateway: agent family backend is unavailable: [Errno 13] Permission denied\n', False),
                                 (1, b'ai-link: task is outside this delegated task family', False)):
            with mock.patch('fleet_marshal.agent_client.subprocess.run', return_value=subprocess.CompletedProcess([], code, b'', detail)):
                with self.assertRaises(AiLinkError) as raised:
                    client.call('ping')
                self.assertEqual(transport_unavailable(str(raised.exception)), expected)
                self.assertEqual(raised.exception.exit_code, 69 if expected else 65)

    def test_runner_forwards_nonce_without_interpreting_arguments(self):
        home = self.root / 'runner-home'
        binaries = home / '.local/bin'
        binaries.mkdir(parents=True)
        config = home / '.config/kzc'
        config.mkdir(parents=True)
        (config / 'tmux.conf').touch()
        capture = self.root / 'tmux-command'
        tmux = binaries / 'tmux'
        tmux.write_text('#!/bin/bash\nfor arg; do\n if [[ "$arg" == new-session ]]; then printf "%s" "${@: -1}" >"$CAPTURE"; exit 0; fi\ndone\nexit 1\n')
        tmux.chmod(0o700)
        claude = binaries / 'claude'
        claude.write_text('#!/bin/sh\nexit 0\n')
        claude.chmod(0o700)
        # The runner forwards the nonce only through the managed host overlay,
        # installed exactly as deployment does.
        libexec = home / '.local/libexec'
        libexec.mkdir(parents=True)
        overlay = Path(__file__).resolve().parents[2] / 'session-shells/claude-session-host.sh'
        (libexec / 'kzc-host.sh').write_bytes(overlay.read_bytes())
        runner = Path(__file__).resolve().parents[2] / 'claude-session/claude-session-run'
        result = subprocess.run(['bash', str(runner), 's-fixture', str(home), '--resume', 'literal;not-shell'],
            env={**os.environ, 'HOME': str(home), 'AI_LINK_CLIENT_SESSION': 'd' * 64, 'CAPTURE': str(capture)},
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        command = shlex.split(capture.read_text())
        self.assertIn('AI_LINK_CLIENT_SESSION=' + 'd' * 64, command)
        self.assertEqual(command[-2:], ['--resume', 'literal;not-shell'])

    def test_command_nonce_is_persisted_and_reused_after_explicit_or_picker_resume(self):
        home = self.root / 'home'
        sessions = home / '.local/state/kzc/sessions'
        sessions.mkdir(parents=True)
        providers = home / '.claude/sessions'
        providers.mkdir(parents=True)
        provider = '12345678-1234-4234-8234-123456789abc'
        (providers / 'active.json').write_text(json.dumps({'pid': os.getpid(), 'sessionId': provider}))
        (sessions / 's-first.json').write_text(json.dumps({'id': 's-first'}))
        with mock.patch('fleet_marshal.agent_client.Path.home', return_value=home), \
             mock.patch('fleet_marshal.agent_client._remote_ancestors', return_value=[(os.getpid(), 'start', 0)]), mock.patch.dict(os.environ, {
            'KZC_SESSION_ID': 's-first', 'AI_LINK_CLIENT_SESSION': 'a' * 64
        }):
            self.assertEqual(remote_client_session(), 'a' * 64)
            stamp = (sessions / 's-first.json').stat().st_mtime_ns
            self.assertEqual(remote_client_session(), 'a' * 64)
            self.assertEqual((sessions / 's-first.json').stat().st_mtime_ns, stamp)
            with mock.patch.dict(os.environ, {'AI_LINK_CLIENT_SESSION': ''}):
                self.assertEqual(remote_client_session(), 'a' * 64)
            # /clear may create a second transcript in the same service.
            other = '87654321-1234-4234-8234-123456789abc'
            (providers / 'active.json').write_text(json.dumps({'pid': os.getpid(), 'sessionId': other}))
            second_nonce = remote_client_session()
            self.assertNotEqual(second_nonce, 'a' * 64)
            (providers / 'active.json').write_text(json.dumps({'pid': os.getpid(), 'sessionId': provider}))
            self.assertEqual(remote_client_session(), 'a' * 64)
            # Both --resume UUID and the bare interactive picker expose the
            # actual selected UUID in Claude's existing process registry.
            for name in ('s-explicit', 's-picker'):
                (sessions / (name + '.json')).write_text(json.dumps({'id': name}))
                with mock.patch.dict(os.environ, {'KZC_SESSION_ID': name, 'AI_LINK_CLIENT_SESSION': 'b' * 64}):
                    self.assertEqual(remote_client_session(), 'a' * 64)
            (providers / 'active.json').write_text(json.dumps({'pid': os.getpid(), 'sessionId': '99999999-1234-4234-8234-123456789abc'}))
            (sessions / 's-new.json').write_text(json.dumps({'id': 's-new'}))
            with mock.patch.dict(os.environ, {'KZC_SESSION_ID': 's-new', 'AI_LINK_CLIENT_SESSION': 'c' * 64}):
                self.assertEqual(remote_client_session(), 'c' * 64)
            archive = home / '.local/state/kzc/archive'
            archive.mkdir()
            (sessions / 's-first.json').rename(archive / 's-first.json')
            (providers / 'active.json').write_text(json.dumps({'pid': os.getpid(), 'sessionId': other}))
            self.assertEqual(remote_client_session(), second_nonce)
            self.assertFalse((sessions / 's-first.json').exists())
            with mock.patch.dict(os.environ, {'KZC_SESSION_ID': ''}):
                with self.assertRaisesRegex(AiLinkError, rf'requires a {SESSION_LAUNCHER} session with a persistent nonce'):
                    remote_client_session()
            (providers / 'active.json').unlink()
            with self.assertRaisesRegex(AiLinkError, 'cannot bind'):
                remote_client_session()

    def test_pending_child_status_and_request_recovery_prove_exact_parent_and_session(self):
        root = self.submit()['task']['task_id']
        self.store.agent_source_attestor = None
        response = self.call('submit_prepared', {'request_id': 'pending-child', 'intent': {
            'parent_task_id': root, 'mode': 'review', 'target_agent': 'codex', 'target_host': CODEX_MAC,
            'execution_profile': 'sol6-investigate-v1', 'scope': ['src'], 'prompt': 'Pending child'}})
        self.assertTrue(response['server_bound_pending'], response)
        child = response['task']['task_id']
        self.assertTrue(self.call('family_status', {'task_id': child})['server_bound_pending'])
        self.assertFalse(self.call('family_status', {'task_id': child}, nonce='b' * 64)['ok'])
        found = self.call('children', {'task_id': root, 'recursive': True,
            'submitted_by_caller': True, 'request_id': 'pending-child'})
        self.assertEqual([entry['task_id'] for entry in found['children']], [child])

    def test_nonce_uses_nearest_verified_claude_and_refuses_stale_or_reused_pid(self):
        proc = self.root / 'proc'
        proc.mkdir()
        (proc / 'uptime').write_text('1000 0')
        for pid, parent, command, ticks in ((100, 200, 'python', 200), (200, 300, 'claude', 100), (300, 1, 'claude', 50)):
            directory = proc / str(pid)
            directory.mkdir()
            fields = ['S', str(parent), *(['0'] * 17), str(ticks)]
            (directory / 'stat').write_text(f'{pid} (fixture) ' + ' '.join(fields))
            (directory / 'cmdline').write_bytes(command.encode() + b'\0')
            (directory / 'cgroup').write_text('0::/user.slice/kzc-s-fixture.service\n')
        with mock.patch('fleet_marshal.agent_client.os.getpid', return_value=100), \
             mock.patch('fleet_marshal.agent_client.time.time', return_value=2000), \
             mock.patch('fleet_marshal.agent_client.os.sysconf', return_value=100):
            self.assertEqual(_remote_ancestors('s-fixture', proc), [(200, '100', 1001), (300, '50', 1000.5)])
        home = self.root / 'pid-home'
        sessions = home / '.local/state/kzc/sessions'
        sessions.mkdir(parents=True)
        (sessions / 's-fixture.json').write_text(json.dumps({'id': 's-fixture', 'client_session': 'a' * 64}))
        providers = home / '.claude/sessions'
        providers.mkdir(parents=True)
        near = providers / 'near.json'
        for path, pid in ((near, 200), (providers / 'outer.json', 300)):
            path.write_text(json.dumps({'pid': pid, 'sessionId': f'00000000-0000-4000-8000-{pid:012d}'}))
        os.utime(near, (0, 0))
        with mock.patch('fleet_marshal.agent_client.Path.home', return_value=home), \
             mock.patch.dict(os.environ, {'KZC_SESSION_ID': 's-fixture', 'AI_LINK_CLIENT_SESSION': ''}), \
             mock.patch('fleet_marshal.agent_client._remote_ancestors', return_value=[(200, '100', 1001), (300, '50', 1000)]) as ancestors:
            with self.assertRaisesRegex(AiLinkError, 'cannot bind'):
                remote_client_session()  # Never fall through to an outer transcript.
            os.utime(near, None)
            ancestors.side_effect = [[(200, '100', 1001)], [(200, '101', 1001)]]
            with self.assertRaisesRegex(AiLinkError, 'cannot bind'):
                remote_client_session()
