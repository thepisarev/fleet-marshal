"""Explicit recovery crosses sessions, never configured principals."""
import copy
import json
from contextlib import redirect_stdout
from io import StringIO
from unittest import mock

from fleet_marshal import cli
from fleet_marshal.agent_capability import claims_for_state, mint, verify
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.errors import ForbiddenError
from fleet_marshal.registry import load_registry
from .harness import BASE_SHA
from . import test_remote_sessions as remote


class AllMineTests(remote.RemoteSessionTests):
    def test_large_discovery_pages_are_bounded_and_cli_collects_all(self):
        roots = [self.submit(prompt=str(i))['task']['task_id'] for i in range(3)]
        from fleet_marshal.state import TaskState
        original = TaskState.summary
        def large(state, *args, **kwargs):
            return {**original(state, *args, **kwargs), 'diagnostic': 'x' * 900000}
        with mock.patch.object(TaskState, 'summary', large):
            refused = self.call('children', {'own_session': True, 'all_mine': True})
            self.assertFalse(refused['ok'])
            self.assertIn('requires pagination', refused['error'])
            first = self.call('children', {'own_session': True, 'all_mine': True, 'cursor': ''})
            self.assertEqual(len(first['children']), 2)
            second = self.call('children', {'own_session': True, 'all_mine': True, 'cursor': first['next_cursor']})
            self.assertIsNone(second['next_cursor'])
            self.assertEqual({item['task_id'] for item in first['children'] + second['children']}, set(roots))
        client = mock.Mock(server_bound=True, command=['ssh', 'fixture'])
        client.call.side_effect = [first, second]
        output = StringIO()
        with mock.patch.object(cli, '_agent_client', return_value=client), \
             mock.patch.object(cli, '_agent_capability', return_value=None), redirect_stdout(output):
            self.assertEqual(cli.run_cli(['agent-children', '--all-mine', '--json']), 0)
        self.assertEqual(len(json.loads(output.getvalue())['children']), 3)
        def oversized(state, *args, **kwargs):
            summary = original(state, *args, **kwargs)
            return {**summary, 'diagnostic': 'x' * 3000000} if state.task_id == roots[0] else summary
        with mock.patch.object(TaskState, 'summary', oversized):
            result = self.call('children', {'own_session': True, 'all_mine': True, 'cursor': ''})
            self.assertTrue(next(item for item in result['children'] if item['task_id'] == roots[0])['summary_truncated'])
            self.assertEqual(len(result['children']), 3)

    def test_listing_builds_summaries_without_holding_the_authority_lock(self):
        # Build summaries outside the lock so admissions can proceed during a listing.
        from fleet_marshal.state import TaskState
        roots = [self.submit(prompt=f"lock {i}")['task']['task_id'] for i in range(2)]
        held = []
        original = TaskState.summary
        def observed(state, *args, **kwargs):
            held.append(getattr(self.store.lock._thread, 'depth', 0))
            return original(state, *args, **kwargs)
        with mock.patch.object(TaskState, 'summary', observed):
            listed = self.call('children', {'own_session': True, 'all_mine': True, 'cursor': ''})
        self.assertTrue(listed['ok'])
        self.assertTrue(set(roots) <= {item['task_id'] for item in listed['children']})
        self.assertTrue(held)
        self.assertEqual(set(held), {0})

    def test_unfiltered_page_summarises_only_that_page(self):
        # Only tasks on the requested page need summaries.
        from fleet_marshal.state import TaskState
        roots = sorted(self.submit(prompt=f"page {i}")['task']['task_id'] for i in range(5))
        calls = []
        original = TaskState.summary
        def counted(state, *args, **kwargs):
            calls.append(state.task_id)
            return original(state, *args, **kwargs)
        with mock.patch.object(TaskState, 'summary', counted):
            listed = self.call('children', {'own_session': True, 'all_mine': True, 'cursor': roots[2]})
        self.assertEqual([item['task_id'] for item in listed['children']], roots[3:])
        self.assertEqual(sorted(calls), roots[3:])

    def test_cli_renders_truncated_summary_as_retrievable_task(self):
        client = mock.Mock(server_bound=True, command=['ssh', 'fixture'])
        client.call.return_value = {'ok': True, 'children': [
            {'task_id': 'task-large', 'status': 'running', 'summary_truncated': True}], 'next_cursor': None}
        for flags in ([], ['--json']):
            output = StringIO()
            with mock.patch.object(cli, '_agent_client', return_value=client), \
                 mock.patch.object(cli, '_agent_capability', return_value=None), redirect_stdout(output):
                self.assertEqual(cli.run_cli(['agent-children', *flags]), 0)
            self.assertIn('task-large', output.getvalue())

    def test_recovery_lists_reads_and_cancels_only_own_roots(self):
        roots = [self.submit(prompt=str(i), nonce=nonce * 64)['task']['task_id']
                 for i, nonce in enumerate(('a', 'b'))]
        self.assertEqual(self.call('children', {'own_session': True}, nonce='c' * 64)['children'], [])
        listed = self.call('children', {'own_session': True, 'all_mine': True}, nonce='c' * 64)
        self.assertEqual({r['task_id'] for r in listed['children']}, set(roots))
        for operation in ('family_status', 'family_cancel'):
            self.assertTrue(self.call(operation, {'task_id': roots[0], 'all_mine': True}, nonce='c' * 64)['ok'])
        data = json.loads(self.registry_path.read_text())
        data['agents']['claude@vps-other'] = {**data['agents'][remote.REMOTE_PRINCIPAL], 'account': 'ai-link-other'}
        self.registry_path.write_text(json.dumps(data))
        self.store.agent_registry = load_registry(self.registry_path)
        intent = dict(mode='review', execution_profile='sol6-investigate-v1', target_agent='codex',
                      target_host=CODEX_MAC, scope=['src'], repo='demo', base_sha=BASE_SHA, prompt='Foreign', standing_root=True)
        for principal, uid in ((f'claude@{COORDINATOR}', 777), ('claude@vps-other', 888)):
            foreign = self.store.agent_submit_prepared({'request_id': 'foreign-' + principal, 'intent': intent},
                peer_uid=uid, claims=None, key=self.key, source_principal=principal, manual_session_namespace='e' * 64)
            for operation in ('family_status', 'family_cancel'):
                self.assertFalse(self.call(operation, {'task_id': foreign['task']['task_id'], 'all_mine': True})['ok'])
        listed = self.call('children', {'own_session': True, 'all_mine': True})
        self.assertEqual({r['task_id'] for r in listed['children']}, set(roots))

    def test_recovery_refuses_unrelated_cross_session_mutations(self):
        root = self.submit()['task']['task_id']
        for operation in ('submit_prepared', 'family_tell', 'family_interrupt', 'family_accept_result', 'family_rescue'):
            self.assertFalse(self.call(operation, {'task_id': root, 'all_mine': True})['ok'], operation)
        self.assertFalse(self.call('family_status', {'task_id': root, 'all_mine': 'yes'})['ok'])

    def test_pending_grandchild_visible_and_cancel_fences_attestor(self):
        root = self.submit()['task']['task_id']
        intent = dict(parent_task_id=root, mode='review', target_agent='codex', target_host=CODEX_MAC,
                      execution_profile='sol6-investigate-v1', scope=['src'], prompt='Child')
        child = self.call('submit_prepared', {'request_id': 'child', 'intent': intent})['task']['task_id']
        provider = copy.deepcopy(self.store.agent_state(child))
        provider.status, provider.attempt = 'running', 1
        claims = verify(mint(claims_for_state(provider, session_nonce='d' * 64), self.key),
                        self.key, states={child: provider}, principal=f'codex@{CODEX_MAC}')
        self.store.agent_source_attestor = None
        pending = self.store.agent_submit_prepared({'request_id': 'grandchild', 'intent': {
            **intent, 'parent_task_id': child}}, peer_uid=888, claims=claims, key=self.key, source_principal=f'codex@{CODEX_MAC}')
        task = pending['task']['task_id']
        request = {'task_id': root, 'all_mine': True}
        direct = self.call('children', request, nonce='c' * 64)
        self.assertEqual([row['task_id'] for row in direct['children']], [child])
        filtered = self.call('children', {**request, 'recursive': True, 'prefix': task}, nonce='c' * 64)
        self.assertEqual([row['task_id'] for row in filtered['children']], [task])
        listed = self.call('children', {'task_id': root, 'recursive': True, 'all_mine': True}, nonce='c' * 64)
        self.assertIn(task, {r['task_id'] for r in listed['children']})
        admission = self.store.agent_admission_claim(source_host=COORDINATOR)
        self.assertEqual(admission['task_id'], task)
        self.assertFalse(self.call('family_cancel', {'task_id': task}, nonce='c' * 64)['ok'])
        cancelled = self.call('family_cancel', {'task_id': task, 'all_mine': True}, nonce='c' * 64)
        self.assertTrue(cancelled['server_bound_refused'], cancelled)
        self.assertFalse(cancelled['admission_pending'])
        self.assertIn('cancel', self.call('family_status', {'task_id': task, 'all_mine': True}, nonce='c' * 64)['refusal'])
        self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))
        with self.assertRaises(ForbiddenError):
            self.store.agent_admission_complete(task_id=task, claim_nonce=admission['claim_nonce'], attestation={})
        self.assertNotIn(task, self.store._projection_unlocked())

    def test_pending_root_recovery_cancel_before_claim(self):
        self.store.agent_source_attestor = None
        task = self.submit()['task']['task_id']
        for _ in range(2):
            self.assertTrue(self.call('family_cancel', {'task_id': task, 'all_mine': True}, nonce='c' * 64)['server_bound_refused'])
        self.assertIsNone(self.store.agent_admission_claim(source_host=COORDINATOR))

    def test_cli_routes_all_mine_mutations_through_local_server_bound_socket(self):
        client = mock.Mock(server_bound=True, command=None)
        client.call.return_value = {"task": {"task_id": "task-demo", "status": "waiting",
                                             "lane": "demo-codex", "mode": "review", "repo": "demo"}}
        with mock.patch.object(cli, "_agent_client", return_value=client), \
             mock.patch.object(cli, "_agent_capability", return_value=None), \
             mock.patch.object(cli, "build_owner_client", return_value=None), \
             mock.patch.object(cli, "load_config", return_value=mock.Mock(agent={})), redirect_stdout(StringIO()):
            self.assertEqual(cli.run_cli(["answer", "task-demo", "q-0123456789abcdef",
                                          "--all-mine", "Use the report.", "--json"]), 0)
            self.assertEqual(cli.run_cli(["cancel", "task-demo", "--all-mine", "--json"]), 0)
        operations = [call.args[0] for call in client.call.call_args_list]
        self.assertEqual(operations, ["family_answer", "family_cancel"])
        self.assertTrue(all(call.args[1]["all_mine"] for call in client.call.call_args_list))

    def test_cli_explicit_flag_reaches_remote_request(self):
        client = mock.Mock(server_bound=True, command=['ssh', 'fixture'])
        client.call.return_value = {'ok': True, 'children': []}
        with mock.patch.object(cli, '_agent_client', return_value=client), \
             mock.patch.object(cli, '_agent_capability', return_value=None), redirect_stdout(StringIO()):
            self.assertEqual(cli.run_cli(['agent-children', '--all-mine', '--json']), 0)
        self.assertTrue(client.call.call_args.args[1]['all_mine'])
        def page(operation, request, **kwargs):
            self.assertEqual(operation, 'family_result')
            self.assertTrue(request['all_mine'])
            return dict(ok=True, task_id='task-demo', offset=0, done=True,
                        result={'result_id': 'result-demo', request['part']: ''})
        client.call.side_effect = page
        with mock.patch.object(cli, '_agent_client', return_value=client), \
             mock.patch.object(cli, '_agent_capability', return_value=None), redirect_stdout(StringIO()):
            self.assertEqual(cli.run_cli(['agent-get', 'task-demo', '--all-mine', '--json']), 0)
        self.assertEqual(client.call.call_count, 4)  # Discovery plus all three paged streams.
