"""Repository write exclusion must survive a second family and a stale runner."""
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

from fleet_marshal.broker import BrokerBackend
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.errors import AiLinkError, ConflictError
from fleet_marshal.events import validate_packet
from fleet_marshal.util import hash_object
from fleet_marshal.delegation import MAC_CODEX, overlapping_implementations, remote_quota_full

from .harness import TempCase
from . import test_inherited_delegation as inherited


MAC_ORIGIN = f'codex@{CODEX_MAC}'
COORDINATOR_ORIGIN = f'claude@{COORDINATOR}'
PARTNER_ORIGIN = 'claude@node-a'


class CrossFamilyScopeTests(TempCase):
    make_root = inherited.InheritedAuthorityTests.make_root
    child = inherited.InheritedAuthorityTests.child

    def test_origin_quota_counts_descendants_but_not_owner_or_candidate_itself(self):
        def task(name, source, root=None, status='running'):
            return SimpleNamespace(task_id=name, lane=MAC_CODEX, status=status,
                packet=dict(source_agent=source.split('@')[0], source_host=source.split('@')[1],
                            delegation_authority=dict(root_task_id=root or name)))
        root = task('root', PARTNER_ORIGIN, status='completed')
        children = [task(str(i), MAC_ORIGIN, 'root') for i in range(3)]
        pending = task('next', MAC_ORIGIN, 'root', 'queued')
        owner = task('owner', COORDINATOR_ORIGIN, status='queued')
        states = {s.task_id: s for s in [root, *children, pending, owner]}
        policy = {PARTNER_ORIGIN: {'max_concurrent': 3}}
        self.assertTrue(remote_quota_full(states, pending, policy))
        self.assertFalse(remote_quota_full(states, owner, policy))
        self.assertFalse(remote_quota_full(states, children[0], policy))
        children[0].status = 'completed'
        self.assertFalse(remote_quota_full(states, pending, policy))
        children[0].status, children[0].lease = 'cancelling', {'lease_id': 'held'}
        self.assertTrue(remote_quota_full(states, pending, policy))
        for ancestor in children:
            ancestor.status, ancestor.lease = 'waiting', None
        self.assertFalse(remote_quota_full(states, pending, policy))
        root.status, root.lease = 'waiting', None
        self.assertFalse(remote_quota_full(states, pending, {PARTNER_ORIGIN: {'max_concurrent': 1}}))
        root.lease = {'lease_id': 'held'}
        self.assertTrue(remote_quota_full(states, pending, {PARTNER_ORIGIN: {'max_concurrent': 1}}))
        del states['root']
        with self.assertRaisesRegex(AiLinkError, 'origin root'):
            remote_quota_full(states, pending, policy)

    def test_origin_quota_is_enforced_under_both_ledger_locks(self):
        engine = self.engine()
        first = self.queued(engine, 1, ('ops/one',))
        second = self.queued(engine, 2, ('ops/two',))
        # The fixture roots originate on the macOS node, their children on the coordinator.
        # Configure the origin here to verify inherited rather than caller quota.
        engine.registry.agents = {MAC_ORIGIN: {'max_concurrent': 1}}
        engine._install_claim_authority()
        self.assertIsNotNone(engine.claim(first.lane, task_id=first.task_id))
        self.assertIsNone(engine.claim(second.lane, task_id=second.task_id))
        owner = self.make_root(engine, source_agent='claude', source_host=COORDINATOR,
            target_agent='codex', target_host=CODEX_MAC, inherited_authorize_request_id='owner-quota')
        self.target_preflight(engine, owner)
        engine.finalize_preauthorized(owner.task_id)
        self.assertEqual(engine.claim(first.lane).task_id, owner.task_id)
        store = self.sql_store(engine)
        store.agent_registry = engine.registry
        for event in ('task_claimed', 'task_reclaimed'):
            payload = self.payload(second)
            if event == 'task_reclaimed':
                payload['previous_lease_id'] = hash_object('expired')
            with self.assertRaisesRegex(ValueError, 'remote agent quota'):
                store.append(event=event, task_id=second.task_id, payload=payload,
                    idempotency_key='quota:' + event, peer_uid=1234, role='unrestricted')
            with self.assertRaisesRegex(ConflictError, 'remote agent quota'):
                with engine.ledger.transaction(True) as txn:
                    txn.append(event, second.task_id, payload, 'quota:' + event)

    def test_real_waiting_and_cancel_transitions_retain_quota_until_release(self):
        engine = self.engine()
        active = self.queued(engine, 1, ('ops/one',))
        pending = self.queued(engine, 2, ('ops/two',))
        claimed = engine.claim(active.lane, task_id=active.task_id)
        policy = {MAC_ORIGIN: {'max_concurrent': 1}}
        with engine.ledger.transaction(True) as txn:
            txn.append('execution_started', active.task_id, dict(lease_id=claimed.lease['lease_id'],
                executor='live', attempt=1, plan_sha256='c'*64), 'quota-start')
            txn.append('session_started', active.task_id, dict(adapter='heavy-codex',
                session_id=active.task_id, workdir='demo', plan_sha256='c'*64,
                executor='live'), 'quota-session')
        engine._append(active.task_id, 'task_live_updated', dict(attempt=1,
            thread_id='thread-1', turn_id='turn-1', phase='waiting',
            activity='question', deliveries={}), 'quota-live')
        with engine.ledger.transaction(True) as txn:
            txn.append('question_raised', active.task_id, dict(question_id='q-' + 'c'*16,
                text='Continue?', kind='clarification', asked_by='codex'), 'quota-question')
        waiting = engine.task(active.task_id)
        self.assertEqual(waiting.status, 'waiting')
        self.assertIsNotNone(waiting.lease)
        self.assertTrue(remote_quota_full(engine.snapshot(), pending, policy))
        cancelling = engine.cancel(active.task_id, 'stop')
        self.assertEqual(cancelling.status, 'cancelling')
        self.assertIsNone(cancelling.lease)  # The macOS executor can still be running after the lease is fenced.
        self.assertTrue(remote_quota_full(engine.snapshot(), pending, policy))

    def queued(self, engine, index, scope=('ops/shared',), **origin):
        route = {'source_host': CODEX_MAC, 'target_host': COORDINATOR, **origin}
        root = self.make_root(engine, inherited_authorize_request_id=f'root-{index}',
                              prompt=f'Review independent family {index}.', **route)
        child = self.child(engine, root, index=index, mode='implement', scope=scope,
                           target_host=CODEX_MAC)
        self.target_preflight(engine, child)
        return engine.finalize_preauthorized(child.task_id)

    @staticmethod
    def payload(task, generation=1):
        return dict(lease_id=hash_object([task.task_id, generation]),
                    lease_owner='fixture-runner', expires_at='2099-01-01T00:00:00Z',
                    attempt=1, lane=task.lane,
                    gate=dict(ok=True, detail='fixture', facts={}))

    def sql_store(self, engine, suffix='one'):
        module = inherited.load_controld()
        store = module.ControlStore(self.root / f'{suffix}.sqlite3')
        self.addCleanup(store.close)
        for record in engine.ledger.read_verified():
            store.append(event=record['event'], task_id=record['task_id'],
                         payload=record['payload'], idempotency_key=record['idempotency_key'],
                         peer_uid=1234, role='unrestricted')
        store.agent_registry = engine.registry
        return store

    def cross_principal_tasks(self, engine):
        partner = self.queued(engine, 1)
        owner = self.queued(engine, 2, source_agent='claude', source_host=COORDINATOR,
                            target_agent='codex', target_host=CODEX_MAC)
        # Use a fixture endpoint as the registered partner's origin.
        engine.registry.agents = {MAC_ORIGIN: {'max_concurrent': 3}}
        engine._install_claim_authority()
        return partner, owner

    def test_remote_claims_share_capacity_by_authoritative_root_origin(self):
        from fleet_marshal.remote_capability import expected_remote_request
        from .test_endpoints import mint_request
        engine = self.engine()
        partner, owner = self.cross_principal_tasks(engine)
        store = self.sql_store(engine)
        # Both children submit as domestic principals; only their root differs.
        for task, capacity_class in ((partner, 'partner'), (owner, None)):
            request = mint_request(expected_remote_request(task, engine.registry, 'preflight'))
            claims = store._authoritative_claims(request, task, engine.registry)
            self.assertEqual(claims.get('capacity_class'), capacity_class)
            with self.assertRaisesRegex(AiLinkError, 'malformed remote capability request'):
                store._authoritative_claims({**request, 'capacity_class': 'owner'},
                                            task, engine.registry)

    def test_missing_owner_root_does_not_break_remote_mint_claims(self):
        from fleet_marshal.remote_capability import expected_remote_request
        from .test_endpoints import mint_request
        engine = self.engine()
        partner, owner = self.cross_principal_tasks(engine)
        store = self.sql_store(engine)
        states = store._projection_unlocked()
        del states[owner.packet['delegation_authority']['root_task_id']]
        request = mint_request(expected_remote_request(owner, engine.registry, 'preflight'))
        with mock.patch.object(store, '_projection_unlocked', return_value=states):
            claims = store._authoritative_claims(request, owner, engine.registry)
        self.assertNotIn('capacity_class', claims)

    def test_missing_owner_roots_preserve_scope_arbitration(self):
        engine = self.engine()
        partner, owner = self.cross_principal_tasks(engine)
        partner.status = owner.status = 'running'
        states = engine.snapshot()
        states[partner.task_id], states[owner.task_id] = partner, owner
        del states[owner.packet['delegation_authority']['root_task_id']]
        policies = engine.registry.agents
        # Either scan direction must still exclude a known partner's writes.
        self.assertEqual(overlapping_implementations(states.values(), owner, policies), [partner])
        self.assertEqual(overlapping_implementations(states.values(), partner, policies), [owner])
        # Two unknown roots are not inferred to be partner tasks.
        del states[partner.packet['delegation_authority']['root_task_id']]
        self.assertEqual(overlapping_implementations(states.values(), owner, policies), [])
        # The original same-family owner exclusion does not need the root row.
        partner.packet['delegation_authority']['root_task_id'] = owner.packet['delegation_authority']['root_task_id']
        self.assertEqual(overlapping_implementations(states.values(), owner, policies), [partner])

    def test_scheduler_preserves_owner_scope_and_checks_distinct_configured_origins(self):
        def task(name, *, repo='demo', identity='github.com/example/demo', root=None,
                 source=COORDINATOR_ORIGIN, mode='implement', status='running', scope=('ops/shared',)):
            return SimpleNamespace(task_id=name, repo=repo, mode=mode, status=status,
                packet=dict(repo_identity=identity, scope=list(scope),
                            source_agent=source.split('@')[0], source_host=source.split('@')[1],
                            delegation_authority=dict(root_task_id=root or name)))
        active = task('active')
        policies = {PARTNER_ORIGIN: {}}
        for candidate, blocked in [
            (task('owner-root'), False),
            (task('unconfigured-origin', source=MAC_ORIGIN), False),
            (task('partner-root', source=PARTNER_ORIGIN), True),
            (task('clone-alias', source=PARTNER_ORIGIN, repo='partner-clone'), True),
            (task('other-remote', source=PARTNER_ORIGIN, identity='github.com/other/demo'), False),
            (task('read-only', source=PARTNER_ORIGIN, mode='review'), False),
            (task('disjoint', source=PARTNER_ORIGIN, scope=('ops/separate',)), False),
            (task('whole-repository', source=PARTNER_ORIGIN, scope=()), True),
        ]:
            with self.subTest(candidate=candidate.task_id):
                states = [active, candidate]
                self.assertEqual(bool(overlapping_implementations(states, candidate, policies)), blocked)
                self.assertEqual(bool(overlapping_implementations(states, active, policies)), blocked)
        candidate = task('candidate', source=PARTNER_ORIGIN)
        for status in ('claimed', 'running', 'waiting', 'needs_finalize', 'cancelling',
                       'completed', 'failed', 'cancelled'):
            active.status = status
            self.assertEqual(bool(overlapping_implementations([active, candidate], candidate, policies)),
                             status in ('claimed', 'running', 'waiting', 'needs_finalize', 'cancelling'))
        active = task('active', source=PARTNER_ORIGIN)
        self.assertEqual(overlapping_implementations([active, candidate], candidate, policies), [])
        candidate = task('sibling', root='active')
        active = task('active')
        self.assertEqual(overlapping_implementations([active, candidate], candidate), [active])
        active.status = 'cancelling'
        self.assertEqual(overlapping_implementations([active, candidate], candidate), [])

    def test_two_owner_roots_with_overlapping_scope_both_run(self):
        engine = self.engine()
        tasks = []
        for index in (1, 2):
            task = self.make_root(engine, mode='implement', source_agent='claude',
                source_host=COORDINATOR, target_agent='codex', target_host=CODEX_MAC,
                inherited_authorize_request_id=f'owner-root-{index}')
            self.target_preflight(engine, task)
            tasks.append(engine.finalize_preauthorized(task.task_id))
        store = self.sql_store(engine)
        for task in tasks:
            self.assertIsNotNone(engine.claim(task.lane, task_id=task.task_id))
            store.append(event='task_claimed', task_id=task.task_id, payload=self.payload(task),
                         idempotency_key='owner-claim', peer_uid=1234, role='unrestricted')
        self.assertTrue(all(engine.task(task.task_id).status == 'claimed' for task in tasks))
        self.assertTrue(all(store.agent_state(task.task_id).status == 'claimed' for task in tasks))

    def test_cancelling_partner_keeps_scope_until_endpoint_stops(self):
        engine = self.engine()
        active, pending = self.cross_principal_tasks(engine)
        claimed = engine.claim(active.lane, task_id=active.task_id)
        with engine.ledger.transaction(True) as txn:
            txn.append('execution_started', active.task_id, dict(lease_id=claimed.lease['lease_id'],
                executor='live', attempt=1, plan_sha256='c'*64), 'scope-start')
            txn.append('session_started', active.task_id, dict(adapter='heavy-codex',
                session_id=active.task_id, workdir='demo', plan_sha256='c'*64,
                executor='live'), 'scope-session')
        self.assertEqual(engine.cancel(active.task_id, 'stop').status, 'cancelling')
        self.assertIsNone(engine.claim(pending.lane, task_id=pending.task_id))
        store = self.sql_store(engine)
        with self.assertRaisesRegex(ValueError, 'write scope overlaps'):
            store.append(event='task_claimed', task_id=pending.task_id, payload=self.payload(pending),
                         idempotency_key='cancel-race', peer_uid=1234, role='unrestricted')

    def test_missing_or_empty_identity_is_rejected_before_projection(self):
        task = self.queued(self.engine(), 1)
        for identity in (None, ''):
            with self.subTest(identity=identity), self.assertRaises(AiLinkError):
                validate_packet({**task.packet, 'repo_identity': identity})
        packet = dict(task.packet)
        del packet['repo_identity']
        with self.assertRaises(AiLinkError):
            validate_packet(packet)

    def test_broker_scope_race_maps_to_retryable_conflict(self):
        with mock.patch('fleet_marshal.broker.socket.socket') as factory:
            connection = factory.return_value.__enter__.return_value
            connection.recv.return_value = b'{"ok":false,"error":"ValueError: write scope overlaps active implementation(s)"}\n'
            with self.assertRaisesRegex(ConflictError, 'write scope overlaps'):
                BrokerBackend('/unused')._call({'op': 'append'})

    def test_owner_vs_partner_overlap_waits_but_disjoint_scope_runs(self):
        engine = self.engine()
        first, second = self.cross_principal_tasks(engine)
        disjoint = self.queued(engine, 3, ('ops/other',))
        self.assertIsNotNone(engine.claim(first.lane, task_id=first.task_id))
        self.assertIsNone(engine.claim(second.lane, task_id=second.task_id))
        self.assertEqual(engine.task(second.task_id).scope_blocks[-1]['conflicting_task_ids'], [first.task_id])
        self.assertEqual(engine.snapshot()[second.task_id].scope_blocks[-1]['conflicting_task_ids'], [first.task_id])
        # Computed diagnostics must not introduce events old readers reject.
        self.assertFalse(any(record['event'] == 'task_scope_blocked'
                             for record in engine.ledger.read_verified()))
        store = self.sql_store(engine)
        status = store.agent_family_read('family_status', {'task_id': second.task_id},
                                             {'task_id': second.packet['parent_task_id']})
        self.assertEqual(status['task']['scope_blocks'][-1]['conflicting_task_ids'], [])
        self.assertEqual(status['task']['scope_blocks'][-1]['external_conflicts'], 1)
        self.assertNotIn(first.task_id, str(status))
        self.assertEqual(store.agent_state(second.task_id).scope_blocks, [])
        self.assertIsNotNone(engine.claim(disjoint.lane, task_id=disjoint.task_id))

    def test_local_and_sql_atomic_append_reject_bypassed_scheduler_claim(self):
        engine = self.engine()
        first, second = self.cross_principal_tasks(engine)
        engine.claim(first.lane, task_id=first.task_id)
        store = self.sql_store(engine)
        before = len(store.records())
        with self.assertRaisesRegex((ValueError, ConflictError), 'write scope overlaps'):
            store.append(event='task_claimed', task_id=second.task_id, payload=self.payload(second),
                         idempotency_key='claim:stale', peer_uid=1234, role='unrestricted')
        self.assertEqual(len(store.records()), before)
        before = len(engine.ledger.read_verified())
        with self.assertRaisesRegex(ConflictError, 'write scope overlaps'):
            with engine.ledger.transaction(True) as txn:
                txn.append('task_claimed', second.task_id, self.payload(second), 'claim:stale')
        self.assertEqual(len(engine.ledger.read_verified()), before)
        with mock.patch.object(engine, '_overlapping_implementations', return_value=[]):
            self.assertIsNone(engine.claim(second.lane, task_id=second.task_id))
        self.assertEqual(len(engine.ledger.read_verified()), before)

    def test_family_status_keeps_own_ids_in_mixed_conflicts(self):
        engine = self.engine()
        first = self.queued(engine, 1, ('ops/a',))
        foreign = self.queued(engine, 2, ('ops/b',), source_agent='claude',
                              source_host=COORDINATOR, target_agent='codex', target_host=CODEX_MAC)
        engine.registry.agents = {MAC_ORIGIN: {'max_concurrent': 3}}
        engine._install_claim_authority()
        root = engine.task(first.packet['parent_task_id'])
        candidate = self.child(engine, root, index=3, mode='implement', scope=('ops',),
                               target_host=CODEX_MAC)
        self.target_preflight(engine, candidate)
        engine.finalize_preauthorized(candidate.task_id)
        engine.claim(first.lane, task_id=first.task_id)
        engine.claim(foreign.lane, task_id=foreign.task_id)
        store = self.sql_store(engine)
        reply = store.agent_family_read('family_status', {'task_id': candidate.task_id}, {'task_id': root.task_id})
        block = reply['task']['scope_blocks'][-1]
        self.assertEqual(block['conflicting_task_ids'], [first.task_id])
        self.assertEqual(block['external_conflicts'], 1)
        self.assertNotIn(foreign.task_id, str(reply))

    def test_cross_family_reclaim_cannot_enter_an_occupied_scope(self):
        engine = self.engine()
        first, second = self.cross_principal_tasks(engine)
        claimed = engine.claim(first.lane, task_id=first.task_id)
        old_lease = claimed.lease['lease_id']
        with engine.ledger.transaction(True) as txn:
            txn.append('lease_expired', first.task_id,
                       dict(lease_id=old_lease, observed_at='2099-01-01T00:00:00Z',
                            reason='fixture expiration', attempt=1), 'expire:fixture')
        engine.claim(second.lane, task_id=second.task_id)
        payload = {**self.payload(first, 2), 'previous_lease_id': old_lease}
        store = self.sql_store(engine)
        with self.assertRaisesRegex((ValueError, ConflictError), 'write scope overlaps'):
            store.append(event='task_reclaimed', task_id=first.task_id, payload=payload,
                         idempotency_key='reclaim:stale', peer_uid=1234, role='unrestricted')
        with self.assertRaisesRegex(ConflictError, 'write scope overlaps'):
            with engine.ledger.transaction(True) as txn:
                txn.append('task_reclaimed', first.task_id, payload, 'reclaim:stale')

    def test_sql_two_stale_runners_cannot_both_commit_overlapping_claims(self):
        engine = self.engine()
        tasks = self.cross_principal_tasks(engine)
        first = self.sql_store(engine)
        second = inherited.load_controld().ControlStore(first.path)
        self.addCleanup(second.close)
        second.agent_registry = engine.registry
        ready = threading.Barrier(2)
        def claim(store, task):
            ready.wait(timeout=5)
            try:
                store.append(event='task_claimed', task_id=task.task_id, payload=self.payload(task),
                             idempotency_key='claim:race', peer_uid=1234, role='unrestricted')
                return 'claimed'
            except (ValueError, ConflictError) as error:
                return str(error)
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(claim, store, task) for store, task in zip((first, second), tasks)]
            outcomes = [job.result(timeout=10) for job in jobs]
        self.assertEqual(outcomes.count('claimed'), 1, outcomes)
        self.assertTrue(any('write scope overlaps' in outcome for outcome in outcomes), outcomes)
