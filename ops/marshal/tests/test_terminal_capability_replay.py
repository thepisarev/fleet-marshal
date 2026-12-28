"""A parked delivery reuses launch bytes without restoring agent authority."""
import copy
import unittest
from types import SimpleNamespace

from fleet_marshal.agent_capability import mint, verify, verify_for_cancellation_replay
from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.delegation import LINUX_CODEX, MAC_CODEX
from fleet_marshal.errors import ForbiddenError


class TerminalCapabilityReplayTests(unittest.TestCase):
    def setUp(self):
        self.key = b"fixture-key-not-a-secret-32bytes!!"
        task = "task-7c7c7c7c-7c7c-4c7c-8c7c-7c7c7c7c7c7c"
        self.principal = f"codex@{CODEX_MAC}"
        self.claims = dict(
            capability_id="ac-" + "a" * 32, purpose="managed-provider",
            principal=self.principal, task_id=task, root_task_id=task,
            packet_sha256="b" * 64, repo="demo", repo_identity="github.com/example-org/demo",
            policy="domestic-inherited-v1", provider="codex", host=CODEX_MAC, attempt=1,
            session_nonce="c" * 64, issued_at="2026-10-01T00:00:00Z", expires_at=1,
        )
        self.state = SimpleNamespace(
            task_id=task, status="REMOTE_TERMINAL_TRANSFER_PENDING", cancellation=None,
            lane=MAC_CODEX, route_binding=None,
            prompt_accepted=True, session={"adapter": "heavy-codex"},
            terminal_transfer={"attempt": 1}, packet_sha256="b" * 64, repo="demo", attempt=1,
            packet={"repo_identity": "github.com/example-org/demo", "target_agent": "codex",
                    "target_host": CODEX_MAC, "delegation_authority": {
                        "policy": "domestic-inherited-v1", "root_task_id": task}},
            active_provider_identity=lambda: ("codex", CODEX_MAC),
        )
        self.token = mint(self.claims, self.key)

    def replay(self, state=None, token=None):
        return verify_for_cancellation_replay(token or self.token, self.key,
            states={self.state.task_id: state or self.state}, principal=self.principal)

    def test_expired_original_bytes_allowed_only_for_transfer(self):
        self.assertEqual(self.replay(), self.claims)
        with self.assertRaises(ForbiddenError):
            verify(self.token, self.key, states={self.state.task_id: self.state}, principal=self.principal)
        fresh = mint({**self.claims, "expires_at": 9999999999}, self.key)
        with self.assertRaisesRegex(ForbiddenError, "inactive"):
            verify(fresh, self.key, states={self.state.task_id: self.state}, principal=self.principal)

    def test_replay_refuses_other_states_and_stale_bindings(self):
        for field, value in (("status", "failed"), ("status", "running"),
                ("prompt_accepted", False), ("session", None),
                ("terminal_transfer", {"attempt": 2}), ("attempt", 2),
                ("packet_sha256", "d" * 64), ("cancellation", {"attempt": 1})):
            with self.subTest(field=field, value=value):
                state = copy.deepcopy(self.state)
                setattr(state, field, value)
                with self.assertRaises(ForbiddenError):
                    self.replay(state)
        with self.assertRaises(ForbiddenError):
            self.replay(token=mint(self.claims, b"different-fixture-key-32bytes!!!!"))

    def test_exact_cancellation_remains_supported(self):
        self.state.status = "cancelling"
        self.state.cancellation = {"attempt": 1}
        self.assertEqual(self.replay(), self.claims)

    def test_completed_cleanup_replays_bytes_without_restoring_model_authority(self):
        self.state.status = 'completed'
        self.state.session['session_id'] = self.state.task_id
        self.state.session['workdir'] = 'demo'
        self.state.terminal_cleanup = dict(state='pending', attempt=1,
            session_id=self.state.task_id, terminal_status='completed', worktree='demo')
        self.assertEqual(self.replay(), self.claims)
        fresh = mint({**self.claims, 'expires_at': 9999999999}, self.key)
        with self.assertRaisesRegex(ForbiddenError, 'inactive'):
            verify(fresh, self.key, states={self.state.task_id: self.state}, principal=self.principal)
        for field, value in (('state', 'completed'), ('attempt', 2),
                             ('session_id', 'another-task'), ('terminal_status', 'failed')):
            state = copy.deepcopy(self.state)
            state.terminal_cleanup[field] = value
            with self.subTest(field=field), self.assertRaises(ForbiddenError):
                self.replay(state)

        for field, value in (('terminal_cleanup', None), ('status', 'failed'),
                ('status', 'running'), ('attempt', 2), ('prompt_accepted', False),
                ('session', None), ('cancellation', {'attempt': 1})):
            state = copy.deepcopy(self.state)
            setattr(state, field, value)
            with self.subTest(field=field), self.assertRaises(ForbiddenError):
                self.replay(state)

    def test_failed_cancelled_cleanup_only_replays_exact_pending_binding(self):
        for status in ('failed', 'cancelled'):
            self.state.status = status
            self.state.prompt_accepted = False
            self.state.session.update(session_id=self.state.task_id, workdir='demo')
            self.state.cancellation = {'attempt': 1, 'remote_state': 'done'}
            self.state.terminal_cleanup = dict(state='pending', attempt=1,
                session_id=self.state.task_id, terminal_status=status, worktree='demo')
            self.assertEqual(self.replay(), self.claims)
            fresh = mint({**self.claims, 'expires_at': 9999999999}, self.key)
            with self.assertRaises(ForbiddenError):
                verify(fresh, self.key, states={self.state.task_id: self.state}, principal=self.principal)
            for field, value in (('attempt', 2), ('worktree', 'foreign'), ('state', 'completed'),
                                 ('terminal_status', 'completed')):
                state = copy.deepcopy(self.state)
                state.terminal_cleanup[field] = value
                with self.subTest(status=status, field=field), self.assertRaises(ForbiddenError):
                    self.replay(state)
            for cancellation in ({'attempt': 2, 'remote_state': 'done'},
                                 {'attempt': 1, 'remote_state': 'unconfirmed'}):
                state = copy.deepcopy(self.state)
                state.cancellation = cancellation
                with self.assertRaises(ForbiddenError):
                    self.replay(state)

    def test_presession_replay_requires_terminal_pending_cleanup_not_model_authority(self):
        self.state.status = 'failed'
        self.state.session = None
        self.state.prompt_accepted = False
        self.state.terminal_cleanup = dict(state='pending', attempt=1,
            session_id=self.state.task_id, worktree=self.state.repo, terminal_status='failed')
        self.assertEqual(self.replay(), self.claims)
        for field, value in (('lane', LINUX_CODEX), ('status', 'running'),
                             ('status', 'completed'), ('attempt', 0), ('terminal_cleanup', None)):
            state = copy.deepcopy(self.state)
            setattr(state, field, value)
            with self.subTest(field=field, value=value), self.assertRaises(ForbiddenError):
                self.replay(state)
        with self.assertRaises(ForbiddenError):
            verify(mint({**self.claims, 'expires_at': 9999999999}, self.key), self.key,
                   states={self.state.task_id: self.state}, principal=self.principal)
