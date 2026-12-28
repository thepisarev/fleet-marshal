"""Roles: who may write which event, and where that decision is made.

The claim under test is narrow and load-bearing: an agent cannot grant itself
general approval. Claude has one separately named, engine-verified delegation
policy; everything else stays owner-only and every event remains mapped.
"""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from fleet_marshal import roles
from fleet_marshal.broker import LocalLedgerBackend
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.events import EVENT_SPECS
from fleet_marshal.ledger import Ledger, Store

from .harness import PACKAGE_ROOT, TempCase


INSTALL = PACKAGE_ROOT / "install"
SHIPPED_ROLES = INSTALL / "ai-link-roles.json"
EXAMPLE_AGENT_ACCOUNT = "example-agent"


class AllowlistTests(unittest.TestCase):
    def test_dot_policy_and_history_use_distinct_roles(self):
        self.assertEqual(roles.EVENT_ROLES["dot_policy_queued"], {roles.FAMILY_AUTHORITY})
        self.assertEqual(roles.EVENT_ROLES["dot_lookup_requested"], {"owner", roles.FAMILY_AUTHORITY})
        for event in ("dot_sent", "dot_lookup_finished"):
            self.assertEqual(roles.EVENT_ROLES[event], {"runner"})

    def test_cleanup_request_is_owner_or_runner_only(self):
        self.assertEqual(roles.EVENT_ROLES['terminal_cleanup_requested'],
                         frozenset({'owner', 'runner'}))
        for role in ('agent', roles.FAMILY_AUTHORITY, 'observer'):
            with self.assertRaises(ForbiddenError):
                roles.authorize(role, 'terminal_cleanup_requested')
        for event in ('terminal_cleanup_completed', 'terminal_cleanup_deferred', 'terminal_cleanup_salvaged'):
            with self.assertRaises(ForbiddenError):
                roles.authorize('owner', event)

    def test_segment_events_are_reserved_for_center_retention(self):
        from fleet_marshal.compaction import SEGMENT_EVENTS

        self.assertNotIn(roles.RETENTION_ROLE, roles.ROLES)
        for event in SEGMENT_EVENTS:
            roles.authorize(roles.RETENTION_ROLE, event)
            self.assertEqual(roles.EVENT_ROLES[event], {roles.RETENTION_ROLE})

    def test_every_event_has_a_role_rule(self):
        """A new event must not inherit the widest rule by omission."""
        missing = sorted(set(EVENT_SPECS) - set(roles.EVENT_ROLES))
        self.assertEqual(missing, [], "events with no role rule")
        unknown = sorted(set(roles.EVENT_ROLES) - set(EVENT_SPECS))
        self.assertEqual(unknown, [], "role rules for events that do not exist")

    def test_an_agent_may_propose_but_raw_control_cannot_authorize_or_link(self):
        for event in (
            "task_prepared",
            "approval_requested",
        ):
            roles.authorize("agent", event)
        for event in (
            "task_delegated_authorized",
            "task_inherited_authorized",
            "task_child_linked",
            "task_approved",
            "task_queued",
            "answer_provided",
            "task_cancelled",
        ):
            with self.assertRaises(ForbiddenError, msg=event):
                roles.authorize("agent", event)

    def test_a_runner_may_execute_and_may_never_approve(self):
        for event in (
            "task_claimed",
            "execution_started",
            "remote_terminal_transfer_pending",
            "run_result_recorded",
            "task_completed",
            "task_requeued",
        ):
            roles.authorize("runner", event)
        for event in ("task_approved", "answer_provided", "task_cancelled"):
            with self.assertRaises(ForbiddenError, msg=event):
                roles.authorize("runner", event)

    def test_an_owner_may_authorise_and_may_not_forge_execution(self):
        """Separation cuts both ways, so a stolen owner key cannot fake a result."""
        roles.authorize("owner", "task_approved")
        for event in (
            "task_claimed",
            "prompt_accepted",
            "provider_start_deferred",
            "run_result_recorded",
            "task_completed",
        ):
            with self.assertRaises(ForbiddenError, msg=event):
                roles.authorize("owner", event)

    def test_an_observer_writes_nothing(self):
        for event in sorted(EVENT_SPECS):
            with self.assertRaises(ForbiddenError, msg=event):
                roles.authorize("observer", event)

    def test_an_unknown_role_or_event_is_refused_not_allowed(self):
        with self.assertRaises(ForbiddenError):
            roles.authorize("root", "task_prepared")
        with self.assertRaises(ForbiddenError):
            roles.authorize("owner", "task_teleported")

    def test_approval_is_reachable_by_exactly_one_role(self):
        self.assertEqual(roles.EVENT_ROLES["task_approved"], frozenset({"owner"}))


class RoleMapTests(TempCase):
    def write_map(self, value, mode: int = 0o640) -> Path:
        target = self.root / "roles.json"
        target.write_text(json.dumps(value), encoding="utf-8")
        target.chmod(mode)
        return target

    def resolver(self, name: str) -> int:
        return {"ai-link-owner": 900, "ai-link-runner": 901, EXAMPLE_AGENT_ACCOUNT: 1000}[name]

    def test_a_named_account_resolves_to_its_role(self):
        parsed = roles.parse_role_map(
            {
                "schema_version": 1,
                "roles": {
                    "owner": ["ai-link-owner"],
                    "runner": ["ai-link-runner"],
                    "agent": [EXAMPLE_AGENT_ACCOUNT],
                },
            },
            source="test",
            resolver=self.resolver,
        )
        self.assertEqual(parsed.role_for(900), "owner")
        self.assertEqual(parsed.role_for(901), "runner")
        self.assertEqual(parsed.role_for(1000), "agent")
        self.assertTrue(parsed.enforcing)

    def test_an_unlisted_caller_gets_nothing(self):
        parsed = roles.parse_role_map(
            {"schema_version": 1, "roles": {"owner": [900]}}, source="test"
        )
        with self.assertRaises(ForbiddenError) as raised:
            parsed.role_for(4242)
        self.assertIn("no ai-link role", str(raised.exception))

    def test_one_account_cannot_hold_two_roles(self):
        with self.assertRaises(AiLinkError) as raised:
            roles.parse_role_map(
                {"schema_version": 1, "roles": {"owner": [900], "runner": [900]}},
                source="test",
            )
        self.assertIn("decorative", str(raised.exception))

    def test_a_map_with_no_owner_is_a_configuration_error(self):
        with self.assertRaises(AiLinkError) as raised:
            roles.parse_role_map(
                {"schema_version": 1, "roles": {"runner": [901]}}, source="test"
            )
        self.assertIn("names no owner", str(raised.exception))

    def test_observer_is_not_assignable(self):
        with self.assertRaises(AiLinkError):
            roles.parse_role_map(
                {"schema_version": 1, "roles": {"owner": [900], "observer": [902]}},
                source="test",
            )

    def test_a_missing_account_is_fatal_rather_than_skipped(self):
        def absent(name: str) -> int:
            raise AiLinkError(f"the role map names the account {name!r}, which does not exist")

        with self.assertRaises(AiLinkError):
            roles.parse_role_map(
                {"schema_version": 1, "roles": {"owner": ["nobody-here"]}},
                source="test",
                resolver=absent,
            )

    def test_a_role_map_not_owned_by_root_is_refused(self):
        if os.geteuid() == 0:  # pragma: no cover - not how tests run here
            self.skipTest("running as root, so ownership cannot be distinguished")
        target = self.write_map({"schema_version": 1, "roles": {"owner": [900]}})
        with self.assertRaises(AiLinkError) as raised:
            roles.load_role_map(target)
        self.assertIn("owned by root", str(raised.exception))

    def test_a_group_writable_role_map_is_refused(self):
        target = self.write_map({"schema_version": 1, "roles": {"owner": [900]}}, mode=0o660)
        with self.assertRaises(AiLinkError):
            roles.load_role_map(target)

    def test_the_permissive_map_says_it_is_not_enforcing(self):
        permissive = roles.permissive_role_map()
        self.assertFalse(permissive.enforcing)
        self.assertEqual(permissive.role_for(12345), roles.UNRESTRICTED)

    def test_the_shipped_role_map_exposes_no_raw_agent_authority(self):
        value = json.loads(SHIPPED_ROLES.read_text(encoding="utf-8"))
        self.assertEqual(value["roles"], {
            "owner": ["ai-link-owner"],
            "runner": ["ai-link-runner"],
            "boundary": ["root"],
        })


class LocalBackendRoleTests(TempCase):
    """The local backend applies the same table, and is honest that it is a lint."""

    def test_a_runner_backend_cannot_approve_locally_either(self):
        engine = self.engine()
        state = self.submit(engine).task
        backend = LocalLedgerBackend(Ledger(Store(self.state_dir)), role="runner")
        with self.assertRaises(ForbiddenError):
            backend.append(
                event="task_approved",
                task_id=state.task_id,
                payload={
                    "packet_sha256": state.packet_sha256,
                    "approved_by": "owner",
                    "channel": "cli",
                    "approval_id": "0" * 64,
                },
                idempotency_key="approve:forged",
            )

    def test_the_undeclared_local_role_is_unrestricted_and_named_so(self):
        """The single-process build has no separation; it must not pretend to."""
        backend = LocalLedgerBackend(Ledger(Store(self.state_dir)))
        self.assertEqual(backend.role, roles.UNRESTRICTED)
        for event in sorted(EVENT_SPECS):
            roles.authorize(roles.UNRESTRICTED, event)
        self.assertNotIn(roles.UNRESTRICTED, roles.ROLES)

    def test_unrestricted_cannot_be_assigned_by_a_role_map(self):
        with self.assertRaises(AiLinkError):
            roles.parse_role_map(
                {"schema_version": 1, "roles": {"owner": [900], "unrestricted": [901]}},
                source="test",
            )


class UnitAndInstallerTests(unittest.TestCase):
    def test_the_unit_passes_the_role_map(self):
        unit = (INSTALL / "ai-link-control.service").read_text(encoding="utf-8")
        self.assertIn("--roles /etc/ai-link/roles.json", unit)

    def test_the_installer_creates_separate_runner_and_owner_accounts(self):
        body = (INSTALL / "install-ai-link-control").read_text(encoding="utf-8")
        self.assertIn("runner_user=ai-link-runner", body)
        self.assertIn("owner_user=ai-link-owner", body)
        self.assertIn("roles.json", body)

    def test_the_manifest_lists_the_role_map_as_root_owned(self):
        rows = [
            line.split("\t")
            for line in (INSTALL / "ai-link-control.manifest.tsv")
            .read_text(encoding="utf-8")
            .splitlines()
            if line and not line.startswith("#")
        ]
        entry = next(row for row in rows if row[1] == "/etc/ai-link/roles.json")
        self.assertEqual(entry[2], "root")
        self.assertEqual(entry[4], "0640")


if __name__ == "__main__":
    unittest.main()
