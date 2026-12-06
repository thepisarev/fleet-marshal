"""Owner ingress: an approval that had to travel, and still means something.

The claim under test: reaching the ingress is not the same as being the owner.
A caller who can run the program — because they hold the SSH key, or because
they are already on the machine — still cannot approve anything without the
owner key, cannot move an approval to a different task, cannot use one twice,
and cannot use one from yesterday.
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import unittest
from pathlib import Path

from fleet_marshal import ingress
from fleet_marshal.errors import ForbiddenError
from fleet_marshal.util import canonical_json

from .harness import PACKAGE_ROOT, TempCase


INGRESS = PACKAGE_ROOT / "bin" / "ai-link-owner-ingress"
CLI = PACKAGE_ROOT / "ai-link"


class IntentTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.key = ingress.generate_key()

    def signed(self, **overrides) -> bytes:
        values = {
            "intent": "approve",
            "task_id": "task-ae000000-0000-4000-8000-00000000d140",
            "packet_sha256": "a" * 64,
        }
        values.update(overrides)
        return ingress.sign(ingress.build_intent(**values), self.key)

    def test_a_signed_intent_round_trips(self):
        intent = ingress.verify(self.signed(), self.key)
        self.assertEqual(intent.intent, "approve")
        self.assertEqual(intent.packet_sha256, "a" * 64)

    def test_a_different_key_cannot_produce_an_approval(self):
        document = ingress.sign(
            ingress.build_intent(
                "approve",
                "task-ae000000-0000-4000-8000-00000000d140",
                packet_sha256="a" * 64,
            ),
            ingress.generate_key(),
        )
        with self.assertRaises(ForbiddenError):
            ingress.verify(document, self.key)

    def test_the_task_id_cannot_be_moved_after_signing(self):
        value = json.loads(self.signed())
        value["task_id"] = "task-11111111-2222-4333-8444-555555555555"
        with self.assertRaises(ForbiddenError):
            ingress.verify(canonical_json(value), self.key)

    def test_the_packet_hash_cannot_be_moved_after_signing(self):
        """An approval names what the owner read, not just which task."""
        value = json.loads(self.signed())
        value["packet_sha256"] = "b" * 64
        with self.assertRaises(ForbiddenError):
            ingress.verify(canonical_json(value), self.key)

    def test_an_intent_expires(self):
        old = ingress.build_intent(
            "cancel",
            "task-ae000000-0000-4000-8000-00000000d140",
            issued_at="2026-08-12T09:00:00Z",
        )
        document = ingress.sign(old, self.key)
        future = dt.datetime(2026, 8, 12, 10, 0, 0, tzinfo=dt.timezone.utc)
        with self.assertRaises(ingress.IntentError) as raised:
            ingress.verify(document, self.key, now=future)
        self.assertIn("standing credential", str(raised.exception))

    def test_an_intent_from_the_future_is_refused(self):
        document = self.signed(
            intent="cancel", packet_sha256=None, issued_at="2036-01-01T00:00:00Z"
        )
        with self.assertRaises(ingress.IntentError) as raised:
            ingress.verify(document, self.key)
        self.assertIn("clocks", str(raised.exception))

    def test_only_an_approval_carries_a_packet_hash(self):
        with self.assertRaises(ingress.IntentError):
            ingress.build_intent(
                "cancel",
                "task-ae000000-0000-4000-8000-00000000d140",
                packet_sha256="a" * 64,
            )

    def test_an_approval_without_a_packet_hash_is_not_an_approval(self):
        with self.assertRaises(Exception):
            ingress.build_intent("approve", "task-ae000000-0000-4000-8000-00000000d140")

    def test_an_unknown_field_is_refused_rather_than_ignored(self):
        value = json.loads(self.signed())
        value["also"] = "ignore me"
        with self.assertRaises(ingress.IntentError):
            ingress.verify(canonical_json(value), self.key)

    def test_an_oversized_or_empty_document_is_refused(self):
        with self.assertRaises(ingress.IntentError):
            ingress.verify(b"", self.key)
        with self.assertRaises(ingress.IntentError):
            ingress.verify(b"x" * (ingress.MAX_INTENT_BYTES + 1), self.key)


class NonceLogTests(TempCase):
    def test_a_nonce_cannot_be_used_twice(self):
        log = ingress.NonceLog(self.root / "nonces")
        log.remember("a" * 32)
        with self.assertRaises(ForbiddenError) as raised:
            log.remember("a" * 32)
        self.assertIn("already used", str(raised.exception))

    def test_entries_older_than_the_window_are_forgotten(self):
        path = self.root / "nonces"
        path.write_text("deadbeef 2020-01-01T00:00:00Z\n", encoding="utf-8")
        log = ingress.NonceLog(path)
        log.remember("deadbeef")  # the old record has expired, so this is fine
        self.assertIn("deadbeef", path.read_text(encoding="utf-8"))
        self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 1)

    def test_a_corrupt_line_does_not_stop_the_owner_approving(self):
        path = self.root / "nonces"
        path.write_text("garbage\n\nalso garbage here\n", encoding="utf-8")
        ingress.NonceLog(path).remember("f" * 32)


class KeyFileTests(TempCase):
    def test_a_group_readable_key_is_refused(self):
        target = self.root / "key"
        target.write_bytes(b"k" * 64)
        target.chmod(0o440)
        with self.assertRaises(ingress.IntentError) as raised:
            ingress.load_key(target)
        self.assertIn("authenticates nobody", str(raised.exception))

    def test_a_short_key_is_refused(self):
        target = self.root / "key"
        target.write_bytes(b"short")
        target.chmod(0o400)
        with self.assertRaises(ingress.IntentError):
            ingress.load_key(target)

    def test_a_generated_key_is_owner_only_and_never_overwritten(self):
        target = ingress.write_key(self.root / "keys" / "ingress.key")
        self.assertEqual(target.stat().st_mode & 0o777, 0o400)
        self.assertGreaterEqual(len(ingress.load_key(target)), ingress.MIN_KEY_BYTES)
        with self.assertRaises(FileExistsError):
            ingress.write_key(target)

    def test_a_missing_key_says_how_to_make_one(self):
        with self.assertRaises(ingress.IntentError) as raised:
            ingress.load_key(self.root / "absent")
        self.assertIn("--generate-key", str(raised.exception))


class IngressBinaryTests(TempCase):
    """The real program, over its real stdin, against a real ledger."""

    def setUp(self) -> None:
        super().setUp()
        self.key_path = self.root / "ingress.key"
        ingress.write_key(self.key_path)
        self.key = ingress.load_key(self.key_path)
        self.nonces = self.root / "nonces"

    def deliver(self, document: bytes):
        return subprocess.run(
            [
                sys.executable,
                str(INGRESS),
                "--key",
                str(self.key_path),
                "--nonces",
                str(self.nonces),
            ],
            input=document,
            capture_output=True,
            env=self.cli_env(),
            check=False,
        )

    def awaiting(self):
        engine = self.engine()
        outcome = self.submit(engine)
        engine.request_approval(outcome.task.task_id)
        return engine.task(outcome.task.task_id)

    def test_a_signed_approval_moves_the_task_into_its_lane(self):
        state = self.awaiting()
        document = ingress.sign(
            ingress.build_intent(
                "approve", state.task_id, packet_sha256=state.packet_sha256
            ),
            self.key,
        )
        result = self.deliver(document)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout)["applied"], "approve")
        self.assertEqual(self.engine().task(state.task_id).status, "queued")

    def test_an_unsigned_document_approves_nothing(self):
        state = self.awaiting()
        forged = canonical_json(
            {
                "schema_version": 1,
                "intent": "approve",
                "task_id": state.task_id,
                "packet_sha256": state.packet_sha256,
                "text": None,
                "issued_at": "2026-08-12T09:00:00Z",
                "nonce": "0" * 32,
                "mac": "0" * 64,
            }
        )
        result = self.deliver(forged)
        self.assertEqual(result.returncode, 77)
        self.assertIn("not signed by the owner", result.stderr.decode())
        self.assertEqual(self.engine().task(state.task_id).status, "awaiting_approval")

    def test_the_same_approval_cannot_be_replayed(self):
        state = self.awaiting()
        document = ingress.sign(
            ingress.build_intent(
                "approve", state.task_id, packet_sha256=state.packet_sha256
            ),
            self.key,
        )
        self.assertEqual(self.deliver(document).returncode, 0)
        again = self.deliver(document)
        self.assertEqual(again.returncode, 77)
        self.assertIn("already used", again.stderr.decode())

    def test_an_approval_for_the_wrong_packet_is_refused_by_the_engine_too(self):
        """Two independent refusals: the MAC, and then the packet binding."""
        state = self.awaiting()
        document = ingress.sign(
            ingress.build_intent("approve", state.task_id, packet_sha256="c" * 64),
            self.key,
        )
        result = self.deliver(document)
        self.assertEqual(result.returncode, 65)
        self.assertIn("does not match", result.stderr.decode())
        self.assertEqual(self.engine().task(state.task_id).status, "awaiting_approval")

    def test_a_cancel_intent_cancels_and_says_so(self):
        state = self.awaiting()
        document = ingress.sign(
            ingress.build_intent("cancel", state.task_id, text="changed my mind"),
            self.key,
        )
        result = self.deliver(document)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(self.engine().task(state.task_id).status, "cancelled")

    def test_a_missing_key_is_unavailable_rather_than_a_silent_approval(self):
        state = self.awaiting()
        self.key_path.chmod(0o600)
        self.key_path.unlink()
        document = ingress.sign(
            ingress.build_intent(
                "approve", state.task_id, packet_sha256=state.packet_sha256
            ),
            self.key,
        )
        result = self.deliver(document)
        self.assertEqual(result.returncode, 69)
        self.assertEqual(self.engine().task(state.task_id).status, "awaiting_approval")

    def test_check_reports_readiness_without_touching_a_task(self):
        result = subprocess.run(
            [sys.executable, str(INGRESS), "--check", "--key", str(self.key_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ready", result.stdout)


class IntentCliTests(TempCase):
    """`ai-link intent` is how the owner's own machine produces one."""

    def test_it_signs_a_document_the_ingress_accepts(self):
        key_path = self.root / "owner.key"
        ingress.write_key(key_path)
        engine = self.engine()
        outcome = self.submit(engine)
        engine.request_approval(outcome.task.task_id)
        state = engine.task(outcome.task.task_id)
        result = self.run_cli(
            "intent",
            "approve",
            state.task_id,
            "--sha",
            state.packet_sha256,
            "--key",
            str(key_path),
            check=True,
        )
        intent = ingress.verify(result.stdout.encode(), ingress.load_key(key_path))
        self.assertEqual(intent.task_id, state.task_id)
        self.assertEqual(intent.packet_sha256, state.packet_sha256)

    def test_generating_a_key_twice_is_refused(self):
        key_path = self.root / "owner.key"
        self.run_cli("intent", "--generate-key", "--key", str(key_path), check=True)
        again = self.run_cli("intent", "--generate-key", "--key", str(key_path))
        self.assertNotEqual(again.returncode, 0)
        self.assertIn("deliberate act", again.stderr)

    def test_signing_never_touches_the_ledger(self):
        key_path = self.root / "owner.key"
        ingress.write_key(key_path)
        engine = self.engine()
        outcome = self.submit(engine)
        before = engine.ledger.digest()
        self.run_cli(
            "intent",
            "approve",
            outcome.task.task_id,
            "--sha",
            outcome.task.packet_sha256,
            "--key",
            str(key_path),
            check=True,
        )
        self.assertEqual(engine.ledger.digest(), before)


class IngressDeploymentTests(unittest.TestCase):
    def test_there_is_no_network_listener_in_the_design(self):
        body = INGRESS.read_text(encoding="utf-8")
        for forbidden in ("http", "socket", "bind(", "listen("):
            self.assertNotIn(forbidden, body.lower().replace("no http surface", ""))

    def test_it_does_not_read_a_command_from_the_ssh_environment(self):
        body = INGRESS.read_text(encoding="utf-8")
        # There is no verb to send: the signed document is the whole request, so
        # SSH_ORIGINAL_COMMAND has nothing to contribute and is never consulted.
        self.assertNotIn("SSH_ORIGINAL_COMMAND", body.replace("`SSH_ORIGINAL_COMMAND`", ""))

    def test_the_authorized_keys_example_restricts_everything(self):
        example = (PACKAGE_ROOT / "install" / "ai-link-owner.authorized_keys").read_text(
            encoding="utf-8"
        )
        line = next(
            line for line in example.splitlines() if line and not line.startswith("#")
        )
        for option in ("command=", "no-pty", "no-port-forwarding", "no-agent-forwarding", "restrict"):
            self.assertIn(option, line)
        self.assertIn("ai-link-owner-ingress", line)


if __name__ == "__main__":
    unittest.main()
