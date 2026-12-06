"""Diagnose stalled remote tasks without exposing their payloads."""
import threading
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.adapters import Command, CommandOutcome, LiveExecutor
from fleet_marshal.adapters.base import transport_outage
from fleet_marshal.agent_capability import claims_for_standing_submitter
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, MAC_TRANSPORT_HELPER, PROFILE
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.engine import _transport_failure_detail
from fleet_marshal.errors import ForbiddenError
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS


MAC_CODEX_PROBE = Command("probe", ("ai-link-remote", "codex", LEGACY_ENDPOINTS[MAC_CODEX], "health"))


class TransportDiagnosticsTests(unittest.TestCase):
    def test_admission_timeout_is_narrow_and_refusals_still_win(self):
        message = f"{MAC_TRANSPORT_HELPER}: remote admission authority is unavailable: timed out"
        self.assertTrue(transport_outage(69, message + "\n"))
        for code, diagnostic in (
            (65, message), (255, message), (69, "timed out"),
            (69, message + " while parsing invalid authority response"),
            (69, message + "\nremote capability refused"),
            (69, message.replace("timed out", "Permission denied")),
        ):
            with self.subTest(code=code, diagnostic=diagnostic):
                self.assertFalse(transport_outage(code, diagnostic))

    def test_refusal_wins_over_transport_noise(self):
        for code in (69, 124, 255):
            for refusal in (
                "Permission denied", "Host key verification failed",
                "remote capability refused", "worker SSH command is not allowed",
                "payload differs from authoritative state",
            ):
                with self.subTest(code=code, refusal=refusal):
                    self.assertFalse(transport_outage(
                        code, f"Connection timed out\n{refusal}\nConnection closed"
                    ))

    def test_generic_timeout_remains_retryable_after_sanitizing(self):
        detail = _transport_failure_detail("node-a", CommandOutcome(255, stderr=b"ssh: connect to host private-host port 22: Connection timed out"))
        self.assertTrue(transport_outage(255, detail))
        self.assertNotIn("private-host", detail)

    def test_stale_root_refusal_names_lifecycle_and_submitting_context(self):
        state = SimpleNamespace(packet={}, run_authorization={}, status="cancelling", task_id="task-example")
        with self.assertRaisesRegex(ForbiddenError, r"status=cancelling.*original submitting session/checkout"):
            claims_for_standing_submitter(state, session_nonce="a" * 64)

    def test_names_host_exit_and_banner_failure_without_echoing_secret(self):
        detail = _transport_failure_detail(
            "node-a", CommandOutcome(255, b"private result", b"Connection timed out during banner exchange\ncap=secret-value")
        )
        self.assertIn("host node-a, exit 255", detail)
        self.assertIn("banner exchange", detail)
        self.assertNotIn("secret-value", detail)
        self.assertNotIn("private result", detail)

    def test_unknown_stderr_is_fingerprinted_not_published(self):
        detail = _transport_failure_detail("node-a", CommandOutcome(69, b"", b"credential=private"))
        self.assertIn("unclassified", detail)
        self.assertIn("stderr_sha256=", detail)
        self.assertNotIn("private", detail)


class SharedTransportCooldownTests(unittest.TestCase):
    def setUp(self):
        LiveExecutor._transport_failures.clear()
        LiveExecutor._transport_probes.clear()
        LiveExecutor._transport_success.clear()
        self.addCleanup(LiveExecutor._transport_failures.clear)
        self.addCleanup(LiveExecutor._transport_probes.clear)
        self.addCleanup(LiveExecutor._transport_success.clear)

    def test_other_lanes_share_host_budget_but_other_hosts_keep_working(self):
        if any(lane["agent"] == "grok" and lane["host"] == CODEX_MAC for lane in PROFILE.lanes):
            command = Command("probe", ("ai-link-remote", "grok", CODEX_MAC, "health"))
            other = Command("probe", ("ai-link-remote", "grok", CODEX_LINUX, "health"))
        else:
            # Exercise two routes to the same host even with a Codex-only inventory.
            primary = INSTALLED_TRANSPORTS[LEGACY_ENDPOINTS[MAC_CODEX]]
            alternate = replace(primary, endpoint="mac-fixture-ssh")
            transports = patch.dict(INSTALLED_TRANSPORTS, {alternate.endpoint: alternate})
            transports.start()
            self.addCleanup(transports.stop)
            linux_endpoint = next(
                row["endpoint"] for row in PROFILE.transports
                if row["agent"] == "codex" and row["host"] == CODEX_LINUX and row["served"]
            )
            command = Command("probe", ("ai-link-remote", "codex", alternate.endpoint, "health"))
            other = Command("probe", ("ai-link-remote", "codex", linux_endpoint, "health"))
        with patch.object(LiveExecutor, "resolve", return_value="/bin/true"), patch.object(
            LiveExecutor, "_run_pinned", return_value=CommandOutcome(255, stderr=b"No route to host")
        ) as run, patch("fleet_marshal.adapters.base.time.monotonic", return_value=100):
            for _ in range(3):
                LiveExecutor().run(command)
            self.assertEqual(LiveExecutor().run(MAC_CODEX_PROBE).exit_code, 69)
            self.assertEqual(LiveExecutor().run(command).exit_code, 69)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(LiveExecutor.transport_cooldowns()[CODEX_MAC]["retry_after_seconds"], 30)
            LiveExecutor().run(other)
            self.assertEqual(run.call_count, 2)
        with patch.object(LiveExecutor, "resolve", return_value="/bin/true"), patch.object(
            LiveExecutor, "_run_pinned", return_value=CommandOutcome(0)
        ), patch("fleet_marshal.adapters.base.time.monotonic", return_value=131):
            self.assertEqual(LiveExecutor().run(command).exit_code, 0)
            self.assertNotIn(CODEX_MAC, LiveExecutor.transport_cooldowns())

    def test_one_probe_and_stale_failure_cannot_undo_recovery(self):
        entered, release = threading.Event(), threading.Event()
        def blocked(*args):
            entered.set()
            self.assertTrue(release.wait(5))
            return CommandOutcome(255, stderr=b"Connection closed")
        with patch.object(LiveExecutor, "resolve", return_value="/bin/true"), patch.object(
            LiveExecutor, "_run_pinned", side_effect=blocked
        ):
            worker = threading.Thread(target=LiveExecutor().run, args=(MAC_CODEX_PROBE,))
            worker.start()
            self.assertTrue(entered.wait(5))
            # A later healthy command wins over this older in-flight failure.
            with patch.object(LiveExecutor, "_run_pinned", return_value=CommandOutcome(0)):
                self.assertEqual(LiveExecutor().run(MAC_CODEX_PROBE).exit_code, 0)
            release.set()
            worker.join(5)
            self.assertNotIn(CODEX_MAC, LiveExecutor._transport_failures)
            LiveExecutor._transport_failures[CODEX_MAC] = (8, 0)
            entered.clear()
            release.clear()
            worker = threading.Thread(target=LiveExecutor().run, args=(MAC_CODEX_PROBE,))
            worker.start()
            self.assertTrue(entered.wait(5))
            try:
                self.assertTrue(LiveExecutor().run(MAC_CODEX_PROBE).transport_wait)
            finally:
                release.set()
                worker.join(5)
            self.assertFalse(LiveExecutor._transport_probes)
            self.assertLessEqual(LiveExecutor.transport_cooldowns()[CODEX_MAC]["retry_after_seconds"], 30)

    def test_authentication_refusal_does_not_cool_other_tasks(self):
        with patch.object(LiveExecutor, "resolve", return_value="/bin/true"), patch.object(
            LiveExecutor, "_run_pinned", return_value=CommandOutcome(255, stderr=b"Permission denied (publickey)")
        ):
            LiveExecutor().run(MAC_CODEX_PROBE)
        self.assertFalse(LiveExecutor._transport_failures)
