"""Provider negotiation, failure classification, cooldown and fallback rules."""

from __future__ import annotations

import datetime as dt
import hashlib
import unittest
from pathlib import Path

from fleet_marshal.adapters.grok import PROFILES, GrokAdapter
from fleet_marshal.adapters.grok import REMOTE_HOSTS as GROK_REMOTE_HOSTS
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.errors import AiLinkError, NotEnabledError
from fleet_marshal.lanes import LANES, Lane
from fleet_marshal.providers import (
    AUTO_FALLBACK_CLASSES,
    default_provider_policy,
    may_auto_fallback,
    MAX_COOLDOWN_SECONDS,
    ProviderCooldown,
    classify_output,
    cooldown_for,
    cooldown_until,
    fallback_compatible,
    parse_structured_output,
    parse_version,
    select_profile,
)

from .harness import TempCase


class VersionNegotiationTests(unittest.TestCase):
    def test_supported_version_strings_map_to_profiles(self):
        # One version string from each supported release line.
        for output, expected in (
            ("grok 1.0.0", "grok-1.x"),
            ("grok version 0.2.118", "grok-0.2.118"),
            ("0.2.101", "grok-0.2"),
        ):
            adapter = GrokAdapter("local")
            capabilities = adapter.negotiate(output)
            self.assertEqual(capabilities.profile, expected, output)

    def test_a_version_below_every_profile_is_refused_rather_than_guessed(self):
        with self.assertRaises(AiLinkError) as raised:
            select_profile(parse_version("0.1.9"), PROFILES)
        self.assertIn("refusing to guess", str(raised.exception))

    def test_unparseable_version_output_fails_closed(self):
        with self.assertRaises(AiLinkError):
            parse_version("grok (development build)")

    def test_running_before_negotiation_is_refused(self):
        with self.assertRaises(AiLinkError) as raised:
            GrokAdapter("local").run_task("hello")
        self.assertIn("before negotiating capabilities", str(raised.exception))

    def test_auto_update_suppression_is_probed_not_assumed(self):
        adapter = GrokAdapter("local")
        adapter.negotiate("1.0.0")
        self.assertNotIn("--no-auto-update", adapter.run_task("hi").argv)
        adapter.probe_no_auto_update("  --no-auto-update  do not check for updates")
        self.assertIn("--no-auto-update", adapter.run_task("hi").argv)

    def test_the_canonical_automation_shape_is_used(self):
        adapter = GrokAdapter("local")
        adapter.negotiate("1.0.0")
        argv = list(adapter.run_task("do the thing", model="grok-4").argv)
        self.assertEqual(argv[:4], ["grok", "-p", "do the thing", "--output-format"])
        self.assertIn("json", argv)
        self.assertIn("--model", argv)

    def test_account_altering_verbs_are_unreachable(self):
        adapter = GrokAdapter("local")
        adapter.negotiate("1.0.0")
        for command in (adapter.version_probe(), adapter.auth_probe()):
            for token in ("auth", "login", "logout", "update", "config"):
                self.assertNotIn(token, command.argv)

    def test_older_grok_only_receives_capabilities_it_advertises(self):
        older = GrokAdapter("local")
        older.negotiate("0.2.101")
        self.assertEqual(older.output_format(), "json")
        self.assertNotIn("streaming-messages-json", older.capabilities.output_formats)
        with self.assertRaises(AiLinkError) as raised:
            older.resume_argv(title="nightly report fix")
        self.assertIn("only resume a session by id", str(raised.exception))
        self.assertEqual(older.resume_argv(session_id="s-1"), ["--resume", "s-1"])

        newer = GrokAdapter("local")
        newer.negotiate("0.2.118")
        self.assertEqual(newer.output_format(), "streaming-messages-json")
        self.assertEqual(newer.resume_argv(title="nightly"), ["--resume", "nightly"])

    def test_health_does_not_trust_a_zero_exit_code(self):
        # `grok models` exits 0 while printing that it is not authenticated.
        result = GrokAdapter.classify_health_output(0, b"You are not authenticated", b"")
        self.assertEqual(result.classification, "auth")
        healthy = GrokAdapter.classify_health_output(0, b"grok-4\ngrok-3-mini\n", b"")
        self.assertEqual(healthy.classification, "ok")

    def test_the_hidden_no_auto_update_flag_is_confirmed_by_running_it(self):
        adapter = GrokAdapter("local")
        adapter.negotiate("0.2.101")
        # Help output hides the flag, so help alone
        # would wrongly conclude it is unsupported.
        self.assertFalse(adapter.probe_no_auto_update(help_output="usage: grok [options]"))
        self.assertTrue(adapter.probe_no_auto_update(probe_exit_code=0))
        self.assertIn("--no-auto-update", adapter.run_task("hi").argv)
        self.assertIn("--version", adapter.no_auto_update_probe().argv)

    @unittest.skipUnless(CODEX_MAC in GROK_REMOTE_HOSTS,
                         "this installation declares no remote Grok endpoint")
    def test_a_remote_host_runs_through_the_narrow_endpoint(self):
        adapter = GrokAdapter(CODEX_MAC)
        adapter.negotiate("0.2.118")
        task_id = "task-00000000-0000-4000-8000-000000000000"
        payload_sha = hashlib.sha256(b"hello").hexdigest()
        plan = adapter.describe_plan("hello", task_id=task_id)
        self.assertIsNone(plan.pending_extension)
        issued = [list(step.argv) for step in plan.commands()]
        self.assertEqual(
            issued,
            [
                ["ai-link-remote", "grok", CODEX_MAC, "health"],
                ["ai-link-remote", "grok", CODEX_MAC, "start", task_id, "1", payload_sha],
                ["ai-link-remote", "grok", CODEX_MAC, "get", task_id, "1", payload_sha],
            ],
        )
        # The packet travels on stdin; nothing about it becomes an argument.
        start = [step for step in plan.commands() if step.purpose == "grok-remote-start"][0]
        self.assertEqual(start.stdin, b"hello")
        for command in plan.commands():
            for token in command.argv:
                self.assertNotIn("ssh", token)

    def test_a_remote_host_never_builds_a_local_grok_command(self):
        # Declared or not, a remote host never gets a local Grok command line.
        for host in (CODEX_LINUX, CODEX_MAC, "undeclared-host"):
            adapter = GrokAdapter(host)
            adapter.negotiate("0.2.101")
            with self.assertRaises(AiLinkError, msg=host) as raised:
                adapter.run_task("hello")
            self.assertIn("remote endpoint", str(raised.exception))
            if host not in GROK_REMOTE_HOSTS:
                with self.assertRaises(AiLinkError, msg=host):
                    adapter.describe_plan("hello", task_id="task-00000000-0000-4000-8000-000000000000")

    def test_a_remote_task_id_must_be_well_formed(self):
        adapter = GrokAdapter(CODEX_MAC)
        adapter.negotiate("1.0.0")
        for hostile in ("../../etc", "task-x", "task-00000000-0000-4000-8000-00000000000g"):
            with self.assertRaises(AiLinkError, msg=hostile):
                adapter.start(
                    hostile,
                    b"packet",
                    attempt=1,
                    payload_sha256=hashlib.sha256(b"packet").hexdigest(),
                )

    def test_remote_identity_and_packet_hash_must_match(self):
        adapter = GrokAdapter(CODEX_MAC)
        task_id = "task-00000000-0000-4000-8000-000000000000"
        with self.assertRaises(AiLinkError):
            adapter.start(task_id, b"packet", attempt=0, payload_sha256="a" * 64)
        with self.assertRaises(AiLinkError):
            adapter.start(task_id, b"packet", attempt=1, payload_sha256="a" * 64)

    def test_remote_result_identity_is_verified(self):
        adapter = GrokAdapter(CODEX_MAC)
        task_id = "task-00000000-0000-4000-8000-000000000000"
        payload_sha = "a" * 64
        good = {
            "task_id": task_id,
            "attempt": 1,
            "payload_sha256": payload_sha,
            "acceptance_token": "b" * 64,
        }
        self.assertIs(
            adapter.verify_endpoint_identity(
                good, task_id=task_id, attempt=1, payload_sha256=payload_sha
            ),
            good,
        )
        with self.assertRaises(AiLinkError):
            adapter.verify_endpoint_identity(
                {**good, "attempt": 2},
                task_id=task_id,
                attempt=1,
                payload_sha256=payload_sha,
            )


class ClassificationTests(unittest.TestCase):
    def test_structured_output_is_the_first_signal(self):
        payload = '{"text":"done","stopReason":"stop","sessionId":"s-1","requestId":"r-1"}'
        structured = parse_structured_output(payload)
        self.assertEqual(structured["sessionId"], "s-1")
        result = classify_output(0, payload, structured)
        self.assertEqual(result.classification, "ok")

    def test_streaming_json_is_read_from_the_last_object(self):
        stream = '{"type":"delta"}\n{"text":"done","stopReason":"stop"}\n'
        self.assertEqual(parse_structured_output(stream)["stopReason"], "stop")

    def test_documented_429_shapes_classify_as_rate_limit_with_retry_after(self):
        for text in (
            "Error 429: too many requests",
            "429 capacity constraints, please try again later",
            'HTTP 429 {"retry-after": 30}',
        ):
            result = classify_output(1, text)
            self.assertEqual(result.classification, "rate_limit", text)
        self.assertEqual(classify_output(1, "429 retry-after: 30").retry_after_seconds, 30)

    def test_credit_and_usage_limits_classify_as_quota(self):
        for text in (
            "You have reached your credit limit",
            "free-usage limit reached for this account",
            "team usage limit exceeded",
        ):
            self.assertEqual(classify_output(1, text).classification, "quota", text)

    def test_expired_auth_is_its_own_class(self):
        for text in ("401 unauthorized", "session expired, please log in", "run `grok auth login`"):
            self.assertEqual(classify_output(1, text).classification, "auth", text)

    def test_an_unknown_failure_is_never_guessed_to_be_quota(self):
        for text in ("panic: nil map", "Error: something went wrong", ""):
            result = classify_output(1, text)
            self.assertEqual(result.classification, "provider_failure", text)
            self.assertNotIn(result.classification, AUTO_FALLBACK_CLASSES)

    def test_every_classification_carries_an_evidence_hash(self):
        result = classify_output(1, "429 too many requests")
        self.assertRegex(result.evidence_sha256, r"^[0-9a-f]{64}$")
        # The raw text is not retained in the classification itself.
        self.assertNotIn("429", result.evidence_sha256)

    def test_a_clean_exit_with_an_odd_stop_reason_belongs_to_the_task(self):
        result = classify_output(0, "{}", {"stopReason": "max_tokens"})
        self.assertEqual(result.classification, "task")


class CooldownTests(unittest.TestCase):
    def test_backoff_grows_and_is_bounded(self):
        ladder = [cooldown_for("quota", attempt) for attempt in range(1, 8)]
        self.assertEqual(ladder, sorted(ladder))
        self.assertLessEqual(max(ladder), MAX_COOLDOWN_SECONDS)
        self.assertEqual(cooldown_for("task", 1), 0)

    def test_an_unknown_provider_failure_cools_down_briefly(self):
        self.assertLess(cooldown_for("provider_failure", 1), cooldown_for("quota", 1))

    def test_a_cooldown_expires(self):
        now = dt.datetime(2026, 8, 12, 12, 0, tzinfo=dt.timezone.utc)
        until = cooldown_until(now, "rate_limit", 1)
        cooldown = ProviderCooldown("grok", "node-a", "rate_limit", until.isoformat(), 1)
        self.assertTrue(cooldown.active(now))
        self.assertFalse(cooldown.active(until + dt.timedelta(seconds=1)))


class FallbackCompatibilityTests(unittest.TestCase):
    def compatible(self, **overrides):
        values = dict(
            mode="ask",
            memory_policy="clean",
            from_lane=MAC_CODEX,
            to_lane=COORDINATOR_CLAUDE,
            lanes=LANES,
        )
        values.update(overrides)
        return fallback_compatible(**values)

    def test_a_compatible_substitution_is_allowed(self):
        decision = self.compatible()
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.lane, COORDINATOR_CLAUDE)

    def test_project_memory_cannot_move_to_another_provider(self):
        decision = self.compatible(memory_policy="project_readonly", to_lane=MAC_CODEX, from_lane=COORDINATOR_CLAUDE)
        self.assertFalse(decision.allowed)
        self.assertIn("project memory", decision.reason)

    def test_a_writing_task_only_falls_back_to_a_lane_that_can_write(self):
        decision = self.compatible(mode="implement", from_lane=COORDINATOR_CLAUDE, to_lane=MAC_CODEX)
        self.assertFalse(decision.allowed)
        self.assertIn("isolated worktree", decision.reason)

    def test_a_review_never_falls_back_onto_the_same_provider(self):
        decision = self.compatible(mode="review", from_lane=MAC_CODEX, to_lane=MAC_CODEX)
        self.assertFalse(decision.allowed)
        self.assertIn("independent review", decision.reason)

    def test_a_worker_lane_is_never_a_substitute_for_an_agent(self):
        worker = Lane("node-a-heavy", "node-a", "worker", 1, "test worker")
        decision = self.compatible(to_lane=worker.name, lanes={**LANES, worker.name: worker})
        self.assertFalse(decision.allowed)
        self.assertIn("a worker lane", decision.reason)


class CleanIsolationTests(TempCase):
    """A `clean` review must not inherit project instructions, hooks or MCP."""

    def test_a_clean_run_may_not_stand_inside_a_repository(self):
        adapter = GrokAdapter("local")
        (self.checkout / "AGENTS.md").write_text("project rules\n", encoding="utf-8")
        with self.assertRaises(AiLinkError) as raised:
            adapter.assert_clean_isolation(self.checkout, [self.checkout])
        self.assertIn("would not be independent", str(raised.exception))

        nested = self.checkout / "sub" / "dir"
        nested.mkdir(parents=True)
        with self.assertRaises(AiLinkError):
            adapter.assert_clean_isolation(nested, [self.checkout])

    def test_a_clean_directory_carrying_instructions_is_refused(self):
        adapter = GrokAdapter("local")
        sandbox = self.root / "sandbox"
        sandbox.mkdir()
        adapter.assert_clean_isolation(sandbox, [self.checkout])
        for marker in ("AGENTS.md", "CLAUDE.md", ".mcp.json"):
            planted = sandbox / marker
            planted.write_text("x", encoding="utf-8")
            with self.assertRaises(AiLinkError, msg=marker):
                adapter.assert_clean_isolation(sandbox, [self.checkout])
            planted.unlink()

    def test_the_clean_environment_drops_every_discovery_variable(self):
        adapter = GrokAdapter("local")
        profile = self.root / "grok-profile"
        environment = adapter.isolated_environment(profile)
        self.assertEqual(environment["HOME"], str(profile))
        for variable in ("CLAUDE_CONFIG_DIR", "MCP_CONFIG", "GROK_MCP_CONFIG", "GROK_MEMORY"):
            self.assertEqual(environment[variable], "", variable)
        self.assertNotIn("XDG_RUNTIME_DIR", environment)
        # Credentials are never relocated: nothing points at ~/.grok.
        self.assertNotIn("GROK_AUTH", environment)
        for value in environment.values():
            self.assertNotIn(".grok/auth.json", value)

    def test_project_native_keeps_the_project_visible(self):
        """The mirror image: project-native deliberately does *not* isolate."""
        adapter = GrokAdapter("local")
        adapter.negotiate("1.0.0")
        command = adapter.run_task("review", workdir=self.checkout)
        self.assertIn("--cwd", command.argv)
        self.assertIn(str(self.checkout), command.argv)


if __name__ == "__main__":
    unittest.main()


class FallbackPolicyTests(unittest.TestCase):
    """Who is allowed to change which provider authored the work."""

    def test_writing_and_authoring_modes_default_to_asking(self):
        for mode in ("implement", "pair", "steward"):
            self.assertEqual(default_provider_policy(mode), "ask", mode)

    def test_read_only_modes_default_to_falling_back(self):
        for mode in ("ask", "review", "build"):
            self.assertEqual(default_provider_policy(mode), "fallback", mode)

    def test_an_implement_task_never_auto_falls_back(self):
        for policy in ("wait", "fallback", "ask"):
            for classification in AUTO_FALLBACK_CLASSES:
                allowed, reason = may_auto_fallback("implement", policy, classification)
                self.assertFalse(allowed, f"{policy}/{classification}")
                self.assertTrue(reason)

    def test_a_read_only_task_falls_back_only_on_understood_conditions(self):
        allowed, reason = may_auto_fallback("review", "fallback", "quota")
        self.assertTrue(allowed)
        self.assertIn("read-only", reason)
        blocked, reason = may_auto_fallback("review", "fallback", "provider_failure")
        self.assertFalse(blocked)
        self.assertIn("not a confidently understood", reason)

    def test_explicit_wait_always_waits(self):
        for mode in ("ask", "review", "build"):
            allowed, reason = may_auto_fallback(mode, "wait", "quota")
            self.assertFalse(allowed)
            self.assertIn("waits", reason)
