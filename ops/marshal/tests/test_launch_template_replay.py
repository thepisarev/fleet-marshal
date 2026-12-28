"""Template upgrades must preserve a ledger-proven accepted launch identity."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.adapters.codex_pro import CodexProAdapter
from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.remote_capability import accepted_codex_launch
from fleet_marshal.util import hash_object, sha256


class LaunchTemplateReplayTests(unittest.TestCase):
    def test_august_worker_notice_replays_only_exact_accepted_delivery(self):
        from fleet_marshal.memory import MemoryResult
        from fleet_marshal.prompts import build_envelope, build_review_packet
        packet = dict(task_id="task-example", mode="implement", repo="demo",
                      repo_identity="github.com/example/demo", scope=["file.py"],
                      branch="ai-link/example", worktree="/tmp/worktree", prompt="test",
                      lane=MAC_CODEX, base_sha="b" * 40)
        memory = MemoryResult("clean", "disabled", "none", "test")
        old = build_envelope(packet, memory, "a" * 64, 1, native_subagents=False,
                             protocol_output_notice=False, legacy_worker_notice=True)
        older = build_envelope(packet, memory, "a" * 64, 1, native_subagents=False,
                               protocol_output_notice=False, legacy_worker_notice=True,
                               legacy_clean_worktree=True)
        # Historical template variants, hashes rendered independently.
        variants = (
            ("legacy-task-branch", build_envelope(packet, memory, "a" * 64, 1,
             native_subagents=False, protocol_output_notice=False,
             legacy_worker_notice=True, legacy_clean_worktree=True, legacy_task_branch=True),
             "47b6e8733b618a46d7c6463e7e70b030e98637b4530fb856ec4e5928137a3d9d"),
            ("review-packet", build_review_packet(packet, "a" * 64),
             "b90ccc0c9e91837db82c43c4913b6c75654f6fb1cffdd657a275b7ba760f5fe2"),
            ("clean-worktree", older,
             "130a7b4672d6625ac1f2941f6457dea9c11c34df7edc75538ca51f08a4324cc3"),
            ("worker-notice", old,
             "3bb19a0f033a3c30d32da7debc0724ccc386a1d7a0bf46c73951ca065e52c51d"),
        )
        for revision, rendered, digest in variants:
            self.assertEqual(sha256(rendered), digest, revision)
        current = build_envelope(packet, memory, "a" * 64, 1)
        # Independently rendered before the legacy-branch change.
        self.assertEqual(sha256(current),
                         "9814254f01736a28d9838a5e2a4bf703844ecdf58529026a67e52cfb1938d9a4")
        for old, capability in ((p, c) for _, p, _ in variants
                                for c in (None, b"bounded-family-token")):
            state, expected = self.state(old, capability)
            state.packet = packet
            with patch("fleet_marshal.remote_capability.execution_generation", return_value=1), \
                 patch("fleet_marshal.remote_capability.with_initial_inputs", side_effect=lambda s, p: p):
                self.assertEqual(accepted_codex_launch(state, current, capability, memory),
                                 (old, expected))
                if old == variants[0][1]:
                    for key, value in (('prompt', 'test!'), ('execution_profile', 'astra-apply-v1')):
                        state.packet = {**packet, key: value}
                        self.assertEqual(accepted_codex_launch(state, current, capability, memory)[0], current)
                    state.packet = packet
                    memory.reason = 'test!'
                    self.assertEqual(accepted_codex_launch(state, current, capability, memory)[0], current)
                    memory.reason = 'test'
                state.prompt_acceptance["delivery_id"] = "0" * 64
                self.assertEqual(accepted_codex_launch(state, current, capability, memory)[0], current)

    def test_macos_terminal_template_upgrade_preserves_both_old_agent_settings(self):
        from fleet_marshal.memory import MemoryResult
        from fleet_marshal.prompts import build_envelope
        packet = dict(task_id="task-example", mode="implement", repo="demo",
                      repo_identity="github.com/example/demo", scope=["file.py"],
                      branch="ai-link/example", worktree="/tmp/worktree", prompt="test",
                      lane=MAC_CODEX, base_sha="b" * 40)
        memory = MemoryResult("clean", "disabled", "none", "test")
        current = build_envelope(packet, memory, "a" * 64, 1) + b"\ncoordinator-input"
        self.assertIn(b".ai-link/result.json is protocol output", current)
        # Captured independently from an earlier coordinator template.
        deployed_hashes = {
            True: "516a6b756a77152e6d6152a3c0d8ec18f0614b32680591648a0ce13b5b4dbcad",
            False: "62a765dc118d72f48ea535acc8f22852107b0b7fb54f4e690408dade3c59d3bf",
        }
        for native in (True, False):
            old = build_envelope(packet, memory, "a" * 64, 1,
                native_subagents=native, protocol_output_notice=False)
            self.assertEqual(sha256(old), deployed_hashes[native])
            historical = old + b"\ncoordinator-input"
            self.assertIn(b"leave git status --porcelain empty", historical)
            self.assertNotEqual(current, historical)
            state, expected = self.state(historical)
            state.packet = packet
            with patch("fleet_marshal.remote_capability.execution_generation", return_value=1), \
                 patch("fleet_marshal.remote_capability.with_initial_inputs",
                       side_effect=lambda s, p: p + b"\ncoordinator-input"):
                self.assertEqual(accepted_codex_launch(state, current, None, memory),
                                 (historical, expected))
                state.prompt_acceptance["delivery_id"] = "0" * 64
                self.assertEqual(accepted_codex_launch(state, current, None, memory),
                    (current, CodexProAdapter.launch_payload(current,
                     task_id=state.task_id, attempt=state.attempt, agent_capability=None)))
        historical = build_envelope(packet, memory, "a" * 64, 1, native_subagents=False)
        state, expected = self.state(historical)
        state.packet = packet
        with patch("fleet_marshal.remote_capability.execution_generation", return_value=1), \
             patch("fleet_marshal.remote_capability.with_initial_inputs", side_effect=lambda s, p: p):
            self.assertEqual(accepted_codex_launch(state, current, None, memory),
                             (historical, expected))

    def state(self, prompt, capability=None):
        state = SimpleNamespace(task_id="task-example", attempt=1, mode="implement",
                                packet={}, packet_sha256="a" * 64, prompt_accepted=True,
                                session={"session_id": "session-one"})
        launch = CodexProAdapter.launch_payload(prompt, task_id=state.task_id,
                                               attempt=1, agent_capability=capability)
        state.prompt_acceptance = {"delivery_id": hash_object({
            "task_id": state.task_id, "attempt": 1, "session_id": "session-one",
            "payload_sha256": sha256(launch)})}
        return state, launch

    def test_current_bytes_and_new_launch_unchanged(self):
        state, expected = self.state(b"current")
        self.assertEqual(accepted_codex_launch(state, b"current", None, None), (b"current", expected))
        state.prompt_accepted = False
        self.assertEqual(accepted_codex_launch(state, b"new", None, None), (b"new", b"new"))

    def test_historical_bytes_require_exact_ledger_digest(self):
        for capability in (None, b"bounded-family-token"):
            state, expected = self.state(b"historical", capability)
            with patch("fleet_marshal.remote_capability.build_envelope", return_value=b"historical"), \
                 patch("fleet_marshal.remote_capability.build_review_packet", return_value=b"historical"), \
                 patch("fleet_marshal.remote_capability.execution_generation", return_value=1), \
                 patch("fleet_marshal.remote_capability.with_initial_inputs", side_effect=lambda s, p: p):
                self.assertEqual(accepted_codex_launch(state, b"new", capability, None), (b"historical", expected))
                for field, value in (("attempt", 2), ("task_id", "foreign"), ("session", {"session_id": "other"})):
                    original = getattr(state, field)
                    setattr(state, field, value)
                    self.assertEqual(accepted_codex_launch(state, b"new", capability, None)[0], b"new")
                    setattr(state, field, original)
                self.assertEqual(accepted_codex_launch(state, b"new", b"changed-token", None)[0], b"new")
                with self.assertRaisesRegex(AiLinkError, "reconstruct the recorded Codex launch"):
                    accepted_codex_launch(state, b"new", b"changed-token", None, require_recorded_match=True)

    def test_readonly_replay_includes_original_coordinator_inputs(self):
        state, expected = self.state(b"historical+inputs")
        state.mode = "review"
        with patch("fleet_marshal.remote_capability.profile_for", return_value="astra-investigate-v1"), \
             patch("fleet_marshal.remote_capability.build_investigation_packet", return_value=b"historical") as renderer, \
             patch("fleet_marshal.remote_capability.with_initial_inputs", side_effect=lambda s, p: p + b"+inputs"):
            self.assertEqual(accepted_codex_launch(state, b"new+inputs", None, None),
                             (b"historical+inputs", expected))
            renderer.assert_called_once_with(state.packet, state.packet_sha256,
                                             native_subagents=True, text_questions=True, json_scope=False)

    def test_readonly_pre_question_prompt_replayed_only_for_bound_digest(self):
        from fleet_marshal.prompts import build_investigation_packet
        packet = dict(task_id="task-example", mode="review", repo="demo",
                      repo_identity="github.com/example/demo", base_sha="b" * 40,
                      execution_profile="astra-investigate-v1", scope=["src"], prompt="Inspect src.")
        for native in (True, False):
            old = build_investigation_packet(packet, "a" * 64, native_subagents=native,
                                             text_questions=False)
            current = build_investigation_packet(packet, "a" * 64)
            self.assertNotEqual(old, current)
            state, expected = self.state(old)
            state.mode, state.packet = "review", packet
            with patch("fleet_marshal.remote_capability.with_initial_inputs", side_effect=lambda s, p: p):
                self.assertEqual(accepted_codex_launch(state, current, None, None), (old, expected))
                state.prompt_acceptance["delivery_id"] = "0" * 64
                self.assertEqual(accepted_codex_launch(state, current, None, None)[0], current)

    def test_terminal_unaccepted_attempt_requires_exact_preboundary_plan(self):
        for mode in ("implement", "review"):
            for status in ("failed", "cancelled"):
                state, expected = self.state(b"historical", b"bounded-family-token")
                state.mode, state.status = mode, status
                state.prompt_accepted, state.prompt_acceptance = False, None
                state.session = {"session_id": state.task_id, "workdir": "demo"}
                binding = {"endpoint": f"codex@{CODEX_MAC}", "lane": MAC_CODEX}
                digest = CodexProAdapter.acceptance_plan_sha256(
                    project="demo", task_id=state.task_id, attempt=1,
                    payload_sha256=sha256(expected), mode="write" if mode == "implement" else "read-only",
                    execution_binding=binding)
                state.session["acceptance_plan_sha256"] = digest
                with patch("fleet_marshal.remote_capability.execution_binding", return_value=binding), \
                     patch("fleet_marshal.remote_capability.build_envelope", return_value=b"historical"), \
                     patch("fleet_marshal.remote_capability.build_review_packet", return_value=b"historical"), \
                     patch("fleet_marshal.remote_capability.build_investigation_packet", return_value=b"historical"), \
                     patch("fleet_marshal.remote_capability.profile_for", return_value="astra-investigate-v1"), \
                     patch("fleet_marshal.remote_capability.execution_generation", return_value=1), \
                     patch("fleet_marshal.remote_capability.with_initial_inputs", side_effect=lambda s,p:p):
                    self.assertEqual(accepted_codex_launch(state, b"new", b"bounded-family-token", None),
                                     (b"historical", expected))
                    for key, value in (("status", "running"), ("attempt", 2), ("task_id", "foreign")):
                        old = getattr(state, key); setattr(state, key, value)
                        self.assertEqual(accepted_codex_launch(state,b"new",b"bounded-family-token",None)[0],b"new")
                        setattr(state,key,old)
                    self.assertEqual(accepted_codex_launch(state,b"new",b"changed-token",None)[0],b"new")
                    for key, value in (("session_id","foreign"),("workdir","foreign"),
                                       ("acceptance_plan_sha256","0"*64), ("acceptance_plan_sha256","")):
                        old=state.session[key];state.session[key]=value
                        self.assertEqual(accepted_codex_launch(state,b"new",b"bounded-family-token",None)[0],b"new")
                        state.session[key]=old


if __name__ == "__main__":
    unittest.main()
