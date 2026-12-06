"""Project-native memory: curated selection, confinement, binding, disclosure.

A project memory is mostly archive; the curated `MEMORY.md` selects the index
and the notes it links. Selecting by reference is what makes project-native
memory usable at all, and every rule below exists because the alternative is
handing an agent either nothing or everything.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fleet_marshal import memory_index
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE
from fleet_marshal.errors import AiLinkError
from fleet_marshal.memory import (
    ClaudeProjectMemory,
    build_snapshot,
    capture_memory_archive,
    install_memory_archive,
    repository_instructions,
    verify_snapshot,
)
from fleet_marshal.util import new_task_id, secure_dir, sha256

from .harness import TempCase, require_owner_setgid, require_setgid_filesystem


class SnapshotRootModeTests(TempCase):
    def test_an_exact_safe_setgid_root_is_not_chmodded_again(self):
        snapshots = self.root / "memory-snapshots"
        snapshots.mkdir()
        require_owner_setgid(self, snapshots)
        self.assertEqual(stat.S_IMODE(snapshots.stat().st_mode), 0o2750)

        with patch("fleet_marshal.util.os.chmod") as chmod:
            secure_dir(snapshots, preserve_group_read=True)

        chmod.assert_not_called()


class LinkParsingTests(unittest.TestCase):
    """What counts as a memory reference, and what deliberately does not."""

    def targets(self, markdown: str) -> list[str]:
        return list(memory_index.iter_link_targets(markdown))

    def test_inline_and_reference_links_are_both_read(self):
        markdown = "- [Ordering](notes/ordering.md)\n[label]: notes/other.md\n"
        self.assertEqual(self.targets(markdown), ["notes/ordering.md", "notes/other.md"])

    def test_a_filename_in_a_code_span_is_not_a_memory_reference(self):
        markdown = "See `SOME-REPO-DOC.md` and ``another.md`` for repository docs.\n"
        self.assertEqual(self.targets(markdown), [])

    def test_a_filename_in_a_fenced_block_is_not_a_memory_reference(self):
        markdown = "```\n- [Not a link](secret.md)\n```\n- [Real](real.md)\n"
        self.assertEqual(self.targets(markdown), ["real.md"])

    def test_a_link_title_does_not_leak_into_the_target(self):
        markdown = '- [Ordering](notes/ordering.md "the ordering note")\n'
        self.assertEqual(self.targets(markdown), ["notes/ordering.md"])


class TargetValidationTests(unittest.TestCase):
    def test_a_plain_relative_markdown_path_is_accepted(self):
        self.assertEqual(memory_index.normalise_target("notes/ordering.md"), "notes/ordering.md")
        self.assertEqual(memory_index.normalise_target("./a.md"), "a.md")

    def test_percent_escapes_are_decoded_once(self):
        self.assertEqual(memory_index.normalise_target("notes/my%20note.md"), "notes/my note.md")
        with self.assertRaises(AiLinkError):
            memory_index.normalise_target("notes/%252e%252e/escape.md")

    def test_everything_that_is_not_a_local_markdown_file_is_refused(self):
        for hostile in (
            "https://example.invalid/notes.md",
            "//example.invalid/notes.md",
            "/etc/passwd.md",
            "~/secrets.md",
            "../outside.md",
            "notes/../../outside.md",
            "notes/ordering.md?raw=1",
            "notes/ordering.md#section",
            "notes/ordering.txt",
            "notes/ordering",
            "mailto:someone@example.invalid",
            "",
        ):
            with self.assertRaises(AiLinkError, msg=hostile):
                memory_index.normalise_target(hostile)


class SelectionTests(TempCase):
    def memory_dir(self) -> Path:
        encoded = ClaudeProjectMemory.encode(self.checkout)
        target = self.claude_home / "projects" / encoded / "memory"
        target.mkdir(parents=True, exist_ok=True)
        return target

    def write(self, relative: str, body: str) -> Path:
        path = self.memory_dir() / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        return path

    def test_only_the_index_and_its_direct_links_are_read(self):
        self.write("MEMORY.md", "- [A](a.md)\n- [B](notes/b.md)\n")
        self.write("a.md", "alpha\n")
        self.write("notes/b.md", "beta\n")
        self.write("unreferenced.md", "nobody linked me\n")
        self.write("_archive/old.md", "archived\n")

        selection = memory_index.select(self.memory_dir())
        self.assertEqual([path for path, _ in selection.entries], ["a.md", "notes/b.md"])
        self.assertEqual(selection.file_count, 3)
        self.assertNotIn(
            "_archive/old.md", [path for path, _ in selection.entries], "archive is never walked"
        )

    def test_a_missing_reference_fails_the_whole_selection(self):
        self.write("MEMORY.md", "- [Gone](missing.md)\n")
        with self.assertRaises(AiLinkError) as raised:
            memory_index.select(self.memory_dir())
        self.assertIn("does not exist", str(raised.exception))

    def test_two_spellings_of_one_file_are_an_ambiguity(self):
        self.write("MEMORY.md", "- [A](a.md)\n- [Again](./a.md)\n")
        self.write("a.md", "alpha\n")
        with self.assertRaises(AiLinkError) as raised:
            memory_index.select(self.memory_dir())
        self.assertIn("two different spellings", str(raised.exception))

    def test_a_symlinked_entry_is_refused_by_the_open_itself(self):
        outside = self.root / "outside.md"
        outside.write_text("secret\n", encoding="utf-8")
        self.write("MEMORY.md", "- [Sneaky](linked.md)\n")
        (self.memory_dir() / "linked.md").symlink_to(outside)
        with self.assertRaises(AiLinkError) as raised:
            memory_index.select(self.memory_dir())
        self.assertIn("cannot read memory entry", str(raised.exception))

    def test_a_symlinked_directory_component_is_refused(self):
        outside = self.root / "elsewhere"
        outside.mkdir()
        (outside / "note.md").write_text("secret\n", encoding="utf-8")
        self.write("MEMORY.md", "- [Sneaky](hop/note.md)\n")
        (self.memory_dir() / "hop").symlink_to(outside)
        with self.assertRaises(AiLinkError):
            memory_index.select(self.memory_dir())

    def test_a_nested_mount_transition_is_refused_before_selected_bytes_are_read(self):
        self.write("MEMORY.md", "- [Sneaky](mounted/note.md)\n")
        selected = self.write("mounted/note.md", "must not cross\n")
        mounted_inode = selected.parent.stat().st_ino

        def identity(descriptor):
            return (
                "mnt_id",
                2 if os.fstat(descriptor).st_ino == mounted_inode else 1,
            )

        with patch.object(memory_index, "_mount_identity", side_effect=identity):
            with self.assertRaisesRegex(AiLinkError, "crosses a mount boundary"):
                memory_index.select(self.memory_dir())

    @unittest.skipUnless(
        sys.platform.startswith("linux") and os.geteuid() == 0,
        "real nested bind-mount negative runs only in privileged Linux CI",
    )
    def test_a_real_nested_bind_mount_is_refused(self):
        memory = self.memory_dir()
        outside = self.root / "outside-memory"
        outside.mkdir()
        (outside / "note.md").write_text("must not cross\n", encoding="utf-8")
        mountpoint = memory / "mounted"
        mountpoint.mkdir()
        self.write("MEMORY.md", "- [Sneaky](mounted/note.md)\n")
        subprocess.run(["mount", "--bind", str(outside), str(mountpoint)], check=True)
        self.addCleanup(
            lambda: subprocess.run(["umount", str(mountpoint)], check=False)
        )
        with self.assertRaisesRegex(AiLinkError, "crosses a mount boundary"):
            memory_index.select(memory)

    def test_an_oversized_entry_is_refused_not_truncated(self):
        self.write("MEMORY.md", "- [Huge](huge.md)\n")
        self.write("huge.md", "x" * (memory_index.MAX_MEMORY_FILE_BYTES + 1))
        with self.assertRaises(AiLinkError) as raised:
            memory_index.select(self.memory_dir())
        self.assertIn("over the", str(raised.exception))

    def test_the_selection_is_bounded_in_total(self):
        links = []
        chunk = "y" * (memory_index.MAX_MEMORY_FILE_BYTES - 1)
        for index in range(20):
            self.write(f"big{index}.md", chunk)
            links.append(f"- [Big{index}](big{index}.md)")
        self.write("MEMORY.md", "\n".join(links) + "\n")
        with self.assertRaises(AiLinkError) as raised:
            memory_index.select(self.memory_dir())
        self.assertIn("byte limit", str(raised.exception))

    def test_a_realistic_curated_index_is_within_bounds(self):
        links = []
        for index in range(129):
            self.write(f"note_{index:03d}.md", f"# note {index}\n" + ("detail\n" * 200))
            links.append(f"- [Note {index}](note_{index:03d}.md)")
        self.write("MEMORY.md", "\n".join(links) + "\n")
        selection = memory_index.select(self.memory_dir())
        self.assertEqual(selection.file_count, 130)
        self.assertLess(selection.total_bytes, memory_index.MAX_SELECTION_BYTES)


class SnapshotTests(TempCase):
    def snapshot(self, policy: str = "project_readonly", **overrides):
        values = dict(
            task_id=new_task_id(),
            policy=policy,
            provider=ClaudeProjectMemory(self.claude_home),
            checkout=self.checkout,
            snapshot_root=self.root / "snapshots",
            other_checkouts=[],
            workdir=None,
        )
        values.update(overrides)
        return build_snapshot(**values)

    def curated(self, links: dict[str, str]) -> None:
        index = "\n".join(f"- [{name}]({name})" for name in links) + "\n"
        self.memory_file(self.checkout, "MEMORY.md", index)
        for name, body in links.items():
            self.memory_file(self.checkout, name, body)

    def test_clean_policy_binds_nothing(self):
        result = self.snapshot("clean")
        self.assertEqual(result.status, "disabled")
        self.assertIsNone(result.receipt)
        self.assertIn("clean", result.disclosure())

    def test_a_bound_snapshot_is_readable_and_read_only(self):
        self.curated({"ordering.md": "sort by created_at\n"})
        result = self.snapshot()
        self.assertEqual(result.status, "bound")
        self.assertEqual(result.receipt["file_count"], 2)
        for name in ("MEMORY.md", "ordering.md"):
            copied = result.snapshot_dir / name
            self.assertTrue(copied.is_file(), name)
            self.assertEqual(copied.stat().st_mode & 0o777, 0o400)
        self.assertEqual(
            verify_snapshot(self.root / "snapshots", result.snapshot_dir.name, result.receipt), []
        )

    def test_the_receipt_carries_no_paths_and_no_content(self):
        self.curated({"ordering.md": "CANARY-CONTENT\n"})
        result = self.snapshot()
        serialised = json.dumps(result.to_payload())
        self.assertNotIn("CANARY-CONTENT", serialised)
        self.assertNotIn("ordering.md", serialised)
        self.assertEqual(
            sorted(result.receipt),
            ["binding", "file_count", "index_sha256", "selection", "selection_sha256", "total_bytes"],
        )

    def test_unreferenced_and_archived_memory_is_never_copied(self):
        self.curated({"ordering.md": "keep me\n"})
        self.memory_file(self.checkout, "unreferenced.md", "nobody linked me\n")
        self.memory_file(self.checkout, "_archive/old.md", "archived\n")
        result = self.snapshot()
        copied = {path.name for path in result.snapshot_dir.rglob("*") if path.is_file()}
        self.assertEqual(copied, {"MEMORY.md", "ordering.md"})

    def test_account_and_session_files_are_never_reachable(self):
        self.curated({"note.md": "keep me\n"})
        encoded = ClaudeProjectMemory.encode(self.checkout)
        project = self.claude_home / "projects" / encoded
        (self.claude_home / ".claude.json").write_text('{"oauth":"x"}', encoding="utf-8")
        (self.claude_home / ".credentials.json").write_text('{"token":"x"}', encoding="utf-8")
        (project / "6ab9d59f-3991-4184-8a40-cd7b26fff6d7.jsonl").write_text("{}\n", encoding="utf-8")
        result = self.snapshot()
        copied = [str(path) for path in result.snapshot_dir.rglob("*") if path.is_file()]
        self.assertEqual(sorted(Path(path).name for path in copied), ["MEMORY.md", "note.md"])
        for forbidden in (".claude.json", ".credentials.json", ".jsonl"):
            self.assertFalse(any(forbidden in path for path in copied))

    def test_another_projects_memory_is_never_read(self):
        other_checkout = self.root / "other-project"
        other_checkout.mkdir()
        self.memory_file(other_checkout, "MEMORY.md", "- [Secret](secret.md)\n")
        self.memory_file(other_checkout, "secret.md", "another project\n")
        result = self.snapshot()
        self.assertEqual(result.status, "unavailable")
        self.assertIn("no project memory", result.reason)

    def test_an_index_without_a_memory_file_says_so(self):
        encoded = ClaudeProjectMemory.encode(self.checkout)
        (self.claude_home / "projects" / encoded / "memory").mkdir(parents=True)
        result = self.snapshot()
        self.assertEqual(result.status, "unavailable")
        self.assertIn("curated index", result.reason)

    def test_a_broken_index_is_rejected_rather_than_partially_bound(self):
        self.memory_file(self.checkout, "MEMORY.md", "- [Gone](missing.md)\n")
        result = self.snapshot()
        self.assertEqual(result.status, "rejected")
        self.assertIn("does not exist", result.reason)

    def test_an_ambiguous_encoded_name_is_refused_rather_than_guessed(self):
        self.curated({"note.md": "x\n"})
        twin = Path(str(self.checkout).replace("/checkout", ".checkout"))
        self.assertEqual(
            ClaudeProjectMemory.encode(twin), ClaudeProjectMemory.encode(self.checkout)
        )
        result = self.snapshot(other_checkouts=[twin])
        self.assertEqual(result.status, "rejected")
        self.assertIn("ambiguous", result.reason)

    def test_the_snapshot_may_not_live_inside_the_task_worktree(self):
        self.curated({"note.md": "x\n"})
        with self.assertRaises(AiLinkError):
            self.snapshot(workdir=self.root / "snapshots")

    def test_a_snapshot_changed_after_the_fact_is_detected(self):
        self.curated({"note.md": "original\n"})
        task_id = new_task_id()
        result = self.snapshot(task_id=task_id)
        target = result.snapshot_dir / "note.md"
        os.chmod(target, 0o600)
        target.write_text("tampered\n", encoding="utf-8")
        problems = verify_snapshot(self.root / "snapshots", task_id, result.receipt)
        self.assertEqual(len(problems), 1)
        self.assertIn("no longer matches", problems[0])

    def test_an_intact_snapshot_verifies(self):
        self.curated({"note.md": "original\n"})
        task_id = new_task_id()
        result = self.snapshot(task_id=task_id)
        self.assertEqual(verify_snapshot(self.root / "snapshots", task_id, result.receipt), [])


class BindingCanaryTests(TempCase):
    """Black box: does the task actually *see* the memory, and only then?"""

    MARKER = "CANARY-4f21-project-native-marker"

    def curated_marker(self) -> None:
        self.memory_file(self.checkout, "MEMORY.md", "- [Ordering](ordering.md)\n")
        self.memory_file(self.checkout, "ordering.md", f"{self.MARKER}\n")

    def test_a_snapshot_root_shared_with_the_agent_group_stays_readable(self):
        """After the account split, 0400 files would bind a directory nobody can open."""
        import os
        import stat

        self.curated_marker()
        engine = self.engine()
        # The deployment marks the root group-readable; nothing else changes.
        # Deliberately not setgid: the assertion below is about production code
        # setting that bit, not about a child inheriting it from its parent.
        os.makedirs(engine.store.snapshots, exist_ok=True)
        require_setgid_filesystem(self, engine.store.snapshots)
        os.chmod(engine.store.snapshots, 0o750)
        claimed, executor = self.run_task(engine)
        start = [call for call in executor.calls if call.purpose == "start-session"][0]
        snapshot = Path(start.argv[5])
        # A shared snapshot is setgid so every nested directory/file keeps the
        # deliberately provisioned agent group across the split-UID boundary.
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o2750)
        entry = snapshot / "ordering.md"
        self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o440)
        # Readable by the group, writable by nobody, invisible to everyone else.
        self.assertFalse(stat.S_IMODE(entry.stat().st_mode) & (stat.S_IWGRP | stat.S_IROTH))

    def test_an_unshared_snapshot_root_stays_owner_only(self):
        import stat

        self.curated_marker()
        engine = self.engine()
        _, executor = self.run_task(engine)
        start = [call for call in executor.calls if call.purpose == "start-session"][0]
        snapshot = Path(start.argv[5])
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((snapshot / "ordering.md").stat().st_mode), 0o400)

    def run_task(self, engine, **overrides):
        claimed = self.claimed(engine, **overrides)
        self.write_result_file(claimed)
        executor = self.coordinator_executor()
        engine.execute(claimed.task_id, executor)
        return claimed, executor

    def test_a_project_native_task_is_given_the_memory_read_only(self):
        self.curated_marker()
        engine = self.engine()
        claimed, executor = self.run_task(engine)

        # The snapshot crosses the boundary as the third operand of `start`; the
        # boundary integration tests verify that the far side turns it into
        # `--add-dir`.
        start = [call for call in executor.calls if call.purpose == "start-session"][0]
        self.assertEqual(len(start.argv), 6, "a captured snapshot nobody can read is not memory")
        snapshot_dir = Path(start.argv[5])
        self.assertEqual((snapshot_dir / "ordering.md").read_text(encoding="utf-8").strip(), self.MARKER)
        self.assertEqual((snapshot_dir / "ordering.md").stat().st_mode & 0o777, 0o400)

        # The prompt tells the session where the index is, without inlining it.
        envelope = [call for call in executor.calls if call.purpose == "deliver-prompt"][0]
        prompt = envelope.stdin.decode("utf-8")
        self.assertIn("MEMORY.md", prompt)
        self.assertNotIn(self.MARKER, prompt)

        # The snapshot is outside the worktree, so the task cannot commit it.
        worktree = Path(claimed.packet["worktree"])
        self.assertNotIn(str(worktree), str(snapshot_dir))

    def test_a_clean_review_is_given_nothing_and_sees_nothing(self):
        self.curated_marker()
        engine = self.engine()
        outcome = self.submit(
            engine,
            mode="review",
            prompt="Review the comparator change.",
            memory_policy="clean",
        )
        engine.approve(outcome.task.task_id, outcome.task.packet_sha256)
        claimed = engine.claim(COORDINATOR_CLAUDE)
        # A read-only task has no worktree: it runs in the registered checkout.
        self.write_result_file(claimed, commit=None, workdir=self.checkout)
        executor = self.coordinator_executor()
        engine.execute(claimed.task_id, executor)

        for call in executor.calls:
            self.assertNotIn("--add-dir", call.argv)
            for item in call.argv:
                self.assertNotIn(self.MARKER, item)
            if call.stdin:
                self.assertNotIn(self.MARKER, call.stdin.decode("utf-8"))
        state = engine.task(claimed.task_id)
        self.assertEqual(state.memory["status"], "disabled")

    def test_the_marker_never_reaches_the_ledger_or_the_result(self):
        self.curated_marker()
        engine = self.engine()
        claimed, _ = self.run_task(engine)

        ledger = (self.state_dir / "ledger.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(self.MARKER, ledger)
        self.assertNotIn("ordering.md", ledger, "the ledger records a receipt, not a path list")

        stored = engine.load_result(claimed.task_id)
        self.assertNotIn(self.MARKER, json.dumps(stored))

        state = engine.task(claimed.task_id)
        self.assertEqual(state.memory["status"], "bound")
        self.assertEqual(state.memory["file_count"], 2)
        self.assertEqual(state.memory["selection"], "curated-index")
        self.assertIn("curated", state.result["memory_disclosure"])

    def test_a_later_poll_reuses_the_read_only_snapshot(self):
        """A scheduler tick must not reread memory or truncate its 0400 copy."""
        self.curated_marker()
        engine = self.engine()
        claimed = self.claimed(engine)
        first = engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertEqual(first.status, "running")

        state = engine.task(claimed.task_id)
        snapshot = self.state_dir / "memory-snapshots" / state.task_id
        before = {
            str(path.relative_to(snapshot)): (path.read_bytes(), path.stat().st_mode & 0o777)
            for path in snapshot.rglob("*")
            if path.is_file()
        }
        self.write_result_file(state)
        second = engine.execute(state.task_id, self.coordinator_executor())
        self.assertEqual(second.status, "completed")
        after = {
            str(path.relative_to(snapshot)): (path.read_bytes(), path.stat().st_mode & 0o777)
            for path in snapshot.rglob("*")
            if path.is_file()
        }
        self.assertEqual(after, before)


class SplitUidMemoryBoundaryTests(TempCase):
    def memory_dir(self) -> Path:
        target = (
            self.claude_home
            / "projects"
            / ClaudeProjectMemory.encode(self.checkout)
            / "memory"
        )
        target.mkdir(parents=True, exist_ok=True)
        return target

    def test_archive_contains_only_the_curated_selection_and_installs_exactly(self):
        memory = self.memory_dir()
        (memory / "MEMORY.md").write_text("- [Current](current.md)\n", encoding="utf-8")
        (memory / "current.md").write_text("current knowledge\n", encoding="utf-8")
        (memory / "unreferenced.md").write_text("must stay private\n", encoding="utf-8")
        (self.claude_home / ".credentials.json").write_text("OAUTH_SECRET\n", encoding="utf-8")
        (self.claude_home / "projects" / "transcript.jsonl").write_text(
            "SESSION_SECRET\n", encoding="utf-8"
        )
        task_id = new_task_id()
        archive = capture_memory_archive(
            task_id=task_id,
            checkout=self.checkout,
            provider=ClaudeProjectMemory(self.claude_home),
        )
        self.assertNotIn(b"must stay private", archive)
        self.assertNotIn(b"OAUTH_SECRET", archive)
        self.assertNotIn(b"SESSION_SECRET", archive)
        root = self.root / "shared-snapshots"
        root.mkdir(mode=0o750)
        require_owner_setgid(self, root)
        installed = install_memory_archive(
            archive,
            task_id=task_id,
            checkout=self.checkout,
            snapshot_root=root,
            workdir=self.checkout,
        )
        self.assertEqual(installed.status, "bound")
        self.assertEqual((installed.snapshot_dir / "current.md").read_text(), "current knowledge\n")
        self.assertFalse((installed.snapshot_dir / "unreferenced.md").exists())
        self.assertEqual(installed.snapshot_dir.stat().st_mode & 0o2777, 0o2750)
        self.assertEqual((installed.snapshot_dir / "current.md").stat().st_mode & 0o777, 0o440)

    def test_tampered_or_cross_task_archive_is_refused(self):
        memory = self.memory_dir()
        (memory / "MEMORY.md").write_text("index\n", encoding="utf-8")
        task_id = new_task_id()
        archive = capture_memory_archive(
            task_id=task_id,
            checkout=self.checkout,
            provider=ClaudeProjectMemory(self.claude_home),
        )
        value = json.loads(archive)
        value["task_id"] = new_task_id()
        with self.assertRaises(AiLinkError):
            install_memory_archive(
                json.dumps(value, separators=(",", ":"), sort_keys=True).encode(),
                task_id=task_id,
                checkout=self.checkout,
                snapshot_root=self.root / "snapshots",
            )
        corrupted = bytearray(archive)
        corrupted[-2] ^= 1
        with self.assertRaises(AiLinkError):
            install_memory_archive(
                bytes(corrupted),
                task_id=task_id,
                checkout=self.checkout,
                snapshot_root=self.root / "snapshots-2",
            )


class PolicyIntegrationTests(TempCase):
    def test_implement_defaults_to_project_native_memory_and_review_stays_clean(self):
        engine = self.engine()
        implement = self.submit(engine).task
        self.assertEqual(implement.packet["memory_policy"], "project_readonly")
        review = self.submit(engine, mode="review", prompt="Review the diff.").task
        self.assertEqual(review.packet["memory_policy"], "clean")

    def test_a_review_may_not_opt_into_private_memory(self):
        engine = self.engine()
        with self.assertRaises(AiLinkError) as raised:
            self.submit(
                engine, mode="review", prompt="Review it.", memory_policy="project_readonly"
            )
        self.assertIn("stateless", str(raised.exception))

    def test_a_non_claude_target_may_not_bind_memory(self):
        engine = self.engine()
        with self.assertRaises(AiLinkError):
            self.submit(
                engine,
                mode="ask",
                prompt="Ask Codex.",
                target_agent="codex",
                target_host=CODEX_MAC,
                source_host=COORDINATOR,
                memory_policy="project_readonly",
            )

    def test_absent_memory_still_completes_and_says_so(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        engine.execute(claimed.task_id, self.coordinator_executor())
        state = engine.task(claimed.task_id)
        self.assertEqual(state.memory["status"], "unavailable")
        self.assertEqual(state.status, "completed")
        self.assertIn("unavailable", state.result["memory_disclosure"])


class RepositoryInstructionTests(TempCase):
    def test_repository_instructions_are_disclosed_by_hash_not_copied(self):
        (self.checkout / "AGENTS.md").write_text("rules\n", encoding="utf-8")
        (self.checkout / ".claude" / "rules").mkdir(parents=True)
        (self.checkout / ".claude" / "rules" / "network.md").write_text("net\n", encoding="utf-8")
        found = repository_instructions(self.checkout)
        names = {entry["path"] for entry in found}
        self.assertEqual(names, {"AGENTS.md", ".claude/rules"})
        for entry in found:
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")


class DiscoveryTests(TempCase):
    def test_the_encoding_matches_the_claude_project_layout(self):
        self.assertEqual(
            ClaudeProjectMemory.encode(Path("/home/agent/workspaces/demo-build")),
            "-home-agent-workspaces-demo-build",
        )
        self.assertEqual(
            ClaudeProjectMemory.encode(Path("/home/agent/workspaces/demo/.claude/worktrees/a")),
            "-home-agent-workspaces-demo--claude-worktrees-a",
        )

    def test_a_worktree_path_does_not_inherit_the_checkout_memory(self):
        self.memory_file(self.checkout, "MEMORY.md", "- [O](o.md)\n")
        provider = ClaudeProjectMemory(self.claude_home)
        self.assertIsNotNone(provider.locate(self.checkout))
        self.assertIsNone(provider.locate(self.worktree_root / "abcdef"))

    def test_a_symlinked_memory_directory_is_refused(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        encoded = ClaudeProjectMemory.encode(self.checkout)
        project = self.claude_home / "projects" / encoded
        project.mkdir(parents=True)
        (project / "memory").symlink_to(elsewhere)
        self.assertIsNone(ClaudeProjectMemory(self.claude_home).locate(self.checkout))


if __name__ == "__main__":
    unittest.main()
