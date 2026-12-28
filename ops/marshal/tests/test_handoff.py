"""A semantic handoff reconstructs work from a checkpoint and applies the
transferred files only inside the receiving task's worktree.
"""

from __future__ import annotations

import json
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, COORDINATOR_GROK, MAC_CODEX
from fleet_marshal.errors import AiLinkError, UsageError
from fleet_marshal.handoff import (
    MAX_UNTRACKED_FILE_BYTES,
    Bundle,
    build_handoff_archive,
    collect_bundle,
    handoff_metadata,
    parse_checkpoint,
    validate_bundle_document,
    validate_handoff_archive,
)
from fleet_marshal.kz_capability import delegated_base_transfer_allowed
from fleet_marshal.lanes import SERVED_LIVE_LANES
from fleet_marshal.registry import load_registry
from fleet_marshal.util import new_task_id, sha256

from .harness import configure_owner_checkout, CLI, GitRepoCase, PACKAGE_ROOT
from .test_endpoints import RESTORE


ALINK = PACKAGE_ROOT / "bin" / "alink"
HANDOFF_CLI = Path(__file__).resolve().with_name("handoff_cli.py")
REQUIRES_COORDINATOR_GROK = unittest.skipUnless(
    COORDINATOR_GROK in SERVED_LIVE_LANES,
    "installation profile has no coordinator Grok review lane",
)


def checkpoint_document(**overrides) -> bytes:
    document = {
        "schema_version": 1,
        "goal": "Make the advisor list paginate.",
        "constraints": "No schema change.",
        "done": "Added the page-size constant and a failing test.",
        "remaining": "Wire the cursor through the query layer.",
        "next_step": "Start at src/advisors/query.ts, the TODO on line 40.",
        "repo": "demo",
        "base_sha": "a" * 40,
        "head_sha": "b" * 40,
        "branch": "feat/pagination",
        "plan": "1. cursor 2. tests 3. docs",
        "source_thread_id": "01J8ZC3QK9",
        "artifacts": [],
    }
    document.update(overrides)
    return json.dumps(document).encode("utf-8")


class CheckpointTests(unittest.TestCase):
    def test_a_complete_checkpoint_becomes_a_readable_task(self):
        checkpoint = parse_checkpoint(checkpoint_document())
        prompt = checkpoint.prompt()
        self.assertIn("semantic handoff", prompt)
        self.assertIn("Make the advisor list paginate", prompt)
        self.assertIn("Wire the cursor", prompt)
        self.assertIn("01J8ZC3QK9", prompt)
        # It says plainly that this is not the same conversation.
        self.assertIn("you do not share its history", prompt)
        self.assertIn("audit only", prompt)

    def test_the_originating_thread_is_metadata_not_a_claim_of_continuity(self):
        checkpoint = parse_checkpoint(checkpoint_document())
        metadata = handoff_metadata(checkpoint, Bundle(base_sha="a" * 40))
        self.assertEqual(metadata["kind"], "semantic_handoff")
        self.assertEqual(metadata["source_thread_id"], "01J8ZC3QK9")

    def test_a_missing_field_is_refused(self):
        for field in ("goal", "done", "remaining", "next_step", "repo", "base_sha"):
            document = json.loads(checkpoint_document())
            del document[field]
            with self.assertRaises(AiLinkError, msg=field):
                parse_checkpoint(json.dumps(document).encode())

    def test_artifact_digest_must_be_a_real_lowercase_sha256(self):
        with self.assertRaises(UsageError):
            parse_checkpoint(
                checkpoint_document(artifacts=[{"path": "report.md", "sha256": "x" * 64}])
            )

    def test_an_empty_or_oversized_checkpoint_is_refused(self):
        with self.assertRaises(UsageError):
            parse_checkpoint(b"   ")
        with self.assertRaises(UsageError):
            parse_checkpoint(checkpoint_document(goal="x" * (256 * 1024)))

    def test_checkpoint_content_is_not_secret_scanned(self):
        # Build the credential-shaped value at runtime to keep it out of the source.
        fake = "exported GITHUB_" + "TOKEN=ghp_" + "abcdefghijklmnopqrstuvwx"
        self.assertEqual(parse_checkpoint(checkpoint_document(done=fake)).done, fake)

    def test_a_malformed_revision_is_refused(self):
        for field in ("base_sha", "head_sha"):
            with self.assertRaises(UsageError):
                parse_checkpoint(checkpoint_document(**{field: "HEAD"}))


class BundleTests(GitRepoCase):
    def test_a_clean_tree_produces_an_empty_bundle(self):
        bundle = collect_bundle(
            repo_path=self.checkout, base_sha=self.base_sha, patch=b"", untracked_paths=[]
        )
        self.assertTrue(bundle.is_empty)
        self.assertEqual(bundle.summary()["untracked_files"], 0)

    def test_tracked_and_untracked_work_both_travel(self):
        (self.checkout / "README.md").write_text("changed\n", encoding="utf-8")
        (self.checkout / "notes.md").write_text("new file\n", encoding="utf-8")
        patch = subprocess.run(
            ["git", "-C", str(self.checkout), "diff", "--binary", self.base_sha],
            capture_output=True,
            check=False,
        ).stdout
        bundle = collect_bundle(
            repo_path=self.checkout,
            base_sha=self.base_sha,
            patch=patch,
            untracked_paths=["notes.md"],
        )
        self.assertGreater(len(bundle.patch), 0)
        self.assertEqual([entry["path"] for entry in bundle.untracked], ["notes.md"])
        self.assertEqual(bundle.untracked[0]["sha256"], sha256(b"new file\n"))

    def test_a_binary_change_survives_as_a_binary_patch(self):
        blob = bytes(range(256)) * 4
        (self.checkout / "logo.bin").write_bytes(blob)
        self.git("add", "logo.bin")
        self.git("commit", "-m", "add binary")
        base = self.git("rev-parse", "HEAD").strip()
        (self.checkout / "logo.bin").write_bytes(blob[::-1])
        patch = subprocess.run(
            ["git", "-C", str(self.checkout), "diff", "--binary", base],
            capture_output=True,
            check=False,
        ).stdout
        self.assertIn(b"GIT binary patch", patch)
        bundle = collect_bundle(
            repo_path=self.checkout, base_sha=base, patch=patch, untracked_paths=[]
        )
        restored = validate_bundle_document(bundle.to_json())
        self.assertEqual(restored["patch"], patch)

    def test_a_symlink_is_never_carried(self):
        (self.checkout / "link.md").symlink_to("/etc/hostname")
        with self.assertRaises(UsageError) as raised:
            collect_bundle(
                repo_path=self.checkout,
                base_sha=self.base_sha,
                patch=b"",
                untracked_paths=["link.md"],
            )
        self.assertIn("symlink", str(raised.exception))

    def test_an_escaping_path_is_refused(self):
        for hostile in ("../outside.md", "/etc/passwd", "a/../../b"):
            with self.assertRaises(AiLinkError, msg=hostile):
                collect_bundle(
                    repo_path=self.checkout,
                    base_sha=self.base_sha,
                    patch=b"",
                    untracked_paths=[hostile],
                )

    def test_an_oversized_untracked_file_is_refused(self):
        (self.checkout / "huge.bin").write_bytes(b"x" * (MAX_UNTRACKED_FILE_BYTES + 1))
        with self.assertRaises(UsageError) as raised:
            collect_bundle(
                repo_path=self.checkout,
                base_sha=self.base_sha,
                patch=b"",
                untracked_paths=["huge.bin"],
            )
        self.assertIn("over the", str(raised.exception))

    def test_uncommitted_content_is_not_secret_scanned(self):
        (self.checkout / ".env.local").write_text(
            "SERVICE_ROLE_" + "KEY=" + "abcdefghijklmnopqrstuvwxyz\n",
            encoding="utf-8",
        )
        bundle = collect_bundle(
            repo_path=self.checkout,
            base_sha=self.base_sha,
            patch=b"",
            untracked_paths=[".env.local"],
        )
        self.assertEqual(len(bundle.untracked), 1)

    def test_model_client_state_is_refused_even_when_it_contains_no_secret_pattern(self):
        private = self.checkout / ".codex" / "sessions" / "rollout.jsonl"
        private.parent.mkdir(parents=True)
        private.write_text('{"harmless-looking":"transcript"}\n', encoding="utf-8")
        with self.assertRaises(UsageError) as raised:
            collect_bundle(
                repo_path=self.checkout,
                base_sha=self.base_sha,
                patch=b"",
                untracked_paths=[".codex/sessions/rollout.jsonl"],
            )
        self.assertIn("model-client state", str(raised.exception))

    def test_private_agent_path_in_a_tracked_patch_is_refused(self):
        patch = (
            b"diff --git a/.claude/projects/x.jsonl b/.claude/projects/x.jsonl\n"
            b"--- a/.claude/projects/x.jsonl\n+++ b/.claude/projects/x.jsonl\n"
        )
        with self.assertRaises(UsageError):
            collect_bundle(
                repo_path=self.checkout,
                base_sha=self.base_sha,
                patch=patch,
                untracked_paths=[],
            )

    def test_a_tampered_bundle_document_is_refused_on_receipt(self):
        bundle = collect_bundle(
            repo_path=self.checkout,
            base_sha=self.base_sha,
            patch=b"diff --git a/x b/x\n",
            untracked_paths=[],
        )
        document = bundle.to_json()
        validate_bundle_document(dict(document))
        for broken in (
            {**document, "patch_sha256": "0" * 64},
            {**document, "patch_bytes": 999},
            {**document, "base_sha": "not-a-sha"},
            {**document, "schema_version": 2},
        ):
            with self.assertRaises(AiLinkError):
                validate_bundle_document(broken)


class HandoffArchiveTests(unittest.TestCase):
    def archive(self):
        task_id = new_task_id()
        checkpoint = parse_checkpoint(checkpoint_document())
        bundle = Bundle(
            base_sha="a" * 40,
            patch=b"",
            untracked=[
                {
                    "path": "notes.md",
                    "data": b"next step\n",
                    "sha256": sha256(b"next step\n"),
                    "bytes": len(b"next step\n"),
                }
            ],
        )
        return task_id, build_handoff_archive(
            task_id=task_id, checkpoint=checkpoint, bundle=bundle
        )

    def test_archive_is_deterministic_and_binds_task_checkpoint_and_tree(self):
        task_id, first = self.archive()
        checkpoint = parse_checkpoint(checkpoint_document())
        bundle = Bundle(
            base_sha="a" * 40,
            untracked=[
                {
                    "path": "notes.md",
                    "data": b"next step\n",
                    "sha256": sha256(b"next step\n"),
                    "bytes": len(b"next step\n"),
                }
            ],
        )
        second = build_handoff_archive(task_id=task_id, checkpoint=checkpoint, bundle=bundle)
        self.assertEqual(first.data, second.data)
        self.assertEqual(first.receipt(), second.receipt())
        decoded = validate_handoff_archive(
            first.data, expected_task_id=task_id, expected_blob_sha256=first.blob_sha256
        )
        self.assertEqual(decoded["bundle_sha256"], first.bundle_sha256)
        self.assertEqual(decoded["tree_sha256"], first.tree_sha256)
        self.assertEqual(decoded["checkpoint"].goal, "Make the advisor list paginate.")

    def test_archive_is_task_fenced(self):
        _task_id, archive = self.archive()
        with self.assertRaises(AiLinkError):
            validate_handoff_archive(archive.data, expected_task_id=new_task_id())

    def test_any_tampering_is_rejected_even_if_json_remains_valid(self):
        _task_id, archive = self.archive()
        document = json.loads(archive.data)
        document["working_tree"]["bundle"]["untracked"][0]["content_base64"] = "eA=="
        tampered = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
        with self.assertRaises(AiLinkError):
            validate_handoff_archive(tampered)

    def test_archive_contains_no_capture_time_or_client_credentials(self):
        _task_id, archive = self.archive()
        document = json.loads(archive.data)
        self.assertNotIn("captured_at", document)
        self.assertNotIn("credentials", archive.data.decode().lower())


class RestoreTests(GitRepoCase):
    """The receiving side: reconstruct exactly, or refuse."""

    def worktree_at(self, base: str) -> Path:
        target = self.root / "task-worktree"
        self.git("worktree", "add", "--no-track", "-b", "ai-link/test", str(target), base)
        return target

    def restore(self, worktree: Path, document: dict) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(RESTORE), str(worktree)],
            env={**os.environ, "HOME": str(self.test_home),
                 "AI_LINK_PACKAGE_ROOT": str(PACKAGE_ROOT), "AI_LINK_PACKAGE_NAME": "fleet_marshal"},
            input=json.dumps(document).encode(),
            capture_output=True,
            check=False,
        )

    def bundle_for(self, base: str, untracked: list[str]) -> dict:
        patch = subprocess.run(
            ["git", "-C", str(self.checkout), "diff", "--binary", base],
            capture_output=True,
            check=False,
        ).stdout
        return collect_bundle(
            repo_path=self.checkout, base_sha=base, patch=patch, untracked_paths=untracked
        ).to_json()

    def test_the_worktree_is_reconstructed_exactly(self):
        (self.checkout / "README.md").write_text("changed on the Mac\n", encoding="utf-8")
        (self.checkout / "notes.md").write_text("scratch\n", encoding="utf-8")
        document = self.bundle_for(self.base_sha, ["notes.md"])
        worktree = self.worktree_at(self.base_sha)

        result = self.restore(worktree, document)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(
            (worktree / "README.md").read_text(encoding="utf-8"), "changed on the Mac\n"
        )
        self.assertEqual((worktree / "notes.md").read_text(encoding="utf-8"), "scratch\n")
        # Nothing was committed for the owner: the tree is dirty on purpose.
        status = subprocess.run(
            ["git", "-C", str(worktree), "status", "--porcelain=v1"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        self.assertIn("README.md", status)
        head = subprocess.run(
            ["git", "-C", str(worktree), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        self.assertEqual(head, self.base_sha)

    def test_the_source_checkout_and_main_are_never_mutated(self):
        (self.checkout / "README.md").write_text("changed\n", encoding="utf-8")
        document = self.bundle_for(self.base_sha, [])
        before_main = self.git("rev-parse", "main").strip()
        worktree = self.worktree_at(self.base_sha)
        self.restore(worktree, document)
        self.assertEqual(self.git("rev-parse", "main").strip(), before_main)
        self.assertEqual(
            (self.checkout / "README.md").read_text(encoding="utf-8"),
            "changed\n",
            "the source working tree is left exactly as it was",
        )

    def test_a_bundle_against_a_different_base_is_refused(self):
        (self.checkout / "README.md").write_text("changed\n", encoding="utf-8")
        self.git("commit", "-am", "second")
        second = self.git("rev-parse", "HEAD").strip()
        document = self.bundle_for(self.base_sha, [])
        worktree = self.worktree_at(second)
        result = self.restore(worktree, document)
        self.assertEqual(result.returncode, 69)
        self.assertIn(b"corruption, not a merge", result.stderr)

    def test_a_dirty_target_worktree_is_refused(self):
        (self.checkout / "README.md").write_text("changed\n", encoding="utf-8")
        document = self.bundle_for(self.base_sha, [])
        worktree = self.worktree_at(self.base_sha)
        (worktree / "unexpected.txt").write_text("someone else was here\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(worktree), "add", "-A"], check=False, capture_output=True)
        result = self.restore(worktree, document)
        self.assertEqual(result.returncode, 69)
        self.assertIn(b"not clean", result.stderr)

    def test_a_patch_that_does_not_apply_fails_loudly(self):
        worktree = self.worktree_at(self.base_sha)
        document = {
            "schema_version": 1,
            "base_sha": self.base_sha,
            "patch_base64": __import__("base64")
            .b64encode(b"diff --git a/nope.txt b/nope.txt\n--- a/nope.txt\n+++ b/nope.txt\n@@ -1 +1 @@\n-a\n+b\n")
            .decode(),
            "patch_sha256": "0" * 64,
            "patch_bytes": 0,
            "untracked": [],
        }
        result = self.restore(worktree, document)
        self.assertEqual(result.returncode, 70)
        self.assertIn(b"did not apply cleanly", result.stderr)

    def test_an_escaping_untracked_path_is_refused_on_the_receiving_side(self):
        worktree = self.worktree_at(self.base_sha)
        import base64

        for hostile in ("../escape.txt", "/etc/passwd", "a/../../b.txt"):
            document = {
                "schema_version": 1,
                "base_sha": self.base_sha,
                "patch_base64": "",
                "patch_sha256": sha256(b""),
                "patch_bytes": 0,
                "untracked": [
                    {
                        "path": hostile,
                        "sha256": sha256(b"x"),
                        "bytes": 1,
                        "content_base64": base64.b64encode(b"x").decode(),
                    }
                ],
            }
            result = self.restore(worktree, document)
            self.assertEqual(result.returncode, 65, hostile)
            self.assertIn(b"unsafe untracked path", result.stderr)

    def test_an_existing_file_is_never_overwritten(self):
        import base64

        worktree = self.worktree_at(self.base_sha)
        document = {
            "schema_version": 1,
            "base_sha": self.base_sha,
            "patch_base64": "",
            "patch_sha256": sha256(b""),
            "patch_bytes": 0,
            "untracked": [
                {
                    "path": "README.md",
                    "sha256": sha256(b"replacement\n"),
                    "bytes": 12,
                    "content_base64": base64.b64encode(b"replacement\n").decode(),
                }
            ],
        }
        result = self.restore(worktree, document)
        self.assertEqual(result.returncode, 65)
        self.assertIn(b"refusing to overwrite", result.stderr)

    def test_restoring_twice_is_refused_rather_than_doubled(self):
        (self.checkout / "README.md").write_text("changed\n", encoding="utf-8")
        document = self.bundle_for(self.base_sha, [])
        worktree = self.worktree_at(self.base_sha)
        self.assertEqual(self.restore(worktree, document).returncode, 0)
        second = self.restore(worktree, document)
        self.assertEqual(second.returncode, 69, "the tree is dirty now; a second apply is refused")


class HandoffCliCase(GitRepoCase):
    agent_socket: Path | None = None

    def setUp(self) -> None:
        super().setUp()
        self.cli_config = self.test_home / ".config/ai-link/config.json"
        self.cli_config.parent.mkdir(parents=True)

    def write_cli_config(self, **overrides) -> None:
        value = {
            "schema_version": 1,
            "state_dir": str(self.state_dir),
            "registry": str(self.registry_path),
            "trust_environment": False,
            **overrides,
        }
        self.cli_config.write_text(json.dumps(value) + "\n", encoding="utf-8")
        self.cli_config.chmod(0o600)

    def run_fixture_cli(
        self,
        script: Path,
        *args: str,
        input_bytes: bytes = b"",
        cwd: Path | None = None,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        overrides = env_extra or {}
        self.assertLessEqual(overrides.keys(), {
            "AI_LINK_TASK_ID", "AI_LINK_AGENT_SOCKET", "AI_LINK_DYNAMIC_MODELS",
        })
        return subprocess.run(
            [
                sys.executable, "-I", "-B", str(HANDOFF_CLI),
                str(self.root), str(self.cli_config), str(self.agent_socket or ""),
                str(script), *args,
            ],
            input=input_bytes,
            capture_output=True,
            env={
                "HOME": str(self.test_home),
                "PATH": os.defpath,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                **overrides,
            },
            cwd=str(cwd or self.checkout),
            check=False,
        )

    def run_cli(
        self,
        *args: str,
        check: bool = False,
        env: dict[str, str] | None = None,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess:
        result = self.run_fixture_cli(CLI, *args, cwd=cwd, env_extra=env)
        stdout, stderr = result.stdout.decode(), result.stderr.decode()
        if check and result.returncode:
            self.fail(f"ai-link {' '.join(args)} failed: {stderr}")
        return subprocess.CompletedProcess(result.args, result.returncode, stdout, stderr)


class LeaveCommandTests(HandoffCliCase):
    """`alink leave` end to end with a local ledger fixture."""

    def setUp(self) -> None:
        super().setUp()
        self.write_cli_config()

    def leave(self, document: bytes) -> subprocess.CompletedProcess:
        return self.run_fixture_cli(ALINK, "leave", input_bytes=document)

    def document(self, **overrides) -> bytes:
        values = {
            "repo": "demo",
            "base_sha": self.base_sha,
            "head_sha": self.base_sha,
            "branch": "main",
        }
        values.update(overrides)
        return checkpoint_document(**values)

    def test_a_clean_leave_creates_a_handoff_task_and_returns_immediately(self):
        result = self.leave(self.document())
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        output = result.stdout.decode()
        self.assertIn("semantic handoff", output)
        self.assertIn(MAC_CODEX, output)
        self.assertIn("prepared", output)

    def test_a_dirty_leave_carries_the_work_beside_the_task(self):
        witness = configure_owner_checkout(self.checkout, self.root / "owner-hooks")
        (self.checkout / "README.md").write_text("uncommitted\n", encoding="utf-8")
        (self.checkout / "scratch.md").write_text("untracked\n", encoding="utf-8")
        ignore = self.test_home / ".config/git/ignore"
        ignore.parent.mkdir()
        ignore.write_text("**/.claude/settings.local.json\n")
        private = self.checkout / ".claude/settings.local.json"
        private.parent.mkdir(exist_ok=True)
        private.write_text("{}")
        result = self.leave(self.document())
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"untracked file", result.stdout)

        handoffs = list((self.state_dir / "handoffs").iterdir())
        self.assertEqual(len(handoffs), 1)
        bundle = json.loads((handoffs[0] / "bundle.json").read_text())
        self.assertGreater(bundle["patch_bytes"], 0)
        self.assertEqual([entry["path"] for entry in bundle["untracked"]], ["scratch.md"])
        metadata = json.loads((handoffs[0] / "handoff.json").read_text())
        self.assertEqual(metadata["kind"], "semantic_handoff")
        self.assertEqual(metadata["source_thread_id"], "01J8ZC3QK9")
        self.assertFalse(witness.exists())

    def test_the_ledger_records_the_task_but_not_the_payload(self):
        (self.checkout / "scratch.md").write_text("untracked content\n", encoding="utf-8")
        self.leave(self.document())
        ledger = (self.state_dir / "ledger.jsonl").read_text(encoding="utf-8")
        self.assertIn("semantic handoff", ledger)
        self.assertNotIn("untracked content", ledger)

    def test_a_stale_checkpoint_is_refused(self):
        result = self.leave(self.document(head_sha="c" * 40))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"write a fresh one", result.stderr)

    def test_a_checkpoint_for_another_repository_is_refused(self):
        result = self.leave(self.document(repo="something-else"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"this directory is demo", result.stderr)

    def test_the_leaving_session_cannot_approve_its_own_handoff(self):
        result = self.leave(self.document())
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"handoff uploaded durably", result.stdout)
        # The task exists and is waiting for the owner, not running.
        status = self.run_cli("status", "--json", check=True)
        listed = json.loads(status.stdout)
        self.assertEqual([task["status"] for task in listed], ["prepared"])
        self.assertEqual(listed[0]["source"], f"codex@{COORDINATOR}")
        task, = listed
        self.assertIn(f"marshal approve {task['task_id']} --sha {task['packet_sha256']}",
                      result.stdout.decode())

    def test_leave_from_a_linked_worktree_uses_that_exact_tree(self):
        linked = self.root / "linked-worktree"
        self.git("worktree", "add", "-b", "feature/linked", str(linked), self.base_sha)
        (linked / "README.md").write_text("linked change\n", encoding="utf-8")
        document = self.document(branch="feature/linked")
        result = self.run_fixture_cli(ALINK, "leave", input_bytes=document, cwd=linked)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        handoff = next((self.state_dir / "handoffs").iterdir())
        bundle = json.loads((handoff / "bundle.json").read_text())
        self.assertGreater(bundle["patch_bytes"], 0)
        self.assertIn("linked change", __import__("base64").b64decode(bundle["patch_base64"]).decode())


class WrapperTests(HandoffCliCase):
    def setUp(self) -> None:
        super().setUp()
        # Exercise the installed family protocol, not the removed development
        # `submit --actor claude --delegate-authorize` special case.
        path = PACKAGE_ROOT / "install/controld.py"
        loader = importlib.machinery.SourceFileLoader(
            f"fleet_marshal_handoff_controld_{id(self)}", str(path)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        self.controld = importlib.util.module_from_spec(spec)
        sys.modules[loader.name] = self.controld
        loader.exec_module(self.controld)
        self.fixture_principal = f"claude@{COORDINATOR}"
        self.controld._standing_principal = lambda _uid: self.fixture_principal
        # Serving in-process must also avoid installed socket defaults.
        blob_client = self.controld.BlobClient
        self.controld.BlobClient = lambda: blob_client(self.root / "blob.sock")
        self.controld.notify_systemd_ready = lambda: False
        self.agent_db = self.root / "agent-control.sqlite3"
        self.agent_socket = self.root / "agent.sock"
        self.control_socket = self.root / "control.sock"
        self._start_agent_fixture()
        self.addCleanup(self._stop_agent_fixture)
        self.write_cli_config(
            state_dir=str(self.root / "agent-client"),
            client_role="claude",
            control={"backend": "agent-only"},
            agent={
                "transport": "unix",
                "socket": str(self.agent_socket),
                "server_bound": True,
            },
        )

    def _start_agent_fixture(self) -> None:
        base_store = self.controld.ControlStore
        fixture_cgroup = sha256(
            f"handoff-manual-session:{id(self)}".encode("ascii")
        )
        mac_session_namespace = sha256(
            f"handoff-mac-relay-session:{id(self)}".encode("ascii")
        )

        def attest(draft):
            checkout = Path(draft["repo_path"])
            dirty = bool(
                subprocess.check_output(
                    [
                        "git", "-C", str(checkout), "status", "--porcelain=v1",
                        "--untracked-files=all",
                    ]
                )
            )
            return {
                "ok": True,
                "host": draft["source_host"],
                "checked_at": "2026-08-20T00:00:00Z",
                "checks": [
                    {"name": "fixture_registered_checkout", "ok": True, "detail": ""},
                    {"name": "fixture_exact_base", "ok": True, "detail": ""},
                ],
                "facts": {
                    "repo": draft["repo"],
                    "repo_path": draft["repo_path"],
                    "registered_identity": draft["repo_identity"],
                    "canonical_remote": draft["repo_identity"],
                    "base_sha": draft["base_sha"],
                    "base_sha_present": True,
                    "mode": draft["mode"],
                    "branch": draft["branch"],
                    "worktree_dirty": dirty,
                    # Mirrors the broker-authorized source endpoint path.
                    "source_snapshot_policy": getattr(self, "source_snapshot_policy", "exact-base-unchanged"),
                },
            }

        class FixtureControlStore(base_store):
            def __init__(self, *args, **kwargs):
                kwargs.setdefault("agent_source_attestor", attest)
                super().__init__(*args, **kwargs)

            @staticmethod
            def _manual_process_binding(_peer_pid):
                # Production derives these bytes from SO_PEERCRED + procfs.
                # The source fixture runs on macOS, so give every test case one
                # stable, server-owned manual-session identity instead of
                # weakening the backend to accept an absent namespace.
                return (4242, "fixture-start", fixture_cgroup)

        self.controld.ControlStore = FixtureControlStore
        parse_agent_request = self.controld.parse_agent_request

        def parse_fixture_agent_request(raw):
            request = parse_agent_request(raw)
            intent = request.get("request", {}).get("intent", {})
            if (
                self.fixture_principal == f"codex@{CODEX_MAC}"
                and request.get("op") == "submit_prepared"
                and isinstance(intent, dict)
                and intent.get("standing_root") is True
                and intent.get("parent_task_id") is None
            ):
                # The installed root-owned macOS relay injects this value after
                # accepting the local frame; it is never a provider field.
                request["server_session_namespace"] = mac_session_namespace
            return request

        self.controld.parse_agent_request = parse_fixture_agent_request
        self.agent_stop = threading.Event()
        self.agent_thread = threading.Thread(
            target=self.controld.serve,
            args=(self.control_socket, self.agent_db),
            kwargs={
                "agent_socket_path": self.agent_socket,
                "agent_key": b"k" * 32,
                "agent_group_gid": os.getgid(),
                "resolve_uid": lambda _connection: (
                    os.getpid(), os.getuid(), os.getgid()
                ),
                "stop": self.agent_stop,
                "registry": load_registry(self.registry_path),
            },
            daemon=True,
        )
        self.agent_thread.start()
        deadline = time.time() + 5
        while not self.agent_socket.exists() and time.time() < deadline:
            time.sleep(0.01)
        self.assertTrue(self.agent_socket.exists(), "agent fixture did not bind")

    def _stop_agent_fixture(self) -> None:
        self.agent_stop.set()
        self.agent_thread.join(timeout=3)

    def run_alink(
        self,
        *args: str,
        answer: str = "",
        cwd: Path | None = None,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        return self.run_fixture_cli(
            ALINK, *args, input_bytes=answer.encode(), cwd=cwd, env_extra=env_extra,
        )

    def claude_parent(self) -> dict:
        result = self.run_alink(
            "consult", "claude", "Coordinate the bounded parent task."
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        return next(task for task in self.active_tasks() if task["task_id"] == task_id)

    def active_tasks(self) -> list[dict]:
        store = self.controld.ControlStore(self.agent_db)
        try:
            return [state.summary() for state in store.agent_states().values()]
        finally:
            store.close()

    def test_the_wrapper_knows_the_verbs_the_owner_needs(self):
        output = self.run_alink("--help").stdout.decode()
        for verb in (
            "claude",
            "codex",
            "codex-implement",
            "grok",
            "consult",
            "delegate",
            "children",
            "list",
            "watch",
            "get",
            "cancel",
            "leave",
        ):
            self.assertIn(verb, output)

    def test_an_unknown_verb_is_refused_with_the_usage(self):
        result = self.run_alink("deploy")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"unknown command", result.stderr)

    def test_ambient_managed_environment_cannot_redirect_submission(self):
        with tempfile.TemporaryDirectory() as outside:
            with patch.dict(os.environ, {
                "AI_LINK_AGENT_SOCKET": str(Path(outside) / "run/ai-link/agent.sock"),
                "AI_LINK_TASK_ID": "task-00000000-0000-4000-8000-000000000000",
                "AI_LINK_REGISTRY": str(Path(outside) / "etc/ai-link/registry.json"),
            }):
                task = self.claude_parent()
        self.assertIsNone(task["parent_task_id"])

    def test_an_explicit_external_agent_socket_is_refused_before_submission(self):
        with tempfile.TemporaryDirectory() as outside:
            result = self.run_alink(
                "delegate", "codex", "Exercise the fixture socket guard.",
                "--scope", "ops/marshal/bin/alink",
                env_extra={"AI_LINK_AGENT_SOCKET": str(Path(outside) / "run/ai-link/agent.sock")},
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"AI_LINK_AGENT_SOCKET is outside the temporary directory", result.stderr)
        self.assertEqual(self.active_tasks(), [])

    def test_an_external_config_is_refused_before_submission(self):
        with tempfile.TemporaryDirectory() as outside:
            external_config = Path(outside) / "etc/ai-link/config.json"
            external_config.parent.mkdir(parents=True)
            external_config.write_bytes(self.cli_config.read_bytes())
            self.cli_config.unlink()
            self.cli_config.symlink_to(external_config)
            result = self.run_alink("consult", "codex", "Exercise the fixture config guard.")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"config is outside the temporary directory", result.stderr)
        self.assertEqual(self.active_tasks(), [])

    def test_a_command_transport_is_refused_before_submission(self):
        self.write_cli_config(
            client_role="claude",
            control={"backend": "agent-only"},
            agent={"transport": "command", "command": ["/usr/bin/false"], "server_bound": True},
        )
        result = self.run_alink("consult", "codex", "Exercise the fixture transport guard.")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"config does not select a Unix agent socket", result.stderr)
        self.assertEqual(self.active_tasks(), [])

    def test_a_submission_infers_the_project_and_the_base_commit(self):
        result = self.run_alink("codex", "Review the comparator.", answer="n")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        output = result.stdout.decode()
        self.assertIn(MAC_CODEX, output)
        task_id = output.split()[0]
        task = next(task for task in self.active_tasks() if task["task_id"] == task_id)
        self.assertEqual(task["base_sha"], self.base_sha)
        # No SSH command, no hash for the owner to copy by hand.
        self.assertNotIn("ssh", output)
        self.assertNotIn("--sha", output)

    def test_codex_still_means_read_only_review(self):
        result = self.run_alink("codex", "Review the comparator.", answer="n")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task = self.active_tasks()[0]
        self.assertEqual(task["mode"], "review")
        self.assertEqual(task["target"], f"codex@{CODEX_MAC}")
        self.assertIsNone(task["parent_task_id"])

    def test_claude_delegates_a_child_codex_implementation_without_second_approval(self):
        parent = self.claude_parent()
        result = self.run_alink(
            "codex-implement",
            "Implement the bounded fix and its tests.",
            "--parent",
            parent["task_id"],
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"no owner approval required", result.stdout)
        self.assertIn(b"queues automatically after exact target preflight", result.stdout)
        self.assertNotIn(b"alink approve", result.stdout)

        child = next(
            task for task in self.active_tasks() if task["task_id"] != parent["task_id"]
        )
        self.assertEqual(child["status"], "prepared")
        self.assertEqual(child["mode"], "implement")
        self.assertEqual(child["lane"], MAC_CODEX)
        self.assertEqual(child["source"], f"claude@{COORDINATOR}")
        self.assertEqual(child["target"], f"codex@{CODEX_MAC}")
        self.assertEqual(child["parent_task_id"], parent["task_id"])
        self.assertEqual(child["delegation_depth"], 1)
        self.assertIsNone(child["approval"])
        self.assertEqual(child["run_authorization"]["authorized_by"], "claude")
        self.assertEqual(
            child["run_authorization"]["policy"], "domestic-inherited-v1"
        )
        self.assertTrue(child["branch"].startswith("ai-link/"))
        self.assertIsNotNone(child["worktree"])
        self.assertEqual(child["source_preflight"]["host"], COORDINATOR)
        self.assertIsNone(child["target_preflight"])
        states = self.controld.ControlStore(self.agent_db)
        try:
            self.assertTrue(
                delegated_base_transfer_allowed(states.agent_states()[child["task_id"]])
            )
        finally:
            states.close()

    def test_delegate_command_gets_inherited_authority_and_base_capability(self):
        (self.checkout / "local-only.txt").write_text("do not transfer\n")
        result = self.run_alink(
            "delegate",
            "codex",
            "Implement the same bounded change through ordinary submit.",
            "--scope",
            "src/exact-fix.py",
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        task = next(task for task in self.active_tasks() if task["task_id"] == task_id)
        self.assertEqual(task["run_authorization"]["authorized_by"], "claude")
        self.assertEqual(
            task["source_preflight"]["facts"]["source_snapshot_policy"], "exact-base-unchanged"
        )
        self.assertTrue(task["source_preflight"]["facts"]["worktree_dirty"])
        states = self.controld.ControlStore(self.agent_db)
        try:
            self.assertTrue(delegated_base_transfer_allowed(states.agent_states()[task_id]))
        finally:
            states.close()
        self.assertIsNone(task["approval"])

    def test_manual_claude_session_delegates_without_inventing_a_parent(self):
        result = self.run_alink("codex-implement", "Implement it.")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"root domestic task", result.stdout)
        task = self.active_tasks()[0]
        self.assertEqual(task["status"], "prepared")
        self.assertEqual(task["mode"], "implement")
        self.assertEqual(task["source"], f"claude@{COORDINATOR}")
        self.assertEqual(task["target"], f"codex@{CODEX_MAC}")
        self.assertEqual(task["lane"], MAC_CODEX)
        self.assertIsNone(task["parent_task_id"])
        self.assertEqual(task["delegation_depth"], 0)
        self.assertIsNone(task["approval"])
        self.assertEqual(task["run_authorization"]["authorized_by"], "claude")
        cached = self.root / "agent-client/agent-capabilities" / f"{task['task_id']}.cap"
        self.assertFalse(cached.exists())
        self.assertNotIn(b"agent_capability", result.stdout + result.stderr)

    def test_manual_mac_codex_consults_claude_without_inventing_a_parent(self):
        self.fixture_principal = f"codex@{CODEX_MAC}"
        config = self.cli_config
        value = json.loads(config.read_text(encoding="utf-8"))
        value["client_role"] = "codex"
        config.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
        config.chmod(0o600)
        result = self.run_alink(
            "consult", "claude", "Review the interface contract.", cwd=self.pro_checkout
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        task = next(task for task in self.active_tasks() if task["task_id"] == task_id)
        self.assertEqual(task["source"], f"codex@{CODEX_MAC}")
        self.assertEqual(task["target"], f"claude@{COORDINATOR}")
        self.assertEqual(task["mode"], "ask")
        self.assertIsNone(task["parent_task_id"])
        self.assertIsNone(task["approval"])

    def test_managed_task_id_is_authority_anchor_and_unrelated_parent_is_rejected(self):
        parent = self.claude_parent()
        inherited = {"AI_LINK_TASK_ID": parent["task_id"]}
        child_result = self.run_alink(
            "consult", "codex", "Review this exact family.", env_extra=inherited
        )
        self.assertEqual(child_result.returncode, 0, child_result.stderr.decode())
        child_id = child_result.stdout.decode().split()[0]
        child = next(task for task in self.active_tasks() if task["task_id"] == child_id)
        self.assertEqual(child["parent_task_id"], parent["task_id"])

        unrelated = "task-00000000-0000-4000-8000-000000000000"
        refused = self.run_alink(
            "consult", "claude", "Escape the family.", "--parent", unrelated,
            env_extra=inherited,
        )
        self.assertEqual(refused.returncode, 65)
        self.assertIn(b"outside this delegated task family", refused.stderr)
        self.assertEqual(len(self.active_tasks()), 2)

    def test_installed_ui_and_mcp_attach_review_and_remediation_to_exact_results(self):
        """The managed root stays the anchor while exact descendants form lineage."""
        from fleet_marshal.agent_client import AgentClient
        from fleet_marshal.broker import ControlLedger
        from fleet_marshal.engine import Engine
        from fleet_marshal.gates import FakeGate
        from fleet_marshal.ledger import Store
        from fleet_marshal.memory import ClaudeProjectMemory
        from fleet_marshal.topology import legacy_topology

        from .test_inherited_delegation import (
            FakeCas,
            InheritedAuthorityTests,
            StoreRunnerBackend,
        )
        from .session_loader import FAMILY_MCP, load

        parent = self.claude_parent()
        root_id = parent["task_id"]
        cas = FakeCas()
        authority = self.controld.ControlStore(
            self.agent_db,
            registry=load_registry(self.registry_path),
            agent_blobs=cas,
        )
        self.addCleanup(authority.close)
        backend = StoreRunnerBackend(authority, b"k" * 32)
        result_sha = "b" * 40
        exact_base = parent["base_sha"]
        engine = Engine(
            store=Store(self.root / "surface-lineage-runner"),
            ledger=ControlLedger(backend),
            control=backend,
            registry=load_registry(self.registry_path),
            git=self.fake_git(
                commits={exact_base, result_sha},
                head=exact_base,
                ancestry={result_sha: {exact_base, result_sha}},
            ),
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=FakeGate(True, "surface lineage capacity"),
            blob_client=cas,
            executor_id="surface-lineage-runner",
            topology=legacy_topology(),
        )

        self.target_preflight(engine, engine.task(root_id))
        engine.finalize_preauthorized(root_id)
        claimed_root = engine.claim(COORDINATOR_CLAUDE, task_id=root_id)
        self.assertIsNotNone(claimed_root)
        self.assertEqual(claimed_root.status, "claimed", claimed_root.summary())
        running = engine.execute(root_id, self.coordinator_executor(active=True))
        self.assertEqual(running.status, "running", running.detail)

        managed = {"AI_LINK_TASK_ID": root_id}
        implementation = self.run_alink(
            "delegate", "codex", "Implement the exact bounded change.",
            "--parent", root_id, "--scope", "ops/marshal",
            env_extra=managed,
        )
        self.assertEqual(implementation.returncode, 0, implementation.stderr.decode())
        implement_id = implementation.stdout.decode().split()[0]
        self.target_preflight(engine, engine.task(implement_id))
        engine.finalize_preauthorized(implement_id)
        self.assertIsNotNone(engine.claim(MAC_CODEX, task_id=implement_id))
        helper = InheritedAuthorityTests(
            "test_two_generations_are_authorized_and_linked_without_owner_approval"
        )
        completed = engine.execute(
            implement_id, helper.codex_implement_executor(engine, implement_id)
        )
        self.assertEqual(completed.status, "completed", completed.detail)
        self.assertEqual(engine.task(implement_id).result["result_sha"], result_sha)

        raw_client = AgentClient(socket_path=self.agent_socket)

        class ServerBinding:
            def call(self, operation, request=None, *, request_id=None):
                # The installed MCP reaches the same kernel-bound family
                # socket. No provider-readable bearer exists or is injected.
                return raw_client.call(
                    operation,
                    request,
                    request_id=request_id,
                )

        mcp = load(FAMILY_MCP, f"fleet_marshal_family_surface_lineage_{id(self)}")
        with patch.object(mcp, "_client", return_value=ServerBinding()), patch.dict(
            os.environ, managed, clear=False
        ):
            reviewed_response = mcp._call_tool(
                "consult",
                {
                    "target_agent": "claude",
                    "mode": "review",
                    "question": "Review the exact completed implementation.",
                    "parent_task_id": implement_id,
                    "scope": ["ops/marshal"],
                },
            )
            unrelated = "task-00000000-0000-4000-8000-000000000000"
            with self.assertRaisesRegex(
                AiLinkError, "outside this delegated task family"
            ):
                mcp._call_tool(
                    "consult",
                    {
                        "target_agent": "claude",
                        "question": "Escape the family.",
                        "parent_task_id": unrelated,
                    },
                )
        review_id = reviewed_response["task"]["task_id"]
        review_state = engine.task(review_id)
        self.assertEqual(review_state.packet["parent_task_id"], implement_id)
        self.assertEqual(review_state.packet["base_sha"], result_sha)
        self.target_preflight(engine, review_state)
        engine.finalize_preauthorized(review_id)
        claimed_review = engine.claim(COORDINATOR_CLAUDE, task_id=review_id)
        self.assertIsNotNone(claimed_review)
        reviewed = engine.execute(
            review_id, self.coordinator_executor(writes_for=claimed_review)
        )
        self.assertEqual(reviewed.status, "completed", reviewed.detail)

        remediation = self.run_alink(
            "delegate", "codex", "Apply the exact review remediation.",
            "--parent", review_id, "--scope", "ops/marshal",
            env_extra=managed,
        )
        self.assertEqual(remediation.returncode, 0, remediation.stderr.decode())
        remediation_id = remediation.stdout.decode().split()[0]
        remediation_state = engine.task(remediation_id)
        self.assertEqual(remediation_state.packet["parent_task_id"], review_id)
        self.assertEqual(remediation_state.packet["base_sha"], result_sha)
        self.assertEqual(remediation_state.packet["delegation_depth"], 3)
        self.assertEqual(engine.task(root_id).children[implement_id]["status"], "completed")
        self.assertEqual(
            engine.task(implement_id).children[review_id]["status"], "completed"
        )
        self.assertIn(remediation_id, engine.task(review_id).children)
        family_ids = {root_id, implement_id, review_id, remediation_id}
        self.assertFalse(
            any(
                record["event"] in {"approval_requested", "task_approved"}
                and record["task_id"] in family_ids
                for record in authority.records()
            )
        )

    def test_manual_server_binding_follows_direct_children_without_root_flag(self):
        parent = self.claude_parent()
        child_result = self.run_alink(
            "consult", "claude", "Review generation one.",
            "--parent", parent["task_id"],
        )
        self.assertEqual(child_result.returncode, 0, child_result.stderr.decode())
        child_id = child_result.stdout.decode().split()[0]
        sibling_result = self.run_alink(
            "consult", "codex", "Review generation two.",
            "--parent", parent["task_id"],
        )
        self.assertEqual(
            sibling_result.returncode, 0, sibling_result.stderr.decode()
        )
        sibling_id = sibling_result.stdout.decode().split()[0]
        status = self.run_cli("agent-status", sibling_id, "--json", check=True)
        self.assertEqual(json.loads(status.stdout)["task"]["task_id"], sibling_id)
        for task_id in (parent["task_id"], child_id, sibling_id):
            alias = self.root / "agent-client/agent-capabilities" / f"{task_id}.cap"
            self.assertFalse(alias.exists(), task_id)

        # A standing coordinator may attach remediation after a descendant is
        # terminal, but it cannot impersonate this still-active child provider.
        refused = self.run_alink(
            "consult", "codex", "Do not impersonate Claude.", "--parent", child_id
        )
        self.assertEqual(refused.returncode, 65)
        self.assertIn(b"completed descendant", refused.stderr)

    def test_agent_cannot_smuggle_general_approval_into_codex_implementation(self):
        parent = self.claude_parent()
        result = self.run_alink(
            "codex-implement",
            "Implement it.",
            "--parent",
            parent["task_id"],
            "--approve",
        )
        self.assertEqual(result.returncode, 77)
        self.assertIn(b"owner approval flags are not valid", result.stderr)
        self.assertEqual(len(self.active_tasks()), 1, "only the parent may exist")

    def test_codex_implementation_route_cannot_be_overridden(self):
        parent = self.claude_parent()
        result = self.run_alink(
            "codex-implement",
            "Implement it.",
            "--parent",
            parent["task_id"],
            "--mode",
            "review",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"not available", result.stderr)
        self.assertEqual(len(self.active_tasks()), 1)

    def test_codex_implementation_dedupe_contract_returns_one_child(self):
        parent = self.claude_parent()
        arguments = (
            "codex-implement", "Implement it.", "--parent", parent["task_id"],
            "--dedupe-key", "agent-selected-key",
        )
        first = self.run_alink(*arguments)
        second = self.run_alink(*arguments)
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        self.assertEqual(second.returncode, 0, second.stderr.decode())
        self.assertEqual(first.stdout.decode().split()[0], second.stdout.decode().split()[0])
        self.assertEqual(len(self.active_tasks()), 2)

        intentional = self.run_alink(
            "codex-implement", "Implement it.", "--parent", parent["task_id"],
            "--dedupe-key", "intentionally-distinct-key",
        )
        self.assertEqual(intentional.returncode, 0, intentional.stderr.decode())
        self.assertNotEqual(
            first.stdout.decode().split()[0], intentional.stdout.decode().split()[0]
        )
        self.assertEqual(len(self.active_tasks()), 3)

    def test_friendly_descendant_retry_gets_one_child_without_explicit_key(self):
        parent = self.claude_parent()
        inherited = {"AI_LINK_TASK_ID": parent["task_id"]}
        arguments = (
            "delegate", "codex", "Implement the exact scoped retry.",
            "--parent", parent["task_id"],
            "--scope", "ops/marshal/bin/alink",
            "--scope", "ops/marshal/tests",
        )
        first = self.run_alink(*arguments, env_extra=inherited)
        second = self.run_alink(
            "delegate", "codex", "Implement the exact scoped retry.",
            "--parent", parent["task_id"],
            "--scope", "ops/marshal/tests",
            "--scope", "ops/marshal/bin/alink",
            env_extra=inherited,
        )
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        self.assertEqual(second.returncode, 0, second.stderr.decode())
        self.assertEqual(first.stdout.decode().split()[0], second.stdout.decode().split()[0])
        self.assertEqual(len(self.active_tasks()), 2)

    def test_lane_and_fallback_cannot_replace_the_fixed_mac_route(self):
        parent = self.claude_parent()
        attempts = (
            ("--lane", COORDINATOR_CLAUDE),
            ("--fallback-lane", COORDINATOR_CLAUDE),
            ("--provider-policy", "fallback"),
        )
        for override in attempts:
            with self.subTest(override=override):
                result = self.run_alink(
                    "codex-implement",
                    "Implement it.",
                    "--parent",
                    parent["task_id"],
                    *override,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"not available", result.stderr)
                self.assertEqual(len(self.active_tasks()), 1)

    def test_identity_budget_and_hidden_authority_knobs_are_not_forwarded(self):
        parent = self.claude_parent()
        attempts = (
            ("--actor", "owner"),
            ("--priority", "1"),
            ("--max-attempts", "5"),
            ("--task-id", "task-00000000-0000-4000-8000-000000000000"),
            ("--registry", str(self.registry_path)),
            ("--state-dir", str(self.state_dir)),
            ("--target-agent=claude",),
            ("--mode=review",),
        )
        for override in attempts:
            with self.subTest(override=override):
                result = self.run_alink(
                    "codex-implement",
                    "Implement it.",
                    "--parent",
                    parent["task_id"],
                    *override,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"not available", result.stderr)
                self.assertEqual(len(self.active_tasks()), 1)

    def test_duplicate_parent_is_refused_before_a_child_is_written(self):
        parent = self.claude_parent()
        result = self.run_alink(
            "codex-implement",
            "Implement it.",
            "--parent",
            parent["task_id"],
            "--parent=" + parent["task_id"],
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"exactly one --parent", result.stderr)
        self.assertEqual(len(self.active_tasks()), 1)

    def test_codex_implementation_fails_closed_without_a_registered_mac_checkout(self):
        parent = self.claude_parent()
        self._stop_agent_fixture()
        registry = json.loads(self.registry_path.read_text(encoding="utf-8"))
        del registry["repositories"]["demo"]["hosts"][CODEX_MAC]
        self.registry_path.write_text(json.dumps(registry), encoding="utf-8")
        self._start_agent_fixture()

        result = self.run_alink(
            "codex-implement",
            "Implement it.",
            "--parent",
            parent["task_id"],
        )
        self.assertEqual(result.returncode, 65)
        self.assertIn(f"no registered host '{CODEX_MAC}'".encode(), result.stderr)
        self.assertEqual(len(self.active_tasks()), 1)

    @REQUIRES_COORDINATOR_GROK
    def test_grok_is_a_real_queue_target_not_only_a_documented_verb(self):
        result = self.run_alink(
            "consult", "grok", "Review the comparator independently."
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(COORDINATOR_GROK, result.stdout.decode())

    @REQUIRES_COORDINATOR_GROK
    def test_coordinator_claude_grok_alias_uses_inherited_review(self):
        result = self.run_alink("grok", "Review this from the coordinator's Claude session.")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        task = next(task for task in self.active_tasks() if task["task_id"] == task_id)
        self.assertEqual(task["source"], f"claude@{COORDINATOR}")
        self.assertEqual(task["target"], f"grok@{COORDINATOR}")
        self.assertEqual(task["lane"], COORDINATOR_GROK)
        self.assertEqual(task["mode"], "review")
        self.assertIsNone(task["approval"])

    @REQUIRES_COORDINATOR_GROK
    def test_mac_codex_grok_alias_uses_inherited_coordinator_review(self):
        self.fixture_principal = f"codex@{CODEX_MAC}"
        config = self.cli_config
        value = json.loads(config.read_text(encoding="utf-8"))
        value["client_role"] = "codex"
        config.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
        config.chmod(0o600)
        result = self.run_alink(
            "grok", "Review this from the macOS Codex session.", cwd=self.pro_checkout
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        task_id = result.stdout.decode().split()[0]
        task = next(task for task in self.active_tasks() if task["task_id"] == task_id)
        self.assertEqual(task["source"], f"codex@{CODEX_MAC}")
        self.assertEqual(task["target"], f"grok@{COORDINATOR}")
        self.assertEqual(task["lane"], COORDINATOR_GROK)
        self.assertEqual(task["mode"], "review")
        self.assertIsNone(task["approval"])

    def test_list_and_get_reach_the_full_cli(self):
        parent = self.claude_parent()
        submitted = self.run_alink(
            "consult", "codex", "Review the comparator.",
            "--parent", parent["task_id"],
        )
        self.assertEqual(submitted.returncode, 0, submitted.stderr.decode())
        listed = self.run_alink("children", parent["task_id"])
        self.assertEqual(listed.returncode, 0)
        self.assertIn(MAC_CODEX.encode(), listed.stdout)


if __name__ == "__main__":
    unittest.main()
