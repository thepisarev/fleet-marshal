"""Shared fixtures.

Every test runs against a temporary state directory, a temporary registry and
either a fixture Git adapter or a real throwaway repository. Nothing here reads
or writes the owner's home, `~/.claude`, another workspace or a remote host.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
PACKAGE_ROOT = HERE.parent
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from fleet_marshal.adapters import CommandOutcome, FakeExecutor  # noqa: E402
from fleet_marshal.core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR  # noqa: E402
from fleet_marshal.delegation import (  # noqa: E402
    COORDINATOR_CLAUDE,
    COORDINATOR_GROK,
    LINUX_CODEX,
    MAC_CODEX,
)
from fleet_marshal.engine import Engine  # noqa: E402
from fleet_marshal.gates import FakeGate  # noqa: E402
from fleet_marshal.gitpreflight import FakeGit  # noqa: E402
from fleet_marshal.ledger import Store  # noqa: E402
from fleet_marshal.kz_capability import kz_result_generation  # noqa: E402
from fleet_marshal.memory import ClaudeProjectMemory  # noqa: E402
from fleet_marshal.registry import load_registry  # noqa: E402
from fleet_marshal.result_transfer import TerminalManifest, TransferFile  # noqa: E402
from fleet_marshal.util import canonical_json, hash_object, sha256, sha256_text  # noqa: E402


CLI = PACKAGE_ROOT / "ai-link"
BASE_SHA = "a" * 40
OTHER_SHA = "b" * 40
REMOTE_HTTPS = "https://github.com/example/demo.git"
REMOTE_SSH = "git@github.com:example/demo.git"
FAKE_PATCH = (
    "diff --git a/src/report.ts b/src/report.ts\n"
    "--- a/src/report.ts\n+++ b/src/report.ts\n"
    "@@ -1 +1 @@\n-const stable = false;\n+const stable = true;\n"
)
FAKE_CHANGED_FILES = ["src/report.ts"]

LEGACY_CODEX_LANES = {MAC_CODEX, LINUX_CODEX}
LEGACY_REMOTE_LANES = {COORDINATOR_CLAUDE, COORDINATOR_GROK}
CODEX_RESULT_PURPOSES = frozenset({"codex-get", "codex-result-chunk"})


def terminal_reply(command, *, meta, final="", patch="", agent_result="", transport_stderr=b""):
    """Serve a terminal manifest and its requested byte ranges in fake endpoint tests."""
    files = {"meta": canonical_json(meta), "final": final.encode(),
             "patch": patch.encode(), "agent_result": agent_result.encode()}
    verb, _, task_id, attempt, digest, generation, *operands = command.argv[3:]
    if verb == "manifest":
        manifest = TerminalManifest(
            task_id, int(attempt), int(generation), digest, "done",
            tuple(TransferFile(name, len(data), sha256(data)) for name, data in files.items()),
        )
        return CommandOutcome(0, manifest.bytes(), transport_stderr)
    if verb == "chunk":
        name, offset, length = operands
        start = int(offset)
        return CommandOutcome(0, files[name][start:start + int(length)])
    raise AssertionError(f"unexpected result verb {verb}")


def configure_owner_checkout(repo: Path, hooks: Path) -> Path:
    """A normal developer checkout with a visible post-checkout hook."""
    hooks.mkdir()
    hook = hooks / "post-checkout"
    hook.write_text('#!/bin/sh\n: > "$(dirname "$0")/called"\n')
    hook.chmod(0o755)
    for key, value in (
        ("core.sshCommand", "ssh -o BatchMode=yes"),
        ("lfs.repositoryformatversion", "0"),
        ("http.postBuffer", "524288000"),
        ("core.hooksPath", str(hooks)),
        ("branch.main.vscode-merge-base", "origin/main"),
        ("remote.origin.prune", "true"),
    ):
        subprocess.run(["git", "-C", str(repo), "config", "--local", key, value], check=True)
    return hooks / "called"


def require_setgid_filesystem(test: unittest.TestCase, base: Path) -> None:
    """Skip when this filesystem or user cannot hold a setgid directory at all.

    Used where the production code is the thing that sets the bit: pre-setting
    the parent instead would let the assertion pass on inheritance alone.
    """
    probe = base / ".setgid-probe"
    probe.mkdir(parents=True, exist_ok=True)
    try:
        probe.chmod(0o2750)
        held = probe.stat().st_mode & 0o2777 == 0o2750
    except PermissionError:
        held = False
    finally:
        probe.rmdir()
    if not held:
        test.skipTest("test requires a filesystem that permits setgid directories")


def require_owner_setgid(
    test: unittest.TestCase, path: Path, mode: int = 0o2750
) -> None:
    """Skip only when this filesystem forbids the exact mode the test provisions.

    The mode is a parameter because a test that provisions a plain 0750 root is
    proving that production code sets the setgid bit; handing it a 2750 root
    would let the assertion pass on inheritance alone.
    """
    try:
        path.chmod(mode)
    except PermissionError:
        test.skipTest(f"test requires a filesystem that permits owner-set {mode:04o} directories")
    if path.stat().st_mode & 0o2777 != mode:
        test.skipTest(f"test requires a filesystem that preserves mode {mode:04o}")


class TempCase(unittest.TestCase):
    """A temporary world: state dir, registry, checkout, Claude home."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state_dir = self.root / "state"
        self.checkout = self.root / "checkout"
        self.checkout.mkdir()
        self.pro_checkout = self.root / "pro-checkout"
        self.pro_checkout.mkdir()
        self.worktree_root = self.root / "worktrees"
        # Subprocess fixtures must never inherit an operator's installed
        # ~/.config/ai-link authority. Production deliberately ignores
        # AI_LINK_STATE_DIR when that file says trust_environment=false; using
        # the real HOME here would therefore make tests read or mutate live
        # state from an installed profile.
        self.test_home = self.root / "home"
        self.test_home.mkdir()
        self.claude_home = self.root / "claude-home"
        (self.claude_home / "projects").mkdir(parents=True)
        self.registry_path = self.root / "registry.json"
        self.write_registry()
        self.addCleanup(self.temp.cleanup)

    def write_registry(self, extra: dict[str, Any] | None = None) -> None:
        value = {
            "schema_version": 1,
            "repositories": {
                "demo": {
                    "hosts": {
                        COORDINATOR: {"path": str(self.checkout), "remote": REMOTE_SSH},
                        CODEX_MAC: {"path": str(self.pro_checkout), "remote": REMOTE_HTTPS},
                        CODEX_LINUX: {"path": str(self.root / "third-checkout"), "remote": REMOTE_HTTPS},
                        "workstation": {"path": str(self.root / "fourth-checkout"), "remote": REMOTE_HTTPS},
                    }
                }
            },
        }
        if extra:
            value["repositories"].update(extra)
        self.registry_path.write_text(json.dumps(value), encoding="utf-8")

    # -- adapters ---------------------------------------------------------

    def fake_git(self, **overrides: Any) -> FakeGit:
        defaults: dict[str, Any] = {
            "is_work_tree": True,
            # None makes the fixture echo the directory it was asked about, so
            # one adapter serves every registered host in these tests.
            "toplevel": None,
            "remotes": {"origin": REMOTE_SSH},
            "commits": {BASE_SHA, OTHER_SHA},
            "head": BASE_SHA,
            "dirty": [],
            "branches": set(),
            "worktrees": [str(self.checkout)],
            # The task branch resolves to the commit a completed task reports,
            # so commit verification has something real to agree with.
            "default_branch_head": OTHER_SHA,
            "ancestry": {OTHER_SHA: {BASE_SHA, OTHER_SHA}},
            "patch": FAKE_PATCH,
            "changed_files": list(FAKE_CHANGED_FILES),
        }
        defaults.update(overrides)
        return FakeGit(**defaults)

    def engine(
        self,
        *,
        git: FakeGit | None = None,
        gate: Any | None = None,
        clock=None,
        real_gate: bool = False,
        executor_id: str | None = None,
        topology: Any | None = None,
    ) -> Engine:
        """An engine on the temporary world.

        `real_gate=True` exercises the production lane-capacity composition. Its
        *host* half is pinned to a healthy fake so the test measures the queue
        rule rather than whatever this machine's load and platform happen to be.
        """
        return Engine(
            store=Store(self.state_dir),
            registry=load_registry(self.registry_path),
            git=git or self.fake_git(),
            memory_provider=ClaudeProjectMemory(self.claude_home),
            gate=None if real_gate else (gate or FakeGate(True, "test gate")),
            host_gate=FakeGate(True, "test host") if real_gate else None,
            executor_id=executor_id,
            clock=clock,
            # Default None means "resolve the installed generation", which on a
            # machine with no inventory is the legacy lane table — exactly the
            # behaviour every pre-Mobility test expects. Mobility tests pass a
            # projected generation explicitly.
            topology=topology,
        )

    # -- convenience ------------------------------------------------------

    def submit(self, engine: Engine, **overrides: Any):
        values: dict[str, Any] = {
            "mode": "implement",
            "repo": "demo",
            "target_host": COORDINATOR,
            "base_sha": BASE_SHA,
            "prompt": "Fix the ordering bug in the report builder.",
            "worktree_root": self.worktree_root,
        }
        values.update(overrides)
        return engine.prepare(**values)

    def approved(self, engine: Engine, **overrides: Any):
        outcome = self.submit(engine, **overrides)
        self.target_preflight(engine, outcome.task)
        return engine.approve(outcome.task.task_id, outcome.task.packet_sha256)

    def target_preflight(self, engine: Engine, task, *, features=None) -> None:
        if engine._requires_target_preflight(task):
            packet = task.packet
            scope_sha = hash_object(list(packet["scope"]))
            attempt = task.attempt + 1
            receipt = {
                "protocol_version": 1,
                "task_id": task.task_id,
                "attempt": attempt,
                "packet_sha256": task.packet_sha256,
                "base_sha": packet["base_sha"],
                "mode": packet["mode"],
                "scope_sha256": scope_sha,
                "repo_identity": packet["repo_identity"],
                "host": packet["target_host"],
                "checked_at": engine._clock().astimezone(dt.timezone.utc).isoformat(
                    timespec="seconds"
                ).replace("+00:00", "Z"),
                "endpoint_sha256": "e" * 64,
                "ok": True,
                "checks": {},
                "facts": {
                    "repo_path": str(
                        engine.registry.host(
                            task.repo, engine.effective_target_host(task)
                        )["path"]
                    )
                },
            }
            if task.lane in LEGACY_CODEX_LANES:
                from fleet_marshal.investigator import MODEL_PROFILES
                from fleet_marshal.adapters.codex_pro import astra_feature, expected_model
                profile = packet.get("execution_profile")
                if profile in MODEL_PROFILES or astra_feature(profile):
                    features = {"model_selection": 1} if profile in MODEL_PROFILES else {}
                    if feature := astra_feature(profile):
                        features[feature] = 1
                    receipt.update(execution_profile=profile, model=expected_model(profile),
                                   features=features)
                receipt.update(
                    {
                        "project": engine.remote_project(task),
                        "expected_repo_identity": packet["repo_identity"],
                        "branch": f"ai-link/{task.task_id.removeprefix('task-')}/attempt-{attempt}",
                        "worktree": f"/tmp/worktrees/{task.task_id.removeprefix('task-')}/attempt-{attempt}",
                    }
                )
            if features is not None:
                receipt.setdefault("features", {}).update(features)
            encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
            engine.target_preflight(
                task.task_id,
                FakeExecutor(
                    responses={
                        "codex-target-preflight": CommandOutcome(0, encoded),
                        "grok-remote-preflight": CommandOutcome(0, encoded),
                        f"{COORDINATOR}-target-preflight": CommandOutcome(0, encoded),
                    }
                ),
            )

    def claimed(self, engine: Engine, **overrides: Any):
        outcome = self.approved(engine, **overrides)
        return engine.claim(outcome.task.lane, task_id=outcome.task.task_id)

    def write_result_file(
        self,
        task,
        *,
        status: str = "completed",
        commit: str | None = OTHER_SHA,
        workdir: Path | None = None,
        **extra: Any,
    ) -> Path:
        # A writing task has its own worktree; a read-only one runs in the
        # registered checkout, which is where it writes its result file.
        worktree = Path(workdir or task.packet["worktree"] or self.checkout)
        target = worktree / ".ai-link" / "result.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        value = {
            "schema_version": 2,
            "task_id": task.task_id,
            "packet_sha256": task.packet_sha256,
            "generation": (
                kz_result_generation(task)
                if task.lane in LEGACY_REMOTE_LANES
                else len(task.results) + 1
            ),
            "status": status,
            "commit": commit if status == "completed" else None,
            "branch": task.packet["branch"],
            "diff_sha256": sha256_text(FAKE_PATCH) if status == "completed" else None,
            "report": "Rewrote the comparator and added a regression test.",
            "questions": [],
            "worker_receipts": [],
            "exit_code": 0,
        }
        value.update(extra)
        target.write_text(json.dumps(value), encoding="utf-8")
        return target

    def coordinator_executor(
        self,
        session_id: str = "s-20260812-000000-abcd",
        *,
        active: bool | None = None,
        writes_for: Any | None = None,
    ) -> FakeExecutor:
        """A stand-in for the `marshal-local-agent` boundary.

        `read-result` is answered from the real filesystem, exactly as the far
        side would: present means the task wrote its result, absent means exit
        66 and nothing else. A canned response there would let a test pass while
        the engine mishandled the one state that actually matters.
        """

        captured_result: Path | None = None

        def handler(command):
            nonlocal captured_result
            if command.purpose == "managed-claude-health":
                return CommandOutcome(0, b'{"claude_rc":0}')
            if command.purpose == "prepare-review-context":
                return CommandOutcome(0, b'{"state":"created"}')
            if command.purpose == "managed-claude-run":
                if writes_for is not None:
                    captured_result = self.write_result_file(
                        writes_for,
                        workdir=self.root / "review-results" / writes_for.task_id,
                    )
                elif captured_result is None:
                    legacy = self.checkout / ".ai-link" / "result.json"
                    if legacy.exists():
                        captured_result = legacy
                if captured_result is None:
                    return CommandOutcome(66, b"", b"managed Claude still running")
                try:
                    return CommandOutcome(0, captured_result.read_bytes())
                except OSError:
                    return CommandOutcome(66, b"", b"managed Claude result unavailable")
            # `writes_for` makes the fake session behave like a real one: the
            # result file appears while the run is in progress, not before it
            # started. A test that writes it up front creates the worktree too
            # early and the claim-time preflight rightly refuses.
            if command.purpose == "deliver-prompt" and writes_for is not None:
                if writes_for.mode in {"ask", "review"}:
                    captured_result = self.write_result_file(
                        writes_for,
                        workdir=self.root / "review-results" / writes_for.task_id,
                    )
                else:
                    captured_result = self.write_result_file(writes_for)
                return None
            if command.purpose != "read-result":
                return None
            # result CAP WORKTREE ATTEMPT GENERATION: read the exact worktree
            # operand, never the trailing generation number as a path.
            target = captured_result or Path(command.argv[3]) / ".ai-link" / "result.json"
            # Older read-only fixtures wrote results to the registered checkout
            # before coordinator review contexts gained a separate trusted
            # result backing. Implement fixtures still read the task worktree
            # named by the exact command.
            legacy = self.checkout / ".ai-link" / "result.json"
            if captured_result is None:
                try:
                    target_exists = target.exists()
                except OSError:
                    target_exists = False
                if not target_exists and legacy.exists():
                    target = legacy
            try:
                return CommandOutcome(0, target.read_bytes())
            except OSError:
                return CommandOutcome(66, b"", b"no result file yet")

        inspect: dict[str, Any] = {"id": session_id}
        if active is not None:
            inspect["active"] = active
        return FakeExecutor(
            responses={
                "probe-sessions": CommandOutcome(0, b"[]"),
                "prepare-worktree": CommandOutcome(0, b'{"state":"created"}'),
                "start-session": CommandOutcome(
                    0, json.dumps({"id": session_id, "title": "ai-link"}).encode()
                ),
                "deliver-prompt": CommandOutcome(0, b""),
                "inspect-session": CommandOutcome(0, json.dumps(inspect).encode()),
            },
            handler=handler,
        )

    def memory_file(self, checkout: Path, name: str, body: str) -> Path:
        encoded = ClaudeProjectMemory.encode(checkout)
        target = self.claude_home / "projects" / encoded / "memory" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")
        return target

    # -- subprocess CLI ---------------------------------------------------

    def cli_env(self, **extra: str) -> dict[str, str]:
        environment = os.environ.copy()
        environment.update(
            {
                "AI_LINK_STATE_DIR": str(self.state_dir),
                "AI_LINK_REGISTRY": str(self.registry_path),
                "AI_LINK_CLAUDE_HOME": str(self.claude_home),
                "AI_LINK_WORKTREE_ROOT": str(self.worktree_root),
                "HOME": str(self.test_home),
            }
        )
        environment.update(extra)
        return environment

    def run_cli(self, *args: str, check: bool = False, env: dict[str, str] | None = None, cwd: Path | None = None):
        result = subprocess.run(
            [sys.executable, str(CLI), *args],
            text=True,
            capture_output=True,
            env=env or self.cli_env(),
            cwd=str(cwd or self.root),
        )
        if check and result.returncode:
            self.fail(f"ai-link {' '.join(args)} failed: {result.stderr}")
        return result


class GitRepoCase(TempCase):
    """A real throwaway Git repository, for the end-to-end CLI tests."""

    def setUp(self) -> None:
        super().setUp()
        self.git("init", "--initial-branch=main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "ai-link test")
        self.git("config", "commit.gpgsign", "false")
        self.git("remote", "add", "origin", REMOTE_SSH)
        (self.checkout / "README.md").write_text("demo\n", encoding="utf-8")
        self.git("add", "README.md")
        self.git("commit", "-m", "initial")
        self.base_sha = self.git("rev-parse", "HEAD").strip()
        self.init_pro_checkout()

    def init_pro_checkout(self) -> None:
        """A second real checkout, standing in for Pro.

        A handoff, and any Codex implementation, targets the Pro checkout — and
        the approved base commit has to genuinely exist there. That is what the
        preflight checks, so the fixture has to be honest about it.
        """
        self.git_in(self.pro_checkout, "init", "--initial-branch=main")
        self.git_in(self.pro_checkout, "config", "user.email", "test@example.invalid")
        self.git_in(self.pro_checkout, "config", "user.name", "ai-link test")
        self.git_in(self.pro_checkout, "remote", "add", "origin", REMOTE_HTTPS)
        self.git_in(self.pro_checkout, "fetch", str(self.checkout), "main")
        self.git_in(self.pro_checkout, "reset", "--hard", "FETCH_HEAD")

    def git_in(self, repo: Path, *args: str) -> str:
        environment = os.environ.copy()
        environment.update(
            {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_AUTHOR_DATE": "2026-08-12T00:00:00Z",
                "GIT_COMMITTER_DATE": "2026-08-12T00:00:00Z",
            }
        )
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            text=True,
            capture_output=True,
            env=environment,
            check=False,
        )
        if result.returncode:
            self.fail(f"git {' '.join(args)} failed: {result.stderr}")
        return result.stdout

    def git(self, *args: str) -> str:
        return self.git_in(self.checkout, *args)
