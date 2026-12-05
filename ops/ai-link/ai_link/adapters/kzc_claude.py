"""Runner access to Claude through the coordinator's local agent boundary.

The scheduler accesses provider checkouts, worktrees and sessions through a
fixed set of verbs. Owner tasks use the established session service and its
hooks. Inherited ask/review tasks use a bounded driver under the Claude
account with an exact-base read-only context and server-bound family MCP.

Prompts cross the boundary on stdin. The agent builds commands from validated
operands and reads task results on the runner's behalf.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..core_profile import COORDINATOR, PRIVATE_PROFILE, PROFILE
from ..delegation import COORDINATOR_CLAUDE
from ..errors import AiLinkError
from ..events import RESULT_PATH
from ..execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS
from ..util import task_uuid
from .base import Command, FileInput, Plan, build_command


AGENT_BIN = Path(INSTALLED_TRANSPORTS[LEGACY_ENDPOINTS[COORDINATOR_CLAUDE]].wrapper).name
# The installed session CLI name is part of the hashed legacy plan notes.
SESSION_SERVICE = PROFILE.session_service
ALLOWED = frozenset({
    "health", "claude-health", "preflight", "prepare", "sessions", "start",
    "claude-run", "deliver", "inspect",
    "result", "memory-snapshot", "cancel-task", "terminal-cleanup", "export-base",
    "base-spool-cleanup",
    "import-base",
    "prepare-review",
})
#: These have no spelling in the vocabulary at all. The list is kept so that a
#: future edit that reintroduces one has to delete a refusal to do it.
FORBIDDEN = frozenset(
    {
        "stop",
        "interrupt",
        "key",
        "control-send",
        "question-popup",
        "attach",
        "prune",
        "bot",
        "rename",
        "run",
        "accept-workspace-trust",
        "classify-tui",
    }
)

SESSION_PLACEHOLDER = "{session_id}"


def session_title(task_id: str) -> str:
    """A stable, collision-resistant session title derived from the task id."""
    return f"ai-link-{task_uuid(task_id)}"


class KzcClaudeAdapter:
    # The legacy id is persisted in session records and plan descriptions.
    name = "kzc-claude" if PROFILE.source == PRIVATE_PROFILE else COORDINATOR_CLAUDE
    lane = COORDINATOR_CLAUDE
    host = COORDINATOR
    max_active_sessions = 8

    def health(self) -> Command:
        return build_command(
            f"{self.host}-health",
            [AGENT_BIN, "health"],
            verb="health",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=60,
            allow_nonzero=True,
        )

    def managed_health(self) -> Command:
        """Probe only the dedicated direct managed Claude identity."""
        return build_command(
            "managed-claude-health",
            [AGENT_BIN, "claude-health"],
            verb="claude-health",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=120,
            allow_nonzero=True,
        )

    def managed_run(
        self,
        capability: str,
        workdir: Path,
        task_id: str,
        attempt: int,
        generation: int,
        prompt: bytes,
    ) -> Command:
        """Run inherited read tasks in a dedicated provider process."""
        return build_command(
            "managed-claude-run",
            [
                AGENT_BIN, "claude-run", capability, str(workdir), task_id,
                str(attempt), str(generation),
            ],
            verb="claude-run",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            stdin=prompt,
            timeout=2000,
            allow_nonzero=True,
        )

    def describe_managed_plan(
        self, *, workdir: Path, task_id: str, prompt: bytes
    ) -> Plan:
        provider = f"claude-{self.host}" if PROFILE.source == PRIVATE_PROFILE else "Claude"
        return Plan(
            adapter=self.name,
            lane=self.lane,
            steps=[
                self.managed_health(),
                self.managed_run("{capability}", workdir, task_id, 1, 1, prompt),
            ],
            notes=[
                f"canonical {provider} provider boundary with an exact managed process binding; "
                f"no {SESSION_SERVICE} fallback",
                f"exact-base read-only context at {workdir} for {task_id}",
                "family actions cross only the server-bound MCP surface",
            ],
        )

    def probe_sessions(self) -> Command:
        return build_command(
            "probe-sessions",
            [AGENT_BIN, "sessions"],
            verb="sessions",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=60,
        )

    @classmethod
    def active_session_count(cls, stdout: bytes) -> int:
        """Count the active sessions returned by the session probe."""
        import json

        try:
            value: Any = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError("active-session probe returned malformed JSON") from error
        if isinstance(value, dict) and set(value) == {"sessions"}:
            value = value["sessions"]
        if not isinstance(value, list) or len(value) > 1024:
            raise AiLinkError("active-session probe returned no bounded session list")
        if any(not isinstance(item, dict) for item in value):
            raise AiLinkError("active-session probe contains a malformed session")
        return len(value)

    def preflight_submission(
        self,
        capability: str,
        repo: str,
        base_sha: str,
        mode: str,
        scope_sha256: str,
        branch: str,
        worktree: str,
        repo_identity: str,
    ) -> Command:
        """Read-only proof that the coordinator checkout can accept this attempt."""
        return build_command(
            f"{self.host}-target-preflight",
            [
                AGENT_BIN,
                "preflight",
                capability,
                repo,
                base_sha,
                mode,
                scope_sha256,
                branch,
                worktree,
                repo_identity,
            ],
            verb="preflight",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=180,
            allow_nonzero=True,
        )

    def prepare_worktree(self, plan: Any, capability: str) -> Command:
        """Create the isolated task worktree, on the side that owns the checkout.

        The operands are exactly the ones a `ProvisionPlan` validated; the far
        side re-derives the same `git worktree add` from them and re-validates
        every one. `tests/test_kz_boundary.py` asserts the two agree.
        """
        return build_command(
            "prepare-worktree",
            [
                AGENT_BIN,
                "prepare",
                capability,
                str(plan.repo_path),
                str(plan.worktree),
                plan.branch,
                plan.base_sha,
            ],
            verb="prepare",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=300,
        )

    def prepare_review_context(self, capability: str, operands: list[str]) -> Command:
        return build_command(
            "prepare-review-context",
            [AGENT_BIN, "prepare-review", capability, *operands],
            verb="prepare-review",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=300,
            allow_nonzero=True,
        )

    def export_base(self, capability: str, operands: list[str]) -> Command:
        return build_command(
            "export-base",
            [AGENT_BIN, "export-base", capability, *operands],
            verb="export-base",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=1800,
            allow_nonzero=True,
        )

    def cleanup_base_spool(self, capability: str, operands: list[str]) -> Command:
        return build_command(
            "base-spool-cleanup",
            [AGENT_BIN, "base-spool-cleanup", capability, *operands],
            verb="base-spool-cleanup",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=120,
            allow_nonzero=True,
        )

    def import_base(
        self, capability: str, operands: list[str], pack: FileInput
    ) -> Command:
        return build_command(
            f"{self.host}-import-base",
            [AGENT_BIN, "import-base", capability, *operands],
            verb="import-base",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            stdin_file=pack,
            timeout=1800,
            allow_nonzero=True,
        )

    def start_session(
        self, workdir: Path, task_id: str, capability: str,
        memory_dir: Path | None = None
    ) -> Command:
        """Create a named, persistent, detached session in the task worktree.

        For tasks approved with project memory, the session service passes the
        snapshot to Claude with `--add-dir`. The read-only snapshot lives
        outside the worktree.
        """
        argv = [AGENT_BIN, "start", capability, str(workdir), task_id]
        if memory_dir is not None:
            argv.append(str(memory_dir))
        return build_command(
            "start-session",
            argv,
            verb="start",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=300,
        )

    def deliver_prompt(self, session_id: str, prompt: bytes, capability: str) -> Command:
        self._check_session(session_id)
        return build_command(
            "deliver-prompt",
            [AGENT_BIN, "deliver", capability, session_id],
            verb="deliver",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            stdin=prompt,
            timeout=180,
            # Exit 3 is "TUI not ready / transient modal". The engine retries
            # delivery against the already-bound session instead of failing.
            allow_nonzero=True,
        )

    def inspect_session(self, session_id: str, capability: str) -> Command:
        self._check_session(session_id)
        return build_command(
            "inspect-session",
            [AGENT_BIN, "inspect", capability, session_id],
            verb="inspect",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=60,
            allow_nonzero=True,
        )

    def read_result(
        self, workdir: Path, attempt: int, generation: int, capability: str
    ) -> Command:
        """Fetch the task's own structured result file across the boundary.

        Exit 66 means "not written yet", which is a normal state for a session
        that is still working, not a failure. Anything else is one.
        """
        return build_command(
            "read-result",
            [
                AGENT_BIN, "result", capability, str(workdir),
                str(attempt), str(generation),
            ],
            verb="result",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=60,
            allow_nonzero=True,
        )

    def capture_memory(self, checkout: Path, task_id: str, capability: str) -> Command:
        return build_command(
            "capture-memory",
            [AGENT_BIN, "memory-snapshot", capability, str(checkout), task_id],
            verb="memory-snapshot",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=120,
            allow_nonzero=True,
        )

    def cancel_task(self, task_id: str, session_id: str, capability: str) -> Command:
        self._check_session(session_id)
        return build_command(
            "cancel-task",
            [AGENT_BIN, "cancel-task", capability, task_id, session_id],
            verb="cancel-task",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=60,
            allow_nonzero=True,
        )

    def terminal_cleanup(
        self,
        task_id: str,
        attempt: int,
        session_id: str,
        worktree: Path,
        terminal_status: str,
        capability: str,
    ) -> Command:
        """Stop only the terminal task's exact broker-bound session."""
        self._check_session(session_id)
        return build_command(
            "terminal-cleanup",
            [
                AGENT_BIN,
                "terminal-cleanup",
                capability,
                task_id,
                str(attempt),
                session_id,
                str(worktree),
                terminal_status,
            ],
            verb="terminal-cleanup",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=60,
            allow_nonzero=True,
        )

    #: The far side reads exactly this path under the worktree.
    result_path = RESULT_PATH

    def describe_plan(
        self, *, workdir: Path, task_id: str, prompt: bytes, memory_dir: Path | None = None
    ) -> Plan:
        """The full plan with a placeholder session id, for hashing and display."""
        return Plan(
            adapter=self.name,
            lane=self.lane,
            steps=[
                self.probe_sessions(),
                self.start_session(workdir, task_id, "{capability}", memory_dir),
                self.deliver_prompt(SESSION_PLACEHOLDER, prompt, "{capability}"),
                self.inspect_session(SESSION_PLACEHOLDER, "{capability}"),
                self.read_result(workdir, 1, 1, "{capability}"),
            ],
            notes=[
                f"every step crosses the {AGENT_BIN} boundary; the scheduler "
                "holds no rights over the agent account",
                "prompt is delivered on stdin; no task text ever becomes a shell word",
                (
                    f"project memory is bound read-only with --add-dir {memory_dir}"
                    if memory_dir
                    else "no project memory is bound: this task runs on repository "
                    "instructions alone"
                ),
                f"no {SESSION_SERVICE} stop/interrupt/kill path exists in this vocabulary",
            ],
        )

    @staticmethod
    def _check_session(session_id: str) -> None:
        if not session_id or any(character in session_id for character in " \t\r\n\0/"):
            raise AiLinkError(f"unsafe session id: {session_id!r}")

    @staticmethod
    def session_id_from_new(stdout: bytes) -> str:
        """Require an explicit session id from the session start response."""
        import json

        try:
            value: Any = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError("session start did not return parseable JSON") from error
        if not isinstance(value, dict):
            raise AiLinkError("session start did not return a JSON object")
        session_id = value.get("id")
        if not isinstance(session_id, str) or not session_id.startswith("s-"):
            raise AiLinkError("session start returned no usable session id")
        if any(character in session_id for character in " \t\r\n\0/"):
            raise AiLinkError(f"unsafe session id: {session_id!r}")
        return session_id

    @staticmethod
    def session_is_active(stdout: bytes) -> bool | None:
        """Whether `inspect` says the session is still working.

        Returns None when the output cannot be understood, which the caller must
        treat as "do not know" rather than as "finished" — deciding that a task
        failed because its status was unreadable is how work gets lost.
        """
        import json

        try:
            value: Any = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(value, dict):
            return None
        # The unit remains active while Claude is idle between operations.
        # Keep polling for the result while the unit is still up.
        for key in ("active", "alive", "running"):
            if isinstance(value.get(key), bool):
                return value[key]
        status = value.get("status") or value.get("state")
        if isinstance(status, str):
            if status in ("running", "active", "busy", "working"):
                return True
            if status in (
                "exited", "dead", "stopped", "gone", "absent", "idle",
                "completed", "finished", "done",
            ):
                return False
        return None
