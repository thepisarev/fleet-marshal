"""The owner-facing command line.

Design rules:

* short commands, no long fragile invocations, no scary one-off SSH lines;
* human text by default, stable `--json` for automation;
* the repository is inferred from the current directory when that is
  unambiguous, and never guessed across a mismatch;
* `submit` returns immediately with an id, a lane and a queue position — the
  laptop can be closed straight afterwards;
* `get` reads persisted bytes; agent result reads can also check for a late Dot reply.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import grp
import hashlib
import json
import re
import os
import pwd
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence

from .adapters import CommandOutcome, Executor, FakeExecutor, PlanExecutor
from .investigator import PROFILES
from .agent_client import (
    AgentClient,
    cache_family_aliases,
    cached_capability,
    capability_claims,
    capability_from_environment,
    persist_capability,
    read_capability,
)
from .agent_client import TASK_ID_ENV, transport_unavailable
from .agent_protocol import new_request_id as new_agent_request_id
from .broker import BrokerBackend, ControlLedger, backend_for
from .config import Config, RUNNER_CONFIG_PATH, load_config
from .core_profile import CODEX_MAC, COORDINATOR, PROFILE, PUBLIC_PROFILE
from .errors import AiLinkError, ConflictError, ControlTransportError, ForbiddenError, UsageError
from .events import LANE_NAME_RE, STATES, TARGETED_TEST_POLICY, TERMINAL_STATES
from .ingress import INTENTS
from .host_lanes import host_served_lanes
from .inventory import PLATFORMS
from .kz_capability import DELEGATED_MAX_ATTEMPTS as DEFAULT_MAX_ATTEMPTS
from .kz_capability import DELEGATED_PRIORITY as DEFAULT_PRIORITY
from .kz_capability import delegated_implement_shape
from .lanes import LANES, lane_for
from .ledger import Ledger, Store
from .marshal_output import public_text
from .registry import LiveRegistry, load_registry, registry_path
from .gitpreflight import SubprocessGit, run_preflight
from .implement_brief import implement_spec_path, validate_implement_prompt
from .naming import task_branch, task_worktree
from .owner_client import (
    OwnerClient,
    OwnerOutbox,
    PinnedSSHTransport,
    build_submit_request,
)
from .owner_protocol import OWNER_AUTHORITY, READS, build_request, new_request_id
from .question_marks import record_question_marks
from .question_notice import (
    agent_question_lines,
    open_questions,
    scope_expansion,
    scope_expansion_command,
)
from .result_transfer import TerminalManifest, TransferFile
from .state import LANE_SLOT_STATES, RUNNING_PROGRESS_LIMIT, TaskState, has_result, lease_expired, preserved_cleanup_refusal
from .util import (
    TARGET_AGENTS,
    MAX_PROMPT_BYTES,
    canonical_json,
    now_iso,
    parse_iso,
    read_json_file,
    sha256,
    sha256_text,
)


if TYPE_CHECKING or PROFILE.source != PUBLIC_PROFILE:
    from .engine import Engine


def is_marshal() -> bool:
    # Presentation only. This environment value grants no command authority.
    return os.environ.get("AI_LINK_CLI_NAME") == "marshal"


def operator_text(text: str) -> str:
    return public_text(text) if is_marshal() else text


def operator_details(value: Any) -> Any:
    """Format structured diagnostics without changing their execution data."""
    if isinstance(value, dict):
        return {key: operator_details(item) for key, item in value.items()}
    if isinstance(value, list):
        return [operator_details(item) for item in value]
    return operator_text(value) if isinstance(value, str) else value


def emit(value: Any, as_json: bool, human: str, *, diagnostic: bool = False) -> None:
    if as_json:
        if diagnostic and is_marshal():
            value = operator_details(value)
        print(canonical_json(value).decode("utf-8"))
    else:
        print(operator_text(human))


def read_prompt(args: argparse.Namespace) -> str:
    dot = getattr(args, "mode", None) == "dot"
    if getattr(args, "prompt", None) is not None:
        if dot:
            raise AiLinkError("Dot messages require --prompt-file with mode 0600")
        return args.prompt
    path = Path(args.prompt_file).expanduser()
    if dot:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as error:
            raise AiLinkError("cannot open Dot prompt file") from error
        with os.fdopen(fd, "rb") as source:
            mode = os.fstat(source.fileno()).st_mode
            if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600:
                raise AiLinkError("Dot messages require --prompt-file with mode 0600")
            data = source.read(MAX_PROMPT_BYTES + 1)
    else:
        if path.is_symlink():
            raise AiLinkError(f"refusing symlink prompt file: {path}")
        if not path.is_file():
            raise AiLinkError(f"prompt file is not a regular file: {path}")
        data = path.read_bytes()
    if not data:
        raise AiLinkError("prompt must not be empty")
    if len(data) > MAX_PROMPT_BYTES:
        raise AiLinkError(f"prompt exceeds {MAX_PROMPT_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise AiLinkError("prompt must be valid UTF-8") from error


def review_prompt_carries_material(prompt: str) -> bool:
    """True when the prompt embeds actual unified-diff structure.

    Line-anchored on purpose: prose that merely mentions "diff --git" is not
    reviewable material, so it must not satisfy the gate.
    """
    if re.search(r"(?m)^diff --git .+$", prompt):
        return True
    return bool(
        re.search(r"(?m)^--- .+$", prompt)
        and re.search(r"(?m)^\+\+\+ .+$", prompt)
        and re.search(r"(?m)^@@ ", prompt)
    )


def review_prompt_expects_a_diff(prompt: str) -> bool:
    """The prompt asks for a source/diff review rather than a discussion.

    A packet-review agent needs the diff in the packet to inspect the changes.
    Broad matching helps catch requests that omit the review material. A match
    without material triggers a refusal with an override flag. Prompts without
    a match can proceed as discussion consults.
    """
    patterns = (
        r"[0-9a-f]{7,40}\.\.\.?[0-9a-f]{7,40}",
        r"\bdiff\b",
        r"\bpatch\b",
        r"\bcommit\s+[0-9a-f]{7,40}\b",
        r"\bPR\s*#?\d+\b",
    )
    return any(re.search(pattern, prompt, re.IGNORECASE) for pattern in patterns)


def _open_task_store(
    args: argparse.Namespace, config: Config,
) -> tuple[Store, Ledger | ControlLedger, Path | None]:
    state_override = getattr(args, "state_dir", None)
    registry_override = getattr(args, "registry", None)
    backend_name = config.control.get("backend", "local-ledger")
    if backend_name == "broker" and (state_override or registry_override):
        raise UsageError(
            "--state-dir and --registry are development overrides and are refused "
            "when the installed broker is the control authority"
        )
    store = Store(Path(state_override) if state_override else config.state_dir)
    registry_source = Path(registry_override) if registry_override else config.registry
    local_ledger = Ledger(store)
    control = backend_for(config.control, local_ledger)
    ledger = ControlLedger(control) if backend_name == "broker" else local_ledger
    return store, ledger, registry_source


def build_engine(args: argparse.Namespace) -> Engine:
    from .engine import Engine

    store, ledger, registry_source = _open_task_store(args, load_config())
    # The runner serves for days on this engine.
    registry = LiveRegistry(registry_source or registry_path())
    return Engine(store=store, ledger=ledger, registry=registry)


class _PublicDiagnostics:
    """Read local diagnostic state without importing execution adapters."""

    def __init__(self, args: argparse.Namespace) -> None:
        from .topology import current_topology

        config = load_config()
        self.store, self.ledger, configured_registry = _open_task_store(args, config)
        source = configured_registry or registry_path()
        # The export has no bundled registry. An explicitly configured path
        # must still be readable and a broken registry must still be reported.
        self.registry = (
            load_registry(source)
            if configured_registry is not None or source.exists() or source.is_symlink()
            else None
        )
        self.topology = current_topology(state_dir=config.node_state_dir or self.store.root)

    def snapshot(self) -> dict[str, TaskState]:
        with self.ledger.transaction(False) as transaction:
            if self.registry is not None:
                for state in transaction.states.values():
                    self.registry.ensure_packet_repository(state.packet)
            return dict(transaction.states)

    def cooldowns(self) -> dict[str, dict[str, Any]]:
        lanes = LANES.keys() | self.topology.lanes.keys()
        now = dt.datetime.now(dt.timezone.utc)
        latest: dict[str, dict[str, Any]] = {}
        with self.ledger.transaction(False) as transaction:
            for state in transaction.states.values():
                for entry in state.deferrals:
                    lane = entry["lane"]
                    until = entry["cooldown_until"]
                    if lane in lanes and parse_iso(until, "cooldown_until") > now:
                        if lane not in latest or until > latest[lane]["cooldown_until"]:
                            latest[lane] = entry
        return dict(sorted(latest.items()))

    def placement(self, lane: str):
        from .placement import in_flight_by_node

        topology = self.topology.live()
        occupancy = in_flight_by_node(self.snapshot().values(), lane, topology=topology)
        return topology.placement(lane, occupancy)

    def _codex_on_darwin(self, lane: str) -> bool:
        return self.topology.kind(lane).codex_on_darwin()


def _diagnostics(args: argparse.Namespace) -> _PublicDiagnostics | Engine:
    if PROFILE.source == PUBLIC_PROFILE:
        return _PublicDiagnostics(args)
    return build_engine(args)


def build_owner_client() -> OwnerClient | None:
    """Return the pinned remote authority only on an owner workstation."""
    owner = load_config().owner
    if owner is None:
        return None
    gate = Path(
        str(owner.get("gate") or Path.home() / ".local/libexec/ai-link-owner-ssh")
    ).expanduser()
    outbox = Path(
        str(owner.get("outbox") or Path.home() / ".local/share/ai-link-owner")
    ).expanduser()
    return OwnerClient(
        key_path=Path(str(owner["key"])).expanduser(),
        transport=PinnedSSHTransport(gate=gate),
        outbox=OwnerOutbox(outbox),
    )


def configured_source_actor(requested: str | None) -> str:
    """Return provenance from root-owned deployment authority, not argv.

    A child of Claude can choose any command-line argument on the coordinator,
    but cannot rewrite ``/etc/ai-link/config.json``. The broker separately
    authenticates the peer UID; these two checks make the packet provenance and
    the mutation role agree.  A local developer install has no such authority
    file and keeps the explicit actor compatibility surface.
    """
    config = load_config()
    if config.control.get("backend") in {"broker", "agent-only"}:
        actor = config.client_role
        if actor is None:  # load_config already rejects this; defence in depth.
            raise UsageError("broker deployment has no authenticated client_role")
        if actor in {"owner", "runner"}:
            raise UsageError(
                "this role cannot originate a task; bounded agent transport requires "
                "Claude, Codex, or Grok"
            )
        if requested is not None and requested != actor:
            raise UsageError(
                f"--actor {requested} conflicts with authenticated deployment role {actor}"
            )
        return actor
    if config.owner is not None:
        if requested not in (None, "owner"):
            raise UsageError("the signed owner client can only submit as owner")
        return "owner"
    return requested or "owner"


def _owner_json(client: OwnerClient, operation: str, args: dict[str, Any] | None = None) -> Any:
    response = (
        client.read(operation, args)
        if operation in READS
        else client.call(operation, args)
    )
    if not response.ok:
        raise AiLinkError(response.error or f"owner RPC failed with code {response.code}")
    try:
        return json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("owner RPC returned invalid JSON") from error


def _owner_state(client: OwnerClient, task_id: str) -> dict[str, Any]:
    value = _owner_json(client, "status", {"task_id": task_id})
    if not isinstance(value, dict):
        raise AiLinkError("owner status response is not an object")
    return value


def _owner_cas(state: dict[str, Any]) -> dict[str, Any]:
    return {
        "task_id": state["task_id"],
        "packet_sha256": state["packet_sha256"],
        "expected_seq": state["last_seq"],
        "expected_status": state["status"],
    }


#: `live` is reachable and is never a default. The scheduler service needs it —
#: a runner that refuses to run anything is not a runner — so choosing it is an
#: explicit word on a command line or in a unit file, and nowhere else.
EXECUTORS = ("plan", "fake", "live")
DEFAULT_INTERVAL_SECONDS = 5.0
DEFAULT_IDLE_SECONDS = 30.0


def build_executor(name: str, engine: Engine | None = None) -> Executor:
    if name == "plan":
        return PlanExecutor()
    if name == "live":
        from .adapters.base import LiveExecutor

        return LiveExecutor()
    if name != "fake":
        raise UsageError(f"unknown executor: {name}")
    script = os.environ.get("AI_LINK_FAKE_EXECUTOR")
    if not script:
        raise UsageError(
            "the fake executor needs AI_LINK_FAKE_EXECUTOR pointing at a response "
            "script; it exists for tests, not for production runs"
        )
    value = read_json_file(Path(script))
    responses = {
        purpose: CommandOutcome(
            int(entry.get("exit_code", 0)),
            str(entry.get("stdout", "")).encode("utf-8"),
            str(entry.get("stderr", "")).encode("utf-8"),
        )
        for purpose, entry in (value.get("responses") or {}).items()
    }
    default = value.get("default") or {}
    exact_remote_acceptance = value.get("exact_remote_acceptance")
    if exact_remote_acceptance is not None and not isinstance(exact_remote_acceptance, dict):
        raise UsageError("fake exact_remote_acceptance must be an object")
    if exact_remote_acceptance is not None and engine is None:
        raise UsageError("fake exact acceptance requires the active engine")
    receipts: dict[tuple[str, int, str], dict[str, Any]] = {}

    def exact_handler(command):
        if exact_remote_acceptance is None or command.purpose not in {
            "codex-start", "codex-status", "codex-get", "codex-result-chunk"
        }:
            return None
        assert engine is not None
        verb, project, task_id, raw_attempt, payload_sha256, *operands = command.argv[3:]
        attempt = int(raw_attempt)
        state = engine.task(task_id)
        session = state.session or {}
        lease_id = session.get("acceptance_lease_id")
        lease_owner = session.get("acceptance_lease_owner")
        plan_sha256 = session.get("acceptance_plan_sha256")
        if not all(isinstance(value, str) for value in (lease_id, lease_owner, plan_sha256)):
            raise UsageError("fake exact acceptance has no persisted engine fence")
        route = engine.execution_route(state)
        binding = route.binding_fields()
        binding["node_authority_epoch"] = binding.pop("authority_epoch")
        binding = {key: (None if value == "" else value) for key, value in binding.items()}
        receipt_key = (task_id, attempt, payload_sha256)
        receipt = receipts.get(receipt_key)
        if receipt is None:
            receipt = {
                "state": "accepted",
                "task_id": task_id,
                "project": project,
                "attempt": attempt,
                "payload_sha256": payload_sha256,
                "plan_sha256": plan_sha256,
                "acceptance_token": str(exact_remote_acceptance["acceptance_token"]),
                "mode": "write" if state.mode == "implement" else "read-only",
                "host": f"fake-{CODEX_MAC}",
                "capability": {
                    "jti": str(exact_remote_acceptance["jti"]),
                    "token_sha256": str(exact_remote_acceptance["token_sha256"]),
                    "lease_id": lease_id,
                    "lease_owner": lease_owner,
                    **binding,
                },
            }
            receipts[receipt_key] = receipt
        if verb == "start":
            return CommandOutcome(0, canonical_json(receipt))
        if verb == "status":
            return CommandOutcome(0, canonical_json({"state": "done", "acceptance": receipt}))

        meta = {**dict(exact_remote_acceptance["meta"]), "acceptance": receipt}
        files = {
            "meta": canonical_json(meta),
            "final": str(exact_remote_acceptance.get("final", "")).encode("utf-8"),
            "patch": b"",
            "agent_result": b"",
        }
        if verb == "manifest":
            manifest = TerminalManifest(
                task_id, attempt, int(operands[0]), payload_sha256, "done",
                tuple(TransferFile(name, len(data), sha256(data)) for name, data in files.items()),
            )
            return CommandOutcome(0, manifest.bytes())
        if verb == "chunk":
            _, name, offset, length = operands
            start = int(offset)
            return CommandOutcome(0, files[name][start:start + int(length)])
        raise UsageError("fake Codex command has an unsupported endpoint verb")

    return FakeExecutor(
        responses=responses,
        default=CommandOutcome(
            int(default.get("exit_code", 0)),
            str(default.get("stdout", "")).encode("utf-8"),
            str(default.get("stderr", "")).encode("utf-8"),
        ),
        handler=exact_handler,
    )


def describe(state: TaskState) -> str:
    summary = state.summary()
    if summary.get("compacted"):
        return _describe_remote(summary)
    parts = [f"{state.task_id}  {state.status:<17} {state.lane:<12} {state.mode:<9} {state.repo}"]
    if summary.get("requested_provider") == "claude" and summary.get("model"):
        parts.append(f"  model {summary['model']}")
    rescue = _describe_preserved_work(summary)
    if rescue:
        parts.append(rescue)
    if state.status == "running" and summary.get("execution_phase") == "finalizing":
        parts.append("  provider turn ended; processing result (not yet available)")
    if summary.get("execution_phase") == "waiting_capacity":
        parts.append(_describe_preflight_delay({"target_preflight_defer_detail": state.provider_start_detail}))
    if state.target_preflight_defer_detail and state.status in {"prepared", "queued"}:
        parts.append(_describe_preflight_delay(summary))
    if state.status == "awaiting_approval":
        parts.append(f"  approve with: marshal approve {state.task_id} --sha {state.packet_sha256}")
    if notice := summary.get("cancellation_notice"):
        parts.append(f"  {notice}")
    if state.open_questions():
        for question in state.open_questions():
            parts.append(f"  question {question.question_id} ({question.kind}): {question.text[:120]}")
            parts.append(f"  answer with: marshal answer {state.task_id} {question.question_id} '...'")
    if state.lane != state.requested_lane:
        parts.append(
            f"  provider {state.packet['target_agent']} -> "
            f"{state.lane} (requested {state.requested_lane})"
        )
    if state.deferrals:
        latest = state.deferrals[-1]
        parts.append(
            f"  deferred {latest['classification']} on {latest['host']}, "
            f"cooling until {latest['cooldown_until']}"
        )
    if state.result:
        parts.append(f"  result {state.result['result_id']} exit={state.result['exit_code']}")
        parts.append(f"  read it with: marshal get {state.task_id}")
    if state.failure:
        parts.append(f"  failed at {state.failure['stage']}: {state.failure['reason'][:200]}")
    return "\n".join(parts)


def describe_authorization(state: dict[str, Any]) -> str:
    """Explain, in one clause, whether this task still needs an owner.

    `prepared` with `approval: null` reads like "waiting for the owner" even
    when a standing authorization was already recorded and the task queues by
    itself once the target preflight finishes. Saying so removes the only
    reason an agent has to ask for an approval it must never perform.
    """
    authorization = state.get("run_authorization")
    if not isinstance(authorization, dict):
        # Historical or malformed ledger rows must not break status output:
        # this line is diagnostics, and diagnostics that raise are worse than
        # diagnostics that stay silent.
        return ""
    authorized_by = authorization.get("authorized_by")
    if state.get("approval") or not authorized_by:
        return ""
    if str(state.get("status")) == "prepared":
        return f"authorized by {authorized_by}; queues after target preflight"
    return f"authorized by {authorized_by}; no owner approval required"


def _describe_preflight_delay(state: dict[str, Any]) -> str:
    def printable(value: object, limit: int) -> str:
        return " ".join("".join(c if c.isprintable() else " " for c in str(value or "")).split())[:limit]
    detail = printable(state.get("target_preflight_defer_detail"), 500)
    retry = printable(state.get("target_preflight_retry_at"), 64)
    return f"  start delayed: {detail}" + (f"; next check {retry}" if retry else "")


def _describe_preserved_work(state: dict[str, Any]) -> str:
    cleanup = state.get('terminal_cleanup') or {}
    if cleanup.get('state') != 'blocked' or not any(reason in cleanup.get('detail', '') for reason in (
            'owner salvage is required', 'additional private commits are not retained')):
        return ''
    stamp = ((state.get('failure') or {}).get('failed_at')
             or (state.get('cancellation') or {}).get('cancelled_at')
             or (state.get('result') or {}).get('completed_at') or cleanup.get('requested_at'))
    age = ''
    if stamp:
        try:
            days = max(0, (dt.datetime.now(dt.timezone.utc) - parse_iso(stamp)).days)
            age = f'; retained {days} days'
        except (AiLinkError, ValueError, TypeError):
            pass
    return '  awaiting rescue; automatic deletion disabled' + age


def _describe_remote(state: dict[str, Any], *, agent: bool = False, all_mine: bool = False) -> str:
    if state.get("compacted"):
        return f"{state['task_id']}  {state['status']}  {state['lane']}  {state['mode']} {state['repo']} (compacted)"
    # The managed shortcuts also update the session's open task markers.
    if state.get("summary_truncated"):
        command = "alink get" if agent else "marshal get"
        flags = ""
        if agent and state.get("status") == "waiting":
            command = "marshal agent-status"
            flags = " --all-mine" if all_mine else ""
        line = (
            f"{state['task_id']}  {state.get('status') or 'unknown'}  summary truncated; "
            f"use {command} {state['task_id']}{flags}"
        )
        if agent:
            line += _describe_agent_questions(state, all_mine=all_mine)
        return line
    line = (
        f"{state['task_id']}  {state['status']:<17} {state['lane']:<12} "
        f"{state['mode']:<9} {state['repo']}"
    )
    if state.get("requested_provider") == "claude" and state.get("model"):
        line += f"\n  model {state['model']}"
    note = describe_authorization(state)
    line = f"{line}\n  {note}" if note else line
    if state.get("refusal"):
        reason = " ".join("".join(c if c.isprintable() else " " for c in str(state["refusal"])).split())
        line += f"\n  refusal: {reason}"
    rescue = _describe_preserved_work(state)
    if rescue:
        line += '\n' + rescue
    if state.get("status") == "running" and state.get("execution_phase") == "finalizing":
        line += "\n  provider turn ended; processing result (not yet available)"
    if state.get("execution_phase") == "waiting_capacity":
        line += "\n" + _describe_preflight_delay({"target_preflight_defer_detail": state.get("provider_start_detail")})
    if state.get("target_preflight_defer_detail") and state.get("status") in {"prepared", "queued"}:
        line += "\n" + _describe_preflight_delay(state)
    if notice := state.get("cancellation_notice"):
        line += f"\n  {notice}"
    if agent:
        return line + _describe_agent_questions(state, all_mine=all_mine)
    for question in open_questions(state):
        line += f"\n  {question['question_id']} ({question['kind']}): {question['text']}"
        line += f"\n  marshal answer {state['task_id']} {question['question_id']} 'ANSWER'"
    return line


def _describe_agent_questions(state: dict[str, Any], *, all_mine: bool) -> str:
    return "".join(f"\n  {line}" for line in agent_question_lines(state, all_mine=all_mine))


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def command_submit(args: argparse.Namespace) -> int:
    if args.mode == "implement":
        validate_implement_prompt(args.mode, read_prompt(args), scope=args.scope or (), pending_source=True)
    args.actor = configured_source_actor(args.actor)
    if (
        args.mode == "review"
        and args.execution_profile == "packet-review"
        and not getattr(args, "prompt_only_review", False)
        and not getattr(args, "handoff_expected_sha256", None)
        and review_prompt_expects_a_diff(prompt_text := read_prompt(args))
        and not review_prompt_carries_material(prompt_text)
    ):
        raise UsageError(
            "review packet carries no diff: the packet-review agent sees only "
            "this packet, so a completed result would prove nothing about the "
            "source. Embed the unified diff in the prompt, attach a handoff, "
            "or pass --prompt-only-review for a deliberate discussion-only "
            "review"
        )
    owner_client = build_owner_client()
    if owner_client is not None:
        return command_submit_owner(args, owner_client)
    engine = build_engine(args)
    repo, host = args.repo, args.target_host
    inferred: tuple[str, str] | None = None
    try:
        inferred = engine.registry.locate(Path.cwd())
    except AiLinkError:
        if repo is None or host is None:
            raise
    if inferred is not None:
        repo = repo or inferred[0]
        host = host or inferred[1]
    # `--source-host` names the machine the request is launched from. When it is
    # left at its default and the directory identifies a registered host, use
    # that rather than making the owner repeat it.
    source_host = args.source_host
    if source_host == "local":
        source_host = inferred[1] if inferred else host
    target_agent = args.target_agent or ("worker" if args.mode == "build" else "claude")
    if args.target_host is None and engine.topology.kind(
        args.lane or lane_for(target_agent, host)
    ).owner_read_only():
        raise UsageError("a named macOS node requires --target-host")
    explicit_delegate_authorize = bool(getattr(args, "delegate_authorize", False))
    delegated_contract = engine.delegated_implement_shape(
        mode=args.mode,
        source_agent=args.actor,
        source_host=source_host,
        target_agent=target_agent,
        target_host=host,
        lane=args.lane,
        fallback_lanes=args.fallback_lane or (),
        priority=args.priority,
        max_attempts=args.max_attempts,
        provider_policy=args.provider_policy,
        memory_policy=args.memory,
        dedupe_key=args.dedupe_key,
    )
    delegate_authorize = explicit_delegate_authorize or delegated_contract
    if args.approve and delegate_authorize:
        raise UsageError("--approve and delegated authorization are mutually exclusive")
    if explicit_delegate_authorize and args.actor != "claude":
        raise UsageError("delegated Codex implementation requires authenticated Claude")
    if explicit_delegate_authorize and not delegated_contract:
        raise UsageError(
            "delegated authorization is limited to the fixed "
            "implementation contract from coordinator Claude to macOS Codex"
        )
    if args.actor != "owner" and args.approve:
        raise UsageError(
            "only the owner may approve; a task submitted by another agent must be "
            "approved separately with `marshal approve TASK --sha ...`"
        )
    outcome = engine.prepare(
        mode=args.mode,
        repo=repo,
        target_host=host,
        base_sha=args.base_sha,
        prompt=read_prompt(args),
        source_agent=args.actor,
        source_host=source_host,
        target_agent=target_agent,
        lane=args.lane,
        execution_profile=args.execution_profile,
        model=getattr(args, "model", None),
        node_execution_profile=getattr(args, "node_execution_profile", None),
        test_policy=getattr(args, "test_policy", None),
        scope=args.scope or (),
        handoff_expected_sha256=getattr(args, "handoff_expected_sha256", None),
        memory_policy=args.memory,
        parent_task_id=args.parent,
        dedupe_key=args.dedupe_key,
        priority=args.priority,
        max_attempts=args.max_attempts,
        provider_policy=args.provider_policy,
        fallback_lanes=args.fallback_lane or (),
        task_id=getattr(args, "task_id", None),
        # A coordinator agent can prove the source checkout locally. The runner
        # verifies the target separately with a target-native receipt before
        # the task reaches awaiting_approval.
        preflight_host=(
            source_host
            if args.actor != "owner"
            and args.mode == "implement"
            and (args.target_agent or "claude") == "codex"
            and source_host != host
            else None
        ),
        delegate_authorize_request_id=(
            (getattr(args, "request_id", None) or "")
            if delegate_authorize
            else None
        ),
        delegation_origin=(
            "owner"
            if args.actor == "owner"
            and args.parent is None
            and not delegate_authorize
            and not engine.topology.kind(args.lane or lane_for(target_agent, host)).refuses_delegation_authority()
            else None
        ),
    )
    state = outcome.task
    if delegate_authorize:
        if args.actor != "claude":
            raise UsageError("delegated Codex implementation requires authenticated Claude")
        authorization = state.run_authorization or {}
        if authorization.get("authorized_by") != "claude":
            raise ConflictError("delegated authorization was not recorded atomically")
        outcome = type(outcome)(state, outcome.created, None, state.lane)
    elif args.approve:
        if engine._requires_target_preflight(state):
            # `--approve` on the development/local backend has the same
            # meaning as the signed owner RPC: record exact durable intent,
            # then let the runner obtain target-native evidence.  It must not
            # fabricate a receipt merely to preserve the old eager queue UX.
            state = engine.authorize_when_ready(
                state.task_id,
                state.packet_sha256,
                request_id=f"local-submit:{state.task_id}",
                priority=args.priority,
            )
            outcome = type(outcome)(state, outcome.created, None, state.lane)
        else:
            outcome = engine.approve(
                state.task_id, state.packet_sha256, priority=args.priority
            )
            state = outcome.task
    else:
        if not engine._requires_target_preflight(state):
            state = engine.request_approval(state.task_id, requested_by=args.actor)
            outcome = type(outcome)(state, outcome.created, None, state.lane)

    lines = [f"task {state.task_id}"]
    lines.append(f"  status  {state.status}")
    lines.append(f"  lane    {state.lane}")
    lines.append(f"  packet  {state.packet_sha256}")
    if outcome.position is not None:
        lines.append(f"  queued  position {outcome.position}")
    if delegate_authorize:
        lines.append("  no owner approval required")
        lines.append("  queues automatically after exact target preflight")
    elif state.status == "awaiting_approval":
        lines.append(f"  approve: marshal approve {state.task_id} --sha {state.packet_sha256}")
    else:
        lines.append(f"  watch:   marshal follow {state.task_id}")
    if not outcome.created:
        lines.append("  (deduplicated onto an existing task)")
    emit(outcome.to_json(), args.json, "\n".join(lines))
    return 0


def command_submit_owner(args: argparse.Namespace, client: OwnerClient) -> int:
    """Source evidence is collected locally and becomes durable on the coordinator."""
    args.actor = configured_source_actor(args.actor)
    config = load_config()
    registry = load_registry(
        Path(getattr(args, "registry", None)) if getattr(args, "registry", None) else config.registry
    )
    repo, source_host = args.repo, args.source_host
    inferred: tuple[str, str] | None = None
    try:
        inferred = registry.locate(Path.cwd())
    except AiLinkError:
        if repo is None:
            raise
    if inferred:
        repo = repo or inferred[0]
        if source_host == "local":
            source_host = inferred[1]
    if source_host == "local":
        raise UsageError("owner RPC submit needs a registered --source-host")
    target_host = args.target_host
    if target_host is None:
        raise UsageError("owner RPC submit needs --target-host; it cannot be inferred from source")
    repo = registry.canonical_name(str(repo))
    target_agent = args.target_agent or ("worker" if args.mode == "build" else "claude")
    explicit_delegate_authorize = bool(getattr(args, "delegate_authorize", False))
    delegated_contract = delegated_implement_shape(
        mode=args.mode,
        source_agent=args.actor,
        source_host=source_host,
        target_agent=target_agent,
        target_host=target_host,
        lane=args.lane,
        fallback_lanes=args.fallback_lane or (),
        priority=args.priority,
        max_attempts=args.max_attempts,
        provider_policy=args.provider_policy,
        memory_policy=args.memory,
        dedupe_key=args.dedupe_key,
    )
    delegate_authorize = explicit_delegate_authorize or delegated_contract
    if args.approve and delegate_authorize:
        raise UsageError("--approve and delegated authorization are mutually exclusive")
    if explicit_delegate_authorize and args.actor != "claude":
        raise UsageError("delegated Codex implementation requires authenticated Claude")
    if explicit_delegate_authorize and not delegated_contract:
        raise UsageError(
            "delegated authorization is limited to the fixed "
            "implementation contract from coordinator Claude to macOS Codex"
        )
    allow_dirty_source = delegate_authorize
    request_id = getattr(args, "request_id", None) or new_request_id()
    branch = task_branch("task-" + request_id.removeprefix("req-")) if args.mode == "implement" else None
    worktree = (
        task_worktree(
            "task-" + request_id.removeprefix("req-"),
            Path.home() / "worktrees" / "ai-link",
        )
        if args.mode == "implement"
        else None
    )
    prompt = read_prompt(args)
    scope = args.scope or ()
    validate_implement_prompt(args.mode, prompt, scope=scope, pending_source=True)
    brief_spec = implement_spec_path(args.mode, prompt, scope)
    report = run_preflight(
        registry,
        repo=repo,
        host=source_host,
        base_sha=args.base_sha,
        mode=args.mode,
        branch=branch,
        worktree=worktree,
        git=SubprocessGit(),
        scope=scope,
        brief_spec=brief_spec,
        handoff_expected_sha256=getattr(args, "handoff_expected_sha256", None),
        allow_dirty_source=allow_dirty_source,
        repo_path_override=(
            Path(args.source_path).resolve()
            if getattr(args, "source_path", None)
            else None
        ),
    )
    if not report.ok:
        detail = "; ".join(
            f"{check.name}: {check.detail or 'failed'}" for check in report.failures()
        )
        raise AiLinkError(f"source preflight refused this task: {detail}")
    if brief_spec is not None:
        validate_implement_prompt(args.mode, prompt, scope=scope, verified_spec=report.facts.get("brief_spec"))
    draft = {
        "mode": args.mode,
        "execution_profile": args.execution_profile,
        **({"model": args.model} if getattr(args, "model", None) is not None else {}),
        "repo": repo,
        "target_host": target_host,
        **({"node_execution_profile": args.node_execution_profile}
           if getattr(args, "node_execution_profile", None) is not None else {}),
        "base_sha": args.base_sha.lower(),
        "prompt": prompt,
        "source_agent": args.actor,
        "source_host": source_host,
        "target_agent": target_agent,
        "lane": args.lane,
        "scope": list(args.scope or ()),
        "memory_policy": args.memory,
        "parent_task_id": args.parent,
        "priority": args.priority,
        "max_attempts": args.max_attempts,
        "provider_policy": args.provider_policy,
        "fallback_lanes": list(args.fallback_lane or ()),
        "handoff_expected_sha256": getattr(args, "handoff_expected_sha256", None),
    }
    test_policy = getattr(args, "test_policy", None)
    if test_policy is not None:
        draft["test_policy"] = test_policy
    response = client.send(
        build_submit_request(
            draft,
            report.to_payload(),
            dedupe_key=args.dedupe_key,
            request_id=request_id,
            run_when_preflight_passes=bool(args.approve),
            delegate_authorize=delegate_authorize,
        )
    )
    if not response.ok:
        raise AiLinkError(response.error or f"owner RPC failed with code {response.code}")
    value = json.loads(response.body.decode("utf-8"))
    if delegate_authorize:
        authorization = value.get("run_authorization") or {}
        if authorization.get("authorized_by") != "claude":
            target = "the coordinator" if PROFILE.source == PUBLIC_PROFILE else COORDINATOR.upper()
            raise ConflictError(f"delegated authorization was not recorded on {target}")
    lines = [
        f"task {value['task_id']}",
        f"  status  {value['status']}",
        f"  phase   {value['phase']}",
        f"  lane    {value['lane']}",
        f"  packet  {value['packet_sha256']}",
        "  durable on the coordinator; closing this laptop does not stop it",
    ]
    if delegate_authorize:
        lines.append("  no owner approval required")
        lines.append("  queues automatically after exact target preflight")
    elif args.approve:
        lines.append("  owner preauthorization is durable; it will queue only after exact preflight")
    emit(value, args.json, "\n".join(lines))
    return 0


def command_approve(args: argparse.Namespace) -> int:
    if load_config().control.get("backend") == "agent-only":
        # An agent session must never act as the owner. Historically this
        # surfaced as "unknown control backend: 'agent-only'", which reads like
        # a broken install and invites retries; for approve specifically the
        # truthful answer is that the task does not need the command at all.
        raise UsageError(
            "approve is an owner action and is not available to an agent "
            "session. Agent submissions carry their own standing "
            "authorization: watch `marshal agent-status <task>` - it queues "
            "automatically once the target preflight passes"
        )
    client = build_owner_client()
    if client is not None:
        state = _owner_state(client, args.task_id)
        if state["packet_sha256"] != args.sha.lower():
            raise ConflictError("approval SHA does not match the central task packet")
        value = _owner_json(client, "approve", _owner_cas(state))
        emit(value, args.json, f"approved {args.task_id}: {value['status']}")
        return 0
    engine = build_engine(args)
    outcome = engine.approve(args.task_id, args.sha.lower(), priority=args.priority)
    emit(
        outcome.to_json(),
        args.json,
        f"approved {outcome.task.task_id}: {outcome.task.status} in {outcome.lane}"
        + (f", queue position {outcome.position}" if outcome.position else ""),
    )
    return 0


def _agent_start_issue(task: dict[str, Any], now: dt.datetime) -> str:
    status = task["status"]
    if detail := task.get("refusal"):
        label = "Отказ" if status == "refused" else "Запуск отложен"
        detail = " ".join("".join(c if c.isprintable() else " " for c in str(detail)).split())
        return f"{label}: {detail}"
    if status in {"prepared", "queued"} and task.get("target_preflight_defer_detail"):
        return _describe_preflight_delay(task).strip()
    if task.get("execution_phase") == "waiting_capacity":
        return _describe_preflight_delay({
            "target_preflight_defer_detail": task.get("provider_start_detail"),
        }).strip()
    latest = (task.get("deferrals") or [{}])[-1]
    if (status == "queued" and latest.get("detail") and latest["lane"] == task.get("lane")
            and parse_iso(latest["cooldown_until"]) > now):
        return _describe_preflight_delay({
            "target_preflight_defer_detail": latest["detail"],
            "target_preflight_retry_at": latest["cooldown_until"],
        }).strip()
    if status == "prepared":
        return describe_authorization(task) or "Задача готовится к запуску, причина задержки пока не записана"
    if status == "preflighting":
        return "Идёт проверка исходников"
    if status == "queued":
        return "Задача в очереди, причина задержки пока не записана"
    return ""


def stuck_entries(tasks, nodes, *, now: dt.datetime, agent: bool, all_mine: bool, human: bool = False):
    import shlex

    # Retain the command strings consumed by clients of `stuck --json`.
    full_cli = "marshal" if human else "ai-link"
    action_cli = "marshal" if human and not agent else "alink"
    entries = []
    for task in tasks:
        status, task_id = task["status"], task["task_id"]
        if status in TERMINAL_STATES:
            cleanup = task.get("terminal_cleanup") or {}
            if cleanup.get("state") == "blocked" and preserved_cleanup_refusal(cleanup.get("detail", "")):
                entries.append({
                    "id": task_id,
                    "reason": ("Pro удаляет недоделанную работу через семь дней после завершения задачи. "
                               "Уборка ждёт, пока результат передаётся, доступен rescue или работает сессия"),
                    "command": shlex.join([full_cli, "salvage", task_id]),
                    "needs_owner": agent,
                })
            continue
        if status == "cancelling" or (status == "refused" and not agent):
            continue
        flags = ["--all-mine"] if all_mine else []
        status_command = shlex.join([full_cli, "agent-status" if agent else "status", task_id, *flags])
        if task.get("summary_truncated"):
            entries.append({
                "id": task_id, "reason": "Сводка задачи слишком велика",
                "command": status_command,
                "needs_owner": False,
            })
            continue
        lease = task.get("lease")
        expired = bool(lease and lease_expired(lease, now))
        stalled = False
        reasons = []
        question = None
        if status == "waiting":
            questions = open_questions(task)
            question = min(questions, key=lambda item: parse_iso(item["asked_at"]), default=None)
            since = question["asked_at"] if question else task["updated_at"]
            if now - parse_iso(since) >= dt.timedelta(minutes=30):
                reasons.append("Ждёт ответа больше 30 минут" if question else "Ждёт больше 30 минут")
        elif status in {"claimed", "running"}:
            since = task.get("last_progress_at") or task["updated_at"]
            stalled = now - parse_iso(since) >= RUNNING_PROGRESS_LIMIT
            if stalled:
                reasons.append("Нет событий выполнения больше двух часов")
        if expired or stalled:
            if lease:
                reasons.append("Аренда просрочена" if expired else f"Аренда до {lease['expires_at']}")
            if status in LANE_SLOT_STATES:
                reasons.append(f"Занят слот {task['lane']}")
        if not reasons:
            if agent and (reason := _agent_start_issue(task, now)):
                entries.append({"id": task_id, "reason": reason, "command": status_command,
                                "needs_owner": False})
            continue
        if question and question["kind"] == "clarification":
            command = shlex.join([action_cli, "answer", task_id, question["question_id"], *flags, "ТЕКСТ ОТВЕТА"])
        else:
            command = shlex.join([action_cli, "cancel", task_id, *flags])
        entry = {"id": task_id, "reason": ", ".join(reasons), "command": command, "needs_owner": False}
        if question:
            text = " ".join("".join(char for char in question["text"] if char.isprintable() or char.isspace()).split())
            entry["reason"] += f". Вопрос: {text[:300]}"
            if agent and scope_expansion(question):
                entry["reason"] += ". Расширение scope возможно только новой задачей с нужным --scope"
                entry["command"] = scope_expansion_command()
            elif question["kind"] != "clarification":
                entry["command"] = shlex.join([full_cli, "answer", task_id, question["question_id"], "ТЕКСТ ОТВЕТА"])
                entry["needs_owner"] = agent
        entries.append(entry)
    for node in nodes:
        if node["state"] in {"draining", "disabled"}:
            entries.append({"id": node["node_id"],
                            "reason": f"Узел {node['lane']} не принимает задачи",
                            "command": shlex.join(["marshal", "node", "enable", node["node_id"]]),
                            "needs_owner": agent})
    return entries


def command_stuck(args: argparse.Namespace) -> int:
    config = load_config()
    agent = config.owner is None and config.agent is not None
    all_mine = getattr(args, "all_mine", False)
    if agent:
        parent_id = None if all_mine else os.environ.get(TASK_ID_ENV)
        family = argparse.Namespace(task_id=parent_id, recursive=True, all_mine=all_mine)
        tasks = read_agent_children(family)["children"]
        nodes = []
    elif all_mine:
        raise UsageError("--all-mine requires a server-bound coordinator")
    elif (owner := build_owner_client()) is not None:
        tasks = _owner_json(owner, "list", {"include_terminal": False})
        lanes = _owner_json(owner, "node_topology")["lanes"]
        nodes = [node for lane in lanes for node in lane["nodes"]]
        page_args = {}
        while True:
            page = _owner_json(owner, "cleanup_blocked", page_args)
            tasks.extend({**item, "status": item["terminal_cleanup"]["terminal_status"]}
                         for item in page["tasks"])
            if not page["next_after"]:
                break
            page_args = {"after": page["next_after"]}
    else:
        engine = build_engine(args)
        tasks = [
            state.summary() for state in engine.snapshot().values()
            if not state.is_terminal or (
                (state.terminal_cleanup or {}).get("state") == "blocked" and engine.cleanup_needs_owner(state)
            )
        ]
        nodes = engine.topology.drained_nodes()
    entries = stuck_entries(tasks, nodes, now=dt.datetime.now(dt.timezone.utc),
                            agent=agent, all_mine=all_mine, human=not args.json)
    emit(entries, args.json, "\n".join(
        f"{item['id']}  {item['reason']} → "
        f"{'нужен владелец: ' if item['needs_owner'] else ''}{item['command']}"
        for item in entries
    ) or ("Задач с задержкой нет" if agent else "Зависших задач, занятых слотов и осушенных узлов нет"))
    return 0


def command_status(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is not None:
        operation_args: dict[str, Any]
        if args.task_id:
            value = _owner_json(client, "status", {"task_id": args.task_id})
            emit(value, args.json, _describe_remote(value))
            return 0
        operation_args = {
            "state": args.state,
            "lane": args.lane,
            "include_terminal": args.all,
        }
        value = _owner_json(client, "list", operation_args)
        emit(value, args.json, "\n".join(_describe_remote(item) for item in value) or "no tasks")
        return 0
    engine = build_engine(args)
    if args.task_id:
        state = engine.task(args.task_id)
        emit(state.summary(), args.json, describe(state))
        return 0
    states = sorted(engine.snapshot().values(), key=lambda item: item.created_at)
    if args.lane:
        states = [state for state in states if state.lane == args.lane]
    if args.state:
        states = [state for state in states if state.status == args.state]
    if not args.all:
        states = [state for state in states if not state.is_terminal] or states[-10:]
    emit(
        [state.summary() for state in states],
        args.json,
        "\n".join(describe(state) for state in states) or "no tasks",
    )
    return 0


def command_children(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is not None:
        response = _owner_json(
            client,
            "children",
            {"task_id": args.task_id, "recursive": bool(args.recursive)},
        )
        children = response["children"]
    else:
        engine = build_engine(args)
        children = [
            state.summary()
            for state in engine.children(args.task_id, recursive=bool(args.recursive))
        ]
        response = {"task_id": args.task_id, "children": children}
    emit(
        response,
        args.json,
        "\n".join(_describe_remote(child) for child in children) or "no children",
    )
    return 0


def command_queue(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is not None:
        value = _owner_json(client, "queue", {"lane": args.lane})
        human = []
        for lane, entries in value.items():
            human.append(f"{lane}: {len(entries)} queued")
            human.extend(f"  {entry['position']}. {entry['task_id']}" for entry in entries)
        emit(value, args.json, "\n".join(human))
        return 0
    engine = build_engine(args)
    queues = engine.queue(args.lane)
    payload = {
        lane: [
            {"position": index, "task_id": state.task_id, "priority": state.priority}
            for index, state in enumerate(states, 1)
        ]
        for lane, states in queues.items()
    }
    human = []
    for lane, entries in payload.items():
        human.append(f"{lane}: {len(entries)} queued")
        for entry in entries:
            human.append(f"  {entry['position']}. {entry['task_id']} (priority {entry['priority']})")
    emit(payload, args.json, "\n".join(human))
    return 0


def _emit_compacted_result(response: dict[str, Any], args: argparse.Namespace) -> bool:
    task = response.get("task")
    if not isinstance(task, dict) or not task.get("compacted"):
        return False
    if task.get("task_id") != args.task_id or response.get("task_id") != args.task_id:
        raise AiLinkError("compacted result summary belongs to a different task")
    emit(response, args.json,
         _describe_remote(task) + "\n  task text and result are no longer available")
    return True


def command_get(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is not None:
        rpc_args: dict[str, Any] = {"task_id": args.task_id}
        if args.attempt is not None:
            rpc_args["attempt"] = args.attempt
        value = _owner_json(client, "get", rpc_args)
        if _emit_compacted_result(value, args):
            return 0
        if value.get("mode") == "dot":
            deadline = time.monotonic() + 30
            while value.get("dot_pending_lookup") and time.monotonic() < deadline:
                time.sleep(1)
                value = _owner_json(client, "get", rpc_args)
            if args.json:
                emit(value, True, "")
            else:
                sys.stdout.write(value[args.part or "final"])
            return value["exit_code"]
        if args.part and not args.json:
            sys.stdout.write(value[args.part])
            return 0
        if args.json:
            emit(value, True, "")
        else:
            if str(value.get("model", "")).startswith("claude-"):
                print(f"model {value['model']}")
            print(value["final"])
        return 0
    engine = build_engine(args)
    result = engine.load_result(args.task_id, args.attempt)
    if _emit_compacted_result(result, args):
        return 0
    if args.part and not args.json:
        sys.stdout.write(result[args.part])
        return 0
    human = [
        f"result {result['result_id']} for {args.task_id}",
        f"  executor {result['executor']} lane {result['lane']} exit {result['exit_code']}",
        f"  {result['started_at']} -> {result['finished_at']}",
        f"  stored in {result['directory']}",
    ]
    if str(result.get("model", "")).startswith("claude-"):
        human.append(f"  model {result['model']}")
    if result["truncated"]:
        human.append("  (output was truncated at the recorded limit)")
    if args.json:
        emit(result, True, "")
    else:
        print(operator_text("\n".join(human)), "", result["final"], sep="\n")
    return 0


def command_accept_result(args: argparse.Namespace) -> int:
    client = build_owner_client()
    binding = {"task_id": args.task_id, "result_id": args.result_id}
    if client is not None:
        response = _owner_json(client, "accept_result", binding)
    else:
        engine = build_engine(args)
        state = engine.task(args.task_id)
        if not has_result(state, args.result_id):
            raise UsageError("result id does not belong to this task")
        if args.result_id not in state.accepted_results:
            engine.control.append(
                event="result_accepted", task_id=args.task_id,
                payload={"result_id": args.result_id, "accepted_by": "owner"},
                idempotency_key=f"accept:{args.result_id}",
            )
        response = {**binding, "accepted": True}
    emit(response, args.json, f"accepted result {args.result_id} for {args.task_id}")
    return 0


def command_artifacts(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is None:
        return command_agent_artifacts(args)
    value = _owner_json(
        client,
        "artifacts",
        {"task_id": args.task_id, "result_id": args.result_id},
    )
    emit(
        value,
        args.json,
        "\n".join(
            f"{item['path']}  {item['bytes']} bytes  {item['sha256']}" for item in value
        )
        or "no artifacts",
    )
    return 0


def command_artifact(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is None:
        return command_agent_artifact(args)
    binding = {"task_id": args.task_id, "result_id": args.result_id}
    artifacts = _owner_json(client, "artifacts", binding)
    artifact = next((item for item in artifacts if item["path"] == args.path), None)
    if artifact is None:
        raise UsageError("artifact path is not part of this result")
    legacy = artifact["bytes"] <= 8 * 1024 * 1024
    cached = None
    def fetch(offset, length):
        nonlocal cached
        if cached is not None:
            return cached[offset:offset + length]
        request = {**binding, "path": args.path}
        if not legacy:
            request.update(offset=offset, length=length)
        response = client.read("artifact", request)
        if not response.ok:
            raise AiLinkError(response.error or f"owner RPC failed with code {response.code}")
        if legacy:
            if len(response.body) != artifact["bytes"]:
                raise AiLinkError("legacy artifact length differs from the saved result")
            cached = response.body
            return cached[offset:offset + length]
        return response.body
    return _download_artifact(args, artifact, fetch)


def _download_artifact(args, artifact, fetch) -> int:
    """Publish only a complete, hash-verified download; never overwrite a file."""
    size, digest = artifact["bytes"], artifact["sha256"]
    if type(size) is not int or size < 0 or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise AiLinkError("invalid saved artifact metadata")
    target = Path(args.output).expanduser()
    if target.exists() or target.is_symlink():
        raise ConflictError(f"refusing to overwrite artifact destination: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, staging = tempfile.mkstemp(prefix=".ai-link-download-", dir=target.parent)
    try:
        checksum = hashlib.sha256()
        offset = 0
        while offset < size:
            length = min(4 * 1024 * 1024, size - offset)
            data = fetch(offset, length)
            if not isinstance(data, bytes) or len(data) != length:
                raise AiLinkError("artifact range has an unexpected length")
            checksum.update(data)
            view = memoryview(data)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise AiLinkError("artifact write ended before all bytes were stored")
                view = view[written:]
            offset += length
        if checksum.hexdigest() != digest:
            raise ConflictError("downloaded artifact hash differs from the saved result")
        os.fsync(descriptor)
        # Publish without replacing a destination created while downloading.
        try:
            os.link(staging, target)
        except FileExistsError as error:
            raise ConflictError(f"refusing to overwrite artifact destination: {target}") from error
        directory_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        os.close(descriptor)
        os.unlink(staging)
    emit(
        {"path": str(target), "bytes": size, "sha256": digest},
        args.json,
        f"wrote {size} bytes to {target}",
    )
    return 0


def command_receipt(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is None:
        raise UsageError("durable request receipts require the central owner RPC")
    value = _owner_json(client, "receipt", {"request_id": args.request_id})
    emit(value, args.json, json.dumps(value, ensure_ascii=False))
    return 0


def _agent_client() -> AgentClient:
    managed_socket = os.environ.get("AI_LINK_AGENT_SOCKET")
    if managed_socket:
        return AgentClient(socket_path=managed_socket)
    return AgentClient.from_config(load_config().agent)


def _agent_capability(
    args: argparse.Namespace,
    *,
    required: bool = True,
    task_id: str | None = None,
) -> str | None:
    configured_agent = load_config().agent or {}
    server_bound = (
        configured_agent.get("server_bound") is True
        or bool(os.environ.get("AI_LINK_AGENT_SOCKET"))
    )
    path = getattr(args, "capability", None)
    environment_path = os.environ.get("AI_LINK_TASK_CAPABILITY")
    if server_bound:
        if path or environment_path:
            raise AiLinkError(
                "server-bound agent transport refuses provider-supplied capability files"
            )
        # Stale pre-upgrade caches are deliberately ignored. The installed
        # relay/broker maps this kernel session to one exact family.
        return None
    if path:
        return read_capability(path)
    environment = capability_from_environment(required=False)
    if environment is not None:
        return environment
    if task_id is not None:
        try:
            return cached_capability(load_config().state_dir, task_id)
        except (AiLinkError, OSError):
            pass
    # Managed provider authority is bound by the broker/host relay to kernel
    # process identity. AI_LINK_TASK_ID is routing convenience, never proof.
    if os.environ.get(TASK_ID_ENV):
        return None
    if required:
        raise AiLinkError("no managed or cached task-family capability is available")
    return None


def _submit_agent_intent(client, submission, capability, parent_id):
    request_id = submission["request_id"]
    if not isinstance(request_id, str) or not request_id:
        raise UsageError("submission requires a nonempty request ID")
    try:
        return client.call("submit_prepared", submission,
                           capability=capability, request_id=request_id)
    except AiLinkError as error:
        # A lost transport reply says nothing about durable admission. Never
        # resend: ask the authenticated family surface for this exact request.
        if not transport_unavailable(str(error)):
            raise
        lookup = {"request_id": request_id, "recursive": True, "submitted_by_caller": True}
        lookup.update({"task_id": parent_id} if parent_id else {"own_session": True})
        try:
            response = client.call("children", lookup, capability=capability)
            found = [item for item in response["children"]
                     if isinstance(item, dict) and item.get("submission_request_id") == request_id
                     and all(key in item for key in ("task_id", "status", "lane", "packet_sha256"))]
        except Exception:  # Lookup failure must retain the original submission identity.
            found = []
        if len(found) != 1:
            raise AiLinkError(
                f"{error}; submission outcome is unknown, request ID {request_id}. "
                f"Use alink find --request-id {request_id}; do not create a replacement."
            ) from error
        task = found[0]
        return {"ok": True, "created": False, "recovered_after_transport_error": True,
                "server_bound_pending": task["status"] == "preflighting",
                "server_bound_refused": task["status"] == "refused",
                "refusal": task.get("refusal"), "task": task}


def command_agent_submit(args: argparse.Namespace) -> int:
    """Submit bounded intent; immutable packet/preflight are server-derived."""
    if not args.mode or not args.target_agent:
        raise UsageError("agent-submit needs --mode and --target-agent")
    if args.prompt is None and not args.prompt_file:
        raise UsageError("agent-submit needs --prompt or --prompt-file")
    prompt = read_prompt(args)
    environment_parent = os.environ.get(TASK_ID_ENV)
    if environment_parent and args.standing_root:
        raise UsageError("a managed task cannot discard its bound parent to create a root")
    parent_id = args.parent or environment_parent
    if args.standing_root and parent_id:
        raise UsageError("--standing-root and --parent are mutually exclusive")
    capability = _agent_capability(
        args,
        required=parent_id is not None,
        task_id=str(environment_parent or parent_id) if parent_id else None,
    )
    intent: dict[str, Any] = {
        "mode": args.mode,
        "target_agent": args.target_agent,
        "target_host": args.target_host,
        "prompt": prompt,
        "dedupe_key": args.dedupe_key,
        "standing_root": bool(args.standing_root),
        "parent_task_id": parent_id,
        "repo": args.repo if parent_id is None else None,
        "base_sha": args.base_sha if parent_id is None else None,
        "source_branch": getattr(args, "source_branch", None) if parent_id is None else None,
    }
    if args.execution_profile != "packet-review":
        intent["execution_profile"] = args.execution_profile
    if getattr(args, "model", None) is not None:
        intent["model"] = args.model
    if args.scope is not None:
        intent["scope"] = sorted(set(args.scope))
    for field in ("dot_wait", "dot_reply_to", "dot_category"):
        value = getattr(args, field, None)
        if value is not None:
            if args.mode != "dot":
                raise UsageError("Dot options require --mode dot")
            intent[field] = value
    intent = {key: value for key, value in intent.items() if value is not None}
    request_id = args.request_id or new_agent_request_id()
    client = _agent_client()
    submission = {
        "intent": intent,
        "request_id": request_id,
    }
    response = _submit_agent_intent(client, submission, capability, parent_id)
    server_bound_pending = response.get("server_bound_pending") is True
    if not server_bound_pending:
        # Other transport paths retain exact-retry compatibility while the
        # host-native runner obtains source evidence. The authenticated manual
        # path on the coordinator returns its durable pending identity immediately
        # and can read it through the server-owned session binding.
        for _ in range(60):
            if not response.get("admission_pending"):
                break
            time.sleep(0.5)
            response = client.call(
                "submit_prepared",
                submission,
                capability=capability,
                request_id=request_id,
            )
    task = response["task"]
    returned_capability = response.pop("agent_capability", None)
    if returned_capability is not None:
        capability_path = persist_capability(
            load_config().state_dir, task["task_id"], str(returned_capability)
        )
        response["capability_path"] = str(capability_path)
    elif capability is not None and parent_id is not None:
        # A cached standing token is root-bound in its signed claims. Alias it
        # under the authenticated child response so later `--parent CHILD` and
        # family reads need no invented root flag or global inventory lookup.
        claims = capability_claims(capability)
        if claims.get("purpose") == "standing-submitter":
            cache_family_aliases(
                load_config().state_dir, [str(task["task_id"])], capability
            )
    message = (
        f"task {task['task_id']}\n  status  {task['status']}\n"
        f"  lane    {task['lane']}"
    )
    if server_bound_pending or response.get("admission_pending"):
        message += "\n  source preflight pending; no provider has started"
        message += "\n  ещё проверяется, повторять не нужно"
    else:
        message += f"\n  packet  {task['packet_sha256']}"
    emit(response, args.json, message)
    return 0


def _all_mine(args: argparse.Namespace) -> dict[str, bool]:
    if not getattr(args, "all_mine", False):
        return {}
    client = _agent_client()
    if client.server_bound is not True:
        raise UsageError("--all-mine requires a server-bound coordinator")
    return {"all_mine": True}


def _agent_family_call(args: argparse.Namespace, operation: str) -> dict[str, Any]:
    request: dict[str, Any] = {"task_id": args.task_id, **_all_mine(args)}
    result_id = getattr(args, "result_id", None)
    if result_id:
        request["result_id"] = result_id
    if operation == "children":
        request["recursive"] = bool(args.recursive)
    if operation == "family_artifact":
        request["path"] = args.path
    if operation == "family_result" and getattr(args, "no_dot_refresh", False):
        request["dot_refresh"] = False
    return _agent_client().call(
        operation,
        request,
        capability=_agent_capability(args, task_id=args.task_id),
    )


def read_agent_children(args: argparse.Namespace) -> dict[str, Any]:
    capability = _agent_capability(args, task_id=args.task_id)
    request = ({"task_id": args.task_id, "recursive": bool(args.recursive)}
               if args.task_id else {"own_session": True, "recursive": True})
    request.update(_all_mine(args))
    if getattr(args, "all_mine", False) or (_agent_client().server_bound and _agent_client().command is not None):
        request["cursor"] = ""  # Explicitly opt into bounded discovery.
    request.update({key: getattr(args, key) for key in ("search", "prefix", "dedupe_key", "request_id", "repo")
                    if getattr(args, key, None) is not None})
    response = _agent_client().call(
        "children",
        request,
        capability=capability,
    )
    children = response["children"]
    while response.get("next_cursor"):
        cursor = response["next_cursor"]
        if not isinstance(cursor, str) or cursor <= request.get("cursor", ""):
            raise UsageError("task-list pagination did not advance")
        request["cursor"] = cursor
        response = _agent_client().call("children", request, capability=capability)
        children.extend(response["children"])
    response = {**response, "children": children}
    claims = capability_claims(capability) if capability is not None else {}
    if claims.get("purpose") == "standing-submitter":
        cache_family_aliases(
            load_config().state_dir,
            [str(child["task_id"]) for child in children],
            capability,
        )
    return response


def command_agent_children(args: argparse.Namespace) -> int:
    response = read_agent_children(args)
    all_mine = getattr(args, "all_mine", False)
    record_question_marks(response["children"], all_mine=all_mine)
    emit(
        response,
        args.json,
        "\n".join(_describe_remote(child, agent=True, all_mine=all_mine)
                  for child in response["children"]) or "no children",
    )
    return 0


def command_agent_status(args: argparse.Namespace) -> int:
    response = _agent_family_call(args, "family_status")
    task = dict(response["task"])
    if response.get("refusal"):
        task["refusal"] = response["refusal"]
    all_mine = getattr(args, "all_mine", False)
    record_question_marks((task,), all_mine=all_mine)
    emit(response, args.json, _describe_remote(task, agent=True, all_mine=all_mine))
    return 0


def command_agent_db(args: argparse.Namespace) -> int:
    socket_path = os.environ.get("AI_LINK_AGENT_SOCKET")
    if not socket_path:
        node = "Codex" if PROFILE.source == PUBLIC_PROFILE else CODEX_MAC.title()
        raise UsageError(
            f"agent-db is available only inside a managed {node} task; never connects to production"
        )
    response = AgentClient(socket_path=socket_path, timeout=180).call(
        "test_database", {"action": args.action})
    connection = response.get("connection") or {}
    note = (f"disposable PG15 ready on {connection.get('PGHOST', 'localhost')}:{connection.get('PGPORT')}; "
            "--json returns connection settings"
            if connection else f"test database: {response.get('state', 'unknown')}")
    emit(response, args.json, note)
    return 0


def command_agent_cancel(args: argparse.Namespace) -> int:
    """Withdraw work below this task, without going through the owner."""
    request: dict[str, Any] = {"task_id": args.task_id, **_all_mine(args)}
    if args.reason:
        request["reason"] = args.reason
    response = _agent_client().call(
        "family_cancel",
        request,
        capability=_agent_capability(args, task_id=args.task_id),
    )
    task = response["task"]
    record_question_marks((task,), all_mine=getattr(args, "all_mine", False))
    note = (
        "already on its way out"
        if response.get("already_cancelling")
        else response.get("refusal") or f"{task['status']}"
    )
    emit(response, args.json, f"{task['task_id']} {note}")
    return 0


def command_interrupt(args: argparse.Namespace) -> int:
    request = {"task_id": args.task_id}
    if args.group == "agent-interrupt":
        response = _agent_client().call("family_interrupt", request,
            capability=_agent_capability(args, task_id=args.task_id))
    else:
        client = build_owner_client()
        if client is None:
            raise UsageError("interrupt requires central owner RPC or agent-interrupt")
        response = _owner_json(client, "interrupt", request)
    emit(response, args.json, f"{response['request_id']}: запрос прерывания сохранён; остановка хода ещё не подтверждена")
    return 0


def command_tell(args: argparse.Namespace) -> int:
    if args.file and args.text is not None:
        raise UsageError("provide either text or --file, not both")
    text = Path(args.file).read_text(encoding="utf-8") if args.file else args.text
    if not text or not text.strip() or len(text.encode("utf-8")) > 65536:
        raise UsageError("tell requires nonempty text of at most 64 KiB")
    request = {"task_id": args.task_id, "text": text}
    if args.group == "agent-tell":
        response = _agent_client().call("family_tell", request,
            capability=_agent_capability(args, task_id=args.task_id))
    else:
        client = build_owner_client()
        if client is None:
            raise UsageError("tell requires central owner RPC or agent-tell")
        response = _owner_json(client, "tell", request)
    emit(response, args.json, f"{response['request_id']}: сохранено; принятие исполнителем ещё не подтверждено")
    return 0


def command_messages(args: argparse.Namespace) -> int:
    if args.group == "agent-messages":
        response = _agent_family_call(args, "family_messages")
    else:
        client = build_owner_client()
        if client is None:
            raise UsageError("messages requires central owner RPC or agent-messages")
        response = _owner_json(client, "messages", {"task_id": args.task_id})
    text = "\n\n".join(
        f"{m['request_id']} · { {'accepted': 'принято исполнителем', 'rejected': 'не принято исполнителем', 'unknown': 'доставка не подтверждена'}.get(m.get('delivery'), 'сохранено; ожидает доставки')} · попытка {m['attempt']}\n{m['text']}"
        for m in response["messages"])
    answers = "\n\n".join(
        f"{a['question_id']} · ответ · "
        f"{'доставлен в следующий ход исполнителя' if a['delivery'] == 'accepted' else 'сохранён; доставка не подтверждена'}\n{a['answer']}"
        for a in response.get("answers", []))
    emit(response, args.json, "\n\n".join(part for part in (text, answers) if part) or "Уточнений и ответов нет")
    return 0


def command_agent_rescue(args: argparse.Namespace) -> int:
    response = _agent_family_call(args, "family_rescue")
    emit(response, args.json, response["task"]["status"])
    return 0


def command_agent_get(args: argparse.Namespace) -> int:
    client = _agent_client()
    if client.server_bound is True:
        capability = _agent_capability(args, task_id=args.task_id)
        result_id, response, streams = getattr(args, "result_id", None), None, {}
        dot_refresh = not getattr(args, "no_dot_refresh", False)
        lookup_deadline = None
        # JSON consumers expect the complete result even when --part is present.
        parts = (args.part,) if args.part and not args.json else ("stdout", "stderr", "final")
        for part in parts:
            offset, chunks = 0, []
            while True:
                request = dict(task_id=args.task_id, part=part, offset=offset, **_all_mine(args))
                if result_id:
                    request["result_id"] = result_id
                if not dot_refresh:
                    request["dot_refresh"] = False
                page = client.call("family_result", request, capability=capability)
                if _emit_compacted_result(page, args):
                    return 0
                result = page["result"]
                text = result.get(part)
                if (page.get("task_id") != args.task_id or page.get("offset") != offset
                        or type(page.get("done")) is not bool or not isinstance(text, str)
                        or len(text) > 262144 or (not text and not page["done"])
                        or not result.get("result_id") or (result_id and result_id != result["result_id"])):
                    raise AiLinkError("result stream does not match its saved generation")
                if not result_id and page.get("dot_pending_lookup") and (dot_refresh or lookup_deadline is not None):
                    if lookup_deadline is None:
                        lookup_deadline = time.monotonic() + 30
                    dot_refresh = False
                    if time.monotonic() < lookup_deadline:
                        time.sleep(1)
                        continue
                result_id, response = result["result_id"], page
                chunks.append(text)
                offset += len(text)
                if page["done"]:
                    break
            streams[part] = "".join(chunks)
        response["result"].update(streams)
        response.pop("offset")
        response.pop("done")
    else:
        response = _agent_family_call(args, "family_result")
        if _emit_compacted_result(response, args):
            return 0
    result = response["result"]
    if response.get("mode") == "dot":
        if args.json:
            emit(response, True, "")
        else:
            sys.stdout.write(result[args.part or "final"])
            sys.stdout.flush()
        return result["exit_code"]
    if args.part and not args.json:
        sys.stdout.write(str(result[args.part]))
        return 0
    if args.json:
        emit(response, True, "")
    else:
        print(result["final"])
    return 0


def command_agent_accept_result(args: argparse.Namespace) -> int:
    response = _agent_family_call(args, "family_accept_result")
    emit(response, args.json, f"accepted result {args.result_id} for {args.task_id}")
    return 0


def command_agent_artifacts(args: argparse.Namespace) -> int:
    response = _agent_family_call(args, "family_artifacts")
    listing = "\n".join(
        f"{item['path']}  {item['bytes']} bytes  {item['sha256']}"
        for item in response["artifacts"]
    ) or "no artifacts"
    emit(response, args.json, f"result_id: {response['result_id']}\n{listing}")
    return 0


def command_agent_artifact(args: argparse.Namespace) -> int:
    manifest = _agent_family_call(args, "family_artifacts")
    artifact = next((item for item in manifest["artifacts"] if item["path"] == args.path), None)
    if artifact is None:
        raise UsageError("artifact path is not part of this result")
    client = _agent_client()
    capability = _agent_capability(args, task_id=args.task_id)
    legacy = artifact["bytes"] <= 8 * 1024 * 1024 and client.server_bound is not True
    cached = None
    def fetch(offset, length):
        nonlocal cached
        if cached is not None:
            return cached[offset:offset + length]
        request = {
            "task_id": args.task_id, "result_id": manifest["result_id"],
            "path": args.path, **_all_mine(args),
        }
        if not legacy:
            request.update(offset=offset, length=length)
        response = client.call("family_artifact", request, capability=capability)
        if (response.get("task_id") != args.task_id or response.get("result_id") != manifest["result_id"]
                or response.get("path") != args.path
                or (not legacy and (response.get("offset") != offset or response.get("total_bytes") != artifact["bytes"]))
                or response.get("sha256") != artifact["sha256"]
                or response.get("bytes") != (artifact["bytes"] if legacy else length)):
            raise AiLinkError("agent artifact range does not match the persisted binding")
        try:
            data = base64.b64decode(response["body"].encode("ascii"), validate=True)
        except (KeyError, ValueError, AttributeError) as error:
            raise AiLinkError("agent broker returned malformed artifact bytes") from error
        if legacy:
            if len(data) != artifact["bytes"]:
                raise AiLinkError("legacy artifact length differs from the saved result")
            cached = data
            return cached[offset:offset + length]
        return data
    return _download_artifact(args, artifact, fetch)


def command_follow(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is not None:
        return command_follow_owner(args, client)
    engine = build_engine(args)
    deadline = time.monotonic() + args.timeout
    last = None
    while True:
        state = engine.task(args.task_id)
        if state.status != last:
            if not args.json:
                print(operator_text(describe(state)), flush=True)
            last = state.status
        if state.is_terminal or state.status == "waiting":
            emit(state.summary(), args.json, "")
            return 0 if state.status == "completed" else 1
        if time.monotonic() >= deadline:
            emit(
                state.summary(),
                args.json,
                f"still {state.status} after {args.timeout}s; the task keeps running "
                f"without this client",
            )
            return 75
        time.sleep(args.interval)


def command_follow_owner(args: argparse.Namespace, client: OwnerClient) -> int:
    deadline = time.monotonic() + args.timeout
    since = 0
    last_status = None
    reconnect_delays = (2, 4, 8, 16, 30)
    reconnects = 0
    reconnect = False
    while True:
        try:
            if reconnect:
                # Check the task afresh without advancing the watch cursor or
                # printing a status that watch may repeat after reconnection.
                _owner_state(client, args.task_id)
            remaining = max(0, int(deadline - time.monotonic()))
            value = _owner_json(
                client,
                "watch",
                {"task_id": args.task_id, "since_seq": since, "timeout_seconds": min(60, remaining)},
            )
            reconnect = False
        except ControlTransportError as error:
            if reconnects == len(reconnect_delays):
                raise ControlTransportError(
                    "owner follow could not reconnect after 5 attempts; "
                    "the task keeps running without this client. "
                    f"Check status or run follow again. Last transport error: {error}"
                ) from error
            delay = reconnect_delays[reconnects]
            reconnects += 1
            print(
                f"owner follow connection lost; reconnecting in {delay}s "
                f"(attempt {reconnects}/{len(reconnect_delays)})",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(delay)
            reconnect = True
            continue
        state = value["task"]
        since = value["next_seq"]
        if not args.json and state["status"] != last_status:
            print(operator_text(_describe_remote(state)), flush=True)
        last_status = state["status"]
        if state["status"] in {"completed", "failed", "cancelled", "waiting"}:
            emit(state, args.json, "")
            return 0 if state["status"] == "completed" else 1
        if time.monotonic() >= deadline:
            emit(
                state, args.json,
                f"still {state['status']}; the task keeps running on the coordinator",
            )
            return 75


def command_answer(args: argparse.Namespace) -> int:
    print(
        "answer does not expand the authorized file scope or permissions. "
        "Approval to edit extra files in this text will not authorize those edits.",
        file=sys.stderr,
    )
    client = build_owner_client()
    if client is None and load_config().agent is not None:
        value = _agent_client().call("family_answer", {
            "task_id": args.task_id, "question_id": args.question, "text": " ".join(args.text),
            **_all_mine(args)},
            capability=_agent_capability(args, task_id=args.task_id))
        all_mine = getattr(args, "all_mine", False)
        record_question_marks((value["task"],), all_mine=all_mine)
        emit(value, args.json, _describe_remote(value["task"], agent=True, all_mine=all_mine))
        return 0
    if getattr(args, "all_mine", False):
        raise UsageError("--all-mine requires a server-bound coordinator")
    if client is not None:
        state = _owner_state(client, args.task_id)
        value = _owner_json(
            client,
            "answer",
            {**_owner_cas(state), "question_id": args.question, "text": " ".join(args.text)},
        )
        emit(value, args.json, _describe_remote(value))
        return 0
    engine = build_engine(args)
    state = engine.answer(args.task_id, args.question, " ".join(args.text))
    emit(state.summary(), args.json, describe(state))
    return 0


def command_cancel(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is None and load_config().agent is not None:
        return command_agent_cancel(args)
    if getattr(args, "all_mine", False):
        raise UsageError("--all-mine requires a server-bound coordinator")
    reason = args.reason or "cancelled by the owner"
    if client is not None:
        state = _owner_state(client, args.task_id)
        value = _owner_json(client, "cancel", {**_owner_cas(state), "reason": reason})
        emit(value, args.json, f"cancelled {args.task_id}")
        return 0
    engine = build_engine(args)
    state = engine.cancel(args.task_id, reason)
    emit(state.summary(), args.json, f"cancelled {state.task_id}")
    return 0


def command_cleanup_retry(args: argparse.Namespace) -> int:
    salvage = args.group == "salvage"
    config = load_config()
    if config.agent is not None or config.control.get("backend") == "agent-only":
        raise UsageError(f"{args.group} is an owner action")
    client = build_owner_client()
    if client is not None:
        state = _owner_state(client, args.task_id)
        value = _owner_json(client, "salvage" if salvage else "cleanup_retry", _owner_cas(state))
    else:
        engine = build_engine(args)
        operation = engine.salvage_terminal_cleanup if salvage else engine.retry_terminal_cleanup
        value = operation(args.task_id).summary()
    message = "work queued for archival and cleanup" if salvage else "cleanup queued for recheck"
    emit(value, args.json, f"{message}: {args.task_id}")
    return 0


def command_retry(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is not None:
        state = _owner_state(client, args.task_id)
        value = _owner_json(client, "retry", {**_owner_cas(state), "reason": args.reason})
        emit(value, args.json, f"requeued {args.task_id}")
        return 0
    engine = build_engine(args)
    outcome = engine.retry(args.task_id, args.reason, priority=args.priority)
    emit(
        outcome.to_json(),
        args.json,
        f"requeued {outcome.task.task_id} in {outcome.lane}, position {outcome.position}",
    )
    return 0


def command_plan(args: argparse.Namespace) -> int:
    engine = build_engine(args)
    state = engine.task(args.task_id)
    memory = engine._memory_for(  # noqa: SLF001 - deliberate inspection entry point
        state, PlanExecutor()
    )
    plan = engine.plan_for(state, memory)
    described = plan.describe()
    described["plan_sha256"] = plan.sha256()
    described["memory"] = memory.to_payload()
    provision = engine.worktree_plan(state) if state.mode == "implement" else None
    described["worktree"] = provision.describe() if provision else None
    human = [f"plan for {state.task_id} ({plan.adapter}, lane {plan.lane})"]
    step_prefix = "step:" if is_marshal() else "$"
    if provision is not None:
        human.append(f"  {step_prefix} {' '.join(provision.create_argv())}")
    for step in described["steps"]:
        if "argv" in step:
            marker = "" if step["authoritative"] else "  [advisory only]"
            human.append(f"  {step_prefix} {' '.join(step['argv'])}{marker}")
            if step["stdin_sha256"]:
                human.append(
                    f"      stdin {step['stdin_bytes']} bytes sha256 {step['stdin_sha256']}"
                )
        else:
            human.append(f"  read {step['path']}")
    for note in described["notes"]:
        human.append(f"  note: {note}")
    if described["pending_extension"]:
        human.append(f"  BLOCKED: {described['pending_extension']}")
    emit(described, args.json, "\n".join(human), diagnostic=True)
    return 0


def command_run(args: argparse.Namespace) -> int:
    engine = build_engine(args)
    state = engine.task(args.task_id)
    executor = build_executor(args.executor, engine)
    if state.status == "prepared" and engine._requires_target_preflight(state):
        # A manual run is still not a shortcut around the target receipt.  It
        # may drive that read-only phase, then consume an already-recorded
        # owner authorization; it can never invent the authorization itself.
        preflight = engine.target_preflight(state.task_id, executor)
        state = engine.task(state.task_id)
        if state.status == "failed":
            raise AiLinkError((state.failure or {}).get("reason") or preflight.detail)
    if state.status == "prepared" and any(
        item.task_id == state.task_id for item in engine.preauthorized_ready(state.lane)
    ):
        state = engine.finalize_preauthorized(state.task_id)
    if state.status == "queued":
        claimed = engine.claim(state.lane, task_id=args.task_id)
        if claimed is None:
            emit(
                {"task_id": args.task_id, "status": "queued", "claimed": False},
                args.json,
                f"{args.task_id} stays queued: the lane gate did not pass. "
                "No live session was disturbed.",
            )
            return 75
        state = claimed
    outcome = engine.execute(args.task_id, executor)
    emit(
        outcome.to_json(), args.json, f"{outcome.task_id}: {outcome.status} — {outcome.detail}",
        diagnostic=True,
    )
    return 0 if outcome.status in ("completed", "waiting") else 1


def command_runner(args: argparse.Namespace) -> int:
    engine = build_engine(args)
    if args.runner_command == "serve":
        return command_runner_serve(args, engine)
    if args.runner_command == "status":
        return command_runner_status(args, engine)
    if args.runner_command == "lanes":
        lanes = runner_live_lanes(engine)
        emit(
            {"host_list": list(host_served_lanes()), "served_live": lanes},
            args.json,
            "served live: " + (", ".join(lanes) or "none"),
        )
        return 0
    if args.runner_command == "reap":
        recovered = engine.reap()
        emit(
            {"recovered": recovered},
            args.json,
            f"recovered {len(recovered)} task(s): {', '.join(recovered) or 'none'}",
        )
        return 0
    # The one-shot command must exercise the very same two-phase target
    # preflight, preauthorization and cancellation ordering as the daemon.
    # The former hand-written loop silently bypassed all three.
    from .scheduler import Scheduler

    if args.lane:
        lanes = [args.lane]
    elif args.executor == "live":
        lanes = [lane for lane in host_served_lanes() if lane in engine.topology.lanes]
    else:
        lanes = sorted(LANES)
    report = Scheduler(
        engine,
        lambda: build_executor(args.executor, engine),
        lanes=lanes,
    ).tick()
    acted = [outcome.to_json() for outcome in report.outcomes]
    emit(
        {"acted": acted, "recovered": report.recovered, "errors": report.errors},
        args.json,
        "\n".join(f"{entry['task_id']}: {entry['status']}" for entry in acted)
        or "nothing to do",
    )
    return 0 if not report.errors else 1


def runner_live_lanes(engine: Engine) -> list[str]:
    """Lanes the live runner serves: enabled on this host AND defined by the
    generation.  A built-in lane keeps the scheduler's own handling, exactly as
    when the unit pinned `--lanes`; a host-enabled lane the generation does not
    define is skipped, so a rollback that drops it cannot stop the runner."""
    lanes = []
    for lane in host_served_lanes():
        if lane in LANES or lane in engine.topology.lanes:
            lanes.append(lane)
        else:
            print(f"ai-link runner: {lane} is enabled on this host but not "
                  "defined by the running generation; not serving it", flush=True)
    return lanes


def command_runner_serve(args: argparse.Namespace, engine: Engine) -> int:
    """The always-on side. One worker per lane; a stuck lane stalls only itself."""
    from .scheduler import Scheduler

    if args.lanes:
        lanes = args.lanes.split(",")
    elif args.executor == "live":
        lanes = runner_live_lanes(engine)
    else:
        lanes = None
    scheduler = Scheduler(
        engine,
        lambda: build_executor(args.executor, engine),
        lanes=lanes,
        interval=args.interval,
        idle_interval=args.idle_interval,
        log=lambda message: print(operator_text(message), flush=True),
    )
    ticks = scheduler.serve(max_ticks=args.max_ticks)
    if args.json:
        emit({"ticks": ticks, "lanes": scheduler.lanes}, True, "")
    return 0


LEGACY_INVENTORY_GENERATION = "gen-legacy"


def runner_status_authority(engine: Engine) -> dict[str, Any]:
    """Bind the rollout gate to one broker store and active generation.

    This deliberately accepts only an attestation returned over the broker
    socket.  The runner's writable ``state_dir`` is a cache, not the production
    control ledger, and hashing that local path would create a convincing but
    false zero gate.
    """
    config = load_config()
    runner_generation = engine.topology.generation_id
    status: dict[str, Any] = {
        "schema_version": 1,
        "available": False,
        "admission_gate_bound": False,
        "diagnostic": "diagnostic-unavailable",
        "control_backend": getattr(engine.control, "name", "unknown"),
        "client_role": config.client_role,
        "config_source": config.source,
        "peer_role": None,
        "roles_enforced": False,
        "store": {"path_sha256": None, "instance_sha256": None},
        "inventory_generation": {
            "runner": runner_generation,
            "control": None,
            "match": False,
        },
        "control_generation": {"records": None, "head_sha256": None},
    }
    if not isinstance(engine.control, BrokerBackend):
        status["diagnostic"] = "production-broker-required"
        return status
    try:
        identity = engine.control.ping()
    except Exception:  # noqa: BLE001 - an absent attestation is always fail-closed
        # The terminal-transfer half has its own fail-closed projection.  A
        # socket, decoding or rolling-service failure must not replace the
        # structured gate with a traceback that operator automation cannot
        # parse.
        return status
    attestation = identity.get("control_authority")
    if not isinstance(attestation, dict) or attestation.get("schema_version") != 1:
        # Expected while a new CLI briefly overlaps an older control service.
        return status
    store = attestation.get("store")
    control_generation = attestation.get("control_generation")
    control_inventory = attestation.get("inventory_generation")
    if not isinstance(store, dict) or not isinstance(control_generation, dict):
        return status
    digests = (
        store.get("path_sha256"),
        store.get("instance_sha256"),
        control_generation.get("head_sha256"),
    )
    if any(
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        for value in digests
    ):
        return status
    records = control_generation.get("records")
    if not isinstance(records, int) or isinstance(records, bool) or records < 0:
        return status
    if not isinstance(control_inventory, str) or not control_inventory:
        status["diagnostic"] = "inventory-generation-unattested"
        return status
    legacy_generation = (
        runner_generation == LEGACY_INVENTORY_GENERATION
        or control_inventory == LEGACY_INVENTORY_GENERATION
    )
    generations_match = (
        control_inventory == runner_generation and not legacy_generation
    )
    control_generation_nonempty = (
        records > 0 and control_generation["head_sha256"] != "0" * 64
    )
    status.update(
        {
            "available": True,
            "peer_role": identity.get("role"),
            "roles_enforced": identity.get("enforcing") is True,
            "store": {
                "path_sha256": store["path_sha256"],
                "instance_sha256": store["instance_sha256"],
            },
            "inventory_generation": {
                "runner": runner_generation,
                "control": control_inventory,
                "match": generations_match,
            },
            "control_generation": {
                "records": records,
                "head_sha256": control_generation["head_sha256"],
            },
        }
    )
    production_identity = (
        config.client_role == "runner"
        and config.source == str(RUNNER_CONFIG_PATH)
        and identity.get("role") == "runner"
        and identity.get("enforcing") is True
    )
    status["admission_gate_bound"] = (
        production_identity and generations_match and control_generation_nonempty
    )
    status["diagnostic"] = (
        "legacy-inventory-generation-refused"
        if legacy_generation
        else (
            "production-runner-identity-required"
            if not production_identity
            else (
                "inventory-generation-mismatch"
                if not generations_match
                else (
                    "control-generation-empty"
                    if not control_generation_nonempty
                    else "ok"
                )
            )
        )
    )
    return status


def _automatic_redrive_contract(
    _tasks: list[dict[str, Any]], reported_transfer: Any
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Return complete aggregate/task telemetry shapes before freshness overlay."""
    aggregate: dict[str, Any] = {
        "enabled": False,
        "telemetry_state": "unavailable",
        "selection": None,
        "base_seconds": None,
        "maximum_seconds": None,
        "never_redriven": None,
        "never_redriven_since_scheduler_start": None,
        "restart_policy": None,
        "scheduler_started_at": None,
        "last_selected_by_lane": {},
    }
    observed: dict[str, dict[str, Any]] = {}
    if isinstance(reported_transfer, dict):
        reported_aggregate = reported_transfer.get("automatic_redrive")
        if isinstance(reported_aggregate, dict):
            aggregate.update(reported_aggregate)
        observed = {
            task.get("task_id"): task.get("automatic_redrive")
            for task in reported_transfer.get("tasks", [])
            if isinstance(task, dict)
            and isinstance(task.get("task_id"), str)
            and isinstance(task.get("automatic_redrive"), dict)
        }
    return aggregate, observed


def _task_redrive_placeholder() -> dict[str, Any]:
    return {
        "component": None,
        "attempts": None,
        "attempts_since_scheduler_start": None,
        "last_attempt_at": None,
        "next_retry_in_seconds": None,
        "retry_after_seconds": None,
        "provider_start_allowed": False,
        "telemetry_state": "unavailable",
    }


def command_runner_status(args: argparse.Namespace, engine: Engine) -> int:
    """What the scheduler last reported, next to what the queue actually holds."""
    from .scheduler import RUNNER_STATUS_FRESH_SECONDS, read_status

    if getattr(args, "authority_only", False):
        # A health gate asks one question. Projecting the whole ledger for it
        # took 80-120 s on a busy center and failed every deploy's warm-up.
        authority = runner_status_authority(engine)
        if getattr(args, "json", False):
            print(json.dumps({"authority": authority}, ensure_ascii=False, sort_keys=True))
        else:
            print("authority available" if authority.get("available") else "authority unavailable")
        return 0 if authority.get("available") else 1
    reported = read_status(engine.store.root)
    states = list(engine.snapshot().values())
    lanes = {
        lane: {
            "queued": sum(1 for s in states if s.lane == lane and s.status == "queued"),
            "in_flight": sum(
                1
                for s in states
                if s.lane == lane and s.status in ("claimed", "running", "waiting")
            ),
            "worker": (reported or {}).get("lanes", {}).get(lane),
        }
        for lane in sorted(LANES)
    }
    # The ledger is authority for the count/age gate.  A scheduler status file
    # may be stale, so it can contribute retry telemetry but never decide that
    # admission is safe.
    terminal_transfer = engine.terminal_transfer_diagnostics()
    reported_transfer = (reported or {}).get("terminal_transfer")
    observed_at = (reported or {}).get("updated_at")
    telemetry_age: float | None = None
    telemetry_fresh = False
    if isinstance(observed_at, str):
        try:
            telemetry_age = (
                dt.datetime.now(dt.timezone.utc)
                - parse_iso(observed_at, "runner.updated_at")
            ).total_seconds()
            telemetry_fresh = 0 <= telemetry_age <= RUNNER_STATUS_FRESH_SECONDS
        except AiLinkError:
            telemetry_age = None
    transfer_report_available = (
        isinstance(reported_transfer, dict)
        and reported_transfer.get("available", True) is not False
    )
    telemetry_usable = telemetry_fresh and transfer_report_available
    automatic_redrive, observed = _automatic_redrive_contract(
        terminal_transfer["tasks"], reported_transfer
    )
    terminal_transfer["scheduler_telemetry"] = {
        "available": reported is not None and transfer_report_available,
        "fresh": telemetry_fresh,
        "observed_at": observed_at if isinstance(observed_at, str) else None,
        "age_seconds": max(0, int(telemetry_age)) if telemetry_age is not None else None,
        "maximum_age_seconds": RUNNER_STATUS_FRESH_SECONDS,
    }
    terminal_transfer["scheduler_observed_at"] = (
        observed_at if isinstance(observed_at, str) else None
    )
    telemetry_state = "fresh"
    if telemetry_usable:
        for task in terminal_transfer["tasks"]:
            task_redrive = _task_redrive_placeholder()
            task_redrive.update(observed.get(task["task_id"], {}))
            task_redrive["telemetry_state"] = "fresh"
            task["automatic_redrive"] = task_redrive
    else:
        # Count/age/admission_safe above still come freshly from the ledger.
        # Retry liveness is report-file telemetry, so unknown or stale data is
        # explicitly disabled instead of preserving a dead scheduler's True.
        telemetry_state = "stale" if reported is not None else "unavailable"
        if telemetry_fresh and not transfer_report_available:
            telemetry_state = "diagnostic-unavailable"
        for task in terminal_transfer["tasks"]:
            task_redrive = _task_redrive_placeholder()
            task_redrive.update(observed.get(task["task_id"], {}))
            task_redrive.update(
                {
                    "provider_start_allowed": False,
                    "telemetry_state": telemetry_state,
                }
            )
            task["automatic_redrive"] = task_redrive
        terminal_transfer["alert"] = True
        reason = f"scheduler-telemetry-{telemetry_state}"
        if reason not in terminal_transfer["alert_reasons"]:
            terminal_transfer["alert_reasons"].append(reason)
    automatic_redrive.update(
        {
            "enabled": automatic_redrive.get("enabled") is True
            if telemetry_usable
            else False,
            "telemetry_state": telemetry_state,
            # These names assert observed history, not merely which transfers
            # are pending.  A missing/stale scheduler report cannot truthfully
            # make that assertion, so preserve the keys but publish JSON null.
            "never_redriven": automatic_redrive.get("never_redriven")
            if telemetry_usable
            else None,
            "never_redriven_since_scheduler_start": automatic_redrive.get(
                "never_redriven_since_scheduler_start"
            )
            if telemetry_usable
            else None,
        }
    )
    terminal_transfer["automatic_redrive"] = automatic_redrive
    authority = runner_status_authority(engine)
    payload = {
        "scheduler": reported,
        "authority": authority,
        "lanes": lanes,
        "terminal_transfer": terminal_transfer,
    }
    if reported is None:
        human = "no scheduler has reported here; run `marshal runner serve`"
    else:
        human = f"scheduler pid {reported['pid']}, updated {reported['updated_at']}"
        for lane, entry in lanes.items():
            worker = entry["worker"] or {}
            served = "served" if worker.get("owned") else "NOT SERVED"
            human += (
                f"\n{lane:<12} queued {entry['queued']:<3} running "
                f"{entry['in_flight']:<3} {served:<10} {worker.get('last_tick', '-')}"
            )
    human += (
        "\nauthority gate "
        + ("BOUND" if authority["admission_gate_bound"] else "BLOCKED")
        + f" ({authority['diagnostic']})"
        + "\nterminal transfers parked "
        f"{terminal_transfer.get('pending_count', '?')}; "
        f"alert {'YES' if terminal_transfer.get('alert') else 'no'}; "
        "scheduler telemetry "
        + terminal_transfer["automatic_redrive"]["telemetry_state"]
    )
    emit(payload, args.json, human, diagnostic=True)
    return 0


def command_compact_ledger(args: argparse.Namespace) -> int:
    _, ledger, _ = _open_task_store(args, load_config())
    if isinstance(ledger, ControlLedger):
        raise UsageError("on the control host run controld.py --compact-ledger "
                         "(add --execute to apply)")
    stats = ledger.compact(execute=args.execute)
    outcome = "disabled" if not stats["enabled"] else "applied" if stats["executed"] else "preview"
    lines = [
        f"{outcome}: {stats['compacted_tasks']} tasks, {stats['compacted_records']} records, "
        f"{stats['bytes_before']} → {stats['bytes_after']} bytes"
    ]
    if stats["enabled"]:
        lines.append(f"Historical nonstandard keys: {stats['legacy_idempotency_keys']}")
        holds = stats["recovery_tasks"]
        lines.append(f"Tasks retained for recovery: {len(holds)}")
        for task_id, reason in holds.items():
            detail = stats["summary_errors"].get(task_id)
            lines.append(f"  {task_id}: {reason}" + (f" ({detail})" if detail else ""))
    emit(stats, args.json, "\n".join(lines))
    return 0


def command_verify(args: argparse.Namespace) -> int:
    owner_client = build_owner_client()
    if owner_client is not None:
        ping = _owner_json(owner_client, "ping", {})
        tasks = _owner_json(owner_client, "list", {"include_terminal": True})
        if not isinstance(ping, dict) or ping.get("pong") is not True:
            raise AiLinkError("owner RPC verify could not reach the coordinator")
        visible = tasks if isinstance(tasks, list) else []
        payload = {
            "authority": ping.get("authority", OWNER_AUTHORITY),
            "records": None,
            "tasks": len(visible),
            "by_status": {},
        }
        for item in visible:
            if isinstance(item, dict) and item.get("status"):
                status = str(item["status"])
                payload["by_status"][status] = payload["by_status"].get(status, 0) + 1
        emit(
            payload,
            args.json,
            f"Coordinator reachable; {payload['tasks']} visible tasks"
            + (
                ", " + ", ".join(f"{count} {name}" for name, count in sorted(payload["by_status"].items()))
                if payload["by_status"]
                else ""
            ),
            diagnostic=True,
        )
        return 0
    engine = build_engine(args)
    digest = engine.ledger.digest()
    states = engine.snapshot()
    payload = {
        **digest,
        "by_status": {
            status: sum(1 for state in states.values() if state.status == status)
            for status in STATES
            if any(state.status == status for state in states.values())
        },
    }
    emit(
        payload,
        args.json,
        f"ledger OK: {digest['records']} records, {digest['tasks']} tasks, "
        f"head {digest['head_sha256'][:16]}",
    )
    return 0


def command_preflight(args: argparse.Namespace) -> int:
    engine = build_engine(args)
    state = engine.task(args.task_id)
    drift = engine._drift(state)  # noqa: SLF001 - deliberate inspection entry point
    payload = {"task_id": state.task_id, "ok": drift is None, "detail": drift or "no drift"}
    emit(payload, args.json, f"{state.task_id}: {payload['detail']}", diagnostic=True)
    return 0 if drift is None else 1


def inspect_node_authority(
    node_root: Path,
    *,
    expected_uid: int | None = None,
    expected_gid: int | None = None,
    expected_lock_gid: int | None = None,
) -> dict[str, Any]:
    """Prove the broker's lifecycle files and hash chain, or raise."""
    from .nodes import NodeLog

    uid = pwd.getpwnam("ai-link-control").pw_uid if expected_uid is None else expected_uid
    gid = grp.getgrnam("ai-link").gr_gid if expected_gid is None else expected_gid
    lock_gid = (
        (
            gid
            if expected_uid is not None and expected_gid is not None
            else pwd.getpwnam("ai-link-control").pw_gid
        )
        if expected_lock_gid is None
        else expected_lock_gid
    )
    files = {}
    for name, expected_mode, file_gid, group_name in (
        ("nodes.jsonl", 0o640, gid, "ai-link"),
        ("nodes.lock", 0o600, lock_gid, "ai-link-control"),
    ):
        path = node_root / name
        info = path.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
        ):
            raise AiLinkError(
                f"{path} must be one real regular file, never a symlink or hardlink"
            )
        if (
            stat.S_IMODE(info.st_mode) != expected_mode
            or info.st_uid != uid
            or info.st_gid != file_gid
        ):
            raise AiLinkError(
                f"{path} metadata is {info.st_uid}:{info.st_gid} "
                f"{stat.S_IMODE(info.st_mode):04o}; expected "
                f"ai-link-control:{group_name} {expected_mode:04o}"
            )
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise AiLinkError(f"{path} changed identity during doctor")
        finally:
            os.close(descriptor)
        files[name] = {
            "owner": "ai-link-control",
            "group": group_name,
            "mode": f"{expected_mode:04o}",
            "links": 1,
        }
    return {
        "files": files,
        "head_sha256": NodeLog(node_root, expected_owner_uid=uid).head(),
    }


def _validate_broker_node_authority(
    identity: Any, expected_path: str
) -> dict[str, Any]:
    """Validate a broker lifecycle proof against one caller-pinned path."""
    if not isinstance(identity, dict):
        raise AiLinkError("broker ping did not return an identity object")
    attestation = identity.get("node_authority")
    if not isinstance(attestation, dict):
        raise AiLinkError("broker ping omitted the node authority attestation")
    if attestation.get("verified") is not True:
        raise AiLinkError("broker did not verify the node authority")
    if attestation.get("path") != expected_path:
        raise AiLinkError(
            "broker node authority attested an unexpected lifecycle path"
        )
    head = attestation.get("head_sha256")
    if (
        not isinstance(head, str)
        or len(head) != 64
        or any(character not in "0123456789abcdef" for character in head)
    ):
        raise AiLinkError(
            "broker node authority head is not one lowercase SHA-256 digest"
        )
    return {"head_sha256": head, "verification": "broker-ping"}


def inspect_broker_node_authority(identity: Any, node_root: Path) -> dict[str, Any]:
    """Validate production lifecycle proof returned by the control socket."""
    expected_path = "/var/lib/ai-link"
    if str(node_root) != expected_path:
        raise AiLinkError(
            f"broker node lifecycle resolves to {node_root}, expected {expected_path}"
        )
    return _validate_broker_node_authority(identity, expected_path)


def command_doctor(args: argparse.Namespace) -> int:
    """What is actually configured, and what is honestly not protected."""
    owner_client = build_owner_client()
    if owner_client is not None:
        return _command_doctor_owner(args, owner_client)
    engine = _diagnostics(args)
    config = load_config()
    store = engine.store
    backend = config.control.get("backend", "local-ledger")
    try:
        control = backend_for(config.control, Ledger(store))
        reachable = control.head()
        control_error = None
    except AiLinkError as error:
        control, reachable, control_error = None, None, str(error)
    identity = None
    if control is not None and hasattr(control, "ping"):
        try:
            identity = control.ping()
        except AiLinkError:  # pragma: no cover - already reported as unreachable
            identity = None
    payload = {
        "state_dir": str(store.root),
        "config_source": config.source,
        "trust_environment": config.trust_environment,
        "control_backend": backend,
        "authority": control.authority if control else f"{backend} (unreachable)",
        "control_reachable": reachable is not None,
        "control_error": control_error,
        "identity": identity,
        "registry": str(engine.registry.source) if engine.registry is not None else None,
        "repositories": sorted(engine.registry.repositories) if engine.registry is not None else [],
        "ledger": engine.ledger.digest(),
        "lanes": {
            name: {
                "queued": sum(
                    1
                    for state in engine.snapshot().values()
                    if state.lane == name and state.status == "queued"
                ),
            }
            for name in sorted(LANES)
        },
        "cooldowns": engine.cooldowns(),
        "warnings": [],
    }
    node_root = config.node_state_dir or store.root
    node_authority = {
        "path": str(node_root),
        "shared_with_runner": config.node_state_dir is not None,
        "verified": False,
        "head_sha256": None,
        "files": {},
        "error": None,
    }
    try:
        if backend == "broker":
            inspected = inspect_broker_node_authority(identity, Path(node_root))
            node_authority.update(inspected)
        else:
            from .nodes import NodeLog

            node_authority["head_sha256"] = NodeLog(node_root).head()
        node_authority["verified"] = True
    except (AiLinkError, OSError, KeyError) as error:
        node_authority["error"] = str(error)
        payload["warnings"].append(
            f"the shared node lifecycle authority is unreadable or corrupt: {error}"
        )
    payload["node_authority"] = node_authority
    backup_status = None
    backup_helper = Path("/usr/local/sbin/ai-link-backup")
    if backup_helper.is_file() and not backup_helper.is_symlink():
        result = subprocess.run(
            [str(backup_helper), "status"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        try:
            backup_status = json.loads(result.stdout)
        except (TypeError, ValueError):
            backup_status = {
                "configured": False,
                "external_backed_up": False,
                "error": result.stderr.strip() or "backup status is unreadable",
            }
        payload["external_backup"] = backup_status
        if not backup_status.get("external_backed_up"):
            payload["warnings"].append(
                "handoff/result/artifact CAS and owner receipts have no verified "
                "external DR snapshot"
            )
    if control_error:
        payload["warnings"].append(
            f"the configured control backend is not usable: {control_error}"
        )
    if backend == "local-ledger":
        payload["warnings"].append(
            "the control store is owned by this UID: the ledger is an audit trail, "
            "not an authority boundary. See ops/marshal/SECURITY.md and install/."
        )
    if identity is not None and not identity.get("enforcing", False):
        payload["warnings"].append(
            "the control service has no role map: every caller that can reach the "
            "socket has owner rights, including approval. Install "
            "/etc/ai-link/roles.json and pass --roles in the unit."
        )
    if config.trust_environment:
        payload["warnings"].append(
            "trust_environment is on: AI_LINK_STATE_DIR and AI_LINK_REGISTRY can "
            "redirect this command. A production install turns it off."
        )
    ledger_exists = backend == "local-ledger" and store.ledger.exists()
    if ledger_exists:
        mode = oct(store.ledger.stat().st_mode & 0o777)[2:]
        if mode != "600":
            payload["warnings"].append(f"ledger mode is {mode}, expected 600")
    human = [
        f"state dir      {payload['state_dir']}",
        f"config         {payload['config_source']}",
        f"authority      {payload['authority']}",
        f"registry       {payload['registry'] or 'unconfigured'} ({len(payload['repositories'])} repos)",
        f"ledger         {payload['ledger']['records']} records, "
        f"{payload['ledger']['tasks']} tasks",
        "node authority "
        + (
            f"verified: {node_authority['path']} head {str(node_authority['head_sha256'])[:16]}"
            if node_authority["verified"]
            else f"FAILED: {node_authority['error']}"
        ),
    ]
    if identity is not None:
        human.append(
            f"identity       uid {identity.get('uid')} as {identity.get('role')}"
            + ("" if identity.get("enforcing") else " (roles NOT enforced)")
        )
    if backup_status is not None:
        human.append(
            "external DR    "
            + (
                f"verified: {backup_status.get('latest')}"
                if backup_status.get("external_backed_up")
                else f"NOT READY: {backup_status.get('error')}"
            )
        )
    for lane, entry in payload["cooldowns"].items():
        human.append(
            f"cooldown       {lane}: {entry['classification']} until {entry['cooldown_until']}"
        )
    for warning in payload["warnings"]:
        human.append(f"WARNING        {warning}")
    emit(payload, args.json, "\n".join(human), diagnostic=True)
    return 0 if not (backend == "broker" and not node_authority["verified"]) else 1


def _command_doctor_owner(args: argparse.Namespace, client: OwnerClient) -> int:
    """Read workstation diagnostics from the authoritative owner gateway."""
    config = load_config()
    backend = config.control.get("backend", "owner-rpc-only")
    ping = _owner_json(client, "ping", {})
    lanes = _owner_json(client, "lanes", {})
    tasks = _owner_json(client, "list", {"include_terminal": False})
    registry = load_registry(config.registry)
    queued = {}
    if isinstance(lanes, list):
        for entry in lanes:
            if isinstance(entry, dict) and entry.get("lane"):
                queued[str(entry["lane"])] = int(entry.get("queued") or 0)
    # Retain the installed profile's synthetic diagnostic identity for its clients.
    rpc_uid = "owner-rpc" if PROFILE.source == PUBLIC_PROFILE else "owner-rpc"
    payload = {
        "state_dir": str(config.owner.get("outbox") if config.owner else config.state_dir),
        "config_source": config.source,
        "trust_environment": config.trust_environment,
        "control_backend": backend,
        "authority": ping.get("authority", OWNER_AUTHORITY) if isinstance(ping, dict) else OWNER_AUTHORITY,
        "control_reachable": isinstance(ping, dict) and ping.get("pong") is True,
        "control_error": None,
        "identity": {"role": "owner", "enforcing": True, "uid": rpc_uid},
        "registry": str(registry.source),
        "repositories": sorted(registry.repositories),
        "ledger": {"records": None, "tasks": len(tasks) if isinstance(tasks, list) else 0},
        "lanes": {name: {"queued": queued.get(name, 0)} for name in sorted(LANES)},
        "cooldowns": {},
        "warnings": [],
    }
    if backend != "owner-rpc-only":
        payload["warnings"].append(
            f"owner workstation control backend is {backend!r}; expected owner-rpc-only"
        )
    if config.trust_environment:
        payload["warnings"].append(
            "trust_environment is on: AI_LINK_STATE_DIR and AI_LINK_REGISTRY can "
            "redirect this command. A production install turns it off."
        )
    if not payload["control_reachable"]:
        payload["control_error"] = "owner RPC ping failed"
        payload["warnings"].append("the pinned owner gateway did not pong")
    human = [
        f"state dir      {payload['state_dir']}",
        f"config         {payload['config_source']}",
        f"authority      {payload['authority']}",
        f"registry       {payload['registry']} ({len(payload['repositories'])} repos)",
        "identity       owner via pinned owner RPC",
        f"ledger         remote; {payload['ledger']['tasks']} visible tasks",
    ]
    for warning in payload["warnings"]:
        human.append(f"WARNING        {warning}")
    emit(payload, args.json, "\n".join(human), diagnostic=True)
    return 0 if payload["control_reachable"] else 1


def command_intent(args: argparse.Namespace) -> int:
    """Produce a signed owner intent on the machine the owner decides from.

    This is the only command that does not touch the ledger: it writes a
    document to stdout for the owner to send to the coordinator, typically
    through the forced-command SSH key that runs `ai-link-owner-ingress`.

        marshal intent approve TASK --sha SHA | ssh ai-link-owner@coordinator
    """
    from .ingress import build_intent, load_key, sign, write_key

    key_path = Path(args.key).expanduser()
    if args.generate_key:
        try:
            target = write_key(key_path)
        except FileExistsError:
            raise UsageError(
                f"{key_path} already exists; rotating a key is a deliberate act, "
                "so remove it yourself first"
            ) from None
        print(operator_text(f"wrote {target}"))
        if is_marshal():
            print("install the same bytes at the configured ingress key path on the coordinator")
        else:
            print("install the same bytes as /var/lib/ai-link-owner/ingress.key on the coordinator")
        return 0
    intent = build_intent(
        args.intent,
        args.task_id,
        packet_sha256=args.sha,
        text=args.text,
    )
    # A filtered wire document would fail verification. Require public text
    # before signing so the decision and its MAC survive output filtering.
    if intent.text is not None and operator_text(intent.text) != intent.text:
        raise UsageError("intent text contains private deployment details; use public labels")
    key = load_key(key_path, generate_command="marshal intent --generate-key")
    sys.stdout.buffer.write(sign(intent, key))
    return 0


def command_lanes(args: argparse.Namespace) -> int:
    client = build_owner_client()
    if client is not None:
        payload = _owner_json(client, "lanes", {})
        human = "\n".join(
            f"{entry['lane']:<12} queued {entry['queued']:<3} running "
            f"{entry['in_flight']:<3} {entry['description']}"
            for entry in payload
        )
        emit(payload, args.json, human)
        return 0
    engine = _diagnostics(args)
    states = list(engine.snapshot().values())
    cooldowns = engine.cooldowns()
    transports = {}
    if PROFILE.source != PUBLIC_PROFILE:
        from .scheduler import reported_transport_cooldowns

        transports = reported_transport_cooldowns(engine.store.root)

    def placement_report(lane_name: str) -> dict[str, Any] | None:
        if lane_name not in engine.topology.lanes:
            return None
        placement = engine.placement(lane_name).describe()
        if engine._codex_on_darwin(lane_name):
            placement["capacity"] = None
            placement["detail"] = re.sub(
                r"\((\d+)/\d+ in flight\)", r"(\1 in flight)",
                str(placement["detail"]),
            )
        return placement

    payload = [
        {
            "lane": lane.name,
            "host": lane.host,
            "target_agent": lane.target_agent,
            "concurrency": None if engine._codex_on_darwin(lane.name) else lane.concurrency,
            "queued": sum(1 for state in states if state.lane == lane.name and state.status == "queued"),
            "in_flight": sum(
                1
                for state in states
                if state.lane == lane.name and state.status in ("claimed", "running", "waiting")
            ),
            "cooldown": cooldowns.get(lane.name),
            "transport_cooldown": transports.get(lane.host),
            "capacity": (
                None
                if engine._codex_on_darwin(lane.name)
                else (
                    engine.topology.capacity(lane.name)
                    if lane.name in engine.topology.lanes
                    else lane.concurrency
                )
            ),
            "placement": placement_report(lane.name),
            "description": lane.description,
        }
        for lane in sorted(
            {**LANES, **engine.topology.lanes}.values(), key=lambda item: item.name
        )
    ]
    human = "\n".join(
        f"{entry['lane']:<12} queued {entry['queued']:<3} running {entry['in_flight']:<3} "
        + (
            f"COOLING ({entry['cooldown']['classification']} until "
            f"{entry['cooldown']['cooldown_until']}) "
            if entry["cooldown"]
            else ""
        )
        + (
            ""
            if entry["placement"] is None or entry["placement"]["ok"]
            else f"NOT ADMITTING ({entry['placement']['detail']}) "
        )
        + entry["description"]
        for entry in payload
    )
    emit(
        {"generation": engine.topology.generation_id, "lanes": payload}
        if not engine.topology.legacy
        else payload,
        args.json,
        human,
    )
    return 0


def command_node_source_edit(args: argparse.Namespace) -> int:
    """`node add` / `node add-agent`: edit a schema-2 inventory source only."""
    from .inventory_source import add_agent, add_node, agent_entry, read_source, write_source

    source = Path(args.source).expanduser()
    entry = agent_entry(
        route=args.route, transport=args.transport, endpoint=args.endpoint,
        description=args.description, capacity=args.capacity,
        exclusive_write=not args.shared_write,
    )
    document = read_source(source)
    if args.node_command == "add":
        edited = add_node(document, args.name, args.platform, args.agent, entry)
    else:
        edited = add_agent(document, args.name, args.agent, entry)
    write_source(source, edited)
    lane = lane_for(args.agent, args.name)
    emit(
        {"source": str(source), "node": args.name, "agent": args.agent, "lane": lane,
         "node_id": entry["node_id"], "instance_id": entry["instance_id"],
         "state": entry["state"]},
        args.json,
        f"{args.agent} on {args.name} added to {source} as lane {lane}, disabled. "
        "Raise `generation`, stage it as root, and enable the node after cutover; "
        "the host serves the lane only once served-lanes.json enables it.",
    )
    return 0


def command_node(args: argparse.Namespace) -> int:
    """Owner-side node lifecycle.

    Read operations work anywhere.  Every write refuses unless this client is
    configured as the owner, because draining a node decides what the scheduler
    is allowed to do and re-enabling one decides what a machine is allowed to
    receive.  That is the same boundary `approve` sits behind, expressed in the
    one place a convenience command would otherwise quietly widen it.
    """
    from .inventory import load_inventory, new_instance_id, new_node_id
    from .nodes import NodeAdmin, NodeLog
    from .topology import build_topology, current_topology, legacy_topology

    if args.node_command in {"add", "add-agent"}:
        return command_node_source_edit(args)
    config = load_config()
    if args.node_command == "generate-id":
        emit(
            {"node_id": new_node_id(), "instance_id": new_instance_id()},
            args.json,
            "these identities are random and carry no hostname, address or route",
        )
        return 0
    state_override = getattr(args, "state_dir", None)
    inventory_override = getattr(args, "inventory", None)
    # Explicit node paths are the isolated development/test surface. They must
    # not be silently rerouted through a workstation's installed owner config;
    # production commands have neither override and use the coordinator.
    owner_client = None if (state_override or inventory_override) else build_owner_client()
    if args.node_command == "stage":
        if owner_client is None:
            raise UsageError(
                "node stage is a signed owner RPC; on the control host retain and "
                "activate it with /usr/local/lib/ai-link/stage-inventory.py"
            )
        source = Path(args.source).expanduser()
        if source.is_symlink():
            raise AiLinkError(f"refusing symlink inventory source: {source}")
        descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(descriptor)
            if not __import__("stat").S_ISREG(info.st_mode) or info.st_nlink != 1 \
                    or info.st_size <= 0 or info.st_size > 256 * 1024:
                raise AiLinkError("inventory source must be one bounded regular file")
            body = os.read(descriptor, 256 * 1024 + 1)
            if len(body) != info.st_size:
                raise AiLinkError("inventory source changed while being read")
        finally:
            os.close(descriptor)
        response = owner_client.call(
            "node_stage",
            {"inventory_sha256": hashlib.sha256(body).hexdigest(), "activate": False},
            body=body,
            content_type="application/vnd.ai-link.inventory+json",
        )
        if not response.ok:
            raise AiLinkError(response.error or f"owner RPC failed with code {response.code}")
        value = json.loads(response.body.decode("utf-8"))
        emit(value, args.json, f"{value['generation_id']}: validated by the coordinator; not activated")
        return 0
    if owner_client is not None:
        # The scheduler reads the coordinator's log. Each workstation node
        # command goes through signed RPC so its record lands in that log.
        return command_node_owner(args, owner_client)
    # The lifecycle log is shared, not per-client: a drain the scheduler cannot
    # see would stop nothing. An explicit --state-dir still wins, because that
    # is the development and test path and it is the caller being explicit.
    #
    # Deliberately not a `Store`: that would force the directory to 0700, and
    # the shared location is 0750 root-owned precisely so the runner can read
    # what the owner writes. Tightening it here would break the reader.
    node_state_dir = Path(
        state_override
        if state_override
        else (config.node_state_dir or config.state_dir)
    )
    path = Path(inventory_override) if inventory_override else None

    if path is None:
        from .inventory import installed_inventory_path

        path = installed_inventory_path()
    if path is None:
        topology = legacy_topology()
        if args.node_command in ("list", "status"):
            emit(
                topology.describe(),
                args.json,
                "no node inventory is installed; the legacy lane table is the "
                "running generation and there is nothing to drain or relocate",
            )
            return 0
        raise UsageError(
            "no node inventory is installed; stage one with "
            "install/stage-inventory.py before using node lifecycle commands"
        )

    inventory = load_inventory(path)
    node_state_dir.mkdir(parents=True, exist_ok=True)
    log = NodeLog(node_state_dir)
    admin = NodeAdmin(inventory, log, actor=args.actor)

    if args.node_command == "list":
        listing = admin.listing()
        human = "\n".join(
            f"{entry['node_id']}  {entry['host']}  {entry['lane']:<12} {entry['state']:<9} "
            f"{entry['profile']:<14} route={entry['active_route']}"
            f"({entry['route']['endpoint']}) epoch={entry['authority_epoch']}"
            for entry in listing["nodes"]
        )
        emit(listing, args.json, human or "no nodes")
        return 0

    if args.node_command == "status":
        value = admin.status(args.node_id)
        emit(value, args.json, canonical_json(value).decode("utf-8"))
        return 0

    if args.node_command == "topology":
        topology = current_topology(inventory_path=path, state_dir=node_state_dir)
        emit(topology.describe(), True, "")
        return 0

    _require_owner_role(config, args.node_command)

    writes = {
        "drain": lambda: admin.drain(args.node_id, reason=args.reason or ""),
        "enable": lambda: admin.enable(args.node_id, reason=args.reason or ""),
        "disable": lambda: admin.disable(args.node_id, reason=args.reason or ""),
        # Health is an observation, not an authorization: `offline` and
        # `online` write a timestamped record that expires on its own, and
        # neither of them moves the node's lifecycle state. Recovering from a
        # blip therefore needs no owner decision at all.
        "offline": lambda: admin.observe_health(
            args.node_id, "offline", reason=args.reason or ""
        ),
        "online": lambda: admin.observe_health(
            args.node_id, "online", reason=args.reason or ""
        ),
        "relocate": lambda: admin.relocate(
            args.node_id, args.route, reason=args.reason or ""
        ),
        "replace": lambda: admin.replace_instance(
            args.node_id, args.instance_id, reason=args.reason or ""
        ),
        "enroll": lambda: admin.enroll(
            args.node_id,
            profile=args.profile,
            fingerprints=list(args.fingerprint),
            reason=args.reason or "",
        ),
        "approve": lambda: admin.approve(
            args.node_id, args.fingerprint_value, reason=args.reason or ""
        ),
        "revoke": lambda: admin.revoke(args.node_id, reason=args.reason or ""),
        "remove": lambda: admin.remove(args.node_id, reason=args.reason or ""),
    }
    record = writes[args.node_command]()
    lifecycle = admin.lifecycles()[args.node_id]
    payload = {
        "record": {
            key: record[key]
            for key in ("seq", "event", "node_id", "recorded_at", "authority_epoch")
        },
        "node": lifecycle.describe(),
    }
    emit(
        payload,
        args.json,
        f"{args.node_id}: {record['event']} -> {lifecycle.state} "
        f"(epoch {lifecycle.authority_epoch})",
    )
    return 0


#: Which owner RPC operation each `ai-link node <verb>` maps onto.  Reads are
#: ephemeral signed requests; mutations go through the durable outbox so a lost
#: reply is replayed by request id rather than retyped.
NODE_RPC_OPERATIONS = {
    "list": "node_list",
    "status": "node_status",
    "topology": "node_topology",
    "drain": "node_drain",
    "enable": "node_enable",
    "disable": "node_disable",
    "relocate": "node_relocate",
    "replace": "node_replace",
    "enroll": "node_enroll",
    "approve": "node_approve",
    "revoke": "node_revoke",
    "remove": "node_remove",
    "offline": "node_observe_health",
    "online": "node_observe_health",
}


def command_node_owner(args: argparse.Namespace, client: OwnerClient) -> int:
    """Node lifecycle from the owner workstation, over the signed transport.

    The compare-and-set arguments are read here rather than typed: the owner
    names a node and an intent, this reads the authoritative listing, and the
    request carries the exact generation, state and epoch that listing showed.
    The coordinator refuses a decision if the generation, state or epoch has
    changed since the listing.
    """
    operation = NODE_RPC_OPERATIONS.get(args.node_command)
    if operation is None:
        raise UsageError(
            f"`node {args.node_command}` has no owner RPC spelling; run it on the "
            "control host"
        )
    if operation in READS:
        payload = {"node_id": args.node_id} if operation == "node_status" else {}
        value = _owner_json(client, operation, payload)
        if operation == "node_list" and not args.json:
            human = "\n".join(
                f"{entry['node_id']}  {entry['host']}  {entry['lane']:<12} {entry['state']:<9} "
                f"{entry['profile']:<14} route={entry['active_route']}"
                f"({entry['route']['endpoint']}) epoch={entry['authority_epoch']}"
                for entry in value["nodes"]
            )
            emit(value, False, human or "no nodes")
            return 0
        emit(value, True, "")
        return 0

    listing = _owner_json(client, "node_list", {})
    current = next(
        (entry for entry in listing["nodes"] if entry["node_id"] == args.node_id), None
    )
    lifecycle = None
    if current is not None:
        lifecycle = current.get("lifecycle")
    else:
        lifecycle = next(
            (
                entry
                for entry in listing["pending_enrollments"]
                if entry["node_id"] == args.node_id
            ),
            None,
        )
    payload: dict[str, Any] = {
        "node_id": args.node_id,
        "reason": getattr(args, "reason", None) or "",
        "expected_generation": listing["inventory_generation"],
        "expected_state": lifecycle["state"] if lifecycle else None,
        "expected_epoch": lifecycle["authority_epoch"] if lifecycle else None,
    }
    if args.node_command == "relocate":
        payload["route"] = args.route
    elif args.node_command == "replace":
        payload["instance_id"] = args.instance_id
    elif args.node_command == "enroll":
        payload["profile"] = args.profile
        payload["fingerprints"] = list(args.fingerprint or ())
        payload["instance_id"] = getattr(args, "instance_id", None)
    elif args.node_command == "approve":
        payload["fingerprint"] = args.fingerprint_value
    elif args.node_command in ("offline", "online"):
        payload["status"] = "offline" if args.node_command == "offline" else "online"
        payload["ttl_seconds"] = 900
    value = _owner_json(client, operation, payload)
    record = value["record"]
    node = value.get("node") or {}
    emit(
        value,
        args.json,
        f"{args.node_id}: {record['event']} -> {node.get('state')} "
        f"(epoch {record['authority_epoch']}, seq {record['seq']}) on the coordinator",
    )
    return 0


def _require_owner_role(config, operation: str) -> None:
    """Node lifecycle is an owner decision, stated once rather than per command.

    An installed agent or runner config declares its role; an unconfigured
    workstation declares none and is the single-user development case the rest
    of the CLI already treats as unrestricted.
    """
    role = config.client_role
    if role in (None, "owner"):
        return
    raise ForbiddenError(
        f"role {role!r} may not run `node {operation}`; node lifecycle changes what "
        "the scheduler is allowed to do and is reserved for the owner"
    )


def command_registry(args: argparse.Namespace) -> int:
    registry = load_registry(Path(args.registry) if args.registry else None)
    if args.registry_command == "validate":
        emit(
            {"ok": True, "repositories": len(registry.repositories)},
            args.json,
            f"Registry OK: {len(registry.repositories)} repositories",
        )
        return 0
    if args.name:
        canonical = registry.canonical_name(args.name)
        value = {
            "name": canonical,
            "requested_alias": args.name if canonical != args.name else None,
            **registry.repository(canonical),
        }
    else:
        value = registry.raw
    emit(value, True, "")
    return 0


def command_task(args: argparse.Namespace) -> int:
    """Compatibility surface for the original lower-level MVP commands."""
    engine = build_engine(args)
    if args.task_command == "list":
        emit([state.summary() for state in engine.snapshot().values()], True, "")
        return 0
    if args.task_command == "show":
        emit(engine.task(args.task_id).summary(), True, "")
        return 0
    args.actor = "owner"
    args.approve = False
    args.target_agent = args.target_agent or None
    args.lane = None
    args.scope = []
    args.memory = None
    args.parent = None
    args.dedupe_key = None
    args.priority = DEFAULT_PRIORITY
    args.max_attempts = DEFAULT_MAX_ATTEMPTS
    args.provider_policy = None
    args.fallback_lane = []
    args.source_host = "local"
    args.json = True
    return command_submit(args)


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


class IgnoredAgentOption(argparse.Action):
    """Accept legacy invocations without forwarding owner policy to the agent."""

    def __call__(self, parser, namespace, values, option_string=None):
        print(f"warning: {option_string} is ignored by agent-submit", file=sys.stderr)


def add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="stable machine-readable output")
    parser.add_argument("--state-dir", help=argparse.SUPPRESS)
    parser.add_argument("--registry", help=argparse.SUPPRESS)


def lane_argument(value: str) -> str:
    """A lane name, checked for shape only: which lanes exist is a property of
    the running generation, so the engine (or the control host) refuses an
    unknown one at submission with the list it actually serves."""
    if value in LANES or LANE_NAME_RE.fullmatch(value):
        return value
    raise argparse.ArgumentTypeError(
        f"not a lane name: {value!r} (built-in: {', '.join(sorted(LANES))})")


AGENT_NAMES = tuple(sorted({lane.target_agent for lane in LANES.values()}))


def add_submit_model_selectors(parser: argparse.ArgumentParser) -> None:
    from .node_contract import CLAUDE_MODELS

    models = parser.add_mutually_exclusive_group()
    models.add_argument("--model", help="exact model ID")
    for name, model in CLAUDE_MODELS.items():
        models.add_argument(f"--{name}", dest="model", action="store_const", const=model,
                            help=f"select {model} on a Claude node")


def build_parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="marshal" if is_marshal() else "ai-link",
        description="Fleet Marshal manages durable tasks between agents.",
    )
    groups = root.add_subparsers(dest="group", required=True)

    submit = groups.add_parser("submit", help="prepare a task and accept it into a lane queue")
    submit.add_argument("--mode", required=True, choices=("ask", "review", "implement", "build"))
    add_submit_model_selectors(submit)
    submit.add_argument(
        "--execution-profile",
        choices=PROFILES,
        default="packet-review",
    )
    submit.add_argument(
        "--test-policy", choices=(TARGETED_TEST_POLICY,),
        help="opt in to targeted tests for a supported implementation route",
    )
    submit.add_argument("--repo", help="registered repository (inferred from the directory)")
    submit.add_argument("--target-host", help="registered host to run on (inferred)")
    submit.add_argument(
        "--target-agent", choices=TARGET_AGENTS
    )
    submit.add_argument("--node-execution-profile", help="named isolation profile on a Linux node")
    submit.add_argument("--lane", type=lane_argument, metavar="LANE")
    submit.add_argument("--base-sha", required=True)
    prompt_group = submit.add_mutually_exclusive_group(required=True)
    prompt_group.add_argument("--prompt-file")
    prompt_group.add_argument("--prompt")
    submit.add_argument("--scope", action="append", help="repository-relative path (repeatable)")
    submit.add_argument("--memory", choices=("clean", "project_readonly"))
    submit.add_argument("--parent", help="parent task id when one agent delegates to another")
    submit.add_argument("--dedupe-key")
    submit.add_argument(
        "--provider-policy",
        choices=("wait", "fallback", "ask"),
        help="what to do when the provider is unavailable "
        "(default: ask for writing modes, fallback for read-only)",
    )
    submit.add_argument(
        "--fallback-lane",
        action="append",
        type=lane_argument, metavar="LANE",
        help="a lane this task may move to if its provider is unavailable (repeatable)",
    )
    submit.add_argument("--priority", type=int, default=DEFAULT_PRIORITY)
    submit.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS)
    submit.add_argument("--actor", choices=("owner", "codex", "claude"))
    submit.add_argument("--source-host", default="local")
    submit.add_argument(
        "--prompt-only-review",
        action="store_true",
        help="submit a review that deliberately carries no diff (discussion only)",
    )
    submit.add_argument("--handoff-expected-sha256", help=argparse.SUPPRESS)
    submit.add_argument("--source-path", help=argparse.SUPPRESS)
    submit.add_argument("--request-id", help=argparse.SUPPRESS)
    submit.add_argument("--task-id", help=argparse.SUPPRESS)
    submit.add_argument(
        "--approve",
        action="store_true",
        help="owner-only: record approval now instead of a separate approve step",
    )
    submit.add_argument("--delegate-authorize", action="store_true", help=argparse.SUPPRESS)
    add_common(submit)

    approve = groups.add_parser("approve", help="owner approval bound to task id and packet sha")
    approve.add_argument("task_id")
    approve.add_argument("--sha", required=True)
    approve.add_argument("--priority", type=int, default=DEFAULT_PRIORITY)
    add_common(approve)

    status = groups.add_parser("status", help="one task, or everything still in flight")
    status.add_argument("task_id", nargs="?")
    status.add_argument("--lane", type=lane_argument, metavar="LANE")
    status.add_argument("--state", choices=STATES)
    status.add_argument("--all", action="store_true")
    add_common(status)

    children = groups.add_parser("children", help="list one task's descendants")
    children.add_argument("task_id")
    children.add_argument("--recursive", action="store_true")
    add_common(children)

    queue = groups.add_parser("queue", help="what is waiting in each lane")
    queue.add_argument("--lane", type=lane_argument, metavar="LANE")
    add_common(queue)

    get = groups.add_parser("get", help="read a persisted result; never re-runs anything")
    get.add_argument("task_id")
    get.add_argument("--attempt", type=int)
    get.add_argument("--part", choices=("stdout", "stderr", "final"))
    add_common(get)

    accept_result = groups.add_parser("accept-result", help="acknowledge an exact saved result after saving it")
    accept_result.add_argument("task_id")
    accept_result.add_argument("result_id")
    add_common(accept_result)

    artifacts = groups.add_parser("artifacts", help="list CAS artifacts in one result")
    artifacts.add_argument("task_id")
    artifacts.add_argument("result_id")
    add_common(artifacts)

    artifact = groups.add_parser("artifact", help="download one persisted result artifact")
    artifact.add_argument("task_id")
    artifact.add_argument("result_id")
    artifact.add_argument("path")
    artifact.add_argument("--output", required=True)
    add_common(artifact)

    agent_submit = groups.add_parser(
        "agent-submit", help="managed-session exact descendant/root submission"
    )
    agent_submit.add_argument("--request-id")
    agent_submit.add_argument("--mode", choices=("ask", "review", "implement", "dot"))
    agent_submit.add_argument("--dot-wait", type=int, help=argparse.SUPPRESS)
    agent_submit.add_argument("--dot-reply-to", help=argparse.SUPPRESS)
    agent_submit.add_argument("--dot-category", help=argparse.SUPPRESS)
    add_submit_model_selectors(agent_submit)
    agent_submit.add_argument(
        "--execution-profile",
        choices=PROFILES,
        default="packet-review",
    )
    agent_submit.add_argument("--repo", help="registered repository (inferred from cwd)")
    agent_submit.add_argument("--source-host", help="registered source host (inferred from cwd)")
    agent_submit.add_argument("--target-host")
    agent_submit.add_argument("--target-agent", choices=("claude", "codex", "grok"))
    agent_submit.add_argument("--base-sha")
    agent_submit.add_argument("--source-branch")
    agent_prompt = agent_submit.add_mutually_exclusive_group()
    agent_prompt.add_argument("--prompt")
    agent_prompt.add_argument("--prompt-file")
    agent_submit.add_argument("--standing-root", action="store_true")
    agent_submit.add_argument("--parent")
    agent_submit.add_argument("--scope", action="append")
    agent_submit.add_argument("--dedupe-key")
    agent_submit.add_argument("--task-id", help=argparse.SUPPRESS)
    agent_submit.add_argument("--capability", help=argparse.SUPPRESS)
    for option in ("--lane", "--memory", "--provider-policy", "--fallback-lane", "--max-attempts", "--actor"):
        agent_submit.add_argument(option, action=IgnoredAgentOption, default=argparse.SUPPRESS,
                                  help=argparse.SUPPRESS)
    add_common(agent_submit)

    agent_children = groups.add_parser(
        "agent-children", help="list descendants readable by this managed task"
    )
    agent_children.add_argument("task_id", nargs="?")
    agent_children.add_argument("--recursive", action="store_true")
    agent_children.add_argument("--search", help="find text in your own task prompts")
    agent_children.add_argument("--prefix", help="find a task by ID prefix")
    agent_children.add_argument("--dedupe-key", help="find the task holding this key")
    agent_children.add_argument("--repo", help="restrict matches to this repository name or identity")
    agent_children.add_argument("--request-id", help="find a submission by request ID")
    agent_children.add_argument("--capability", help=argparse.SUPPRESS)
    add_common(agent_children)

    agent_status = groups.add_parser(
        "agent-status", help="read one task in this managed family"
    )
    agent_status.add_argument("task_id")
    agent_status.add_argument("--capability", help=argparse.SUPPRESS)
    add_common(agent_status)

    agent_db = groups.add_parser(
        "agent-db", help="disposable task-local PostgreSQL 15 on the execution node"
    )
    agent_db.add_argument("action", choices=("start", "status", "stop"))
    add_common(agent_db)

    agent_cancel = groups.add_parser(
        "agent-cancel", help="cancel one task below this one in this family"
    )
    agent_cancel.add_argument("task_id")
    agent_cancel.add_argument("--reason")
    agent_cancel.add_argument("--capability", help=argparse.SUPPRESS)
    add_common(agent_cancel)

    for name in ("tell", "agent-tell", "messages", "agent-messages", "interrupt", "agent-interrupt"):
        command = groups.add_parser(name, help="send or inspect task clarifications")
        command.add_argument("task_id")
        command.add_argument("--capability", help=argparse.SUPPRESS)
        if name == "agent-messages":
            command.add_argument("--all-mine", action="store_true",
                                 help="read across your own coordinator sessions")
        if name.endswith("tell"):
            command.add_argument("text", nargs="?")
            command.add_argument("--file")
        add_common(command)

    agent_rescue = groups.add_parser("agent-rescue", help="request transfer-only recovery in this family")
    agent_rescue.add_argument("task_id")
    agent_rescue.add_argument("--capability", help=argparse.SUPPRESS)
    add_common(agent_rescue)

    agent_get = groups.add_parser(
        "agent-get", help="read a family result or check for a late Dot reply"
    )
    agent_get.add_argument("task_id")
    agent_get.add_argument("--result-id")
    agent_get.add_argument("--part", choices=("stdout", "stderr", "final"))
    agent_get.add_argument("--no-dot-refresh", action="store_true", help=argparse.SUPPRESS)
    agent_get.add_argument("--capability", help=argparse.SUPPRESS)
    add_common(agent_get)

    agent_accept_result = groups.add_parser(
        "agent-accept-result", help="acknowledge an exact descendant result after saving it"
    )
    agent_accept_result.add_argument("task_id")
    agent_accept_result.add_argument("result_id")
    agent_accept_result.add_argument("--capability", help=argparse.SUPPRESS)
    add_common(agent_accept_result)

    agent_artifacts = groups.add_parser(
        "agent-artifacts", help="list persisted artifacts in this managed family"
    )
    agent_artifacts.add_argument("task_id")
    agent_artifacts.add_argument("--result-id")
    agent_artifacts.add_argument("--capability", help=argparse.SUPPRESS)
    add_common(agent_artifacts)

    agent_artifact = groups.add_parser(
        "agent-artifact", help="download one persisted family artifact"
    )
    agent_artifact.add_argument("task_id")
    agent_artifact.add_argument("path")
    agent_artifact.add_argument("--result-id")
    agent_artifact.add_argument("--output", required=True)
    agent_artifact.add_argument("--capability", help=argparse.SUPPRESS)
    add_common(agent_artifact)
    for command in (agent_children, agent_status, agent_cancel,
                    agent_get, agent_artifacts, agent_artifact):
        command.add_argument("--all-mine", action="store_true",
                             help="operate across your own coordinator sessions")

    stuck = groups.add_parser("stuck", help="show stalled tasks, leases, slots and drained nodes")
    stuck.add_argument("--all-mine", action="store_true",
                       help="show your tasks across your own coordinator sessions")
    add_common(stuck)

    receipt = groups.add_parser("receipt", help="inspect a durable owner request receipt")
    receipt.add_argument("request_id")
    add_common(receipt)

    follow = groups.add_parser("follow", aliases=["wait"], help="watch a task until it settles")
    follow.add_argument("task_id")
    follow.add_argument("--timeout", type=int, default=900)
    follow.add_argument("--interval", type=float, default=5.0)
    add_common(follow)

    answer = groups.add_parser("answer", help="answer a blocking question")
    answer.add_argument("task_id")
    answer.add_argument("question")
    answer.add_argument("text", nargs="+")
    add_common(answer)

    cancel = groups.add_parser("cancel")
    cancel.add_argument("task_id")
    cancel.add_argument("--reason")
    add_common(cancel)
    for command in (answer, cancel):
        command.add_argument("--all-mine", action="store_true",
                             help="operate across your own coordinator sessions")

    retry = groups.add_parser("retry", help="requeue a failed task within its attempt budget")
    retry.add_argument("task_id")
    retry.add_argument("--reason", default="retried by the owner")
    retry.add_argument("--priority", type=int, default=DEFAULT_PRIORITY)
    add_common(retry)

    salvage = groups.add_parser("salvage", help="owner: archive preserved macOS work for one day before cleanup")
    salvage.add_argument("task_id")
    add_common(salvage)
    cleanup_retry = groups.add_parser("cleanup-retry", help="owner: recheck blocked cleanup without restarting the task")
    cleanup_retry.add_argument("task_id")
    add_common(cleanup_retry)

    plan = groups.add_parser(
        "plan", help="show the steps a run would issue" if is_marshal()
        else "show the exact commands a run would issue"
    )
    plan.add_argument("task_id")
    add_common(plan)

    run_help = ("submit a Codex task by text or run one attempt by task ID"
                if is_marshal() else "claim if queued, then execute one attempt")
    run = groups.add_parser("run", help=run_help, description=run_help)
    if is_marshal():
        run.usage = '%(prog)s [--sol] "TASK" --scope PATH\n       %(prog)s task_id [--executor EXECUTOR] [--json]'
        run.epilog = 'Submit with marshal run [--sol] "TASK" --scope PATH. Select a family with --<family> or an exact ID with --model ID.'
    run.add_argument("task_id")
    run.add_argument("--executor", choices=EXECUTORS, default="plan")
    add_common(run)

    runner = groups.add_parser("runner", help="scheduler side: claim, execute, recover")
    runner_commands = runner.add_subparsers(dest="runner_command", required=True)
    tick = runner_commands.add_parser("tick")
    tick.add_argument("--lane", type=lane_argument, metavar="LANE")
    tick.add_argument("--executor", choices=EXECUTORS, default="plan")
    add_common(tick)
    serve = runner_commands.add_parser(
        "serve", help="run until stopped, one worker per lane"
    )
    serve.add_argument("--executor", choices=EXECUTORS, default="plan")
    serve.add_argument("--lanes", help="comma-separated; default every lane")
    serve.add_argument("--interval", type=float, default=DEFAULT_INTERVAL_SECONDS)
    serve.add_argument(
        "--idle-interval", dest="idle_interval", type=float, default=DEFAULT_IDLE_SECONDS
    )
    serve.add_argument("--max-ticks", dest="max_ticks", type=int, default=None)
    add_common(serve)
    status_command = runner_commands.add_parser(
        "status", help="what the scheduler reports, next to what the queue holds"
    )
    status_command.add_argument(
        "--authority-only", dest="authority_only", action="store_true",
        help="answer only whether the control authority is available; skips the "
             "full ledger projection the queue counts need",
    )
    add_common(status_command)
    reap = runner_commands.add_parser("reap")
    add_common(reap)
    runner_lanes = runner_commands.add_parser(
        "lanes", help="check served-lanes.json and show what `serve` would serve"
    )
    add_common(runner_lanes)

    compact = groups.add_parser("compact-ledger", help="compact terminal tasks older than seven days")
    mode = compact.add_mutually_exclusive_group()
    mode.add_argument("--execute", action="store_true", help="replace the local journal")
    mode.add_argument("--dry-run", action="store_true", help="report changes only (default)")
    add_common(compact)

    verify = groups.add_parser("verify", help="verify the whole ledger chain")
    add_common(verify)

    preflight = groups.add_parser("preflight", help="re-check a task against the live repository")
    preflight.add_argument("task_id")
    add_common(preflight)

    lanes = groups.add_parser("lanes")
    add_common(lanes)

    node = groups.add_parser(
        "node", help="node lifecycle: list, drain, relocate, enroll, revoke",
        epilog="On the coordinator, use marshal node claude-token NODE to set a credential "
               "or marshal node claude-login NODE to sign in interactively. "
               "Use marshal node codex-login NODE for Codex device sign-in. "
               "Use marshal node status NAME for Linux executor sweep results. "
               "Use marshal node allow-agents NODE or marshal node deny-agents NODE "
               "to manage domestic standing access to an enrolled Claude node.",
    )
    node_commands = node.add_subparsers(dest="node_command", required=True)
    for name, help_text in (
        ("list", "every node the current inventory generation declares"),
        ("topology", "the activated generation, its lanes and its placement"),
        ("generate-id", "a fresh opaque node/instance identity"),
    ):
        sub = node_commands.add_parser(name, help=help_text)
        sub.add_argument("--inventory", help=argparse.SUPPRESS)
        sub.add_argument("--actor", default="owner", help=argparse.SUPPRESS)
        add_common(sub)

    for name, help_text in (
        ("add", "enroll a Linux node on the coordinator or edit an inventory source"),
        ("add-agent", "add an agent to a node of a schema-2 inventory source"),
    ):
        sub = node_commands.add_parser(name, help=help_text)
        sub.add_argument("source", help="a schema-2 source file, never one in /etc/ai-link")
        sub.add_argument("name", help="node name (host token)")
        if name == "add":
            sub.epilog = (
                "To enroll a Linux executor, use marshal node add NAME --host HOST. "
                "See marshal node add NAME --help for enrollment options."
            )
            sub.add_argument("--platform", required=True, choices=PLATFORMS)
            sub.add_argument("--agent", required=True, choices=AGENT_NAMES)
        else:
            sub.add_argument("agent", choices=AGENT_NAMES)
        sub.add_argument("--route", default="primary")
        sub.add_argument("--transport", required=True)
        sub.add_argument("--endpoint", required=True, help="an installed transport endpoint")
        sub.add_argument("--description", required=True)
        sub.add_argument("--capacity", type=int, default=1)
        sub.add_argument("--shared-write", action="store_true",
                         help="add read capacity without owning the write resource")
        add_common(sub)

    stage_node = node_commands.add_parser(
        "stage", help="validate one inventory generation via signed RPC to the coordinator"
    )
    stage_node.add_argument("source")
    add_common(stage_node)
    for name, help_text in (
        ("status", "one node, including a half-finished enrollment"),
        ("drain", "stop new claims; let an admitted task finish"),
        ("enable", "return a drained or disabled node to service"),
        ("disable", "temporarily exclude a node from the scheduler"),
        ("offline", "observe that a node is unreachable; expires on its own"),
        ("online", "observe that a node answers again; no owner decision needed"),
        ("relocate", "select another already pinned transport record"),
        ("replace", "same identity, new machine; fences the old incarnation"),
        ("enroll", "record a candidate node and the fingerprints to compare"),
        ("approve", "owner-authorized entry into service"),
        ("revoke", "retire an identity after it has been drained"),
        ("remove", "drop the entry; task history is never touched"),
    ):
        sub = node_commands.add_parser(name, help=help_text)
        sub.add_argument("node_id")
        sub.add_argument("--reason", help="recorded verbatim in the lifecycle log")
        sub.add_argument("--inventory", help=argparse.SUPPRESS)
        sub.add_argument("--actor", default="owner", help=argparse.SUPPRESS)
        if name == "relocate":
            sub.add_argument("--route", required=True, help="a route the inventory pins")
        if name == "replace":
            sub.add_argument("--instance-id", required=True, dest="instance_id")
        if name == "enroll":
            sub.add_argument("--profile", required=True)
            sub.add_argument(
                "--fingerprint",
                action="append",
                required=True,
                help="SHA256:… host key fingerprint; repeatable",
            )
        if name == "approve":
            sub.add_argument(
                "--fingerprint",
                dest="fingerprint_value",
                required=True,
                help="the exact enrolled fingerprint the owner compared",
            )
        add_common(sub)

    intent = groups.add_parser(
        "intent", help="sign an owner decision for delivery to the coordinator"
    )
    intent.add_argument("intent", nargs="?", choices=INTENTS)
    intent.add_argument("task_id", nargs="?")
    intent.add_argument("--sha", help="packet sha256; required to approve")
    intent.add_argument("--text", help="the answer, or a reason")
    intent.add_argument(
        "--key", default=str(Path.home() / ".config" / "ai-link" / "owner-ingress.key")
    )
    intent.add_argument("--generate-key", action="store_true")
    add_common(intent)

    doctor = groups.add_parser("doctor", help="configuration, authority and cooldowns")
    add_common(doctor)

    registry = groups.add_parser("registry")
    registry_commands = registry.add_subparsers(dest="registry_command", required=True)
    validate = registry_commands.add_parser("validate")
    add_common(validate)
    show = registry_commands.add_parser("show")
    show.add_argument("name", nargs="?")
    add_common(show)

    task = groups.add_parser("task", help="compatibility surface for the original commands")
    task_commands = task.add_subparsers(dest="task_command", required=True)
    create = task_commands.add_parser("create")
    create.add_argument("--mode", required=True, choices=("ask", "review", "implement", "build"))
    create.set_defaults(execution_profile="packet-review")
    create.add_argument("--repo", required=True)
    create.add_argument("--target-host", dest="target_host", default=None)
    create.add_argument("--source-agent", dest="source_agent", default="codex")
    create.add_argument("--target-agent", dest="target_agent", default="claude")
    create.add_argument("--base-sha", required=True)
    create.add_argument("--prompt-file", required=True)
    add_common(create)
    show_task = task_commands.add_parser("show")
    show_task.add_argument("task_id")
    add_common(show_task)
    list_tasks = task_commands.add_parser("list")
    add_common(list_tasks)

    return root


DISPATCH = {
    "submit": command_submit,
    "approve": command_approve,
    "status": command_status,
    "children": command_children,
    "queue": command_queue,
    "get": command_get,
    "artifacts": command_artifacts,
    "artifact": command_artifact,
    "accept-result": command_accept_result,
    "agent-submit": command_agent_submit,
    "agent-children": command_agent_children,
    "stuck": command_stuck,
    "agent-status": command_agent_status,
    "agent-db": command_agent_db,
    "agent-cancel": command_agent_cancel,
    "agent-get": command_agent_get,
    "agent-rescue": command_agent_rescue,
    "tell": command_tell,
    "agent-tell": command_tell,
    "messages": command_messages,
    "agent-messages": command_messages,
    "interrupt": command_interrupt,
    "agent-interrupt": command_interrupt,
    "agent-artifacts": command_agent_artifacts,
    "agent-artifact": command_agent_artifact,
    "agent-accept-result": command_agent_accept_result,
    "receipt": command_receipt,
    "follow": command_follow,
    "wait": command_follow,
    "answer": command_answer,
    "cancel": command_cancel,
    "retry": command_retry,
    "cleanup-retry": command_cleanup_retry,
    "salvage": command_cleanup_retry,
    "plan": command_plan,
    "run": command_run,
    "runner": command_runner,
    "verify": command_verify,
    "compact-ledger": command_compact_ledger,
    "preflight": command_preflight,
    "intent": command_intent,
    "lanes": command_lanes,
    "node": command_node,
    "doctor": command_doctor,
    "registry": command_registry,
    "task": command_task,
}


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler = DISPATCH[args.group]
    return handler(args)


def run_cli(argv: Sequence[str] | None = None) -> int:
    machine_output = "--json" in (sys.argv[1:] if argv is None else argv)
    label = "ai-link" if machine_output else "Fleet Marshal"
    try:
        return main(argv)
    except AiLinkError as error:
        # Managed sessions parse the legacy prefix on transport diagnostics.
        error_label = "ai-link" if transport_unavailable(str(error)) else label
        print(operator_text(f"{error_label}: {error}"), file=sys.stderr)
        return getattr(error, "exit_code", 65)
    except BrokenPipeError:  # pragma: no cover - piping into head
        return 0
    except OSError as error:
        print(operator_text(f"{label}: {error}"), file=sys.stderr)
        return 74
