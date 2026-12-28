"""Orchestration: prepare, approve, queue, claim, execute, recover.

Every state change goes through the ledger under its lock with a deterministic
idempotency key, so an interrupted executor resumes instead of duplicating.

Which executor actually runs the plan is the caller's explicit choice.
`PlanExecutor` is the default everywhere and refuses to start anything;
`LiveExecutor` runs real processes; `FakeExecutor` is what the test suite drives
the whole flow with. Nothing here decides on its own to go live — see
`ops/marshal/ADAPTER-CONTRACT.md`.
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import subprocess
import threading
import tempfile
from dataclasses import replace
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator, Sequence

from .adapters import (
    Command, CommandOutcome, CoordinatorClaudeAdapter, Executor, Plan, PlanExecutor,
)
from .adapters.base import SESSION_TITLE_FIELD, FileInput, FileOutput, transport_outage
from .adapters.codex_pro import (
    ASTRA_EXECUTION_PROFILE,
    SPARK_EXECUTION_PROFILE,
    SPARK_MODEL_RECEIPT,
    CodexProAdapter,
    NodeAgentAdapter,
    astra_feature,
    expected_model as expected_codex_model,
)
from .adapters.grok import GrokAdapter
from .adapters.read_agent import ReadAgentEndpointAdapter
from .broker import BrokerBackend, ControlBackend, ControlLedger, ControlTransaction, LocalLedgerBackend
from .retention import retention_enabled
from .core_profile import CODEX_MAC, CODEX_MAC_LABEL, COORDINATOR, COORDINATOR_LABEL, PROFILE
from .core_profile import worker_adapter as HeavyWorkerAdapter
from .dot import (
    DOT_EXPIRED_LOGIN, DOT_MODE_FIELD, DOT_NOTICES, DOT_PENDING, DOT_PROTOCOL_ERROR,
    DOT_SEND_RPC_SECONDS, DOT_UNSENT, DOT_WIRE_VERSION, MISSING_LOGIN, approval_expired,
    lookup_due, pending_result, send_payload, wait_notice,
)
from .dot_worker import DOT_REPOSITORY_CASE, UNSENT_ERRORS
from .errors import AiLinkError, ConflictError, ControlTransportError, UnavailableError, UsageError
from .events import (
    MAX_TARGET_PREFLIGHT_DEFERRALS,
    RESULT_PATH,
    TARGETED_TEST_FEATURE,
    packet_sha256 as compute_packet_sha,
    validate_test_policy,
)
from .delegation import (
    MAC_CODEX,
    POLICY_ID as DELEGATION_POLICY_ID,
    changed_paths_within_scope,
    inherited_authority_active,
    inherited_test_policy,
    root_grant,
    overlapping_implementations,
    remote_quota_full,
    with_scope_diagnostics,
    reverse_base_transfer_allowed,
    validate_child as validate_delegated_child,
)
from .gates import ResourceGate, gate_for_lane
from .investigator import (
    ASTRA_APPLY, ASTRA_INVESTIGATE, INVESTIGATE_READONLY, SELECTABLE_PROFILES, READ_PROFILES,
    LEGACY_MODELS, catalog_snapshot, issue_profile, matches_model, profile_intent, profile_for,
)
from .gitpreflight import (
    GitAdapter,
    PreflightReport,
    SubprocessGit,
    compare_binding_facts,
    run_preflight,
)
from .blobstore import BlobClient
from .implement_brief import implement_spec_path, validate_implement_prompt
from .util import require_storage_space
from .base_import import (
    BasePackReceipt,
    validate_cleanup_receipt,
    validate_import_receipt,
)
from .handoff import validate_handoff_archive
from .linux_node_catalog import LOGIN_RE
from .node_contract import (
    CLAUDE_MODEL, CLAUDE_MODEL_UNAVAILABLE, CLAUDE_MODEL_UPGRADE, CLAUDE_PROFILES,
    CLAUDE_WRITE_SCOPE_REQUIRED, claude_model_refusal, claude_read_scope_error, claude_write_scope_error,
    profile_receipt_error, supports_claude_models,
    supports_execution_profiles, valid_claude_model,
)
from .lanes import (
    LANES,
    Lane,
    lane_for,
    lane_target,
    launch_host_for,
    resolve_lane,
)
from .kz_capability import (
    DELEGATED_PRIORITY,
    base_spool_attempt,
    capability_request,
    coordinator_workdir,
    delegated_base_cleanup_allowed,
    delegated_base_transfer_allowed,
    delegated_preflight_recovery_allowed,
    delegated_implement_shape,
    encode_request,
    expected_operands,
    managed_generation_answers,
    managed_generation_envelope,
    managed_session_id,
    kz_lane_results,
    kz_result_generation,
    named_linux_base_target,
    result_global_index,
)
from .ledger import Ledger, Store, Transaction
from .memory import (
    ClaudeProjectMemory,
    MemoryProvider,
    MemoryResult,
    build_snapshot,
    install_memory_archive,
)
from .naming import task_branch, task_worktree
from .prompts import (
    build_answer_delivery,
    build_envelope,
    build_review_packet,
)
from .providers import (
    CODEX_CYBER_POLICY_REASON,
    cooldown_until,
    default_provider_policy,
    fallback_compatible,
    may_auto_fallback,
)
from .resultfile import MAX_CHANGED_PATHS, kz_result_channel
from .remote_capability import (
    SALVAGE_TIMEOUT_SECONDS, accepted_codex_launch, execution_generation, investigation_prompt,
)
from .provision import ProvisionPlan, plan_worktree
from .receipts import ReceiptWriter
from .registry import Registry, load_registry
from .pushed_results import DIRECTORY as PUSHED_RESULTS, PushedResultReader, ResultDelivery
from .results import Artifact, FileArtifact, ResultQuarantinedError, ResultStore, _validate_provenance
from .resultfile import parse_result_file
from .result_transfer import (
    MAX_MANIFEST_BYTES,
    MAX_TRANSFER_BYTES,
    TERMINAL_TRANSFER_BUSY_EXIT,
    TERMINAL_TRANSFER_BUSY_MESSAGE,
    PushedResultError,
    TerminalManifest,
    assemble_file,
    stream_file,
    parse_terminal_json_frame,
    transfer_forensics,
)
from .state import (
    PRO_ATTEMPT_RETENTION, PRO_PROVIDER_QUEUE_DETAIL, VERIFIED_PRO_STDOUT, TaskState,
    lane_busy, linux_cleanup_lane, preserved_cleanup_refusal, pro_expiry_due, pro_expiry_key, pro_work_discard_due,
    queue_order, terminal_cleanup_attempt, terminal_cleanup_binding,
)
from .verify import scope_violations, verify_result_commit
from .util import (
    MAX_PROMPT_BYTES,
    READ_ONLY_MODES,
    SHA_RE,
    secure_dir,
    SCHEMA_VERSION,
    check_text,
    contains_secret,
    canonical_json,
    hash_object,
    new_task_id,
    now_iso,
    parse_iso,
    question_id,
    sha256,
    sha256_text,
    TASK_ID_RE,
)


if TYPE_CHECKING:  # pragma: no cover - import cycle only matters to type readers
    from .topology import RouteBinding, Topology


FINALIZER_ADMISSION_FAILURE = (
    "The Codex finalizer could not claim a provider slot (exit 70). "
    "The retry budget is exhausted and the worktree is preserved for salvage."
)
MANIFEST_USAGE_DETAIL = "endpoint rejected the manifest verb with a usage error. Retry transfer only."
DEFAULT_LEASE_SECONDS = 1800
logger = logging.getLogger(__name__)
DEFAULT_PRIORITY = 5
TERMINAL_TRANSFER_ALERT_AGE_SECONDS = 15 * 60
TERMINAL_TRANSFER_ALERT_COUNT = 1
if DEFAULT_PRIORITY != DELEGATED_PRIORITY:
    raise RuntimeError("CLI default priority must match delegated implementation policy")
DEFAULT_MAX_ATTEMPTS = 2
#: Minimum observations when an endpoint supplies its own start deadline.
MAX_PROVIDER_START_DEFERRALS = 6
PROVIDER_START_UNREACHABLE_SECONDS = 5 * 60
PROVIDER_START_MAX_POLL_SECONDS = 60
# How long a pause of the shared host may hold a start before it counts as an
# error like any other and the start budget above begins.
PROVIDER_START_PAUSE_SECONDS = 30 * 60
FAILED_TASK_RETENTION = PRO_ATTEMPT_RETENTION

REVERSE_BASE_PACK_MAX_BYTES = 768 * 1024 * 1024
REVERSE_BASE_PACK_QUOTA_BYTES = 2 * REVERSE_BASE_PACK_MAX_BYTES
REVERSE_BASE_PACK_STALE_SECONDS = 24 * 60 * 60
_REVERSE_BASE_PACK_LOCK = threading.Lock()
_PROOF_SHAPE_ERRORS = (AiLinkError, AttributeError, KeyError, TypeError, ValueError)


#: Classifications the Codex endpoint may publish with a durable start
#: failure, mapped to words this side writes itself. The endpoint's own
#: `reason` text is deliberately never surfaced: an unaccepted start has not
#: proven that its transport belongs to this attempt, and the lifecycle tests
#: pin that raw diagnostics stay on the endpoint. A bounded classification
#: leaks nothing while still telling the operator which gate refused.
ENDPOINT_START_FAILURE_MEANINGS = {
    "packet": "the packet was refused by the endpoint before the provider ran",
    "credentials": "the packet looks like it contains credentials",
    "unscreenable": (
        "the endpoint could not screen the packet for credentials because its "
        "installed AI-Link package was unavailable"
    ),
    "busy": "the endpoint was already busy with another attempt",
    "lock-error": "the endpoint could not acquire the task attempt lock",
    "capacity": "the endpoint had no capacity for this attempt",
    "resources": "the endpoint lacked the resources this attempt needs",
    "environment": "the endpoint could not check its resources for this attempt",
    "toolchain": "the endpoint toolchain is not usable",
    "repository": "the endpoint refused the repository or base",
    "worktree": "the endpoint could not prepare the task worktree",
    "restore": "the endpoint could not restore the handoff",
    "identity": "the endpoint refused the attempt identity",
    "model-catalog": "the endpoint does not have the required model",
    "astra-cap": "the endpoint reached today's Astra cap; run it on Sol or tomorrow",
    "astra-admission": "the endpoint could not consult the Astra admission helper",
    "finalizer": "the endpoint finalizer refused this attempt",
}


def admission_failure_detail(value: str | bytes, fallback: str = "source endpoint attestation is unavailable") -> str:
    """Keep a bounded diagnostic, withholding lines with remaining credentials."""
    # Reject the whole diagnostic before regex scans; truncating it first can
    # hide credentials beyond the cutoff and expose the remaining prefix.
    if len(value) > 4096:
        return fallback
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    detail = lines[-1] if lines else fallback
    detail = "".join(char for char in " ".join(detail.split()) if char.isprintable())
    detail = re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s?#]*@", r"\1", detail)
    if (
        contains_secret(detail)
        # The shared scanner permits code expressions and bare identifiers;
        # query strings and transport diagnostics cannot use those exceptions.
        or re.search(r"\b(?:[a-z0-9_-]*(?:token|secret|password|passwd|api[_-]?key)[a-z0-9_-]*)\s*=", detail, re.I)
        # Userinfo without a scheme, or with a slash in the password, survives
        # both the URL cleanup and the shared credential scanner.
        or re.search(r"[^:\s/@]+:[^\s@]+@[^\s/]+", detail)
    ):
        detail = fallback
    return " ".join(detail.split()).encode("utf-8")[:256].decode("utf-8", "ignore")


def _manifest_usage_error(outcome: CommandOutcome) -> bool:
    return (
        outcome.exit_code == 64 and not outcome.stdout
        and outcome.stderr.startswith(b"ai-link-codex-task: usage:")
    )


def _transport_failure_detail(host: str, outcome: CommandOutcome) -> str:
    """Expose a transport cause, never arbitrary pre-identity payload or argv."""
    diagnostic = outcome.stderr[:65536].decode("utf-8", "replace").lower()
    known = (
        "unsafe entry in exact-base spool root",
        "source checkout changed while creating exact-base pack",
        "source checkout changed while reusing exact-base pack",
        "registered source has too many dirty paths to snapshot",
        "registered source dirty snapshot exceeds its byte bound",
        "exact-base spool has no quota for another bounded pack",
        "exact-base pack creation failed",
        "permission denied (publickey)", "host key verification failed",
        "worker ssh command is not allowed",
        "remote capability operands differ from authoritative state",
        "remote capability refused",
        "connection timed out during banner exchange", "connection timed out", "connection refused",
        "connection reset", "connection closed", "no route to host", "network is unreachable",
        "control request timed out",
        "shared host transport cooldown",
        "[ai-link] codex-target-preflight exceeded",
        "not served", "broken pipe",
        "worker low on memory", "worker low on disk",
        "installed ai-link package contract is unavailable",
        "codex code-mode host is",
        "the codex model catalog could not be read",
        "managed launch filter/root admission failed",
        "read-only base is absent from registered checkout",
    )
    cause = next((message for message in known if message in diagnostic), None)
    if cause is None:
        cause = "empty stderr" if not outcome.stderr else "unclassified stderr (withheld)"
        if host == "exact-base" and outcome.stderr:
            cause = admission_failure_detail(outcome.stderr, fallback=cause)
    return (
        f"host {host}, exit {outcome.exit_code}, stderr: {cause}; "
        f"stderr_sha256={hashlib.sha256(outcome.stderr).hexdigest()}"
    )


KNOWN_RESOURCE_DETAILS = frozenset((
    "worker low on disk",
    "worker low on memory",
    "Linux Codex catalog/cgroup boundary unavailable",
))


def _codex_crash_summary(final_bytes: bytes, exit_code: int, *, verification=False) -> str:
    """Fixed labels only: executor text can contain credentials or task data."""
    diagnostic = final_bytes[:65536].decode('utf-8', 'replace').lower()
    known = (
        ('app server observer fell behind', 'observer stream incomplete'),
        ('incorrect api key', 'authentication rejected'),
        ('codex provider server overloaded', 'provider server overloaded'),
        ('codex provider usage limit exceeded', 'provider usage limit exceeded'),
        ('codex could not reach openai from provider endpoint', 'provider unreachable from executor'),
        ('could not prepare an isolated worktree', 'worktree preparation failed'),
        ('remote capability operands differ from authoritative state', 'remote capability mismatch'),
        ('provider admission worker disappeared', 'admission worker disappeared'),
        ('provider admission deadline expired', 'admission deadline expired'),
        ('remote worker disappeared after provider admission', 'admitted worker disappeared'),
    )
    labels = {label for phrase, label in known if phrase in diagnostic}
    if re.search(r'codex could not reach openai from pro\b', diagnostic):
        labels.add(f'provider unreachable from {CODEX_MAC_LABEL}')
    detail = (f'; final message mentions: {labels.pop()} (not verified as cause)'
              if len(labels) == 1 else '; cause not classified')
    source = ' See executor-final.txt.' if final_bytes else ' No executor final message was received; inspect endpoint diagnostics.'
    if verification:
        if detail == '; cause not classified':
            detail = ''
        return f'Executor exit {exit_code}{detail}.' + source
    return (f'Codex executor failed (exit {exit_code}{detail}); '
            'saved protocol output is not a live question.' + source)


def _endpoint_stated_reason(failure: dict) -> str:
    """What the endpoint refused, in this side's words, or where to look.

    The record is endpoint-authored JSON, so the classification is checked for
    being a string before it is looked up: a list or an object there would
    otherwise raise `unhashable type` out of the start-failure path.
    """
    classification = failure.get("classification")
    if not isinstance(classification, str):
        return "; endpoint diagnostics remain on the endpoint"
    meaning = ENDPOINT_START_FAILURE_MEANINGS.get(classification)
    if meaning is None:
        return "; endpoint diagnostics remain on the endpoint"
    return f": {meaning}"


def _proof_error_type(error: BaseException) -> str:
    """A fixed, bounded label safe for durable diagnostics."""
    if isinstance(error, AiLinkError):
        return "protocol"
    if isinstance(error, AttributeError):
        return "attribute"
    if isinstance(error, KeyError):
        return "key"
    if isinstance(error, TypeError):
        return "type"
    if isinstance(error, ValueError):
        return "value"
    return "proof"


def _result_model(state: TaskState) -> str:
    if state.packet.get("mode") == "dot":
        return ""
    if state.packet.get("target_agent") == "claude" and "node_execution_profile" in state.packet:
        return state.packet.get("model", CLAUDE_MODEL)
    preflight = state.target_preflight or {}
    receipt = preflight.get("receipt") if isinstance(preflight, dict) else None
    if isinstance(receipt, dict) and isinstance(receipt.get("model"), str):
        return receipt["model"]
    # A persisted result is the `run_result_recorded` payload itself: the model
    # sits at its top level, there is no nested meta object in the ledger.
    for result in reversed(list(state.results.values())):
        if isinstance(result, dict) and isinstance(result.get("model"), str) and result["model"]:
            return result["model"]
    profile = profile_for(state.packet)
    if profile in {SPARK_EXECUTION_PROFILE, ASTRA_EXECUTION_PROFILE, ASTRA_APPLY, *SELECTABLE_PROFILES}:
        return expected_codex_model(profile, state.packet.get("model"))
    return os.environ.get("AI_LINK_MODEL", "")

_PROCESS_EXECUTOR_ID = (
    f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(8)}"
)
_EXECUTOR_EVENTS = frozenset(
    {
        "execution_started",
        "dot_sent",
        "dot_wait_observed",
        "lease_renewed",
        "memory_snapshot_recorded",
        "handoff_restored",
        "session_started",
        "prompt_delivered",
        "prompt_delivery_deferred",
        "prompt_accepted",
        "codex_finalization_requested",
        "provider_start_deferred",
        "answers_delivered",
        "worker_run_requested",
        "worker_receipt_recorded",
        "run_result_recorded",
        "question_raised",
        "task_deferred",
        "task_completed",
        "task_child_completed",
        "task_scope_blocked",
    }
)


@dataclass
class SubmitOutcome:
    task: TaskState
    created: bool
    position: int | None
    lane: str

    def to_json(self) -> dict[str, Any]:
        return {
            "task_id": self.task.task_id,
            "status": self.task.status,
            "lane": self.lane,
            "created": self.created,
            "queue_position": self.position,
            "packet_sha256": self.task.packet_sha256,
            "run_authorization": self.task.run_authorization,
            "parent_task_id": self.task.packet.get("parent_task_id"),
        }


@dataclass
class ExecutionOutcome:
    task_id: str
    status: str
    result_id: str | None
    exit_code: int | None
    detail: str
    recorded_at: str | None = field(default=None, repr=False, compare=False)
    running_poll_succeeded: bool = field(default=False, repr=False, compare=False)

    def to_json(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "status": self.status,
            "result_id": self.result_id,
            "exit_code": self.exit_code,
            "detail": self.detail,
        }


class Engine:
    def __init__(
        self,
        *,
        store: Store | None = None,
        ledger: Any | None = None,
        registry: Registry | None = None,
        control: "ControlBackend | None" = None,
        git: GitAdapter | None = None,
        memory_provider: MemoryProvider | None = None,
        gate: ResourceGate | None = None,
        host_gate: ResourceGate | None = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        executor_id: str | None = None,
        clock=None,
        question_ttl: int | None = None,
        blob_client: BlobClient | None = None,
        topology: "Topology | None" = None,
        node_state_dir: Path | None = None,
    ) -> None:
        self._explicit_node_state_dir = Path(node_state_dir) if node_state_dir else None
        self.store = store or Store()
        self.ledger = ledger or Ledger(self.store)
        #: Where a decision that cannot be made from a client snapshot goes.
        #: The shipped default is the local ledger under its exclusive lock; an
        #: installed system points this at the broker instead.
        self.control = control or (
            self.ledger.backend
            if isinstance(self.ledger, ControlLedger)
            else LocalLedgerBackend(self.ledger)
        )
        self.registry = registry or load_registry()
        self.git = git or SubprocessGit()
        self.memory_provider = memory_provider or ClaudeProjectMemory()
        # The split-account runner reads curated memory through the agent
        # boundary. Tests and single-user builds may inject a direct provider.
        self.memory_boundary = memory_provider is None and isinstance(
            self.control, BrokerBackend
        )
        self.gate_override = gate
        #: Replaces only the host half of the lane gate. The lane-capacity rule
        #: still applies, so a test can pin "the host is fine" without pretending
        #: the queue is empty.
        self.host_gate = host_gate
        self.blobs = blob_client or (BlobClient() if isinstance(self.control, BrokerBackend) else None)
        self.results = ResultStore(self.store.root / "results", blob_client=self.blobs)
        self.pushed_results = PushedResultReader(self._node_state_dir() / PUSHED_RESULTS, logger)
        self.receipts = ReceiptWriter(self.store.receipt_key)
        self._execution_tokens: dict[str, tuple[str, str]] = {}
        self._execution_tokens_lock = threading.Lock()
        self._heartbeat_failures: dict[str, str] = {}
        self._cleanup_versions: dict[str, tuple[dt.datetime, str | None]] = {}
        self.lease_seconds = lease_seconds
        # Never inherit this identity from the environment: an agent runs as a
        # child of the scheduler and can set arbitrary variables. Tests inject
        # a stable value through the constructor; production gets a fresh,
        # unforgeable process-incarnation id.
        self.executor_id = check_text(
            executor_id or _PROCESS_EXECUTOR_ID, "executor_id", max_bytes=256
        )
        from .config import load_question_ttl

        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self.question_ttl = (
            None if isinstance(self.control, BrokerBackend)
            else load_question_ttl() if question_ttl is None else question_ttl
        )
        #: Which generation of the executor park this process obeys.
        #:
        #: The *inventory* generation is resolved once, at construction: it is a
        #: root-owned file and a new one takes effect on restart, which is a
        #: visible, bounded event. The *lifecycle* half of it is not cached, and
        #: must not be: a drain, a relocation or a revocation has to take effect
        #: on the next claim, not on the next restart. `Topology.live()` re-reads
        #: the lifecycle log, and the claim authority calls it inside the
        #: transaction that appends the claim.
        self.topology = topology or self._load_topology()
        #: The engine does not decide placement; it asks. This is what makes the
        #: shipped single-UID deployment behave like the brokered one, so a test
        #: and production exercise the same refusal.
        self._install_claim_authority()

    def _install_claim_authority(self) -> None:
        self.ledger.remote_agent_policies = self.registry.agents
        from .placement import ClaimAuthority

        if getattr(self.ledger, "claim_authority", None) is not None:
            return
        if hasattr(self.ledger, "claim_authority"):
            self.ledger.claim_authority = ClaimAuthority(lambda: self.topology)

    def _load_topology(self) -> "Topology":
        """Read the installed generation, and never fail closed on absence.

        No inventory installed is the supported steady state today, and it means
        the legacy lane table. A *malformed* inventory is different: it is a
        deployment error, and it is raised rather than papered over, because
        silently reverting to the legacy park would hide exactly the mistake the
        staged-then-activated migration exists to catch.
        """
        from .inventory import installed_inventory_path
        from .topology import current_topology, legacy_topology

        if installed_inventory_path() is None:
            # The shipped state. Nothing else is read, so an installation with
            # no inventory pays no cost and cannot be affected by one.
            return legacy_topology()
        # The state dir is passed so the resulting topology can refresh itself:
        # `live()` re-reads exactly this log.
        return current_topology(state_dir=self._node_state_dir())

    def execution_route(self, state: TaskState):
        """The typed transport this task is actually allowed to use.

        Three things happen here and all three used to be missing:

        * the recorded route binding — authority output, written inside the claim
          transaction — is resolved through the installed transport table, so an
          endpoint nothing installed is a refusal rather than an argv token;
        * the *live* lifecycle log is consulted, so a revoke, a replacement or a
          relocate that landed since the claim fences the next operation instead
          of being discovered by the machine at the far end;
        * a legacy park (no inventory staged) resolves to the shipped endpoint of
          the lane, so the same code path serves both generations and there is no
          second, untested execution route.

        Draining is deliberately *not* a refusal here: work already admitted onto
        a draining node has to be allowed to finish, which is what makes a
        zero-interruption migration possible.
        """
        from .execution_routes import route_for_binding, route_for_state
        from .topology import RouteBinding

        if (
            self._inventory_only(state.lane)
            and state.status in {"prepared", "queued"}
            and not state.route_binding
        ):
            # Before claim, use the signing authority's provisional inventory
            # placement for target preflight.
            provisional = self.topology.live().binding_for(state.lane)
            if provisional is None:
                raise UnavailableError(f"{state.lane} has no schedulable served node for preflight")
            return route_for_binding(provisional)

        route = route_for_state(state)
        if state.route_binding:
            live = self.topology.live()
            allowed, detail = live.permits_execution(
                RouteBinding.from_payload(state.route_binding)
            )
            if not allowed:
                raise ConflictError(f"execution binding is fenced: {detail}")
        return route

    def _codex_adapter(self, state: TaskState) -> NodeAgentAdapter:
        return NodeAgentAdapter.for_route(self.execution_route(state), state.mode)

    def _node_state_dir(self) -> Path:
        """The one lifecycle log the whole contour shares.

        Not `store.root`: in the split-UID deployment the runner and the agent
        CLI each have their own private cache, and a drain written into one of
        them would be invisible to the scheduler it is meant to stop. The
        root-owned config names the shared location; without one — a single-user
        workstation, or the test suite — the state dir is the right answer.
        """
        if self._explicit_node_state_dir is not None:
            return self._explicit_node_state_dir
        from .config import load_config

        try:
            configured = load_config().node_state_dir
        except (AiLinkError, OSError):
            # Services that cannot read the root-owned config must be given the
            # shared directory explicitly (ownerd --node-state); otherwise they
            # would read a private, stale log.
            configured = None
        return configured or self.store.root

    # ------------------------------------------------------------------
    # reading
    # ------------------------------------------------------------------

    def snapshot(self) -> dict[str, TaskState]:
        with self.ledger.transaction(False) as txn:
            states = txn.states
            for state in states.values():
                self.registry.ensure_packet_repository(state.packet)
            observed_at = now_iso()
            return {key: with_scope_diagnostics(states.values(), state, observed_at, self.registry.agents)
                    for key, state in states.items()}

    def task(self, task_id: str) -> TaskState:
        with self.ledger.transaction(False) as txn:
            state = txn.task(task_id)
            self.registry.ensure_packet_repository(state.packet)
            return with_scope_diagnostics(txn.states.values(), state, now_iso(), self.registry.agents)

    def queue(self, lane: str | None = None) -> dict[str, list[TaskState]]:
        states = list(self.snapshot().values())
        lanes = [lane] if lane else sorted(LANES)
        return {name: queue_order(states, name) for name in lanes}

    def load_result(
        self, task_id: str, attempt: int | None = None, *, dot_refresh: bool = False
    ) -> dict[str, Any]:
        """Read a result and optionally schedule a read-only Dot history lookup."""
        state = self.task(task_id)
        if dot_refresh and attempt is None and lookup_due(state) and not state.dot_lookup_seq:
            with self.ledger.transaction(True) as txn:
                state = txn.task(task_id)
                recent = (state.dot_lookup_finished_at is not None and
                          (self._clock() - parse_iso(state.dot_lookup_finished_at)).total_seconds() < 10)
                if lookup_due(state) and not state.dot_lookup_seq and not recent:
                    txn.append("dot_lookup_requested", task_id, {}, "dot:lookup:" + secrets.token_hex(16))
                    state = txn.task(task_id)
        if getattr(state, "compacted", False):
            return {"task_id": task_id, "task": state.summary(), "result": None}
        if not state.results:
            raise AiLinkError(
                f"{task_id} has no persisted result yet (status {state.status})"
            )
        if attempt is None:
            payload = state.latest_result()
        else:
            matches = [entry for entry in state.results.values() if entry["attempt"] == attempt]
            if not matches:
                raise AiLinkError(f"{task_id} has no result for attempt {attempt}")
            # One attempt can persist several results; the newest is the answer.
            payload = max(matches, key=lambda entry: state.result_seq[entry["result_id"]])
        assert payload is not None
        try:
            document = self.results.load(
                task_id, payload, accepted=payload["result_id"] in state.accepted_results
            )
        except AiLinkError:
            # Local result bytes are a runner cache. The immutable CAS is the
            # durable owner retrieval path and survives runner cleanup/loss.
            document = self.results.load_from_cas(task_id, payload)
        if state.mode == "dot":
            document.update(mode="dot", dot_pending_lookup=bool(state.dot_lookup_seq))
        return document

    def accept_handoff(
        self,
        task_id: str,
        *,
        packet_sha256: str,
        blob_sha256: str,
        blob_bytes: int,
        bundle_sha256: str,
        checkpoint_sha256: str,
        tree_sha256: str,
        base_sha: str,
        source_head_sha: str,
        source_branch: str,
        repository: str,
        request_id: str,
    ) -> TaskState:
        """Record a gateway-validated immutable handoff CAS receipt."""
        payload = {
            "packet_sha256": packet_sha256,
            "blob_sha256": blob_sha256,
            "blob_bytes": blob_bytes,
            "bundle_sha256": bundle_sha256,
            "checkpoint_sha256": checkpoint_sha256,
            "tree_sha256": tree_sha256,
            "base_sha": base_sha,
            "source_head_sha": source_head_sha,
            "source_branch": source_branch,
            "repository": repository,
        }
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            key = f"handoff:{request_id}"
            if key in state.idempotency_keys:
                if state.handoff != payload:
                    raise ConflictError("handoff request id belongs to different bindings")
                return state
            if state.status != "prepared":
                raise ConflictError(
                    f"handoff upload requires prepared task, found {state.status}"
                )
            expected = state.packet.get("handoff_expected_sha256")
            if not expected:
                raise ConflictError("this task packet did not declare a semantic handoff")
            if expected != blob_sha256:
                raise ConflictError("handoff blob differs from the digest bound into the task packet")
            txn.append("handoff_uploaded", task_id, payload, key)
            # This method runs on the owner-authorized upload path. It may
            # record the handoff, but it must never impersonate the runner by
            # appending a queue transition. The scheduler observes the now
            # complete exact gates and finalizes it on its next tick.
            return txn.task(task_id)

    # ------------------------------------------------------------------
    # prepare / submit
    # ------------------------------------------------------------------

    def prepare(
        self,
        *,
        mode: str,
        repo: str,
        target_host: str,
        base_sha: str,
        prompt: str,
        source_agent: str = "owner",
        source_host: str | None = None,
        target_agent: str | None = None,
        lane: str | None = None,
        execution_profile: str = "packet-review",
        model: str | None = None,
        node_execution_profile: str | None = None,
        test_policy: str | None = None,
        scope: Sequence[str] = (),
        memory_policy: str | None = None,
        parent_task_id: str | None = None,
        dedupe_key: str | None = None,
        priority: int = DEFAULT_PRIORITY,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        provider_policy: str | None = None,
        fallback_lanes: Sequence[str] | None = None,
        worktree_root: Path | None = None,
        task_id: str | None = None,
        preflight_host: str | None = None,
        source_preflight: PreflightReport | None = None,
        handoff_expected_sha256: str | None = None,
        idempotency_prefix: str | None = None,
        delegate_authorize_request_id: str | None = None,
        inherited_authorize_request_id: str | None = None,
        delegation_origin: str | None = None,
    ) -> SubmitOutcome:
        target_agent = target_agent or ("worker" if mode == "build" else "claude")
        lane_name = lane or lane_for(target_agent, target_host)
        self.topology.check_named_mac_submission(
            lane_name, mode, fallback_lanes or (),
            owner=source_agent == "owner",
            delegated=any(value is not None for value in (
                parent_task_id, delegate_authorize_request_id,
                inherited_authorize_request_id, delegation_origin,
            )),
        )
        prompt = check_text(
            prompt, "prompt", max_bytes=MAX_PROMPT_BYTES, allow_newlines=mode != "build"
        )
        validate_implement_prompt(mode, prompt, scope=scope, pending_source=True)
        from .investigator import validate_profile
        kind = self.topology.kind(lane_name)
        claude_node = target_agent == "claude" and kind.profiles == {"claude-linux"}
        if target_agent == "claude" and (
            execution_profile not in CLAUDE_PROFILES or
            (isinstance(model, str) and model.startswith(("gpt-", "family:")))
        ):
            raise UsageError("Codex model selectors cannot be used on Claude lanes")
        if not claude_node and valid_claude_model(model):
            raise UsageError("Claude model selectors require a Claude node lane")
        execution_profile = validate_profile(execution_profile, mode)
        if claude_node:
            if model is not None and not valid_claude_model(model):
                raise UsageError("--model requires an exact Claude model ID")
            model = model or CLAUDE_MODEL
        else:
            execution_profile, model = profile_intent(execution_profile, model)
        # Human aliases name the same repository; they must never create a
        # second logical queue, branch namespace or task identity.  Resolve the
        # spelling once, before any packet field or dedupe decision is made.
        repo = self.registry.canonical_name(repo)
        identity = self.registry.identity(repo)
        source_host = source_host or "local"
        submittable = self.submittable_lanes()
        resolved_lane = resolve_lane(lane_name, target_agent, target_host, submittable)
        if not kind.admits_node_mode(mode):
            raise UsageError(f"{lane_name} has no installed driver for {mode}")
        if mode == "implement" and parent_task_id:
            with self.ledger.transaction(False) as txn:
                inherited = inherited_test_policy(txn.task(parent_task_id), txn.states)
            if inherited is not None:
                if test_policy is not None and test_policy != inherited:
                    raise UsageError("test_policy differs from the inherited writing policy")
                test_policy = inherited
        if test_policy is not None:
            validate_test_policy(test_policy, mode, execution_profile)
            for candidate in (resolved_lane.name, *(fallback_lanes or ())):
                if candidate != MAC_CODEX or not self._codex_on_darwin(candidate):
                    raise UsageError(f"{candidate} does not support {test_policy} as a primary or fallback lane")
        coordinator_checkout = kind.coordinator_checkout()
        launch_host = launch_host_for(
            target_agent, mode, source_host, target_host,
            coordinator_checkout=coordinator_checkout,
        )
        if (preflight_host is None and source_host == COORDINATOR
                and self._inventory_only(resolved_lane.name) and kind.remote_codex()
                and (kind.codex_on_linux() or kind.profiles == {"claude-linux"})):
            preflight_host = source_host
        if launch_host not in self.registry.repository(repo)["hosts"]:
            raise UsageError(
                f"{repo} has no registered checkout on {launch_host!r}; a "
                f"{mode} task needs --source-host set to a registered host "
                f"({', '.join(self.registry.host_names(repo))})"
            )
        if memory_policy is None:
            memory_policy = (
                "project_readonly" if (coordinator_checkout and mode == "implement") else "clean"
            )
        if memory_policy != "clean" and not coordinator_checkout:
            raise UsageError("only coordinator Claude can bind project memory")
        effective_provider_policy = provider_policy or default_provider_policy(mode)
        from .investigator import validate_profile_contract
        validate_profile_contract(
            execution_profile,
            mode=mode,
            target_agent=target_agent,
            target_host=target_host,
            lane=resolved_lane.name,
            scope=scope,
            memory_policy=memory_policy,
            fallback_lanes=fallback_lanes or (),
            provider_policy=effective_provider_policy,
        )
        allow_dirty_source = bool(
            delegate_authorize_request_id is not None
            and self.delegated_implement_shape(
                mode=mode,
                source_agent=source_agent,
                source_host=source_host,
                target_agent=target_agent,
                target_host=target_host,
                lane=resolved_lane.name,
                fallback_lanes=fallback_lanes or (),
                priority=priority,
                max_attempts=max_attempts,
                provider_policy=provider_policy,
                memory_policy=memory_policy,
                dedupe_key=dedupe_key,
            )
        )

        if task_id is None:
            task_id = new_task_id()
        elif not TASK_ID_RE.fullmatch(task_id):
            raise UsageError(f"invalid supplied task id: {task_id}")
        profile_binding = {"model": model} if model is not None else {}
        new_node_agent = target_agent != "codex" and kind.profiles == {f"{target_agent}-linux"}
        if node_execution_profile is not None or new_node_agent:
            from .node_execution_profiles import linux_profile_route, submission_binding

            if new_node_agent and target_agent == "claude":
                if mode == "implement" and not scope:
                    raise UsageError(CLAUDE_WRITE_SCOPE_REQUIRED)
                if mode in {"ask", "review"} and scope and execution_profile == "packet-review":
                    execution_profile = "investigate-readonly"
                if execution_profile == "investigate-readonly" and not scope:
                    raise UsageError("investigate-readonly requires a non-empty read scope")
            if not linux_profile_route(kind, target_agent, mode):
                raise UsageError("node execution profiles require a served Linux node route")
            profile_binding.update(submission_binding(target_host, target_agent, node_execution_profile, mode))
            if profile_binding and fallback_lanes:
                raise UsageError("node execution profiles are bound to a single target")
        if delegate_authorize_request_id == "":
            delegate_authorize_request_id = f"delegate:{task_id}"
        if inherited_authorize_request_id == "":
            inherited_authorize_request_id = f"inherit:{task_id}"
        if inherited_authorize_request_id is not None and delegate_authorize_request_id is not None:
            raise UsageError("legacy and inherited delegation authorization are mutually exclusive")
        if delegation_origin is not None and delegation_origin not in {"owner", "standing-policy"}:
            raise UsageError("unknown delegation authority origin")
        if delegation_origin == "standing-policy" and parent_task_id is not None:
            raise UsageError("standing policy creates a root task and cannot invent a parent")
        reserved_by_authority = bool(
            dedupe_key and not isinstance(self.control, LocalLedgerBackend)
        )
        if reserved_by_authority:
            # Resolved by the authority, before anything is written. Two clients
            # racing with one key each read "nothing queued" from their own
            # snapshot, so the client is the one place this cannot be decided.
            dedupe_binding = dict(profile_binding)
            if claude_node and model == CLAUDE_MODEL:
                dedupe_binding.pop("model")
            reservation = self.control.reserve(
                dedupe_key=dedupe_key,
                task_id=task_id,
                prompt_sha256=(hash_object([sha256_text(prompt), dedupe_binding])
                               if dedupe_binding else sha256_text(prompt)),
                execution_profile=execution_profile,
                **({"test_policy": test_policy} if test_policy is not None else {}),
            )
            if not reservation["created"] and reservation["task_id"] != task_id:
                return self._deduplicated(reservation["task_id"], dedupe_key, resolved_lane.name)

        try:
            return self._prepare(
                task_id=task_id,
                mode=mode,
                repo=repo,
                identity=identity,
                base_sha=base_sha,
                prompt=prompt,
                source_agent=source_agent,
                source_host=source_host,
                target_agent=target_agent,
                target_host=target_host,
                profile_binding=profile_binding,
                resolved_lane=resolved_lane,
                launch_host=launch_host,
                execution_profile=execution_profile,
                test_policy=test_policy,
                scope=scope,
                memory_policy=memory_policy,
                parent_task_id=parent_task_id,
                dedupe_key=dedupe_key,
                max_attempts=max_attempts,
                provider_policy=provider_policy,
                fallback_lanes=fallback_lanes,
                worktree_root=worktree_root,
                preflight_host=preflight_host,
                source_preflight=source_preflight,
                handoff_expected_sha256=handoff_expected_sha256,
                allow_dirty_source=allow_dirty_source,
                idempotency_prefix=idempotency_prefix,
                delegate_authorize_request_id=delegate_authorize_request_id,
                inherited_authorize_request_id=inherited_authorize_request_id,
                delegation_origin=delegation_origin,
            )
        except BaseException:
            if reserved_by_authority:
                # The key was ours and the task never happened. Holding it would
                # block the next attempt at the same work for no reason.
                self.control.release(dedupe_key=dedupe_key, task_id=task_id)
            raise

    def _deduplicated(self, task_id: str, dedupe_key: str, lane: str) -> SubmitOutcome:
        with self.ledger.transaction(False) as txn:
            state = txn.states.get(task_id)
            if state is None:
                raise ConflictError(
                    f"an identical submission for {dedupe_key!r} is in flight as "
                    f"{task_id} and has not been recorded yet; try again in a moment"
                )
            if state.packet["lane"] != lane:
                raise ConflictError(f"dedupe key {dedupe_key!r} is held by {task_id} on a different target lane")
            return SubmitOutcome(state, False, self._position(txn, state), state.lane)

    def _prepare(
        self,
        *,
        task_id: str,
        mode: str,
        repo: str,
        identity: str,
        base_sha: str,
        prompt: str,
        source_agent: str,
        source_host: str,
        target_agent: str,
        target_host: str,
        resolved_lane: Any,
        profile_binding: dict[str, str],
        launch_host: str,
        execution_profile: str,
        test_policy: str | None,
        scope: Sequence[str],
        memory_policy: str,
        parent_task_id: str | None,
        dedupe_key: str | None,
        max_attempts: int,
        provider_policy: str | None,
        fallback_lanes: Sequence[str] | None,
        worktree_root: Path | None,
        preflight_host: str | None,
        source_preflight: PreflightReport | None,
        handoff_expected_sha256: str | None,
        allow_dirty_source: bool,
        idempotency_prefix: str | None,
        delegate_authorize_request_id: str | None,
        inherited_authorize_request_id: str | None,
        delegation_origin: str | None,
    ) -> SubmitOutcome:
        with self.ledger.transaction(True) as txn:
            # The local backend has no reservation table. Preserve its original
            # atomic contract by resolving the key under the very same ledger
            # lock that appends task_prepared. Installed broker mode reserves
            # before this method and therefore never uses this compatibility
            # path.
            if dedupe_key and isinstance(self.control, LocalLedgerBackend):
                prompt_sha256 = sha256_text(prompt)
                requested = profile_binding.get("model")
                for existing in txn.states.values():
                    if existing.packet["dedupe_key"] != dedupe_key or existing.is_terminal:
                        continue
                    bound_profile = profile_for(existing.packet)
                    bound_model = existing.packet.get("model")
                    if requested == CLAUDE_MODEL and existing.packet.get("target_agent") == "claude":
                        bound_model = bound_model or CLAUDE_MODEL
                    if requested and bound_profile in LEGACY_MODELS:
                        bound_profile, bound_model = profile_intent(bound_profile, None)
                    if (
                        existing.packet["prompt_sha256"] != prompt_sha256
                        or existing.packet["lane"] != resolved_lane.name
                        or bound_profile != execution_profile
                        or not matches_model(requested, bound_model)
                        or existing.packet.get("node_execution_profile_sha256") != profile_binding.get("node_execution_profile_sha256")
                        or existing.packet.get("node_execution_profile") != profile_binding.get("node_execution_profile")
                        or existing.packet.get("test_policy") != test_policy
                    ):
                        raise ConflictError(
                            f"dedupe key {dedupe_key!r} is held by {existing.task_id} "
                            "with different content; one key names one piece of work"
                        )
                    return SubmitOutcome(
                        existing,
                        False,
                        self._position(txn, existing),
                        existing.lane,
                    )
            if "model" in profile_binding and target_agent != "claude":
                execution_profile, bound_model = issue_profile(
                    execution_profile, profile_binding["model"], lambda: catalog_snapshot(txn.states.values())
                )
                profile_binding = {"model": bound_model} if bound_model is not None else {}
            parent_depth = 0
            delegation_authority: dict[str, Any] | None = None
            if parent_task_id:
                parent = txn.task(parent_task_id)
                if parent.compacted:
                    raise UsageError("This parent task was compacted. Submit a new task.")
                parent_depth = parent.packet["delegation_depth"] + 1
                if (
                    inherited_authorize_request_id is not None
                    or delegate_authorize_request_id is not None
                ):
                    delegation_authority = parent.packet.get("delegation_authority")
                    if (
                        inherited_authorize_request_id is not None
                        and (
                            delegation_authority is None
                            or not inherited_authority_active(parent)
                        )
                    ):
                        raise ConflictError(
                            "parent task has no active inherited delegation authority"
                        )
            elif delegation_origin is not None:
                delegation_authority = root_grant(
                    task_id=task_id,
                    origin=delegation_origin,
                    repo=repo,
                    repo_identity=identity,
                    scope=scope,
                    execution_profile=execution_profile,
                )
            elif delegate_authorize_request_id is not None:
                # New submissions through the historic codex-implement alias
                # remain legacy-authorized for replay compatibility, but carry
                # the same explicit standing-root grant as every other domestic
                # task.  This removes the old executor-only dead end without
                # rewriting any historic packet/event bytes.
                delegation_authority = root_grant(
                    task_id=task_id,
                    origin="standing-policy",
                    repo=repo,
                    repo_identity=identity,
                    scope=scope,
                    execution_profile=execution_profile,
                )

            if delegation_authority is not None:
                for lane in (resolved_lane.name, *(fallback_lanes or ())):
                    if self.topology.kind(lane).refuses_delegation_authority():
                        raise UsageError(
                            f"{lane} does not support delegation authority as a primary "
                            "or fallback lane"
                        )

            branch = task_branch(task_id) if mode == "implement" else None
            worktree = (
                task_worktree(task_id, worktree_root) if mode == "implement" else None
            )
            if source_preflight is None:
                preflight = run_preflight(
                    self.registry,
                    repo=repo,
                    host=preflight_host or launch_host,
                    base_sha=base_sha,
                    mode=mode,
                    branch=branch,
                    worktree=worktree,
                    git=self.git,
                    scope=scope,
                    conflicting_leases=self._conflicting_leases(txn, branch, worktree),
                    handoff_expected_sha256=handoff_expected_sha256,
                    allow_dirty_source=allow_dirty_source,
                    brief_spec=implement_spec_path(mode, prompt, scope),
                )
            else:
                # A central owner service deliberately has no project checkout,
                # SSH key or provider credential.  It may record the exact
                # source-side report signed by the owner client, but that report
                # remains source evidence: a runner must still obtain the
                # separate target_preflight receipt before approval is possible.
                preflight = source_preflight
                facts = preflight.facts
                if (
                    preflight.host != source_host
                    or self.registry.canonical_name(str(facts.get("repo", "")))
                    != repo
                    or facts.get("registered_identity") != identity
                    or facts.get("canonical_remote") != identity
                    or facts.get("base_sha") != base_sha.lower()
                    or facts.get("base_sha_present") is not True
                    or facts.get("mode") != mode
                    or (mode == "implement" and facts.get("branch") != branch)
                    or facts.get("handoff_expected_sha256")
                    != handoff_expected_sha256
                    or (
                        facts.get("worktree_dirty") is True
                        and mode not in READ_ONLY_MODES
                        and (
                            not allow_dirty_source
                            or facts.get("source_snapshot_policy")
                            != "exact-base-unchanged"
                        )
                    )
                ):
                    raise ConflictError(
                        "signed source preflight is not bound to this exact task draft"
                    )
            if not preflight.ok:
                details = "; ".join(
                    f"{check.name}: {check.detail or 'failed'}" for check in preflight.failures()
                )
                raise AiLinkError(f"preflight refused this task: {details}")
            validate_implement_prompt(mode, prompt, scope=scope,
                                      verified_spec=preflight.facts.get("brief_spec"))

            packet = {
                "schema_version": SCHEMA_VERSION,
                "task_id": task_id,
                "created_at": now_iso(),
                "mode": mode,
                "effect_class": (
                    "repo_write_scoped" if mode == "implement" else "repo_read_only"
                ),
                "repo": repo,
                "repo_identity": identity,
                "base_sha": base_sha.lower(),
                "source_agent": source_agent,
                "source_host": source_host,
                "target_agent": target_agent,
                "target_host": target_host,
                "lane": resolved_lane.name,
                "scope": sorted(set(scope)),
                "memory_policy": memory_policy,
                "prompt": prompt,
                "prompt_sha256": sha256_text(prompt),
                "branch": branch,
                "worktree": str(worktree) if worktree else None,
                "result_path": RESULT_PATH,
                "parent_task_id": parent_task_id,
                "delegation_depth": parent_depth,
                "max_attempts": max_attempts,
                "dedupe_key": dedupe_key,
                "provider_policy": provider_policy or default_provider_policy(mode),
                "fallback_lanes": list(fallback_lanes or ()),
                "binding_facts": preflight.binding_facts(),
                "handoff_expected_sha256": handoff_expected_sha256,
                # Durable in task_prepared before the broker can expose the
                # separate authorization append. Old packets omit this field,
                # so a merely shape-compatible rolling task is never hidden.
                "delegated_implement_intent": delegate_authorize_request_id is not None,
            }
            packet.update(profile_binding)
            if execution_profile != "packet-review":
                packet["execution_profile"] = execution_profile
            if test_policy is not None:
                packet["test_policy"] = test_policy
            if delegation_authority is not None:
                packet["delegation_authority"] = delegation_authority
                packet["delegation_submitter_role"] = (
                    "owner-root"
                    if parent_task_id is None and delegation_authority["origin"] == "owner"
                    else "standing-root"
                    if parent_task_id is None
                    else "managed-provider"
                )
            result_channel = kz_result_channel(
                mode=mode,
                target_agent=target_agent,
                target_host=target_host,
                delegation_authority=delegation_authority,
            )
            if result_channel is not None:
                packet["result_channel"] = result_channel
            for candidate in packet["fallback_lanes"]:
                decision = fallback_compatible(
                    mode=mode,
                    memory_policy=memory_policy,
                    from_lane=resolved_lane.name,
                    to_lane=candidate,
                    lanes=self.submittable_lanes(),
                    target_kind=self.topology.kind(candidate),
                )
                if not decision.allowed:
                    raise UsageError(
                        f"{candidate} is not an acceptable fallback for this task: "
                        f"{decision.reason}"
                    )
            digest = compute_packet_sha(packet)
            txn.append(
                "task_prepared",
                task_id,
                {"packet": packet, "packet_sha256": digest, "preflight": preflight.to_payload()},
                f"{idempotency_prefix}:prepare"
                if idempotency_prefix
                else f"prepare:{digest[:32]}",
            )
            state = txn.task(task_id)
            if inherited_authorize_request_id is not None:
                state = self._inherited_authorize_in_transaction(
                    txn,
                    state,
                    state.packet_sha256,
                    request_id=inherited_authorize_request_id,
                )
                if parent_task_id is not None:
                    self._link_child_in_transaction(
                        txn,
                        txn.task(parent_task_id),
                        state,
                        request_id=inherited_authorize_request_id,
                    )
                    state = txn.task(task_id)
            if delegate_authorize_request_id is not None:
                state = self._delegate_authorize_in_transaction(
                    txn,
                    state,
                    # txn.append may have replayed the already-durable
                    # task_prepared event for this idempotency key.  A rebuilt
                    # packet has a fresh created_at and therefore a different
                    # candidate digest; delegated authority must bind to the
                    # durable task packet, never to those discarded replay
                    # bytes.
                    state.packet_sha256,
                    request_id=delegate_authorize_request_id,
                )
                if parent_task_id is not None and delegation_authority is not None:
                    self._link_child_in_transaction(
                        txn,
                        txn.task(parent_task_id),
                        state,
                        request_id=delegate_authorize_request_id,
                    )
                    state = txn.task(task_id)
            return SubmitOutcome(state, True, None, resolved_lane.name)

    def request_approval(
        self,
        task_id: str,
        requested_by: str = "owner",
        *,
        idempotency_prefix: str | None = None,
    ) -> TaskState:
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            self._require_target_preflight(state)
            if state.status == "prepared":
                txn.append(
                    "approval_requested",
                    task_id,
                    {
                        "packet_sha256": state.packet_sha256,
                        "requested_by": requested_by,
                        "channel": "cli",
                    },
                    f"{idempotency_prefix}:request-approval"
                    if idempotency_prefix
                    else f"askapproval:{state.packet_sha256[:32]}",
                )
            return txn.task(task_id)

    def approve(
        self,
        task_id: str,
        packet_sha: str,
        *,
        channel: str = "cli",
        priority: int = DEFAULT_PRIORITY,
        idempotency_prefix: str | None = None,
    ) -> SubmitOutcome:
        """Owner approval, bound to task id *and* packet hash, then queued."""
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            if packet_sha != state.packet_sha256:
                raise AiLinkError(
                    "approval refused: the SHA does not match this task's packet "
                    f"({state.packet_sha256})"
                )
            if approval_expired(state, self._clock()):
                txn.append("dot_approval_expired", task_id, {}, "dot:approval-expired")
                state = txn.task(task_id)
                return SubmitOutcome(state, False, None, state.lane)
            self._require_target_preflight(state)
            if state.status == "prepared":
                txn.append(
                    "approval_requested",
                    task_id,
                    {"packet_sha256": packet_sha, "requested_by": "owner", "channel": channel},
                    f"{idempotency_prefix}:request-approval"
                    if idempotency_prefix
                    else f"askapproval:{packet_sha[:32]}",
                )
                state = txn.task(task_id)
            if state.status in {"awaiting_approval", "approved"}:
                state = self._approve_and_queue(
                    txn, state, channel=channel, priority=priority,
                    approval_id=hash_object({"task": task_id, "packet": packet_sha, "channel": channel}),
                    approval_key=(f"{idempotency_prefix}:approve" if idempotency_prefix
                                  else f"approve:{packet_sha[:32]}"),
                    queue_key=(f"{idempotency_prefix}:queue" if idempotency_prefix
                               else f"queue:{state.attempt + 1}"),
                )
            return SubmitOutcome(state, False, self._position(txn, state), state.lane)

    @staticmethod
    def _approve_and_queue(
        txn: Transaction | ControlTransaction, state: TaskState, *,
        channel: str, priority: int, approval_id: str, approval_key: str, queue_key: str,
    ) -> TaskState:
        task_id = state.task_id
        approval = {
            "packet_sha256": state.packet_sha256, "approved_by": "owner",
            "channel": channel, "approval_id": approval_id,
        }
        queue = {
            "lane": state.lane, "priority": priority,
            "attempt": state.attempt + 1, "reason": "approved",
        }
        if state.status == "awaiting_approval":
            if isinstance(txn, ControlTransaction):
                txn.append(
                    "task_approved", task_id, approval, approval_key,
                    queue_after_approval={"payload": queue, "idempotency_key": queue_key},
                )
            else:
                txn.append("task_approved", task_id, approval, approval_key)
            state = txn.task(task_id)
        # Older brokers ignore the optional suffix. This also finishes a
        # historical approval interrupted before its separate queue write.
        if state.status == "approved":
            if (not txn.has_key(task_id, approval_key) or txn.has_key(task_id, queue_key)
                    or not state.approval or any(state.approval.get(k) != approval[k]
                                                 for k in ("approval_id", "channel", "packet_sha256"))):
                raise ConflictError("queue recovery requires the original approval")
            txn.append("task_queued", task_id, queue, queue_key)
        return txn.task(task_id)

    def expire_dot_approval(self, task_id: str) -> None:
        with self.ledger.transaction(True) as txn:
            if approval_expired(txn.task(task_id), self._clock()):
                txn.append("dot_approval_expired", task_id, {}, "dot:approval-expired")

    # ------------------------------------------------------------------
    # owner actions
    # ------------------------------------------------------------------

    def authorize_when_ready(
        self,
        task_id: str,
        packet_sha256: str,
        *,
        request_id: str,
        priority: int = DEFAULT_PRIORITY,
    ) -> TaskState:
        """Authorize this exact packet to queue after all target receipts."""
        payload = {
            "packet_sha256": packet_sha256,
            "authorized_by": "owner",
            "request_id": check_text(request_id, "request_id", max_bytes=256),
            "priority": priority,
        }
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            if state.packet_sha256 != packet_sha256:
                raise ConflictError("run authorization names a different packet")
            if state.run_authorization is not None:
                if state.run_authorization != payload:
                    raise ConflictError("run authorization request was reused with different intent")
                return state
            if state.status == "prepared":
                txn.append("task_run_authorized", task_id, payload, f"run-authorized:{request_id}")
                # This is an owner-authorized transaction.  Even when every
                # receipt is already present, it must not append the
                # runner-only queue transition.  The scheduler consumes the
                # durable authorization on its next tick.  Besides preserving
                # role separation, this makes local and remote submissions
                # obey the same crash-safe handoff boundary.
                return txn.task(task_id)
            prefix = f"run-authorized-race:{request_id}"
            if state.status == "awaiting_approval" or (
                state.status == "approved" and txn.has_key(task_id, f"{prefix}:approve")
            ):
                # The runner already completed target preflight before ownerd
                # recorded this exact signed intent.
                return self._approve_and_queue(
                    txn, state, channel="cli", priority=priority, approval_id=hash_object(payload),
                    approval_key=f"{prefix}:approve", queue_key=f"{prefix}:queue",
                )
            if state.status in {
                "approved", "queued", "claimed", "running", "waiting",
                "needs_finalize", "completed",
            }:
                return state
            raise ConflictError(f"run authorization cannot recover task in {state.status}")

    @staticmethod
    def delegated_implement_shape(
        *,
        mode: str,
        source_agent: str,
        source_host: str,
        target_agent: str,
        target_host: str,
        lane: str | None,
        fallback_lanes: object = (),
        priority: int = DEFAULT_PRIORITY,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        provider_policy: str | None = None,
        memory_policy: str | None = None,
        dedupe_key: str | None = None,
    ) -> bool:
        """The coordinator-to-macOS Codex contract that may self-authorize."""
        return delegated_implement_shape(
            mode=mode,
            source_agent=source_agent,
            source_host=source_host,
            target_agent=target_agent,
            target_host=target_host,
            lane=lane,
            fallback_lanes=fallback_lanes,
            priority=priority,
            max_attempts=max_attempts,
            provider_policy=provider_policy,
            memory_policy=memory_policy,
            dedupe_key=dedupe_key,
        )

    def _delegate_authorize_in_transaction(
        self,
        txn: Transaction,
        state: TaskState,
        packet_sha256: str,
        *,
        request_id: str,
    ) -> TaskState:
        """Append delegated authority while holding the preparation lock."""
        if state.compacted:
            raise UsageError("This task was compacted. Submit a new task.")
        exact_shape = self.delegated_implement_shape(
            mode=state.mode,
            source_agent=str(state.packet["source_agent"]),
            source_host=str(state.packet["source_host"]),
            target_agent=str(state.packet["target_agent"]),
            target_host=str(state.packet["target_host"]),
            lane=state.lane,
            fallback_lanes=state.packet.get("fallback_lanes") or (),
            priority=state.priority,
            max_attempts=state.max_attempts,
            provider_policy=state.packet.get("provider_policy"),
            memory_policy=state.packet.get("memory_policy"),
            dedupe_key=state.packet.get("dedupe_key"),
        )
        if not exact_shape:
            raise ConflictError(
                "delegated authorization is limited to the fixed "
                f"Claude@{COORDINATOR_LABEL} -> Codex@{CODEX_MAC_LABEL} implementation contract"
            )
        if state.packet_sha256 != packet_sha256:
            raise ConflictError("delegated authorization names a different packet")
        payload = {
            "packet_sha256": packet_sha256,
            "authorized_by": "claude",
            "policy": "claude-codex-implement-v1",
            "request_id": check_text(request_id, "request_id", max_bytes=256),
            "priority": DELEGATED_PRIORITY,
        }
        if state.run_authorization is not None:
            if state.run_authorization != payload:
                raise ConflictError(
                    "delegated authorization request was reused with different intent"
                )
            return state
        if state.status not in {"prepared", "awaiting_approval"}:
            raise ConflictError(
                f"delegated authorization cannot recover task in {state.status}"
            )
        txn.append(
            "task_delegated_authorized",
            state.task_id,
            payload,
            f"delegated-authorized:{request_id}",
        )
        return txn.task(state.task_id)

    def delegate_authorize_when_ready(
        self,
        task_id: str,
        packet_sha256: str,
        *,
        request_id: str,
    ) -> TaskState:
        """Record the owner's narrow Claude -> Codex implementation policy.

        This is intentionally not a general agent approval.  The complete
        execution shape is checked from the already-hashed task packet, and
        the runner still requires exact source and target preflight receipts
        before it can consume the authorization.
        """
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            return self._delegate_authorize_in_transaction(
                txn,
                state,
                packet_sha256,
                request_id=request_id,
            )

    def _inherited_authorize_in_transaction(
        self,
        txn: Transaction,
        state: TaskState,
        packet_sha256: str,
        *,
        request_id: str,
    ) -> TaskState:
        """Authorize one exact root/child from immutable domestic authority."""
        if state.compacted:
            raise UsageError("This task was compacted. Submit a new task.")
        authority = state.packet.get("delegation_authority")
        if authority is None:
            raise ConflictError("task packet has no inherited delegation authority")
        parent_id = state.packet.get("parent_task_id")
        if parent_id is None:
            if authority.get("origin") != "standing-policy":
                raise ConflictError("only an installed standing policy may self-authorize a root")
            if authority.get("root_task_id") != state.task_id:
                raise ConflictError("standing authority root differs from the task")
        else:
            parent = txn.task(str(parent_id))
            validate_delegated_child(
                parent=parent,
                child_packet=state.packet,
                states=txn.states,
            )
        if state.packet_sha256 != packet_sha256:
            raise ConflictError("inherited authorization names a different packet")
        payload = {
            "packet_sha256": packet_sha256,
            "authorized_by": state.packet["source_agent"],
            "policy": DELEGATION_POLICY_ID,
            "origin": authority["origin"],
            "authority_root_task_id": authority["root_task_id"],
            "parent_task_id": parent_id,
            "request_id": check_text(request_id, "request_id", max_bytes=256),
            "priority": state.priority,
        }
        if state.packet.get("delegation_submitter_role") in {
            "standing-root", "standing-coordinator", "managed-provider"
        }:
            payload.update(
                {
                    "submitted_by_principal": (
                        f"{state.packet['source_agent']}@{state.packet['source_host']}"
                    ),
                    "submission_role": state.packet["delegation_submitter_role"],
                }
            )
        if state.run_authorization is not None:
            if state.run_authorization != payload:
                raise ConflictError(
                    "inherited authorization request was reused with different intent"
                )
            return state
        if state.status not in {"prepared", "awaiting_approval"}:
            raise ConflictError(
                f"inherited authorization cannot recover task in {state.status}"
            )
        txn.append(
            "task_inherited_authorized",
            state.task_id,
            payload,
            f"inherited-authorized:{request_id}",
        )
        return txn.task(state.task_id)

    def inherited_authorize_when_ready(
        self,
        task_id: str,
        packet_sha256: str,
        *,
        request_id: str,
    ) -> TaskState:
        with self.ledger.transaction(True) as txn:
            return self._inherited_authorize_in_transaction(
                txn,
                txn.task(task_id),
                packet_sha256,
                request_id=request_id,
            )

    @staticmethod
    def _link_child_in_transaction(
        txn: Transaction,
        parent: TaskState,
        child: TaskState,
        *,
        request_id: str,
    ) -> TaskState:
        authority = child.packet.get("delegation_authority") or {}
        txn.append(
            "task_child_linked",
            parent.task_id,
            {
                "child_task_id": child.task_id,
                "child_packet_sha256": child.packet_sha256,
                "authority_root_task_id": authority.get("root_task_id"),
                "policy": authority.get("policy"),
                "mode": child.mode,
                "scope": list(child.packet["scope"]),
            },
            f"child-linked:{request_id}",
        )
        return txn.task(parent.task_id)

    def children(self, task_id: str, *, recursive: bool = False) -> list[TaskState]:
        states = self.snapshot()
        if task_id not in states:
            raise AiLinkError(f"unknown task: {task_id}")
        pending = [task_id]
        found: list[TaskState] = []
        while pending:
            parent_id = pending.pop(0)
            direct = sorted(
                (
                    state
                    for state in states.values()
                    if state.packet.get("parent_task_id") == parent_id
                ),
                key=lambda item: (item.created_at, item.task_id),
            )
            found.extend(direct)
            if recursive:
                pending.extend(state.task_id for state in direct)
        return found

    def mint_managed_agent_capability(
        self,
        task_id: str,
        *,
        session_nonce: str,
        ttl_seconds: int = 7 * 24 * 60 * 60,
        existing_only: bool = False,
    ) -> bytes:
        state = self.task(task_id)
        return self.control.mint_agent_capability(
            {
                "task_id": state.task_id,
                "packet_sha256": state.packet_sha256,
                "attempt": state.attempt,
                "session_nonce": session_nonce,
                "ttl_seconds": ttl_seconds,
                "existing_only": existing_only,
            }
        )

    def _codex_managed_launch(
        self,
        state: TaskState,
        memory: MemoryResult | None,
        *,
        existing_capability_only: bool = False,
    ) -> tuple[bytes, bytes | None, bytes]:
        """Return prompt, optional macOS family token and exact signed start bytes."""
        if state.mode == "implement":
            prompt = build_envelope(
                state.packet,
                memory,
                state.packet_sha256,
                execution_generation(state),
            )
        elif profile_for(state.packet) in READ_PROFILES:
            prompt = investigation_prompt(state)
        else:
            prompt = build_review_packet(state.packet, state.packet_sha256)
        from .task_inputs import with_initial_inputs
        prompt = with_initial_inputs(state, prompt)
        capability = None
        if (
            state.packet.get("delegation_authority") is not None
            and self.effective_target_host(state) == CODEX_MAC
            and not isinstance(self.control, LocalLedgerBackend)
        ):
            session_nonce = hash_object(
                {
                    "kind": "ai-link-managed-provider-session",
                    "task_id": state.task_id,
                    "packet_sha256": state.packet_sha256,
                    "attempt": state.attempt,
                    "provider": "codex",
                    "host": self.effective_target_host(state),
                }
            )
            capability = self.mint_managed_agent_capability(
                state.task_id,
                session_nonce=session_nonce,
                existing_only=existing_capability_only,
            )
        prompt, launch = accepted_codex_launch(state, prompt, capability, memory)
        return prompt, capability, launch

    @staticmethod
    def _record_child_completion_in_transaction(
        txn: Transaction,
        child: TaskState,
        *,
        require_link: bool = True,
    ) -> bool:
        """Append the exact reverse completion suffix, if one is outstanding.

        Terminal transitions call this while they still hold their write
        transaction.  The ledger is append-only, so a process can still die
        between the terminal record and this suffix; ``reap`` repairs that
        narrow crash window from the immutable child packet and parent link.
        """
        parent_id = child.packet.get("parent_task_id")
        if parent_id is None or not child.is_terminal:
            return False
        parent = txn.task(str(parent_id))
        if parent.compacted and "prompt" not in parent.packet:
            # The reverse history was retired with this parent. The immutable
            # parent ID on the child still supplies family visibility.
            return False
        existing = parent.children.get(child.task_id)
        if existing is None:
            # Historical packets could carry parent provenance before inherited
            # authority and durable child links existed. That metadata must not
            # make their terminal transition impossible. New authority-bearing
            # descendants still fail closed if their atomic link is absent.
            if child.packet.get("delegation_authority") is None:
                return False
            if require_link:
                raise ConflictError("terminal descendant has no durable parent link")
            return False
        if existing.get("completed_at") is not None:
            return False
        result_id = child.result["result_id"] if child.result else None
        result_sha = child.completion_link_sha256()
        key = f"child-completed:{child.task_id}:attempt-{child.attempt}:{child.status}"
        if key in parent.idempotency_keys:
            # A retry refused before claim can fail again without incrementing
            # the provider attempt. Rescue already refreshed the closed link.
            key += f":seq-{child.last_seq}"
        txn.append(
            "task_child_completed",
            parent.task_id,
            {
                "child_task_id": child.task_id,
                "child_packet_sha256": child.packet_sha256,
                "terminal_status": child.status,
                "attempt": child.attempt,
                "result_id": result_id,
                "result_sha256": result_sha,
            },
            key,
        )
        return True

    def record_child_completion(self, task_id: str) -> TaskState:
        """Idempotently repair the reverse completion link for one child."""
        with self.ledger.transaction(True) as txn:
            child = txn.task(task_id)
            self._record_child_completion_in_transaction(txn, child)
            return txn.task(child.task_id)

    def repair_child_completions(self) -> list[str]:
        """Repair every terminal, linked descendant missing its reverse suffix.

        This is intentionally a ledger-derived sweep, not a cache.  It handles
        a lost reply or process death after any terminal path (success,
        failure, refusal, exhausted preflight, drift, or cancellation) and is
        safe to repeat because each suffix has a deterministic idempotency key.
        """
        repaired: list[str] = []
        with self.ledger.transaction(True) as txn:
            for snapshot in list(txn.states.values()):
                child = txn.task(snapshot.task_id)
                if self._record_child_completion_in_transaction(
                    txn, child, require_link=False
                ):
                    repaired.append(child.task_id)
        return repaired

    @staticmethod
    def _preauthorized_queue_payload(state: TaskState, attempt: int) -> dict[str, Any] | None:
        authorization = state.run_authorization
        if authorization is None:
            return None
        if authorization["packet_sha256"] != state.packet_sha256:
            raise ConflictError("stored run authorization differs from the packet")
        expected_handoff = state.packet.get("handoff_expected_sha256")
        if expected_handoff and (
            state.handoff is None or state.handoff.get("blob_sha256") != expected_handoff
        ):
            return None
        return {
            "packet_sha256": state.packet_sha256,
            "request_id": authorization["request_id"],
            "priority": authorization["priority"],
            "attempt": attempt,
            "lane": state.lane,
            "authorization_sha256": hash_object(authorization),
        }

    def tell(self, task_id: str, text: str, *, request_id: str, operation: str = "tell") -> TaskState:
        from .task_inputs import recordable_input
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            existing = state.inputs.get(request_id)
            if existing is not None:
                if existing["text"] != text or existing["author"] != "owner" or existing.get("operation", "tell") != operation:
                    raise ConflictError("clarification request id was reused with different content")
                return state
            payload = recordable_input(state, request_id=request_id, author="owner", text=text, operation=operation)
            txn.append("task_input_recorded", task_id, payload, f"input:{request_id}")
            return txn.task(task_id)

    def answer(
        self,
        task_id: str,
        question: str,
        text: str,
        *,
        idempotency_prefix: str | None = None,
    ) -> TaskState:
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            target = self._resolve_question(state, question)
            txn.append(
                "answer_provided",
                task_id,
                {"question_id": target, "text": text, "answered_by": "owner"},
                f"{idempotency_prefix}:answer" if idempotency_prefix else f"answer:{target}",
            )
            return txn.task(task_id)

    def cancel(
        self,
        task_id: str,
        reason: str,
        *,
        idempotency_prefix: str | None = None,
    ) -> TaskState:
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            key = f"{idempotency_prefix}:cancel" if idempotency_prefix else None
            if key and key in state.idempotency_keys:
                return state
            if state.is_terminal:
                raise UsageError(f"{task_id} is already {state.status}")
            if state.status in {"claimed", "running", "waiting", "needs_finalize"}:
                txn.append(
                    "task_cancel_requested",
                    task_id,
                    {
                        "reason": reason,
                        "cancelled_by": "owner",
                        "attempt": state.attempt,
                        "lane": state.lane,
                    },
                    key or f"cancel-request:{state.claims}",
                )
            else:
                detail = reason
                if state.status == "cancelling":
                    # The provider never confirmed the cancellation. Say so in
                    # the durable reason: the remote worktree may still exist
                    # and is the operator's to clean up.
                    detail = (
                        f"{reason} (провайдер не подтвердил отмену; "
                        "удалённая сторона могла остаться грязной)"
                    )
                txn.append(
                    "task_cancelled",
                    task_id,
                    {"reason": detail, "cancelled_by": "owner"},
                    key or f"cancel:{state.claims}",
                )
            result = txn.task(task_id)
            if result.is_terminal:
                self._record_child_completion_in_transaction(txn, result)
                result = txn.task(task_id)
        if result.is_terminal:
            return self.task(task_id)
        return result

    def cancellation_pending(
        self,
        lane: str,
        *,
        states: dict[str, TaskState] | None = None,
    ) -> list[TaskState]:
        states = self.snapshot() if states is None else states
        return sorted(
            (
                state
                for state in states.values()
                if state.status == "cancelling" and state.lane == lane
            ),
            key=lambda state: (state.updated_at, state.task_id),
        )

    @staticmethod
    def _terminal_cleanup_time(state: TaskState):
        if state.status == "failed":
            stamp = (state.failure or {}).get("failed_at")
        elif state.status == "cancelled":
            stamp = (state.cancellation or {}).get("cancelled_at")
        else:
            result = state.results.get((state.result or {}).get("result_id", ""), {})
            stamp = result.get("finished_at") or state.created_at
            if state.compacted and state.cleanup_launch_sha256:
                stamp = (state.result or {}).get("completed_at") or stamp
        return parse_iso(stamp) if stamp else None

    def _terminal_cleanup_eligible(self, state: TaskState) -> bool:
        if state.mode == "dot":
            return False
        if self._agent_boundary(state.lane):
            return state.is_terminal and state.session is not None
        if self._codex_on_darwin(state.lane):
            return self.macos_cleanup_eligible(state, self._clock())
        return (linux_cleanup_lane(state) and state.is_terminal
                and not state.unfinished_transfers and not state.compacted
                and terminal_cleanup_binding(state) is not None)

    @staticmethod
    def macos_cleanup_eligible(state: TaskState, now: dt.datetime) -> bool:
        if state.compacted and "prompt" not in state.packet and not state.cleanup_launch_sha256:
            return False
        binding = terminal_cleanup_binding(state)
        if not (binding and binding.get("session_id") and binding.get("workdir")):
            return False
        if state.unfinished_transfers:
            return False
        if state.status in {"failed", "cancelled"}:
            terminal_at = Engine._terminal_cleanup_time(state)
            return terminal_at is not None and now >= terminal_at + FAILED_TASK_RETENTION
        if state.compacted and state.cleanup_launch_sha256:
            return bool(state.status == "completed" and state.cleanup_blobs and state.session
                        and (state.result or {}).get("exit_code") == 0)
        result = state.results.get((state.result or {}).get("result_id", ""))
        return bool(state.status == "completed"
                    and state.session and state.session.get("session_id") and state.session.get("workdir")
                    and result and result.get("attempt") == state.attempt
                    and result.get("exit_code") == 0)

    def _pro_expiry_outstanding(self, state):
        return ((state.terminal_cleanup or {}).get("state") == "completed"
                and state.terminal_cleanup.get("attempt_expiry") != "unsupported"
                and pro_expiry_key(state) not in state.idempotency_keys
                and retention_enabled()
                and pro_expiry_due(state, self._clock()))

    def cleanup_needs_owner(self, state):
        return (not preserved_cleanup_refusal((state.terminal_cleanup or {}).get("detail", ""))
                or not retention_enabled()
                or not pro_work_discard_due(state, self._clock())
                or not self._terminal_cleanup_eligible(state))

    def _blocked_cleanup_replayable(self, state: TaskState) -> bool:
        cleanup = state.terminal_cleanup or {}
        if (cleanup.get("state") != "blocked" or cleanup.get("salvage") is True
                or not self._codex_on_darwin(state.lane)):
            return False
        if preserved_cleanup_refusal((state.terminal_cleanup or {}).get("detail", "")):
            return retention_enabled() and pro_work_discard_due(state, self._clock())
        # Older compacted summaries omitted the refusal detail. Recheck once
        # per endpoint version and let the endpoint classify the conflict.
        if (state.compacted and not cleanup.get("detail") and retention_enabled()
                and pro_work_discard_due(state, self._clock())):
            return True
        # Only these exact historical refusals can clear on replay.
        if cleanup.get("salvage"):
            return False
        return bool(re.fullmatch(
            r"terminal cleanup unavailable \(exit (?:69|70)\): (?:traceback \.\.\. )?"
            r"(?:(?:ai-link-codex-task|ForbiddenError): )?"
            r"(?:corrupt attempt identity(?: 70)?|cancellation replay requires the exact cancelling attempt"
            r"|agent capability signature is invalid)",
            cleanup.get("detail", ""),
        ))

    def _probe_cleanup_version(self, state: TaskState, executor: Executor) -> str | None:
        # Run only in the cleanup worker, outside the journal transaction.
        try:
            health = executor.run(self._codex_adapter(state).health())
            report = json.loads(health.stdout) if health.exit_code == 0 else {}
            version = report.get("endpoint_sha256") if isinstance(report, dict) else None
            if not isinstance(version, str) or not re.fullmatch("[0-9a-f]{64}", version):
                version = None
        except (AiLinkError, OSError, ValueError):
            version = None
        endpoint = (state.route_binding or {}).get("endpoint", state.lane)
        self._cleanup_versions[endpoint] = (self._clock() + dt.timedelta(minutes=5), version)
        return version

    @staticmethod
    def _cleanup_replay_key(state: TaskState, version: str | None) -> str | None:
        detail = (state.terminal_cleanup or {}).get("detail", "")
        action = "pro-cleanup-discard" if preserved_cleanup_refusal(detail) else "pro-cleanup-replay"
        key = f"{action}:{state.attempt}:{version}"
        return key if version and key not in state.idempotency_keys else None

    def _blocked_cleanup_due(self, state: TaskState) -> bool:
        if not self._blocked_cleanup_replayable(state):
            return False
        endpoint = (state.route_binding or {}).get("endpoint", state.lane)
        cached = self._cleanup_versions.get(endpoint)
        # A stale or unknown version schedules a health probe. Only a
        # successful versioned probe may open a new journal request.
        return (cached is None or self._clock() >= cached[0]
                or self._cleanup_replay_key(state, cached[1]) is not None)

    def terminal_cleanup_outstanding(
        self,
        lane: str,
        *,
        states: dict[str, TaskState] | None = None,
        expiry_candidates: set[str] | None = None,
    ) -> list[TaskState]:
        """Terminal tasks whose exact remote attempt still owns resources.

        A task with no explicit request is included as crash recovery: the
        terminal event may have committed immediately before the scheduler
        process died. `reconcile_terminal_cleanup` materialises the durable
        request before it crosses the coordinator boundary.
        """
        states = self.snapshot() if states is None else states
        return sorted(
            (
                state
                for state in states.values()
                # Nearly every task here is long settled: ask the cheap question
                # first, the eligibility check parses timestamps and results.
                if state.lane == lane
                and (
                    state.terminal_cleanup is None
                    or state.terminal_cleanup.get("state") == "pending"
                    or self._blocked_cleanup_due(state)
                    or ((expiry_candidates is None or state.task_id in expiry_candidates)
                        and self._pro_expiry_outstanding(state))
                )
                and (state.cancellation or {}).get("remote_state") != "unconfirmed"
                and self._terminal_cleanup_eligible(state)
            ),
            # New completions must not wait behind a historical macOS backlog.
            # Use result time: a cleanup deferral must not become "new work".
            key=lambda state: (
                (self._terminal_cleanup_time(state)
                 if self._codex_on_darwin(lane) else state.updated_at), state.task_id),
            reverse=self._codex_on_darwin(lane),
        )

    def terminal_cleanup_pending(
        self,
        lane: str,
        *,
        states: dict[str, TaskState] | None = None,
        expiry_candidates: set[str] | None = None,
    ) -> list[TaskState]:
        now = self._clock()
        return [
            state
            for state in self.terminal_cleanup_outstanding(lane, states=states, expiry_candidates=expiry_candidates)
            if state.terminal_cleanup is None
            or not state.terminal_cleanup.get("next_retry_at")
            or parse_iso(str(state.terminal_cleanup["next_retry_at"])) <= now
        ]

    def _ensure_terminal_cleanup_requested(self, task_id: str, version: str | None = None) -> TaskState:
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            replay_key = self._cleanup_replay_key(state, version) if self._blocked_cleanup_replayable(state) else None
            if (
                not self._terminal_cleanup_eligible(state)
                or (state.cancellation or {}).get("remote_state") == "unconfirmed"
                or (state.terminal_cleanup is not None and not replay_key and not self._pro_expiry_outstanding(state))
            ):
                return state
            txn.append(
                "terminal_cleanup_requested",
                task_id,
                {
                    "attempt": terminal_cleanup_attempt(state),
                    "lane": state.lane,
                    "session_id": str(terminal_cleanup_binding(state)["session_id"]),
                    "worktree": str(terminal_cleanup_binding(state)["workdir"]),
                    "terminal_status": state.status,
                },
                (replay_key or pro_expiry_key(state)) if state.terminal_cleanup else
                # A new terminal transition can reuse the endpoint attempt
                # number when preflight fails before claim.
                f"terminal-cleanup-request:{terminal_cleanup_attempt(state)}:{state.last_seq}",
            )
            return txn.task(task_id)

    def retry_terminal_cleanup(
        self, task_id: str, *, idempotency_prefix: str | None = None, expected_seq: int | None = None
    ) -> TaskState:
        return self._owner_cleanup_request(task_id, idempotency_prefix, expected_seq, salvage=False)

    def salvage_terminal_cleanup(
        self, task_id: str, *, idempotency_prefix: str | None = None, expected_seq: int | None = None
    ) -> TaskState:
        return self._owner_cleanup_request(task_id, idempotency_prefix, expected_seq, salvage=True)

    def _owner_cleanup_request(self, task_id, idempotency_prefix, expected_seq, *, salvage):
        """Fence the owner's decision to the exact cleanup shown for confirmation."""
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            if salvage:
                key = f"salvage:{idempotency_prefix or state.last_seq}"
            else:
                key = f"{idempotency_prefix}:cleanup-retry" if idempotency_prefix else f"cleanup-retry:{state.last_seq}"
            if key in state.idempotency_keys:
                return state
            if expected_seq is not None and expected_seq != state.last_seq:
                raise ConflictError("owner cleanup confirmation is stale")
            cleanup = state.terminal_cleanup or {}
            if salvage:
                if not (state.is_terminal and self._codex_on_darwin(state.lane) and cleanup.get("state") == "blocked"):
                    raise UsageError("salvage requires a blocked macOS terminal cleanup")
            else:
                retryable = (cleanup.get("state") == "blocked" or
                             (self._codex_on_darwin(state.lane) and cleanup.get("state") == "completed"
                              and self._terminal_cleanup_eligible(state)))
                if not state.is_terminal or not retryable:
                    raise UsageError(f"only blocked cleanup or completed {CODEX_MAC_LABEL} cleanup of a terminal task can be retried")
            txn.append("terminal_cleanup_requested", task_id,
                       {name: cleanup[name] for name in
                        ("attempt", "lane", "session_id", "worktree", "terminal_status")}, key)
            return txn.task(task_id)

    def reconcile_terminal_cleanup(
        self, task_id: str, executor: Executor | None = None
    ) -> ExecutionOutcome:
        """Release one exact terminal coordinator Claude session, idempotently."""
        executor = executor or PlanExecutor()
        state = self._ensure_terminal_cleanup_requested(task_id)
        if self._blocked_cleanup_due(state):
            version = self._probe_cleanup_version(state, executor)
            if version:
                state = self._ensure_terminal_cleanup_requested(task_id, version)
        cleanup = state.terminal_cleanup
        if cleanup is None:
            raise UsageError(f"{task_id} has no terminal {COORDINATOR_LABEL} session to clean")
        if cleanup.get("state") == "completed":
            return ExecutionOutcome(task_id, state.status, None, 0, "terminal session already cleaned")
        if cleanup.get("state") == "blocked":
            detail = cleanup.get("detail", "terminal cleanup requires owner attention")
            return ExecutionOutcome(task_id, state.status, None, 69, self._cleanup_refusal_message(detail))
        retry_at = cleanup.get("next_retry_at")
        if retry_at and parse_iso(str(retry_at)) > self._clock():
            return ExecutionOutcome(task_id, state.status, None, 69, "terminal cleanup is backing off")

        outcome = None
        node_endpoint = self._codex_on_darwin(state.lane) or linux_cleanup_lane(state)
        if node_endpoint:
            try:
                if cleanup.get("salvage") and not self._probe_cleanup_version(state, executor):
                    raise AiLinkError("salvage requires a versioned Pro cleanup wrapper")
                command = self._verified_node_cleanup_command(state)
            except (AiLinkError, KeyError, ValueError, OSError) as error:
                detail = str(error) if isinstance(error, AiLinkError) else type(error).__name__
                outcome = CommandOutcome(69, b"", detail.encode("utf-8"))
        elif self._agent_boundary(state.lane, "grok"):
            operands = expected_operands(state, self.registry, "terminal-cleanup")
            command = GrokAdapter(COORDINATOR).kz_terminal_cleanup(
                state.task_id, state.attempt, str(state.session["session_id"]),
                Path(str(state.session["workdir"])), state.status,
                self._kz_capability(state, "terminal-cleanup", operands),
            )
        else:
            operands = expected_operands(state, self.registry, "terminal-cleanup")
            command = CoordinatorClaudeAdapter().terminal_cleanup(
                state.task_id, state.attempt, str(state.session["session_id"]),
                Path(str(state.session["workdir"])), state.status,
                self._kz_capability(state, "terminal-cleanup", operands),
            )
        if outcome is None:
            try:
                outcome = executor.run(command)
            except Exception as error:
                if not node_endpoint:
                    raise
                outcome = CommandOutcome(69, b"", type(error).__name__.encode("ascii"))
        try:
            return self._finish_terminal_cleanup(state, cleanup, outcome)
        except AiLinkError as error:
            if not node_endpoint:
                raise
            # A lost/malformed ACK does not make deletion repeat every tick.
            # Keep the same attempt and the existing bounded cleanup backoff.
            return self._finish_terminal_cleanup(
                state, cleanup, CommandOutcome(69, b"", str(error).encode("utf-8")),
            )

    def _verified_node_cleanup_command(self, state: TaskState) -> Command:
        # Re-read retrievable bytes, not merely a completed status/ledger hash.
        result = state.results.get((state.result or {}).get("result_id", ""))
        if (state.terminal_cleanup or {}).get("expire_attempts"):
            # The preceding cleanup receipt verified the transfer. The local
            # copy may have reached the end of its retention period.
            if not retention_enabled() or not pro_expiry_due(state, self._clock()):
                raise AiLinkError(f"{CODEX_MAC_LABEL} attempt expiry disabled or outside retention policy")
        elif state.cleanup_blobs:
            self.results.verify_compacted_cleanup(state)
        elif result is not None:
            self.results.load_from_cas(state.task_id, result)
            for artifact in result["artifacts"]:
                self.results.verify_artifact_in_cas(state.task_id, result, artifact["path"])
            if (state.mode == "implement" and (result.get("provenance") or {}).get("changed_paths")
                    and not any(a["path"] == "result.patch" for a in result["artifacts"])):
                raise AiLinkError("refusing cleanup: completed changes have no persisted patch")
        elif state.status not in {"failed", "cancelled"}:
            raise AiLinkError("refusing cleanup without a persisted result")
        attempt = terminal_cleanup_attempt(state)
        if linux_cleanup_lane(state):
            from .remote_capability import _execution_route
            route = _execution_route(state, self.topology)
            adapter = NodeAgentAdapter.for_route(route, state.mode)
            project = self.remote_project(state)
        else:
            adapter = self._codex_adapter(state)
            project = self.registry.cleanup_project(state, self.effective_target_host(state))
        digest = (state.packet_sha256 if attempt > state.attempt else
                  state.cleanup_launch_sha256 or self._codex_service_digest(state, "cleanup"))
        command = adapter.cleanup(project, state.task_id, attempt, digest)

        if (state.terminal_cleanup or {}).get("salvage"):
            return replace(command, timeout=SALVAGE_TIMEOUT_SECONDS + 120)
        return command

    def _codex_service_digest(self, state: TaskState, verb: str) -> str:
        if self._codex_on_darwin(state.lane) and isinstance(self.control, BrokerBackend):
            return self.control.pro_service_digest(state.task_id, state.attempt, verb)
        _prompt, _capability, launch = self._codex_managed_launch(
            state, self._recorded_memory(state) if state.mode == "implement" else None,
            existing_capability_only=True,
        )
        return hashlib.sha256(launch).hexdigest()

    @staticmethod
    def _same_cleanup_binding(current, state, cleanup):
        return (current.attempt == state.attempt and current.status == state.status
                and current.packet_sha256 == state.packet_sha256
                and current.terminal_cleanup is not None
                and all(current.terminal_cleanup.get(key) == cleanup.get(key) for key in (
                    "attempt", "lane", "session_id", "worktree", "terminal_status", "request_seq", "salvage")))

    @staticmethod
    def _cleanup_refusal_message(detail):
        if preserved_cleanup_refusal(detail):
            return f"{detail}. Pro discards unfinished work seven days after the task ends."
        return detail

    def _cleanup_discard_audit(self, state, discarded_work, idempotency_keys):
        if discarded_work is None:
            return ""
        if (not pro_work_discard_due(state, self._clock())
                or not isinstance(discarded_work, dict) or not discarded_work
                or any(index not in {str(n) for n in range(1, state.attempt + 1)}
                       or type(size) is not int or not 0 <= size < 2**63
                       for index, size in discarded_work.items())):
            raise AiLinkError("invalid Pro discarded-work receipt")
        # Completion and deferral keys are opaque to earlier journal readers.
        # An interrupted batch can report an already removed tree again.
        reported = set()
        for key in idempotency_keys:
            if key.startswith(("terminal-cleanup-discard:", "terminal-cleanup-defer:")):
                match = re.search(r":attempts-([1-5.]+):[0-9]+-bytes$", key)
                if match:
                    reported.update(match[1].split("."))
        attempts = sorted(discarded_work.keys() - reported)
        if not attempts:
            return ""
        size = sum(discarded_work[index] for index in attempts)
        return f":attempts-{'.'.join(attempts)}:{size}-bytes"

    def _finish_terminal_cleanup(self, state, cleanup, outcome) -> ExecutionOutcome:
        task_id = state.task_id
        attempt = cleanup["attempt"]
        binding = terminal_cleanup_binding(state)
        if outcome.exit_code != 0:
            error_text = outcome.stderr.decode("utf-8", "replace").strip()
            error_detail = " ".join(error_text.split())[:180]
            if "Traceback (most recent call last)" in error_text:
                # The cause of a traceback is its last line; its head names
                # only the first frame and hides why cleanup failed.
                lines = [line.strip() for line in error_text.splitlines() if line.strip()]
                error_detail = " ".join(f"traceback ... {lines[-1]}".split())[:180]
            deferred_detail = f"terminal cleanup unavailable (exit {outcome.exit_code})"
            if error_detail:
                deferred_detail += f": {error_detail}"
            permanent_patterns = {
                65: r"(?:this task attempt is (?:already )?bound to a different project(?: or payload)?"
                    r"|earlier cleanup attempt is bound to a different project)",
                69: r"(?:unknown repository: [A-Za-z0-9_.-]+|owner salvage is required"
                    r"|refusing to clean up (?:Codex work awaiting finalization|preserved Codex work); owner salvage is required"
                    r"|task finalization state changed before cleanup; owner salvage is required"
                    r"|retaining attempt with an unconfirmed result transfer(?:; owner salvage is required)?"
                    r"|registered project is unavailable; owner salvage is required"
                    r"|no attempt work to archive; use cleanup-retry"
                    r"|legacy task worktree has no verified private identity; retained for inspection"
                    r"|cancellation replay requires the exact cancelling attempt)",
                70: r"(?:corrupt attempt identity|refusing hidden private worktree modifications"
                    r"|registered project is unavailable; owner salvage is required"
                    r"|could not verify salvage archive; work retained"
                    r"|unbound private salvage tree|ambiguous salvage tree"
                    r"|missing read-only cleanup base|read-only Git metadata is not task-owned"
                    r"|attempt retention incomplete; exact retry is safe"
                    r"|refusing cleanup: (?:private HEAD differs from verified task branch"
                    r"|exact task commit is not retained in registered repository"
                    r"|an unchanged attempt still holds a commit outside its branch"
                    r"|task worktree has unsaved changes)"
                    r"|read-only task worktree changed after execution"
                    r"|(?:refusing cleanup: )?additional private commits are not retained"
                    r"|refusing cleanup: prepared base identity is missing; owner salvage is required)",
            }
            pattern = permanent_patterns.get(outcome.exit_code)
            permanent = False
            if self._codex_on_darwin(state.lane) and pattern is not None:
                refusal = re.compile(r"(?:(?:ai-link-codex-task|AiLinkError|ForbiddenError): )?"
                                     + pattern + r"(?:: (?:ai-link|marshal) salvage [^ ]+ or use the owner console)?"
                                     + rf"(?: {outcome.exit_code})?")
                permanent = any(refusal.fullmatch(line.strip()) for line in error_text.splitlines())
            failure_count = int(cleanup.get("failure_count", 0)) + 1
            delay = (min(86400, 60 * (2 ** min(failure_count - 1, 11)))
                     if self._codex_on_darwin(state.lane) else min(300, 5 * (2 ** min(failure_count - 1, 6))))
            if self._codex_on_darwin(state.lane) and self._cpu_capacity_wait(error_text):
                delay = 60  # Normal load must not postpone reclamation for a day.
            if self._codex_on_darwin(state.lane) and transport_outage(
                outcome.exit_code, outcome.stderr.decode("utf-8", "replace")
            ) and not transport_outage(69, str(cleanup.get("detail", ""))):
                # A lost reply can hide successful cleanup. Reconcile the same
                # attempt once promptly after a new transport failure. Repeated
                # outages and semantic refusals retain the long backoff.
                delay = min(delay, 300)
            next_retry = self._clock() + dt.timedelta(seconds=delay)
            with self.ledger.transaction(True) as txn:
                current = txn.task(task_id)
                if not self._same_cleanup_binding(current, state, cleanup):
                    return ExecutionOutcome(task_id, current.status, None, 75, "obsolete cleanup reply ignored")
                if (
                    current.terminal_cleanup is not None
                    and current.terminal_cleanup.get("state") == "completed"
                ):
                    return ExecutionOutcome(
                        task_id, current.status, None, 0, "terminal session already cleaned"
                    )
                audit = ""
                if outcome.stdout and self._codex_on_darwin(state.lane):
                    # Partial receipts also accompany a permanent refusal, e.g.
                    # exit 69 for an earlier attempt after deleting a newer one.
                    try:
                        partial = json.loads(outcome.stdout)
                        if isinstance(partial, dict):
                            audit = self._cleanup_discard_audit(
                                state, partial.get("discarded_work"), current.idempotency_keys)
                    except (ValueError, AiLinkError):
                        pass
                txn.append(
                    "terminal_cleanup_deferred",
                    task_id,
                    {
                        "attempt": attempt,
                        "failure_count": failure_count,
                        "next_retry_at": None if permanent else next_retry.isoformat(timespec="seconds").replace(
                            "+00:00", "Z"
                        ),
                        "detail": deferred_detail,
                    },
                    f"terminal-cleanup-defer:{attempt}:{cleanup['request_seq']}:{failure_count}{audit}",
                )
            message = ("terminal task retained; cleanup requires owner attention" if permanent
                       else "terminal task retained; exact session cleanup will retry")
            if permanent and preserved_cleanup_refusal(deferred_detail):
                message = self._cleanup_refusal_message(deferred_detail)
            return ExecutionOutcome(task_id, state.status, None, outcome.exit_code, message)

        try:
            receipt = json.loads(outcome.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError("terminal cleanup returned malformed JSON") from error
        if cleanup.get("salvage") is True:
            if (not isinstance(receipt, dict) or receipt.get("state") != "archived"
                    or receipt.get("task_id") != task_id):
                raise AiLinkError("invalid salvage archive receipt")
            with self.ledger.transaction(True) as txn:
                if not self._same_cleanup_binding(txn.task(task_id), state, cleanup):
                    return ExecutionOutcome(task_id, state.status, None, 75, "obsolete salvage reply ignored")
                txn.append("terminal_cleanup_salvaged", task_id, {
                    "attempt": attempt, "request_seq": cleanup["request_seq"], "archives": receipt.get("archives"),
                }, f"salvage-receipt:{cleanup['request_seq']}")
            return ExecutionOutcome(task_id, state.status, None, 0, "archive recorded; cleanup pending")

        expiry_unsupported = False
        discarded_work = None
        codex_receipt = self._remote_codex(state.lane) or linux_cleanup_lane(state)
        if codex_receipt:
            branch = f"ai-link/{state.task_id.removeprefix('task-')}/attempt-{attempt}"
            if not isinstance(receipt, dict):
                raise AiLinkError(f"{CODEX_MAC_LABEL} cleanup returned a malformed receipt")
            # Older Linux endpoints reported only the false/retained pair.
            # The same pair is a normal first cleanup on Darwin.
            profile = (state.route_binding or {}).get("profile")
            expiry_unsupported = (profile != "codex-darwin" and (
                receipt.get("attempt_expiry") == "unsupported"
                or ((profile == "codex-linux" or linux_cleanup_lane(state))
                    and receipt.get("attempts_expired") is False)
            ))
            if (receipt.get("state") != "cleaned"
                    or (expiry_unsupported and (receipt.get("attempts_expired") is not False
                                                or receipt.get("identity_retained") is not True))
                    or (cleanup.get("expire_attempts") and not expiry_unsupported
                        and receipt.get("attempts_expired") is not True)
                    or (not cleanup.get("expire_attempts") and receipt.get("identity_retained") is not True)
                    or receipt.get("branch_kept") != branch):
                raise AiLinkError(f"{CODEX_MAC_LABEL} cleanup returned a malformed receipt")
            discarded_work = receipt.get("discarded_work")
            exact = {
                "task_id": state.task_id,
                "attempt": attempt,
                "session_id": str(binding["session_id"]),
                SESSION_TITLE_FIELD: branch,
                "worktree": str(binding["workdir"]),
                "terminal_status": state.status,
            }
            receipt = {k: v for k, v in exact.items() if k != "task_id"}
            receipt.update(state="cleaned", receipt_id=hash_object(exact))
        required = {
            "attempt", SESSION_TITLE_FIELD, "receipt_id", "session_id", "state",
            "terminal_status", "worktree",
        }
        if not isinstance(receipt, dict) or set(receipt) != required or receipt.get("state") != "cleaned":
            raise AiLinkError("terminal cleanup returned a malformed receipt")
        exact = {
            "task_id": state.task_id,
            "attempt": attempt,
            "session_id": str(binding["session_id"]),
            SESSION_TITLE_FIELD: receipt.get(SESSION_TITLE_FIELD),
            "worktree": str(binding["workdir"]),
            "terminal_status": state.status,
        }
        expected_title_prefix = (
            f"ai-link/{state.task_id.removeprefix('task-')}/" if codex_receipt else
            f"grok-ai-link-{state.task_id.removeprefix('task-')}-"
            if self._agent_boundary(state.lane, "grok")
            else f"ai-link-{state.task_id.removeprefix('task-')}-"
        )
        if (
            receipt.get("attempt") != attempt
            or receipt.get("session_id") != binding["session_id"]
            or receipt.get("worktree") != binding["workdir"]
            or receipt.get("terminal_status") != state.status
            or not isinstance(receipt.get(SESSION_TITLE_FIELD), str)
            or not receipt[SESSION_TITLE_FIELD].startswith(expected_title_prefix)
            or receipt.get("receipt_id") != hash_object(exact)
        ):
            raise AiLinkError("terminal cleanup receipt differs from the exact task binding")
        payload = {
            "attempt": attempt,
            "session_id": str(binding["session_id"]),
            SESSION_TITLE_FIELD: str(receipt[SESSION_TITLE_FIELD]),
            "worktree": str(binding["workdir"]),
            "terminal_status": state.status,
            "receipt_id": str(receipt["receipt_id"]),
            "receipt_sha256": hashlib.sha256(outcome.stdout).hexdigest(),
        }
        if expiry_unsupported:
            payload["attempt_expiry"] = "unsupported"
        with self.ledger.transaction(True) as txn:
            current = txn.task(task_id)
            if not self._same_cleanup_binding(current, state, cleanup):
                return ExecutionOutcome(task_id, current.status, None, 75, "obsolete cleanup reply ignored")
            if (
                current.terminal_cleanup is not None
                and current.terminal_cleanup.get("state") == "completed"
            ):
                return ExecutionOutcome(
                    task_id, current.status, None, 0, "terminal session already cleaned"
                )
            key = f"terminal-cleanup-complete:{attempt}:{cleanup.get('request_seq', 0)}:{payload['receipt_id']}"
            audit = self._cleanup_discard_audit(state, discarded_work, current.idempotency_keys)
            if audit:
                key = f"terminal-cleanup-discard:{cleanup['request_seq']}{audit}"
            txn.append("terminal_cleanup_completed", task_id, payload, key)
        return ExecutionOutcome(task_id, state.status, None, 0, "terminal session cleaned")

    def _reconcile_cancel_without_provider(self, state: TaskState) -> ExecutionOutcome | None:
        lane = state.lane
        if self._agent_boundary(lane):
            # Managed review providers may start before the ledger observes
            # their session receipt. Their deterministic ID still needs a stop.
            if (state.session is not None or self._agent_boundary(lane, "grok")
                    or (self._agent_boundary(lane, "claude") and state.mode in {"ask", "review"}
                        and isinstance(state.packet.get("delegation_authority"), dict))):
                return None
        elif self._remote_codex(lane):
            # A Codex endpoint start requires the durable session binding.
            if state.session is not None:
                return None
        elif self._remote_read_endpoint(lane):
            return None
        # The lease is already fenced. No detached process needs a stop.
        return self._record_cancel_receipt(
            state, self.effective_target_agent(state), "absent", b'{"state":"absent"}'
        )

    def reconcile_cancel(
        self, task_id: str, executor: Executor | None = None, *, retry_attempts: int = 0
    ) -> ExecutionOutcome:
        """Reconcile one cancellation with the exact provider identity.

        The request fences result writes immediately. A provider that may
        have started must confirm that the exact task/attempt is gone or
        terminal. Transport ambiguity remains durable ``cancelling`` and is
        retried by the scheduler up to the cancellation budget.
        """
        state = self.task(task_id)
        if state.status != "cancelling" or state.cancellation is None:
            raise UsageError(f"{task_id} is not awaiting cancellation reconciliation")
        age = (self._clock() - parse_iso(state.cancellation["requested_at"])).total_seconds()
        if age >= 7200 or retry_attempts >= 20:
            # This is a local budget decision, never a fabricated remote ACK.
            evidence = f"cancel retry budget exhausted: {task_id} attempt {state.attempt}".encode()
            return self._record_cancel_receipt(
                state, self.effective_target_agent(state), "unconfirmed", evidence
            )
        local = self._reconcile_cancel_without_provider(state)
        if local is not None:
            return local
        executor = executor or PlanExecutor()
        attempt = int(state.cancellation["attempt"])
        lane = state.lane
        command: Command
        provider = self.effective_target_agent(state)
        if self._agent_boundary(lane):
            session_id = str(state.session["session_id"]) if state.session else managed_session_id(state)
            operands = [task_id, session_id]
            if self._agent_boundary(lane, "grok"):
                command = GrokAdapter(COORDINATOR).kz_cancel(
                    task_id, session_id,
                    self._kz_capability(state, "cancel-task", operands),
                )
            else:
                command = CoordinatorClaudeAdapter().cancel_task(
                    task_id,
                    session_id,
                    self._kz_capability(state, "cancel-task", operands),
                )
        elif self._remote_codex(lane):
            payload_sha256 = self._codex_service_digest(state, "cancel")
            command = self._codex_adapter(state).cancel(
                self.remote_project(state), task_id, attempt, payload_sha256
            )
        elif self._remote_read_endpoint(lane):
            memory = self._recorded_memory(state) if state.memory else MemoryResult(
                policy="clean", status="disabled", provider="none",
                reason="policy clean: repository instructions at the base SHA only",
            )
            envelope = build_envelope(
                state.packet, memory, state.packet_sha256,
                kz_result_generation(state),
            )
            payload_sha256 = hashlib.sha256(envelope).hexdigest()
            command = self._read_agent_adapter(lane).cancel(
                task_id, attempt, payload_sha256
            )
        else:
            # A synchronous local worker has no detached process after the
            # owner event fenced its lease; the runner itself is authoritative.
            return self._record_cancel_receipt(
                state, provider, "absent", b'{"state":"absent"}'
            )
        outcome = executor.run(command)
        if outcome.exit_code != 0:
            return ExecutionOutcome(
                task_id, "cancelling", None, outcome.exit_code,
                "the exact provider cancellation is temporarily unavailable: "
                + _transport_failure_detail(self.effective_target_host(state), outcome),
            )
        if self._agent_boundary(lane):
            remote_state = "cancelled"
        else:
            try:
                document = json.loads(outcome.stdout.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return ExecutionOutcome(
                    task_id, "cancelling", None, 70,
                    "the provider returned a malformed cancellation receipt",
                )
            raw_state = document.get("state") if isinstance(document, dict) else None
            if raw_state == "cancelling":
                return ExecutionOutcome(
                    task_id, "cancelling", None, 0,
                    "the provider accepted cancellation and is still stopping",
                )
            mapping = {
                "absent": "absent",
                "already-done": "already-terminal",
                "done": "already-terminal",
                "cancelled": "cancelled",
            }
            if raw_state not in mapping:
                return ExecutionOutcome(
                    task_id, "cancelling", None, 70,
                    "the provider returned an unknown cancellation state",
                )
            remote_state = mapping[raw_state]
        return self._record_cancel_receipt(state, provider, remote_state, outcome.stdout)

    def _record_cancel_receipt(
        self, state: TaskState, provider: str, remote_state: str, evidence: bytes
    ) -> ExecutionOutcome:
        start_failure = state.cancellation.get("kind") == "provider-start-failure"
        payload = {
            "attempt": int(state.cancellation["attempt"]),
            "lane": state.lane,
            "provider": provider,
            "remote_state": remote_state,
            "receipt_sha256": hashlib.sha256(evidence).hexdigest(),
        }
        with self.ledger.transaction(True) as txn:
            current = txn.task(state.task_id)
            if current.status == "cancelled":
                return ExecutionOutcome(state.task_id, "cancelled", None, 0, "already reconciled")
            if current.status == "failed" and start_failure:
                return ExecutionOutcome(state.task_id, "failed", None, 0, "already reconciled")
            if current.status != "cancelling":
                raise ConflictError("task left cancelling before its provider receipt")
            if start_failure:
                failure_payload = {
                    **payload,
                    "reason": str(state.cancellation["reason"]).encode("utf-8")[:3000].decode("utf-8", "ignore") + (
                        f"; remote cancellation unconfirmed on {state.lane}; inspect {state.task_id} before cleanup"
                        if remote_state == "unconfirmed" else ""
                    ),
                    "result_id": str(state.cancellation["result_id"]),
                }
                txn.append(
                    "provider_start_reconcile_completed",
                    state.task_id,
                    failure_payload,
                    f"provider-start-reconciled:{payload['attempt']}:{payload['receipt_sha256'][:24]}",
                )
            else:
                txn.append(
                    "task_cancel_reconciled",
                    state.task_id,
                    payload,
                    f"cancel-reconciled:{payload['attempt']}:{payload['receipt_sha256'][:24]}",
                )
            self._record_child_completion_in_transaction(
                txn, txn.task(state.task_id)
            )
        if remote_state != "unconfirmed":
            self._ensure_terminal_cleanup_requested(state.task_id)
        if start_failure:
            return ExecutionOutcome(
                state.task_id,
                "failed",
                str(state.cancellation["result_id"]),
                69,
                f"unaccepted provider start fenced ({remote_state})",
            )
        return ExecutionOutcome(
            state.task_id, "cancelled", None, 0,
            f"provider cancellation reconciled ({remote_state})",
        )

    def retry(
        self,
        task_id: str,
        reason: str,
        priority: int = DEFAULT_PRIORITY,
        *,
        idempotency_prefix: str | None = None,
    ) -> SubmitOutcome:
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            if state.compacted:
                raise UsageError("This task was compacted. Submit a new task.")
            key = f"{idempotency_prefix}:retry" if idempotency_prefix else None
            if key and key in state.idempotency_keys:
                state = self._finish_legacy_delegated_retry(txn, state)
                return SubmitOutcome(state, False, self._position(txn, state), state.lane)
            if state.status != "failed":
                raise UsageError(f"only a failed task can be retried; {task_id} is {state.status}")
            if state.attempt >= state.max_attempts:
                raise UsageError(
                    f"{task_id} has used its approved attempt budget "
                    f"({state.attempt}/{state.max_attempts}); prepare a new task"
                )
            if (self._agent_boundary(state.lane) and state.session is not None
                    and (state.terminal_cleanup or {}).get("state") != "completed"):
                raise UsageError(f"finish terminal {COORDINATOR_LABEL} session cleanup before retrying this task")
            if (linux_cleanup_lane(state) and self._terminal_cleanup_eligible(state)
                    and (state.terminal_cleanup or {}).get("state") != "completed"):
                raise UsageError("finish terminal Linux cleanup before retrying this task")
            delegated_retry_intent = (
                state.run_authorization is None
                and self.delegated_implement_shape(
                    mode=state.mode,
                    source_agent=str(state.packet["source_agent"]),
                    source_host=str(state.packet["source_host"]),
                    target_agent=str(state.packet["target_agent"]),
                    target_host=str(state.packet["target_host"]),
                    lane=state.lane,
                    fallback_lanes=state.packet.get("fallback_lanes") or (),
                    priority=priority,
                    max_attempts=state.max_attempts,
                    provider_policy=state.packet.get("provider_policy"),
                    memory_policy=state.packet.get("memory_policy"),
                    dedupe_key=state.packet.get("dedupe_key"),
                )
            )
            txn.append(
                "task_retry_requested",
                task_id,
                {
                    "reason": reason,
                    "requested_by": "owner",
                    "attempt": state.attempt + 1,
                    "lane": state.lane,
                    "priority": priority,
                    "delegated_implement_intent": delegated_retry_intent,
                },
                key or f"retry-request:v2:{state.retry_count + 1}",
            )
            state = txn.task(task_id)
            state = self._finish_legacy_delegated_retry(txn, state)
            # A local task whose original preflight is already target-native
            # needs no second receipt. Remote tasks remain prepared until the
            # runner records a fresh receipt for the new attempt.
            if not self._requires_target_preflight(state):
                txn.append(
                    "task_requeued",
                    task_id,
                    {
                        "reason": reason,
                        "requested_by": "owner",
                        "attempt": state.attempt + 1,
                        "lane": state.lane,
                        "priority": priority,
                    },
                    f"{idempotency_prefix}:requeue" if idempotency_prefix else f"retry:v2:{state.retry_count}",
                )
                state = txn.task(task_id)
            return SubmitOutcome(state, False, self._position(txn, state), state.lane)

    def _finish_legacy_delegated_retry(
        self, txn: Transaction, state: TaskState
    ) -> TaskState:
        """Finish the authorization half of an exact legacy retry.

        A broker transaction fsyncs each append independently.  Replaying the
        same owner retry after a crash between ``task_retry_requested`` and
        ``task_run_authorized`` must finish this second append without asking
        for a new decision or changing the packet.
        """
        if (
            state.status != "prepared"
            or state.run_authorization is not None
            or not self.delegated_implement_shape(
                mode=state.mode,
                source_agent=str(state.packet["source_agent"]),
                source_host=str(state.packet["source_host"]),
                target_agent=str(state.packet["target_agent"]),
                target_host=str(state.packet["target_host"]),
                lane=state.lane,
                fallback_lanes=state.packet.get("fallback_lanes") or (),
                priority=state.priority,
                max_attempts=state.max_attempts,
                provider_policy=state.packet.get("provider_policy"),
                memory_policy=state.packet.get("memory_policy"),
                dedupe_key=state.packet.get("dedupe_key"),
            )
        ):
            return state
        # Rolling compatibility for exact domestic delegations prepared by
        # clients predating automatic delegated authorization. Retry is an
        # owner mutation, so the owner role records its own packet-bound event;
        # it never impersonates Claude's separately allowlisted event.
        request_id = f"legacy-retry:{state.task_id}:{state.attempt + 1}"
        payload = {
            "packet_sha256": state.packet_sha256,
            "authorized_by": "owner",
            "request_id": request_id,
            "priority": state.priority,
        }
        txn.append(
            "task_run_authorized",
            state.task_id,
            payload,
            f"run-authorized:{request_id}",
        )
        return txn.task(state.task_id)

    def preflightable(
        self,
        lane: str,
        *,
        states: dict[str, TaskState] | None = None,
    ) -> list[TaskState]:
        """Prepared tasks whose target has not yet issued this attempt's receipt."""
        states = self.snapshot() if states is None else states
        return [
            state
            for state in states.values()
            if state.status in {"prepared", "queued"}
            and state.lane == lane
            # Broker transactions append one event at a time.  An exact
            # domestic delegation can therefore be briefly visible after
            # prepare/retry and before its narrow authorization event.  Never
            # let the runner consume target preflight in that gap.
            and not (
                state.status == "prepared"
                and state.run_authorization is None
                and state.delegated_authorization_pending
                and self.delegated_implement_shape(
                    mode=state.mode,
                    source_agent=str(state.packet["source_agent"]),
                    source_host=str(state.packet["source_host"]),
                    target_agent=str(state.packet["target_agent"]),
                    target_host=str(state.packet["target_host"]),
                    lane=state.lane,
                    fallback_lanes=state.packet.get("fallback_lanes") or (),
                    priority=state.priority,
                    max_attempts=state.max_attempts,
                    provider_policy=state.packet.get("provider_policy"),
                    memory_policy=state.packet.get("memory_policy"),
                    dedupe_key=state.packet.get("dedupe_key"),
                )
            )
            and (
                state.target_preflight_retry_at is None
                or transport_outage(255, state.target_preflight_defer_detail or "")
                or parse_iso(
                    state.target_preflight_retry_at,
                    "target_preflight_retry_at",
                )
                <= self._clock()
            )
            and self._requires_target_preflight(state)
            # A lease expiry is not a new attempt. The detached provider
            # session is still the current attempt; reclaim must adopt it
            # instead of minting another target-preflight receipt.
            and state.lease_recovery is None
            and state.session is None
            and (
                state.target_preflight is None
                or state.target_preflight.get("attempt") != state.attempt + 1
            )
        ]

    @staticmethod
    def _is_stranded_exact_base_preflight(state: TaskState) -> bool:
        receipt = state.target_preflight or {}
        return (
            delegated_preflight_recovery_allowed(state)
            and state.failure is None
            and state.attempt == 0
            and f"target-preflight-fail:{state.attempt + 1}" in state.idempotency_keys
            and receipt.get("detail")
            == (
                "target_endpoint: the exact-base source export semantically "
                "refused the signed transfer"
            )
        )

    @staticmethod
    def _pending_refusal(state: TaskState) -> bool:
        receipt = state.target_preflight or {}
        return (
            state.status in {"prepared", "queued"}
            and receipt.get("ok") is False
            and receipt.get("attempt") == state.attempt + 1
            and receipt.get("packet_sha256") == state.packet_sha256
        )

    def _finish_refusal(self, txn: Transaction, state: TaskState, digest: str) -> TaskState:
        receipt = state.target_preflight or {}
        if (not self._pending_refusal(state) or receipt["receipt_sha256"] != digest
                or hash_object(receipt["receipt"]) != digest):
            raise ConflictError("target refusal changed before finalization")
        txn.append(
            "task_failed", state.task_id,
            {
                "reason": receipt["detail"] or "target preflight refused the task",
                "stage": "target_preflight",
                "exit_code": None,
                "result_id": None,
                "attempt": state.attempt,
            },
            f"target-preflight-fail:{state.attempt + 1}:{digest}:{state.retry_count}",
        )
        child = txn.task(state.task_id)
        self._record_child_completion_in_transaction(txn, child)
        return child

    def recoverable_target_preflights(
        self,
        lane: str,
        *,
        states: dict[str, TaskState] | None = None,
    ) -> list[TaskState]:
        """Refusals awaiting a terminal transition or legacy exact-base recovery."""
        states = self.snapshot() if states is None else states
        return sorted(
            (
                state
                for state in states.values()
                if self._pending_refusal(state) and state.lane == lane
            ),
            key=lambda item: (item.updated_at, item.task_id),
        )

    def recover_target_preflight(self, task_id: str, *, expected_digest: str | None = None) -> TaskState:
        """Finish a durable refusal, preserving the historical exact-base exception."""
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            if not self._pending_refusal(state):
                raise ConflictError("task has no pending target refusal")
            receipt = state.target_preflight or {}
            receipt_sha256 = str(receipt["receipt_sha256"])
            if expected_digest is not None and receipt_sha256 != expected_digest:
                raise ConflictError("target refusal changed since selection")
            if not self._is_stranded_exact_base_preflight(state):
                return self._finish_refusal(txn, state, receipt_sha256)
            attempt = state.attempt + 1
            txn.append(
                "target_preflight_recovery_requested",
                task_id,
                {
                    "attempt": attempt,
                    "packet_sha256": state.packet_sha256,
                    "receipt_sha256": receipt_sha256,
                    "reason": "stranded_exact_base_export_preflight",
                },
                f"target-preflight-recover:{attempt}:{receipt_sha256[:24]}",
            )
            return txn.task(task_id)

    def preauthorized_ready(
        self,
        lane: str,
        *,
        states: dict[str, TaskState] | None = None,
    ) -> list[TaskState]:
        """Prepared tasks whose owner intent and all exact receipts are ready."""
        states = self.snapshot() if states is None else states
        ready: list[TaskState] = []
        for state in states.values():
            if state.status not in {"prepared", "awaiting_approval"} or state.lane != lane:
                continue
            if self._requires_target_preflight(state) and (
                state.target_preflight is None or not state.target_preflight.get("ok")
            ):
                continue
            if self._ready_transition(state) is not None:
                ready.append(state)
        return sorted(ready, key=lambda item: (item.updated_at, item.task_id))

    def _ready_transition(self, state: TaskState) -> tuple[str, dict[str, Any], str] | None:
        # Retry retains both the original authorization and its consumption
        # record. Each owner retry can queue again even before a claim.
        attempt = state.attempt + 1
        if state.status == "prepared" and state.approval is not None:
            return "task_requeued", {
                "reason": "owner-requested retry passed fresh target preflight",
                "requested_by": "owner",
                "attempt": attempt,
                "lane": state.lane,
                "priority": state.priority,
            }, f"target-preflight-requeue:{attempt}:{state.retry_count}"
        payload = self._preauthorized_queue_payload(state, attempt)
        if payload is None:
            return None
        return "task_preauthorized_queued", payload, f"preauthorized-queue:{payload['request_id']}"

    def finalize_preauthorized(self, task_id: str) -> TaskState:
        """Runner-only consumption of durable owner intent after exact gates."""
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            if state.status == "queued":
                return state
            if state.status not in {"prepared", "awaiting_approval"}:
                raise ConflictError(f"{task_id} is {state.status}, not preauthorization-ready")
            if self._requires_target_preflight(state):
                self._require_target_preflight(state)
            transition = self._ready_transition(state)
            if transition is None:
                raise ConflictError("owner intent is not yet backed by every exact receipt")
            event, payload, key = transition
            txn.append(event, task_id, payload, key)
            return txn.task(task_id)

    @staticmethod
    def _missing_base_candidate(receipt: dict[str, Any]) -> bool:
        checks = receipt.get("checks")
        required = {
            "base_present",
            "branch_available",
            "worktree_available",
            "resources",
            "codex",
            "restore_helper",
            "repo_identity",
        }
        return (
            receipt.get("protocol_version") == 1
            and receipt.get("ok") is False
            and isinstance(checks, dict)
            and required <= set(checks)
            and all(isinstance(value, bool) for value in checks.values())
            and checks.get("base_present") is False
            and all(
                value is True
                for name, value in checks.items()
                if name != "base_present"
            )
        )

    @classmethod
    def _sole_missing_base(cls, receipt: dict[str, Any]) -> bool:
        return (
            cls._missing_base_candidate(receipt)
            and (receipt.get("features") or {}).get("exact_base_import") == 1
        )

    @classmethod
    def _resource_preflight_wait(cls, receipt: dict[str, Any], *, allow_import: bool,
                                 capacity_only: bool = True) -> bool:
        """Only a validated resource refusal may wait, never a semantic denial."""
        if capacity_only and not cls._cpu_capacity_wait((receipt.get("facts") or {}).get("resource_detail")):
            return False
        checks = receipt.get("checks")
        required = {"base_present", "branch_available", "worktree_available",
                    "resources", "codex", "restore_helper", "repo_identity"}
        if (receipt.get("protocol_version") != 1
                or receipt.get("ok") is not False or not isinstance(checks, dict)
                or not required <= checks.keys() or checks.get("resources") is not False
                or any(type(value) is not bool for value in checks.values())):
            return False
        if checks["base_present"] is False:
            # Do not transfer a base while the target lacks capacity. Once it
            # recovers, the normal exact-base import must still pass every gate.
            candidate = {**receipt, "checks": {**checks, "resources": True}}
            return allow_import and cls._sole_missing_base(candidate)
        return all(value is True for key, value in checks.items() if key != "resources")

    # Executor kinds of the live generation; the rules live in topology.ExecutorKind.
    def _remote_codex(self, lane: str) -> bool:
        return self.topology.kind(lane).remote_codex()

    def _remote_read_endpoint(self, lane: str) -> bool:
        return self.topology.kind(lane).remote_read_endpoint()

    def _read_agent_adapter(self, lane: str) -> ReadAgentEndpointAdapter:
        """The contract adapter for a read endpoint lane (`ADAPTER-CONTRACT.md`).

        Grok keeps its own subclass only for its pre-contract answer form."""
        agent = self.topology.kind(lane).read_agent()
        if agent is None:
            raise AiLinkError(f"lane {lane} is not served by one read-agent endpoint")
        if agent == "grok":
            return GrokAdapter(self._lane_host(lane))
        endpoints = sorted(self.topology.lane_endpoints(lane))
        if len(endpoints) != 1:
            raise AiLinkError(
                f"lane {lane} reaches {len(endpoints)} read-agent endpoints "
                f"({', '.join(endpoints) or 'none'}); one lane drives exactly one")
        return ReadAgentEndpointAdapter(agent, endpoints[0])

    def _agent_boundary(self, lane: str, agent: str | None = None) -> bool:
        return self.topology.kind(lane).agent_boundary(agent)

    def _codex_on_darwin(self, lane: str) -> bool:
        return self.topology.kind(lane).codex_on_darwin()

    def _pushed_result_in_share(self, state: TaskState, *, accepted: bool | None = None) -> bool:
        return self._eligible_for_pushed_result(state, accepted=accepted) and self.pushed_results.includes(state.task_id)

    def _eligible_for_pushed_result(self, state: TaskState, *, accepted: bool | None = None) -> bool:
        if accepted is None:
            accepted = state.prompt_accepted
        # A result already recorded for this attempt is reconciled by ssh alone: a second reading of the
        # entry would record it again under another identifier.
        return (state.attempt == 1 and accepted and self._codex_on_darwin(state.lane)
                and not any(result.get("attempt") == state.attempt for result in state.results.values())
                and self.effective_target_host(state) == CODEX_MAC
                and execution_generation(state) == 1)

    def submittable_lanes(self) -> dict[str, Lane]:
        """Lanes a submission may name: the built-in table and every lane the
        running generation adds (an inventory lane is `agent` on `host`).  A
        built-in name keeps its table record, so submission of it is unchanged."""
        return {**self.topology.lanes, **LANES}

    @staticmethod
    def _lane_agent(lane: str) -> str | None:
        target = lane_target(lane)
        return target[0] if target is not None else None

    @staticmethod
    def _lane_host(lane: str) -> str:
        target = lane_target(lane)
        if target is None:
            raise AiLinkError(f"lane {lane} names no agent on a host")
        return target[1]

    def _inventory_only(self, lane: str) -> bool:
        """A lane with no built-in endpoint: only an activated inventory serves it."""
        from .execution_routes import LEGACY_ENDPOINTS

        return lane not in LEGACY_ENDPOINTS

    @staticmethod
    def _cpu_capacity_wait(detail: Any) -> bool:
        return isinstance(detail, str) and (detail == PRO_PROVIDER_QUEUE_DETAIL or re.fullmatch(
            r"Pro CPU busy: load1=[0-9]+\.[0-9]{2}, threshold=16; waiting", detail
        ) is not None)

    @classmethod
    def _provider_capacity_wait(cls, detail: Any) -> bool:
        return cls._cpu_capacity_wait(detail)

    @staticmethod
    def _resource_failure_detail(receipt: dict[str, Any]) -> str:
        """Name what the macOS endpoint found short, never forwarding free text."""
        detail = (receipt.get("facts") or {}).get("resource_detail", "")
        known_checks = {"base_present", "branch_available", "worktree_available",
                        "resources", "codex", "restore_helper", "repo_identity"}
        failed = sorted(key for key, value in (receipt.get("checks") or {}).items()
                        if value is False and key in known_checks)
        text = "Codex target environment/resource check failed"
        if failed:
            text += ": " + ", ".join(failed)
        # Only the endpoint's own fixed phrasings (ai-link-codex-task), never
        # arbitrary text, can reach the event log and the client.
        if detail in KNOWN_RESOURCE_DETAILS or Engine._cpu_capacity_wait(detail):
            text += " (" + detail + ")"
        return text

    @staticmethod
    def _capacity_detail(receipt: dict[str, Any]) -> str:
        detail = (receipt.get("facts") or {}).get("resource_detail", "")
        if detail == PRO_PROVIDER_QUEUE_DETAIL:
            return detail
        if isinstance(detail, str) and re.fullmatch(
            r"Pro CPU busy: load1=[0-9]+\.[0-9]{2}, threshold=16; waiting", detail
        ):
            return detail
        return f"{CODEX_MAC_LABEL} resources insufficient; waiting for capacity"

    @staticmethod
    def _sole_missing_kz_base(receipt: dict[str, Any]) -> bool:
        checks = receipt.get("checks")
        if (
            receipt.get("protocol_version") != 1
            or receipt.get("ok") is not False
            or not isinstance(checks, list)
            or (receipt.get("features") or {}).get("exact_base_import") != 1
        ):
            return False
        values = {
            item.get("name"): item.get("ok")
            for item in checks
            if isinstance(item, dict)
        }
        return (
            values.get("base_sha_available") is False
            and all(
                value is True
                for name, value in values.items()
                if name != "base_sha_available"
            )
        )

    def _cleanup_base_spool(self, state: TaskState, executor: Executor) -> None:
        if not delegated_base_cleanup_allowed(state, self.registry):
            raise ConflictError(
                "exact-base cleanup is not bound to this delegated task state"
            )
        operands = expected_operands(state, self.registry, "base-spool-cleanup")
        command = CoordinatorClaudeAdapter().cleanup_base_spool(
            self._kz_capability(state, "base-spool-cleanup", operands), operands
        )
        outcome = executor.run(command)
        if outcome.exit_code != 0:
            raise UnavailableError("the exact-base source spool could not be cleaned")
        try:
            validate_cleanup_receipt(
                outcome.stdout,
                task_id=state.task_id,
                attempt=base_spool_attempt(state),
            )
        except AiLinkError as error:
            raise UnavailableError(
                "the exact-base source cleanup returned no valid receipt"
            ) from error

    def _best_effort_cleanup_base_spool(
        self, state: TaskState, executor: Executor
    ) -> None:
        """Retire a spool without replacing the authoritative prior outcome."""
        try:
            self._cleanup_base_spool(state, executor)
        except (AiLinkError, OSError):
            # A root-owned age/size reaper is the final bounded fallback.  The
            # target verdict or import mismatch remains the error the caller
            # must persist; cleanup transport failure must not rewrite it.
            return

    @staticmethod
    def _raise_base_boundary_failure(
        stage: str, exit_code: int, stderr: bytes = b""
    ) -> None:
        detail = (
            "; " + _transport_failure_detail(
                "exact-base", CommandOutcome(exit_code, b"", stderr)
            )
            if stderr else ""
        )
        if exit_code == 65:
            raise ConflictError(
                f"the exact-base {stage} semantically refused the signed transfer{detail}"
            )
        error = UnavailableError(
            f"the exact-base {stage} boundary is unavailable (exit {exit_code}){detail}"
        )
        # Preserve the endpoint's operational class so the durable retry
        # receipt distinguishes ordinary helper failure (70) from checkout
        # drift (75).  Both back off; neither becomes a semantic task verdict.
        error.boundary_exit_code = exit_code  # type: ignore[attr-defined]
        raise error

    def _defer_target_preflight(
        self,
        state: TaskState,
        *,
        detail: str,
        exit_code: int,
        capacity_wait: bool = False,
    ) -> ExecutionOutcome:
        """Persist a bounded retry window for an operational target outage."""
        with self.ledger.transaction(True) as txn:
            current = txn.task(state.task_id)
            if (
                current.status != state.status
                or current.packet_sha256 != state.packet_sha256
                or current.attempt != state.attempt
                or current.target_preflight is not None
                or current.last_seq != state.last_seq
                or current.target_preflight_failures
                != state.target_preflight_failures
                or current.target_preflight_retry_at
                != state.target_preflight_retry_at
            ):
                raise ConflictError("task phase changed while target preflight was in flight")
            failure_count = current.target_preflight_failures + 1
            error_count = current.target_preflight_errors + (not capacity_wait)
            if error_count > MAX_TARGET_PREFLIGHT_DEFERRALS and not capacity_wait:
                txn.append(
                    "task_failed",
                    state.task_id,
                    {
                        "reason": "operational target preflight retry budget exhausted",
                        "stage": "target_preflight",
                        "exit_code": exit_code,
                        "result_id": None,
                        "attempt": state.attempt,
                    },
                    (
                        f"target-preflight-operational-exhausted:"
                        f"{state.attempt + 1}:{state.last_seq}"
                    ),
                )
                self._record_child_completion_in_transaction(
                    txn, txn.task(state.task_id)
                )
                final = txn.task(state.task_id)
                return ExecutionOutcome(
                    state.task_id,
                    final.status,
                    None,
                    exit_code,
                    "operational target preflight retry budget exhausted",
                )
            # Brief transport loss should not strand an authorized task for
            # 5/10/20 minutes. The executor also shares an outage budget per host.
            delay = (
                min(900, 30 * (2 ** min(max(0, error_count - 1), 5)))
                if exit_code in {69, 124, 255}
                else min(3600, 300 * (2 ** min(max(0, error_count - 1), 4)))
            )
            if capacity_wait:
                delay = 30
            retry_at = self._clock() + dt.timedelta(seconds=delay)
            retry_at_text = retry_at.isoformat(timespec="seconds").replace("+00:00", "Z")
            txn.append(
                "target_preflight_deferred",
                state.task_id,
                {
                    "attempt": state.attempt + 1,
                    "packet_sha256": state.packet_sha256,
                    "failure_count": failure_count,
                    "retry_at": retry_at_text,
                    "detail": detail,
                    "exit_code": exit_code,
                    "capacity_wait": capacity_wait,
                },
                (
                    f"target-preflight-defer:{state.attempt + 1}:"
                    f"{state.last_seq}:{failure_count}"
                ),
            )
            final = txn.task(state.task_id)
        return ExecutionOutcome(
            state.task_id,
            final.status,
            None,
            exit_code,
            f"{detail}; retry after {retry_at_text}",
        )

    def _import_missing_base(
        self,
        state: TaskState,
        executor: Executor,
        target_receipt: dict[str, Any] | None = None,
        *,
        full_retry: bool = False,
    ) -> None:
        """Export, stream and retire the exact coordinator base for one remote preflight."""
        attempt = state.attempt + 1
        operands = expected_operands(state, self.registry, "export-base")
        have_sha = None
        if not full_retry and target_receipt is not None:
            features = target_receipt.get("features") or {}
            if features.get("incremental_base_import") == 1:
                facts = target_receipt.get("facts") or {}
                have_sha = facts.get("incremental_base_have_sha")
                if not isinstance(have_sha, str) or not SHA_RE.fullmatch(have_sha):
                    raise ConflictError(
                        "target advertised incremental import without a valid have SHA"
                    )
                operands.append(have_sha)
        exported = executor.run(
            CoordinatorClaudeAdapter().export_base(
                self._kz_capability(state, "export-base", operands), operands
            )
        )
        if exported.exit_code != 0:
            # The helper owns bounded stale/incomplete cleanup on its next exact
            # retry.  Keeping a completed spool here is also intentional: an
            # operationally lost import reply must reuse identical bytes.
            if exported.exit_code in {65, 70}:
                self._best_effort_cleanup_base_spool(state, executor)
            self._raise_base_boundary_failure(
                "source export", exported.exit_code, exported.stderr
            )
        try:
            source = BasePackReceipt.parse(
                exported.stdout,
                task_id=state.task_id,
                attempt=attempt,
                packet_sha256=state.packet_sha256,
                base_sha=state.packet["base_sha"],
                repo_identity=state.packet["repo_identity"],
            )
        except AiLinkError:
            self._best_effort_cleanup_base_spool(state, executor)
            raise

        adapter = self._codex_adapter(state)
        try:
            imported = executor.run(
                adapter.import_base(
                    self.remote_project(state),
                    state.task_id,
                    attempt,
                    state.packet_sha256,
                    state.packet["base_sha"],
                    state.packet["repo_identity"],
                    source.file_input(),
                    have_sha=source.have_sha,
                )
            )
        except AiLinkError:
            # A local spool identity/digest refusal is semantic.  Ask the root
            # boundary to remove only this ledger-derived path before recording
            # it, rather than leaving a large unconsumable artifact behind.
            self._best_effort_cleanup_base_spool(state, executor)
            raise
        if imported.exit_code != 0:
            if imported.exit_code == 76 and source.have_sha is not None and not full_retry:
                # macOS's previously advertised closure disappeared before
                # import. Retire this exact immutable source spool, then make
                # one ordinary full-v1 transfer; no other refusal falls back.
                self._cleanup_base_spool(state, executor)
                self._import_missing_base(
                    state, executor, target_receipt, full_retry=True
                )
                return
            if imported.exit_code == 65:
                self._best_effort_cleanup_base_spool(state, executor)
            self._raise_base_boundary_failure(
                "Linux target import" if named_linux_base_target(state) else f"{CODEX_MAC_LABEL} import",
                imported.exit_code, imported.stderr
            )
        try:
            validate_import_receipt(
                imported.stdout,
                source=source,
                project=self.remote_project(state),
                host=self.effective_target_host(state) if named_linux_base_target(state) else None,
            )
        except AiLinkError:
            self._best_effort_cleanup_base_spool(state, executor)
            raise
        self._best_effort_cleanup_base_spool(state, executor)

    def _import_missing_kz_base(self, state: TaskState, executor: Executor) -> None:
        """Stream one exact macOS base pack into the registered coordinator checkout."""
        with _REVERSE_BASE_PACK_LOCK:
            attempt = state.attempt + 1
            spool_dir = self._prepare_reverse_base_spool(state.task_id, attempt)
            output = FileOutput(
                spool_dir / f"attempt-{attempt}.pack", REVERSE_BASE_PACK_MAX_BYTES
            )
            try:
                source = CodexProAdapter().export_base(
                    Path(self.registry.host(state.repo, CODEX_MAC)["path"]).name,
                    state.task_id, attempt, state.packet_sha256,
                    state.packet["base_sha"], state.packet["repo_identity"], output,
                )
                exported = executor.run(source)
                if exported.exit_code != 0 or exported.stdout_file is None:
                    raise UnavailableError(f"the {CODEX_MAC_LABEL} exact-base export boundary is unavailable")
                pack = exported.stdout_file
                if pack.path != output.path:
                    raise ConflictError(f"{CODEX_MAC_LABEL} exact-base export escaped its bounded spool path")
                operands = [
                    str(self.registry.source_for_packet(state.packet)["path"]),
                    state.task_id, str(attempt), state.packet_sha256,
                    state.packet["base_sha"], state.packet["repo_identity"],
                    str(pack.bytes), pack.sha256,
                ]
                capability = self._kz_capability(
                    state, "import-base", operands, stream_sha256=pack.sha256
                )
                imported = executor.run(
                    CoordinatorClaudeAdapter().import_base(capability, operands, pack)
                )
                if imported.exit_code != 0:
                    raise UnavailableError(f"the {COORDINATOR_LABEL} exact-base import boundary is unavailable")
                try:
                    receipt = json.loads(imported.stdout.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as error:
                    raise ConflictError(
                        f"{COORDINATOR_LABEL} exact-base import returned malformed receipt"
                    ) from error
                expected = {
                    "state": "imported", "task_id": state.task_id, "attempt": attempt,
                    "packet_sha256": state.packet_sha256,
                    "base_sha": state.packet["base_sha"],
                    "repo_identity": state.packet["repo_identity"],
                    "pack_sha256": pack.sha256, "pack_bytes": pack.bytes,
                    "head_unchanged": True, "index_unchanged": True,
                    "worktree_unchanged": True, "closure_complete": True, "host": COORDINATOR,
                }
                if not isinstance(receipt, dict) or any(
                    receipt.get(key) != value for key, value in expected.items()
                ):
                    raise ConflictError(
                        f"{COORDINATOR_LABEL} exact-base import receipt differs from the transfer"
                    )
            finally:
                # FileInput bytes are a transient endpoint transfer, never a
                # durable task artifact.  Every semantic/transport failure and
                # terminal retry removes the exact ledger-derived path.
                output.path.unlink(missing_ok=True)
                try:
                    spool_dir.rmdir()
                except OSError:
                    pass

    def _prepare_reverse_base_spool(self, task_id: str, attempt: int) -> Path:
        root = self.store.root / "reverse-base-packs"
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.is_symlink() or not root.is_dir():
            raise ConflictError("reverse exact-base spool root is unsafe")
        os.chmod(root, 0o700)
        now = self._clock().timestamp()
        total = 0
        for directory in sorted(root.iterdir()):
            if directory.is_symlink() or not directory.is_dir() or not TASK_ID_RE.fullmatch(
                directory.name
            ):
                raise ConflictError("reverse exact-base spool contains an unsafe entry")
            for candidate in sorted(directory.iterdir()):
                if (
                    candidate.is_symlink()
                    or not candidate.is_file()
                    or not candidate.name.startswith("attempt-")
                    or not candidate.name.endswith(".pack")
                    or not candidate.name[8:-5].isdigit()
                ):
                    raise ConflictError("reverse exact-base task spool contains an unsafe entry")
                info = candidate.stat()
                if now - info.st_mtime > REVERSE_BASE_PACK_STALE_SECONDS:
                    candidate.unlink()
                else:
                    total += info.st_size
            try:
                directory.rmdir()
            except OSError:
                pass
        if total + REVERSE_BASE_PACK_MAX_BYTES > REVERSE_BASE_PACK_QUOTA_BYTES:
            raise UnavailableError("reverse exact-base spool quota is exhausted")
        spool_dir = root / task_id
        spool_dir.mkdir(mode=0o700, exist_ok=True)
        if spool_dir.is_symlink() or not spool_dir.is_dir():
            raise ConflictError("reverse exact-base task spool is unsafe")
        os.chmod(spool_dir, 0o700)
        retry_path = spool_dir / f"attempt-{attempt}.pack"
        if retry_path.exists() or retry_path.is_symlink():
            if retry_path.is_symlink() or not retry_path.is_file():
                raise ConflictError("reverse exact-base retry spool is unsafe")
            retry_path.unlink()
        return spool_dir

    def process_agent_admission(
        self, source_host: str, executor: Executor | None = None,
        *, admission: dict[str, Any] | None = None,
    ) -> ExecutionOutcome | None:
        """Obtain source-native evidence before a family task exists.

        The authority stores only intent while this runs.  Consequently a fake
        SHA, inaccessible checkout or endpoint refusal cannot leave a prepared
        task or inherited authorization in the immutable ledger.
        """
        executor = executor or PlanExecutor()
        if admission is None:
            admission = self.control.claim_agent_admission(source_host)
        if admission is None:
            return None
        task_id = str(admission["task_id"])
        nonce = str(admission["claim_nonce"])
        attempted = True
        try:
            packet = dict(admission["packet_draft"])
            source = self.registry.admission_source(packet)
            if source["host"] != source_host:
                raise AiLinkError("admission was claimed by a different physical source runner")
            packet_draft_sha = sha256(canonical_json(packet))
            scope_sha = hash_object(list(packet["scope"]))
            if source_host == COORDINATOR:
                operands = [
                    str(source["path"]),
                    str(packet["base_sha"]),
                    str(packet["mode"]),
                    scope_sha,
                    str(packet.get("branch") or "-"),
                    str(packet.get("worktree") or "-"),
                    str(packet["repo_identity"]),
                ]
                request = {
                    "schema_version": 1,
                    "verb": "preflight",
                    "task_id": task_id,
                    "attempt": 0,
                    "packet_sha256": packet_draft_sha,
                    "operands_sha256": hash_object(operands),
                    "payload_sha256": sha256(b""),
                    "session_id": None,
                }
                command = CoordinatorClaudeAdapter().preflight_submission(
                    encode_request(request), *operands
                )
            elif source_host == CODEX_MAC:
                project = Path(self.registry.host(packet["repo"], CODEX_MAC)["path"]).name
                command = CodexProAdapter().preflight_submission(
                    project,
                    task_id,
                    1,
                    packet_draft_sha,
                    str(packet["base_sha"]),
                    str(packet["mode"]),
                    scope_sha,
                    str(packet["repo_identity"]),
                )
            else:
                raise AiLinkError("unknown domestic source-attestation host")
            outcome = executor.run(command)
            attempted = outcome.process_started and not outcome.transport_wait
            if outcome.exit_code != 0:
                detail = admission_failure_detail(outcome.stderr,
                    "source endpoint refused the exact repository/base" if outcome.exit_code == 65
                    else "source endpoint attestation is unavailable")
                if outcome.exit_code == 65:
                    self.control.refuse_agent_admission(task_id, nonce, detail)
                    return ExecutionOutcome(task_id, "refused", None, outcome.exit_code, detail)
                raise UnavailableError(detail)
            try:
                receipt = json.loads(outcome.stdout.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as error:
                raise AiLinkError("source endpoint returned malformed attestation") from error
            if not isinstance(receipt, dict):
                raise AiLinkError("source endpoint returned no attestation object")
            checks = receipt.get("checks")
            if isinstance(checks, dict):
                check_list = [
                    {"name": str(name), "ok": bool(ok), "detail": ""}
                    for name, ok in sorted(checks.items())
                ]
            elif isinstance(checks, list):
                check_list = checks
            else:
                raise AiLinkError("source endpoint omitted its check set")
            facts = dict(receipt.get("facts") or {})
            # macOS names the checkout by the fixed endpoint project operand;
            # the control plane compares both the canonical path and identity.
            facts["repo"] = packet["repo"]
            facts.setdefault("base_sha", packet["base_sha"])
            facts.setdefault("mode", packet["mode"])
            facts.setdefault("base_sha_present", receipt.get("base_sha") == packet["base_sha"])
            facts.setdefault("canonical_remote", receipt.get("repo_identity"))
            facts.setdefault("registered_identity", packet["repo_identity"])
            facts.setdefault("repo_path", str(source["path"]))
            facts.setdefault("worktree_dirty", False)
            attestation = {
                "ok": receipt.get("ok") is True,
                "host": source_host,
                "checked_at": receipt.get("checked_at") or now_iso(),
                "checks": check_list,
                "facts": facts,
            }
            completed = self.control.complete_agent_admission(
                task_id, nonce, attestation
            )
            task = completed["task"]
            if task["status"] == "refused":
                return ExecutionOutcome(task_id, "refused", None, ForbiddenError.exit_code, completed["refusal"])
            return ExecutionOutcome(
                task_id, str(task["status"]), None, 0,
                "source endpoint attested and immutable family task admitted",
            )
        except (UnavailableError, OSError) as error:
            detail = admission_failure_detail(str(error))
            deferred = self.control.defer_agent_admission(
                task_id, nonce, detail, **({"attempted": False} if not attempted else {})
            )
            if deferred.get("state") == "refused":
                return ExecutionOutcome(task_id, "refused", None, getattr(error, "exit_code", UnavailableError.exit_code), detail)
            raise UnavailableError(detail) from error
        except (AiLinkError, KeyError, ValueError, TypeError) as error:
            detail = admission_failure_detail(str(error))
            self.control.refuse_agent_admission(task_id, nonce, detail)
            return ExecutionOutcome(task_id, "refused", None, getattr(error, "exit_code", 65), detail)

    def target_preflight(
        self, task_id: str, executor: Executor | None = None
    ) -> ExecutionOutcome:
        """Obtain target-native evidence before a human may approve the task.

        A transport outage records nothing and remains retryable. A semantic
        refusal or malformed target receipt is terminal and visible. The
        runner can resume interrupted transitions from the stored receipt.
        """
        executor = executor or PlanExecutor()
        state = self.task(task_id)
        if state.status not in {"prepared", "queued"}:
            raise UsageError(f"{task_id} is {state.status}, not awaiting target preflight")
        initial_status = state.status
        if not self._requires_target_preflight(state):
            return ExecutionOutcome(task_id, state.status, None, None, "source preflight is target-native")
        if state.lease_recovery is not None or state.session is not None:
            raise UsageError(
                f"{task_id} already has a provider attempt; reclaim it instead of "
                "recording another target preflight"
            )
        attempt = state.attempt + 1
        scope_sha = hash_object(list(state.packet["scope"]))
        receipt: dict[str, Any]
        target = self.effective_target_host(state)

        def unavailable(
            exit_code: int = UnavailableError.exit_code,
            detail: str = "target preflight boundary is unavailable",
        ) -> ExecutionOutcome:
            if transport_outage(exit_code, detail):
                return ExecutionOutcome(task_id, state.status, None, exit_code, detail)
            # A transport/path permission failure is operational state, not a
            # semantic verdict about the approved task.  Do not persist a
            # target receipt and do not expose an unbounded OS error or a
            # protected home path. The next lane tick retries the exact
            # capability-bound request.
            return self._defer_target_preflight(
                state,
                detail=detail,
                exit_code=exit_code,
            )

        try:
            if self._remote_codex(state.lane):
                adapter = self._codex_adapter(state)
                if "node_execution_profile" in state.packet:
                    # An old verifier cannot decode extended claims. Its health
                    # probe uses the original protocol, before any such mint.
                    health = executor.run(adapter.health())
                    if health.transport_wait:
                        return ExecutionOutcome(task_id, state.status, None, health.exit_code,
                                                _transport_failure_detail(target, health))
                    if health.exit_code:
                        return unavailable(health.exit_code, _transport_failure_detail(target, health))
                    try:
                        info = json.loads(health.stdout) if len(health.stdout) <= 128 * 1024 else None
                    except (ValueError, UnicodeDecodeError):
                        info = None
                    if error := claude_write_scope_error(state.packet, info):
                        raise AiLinkError(error)
                    if (state.packet.get("target_agent") == "claude"
                            and state.packet.get("model", CLAUDE_MODEL) != CLAUDE_MODEL
                            and not supports_claude_models(info)):
                        raise AiLinkError(CLAUDE_MODEL_UPGRADE)
                    if not supports_execution_profiles(info):
                        raise AiLinkError("узел не поддерживает профили исполнения")
                command = adapter.preflight_submission(
                    self.remote_project(state),
                    state.task_id,
                    attempt,
                    state.packet_sha256,
                    state.packet["base_sha"],
                    state.packet["mode"],
                    scope_sha,
                    state.packet["repo_identity"],
                    state.packet.get("execution_profile", "packet-review"),
                    model=state.packet.get("model"),
                )
                outcome = executor.run(command)
                if outcome.transport_wait or transport_outage(outcome.exit_code, outcome.stderr.decode("utf-8", "replace")):
                    return ExecutionOutcome(task_id, state.status, None, outcome.exit_code, _transport_failure_detail(target, outcome))
                if outcome.exit_code != 0:
                    self._raise_terminal_preflight_refusal(outcome.exit_code, outcome.stderr, state.packet)
                    return unavailable(outcome.exit_code, _transport_failure_detail(target, outcome))
                receipt = self._parse_target_receipt(outcome.stdout, f"{adapter.provider} {target}")
                # Validate the first signed endpoint receipt before using even
                # its failure shape as a reason to expose source objects.
                self._validate_target_receipt(state, receipt, attempt, scope_sha)
                if self._codex_on_darwin(state.lane) and self._resource_preflight_wait(
                    receipt, allow_import=delegated_base_transfer_allowed(state)
                ):
                    return self._defer_target_preflight(
                        state, detail=self._capacity_detail(receipt),
                        exit_code=75, capacity_wait=True,
                    )
                linux_target = named_linux_base_target(state) is not None
                import_supported = (receipt.get("features") or {}).get("exact_base_import") == 1
                if linux_target and self._missing_base_candidate(receipt) and not import_supported:
                    raise AiLinkError("base not present on node, update the node")
                if delegated_base_transfer_allowed(state, self.registry) and (not linux_target or import_supported):
                    if self._resource_preflight_wait(receipt, allow_import=True, capacity_only=False):
                        return unavailable(69, self._resource_failure_detail(receipt))
                    if self._missing_base_candidate(receipt) and not self._sole_missing_base(
                        receipt
                    ):
                        return unavailable(
                            75,
                            f"Codex {CODEX_MAC_LABEL} does not advertise exact-base import v1",
                        )
                    if self._sole_missing_base(receipt):
                        self._import_missing_base(state, executor, receipt)
                        outcome = executor.run(command)
                        if outcome.exit_code != 0:
                            self._raise_terminal_preflight_refusal(outcome.exit_code, outcome.stderr, state.packet)
                            return unavailable(outcome.exit_code, _transport_failure_detail(target, outcome))
                        receipt = self._parse_target_receipt(
                            outcome.stdout, f"{adapter.provider} {target} after exact-base import"
                        )
                        checks = receipt.get("checks")
                        if linux_target and receipt.get("ok") is True and (
                                not isinstance(checks, dict) or checks.get("base_present") is not True):
                            raise ConflictError("target preflight did not verify the imported base")
                    elif receipt.get("ok") is True:
                        # Covers a lost reply after the target made the base
                        # durable but before source spool cleanup returned.
                        # An ordinary already-present base observes `absent`.
                        self._best_effort_cleanup_base_spool(state, executor)
                elif linux_target and self._missing_base_candidate(receipt):
                    raise AiLinkError(
                        "base not present on node, source pack transfer is not authorized for this pair and repository"
                    )
            elif self._remote_read_endpoint(state.lane):
                adapter = self._read_agent_adapter(state.lane)
                command = adapter.preflight_submission(
                    state.task_id,
                    attempt,
                    state.packet_sha256,
                    state.packet["base_sha"],
                    state.packet["mode"],
                    scope_sha,
                    state.packet["repo_identity"],
                )
                outcome = executor.run(command)
                if outcome.exit_code != 0:
                    return unavailable(outcome.exit_code, _transport_failure_detail(target, outcome))
                receipt = self._parse_target_receipt(outcome.stdout, f"{adapter.display} {target}")
            elif self._agent_boundary(state.lane):
                # The runner cannot inspect the provider's home. Preflight
                # crosses the same root-owned capability boundary as start.
                adapter = CoordinatorClaudeAdapter()
                provider = "Grok" if self._agent_boundary(state.lane, "grok") else "Claude"
                label = f"{COORDINATOR_LABEL} {provider}"
                operands = expected_operands(state, self.registry, "preflight")
                command = adapter.preflight_submission(
                    self._kz_capability(state, "preflight", operands),
                    *operands,
                )
                outcome = executor.run(command)
                if outcome.exit_code != 0:
                    return unavailable(outcome.exit_code, _transport_failure_detail(target, outcome))
                receipt = self._parse_target_receipt(outcome.stdout, label)
                self._validate_target_receipt(state, receipt, attempt, scope_sha)
                if reverse_base_transfer_allowed(state) and self._sole_missing_kz_base(receipt):
                    self._import_missing_kz_base(state, executor)
                    outcome = executor.run(command)
                    if outcome.exit_code != 0:
                        self._raise_terminal_preflight_refusal(outcome.exit_code, outcome.stderr, state.packet)
                        return unavailable(outcome.exit_code, _transport_failure_detail(target, outcome))
                    receipt = self._parse_target_receipt(
                        outcome.stdout, f"{label} after exact-base import",
                    )
            else:
                receipt = self._unsupported_target_receipt(state, attempt, scope_sha)
            binding = self._validate_target_receipt(state, receipt, attempt, scope_sha)
            if self._codex_on_darwin(state.lane) and self._resource_preflight_wait(
                receipt, allow_import=False
            ):
                return self._defer_target_preflight(
                    state, detail=self._capacity_detail(receipt),
                    exit_code=75, capacity_wait=True,
                )
            if self._codex_on_darwin(state.lane) and self._resource_preflight_wait(
                receipt, allow_import=False, capacity_only=False
            ):
                return unavailable(69, self._resource_failure_detail(receipt))
        except UnavailableError as error:
            return unavailable(
                int(getattr(error, "boundary_exit_code", error.exit_code)),
                str(error),
            )
        except OSError:
            return unavailable()
        except AiLinkError as error:
            receipt = self._unsupported_target_receipt(state, attempt, scope_sha, str(error))
            binding = self._target_binding(receipt)

        payload = {
            "attempt": attempt,
            "packet_sha256": state.packet_sha256,
            "target_host": target,
            "provider": self.effective_target_agent(state),
            "ok": bool(receipt.get("ok")),
            "checked_at": str(receipt["checked_at"]),
            "receipt_sha256": hash_object(receipt),
            "receipt": receipt,
            "binding_facts": binding,
            "detail": "" if receipt.get("ok") else self._receipt_failure_detail(receipt),
        }
        with self.ledger.transaction(True) as txn:
            current = txn.task(task_id)
            if (current.status != initial_status or current.attempt + 1 != attempt
                    or current.retry_count != state.retry_count):
                raise ConflictError("task phase changed while target preflight was in flight")
            txn.append(
                "target_preflight_recorded", task_id, payload,
                f"target-preflight:{attempt}:{payload['receipt_sha256']}:{state.retry_count}",
            )
            current = txn.task(task_id)
            if not payload["ok"]:
                self._finish_refusal(txn, current, payload["receipt_sha256"])
            elif current.status == "queued":
                # Already approved legacy work only needed its missing receipt.
                return ExecutionOutcome(task_id, current.status, None, None, payload["detail"])
            elif transition := self._ready_transition(current):
                event, queue_payload, key = transition
                txn.append(event, task_id, queue_payload, key)
            elif not current.packet.get("handoff_expected_sha256") or (
                current.handoff is not None
                and current.handoff.get("blob_sha256")
                == current.packet.get("handoff_expected_sha256")
            ):
                txn.append(
                    "approval_requested",
                    task_id,
                    {
                        "packet_sha256": current.packet_sha256,
                        "requested_by": current.packet["source_agent"],
                        "channel": "cli",
                    },
                    f"target-preflight-approval:{attempt}:{state.retry_count}",
                )
            final = txn.task(task_id)
        return ExecutionOutcome(task_id, final.status, None, None, payload["detail"])

    # ------------------------------------------------------------------
    # scheduling
    # ------------------------------------------------------------------

    def release_scheduler_leases(self, lane: str) -> list[str]:
        """Yield our lane after its polling worker drained; never stop providers.

        Reuse lease recovery so the successor adopts the accepted attempt,
        rather than waiting for the old scheduler's timeout or launching again.
        """
        released = []
        with self.ledger.transaction(True) as txn:
            for state in list(txn.states.values()):
                lease = state.lease
                if (state.lane != lane or not lease
                        or lease["lease_owner"] != self.executor_id
                        or state.status not in ("claimed", "running", "waiting", "needs_finalize")):
                    continue
                try:
                    txn.append("lease_expired", state.task_id, {
                        "lease_id": lease["lease_id"], "observed_at": now_iso(),
                        "reason": "scheduler gracefully released its drained lane",
                        "attempt": state.attempt,
                    }, f"leaseexpire:{state.claims}")
                except AiLinkError:
                    # Rejected transitions are checked before writing; one
                    # task must not strand the other drained provider leases.
                    logger.exception("could not release scheduler lease for task %s", state.task_id)
                    continue
                released.append(state.task_id)
        return released

    def reap(self) -> list[str]:
        """Requeue abandoned executions and cancel idle unanswered questions."""
        # A terminal child and its parent suffix are normally written while the
        # same ledger lock is held.  Replaying the ledger here also repairs the
        # only remaining failure window: death after the terminal fsync and
        # before the reverse link fsync.
        self.repair_child_completions()
        recovered: list[str] = []
        expiring: list[TaskState] = []
        now = self._clock()
        with self.ledger.transaction(True) as txn:
            ttl = self.question_ttl
            if isinstance(self.control, BrokerBackend) and any(
                state.question_expiry_request(now, 0) is not None for state in txn.states.values()
            ):
                try:
                    ttl = self.control.question_expiry_ttl()
                except AiLinkError:
                    logger.exception("could not read the authority's question expiry policy")
            for state in list(txn.states.values()):
                expiry = state.question_expiry_request(now, ttl) if ttl is not None else None
                if expiry is not None:
                    try:
                        txn.append("task_cancel_requested", state.task_id, expiry,
                                   f"question-expiry:{state.attempt}")
                    except AiLinkError:
                        # The broker may have received an answer after the scan.
                        logger.exception("could not expire question for task %s", state.task_id)
                        continue
                    recovered.append(state.task_id)
                    cancelling = txn.task(state.task_id)
                    if cancelling.status == "cancelling":
                        expiring.append(cancelling)
                    continue
                # A waiting task gives up an expired scheduler lease but keeps
                # its question and attempt (e41f9f8): the answer then goes to a
                # live successor instead of a dead runner's lease.
                lease = state.lease
                if not lease or state.status not in ("claimed", "running", "waiting", "needs_finalize"):
                    continue
                if dt.datetime.fromisoformat(
                    lease["expires_at"].replace("Z", "+00:00")
                ) > now:
                    continue
                # A scheduler lease is not a provider attempt.  Losing the
                # former must never spend another of the latter or launch a
                # second detached job.  The replacement scheduler adopts this
                # exact attempt under a fresh lease/fence below.
                try:
                    txn.append(
                        "lease_expired",
                        state.task_id,
                        {
                            "lease_id": lease["lease_id"],
                            "observed_at": now_iso(),
                            "reason": "executor stopped renewing the lease",
                            "attempt": state.attempt,
                        },
                        f"leaseexpire:{state.claims}",
                    )
                except AiLinkError:
                    # A rejected task-local transition leaves the ledger
                    # unchanged and must not block recovery of its peers.
                    logger.exception("could not recover expired lease for task %s", state.task_id)
                    continue
                recovered.append(state.task_id)
        for state in expiring:
            try:
                self._reconcile_cancel_without_provider(state)
            except AiLinkError:
                logger.exception("could not reconcile question expiry for task %s", state.task_id)
        return recovered

    def claim(
        self,
        lane: str,
        *,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        task_id: str | None = None,
        include_dot: bool = True,
    ) -> TaskState | None:
        """Claim at most one queued task for a lane. Returns None when nothing runs."""
        owner = self.executor_id
        with self.ledger.transaction(True) as txn:
            candidates = queue_order(txn.states.values(), lane)
            if task_id is not None:
                candidates = [state for state in candidates if state.task_id == task_id]
            if not include_dot:
                candidates = [state for state in candidates if state.mode != "dot"]
            if not candidates:
                return None
            state = None
            for candidate in candidates:
                if candidate.mode != "dot" and remote_quota_full(txn.states, candidate, self.registry.agents):
                    continue
                conflicts = self._overlapping_implementations(
                    txn.states.values(), candidate, self.registry.agents
                )
                if conflicts:
                    # Old readers only accept same-root/name scope-block events.
                    # Cross-family waits are reported by detached status reads.
                    root = (candidate.packet.get("delegation_authority") or {}).get("root_task_id")
                    legacy = [
                        item for item in conflicts
                        if item.status != "cancelling" and root is not None and item.repo == candidate.repo
                        and (item.packet.get("delegation_authority") or {}).get("root_task_id") == root
                    ]
                    if not legacy:
                        continue
                    conflict_ids = sorted(item.task_id for item in legacy)
                    txn.append(
                        "task_scope_blocked",
                        candidate.task_id,
                        {
                            "repo": candidate.repo,
                            "scope": list(candidate.packet["scope"]),
                            "conflicting_task_ids": conflict_ids,
                        },
                        "scope-blocked:"
                        + hash_object(
                            {
                                "attempt": candidate.attempt + 1,
                                "conflicts": conflict_ids,
                            }
                        )[:32],
                    )
                    if task_id is not None:
                        return None
                    continue
                state = txn.task(candidate.task_id)
                break
            if state is None:
                return None
            cooling = self._cooldown(txn, lane) if state.mode != "dot" else None
            if cooling is not None:
                # The provider host is in backoff. The task keeps its place in
                # the queue; nothing is failed and nothing is disturbed.
                return None
            # Advisory only: it decides whether to bother asking, and it is the
            # authority's answer that binds. The same check runs again inside
            # the append, against state read under the write lock.
            if not self._placeable(txn, state, lane):
                # The lane, or the node this task is already bound to, is not
                # admitting work: draining, disabled, observed down, revoked or
                # replaced. The task keeps its place in the queue, its approval
                # and its attempt budget; nothing is failed and nothing moves to
                # another machine on its own.
                return None
            gate = self._gate(txn, lane)
            decision = gate.check()
            if not decision.ok:
                return None

            drift = self._drift(state)
            if drift is not None:
                txn.append(
                    "task_failed",
                    state.task_id,
                    {
                        "reason": drift,
                        "stage": "claim-preflight",
                        "exit_code": None,
                        "result_id": None,
                        "attempt": state.attempt,
                    },
                    f"driftfail:{state.claims + 1}",
                )
                self._record_child_completion_in_transaction(
                    txn, txn.task(state.task_id)
                )
                return txn.task(state.task_id)

            recovery = state.lease_recovery
            attempt = state.attempt if recovery is not None else state.attempt + 1
            expires = self._clock() + dt.timedelta(seconds=lease_seconds)
            claim_generation = state.claims + 1
            lease_id = hash_object(
                {
                    "task": state.task_id,
                    "attempt": attempt,
                    "claim_generation": claim_generation,
                    "owner": owner,
                }
            )
            event = "task_reclaimed" if recovery is not None else "task_claimed"
            payload = {
                "lease_id": lease_id,
                "lease_owner": owner,
                "expires_at": expires.isoformat(timespec="seconds").replace("+00:00", "Z"),
                "attempt": attempt,
                "lane": lane,
                "gate": decision.to_payload(),
            }
            if recovery is not None:
                payload["previous_lease_id"] = recovery["lease_id"]
            # Deliberately no `route`: the authority derives it. Sending one is
            # refused rather than merged — see `fleet_marshal/placement.py`.
            try:
                appended = txn.append(
                    event,
                    state.task_id,
                    payload,
                    f"{'reclaim' if recovery is not None else 'claim'}:{claim_generation}",
                )
            except ConflictError as error:
                detail = str(error)
                if ("lane capacity" in detail or "placement refused" in detail
                        or "write scope overlaps" in detail):
                    # Lost the race against a drain, a relocation or another
                    # scheduler taking the last slot on the only eligible node.
                    # The task stays exactly where it was.
                    return None
                raise
            if appended is None:
                # A duplicate acknowledgement is not ownership: another
                # scheduler may have won the exact same claim.
                return None
            return txn.task(state.task_id)

    def resumable(
        self,
        lane: str,
        *,
        states: dict[str, TaskState] | None = None,
    ) -> list[TaskState]:
        """Claimed or running tasks this executor still owns.

        A `waiting` task is deliberately excluded: it is blocked on the owner,
        not on capacity. It becomes resumable again the moment it is answered.
        """
        owner = self.executor_id
        states = self.snapshot() if states is None else states
        return [
            state
            for state in states.values()
            if state.status in ("claimed", "running", "needs_finalize")
            and state.lane == lane
            and state.lease is not None
            and state.lease["lease_owner"] == owner
        ]

    def terminal_transfer_pending(
        self,
        lane: str,
        *,
        states: dict[str, TaskState] | None = None,
    ) -> list[TaskState]:
        """Terminal endpoint bytes awaiting transfer-only reconciliation.

        These tasks intentionally have neither a lease nor a provider slot;
        scheduler recovery is permitted to request only the frozen manifest and
        chunks, never to claim, preflight or launch a provider again.
        """
        states = self.snapshot() if states is None else states
        return [
            state for state in states.values()
            if state.status == "REMOTE_TERMINAL_TRANSFER_PENDING" and state.lane == lane
        ]

    def terminal_transfer_diagnostics(
        self,
        lane: str | None = None,
        *,
        alert_age_seconds: int = TERMINAL_TRANSFER_ALERT_AGE_SECONDS,
        alert_count: int = TERMINAL_TRANSFER_ALERT_COUNT,
        states: dict[str, TaskState] | None = None,
    ) -> dict[str, Any]:
        """Machine-readable admission gate for parked terminal transfers.

        Parking is deliberately represented by one durable event, not one
        event per retry.  Consequently ``updated_at`` remains the timestamp of
        the first park while the task stays in this state, including for
        ledgers written by the first generation that knew the event.  This
        keeps old-ledger replay byte-compatible and gives operators a stable
        age without adding an unbounded retry journal.
        """
        if alert_age_seconds < 0 or alert_count < 1:
            raise UsageError("terminal transfer alert thresholds are invalid")
        now = self._clock()
        states = self.snapshot() if states is None else states
        pending = sorted(
            (
                state
                for state in states.values()
                if state.status == "REMOTE_TERMINAL_TRANSFER_PENDING"
                and (lane is None or state.lane == lane)
            ),
            key=lambda state: (state.updated_at, state.task_id),
        )
        tasks = []
        for state in pending:
            parked_at = parse_iso(state.updated_at, "task.updated_at")
            age_seconds = max(0, int((now - parked_at).total_seconds()))
            tasks.append(
                {
                    "task_id": state.task_id,
                    "lane": state.lane,
                    "attempt": state.attempt,
                    "parked_at": state.updated_at,
                    "age_seconds": age_seconds,
                    "provider_start_allowed": False,
                    "recovery": "transfer-only",
                }
            )
        oldest_age = max((item["age_seconds"] for item in tasks), default=0)
        alerts = []
        if len(tasks) >= alert_count:
            alerts.append("pending-count")
        if tasks and oldest_age >= alert_age_seconds:
            alerts.append("pending-age")
        return {
            "schema_version": 1,
            "checked_at": now.astimezone(dt.timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "lane": lane,
            "pending_count": len(tasks),
            "oldest_age_seconds": oldest_age,
            "admission_safe": not tasks,
            "thresholds": {
                "count": alert_count,
                "age_seconds": alert_age_seconds,
            },
            "alert": bool(alerts),
            "alert_reasons": alerts,
            "tasks": tasks,
        }

    def reconcile_terminal_transfer(
        self, task_id: str, executor: Executor | None = None, *, retry_attempts: int = 0
    ) -> ExecutionOutcome:
        executor = executor or PlanExecutor()
        with self.store.run_lock(task_id):
            state = self.task(task_id)
            if state.status != "REMOTE_TERMINAL_TRANSFER_PENDING":
                raise UsageError(f"{task_id} has no parked terminal transfer")
            age = (self._clock() - parse_iso(state.updated_at, "task.updated_at")).total_seconds()
            if age >= 7200 or retry_attempts >= 20:
                host = self.effective_target_host(state)
                location = f"~/.local/share/ai-link-codex/tasks/{task_id}/attempt-{state.attempt}"
                reason = (
                    f"Terminal transfer retry budget exhausted on {host}; "
                    f"remote result retained at {location}. No provider restart or cleanup "
                    "was performed; retrieve the result before any manual cleanup. "
                    + str((state.terminal_transfer or {}).get("detail", ""))
                )
                result_id = max(state.result_seq, key=state.result_seq.get, default=None)
                self._fail(task_id, reason, stage="terminal-transfer", exit_code=69, result_id=result_id)
                return ExecutionOutcome(task_id, "failed", result_id, 69, reason)
            try:
                memory = self._recorded_memory(state)
                # Transfer has no provider lease, but result publication still
                # needs an exact, cancellation-fenced execution context.
                with self._execution_tokens_lock:
                    self._execution_tokens[task_id] = ("terminal-transfer", str(state.attempt))
                try:
                    return self._drive(state, self.plan_for(state, memory), executor, memory)
                finally:
                    with self._execution_tokens_lock:
                        self._execution_tokens.pop(task_id, None)
            except ConflictError:
                # Ledger CAS is control-plane truth, never endpoint transfer
                # evidence.  Preserve its exact type for the caller.
                raise
            except Exception:  # transfer errors stay parked and retryable
                return self._park_terminal_transfer(
                    state,
                    b"",
                    70,
                    "terminal transfer reconciliation failed before identity verification",
                )

    # ------------------------------------------------------------------
    # execution
    # ------------------------------------------------------------------

    def remote_project(self, state: TaskState) -> str:
        """The directory name the remote endpoint knows this repository by.

        The registry maps the canonical repository name to the checkout path.
        The endpoint takes that path's directory name as its project operand.
        """
        self.registry.ensure_packet_repository(state.packet)
        location = self.registry.host(state.repo, self.effective_target_host(state))
        return Path(location["path"]).name

    def _lane_record(self, lane: str):
        """The lane definition, from the legacy table or the current generation.

        The legacy table wins where both know the lane, so a projected
        generation can add lanes without ever redefining one that accepted
        tasks under the old one.
        """
        record = LANES.get(lane) or self.topology.lanes.get(lane)
        if record is None:
            raise AiLinkError(
                f"lane {lane} is in the ledger but in no known generation; a node "
                "was removed while its tasks were still active"
            )
        return record

    def effective_target_host(self, state: TaskState) -> str:
        """Host of the active lane, including a pre-approved fallback."""
        return self._lane_record(state.lane).host

    def effective_target_agent(self, state: TaskState) -> str:
        """Provider of the active lane, including a pre-approved fallback."""
        return self._lane_record(state.lane).target_agent

    def target_repo_path(self, state: TaskState) -> Path:
        """Return only a target-native checkout path for local coordinator execution.

        A source preflight may have been produced on the owner workstation.  Its ``repo_path`` is
        valid evidence about the source tree, but it is not an execution path
        on coordinator.  The target receipt is the sole authority for the target path;
        falling back to the source path for a remote task would cross the
        source/target boundary and can make a healthy session look dead simply
        because the runner polls the wrong checkout.
        """
        if self._requires_target_preflight(state):
            target = state.target_preflight or {}
            receipt = target.get("receipt") or {}
            facts = receipt.get("facts") or {}
            value = facts.get("repo_path")
            if not isinstance(value, str) or not value.startswith("/"):
                raise ConflictError("target preflight did not bind an absolute repository path")
            expected = Path(self.registry.host(state.repo, self.effective_target_host(state))["path"])
            if self._remote_codex(state.lane) and self.effective_target_agent(state) == "claude":
                expected = Path("/var/lib/ai-link-claude/projects") / expected.name
            if Path(value) != expected:
                raise ConflictError("target preflight repository path differs from the registry")
            return Path(value)
        return Path(state.packet["binding_facts"]["repo_path"])

    def execution_workdir(self, state: TaskState) -> Path:
        """The target-native work directory, never the source-side packet path."""
        if state.mode != "implement":
            if self.effective_target_host(state) == COORDINATOR:
                return coordinator_workdir(
                    state.task_id, mode=state.mode, provider=self.effective_target_agent(state)
                )
            return self.target_repo_path(state)
        if self.effective_target_host(state) == COORDINATOR and self._requires_target_preflight(state):
            # The local boundary creates the isolated Claude worktree. Only
            # the task UUID contributes to its path under the provider home.
            return coordinator_workdir(state.task_id, mode="implement", provider="claude")
        return Path(state.packet["worktree"])

    def worktree_plan(
        self, state: TaskState, allow_existing: bool | None = None
    ) -> ProvisionPlan | None:
        """The isolated branch/worktree an implement task creates."""
        if (state.mode == "implement" and self._agent_boundary(state.lane, "claude")
                and self._requires_target_preflight(state)):
            # The runner UID deliberately cannot traverse the Claude account's home.
            # Do not canonicalise or stat the target checkout/worktree here:
            # the successful target receipt bound the exact registry checkout,
            # while the root-owned capability helper independently pins and
            # revalidates both paths immediately before `git worktree add`.
            #
            # Keep the lexical values non-negotiable.  Returning a plain plan
            # is safe only for this fixed coordinator boundary; every other caller still
            # goes through plan_worktree's local filesystem checks below.
            branch = state.packet["branch"]
            expected_branch = task_branch(state.task_id)
            if branch != expected_branch:
                raise ConflictError(f"{COORDINATOR_LABEL} task branch differs from the task identity")
            worktree = self.execution_workdir(state)
            expected_worktree = coordinator_workdir(
                state.task_id, mode="implement", provider="claude"
            )
            if worktree != expected_worktree:
                raise ConflictError(f"{COORDINATOR_LABEL} task worktree differs from the task identity")
            return ProvisionPlan(
                self.target_repo_path(state), branch, worktree, state.packet["base_sha"]
            )
        return plan_worktree(
            mode=state.mode,
            repo_path=self.target_repo_path(state),
            branch=state.packet["branch"],
            worktree=self.execution_workdir(state),
            base_sha=state.packet["base_sha"],
            allow_existing=state.attempt >= 1 if allow_existing is None else allow_existing,
        )

    def plan_for(self, state: TaskState, memory: MemoryResult) -> Plan:
        lane = state.lane
        if state.mode == "dot":
            return Plan("dot", lane, notes=["Dot uses the signed macOS message transport."])
        if (
            self._agent_boundary(lane, "claude")
            and state.mode in {"ask", "review"}
            and isinstance(state.packet.get("delegation_authority"), dict)
        ):
            adapter = CoordinatorClaudeAdapter()
            envelope = build_envelope(
                state.packet, memory, state.packet_sha256,
                kz_result_generation(state),
            )
            return adapter.describe_managed_plan(
                workdir=self.execution_workdir(state),
                task_id=state.task_id,
                prompt=envelope,
            )

        elif self._agent_boundary(lane, "claude"):
            adapter = CoordinatorClaudeAdapter()
            envelope = build_envelope(
                state.packet, memory, state.packet_sha256, len(state.results) + 1
            )
            return adapter.describe_plan(
                workdir=self.execution_workdir(state),
                task_id=state.task_id,
                prompt=envelope,
                memory_dir=memory.snapshot_dir,
            )
        if self._remote_codex(lane):
            adapter = self._codex_adapter(state)
            return adapter.describe_plan(
                mode=state.mode,
                packet=(
                    build_envelope(
                        state.packet,
                        memory,
                        state.packet_sha256,
                        execution_generation(state),
                    )
                    if state.mode == "implement"
                    else (
                        investigation_prompt(state)
                        if state.packet.get("execution_profile") in READ_PROFILES
                        else build_review_packet(state.packet, state.packet_sha256)
                    )
                ),
                project=self.remote_project(state),
                task_id=state.task_id,
                base_sha=state.packet["base_sha"],
                attempt=state.attempt,
                execution_profile=state.packet.get(
                    "execution_profile", "packet-review"
                ),
                model=state.packet.get("model"),
                test_policy=state.packet.get("test_policy"),
            )
        if self._remote_read_endpoint(lane):
            envelope = build_envelope(
                state.packet, memory, state.packet_sha256, len(state.results) + 1
            )
            return self._read_agent_adapter(lane).describe_plan(
                envelope.decode("utf-8"), task_id=state.task_id, attempt=state.attempt,
            )
        if self._lane_agent(lane) == "grok":
            adapter = GrokAdapter(self._lane_host(lane))
            generation = (
                kz_result_generation(state)
                if self._agent_boundary(lane, "grok")
                else len(state.results) + 1
            )
            envelope = build_envelope(
                state.packet, memory, state.packet_sha256, generation
            )
            if self._agent_boundary(lane, "grok"):
                return adapter.describe_kz_plan(
                    task_id=state.task_id, workdir=self.execution_workdir(state)
                )
            adapter.negotiate(os.environ.get("AI_LINK_GROK_VERSION", "1.0.0"))
            return adapter.describe_plan(envelope.decode("utf-8"))
        adapter = HeavyWorkerAdapter(lane, route=self.execution_route(state))
        return adapter.describe_plan(state.packet["prompt"])

    def _kz_capability(
        self, state: TaskState, verb: str, operands: list[str], payload: bytes = b"",
        *, stream_sha256: str | None = None,
    ) -> str:
        return encode_request(
            capability_request(
                state=state,
                registry=self.registry,
                verb=verb,
                operands=operands,
                payload=payload,
                stream_sha256=stream_sha256,
            )
        )

    @staticmethod
    def _managed_kz_running_receipt(
        data: bytes, state: TaskState, session_id: str, result_generation: int
    ) -> bool:
        """Validate the process-bound receipt returned before ledger start.

        ``False`` is reserved for FakeExecutor's historical immediate-result
        fixture. A live boundary must return this exact receipt on its first
        call, even when the provider finishes immediately.
        """
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return False
        if not isinstance(value, dict) or value.get("state") != "running":
            return False
        exact = {
            "attempt": state.attempt,
            "result_generation": result_generation,
            "session_id": session_id,
            "state": "running",
            "task_id": state.task_id,
        }
        if set(value) != {*exact, "receipt_id"}:
            raise AiLinkError(f"managed {COORDINATOR_LABEL} start returned a malformed running receipt")
        if any(value.get(key) != expected for key, expected in exact.items()):
            raise AiLinkError(f"managed {COORDINATOR_LABEL} start receipt differs from the exact task")
        if value.get("receipt_id") != hash_object(exact):
            raise AiLinkError(f"managed {COORDINATOR_LABEL} start receipt hash is invalid")
        return True

    def _record_managed_generation_answers(
        self,
        state: TaskState,
        session_id: str,
        generation: int,
        answers: list[dict[str, str]],
    ) -> None:
        """Commit the exact answer delivery after its provider bind is durable."""
        pending_ids = {
            item.question_id
            for item in state.questions.values()
            if item.answer is not None and not item.delivered_seq
        }
        question_ids = [
            item["question_id"] for item in answers
            if item["question_id"] in pending_ids
        ]
        if not question_ids:
            return
        delivery_id, _body = build_answer_delivery(
            state.task_id, generation, answers
        )
        self._append(
            state.task_id,
            "answers_delivered",
            {
                "session_id": session_id,
                "delivery_id": delivery_id,
                "question_ids": question_ids,
                "result_generation": generation,
            },
            f"answers:{delivery_id[:32]}",
        )

    def execute(self, task_id: str, executor: Executor | None = None) -> ExecutionOutcome:
        """Run one claimed attempt end to end, persisting the result before completing."""
        executor = executor or PlanExecutor()
        with self.store.run_lock(task_id):
            state = self.task(task_id)
            if state.status not in ("claimed", "running", "waiting", "needs_finalize"):
                raise UsageError(
                    f"{task_id} is {state.status}; only a claimed or running task executes"
                )
            lease = state.lease
            if lease is None:
                raise ConflictError(f"{task_id} has no active lease")
            owner = self.executor_id
            if lease["lease_owner"] != owner:
                raise ConflictError(
                    f"{task_id} is fenced to executor {lease['lease_owner']}, not {owner}"
                )
            # The tuple value fences the lease. Its object identity distinguishes
            # separate execute() calls even when polling the very same lease.
            token = (str(lease["lease_id"]), str(lease["lease_owner"]))
            with self._execution_tokens_lock:
                existing = self._execution_tokens.get(task_id)
                if existing is not None and existing != token:
                    raise ConflictError(f"{task_id} already has a different execution token")
                self._execution_tokens[task_id] = token
                self._heartbeat_failures.pop(task_id, None)
            try:
                # Revalidate immediately before execution, not only at claim time.
                drift = self._drift(state)
                if drift is not None:
                    self._fail(task_id, drift, stage="pre-execution-preflight")
                    return ExecutionOutcome(task_id, "failed", None, None, drift)

                try:
                    current = self.task(task_id)
                    memory = (
                        self._memory_for(current, executor)
                        if current.memory is None
                        else self._recorded_memory(current)
                    )
                    plan = self.plan_for(state, memory)
                    if current.memory is None:
                        self._record_memory(current, memory)
                    self._start_execution(state, plan, executor)
                except AiLinkError as error:
                    if isinstance(error, ControlTransportError) or (
                        isinstance(error, ConflictError) and "stale control snapshot" in str(error)
                    ):
                        raise  # Retry a broker outage or lost CAS on the same attempt.
                    # Setup can fail while the task is still only `claimed`.
                    # Persist the exact failure before the terminal event; the
                    # run-result schema explicitly admits this source state.
                    self._persist_failure(
                        self.task(task_id), now_iso(), bytearray(), bytearray(),
                        70, f"{error}", executor,
                    )
                    raise

                with self._heartbeat(state):
                    try:
                        outcome = self._drive(state, plan, executor, memory)
                    except ResultQuarantinedError as error:
                        # Publication failed, not a model clarification. Preserve
                        # the attempt for diagnosis and rechecking after repair.
                        identifier = question_id(str(error), f"{task_id}:quarantine:{state.attempt}")
                        with self.ledger.transaction(True) as txn:
                            current = txn.task(task_id)
                            self._validate_execution_state(current)
                            if identifier not in current.questions:
                                txn.append(
                                    "question_raised",
                                    task_id,
                                    {
                                        "question_id": identifier,
                                        "text": (
                                            "AI-Link заблокировал выдачу результата: проверка "
                                            "обнаружила возможный секрет или неподдерживаемый "
                                            "бинарный файл. Это техническая блокировка, а не "
                                            "вопрос исполнителя. Само ожидание её не устранит. "
                                            "Передай ID задачи обслуживающему агенту: нужно "
                                            "проверить причину и повторить выдачу после исправления. "
                                            "Не запускай задачу заново и не отключай защиту. "
                                            f"Диагностика: {error}."
                                        ),
                                        # The event schema records the target
                                        # agent. `kind` and the sanitized text
                                        # identify this as a boundary refusal.
                                        "asked_by": "worker",
                                        "kind": "clarification",
                                    },
                                    f"quarantine:{state.attempt}:{identifier}",
                                )
                        return ExecutionOutcome(task_id, "waiting", None, None, str(error))
                    except AiLinkError as error:
                        if isinstance(error, ControlTransportError) or (
                            isinstance(error, ConflictError) and "stale control snapshot" in str(error)
                        ):
                            raise  # Preserve the attempt for the next scheduler tick.
                        # Every execution failure gets a durable result before
                        # the terminal event.  Previously verifier failures
                        # called only task_failed, so `ai-link get` truthfully
                        # returned nothing even when the remote endpoint held
                        # useful diagnostics.
                        self._persist_failure(
                            self.task(task_id), now_iso(), bytearray(), bytearray(),
                            70, f"{error}", executor,
                        )
                        raise
                return outcome
            finally:
                with self._execution_tokens_lock:
                    if self._execution_tokens.get(task_id) is token:
                        self._execution_tokens.pop(task_id, None)
                        self._heartbeat_failures.pop(task_id, None)

    def _lease_key(self, claims: int, expires: dt.datetime) -> str:
        """A renewal key that is unique across separate polls.

        Key by claim and target expiry so duplicate renewals to the same
        instant are idempotent and later expiries still extend the lease.
        """
        return f"renew:{claims}:{int(expires.timestamp())}"

    def _lease_needs_renewal(self, state: TaskState) -> bool:
        remaining = parse_iso(str(state.lease["expires_at"]), "lease.expires_at") - self._clock()
        return remaining <= dt.timedelta(seconds=self.lease_seconds / 2)

    def renew_lease(self, task_id: str, *, expected_lease_id: str | None = None) -> str | None:
        """Push the lease out. Used by every poll of a still-running provider."""
        with self.ledger.transaction(True) as txn:
            current = txn.task(task_id)
            if current.lease is None or current.is_terminal:
                return None
            if expected_lease_id is not None and (
                current.status != "running" or current.lease["lease_id"] != expected_lease_id
                or parse_iso(current.lease["expires_at"], "lease.expires_at") <= self._clock()
            ):
                return None
            if current.lease["lease_owner"] != self.executor_id:
                raise ConflictError(
                    f"{task_id} is fenced to executor "
                    f"{current.lease['lease_owner']}, not {self.executor_id}"
                )
            if not self._lease_needs_renewal(current):
                return str(current.lease["expires_at"])
            expires = self._clock() + dt.timedelta(seconds=self.lease_seconds)
            candidate = expires.isoformat(timespec="seconds").replace("+00:00", "Z")
            stamp = max(str(current.lease["expires_at"]), candidate)
            try:
                txn.append(
                    "lease_renewed",
                    task_id,
                    {"lease_id": current.lease["lease_id"], "expires_at": stamp},
                    self._lease_key(current.claims, expires),
                )
            except AiLinkError:
                # The run finished or was cancelled between the check and the
                # append. The ledger is the authority; a missed renewal is not
                # an error.
                return None
            return stamp

    def _pending(self, state: TaskState, detail: str) -> ExecutionOutcome:
        """The provider accepted the work and has not finished it.

        This is the ordinary case for anything that runs longer than a
        connection lives, and it is not a failure, not a completion, and not a
        reason to start anything a second time. The lease is pushed out and the
        task stays exactly where it is, to be polled again.
        """
        self.renew_lease(state.task_id)
        return ExecutionOutcome(state.task_id, "running", None, None, detail)

    @contextmanager
    def _heartbeat(self, state: TaskState) -> Iterator[None]:
        """Renew the lease while a long run is in progress.

        Without this, a Claude session that legitimately runs longer than the
        lease would be reaped and re-queued underneath itself. A slow broker reply can outlive the bounded join,
        so only the execution that started this thread may consume its failure.
        """
        try:
            interval = float(os.environ.get("AI_LINK_HEARTBEAT_SECONDS", "60"))
        except ValueError as error:
            raise AiLinkError("AI_LINK_HEARTBEAT_SECONDS must be a number") from error
        if interval <= 0:
            raise AiLinkError("AI_LINK_HEARTBEAT_SECONDS must be greater than zero")
        with self._execution_tokens_lock:
            generation = self._execution_tokens[state.task_id]
        stop = threading.Event()

        def beat() -> None:
            while not stop.wait(interval):
                try:
                    self._renew_lease(state.task_id, generation=generation)
                except AiLinkError as error:
                    # A blocking provider may still be running. Record the
                    # uncertainty and fence every later result/terminal write;
                    # silently continuing could let an expired run complete
                    # after another scheduler reclaimed the task.
                    with self._execution_tokens_lock:
                        if self._execution_tokens.get(state.task_id) is generation:
                            self._heartbeat_failures[state.task_id] = str(error)
                    return

        worker = threading.Thread(target=beat, name="ai-link-heartbeat", daemon=True)
        worker.start()
        try:
            yield
        finally:
            stop.set()
            worker.join(timeout=5)

    def _renew_lease(self, task_id: str, *, generation: tuple[str, str] | None = None) -> None:
        """Extend an in-flight lease with a key that survives scheduler polls."""
        current = self.task(task_id)
        self._validate_execution_state(current, generation=generation)
        if current.lease is None or current.is_terminal:
            return
        if not self._lease_needs_renewal(current):
            return
        expires = self._clock() + dt.timedelta(seconds=self.lease_seconds)
        candidate = expires.isoformat(timespec="seconds").replace("+00:00", "Z")
        expires_at = max(str(current.lease["expires_at"]), candidate)
        self._append(
            task_id,
            "lease_renewed",
            {"lease_id": current.lease["lease_id"], "expires_at": expires_at},
            f"heartbeat:{current.claims}:{current.event_count + 1}:{expires_at}",
            generation=generation,
        )

    def _still_running(self, state: TaskState, detail: str, *, running_poll_succeeded: bool = False) -> ExecutionOutcome:
        """Keep a detached provider alive without fabricating a failure."""
        self._renew_lease(state.task_id)
        return ExecutionOutcome(state.task_id, self.task(state.task_id).status, None, None, detail,
                                running_poll_succeeded=running_poll_succeeded)

    def _record_provider_acceptance(
        self,
        state: TaskState,
        adapter: Any,
        payload_sha256: str,
        receipt: bytes,
        *,
        verify_existing: bool = False,
    ) -> None:
        """Durably separate "we asked" from "the provider took it".

        A remote endpoint's own receipt — an acceptance record, a `running`
        status, or a persisted result — is the only thing that turns a bound
        session into work in progress. Until one of those exists the task is
        `starting`, whatever the transport reported.
        """
        current = self.task(state.task_id)
        if current.session is None or (current.prompt_accepted and not verify_existing):
            return
        if current.attempt != state.attempt or current.lane != state.lane:
            raise ConflictError("provider acceptance belongs to a stale task attempt")
        document = adapter.parse_endpoint_json(receipt, "codex acceptance")
        plan_sha256 = current.session.get("acceptance_plan_sha256")
        acceptance_lease_id = current.session.get("acceptance_lease_id")
        acceptance_lease_owner = current.session.get("acceptance_lease_owner")
        if not isinstance(plan_sha256, str):
            # Compatibility for a bound session projected from an older ledger.
            # New starts persist this before crossing the remote boundary, so a
            # later lease reclaim verifies the original capability rather than
            # incorrectly comparing its receipt with the reclaimer's fence.
            route = self.execution_route(current)
            execution_binding = route.binding_fields()
            execution_binding["node_authority_epoch"] = execution_binding.pop(
                "authority_epoch"
            )
            execution_binding = {
                key: (None if value == "" else value)
                for key, value in execution_binding.items()
            }
            plan_sha256 = adapter.acceptance_plan_sha256(
                project=self.remote_project(current),
                task_id=state.task_id,
                attempt=state.attempt,
                payload_sha256=payload_sha256,
                mode="write" if state.mode == "implement" else "read-only",
                execution_binding=execution_binding,
                execution_profile=current.packet.get(
                    "execution_profile", "packet-review"
                ),
                model=current.packet.get("model"),
                test_policy=current.packet.get("test_policy"),
            )
        acceptance_lease = current.lease
        if isinstance(acceptance_lease_id, str) and isinstance(acceptance_lease_owner, str):
            acceptance_lease = {
                "lease_id": acceptance_lease_id,
                "lease_owner": acceptance_lease_owner,
            }
        bound = document if document.get("state") == "accepted" else document.get("acceptance")
        if not isinstance(bound, dict) and isinstance(document.get("meta"), dict):
            bound = document["meta"].get("acceptance")
        capability = bound.get("capability") if isinstance(bound, dict) else None
        if isinstance(capability, dict):
            candidate = {k: capability.get(k) for k in ("lease_id", "lease_owner")}
            pair = (candidate["lease_id"], candidate["lease_owner"])
            original = ((acceptance_lease or {}).get("lease_id"), (acceptance_lease or {}).get("lease_owner"))
            if all(isinstance(v, str) for v in pair) and pair != original:
                if acceptance_lease is None or pair not in current.attempt_lease_fences:
                    raise AiLinkError("the Codex acceptance belongs to an unrecorded lease fence")
                acceptance_lease = candidate
        adapter.verify_acceptance_document(
            document,
            task_id=state.task_id,
            project=self.remote_project(current),
            attempt=state.attempt,
            payload_sha256=payload_sha256,
            mode="write" if state.mode == "implement" else "read-only",
            plan_sha256=plan_sha256,
            lease=acceptance_lease,
            execution_profile=current.packet.get(
                "execution_profile", "packet-review"
            ),
            model=current.packet.get("model"),
            test_policy=current.packet.get("test_policy"),
        )
        # A liveness probe opts into checking an already-recorded receipt. It
        # may not append a second event, but it also may not turn a different
        # provider's ``running`` into liveness evidence. Legacy result parsing
        # deliberately keeps its compatibility path without that optional
        # replay requirement.
        if current.prompt_accepted:
            return
        session_id = str(current.session["session_id"])
        delivery_id = hash_object(
            {
                "task_id": state.task_id,
                "attempt": state.attempt,
                "session_id": session_id,
                "payload_sha256": payload_sha256,
            }
        )
        if not current.prompt_delivered:
            self._append(
                state.task_id,
                "prompt_delivered",
                {
                    "adapter": adapter.name,
                    "session_id": session_id,
                    "prompt_sha256": state.packet["prompt_sha256"],
                    "delivery": "stdin",
                },
                f"prompt:{state.claims}",
            )
        self._append(
            state.task_id,
            "prompt_accepted",
            {
                "adapter": adapter.name,
                "session_id": session_id,
                "prompt_sha256": state.packet["prompt_sha256"],
                "delivery_id": delivery_id,
                "receipt_sha256": hashlib.sha256(receipt).hexdigest(),
            },
            f"prompt-accepted:{state.claims}:{delivery_id[:24]}",
        )

    @staticmethod
    def _provider_start_window(state: TaskState) -> tuple[dt.datetime, dt.datetime] | None:
        """First and latest counted start errors, kept by the projection."""
        if state.provider_start_first_error_at is None or state.provider_start_last_error_at is None:
            return None
        return (parse_iso(state.provider_start_first_error_at, "provider_start_first_error_at"),
                parse_iso(state.provider_start_last_error_at, "provider_start_last_error_at"))

    def _defer_provider_start(
        self,
        state: TaskState,
        started_at: str,
        stdout: bytearray,
        stderr: bytearray,
        executor: Executor,
        endpoint_state: str,
        detail: str,
        *,
        deadline_at: int | None = None,
        force_reconcile: bool = False,
        capacity_wait: bool = False,
    ) -> ExecutionOutcome:
        """Bound an unproven start, then cancel it before terminal failure.

        The endpoint's first-writer deadline outranks the fallback five-minute
        budget measured from the first non-capacity deferral. The ledger enters
        a reconciliation state only after the applicable budget expires. A durable
        failure triggers reconciliation immediately. It becomes ``failed`` only
        after the endpoint authoritatively fences/cancels the exact attempt, so a
        late detached worker can never become an orphan beside a terminal ledger record.
        """
        current = self.task(state.task_id)
        failure_count = current.provider_start_failures + 1
        error_count = current.provider_start_errors + (not capacity_wait)
        # Repeated queue observations are not new failures. Existing detail
        # is enough to coalesce them; no queue fields or event types are needed.
        if not (capacity_wait and detail == PRO_PROVIDER_QUEUE_DETAIL
                and current.provider_start_detail == detail
                and (deadline_at is None or deadline_at == current.provider_start_deadline_at)):
            self._append(
                state.task_id,
                "provider_start_deferred",
                {
                    "attempt": state.attempt,
                    "failure_count": failure_count,
                    "detail": detail[:1000],
                    "endpoint_state": endpoint_state,
                    "deadline_at": deadline_at,
                    "capacity_wait": capacity_wait,
                },
                f"provider-start-deferred:{state.attempt}:{state.claims}:{failure_count}",
            )
            current = self.task(state.task_id)
        immutable_deadline = current.provider_start_deadline_at
        before_deadline = (
            immutable_deadline is not None
            and int(self._clock().timestamp()) < immutable_deadline
        )
        window = (self._provider_start_window(current)
                  if immutable_deadline is None and not capacity_wait else None)
        exhausted = (error_count >= MAX_PROVIDER_START_DEFERRALS and not before_deadline
                     if immutable_deadline is not None else
                     window is not None and (self._clock() - window[0]).total_seconds()
                     >= PROVIDER_START_UNREACHABLE_SECONDS)
        if force_reconcile or (not capacity_wait and exhausted):
            if force_reconcile:
                bound = "a terminal start failure"
            elif immutable_deadline is not None:
                bound = f"{failure_count} bounded retries"
            else:
                bound = f"the {PROVIDER_START_UNREACHABLE_SECONDS}-second start budget"
            reason = (
                "the provider never durably accepted this start; the exact remote "
                f"attempt must be fenced after {bound}: {detail}"
            )
            # Every unaccepted start response and every command that obtained
            # it may carry endpoint capability material.  This applies to
            # classified crashes and absence just as much as malformed proof:
            # the fixed reason above is the durable diagnostic, while raw
            # transport logs remain at the protected endpoint.
            stdout.clear()
            stderr.clear()
            stdout.extend(
                b"[ai-link] withheld unaccepted remote start transport; "
                b"raw diagnostics remain on the endpoint\n"
            )
            index = self._next_result_index(state.task_id)
            self._assert_active_execution(state.task_id)
            result = self.results.persist(
                task_id=state.task_id,
                attempt=state.attempt,
                index=index,
                lane=state.lane,
                executor=executor.name,
                model=_result_model(state),
                execution_profile=state.packet.get(
                    "execution_profile", "packet-review"
                ),
                exit_code=69,
                started_at=started_at,
                finished_at=now_iso(),
                prompt_sha256=state.packet["prompt_sha256"],
                stdout=bytes(stdout),
                stderr=bytes(stderr),
                final=reason,
            )
            self._append(state.task_id, "run_result_recorded", result, f"result:{index}")
            self._append(
                state.task_id,
                "provider_start_reconcile_requested",
                {
                    "attempt": state.attempt,
                    "lane": state.lane,
                    "endpoint_state": endpoint_state,
                    "reason": reason,
                    "result_id": result["result_id"],
                },
                f"provider-start-reconcile:{state.attempt}",
            )
            return ExecutionOutcome(
                state.task_id,
                "cancelling",
                result["result_id"],
                69,
                "the unaccepted provider start is being authoritatively fenced",
            )
        return self._still_running(state, detail)

    def _validate_execution_state(
        self, state: TaskState, *, generation: tuple[str, str] | None = None
    ) -> None:
        with self._execution_tokens_lock:
            token = self._execution_tokens.get(state.task_id)
            if generation is not None and token is not generation:
                raise ConflictError(f"{state.task_id} heartbeat execution changed")
            heartbeat_failure = self._heartbeat_failures.get(state.task_id)
        if token is None:
            raise ConflictError(f"{state.task_id} has no executor fencing token")
        if heartbeat_failure:
            raise ConflictError(
                f"{state.task_id} lost its heartbeat and is fenced: {heartbeat_failure}"
            )
        if state.status == "REMOTE_TERMINAL_TRANSFER_PENDING" and token == ("terminal-transfer", str(state.attempt)):
            return
        if state.lease is None:
            raise ConflictError(f"{state.task_id} no longer has a lease")
        actual = (str(state.lease["lease_id"]), str(state.lease["lease_owner"]))
        if actual != token:
            raise ConflictError(f"{state.task_id} lease fencing token changed")
        if parse_iso(state.lease["expires_at"], "lease.expires_at") <= self._clock():
            raise ConflictError(f"{state.task_id} lease expired before this write")

    # ------------------------------------------------------------------
    # internals
    # ------------------------------------------------------------------

    def _drive(
        self, state: TaskState, plan: Plan, executor: Executor, memory: MemoryResult
    ) -> ExecutionOutcome:
        if state.mode == "dot":
            return self._drive_dot(self.task(state.task_id), executor)
        terminal_receipt = bytearray()
        delivery = ResultDelivery()
        outcome = None
        try:
            with ExitStack() as spools:
                outcome = self._drive_with_spools(state, plan, executor, memory, spools, terminal_receipt, delivery)
                return outcome
        except (OSError, UnavailableError) as error:
            if not terminal_receipt or (isinstance(error, OSError)
                    and error.errno not in {errno.ENOSPC, errno.EDQUOT, errno.EIO}):
                raise
            # Release temporary bytes BEFORE asking the ledger to persist the
            # retry: they may have exhausted the ledger's filesystem too.
            current = self.task(state.task_id)
            if current.status == "completed":
                # A cleanup-request failure cannot undo durable completion.
                return ExecutionOutcome(state.task_id, "completed",
                    (current.result or {}).get("result_id"), 0,
                    "result persisted; cleanup will be reconciled separately")
            return self._park_terminal_transfer(
                state, bytes(terminal_receipt), 74,
                "result storage unavailable; retrying delivery ("
                + (errno.errorcode[error.errno] if isinstance(error, OSError) else "CAS unavailable") + ")",
            )
        finally:
            recorded_at = delivery.recorded_at or (outcome.recorded_at if outcome is not None else None)
            if delivery.source is not None and recorded_at is not None:
                self.pushed_results.recorded(delivery.source, state, recorded_at)
            if delivery.source == "pushed" and recorded_at is None and (outcome is None or not outcome.result_id):
                self.pushed_results.ignore(state.task_id, "poll-failure")

    def _dot_remote(self, state: TaskState, executor: Executor, *, send=False, timeout=None):
        payload = send_payload(state.packet)
        command = NodeAgentAdapter.for_route(self.execution_route(state)).dot(
            self.remote_project(state), state.task_id, state.attempt, sha256(payload),
            payload=payload if send else None,
        )
        if timeout is not None:
            command = replace(command, timeout=timeout)
        try:
            outcome = executor.run(command)
        except (UnavailableError, OSError, subprocess.TimeoutExpired):
            return "retry", None
        if outcome.exit_code:
            return "retry", None
        try:
            reply = json.loads(outcome.stdout)
        except (UnicodeError, ValueError):
            return "retry", None
        # An old worker could return text without establishing attribution, or
        # report "unsent" after inspecting only one page.
        if not isinstance(reply, dict) or reply.pop("version", None) != DOT_WIRE_VERSION:
            return "retry", None
        kind = reply.get("state")
        if kind in ("sent", "pending", "retry", "unsent", "ambiguous") and set(reply) == {"state"}:
            return kind, None
        if kind == "reply" and set(reply) == {"state", "text"} and isinstance(reply["text"], str):
            try:
                if len(reply["text"].encode("utf-8")) <= 256 * 1024:
                    return "reply", reply["text"]
            except UnicodeEncodeError:
                pass
        if kind in ("error", "pending") and set(reply) == {"state", "error"} and reply["error"] in (
            DOT_PROTOCOL_ERROR, MISSING_LOGIN, DOT_EXPIRED_LOGIN,
            "Dot недоступен (403)", "Dot недоступен (404)", "Dot недоступен (410)",
            "сообщение Dot содержит данные входа ChatGPT", "некорректный запрос Dot",
            DOT_REPOSITORY_CASE, *UNSENT_ERRORS,
        ):
            if reply["error"] == DOT_PROTOCOL_ERROR:
                return "pending", reply["error"]
            return kind, reply["error"]
        return "retry", None

    def _persist_dot(self, state, executor, exit_code, text):
        index = self._next_result_index(state.task_id)
        result = self.results.persist(
            task_id=state.task_id, attempt=state.attempt, index=index, lane=state.lane,
            executor=executor.name, model="", exit_code=exit_code,
            started_at=state.dot_started_at or now_iso(), finished_at=now_iso(),
            prompt_sha256=state.packet["prompt_sha256"], stdout=b"", stderr=b"", final=text,
        )
        return result, f"result:{index}"

    def _drive_dot(self, state: TaskState, executor: Executor) -> ExecutionOutcome:
        task_id = state.task_id
        existing = state.latest_result()
        if existing is None:
            self._assert_active_execution(task_id)
            sent = state.dot_sent_at is not None
            phase_start = state.dot_sent_at if sent else state.dot_started_at
            budget = state.packet["dot_wait"] if sent else DOT_SEND_RPC_SECONDS
            elapsed = (self._clock() - parse_iso(phase_start)).total_seconds()
            remaining = budget - elapsed
            if remaining <= 0:
                kind, message = "timeout", pending_result(state, state.dot_wait_notice)
            else:
                # A worker with a journal can recover an uncertain send by
                # request ID. It will never POST again after a possible write.
                send = state.dot_sent_at is None and DOT_MODE_FIELD in state.packet
                kind, message = self._dot_remote(state, executor, send=send,
                                                 timeout=remaining if send else min(40, remaining))
                if state.dot_sent_at is None and kind in {"sent", "ambiguous", "reply"}:
                    self._append(task_id, "dot_sent", {}, "dot:sent")
                    state = self.task(task_id)
                notice = wait_notice(kind, message)
                if kind == "unsent" and not state.dot_sent_at:
                    kind, message = "error", "Сообщение Dot не отправлено"
                if kind not in {"reply", "error"} or (kind == "error" and state.dot_sent_at):
                    if notice and notice != state.dot_wait_notice:
                        self._append(task_id, "dot_wait_observed", {"notice": notice},
                                     f"dot:wait:{state.event_count}")
                    return self._still_running(state, DOT_NOTICES.get(notice, "Ожидание Dot"))
            code = (DOT_UNSENT if kind == "error" and message in UNSENT_ERRORS
                    else {"reply": 0, "timeout": DOT_PENDING}.get(kind, 70))
            existing, key = self._persist_dot(state, executor, code, message or "")
            self._append(task_id, "run_result_recorded", existing, key)
        code = existing["exit_code"]
        if code not in (0, DOT_PENDING):
            self._fail(task_id, "Не удалось выполнить задачу Dot", stage="dot",
                       exit_code=code, result_id=existing["result_id"])
            return ExecutionOutcome(task_id, "failed", existing["result_id"], code, "Dot")
        self._append(task_id, "task_completed", {
            "result_id": existing["result_id"], "result_sha": None, "branch": None,
            "diff_sha256": None, "report_sha256": existing["blobs"]["final"]["sha256"],
            "exit_code": code, "memory_disclosure": "clean", "receipt_ids": [],
        }, f"complete:{state.claims}")
        return ExecutionOutcome(task_id, "completed", existing["result_id"], code, "Dot")

    def reconcile_dot_lookup(self, task_id: str, executor: Executor) -> None:
        with self.store.run_lock(task_id):
            state = self.task(task_id)
            if not lookup_due(state) or not state.dot_lookup_seq:
                return
            kind, message = self._dot_remote(state, executor)
            event, payload, key = "dot_lookup_finished", {}, f"dot:lookup-finish:{state.dot_lookup_seq}"
            if kind == "reply":
                payload, key = self._persist_dot(state, executor, 0, message)
                event = "run_result_recorded"
            elif kind == "error" and message in UNSENT_ERRORS and not state.dot_sent_at:
                payload, key = self._persist_dot(state, executor, DOT_UNSENT, message)
                event = "run_result_recorded"
            elif notice := wait_notice(kind, message):
                final = pending_result(state, notice)
                if sha256_text(final) != state.result["report_sha256"]:
                    payload, key = self._persist_dot(state, executor, DOT_PENDING, final)
                    event = "run_result_recorded"
            with self.ledger.transaction(True) as txn:
                current = txn.task(task_id)
                if current.dot_lookup_seq == state.dot_lookup_seq and lookup_due(current):
                    txn.append(event, task_id, payload, key)

    def _drive_with_spools(
        self, state: TaskState, plan: Plan, executor: Executor, memory: MemoryResult,
        spools: ExitStack, terminal_receipt: bytearray, delivery: ResultDelivery,
    ) -> ExecutionOutcome:
        lane = state.lane
        started_at = now_iso()
        stdout = bytearray()
        stderr = bytearray()
        session_id = state.session["session_id"] if state.session else None
        final_text = ""
        exit_code = 0
        parsed: dict[str, Any] | None = None
        artifacts: list[Artifact | FileArtifact] = []
        generation = (
            kz_result_generation(state)
            if self._agent_boundary(lane)
            and state.mode in {"ask", "review"}
            else len(state.results) + 1
        )

        if (
            self._agent_boundary(lane, "claude")
            and state.mode in {"ask", "review"}
            and isinstance(state.packet.get("delegation_authority"), dict)
        ):
            adapter = CoordinatorClaudeAdapter()
            workdir = self.execution_workdir(state)
            envelope = managed_generation_envelope(state, memory, generation)
            answers = managed_generation_answers(state)
            session_generation = (
                int(state.session.get("result_generation", 1))
                if state.session is not None
                else 0
            )
            if session_generation > generation:
                raise AiLinkError("managed Claude session is ahead of task results")
            needs_generation_start = session_generation < generation
            if needs_generation_start:
                health = self._run(executor, adapter.managed_health(), stdout, stderr)
                if health.exit_code != 0:
                    return self._still_running(
                        state,
                        f"dedicated {COORDINATOR_LABEL} Claude identity/auth is unavailable; task remains durable",
                    )
            # This is also the rolling-upgrade migration probe. A durable
            # provider session may predate generation-scoped backing, so every
            # poll re-enters the idempotent signed prepare boundary before it
            # can run or consume result bytes.
            review_operands = expected_operands(
                self.task(state.task_id), self.registry, "prepare-review"
            )
            prepared = self._run(
                executor,
                adapter.prepare_review_context(
                    self._kz_capability(
                        self.task(state.task_id), "prepare-review", review_operands
                    ),
                    review_operands,
                ),
                stdout,
                stderr,
            )
            if prepared.exit_code != 0:
                detail = prepared.stderr.decode("utf-8", "replace").strip()
                detail = " ".join(detail.split())[:240]
                return self._still_running(
                    state,
                    f"{COORDINATOR_LABEL} Claude exact-base read-only context is temporarily unavailable"
                    + (f": {detail}" if detail else ""),
                )
            run_operands = [str(workdir), state.task_id, str(state.attempt), str(generation)]
            session_id = managed_session_id(state, generation)
            if not needs_generation_start and answers:
                self._record_managed_generation_answers(
                    state, session_id, generation, answers
                )
                state = self.task(state.task_id)
            result = self._run(
                executor,
                adapter.managed_run(
                    self._kz_capability(
                        self.task(state.task_id), "claude-run", run_operands, envelope
                    ),
                    workdir,
                    state.task_id,
                    state.attempt,
                    generation,
                    envelope,
                ),
                stdout,
                stderr,
            )
            if result.exit_code == 66:
                return self._still_running(
                    state, "the exact managed Claude process is still running"
                )
            if result.exit_code != 0:
                return self._persist_failure(
                    state, started_at, stdout, stderr, result.exit_code,
                    f"managed {COORDINATOR_LABEL} Claude failed inside the read-only provider boundary",
                    executor,
                )
            if needs_generation_start:
                try:
                    running = self._managed_kz_running_receipt(
                        result.stdout, state, session_id, generation
                    )
                except AiLinkError as error:
                    return self._persist_failure(
                        state, started_at, stdout, stderr, 70, str(error), executor
                    )
                if running:
                    self._append(
                        state.task_id,
                        "session_started",
                        {
                            "adapter": adapter.name,
                            "session_id": session_id,
                            "workdir": str(workdir),
                            "plan_sha256": plan.sha256(),
                            "executor": executor.name,
                            "result_generation": generation,
                        },
                        f"session:{state.claims}:generation-{generation}",
                    )
                    if answers:
                        self._record_managed_generation_answers(
                            self.task(state.task_id), session_id, generation, answers
                        )
                    return self._still_running(
                        self.task(state.task_id),
                        "the exact managed Claude process is broker-bound and running",
                    )
                if executor.name != "fake":
                    return self._persist_failure(
                        state, started_at, stdout, stderr, 70,
                        f"managed {COORDINATOR_LABEL} Claude returned no process-bound start receipt",
                        executor,
                    )
                # Historical FakeExecutor fixtures complete synchronously. Keep
                # their result coverage while preserving the production rule
                # that no live session event precedes a broker-bound receipt.
                self._append(
                    state.task_id,
                    "session_started",
                    {
                        "adapter": adapter.name, "session_id": session_id,
                        "workdir": str(workdir), "plan_sha256": plan.sha256(),
                        "executor": executor.name,
                        "result_generation": generation,
                    },
                    f"session:{state.claims}:generation-{generation}",
                )
                if answers:
                    self._record_managed_generation_answers(
                        self.task(state.task_id), session_id, generation, answers
                    )
            try:
                parsed = parse_result_file(
                    result.stdout,
                    task_id=state.task_id,
                    packet_sha256=state.packet_sha256,
                    mode=state.mode,
                    generation=generation,
                )
            except AiLinkError as error:
                return self._persist_failure(
                    self.task(state.task_id), started_at, stdout, stderr, 70,
                    f"managed {COORDINATOR_LABEL} Claude returned an invalid trusted result: {error}",
                    executor,
                )
            final_text = parsed["report"]
            exit_code = parsed["exit_code"]
            artifacts.append(Artifact("result.json", result.stdout))

        elif self._agent_boundary(lane, "claude"):
            adapter = CoordinatorClaudeAdapter()
            workdir = self.execution_workdir(state)
            envelope = build_envelope(
                state.packet, memory, state.packet_sha256, generation
            )
            if session_id is not None and state.mode in {"ask", "review"}:
                review_operands = expected_operands(
                    self.task(state.task_id), self.registry, "prepare-review"
                )
                prepared = self._run(
                    executor,
                    adapter.prepare_review_context(
                        self._kz_capability(
                            self.task(state.task_id), "prepare-review", review_operands
                        ),
                        review_operands,
                    ),
                    stdout,
                    stderr,
                )
                if prepared.exit_code != 0:
                    return self._still_running(
                        state,
                        "the exact Claude review generation could not be prepared",
                    )
            if session_id is None:
                # Probe all live sessions immediately before starting so the
                # capacity check includes sessions outside the ledger. Defer
                # start if session state is unavailable or malformed.
                probed = executor.run(adapter.probe_sessions())
                if probed.exit_code != 0:
                    return self._still_running(
                        state,
                        f"{COORDINATOR_LABEL} session capacity could not be measured; start is deferred",
                    )
                try:
                    active_sessions = adapter.active_session_count(probed.stdout)
                except AiLinkError:
                    return self._still_running(
                        state,
                        f"{COORDINATOR_LABEL} returned malformed session capacity; start is deferred",
                    )
                if active_sessions >= adapter.max_active_sessions:
                    return self._still_running(
                        state,
                        f"{COORDINATOR_LABEL} has {active_sessions}/{adapter.max_active_sessions} active "
                        "Claude sessions; this task stays durable without stopping any",
                    )
                if state.mode == "implement":
                    # The isolated worktree is created at the approved base
                    # commit, on the side of the boundary that owns the
                    # checkout. The scheduler cannot write there and never
                    # needed to.
                    provision = self.worktree_plan(state)
                    assert provision is not None
                    authority = self.task(state.task_id)
                    prepare_operands = [
                        str(provision.repo_path),
                        str(provision.worktree),
                        provision.branch,
                        provision.base_sha,
                    ]
                    self._run(
                        executor,
                        adapter.prepare_worktree(
                            provision,
                            self._kz_capability(authority, "prepare", prepare_operands),
                        ),
                        stdout,
                        stderr,
                    )
                else:
                    review_operands = expected_operands(
                        self.task(state.task_id), self.registry, "prepare-review"
                    )
                    self._run(
                        executor,
                        adapter.prepare_review_context(
                            self._kz_capability(
                                self.task(state.task_id), "prepare-review", review_operands
                            ),
                            review_operands,
                        ),
                        stdout,
                        stderr,
                    )
                authority = self.task(state.task_id)
                start_operands = [str(workdir), state.task_id]
                if memory.snapshot_dir is not None:
                    start_operands.append(str(memory.snapshot_dir))
                start = adapter.start_session(
                    workdir,
                    state.task_id,
                    self._kz_capability(authority, "start", start_operands),
                    memory.snapshot_dir,
                )
                result = self._run(executor, start, stdout, stderr)
                exit_code = result.exit_code
                if exit_code != 0:
                    return self._persist_failure(
                        state, started_at, stdout, stderr, exit_code,
                        f"{PROFILE.session_service} could not start a session", executor,
                    )
                session_id = adapter.session_id_from_new(result.stdout)
                self._append(
                    state.task_id,
                    "session_started",
                    {
                        "adapter": adapter.name,
                        "session_id": session_id,
                        "workdir": str(workdir),
                        "plan_sha256": plan.sha256(),
                        "executor": executor.name,
                    },
                    f"session:{state.claims}",
                )
            if not self.task(state.task_id).prompt_accepted:
                authority = self.task(state.task_id)
                deliver = adapter.deliver_prompt(
                    session_id,
                    envelope,
                    self._kz_capability(authority, "deliver", [session_id], envelope),
                )
                result = self._run(executor, deliver, stdout, stderr)
                if result.exit_code != 0:
                    # Session delivery exit 3 = TUI not ready (no ❯ yet) or a transient
                    # modal. The session is already bound; retry delivery on
                    # the next poll instead of burning the attempt.
                    if result.exit_code == 3:
                        current = self.task(state.task_id)
                        failure_count = current.prompt_delivery_failures + 1
                        self._append(
                            state.task_id,
                            "prompt_delivery_deferred",
                            {
                                "attempt": state.attempt,
                                "failure_count": failure_count,
                                "detail": "Claude prompt acceptance was not proven",
                            },
                            f"prompt-delivery-deferred:{state.attempt}:{failure_count}",
                        )
                        if failure_count >= 10:
                            return self._persist_failure(
                                self.task(state.task_id), started_at, stdout, stderr, 69,
                                "Claude prompt acceptance remained unproven after bounded retries",
                                executor,
                            )
                        return self._still_running(
                            state,
                            "Claude prompt was not ready; delivery will be retried",
                        )
                    return self._persist_failure(
                        state, started_at, stdout, stderr, result.exit_code,
                        f"{PROFILE.session_service} refused the prompt delivery", executor,
                    )
                delivery_id = hash_object(
                    {
                        "task_id": state.task_id,
                        "attempt": state.attempt,
                        "session_id": session_id,
                        "payload_sha256": hashlib.sha256(envelope).hexdigest(),
                    }
                )
                if executor.name == "fake":
                    receipt = {
                        "session_id": session_id,
                        "delivery_id": delivery_id,
                        "payload_sha256": hashlib.sha256(envelope).hexdigest(),
                        "accepted": True,
                        "pre_marker": {"status": "idle", "generation": 1},
                        "post_marker": {"status": "busy", "generation": 2},
                    }
                    receipt_bytes = canonical_json(receipt)
                else:
                    receipt_bytes = result.stdout
                    try:
                        receipt = json.loads(receipt_bytes.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError) as error:
                        raise AiLinkError("Claude delivery returned malformed acceptance JSON") from error
                if (
                    not isinstance(receipt, dict)
                    or receipt.get("session_id") != session_id
                    or receipt.get("delivery_id") != delivery_id
                    or receipt.get("payload_sha256") != hashlib.sha256(envelope).hexdigest()
                    or receipt.get("accepted") is not True
                    or not isinstance(receipt.get("pre_marker"), dict)
                    or not isinstance(receipt.get("post_marker"), dict)
                    or receipt["pre_marker"] == receipt["post_marker"]
                    or receipt["post_marker"].get("status") != "busy"
                ):
                    raise AiLinkError("Claude delivery has no exact post-send acceptance proof")
                if not self.task(state.task_id).prompt_delivered:
                    self._append(
                        state.task_id,
                        "prompt_delivered",
                        {
                            "adapter": adapter.name,
                            "session_id": session_id,
                            "prompt_sha256": state.packet["prompt_sha256"],
                            "delivery": "stdin",
                        },
                        f"prompt:{state.claims}",
                    )
                self._append(
                    state.task_id,
                    "prompt_accepted",
                    {
                        "adapter": adapter.name,
                        "session_id": session_id,
                        "prompt_sha256": state.packet["prompt_sha256"],
                        "delivery_id": delivery_id,
                        "receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(),
                    },
                    f"prompt-accepted:{state.claims}:{delivery_id}",
                )
            else:
                # Resuming after the owner answered: deliver the answers the
                # session has not seen yet, again on stdin and never as argv.
                pending = self._undelivered_answers(self.task(state.task_id))
                if pending:
                    if state.mode not in {"ask", "review"}:
                        self._retire_previous_result(self.task(state.task_id), workdir)
                    delivery_id, answer_payload = build_answer_delivery(
                        state.task_id,
                        generation,
                        [
                            {
                                "question_id": item.question_id,
                                "kind": item.kind,
                                "text": item.text,
                                "answer": str(item.answer),
                            }
                            for item in pending
                        ],
                    )
                    delivered = self._run(
                        executor,
                        adapter.deliver_prompt(
                            session_id,
                            answer_payload,
                            self._kz_capability(
                                self.task(state.task_id),
                                "deliver",
                                [session_id],
                                answer_payload,
                            ),
                        ),
                        stdout,
                        stderr,
                    )
                    if delivered.exit_code != 0:
                        return self._still_running(
                            state,
                            "the owner answer could not be delivered; it remains pending",
                        )
                    self._append(
                        state.task_id,
                        "answers_delivered",
                        {
                            "session_id": session_id,
                            "delivery_id": delivery_id,
                            "question_ids": [item.question_id for item in pending],
                            "result_generation": generation,
                        },
                        f"answers:{delivery_id[:32]}",
                    )
            authority = self.task(state.task_id)
            inspected = self._run(
                executor,
                adapter.inspect_session(
                    session_id,
                    self._kz_capability(authority, "inspect", [session_id]),
                ),
                stdout,
                stderr,
            )
            fetched = self._run(
                executor,
                adapter.read_result(
                    workdir,
                    state.attempt,
                    generation,
                    self._kz_capability(
                        authority,
                        "result",
                        [str(workdir), str(state.attempt), str(generation)],
                    ),
                ),
                stdout,
                stderr,
            )
            if fetched.exit_code != 0:
                # No result *yet* is not the same as no result. A session that
                # is still working gets polled again; only a session that has
                # genuinely stopped without writing anything is a failure, and
                # that failure keeps its diagnostics.
                active = adapter.session_is_active(inspected.stdout)
                if active is not False:
                    detail = (
                        f"the Claude session {session_id} is still working"
                        if active
                        else f"the state of session {session_id} could not be read; "
                        "polling again rather than declaring it failed"
                    )
                    if fetched.exit_code not in (0, 66):
                        err = fetched.stderr.decode("utf-8", "replace").strip().replace("\n", " ")
                        detail = (
                            f"{detail}; result exit {fetched.exit_code}"
                            + (f": {err[:180]}" if err else "")
                        )
                    return self._still_running(state, detail)
                return self._persist_failure(
                    state, started_at, stdout, stderr, 75,
                    f"the Claude session ended without writing {RESULT_PATH}",
                    executor,
                )
            data = fetched.stdout
            try:
                parsed = parse_result_file(
                    data,
                    task_id=state.task_id,
                    packet_sha256=state.packet_sha256,
                    mode=state.mode,
                    generation=generation,
                )
            except AiLinkError as error:
                if "generation" in str(error) and "expected" in str(error):
                    return self._still_running(
                        state,
                        "Claude has not written the next result generation yet",
                    )
                # A result file is not a terminal fence while the exact
                # broker-bound Claude session still owns its process.  Do not
                # terminalise this task merely because an early/incomplete
                # write was observed: the next poll must remain attached to
                # the one accepted provider, which may yet publish its clean
                # descendant result.  If inspection proves it stopped, the
                # existing central verifier records the durable failure.
                if adapter.session_is_active(inspected.stdout) is True:
                    return self._still_running(
                        state,
                        "Claude is still running after an incomplete result; polling the exact accepted provider",
                    )
                raise
            final_text = parsed["report"]
            exit_code = parsed["exit_code"]
            artifacts.append(Artifact("result.json", data))
            parsed, extra = self._verify_commit(state, parsed)
            artifacts.extend(extra)

        elif self._remote_codex(lane):
            adapter = self._codex_adapter(state)
            generation = execution_generation(state)
            from .task_inputs import with_initial_inputs
            raw_packet = with_initial_inputs(state, (
                build_envelope(state.packet, memory, state.packet_sha256, generation)
                if state.mode == "implement"
                else (
                    investigation_prompt(state)
                    if profile_for(state.packet) in READ_PROFILES
                    else build_review_packet(state.packet, state.packet_sha256)
                )
            ))
            agent_capability = None
            if state.packet.get("delegation_authority") is not None:
                raw_packet, agent_capability, launch = self._codex_managed_launch(
                    state, memory,
                    existing_capability_only=(state.status == "REMOTE_TERMINAL_TRANSFER_PENDING"),
                )
            else:
                raw_packet, launch = accepted_codex_launch(state, raw_packet, None, memory)
            payload_sha256 = hashlib.sha256(launch).hexdigest()
            attempt = state.attempt
            write = state.mode == "implement"

            project = self.remote_project(state)
            # Two different facts; conflating them would report `running` with
            # no Codex on the far side.
            # `bound` means this ledger has an endpoint binding — the thing the
            # broker needs before it will sign a start. `accepted` means the
            # endpoint itself published a durable receipt for this exact
            # attempt. Only the second one is a provider that took the work.
            recovering_transfer = state.status == "REMOTE_TERMINAL_TRANSFER_PENDING"
            bound = recovering_transfer or bool(
                state.session and state.session.get("adapter") == adapter.name
            )
            accepted = recovering_transfer or bool(state.prompt_accepted)
            scope = state.packet["scope"]
            if adapter.provider == "claude" and write:
                receipt = (state.target_preflight or {}).get("receipt")
                if error := claude_write_scope_error(state.packet, receipt):
                    return self._persist_failure(
                        state, started_at, stdout, stderr, 65, error, executor,
                    )
            if adapter.provider == "claude" and write and not scope and not accepted:
                return self._persist_failure(
                    state, started_at, stdout, stderr, 65,
                    CLAUDE_WRITE_SCOPE_REQUIRED, executor,
                )
            waiting_before_accept = (bound and not accepted
                                     and state.provider_start_detail == PRO_PROVIDER_QUEUE_DETAIL)
            if (not accepted and state.provider_start_errors
                    and state.provider_start_deadline_at is None
                    and not self._cpu_capacity_wait(state.provider_start_detail)):
                window = self._provider_start_window(state)
                if window is not None:
                    delay = min(PROVIDER_START_MAX_POLL_SECONDS,
                                5 * 2 ** min(state.provider_start_errors - 1, 4))
                    next_poll = min(window[1] + dt.timedelta(seconds=delay),
                                    window[0] + dt.timedelta(seconds=PROVIDER_START_UNREACHABLE_SECONDS))
                    if self._clock() < next_poll:
                        return self._still_running(state, state.provider_start_detail)
            started = CommandOutcome(0)
            acceptance_error: str | None = None

            def withhold_provider_transport(marker: bytes) -> None:
                """Keep endpoint capabilities out of every durable result."""
                stdout.clear()
                stderr.clear()
                stdout.extend(marker)

            def live_accepted_provider(
                detail: str, *, park_unprovable: bool = False
            ) -> ExecutionOutcome | None:
                """Keep an accepted exact Codex alive across an early bad result.

                When result verification fails, use the exact bound status
                to check whether the same provider is still live.
                """
                if not accepted:
                    return None
                probe = self._run(
                    executor,
                    adapter.status(project, state.task_id, attempt, payload_sha256),
                    stdout,
                    stderr,
                )
                if probe.exit_code != 0:
                    return None
                try:
                    endpoint = adapter.parse_endpoint_json(probe.stdout, "codex status")
                    endpoint_state = endpoint.get("state")
                except ConflictError:
                    # A control-plane CAS conflict is not provider evidence.
                    # In particular, the hard third renewal race from _append
                    # must retain its exact type for the execution boundary.
                    raise
                except _PROOF_SHAPE_ERRORS as error:
                    if park_unprovable:
                        withhold_provider_transport(
                            b"[ai-link] terminal result transfer status is unprovable; "
                            b"raw transport logs remain on the endpoint\n"
                        )
                        return self._park_terminal_transfer(
                            state,
                            b"",
                            probe.exit_code,
                            "terminal transfer status is malformed; retry transfer only",
                        )
                    return fail_invalid_accepted_status("status-shape", error)
                # ``needs_finalize`` is resumable, but it is not proof that
                # the original provider is alive; nor is an unknown status.
                # The process-bound ``running`` and ``finalizing`` states may
                # retain the attempt only after an exact acceptance replay.
                if endpoint_state not in {"running", "finalizing"}:
                    return None
                try:
                    self._record_provider_acceptance(
                        state, adapter, payload_sha256, probe.stdout,
                        verify_existing=True,
                    )
                except (ConflictError, ControlTransportError):
                    raise
                except _PROOF_SHAPE_ERRORS as error:
                    if park_unprovable:
                        withhold_provider_transport(
                            b"[ai-link] terminal result transfer binding is unprovable; "
                            b"raw transport logs remain on the endpoint\n"
                        )
                        return self._park_terminal_transfer(
                            state,
                            b"",
                            probe.exit_code,
                            "terminal transfer binding is unprovable; retry transfer only",
                        )
                    return fail_invalid_accepted_status("acceptance-proof", error)
                return self._still_running(state, detail)

            def fail_invalid_accepted_status(
                reason: str, error: BaseException
            ) -> ExecutionOutcome:
                """Terminalize bad same-provider proof without leaking its token."""
                reasons = {
                    "status-shape": "malformed-status",
                    "acceptance-proof": "acceptance-proof-rejected",
                    "finalization-proof": "finalization-proof-rejected",
                }
                safe_reason = reasons.get(reason, "provider-proof-rejected")
                withhold_provider_transport(
                    b"[ai-link] rejected invalid accepted-provider status binding; "
                    b"raw transport logs remain on the endpoint\n"
                )
                return self._persist_failure(
                    state,
                    started_at,
                    stdout,
                    stderr,
                    70,
                    "the accepted Codex endpoint returned invalid status evidence: "
                    f"{safe_reason} ({_proof_error_type(error)})",
                    executor,
                )

            if not bound:
                if adapter.provider == "claude":
                    receipt = (state.target_preflight or {}).get("receipt")
                    if error := claude_read_scope_error(state.packet, receipt):
                        return self._persist_failure(
                            state, started_at, stdout, stderr, 65, error, executor,
                        )
                if adapter.host != CODEX_MAC or not write:
                    health = self._run(executor, adapter.health(), stdout, stderr)
                    if health.exit_code != 0:
                        return self._still_running(
                            state,
                            "the Codex endpoint is temporarily unreachable; no terminal state was assumed",
                        )
                if write:
                    prepared = self._run(
                        executor,
                        adapter.prepare_worktree(
                            project,
                            state.task_id,
                            attempt,
                            payload_sha256,
                            state.packet["base_sha"],
                        ),
                        stdout,
                        stderr,
                    )
                    if adapter.host == CODEX_MAC and prepared.transport_wait:
                        return self._still_running(
                            state, "the Codex worktree preparation transport is cooling down"
                        )
                    diagnostic = prepared.stderr.decode("utf-8", "replace")
                    if adapter.host == CODEX_MAC and transport_outage(prepared.exit_code, diagnostic):
                        return self._still_running(
                            state, "the Codex worktree preparation transport is temporarily unavailable"
                        )
                    if (adapter.host == CODEX_MAC and prepared.exit_code == 69
                            and diagnostic.strip() ==
                            "ai-link-codex-task: this exact worktree preparation is still running 69"):
                        detail = "the Codex worktree preparation is temporarily unavailable; retrying the exact attempt"
                        return self._defer_provider_start(
                            state, started_at, stdout, stderr, executor,
                            "unreachable", detail,
                        )
                    if prepared.exit_code != 0:
                        reason = "the Codex endpoint could not prepare an isolated worktree"
                        if "remote capability refused: AiLinkError: the remote capability operands differ from authoritative state" in diagnostic:
                            reason = (
                                "AI-Link refused preparation before the model started: launch parameters "
                                "differ from the authority state; check broker/runner version alignment. "
                                "The model has not started; changing the base is not a repair."
                            )
                        return self._persist_failure(
                            state, started_at, stdout, stderr, prepared.exit_code,
                            reason,
                            executor,
                        )
                    current = self.task(state.task_id)
                    if current.handoff is not None and attempt not in current.handoff_restores:
                        if self.blobs is None:
                            return self._persist_failure(
                                state,
                                started_at,
                                stdout,
                                stderr,
                                70,
                                "the runner has no immutable handoff CAS client",
                                executor,
                            )
                        handoff_blob = self.blobs.get(
                            current.handoff["blob_sha256"], "handoff"
                        )
                        if not handoff_blob.ok:
                            return self._still_running(
                                state,
                                handoff_blob.error
                                or "the immutable handoff blob is temporarily unavailable",
                            )
                        try:
                            archive = validate_handoff_archive(
                                handoff_blob.body,
                                expected_task_id=state.task_id,
                                expected_blob_sha256=current.handoff["blob_sha256"],
                            )
                        except ConflictError:
                            raise
                        except AiLinkError as error:
                            return self._persist_failure(
                                state,
                                started_at,
                                stdout,
                                stderr,
                                65,
                                f"the immutable handoff failed validation: {error}",
                                executor,
                            )
                        for field in ("bundle_sha256", "checkpoint_sha256", "tree_sha256"):
                            if archive[field] != current.handoff[field]:
                                return self._persist_failure(
                                    state,
                                    started_at,
                                    stdout,
                                    stderr,
                                    65,
                                    f"the immutable handoff {field} differs from its ledger receipt",
                                    executor,
                                )
                        bundle_document = archive["bundle_bytes"]
                        bundle_document_sha = hashlib.sha256(bundle_document).hexdigest()
                        restored = self._run(
                            executor,
                            adapter.restore_bundle(
                                project,
                                state.task_id,
                                attempt,
                                payload_sha256,
                                bundle_document,
                                archive_sha256=current.handoff["blob_sha256"],
                                bundle_sha256=current.handoff["bundle_sha256"],
                                bundle_document_sha256=bundle_document_sha,
                            ),
                            stdout,
                            stderr,
                        )
                        if restored.exit_code != 0:
                            return self._persist_failure(
                                state,
                                started_at,
                                stdout,
                                stderr,
                                restored.exit_code,
                                "the Codex endpoint could not restore the immutable handoff",
                                executor,
                            )
                        try:
                            restore_receipt = json.loads(restored.stdout.decode("utf-8"))
                        except (UnicodeDecodeError, ValueError) as error:
                            return self._persist_failure(
                                state,
                                started_at,
                                stdout,
                                stderr,
                                70,
                                "the Codex endpoint returned a malformed restore receipt "
                                f"({_proof_error_type(error)})",
                                executor,
                            )
                        expected_restore = {
                            "task_id": state.task_id,
                            "attempt": attempt,
                            "payload_sha256": payload_sha256,
                            "archive_sha256": current.handoff["blob_sha256"],
                            "bundle_sha256": current.handoff["bundle_sha256"],
                            "bundle_document_sha256": bundle_document_sha,
                        }
                        if any(restore_receipt.get(key) != value for key, value in expected_restore.items()):
                            return self._persist_failure(
                                state,
                                started_at,
                                stdout,
                                stderr,
                                65,
                                "the Codex restore receipt is not bound to this execution",
                                executor,
                            )
                        self._append(
                            state.task_id,
                            "handoff_restored",
                            {
                                "attempt": attempt,
                                "packet_sha256": state.packet_sha256,
                                "blob_sha256": current.handoff["blob_sha256"],
                                "bundle_sha256": current.handoff["bundle_sha256"],
                                "bundle_document_sha256": bundle_document_sha,
                                "restore_receipt_sha256": hashlib.sha256(
                                    restored.stdout
                                ).hexdigest(),
                            },
                            f"handoffrestore:{attempt}",
                        )

                # Record the durable remote identity before crossing the
                # transport. It is the endpoint *binding* — what the broker
                # signs against and what a reconnect recovers with. It is not a
                # claim that anything is executing.
                current = self.task(state.task_id)
                assert current.lease is not None
                route = self.execution_route(current)
                execution_binding = route.binding_fields()
                execution_binding["node_authority_epoch"] = execution_binding.pop(
                    "authority_epoch"
                )
                execution_binding = {
                    key: (None if value == "" else value)
                    for key, value in execution_binding.items()
                }
                self._append(
                    state.task_id,
                    "session_started",
                    {
                        "adapter": adapter.name,
                        "session_id": state.task_id,
                        "workdir": project,
                        "plan_sha256": plan.sha256(),
                        "executor": executor.name,
                        "acceptance_plan_sha256": adapter.acceptance_plan_sha256(
                            project=project,
                            task_id=state.task_id,
                            attempt=attempt,
                            payload_sha256=payload_sha256,
                            mode="write" if write else "read-only",
                            execution_binding=execution_binding,
                            execution_profile=current.packet.get(
                                "execution_profile", "packet-review"
                            ),
                            model=current.packet.get("model"),
                            test_policy=current.packet.get("test_policy"),
                        ),
                        "acceptance_lease_id": current.lease["lease_id"],
                        "acceptance_lease_owner": current.lease["lease_owner"],
                    },
                    f"session:{state.claims}",
                )
            if not accepted and not waiting_before_accept:
                # Bound but unaccepted means the last start left no receipt.
                # The request is byte-identical and the endpoint is idempotent
                # on (project, task, attempt, payload): it returns the one
                # acceptance or a classified failure, never a second Codex.
                started = self._run(
                    executor,
                        adapter.start(
                            project,
                            state.task_id,
                            raw_packet,
                            attempt=attempt,
                            payload_sha256=payload_sha256,
                            write=write,
                            base_sha=state.packet["base_sha"],
                            agent_capability=agent_capability,
                            execution_profile=state.packet.get(
                                "execution_profile", "packet-review"
                            ),
                            model=state.packet.get("model"),
                            test_policy=state.packet.get("test_policy"),
                        ),
                    stdout,
                    stderr,
                )
                if adapter.provider == "claude":
                    try:
                        self._raise_terminal_preflight_refusal(started.exit_code, started.stderr, state.packet)
                    except AiLinkError as error:
                        return self._persist_failure(
                            state, started_at, stdout, stderr, started.exit_code, str(error), executor,
                        )
                if started.exit_code == 75 and started.stdout.strip():
                    try:
                        refused = adapter.parse_endpoint_json(started.stdout, "codex capacity")
                    except _PROOF_SHAPE_ERRORS:
                        refused = {}
                    failure = refused.get("start_failure")
                    if (refused.get("state") == "crashed" and isinstance(failure, dict)
                            and failure.get("classification") == "resources"
                            and self._provider_capacity_wait(failure.get("reason"))
                            and failure.get("retryable") is True):
                        return self._defer_provider_start(
                            state, started_at, stdout, stderr, executor, "prepared",
                            self._capacity_detail({"facts": {"resource_detail": failure.get("reason")}}),
                            capacity_wait=True,
                        )
                if started.exit_code == 0 and started.stdout.strip():
                    receipt = None
                    try:
                        receipt = adapter.parse_endpoint_json(
                            started.stdout, "codex start"
                        )
                        receipt_state = str(receipt.get("state", ""))
                    except ConflictError:
                        raise
                    except _PROOF_SHAPE_ERRORS as error:
                        receipt = None
                        acceptance_error = (
                            "malformed Codex start evidence "
                            f"({_proof_error_type(error)})"
                        )
                    else:
                        if receipt_state not in ("accepted", "done"):
                            receipt = None
                    if receipt is not None:
                        try:
                            self._record_provider_acceptance(
                                state, adapter, payload_sha256, started.stdout
                            )
                        except (ConflictError, ControlTransportError):
                            raise
                        except _PROOF_SHAPE_ERRORS as error:
                            acceptance_error = (
                                "Codex start acceptance proof rejected "
                                f"({_proof_error_type(error)})"
                            )
                        else:
                            accepted = True
            # A known pre-accept queue needs only a status poll.
            pushed = None
            if self._pushed_result_in_share(state, accepted=accepted):
                if state.status == "running":
                    # A start in this same tick may have just made acceptance durable.
                    result_state = state if state.prompt_accepted else self.task(state.task_id)
                    if result_state.status == "running" and result_state.prompt_accepted:
                        pushed = self.pushed_results.open(spools, state.task_id, payload_sha256)
                delivery.source = "pushed" if pushed is not None else "ssh"
            if pushed is not None:
                fetched = CommandOutcome(0, pushed.raw)
            elif waiting_before_accept:
                fetched = CommandOutcome(69)
            else:
                fetched = self._run_result_frame(
                    executor,
                    adapter.state_or_result(project, state.task_id, attempt, payload_sha256, generation),
                    bytearray(),  # A status frame may carry the acceptance token.
                    stderr,
                    # Capture enough to classify an oversized manifest explicitly.
                    max_bytes=MAX_TRANSFER_BYTES,
                    alternate_frame=None if recovering_transfer else (69, MAX_MANIFEST_BYTES),
                )
            if fetched.exit_code == TERMINAL_TRANSFER_BUSY_EXIT:
                # An endpoint can report retryable contention while freezing its result.
                expected_busy_stderr = (
                    TERMINAL_TRANSFER_BUSY_MESSAGE + "\n"
                ).encode("ascii")
                exact_busy = (
                    fetched.stdout == b"" and fetched.stderr == expected_busy_stderr
                )
                withhold_provider_transport(
                    b"[ai-link] terminal manifest transfer is busy; "
                    b"raw transport logs remain on the endpoint\n"
                    if exact_busy
                    else b"[ai-link] rejected an unverified terminal-transfer "
                    b"disposition; raw transport logs remain on the endpoint\n"
                )
                return self._park_terminal_transfer(
                    state,
                    fetched.stdout,
                    fetched.exit_code,
                    "frozen terminal manifest is busy; retry transfer only"
                    if exact_busy
                    else "unverified terminal transfer disposition; retry transfer only",
                )
            if _manifest_usage_error(fetched):
                return self._park_terminal_transfer(state, b"", fetched.exit_code, MANIFEST_USAGE_DETAIL)
            if fetched.exit_code != 0 or not fetched.stdout.strip():
                if recovering_transfer:
                    return self._park_terminal_transfer(
                        state, fetched.stdout, fetched.exit_code,
                        "frozen terminal manifest is not currently readable",
                    )
                endpoint = adapter.versioned_poll_status(fetched)
                status_result = fetched
                if endpoint is None:
                    status_result = self._run(
                        executor,
                        adapter.status(project, state.task_id, attempt, payload_sha256),
                        stdout,
                        stderr,
                    )
                    if status_result.exit_code != 0:
                        if not accepted:
                            return self._defer_provider_start(
                                state, started_at, stdout, stderr, executor, "unreachable",
                                "the Codex endpoint could not be polled and this start has "
                                "no acceptance receipt",
                            )
                        return self._still_running(
                            state,
                            "the Codex endpoint could not be polled; its durable task remains running",
                        )
                try:
                    if endpoint is None:
                        endpoint = adapter.parse_endpoint_json(
                            status_result.stdout, "codex status"
                        )
                    endpoint_state = str(endpoint.get("state", ""))
                except ConflictError:
                    raise
                except _PROOF_SHAPE_ERRORS as error:
                    if accepted:
                        return fail_invalid_accepted_status(
                            "status-shape", error
                        )
                    return self._defer_provider_start(
                        state, started_at, stdout, stderr, executor,
                        "invalid-binding",
                        "the Codex endpoint returned malformed status evidence "
                        f"({_proof_error_type(error)})",
                    )
                if endpoint_state == "write_scope_refused" and adapter.provider == "claude" and write:
                    try:
                        self._record_provider_acceptance(
                            state, adapter, payload_sha256, status_result.stdout,
                            verify_existing=accepted,
                        )
                    except (ConflictError, ControlTransportError):
                        raise
                    except _PROOF_SHAPE_ERRORS as error:
                        return fail_invalid_accepted_status("acceptance-proof", error)
                    withhold_provider_transport(b"[ai-link] Claude node refused the write scope\n")
                    return self._persist_failure(
                        state, started_at, stdout, stderr, 65,
                        "Claude node refused finalization under the signed write scope. "
                        "The recovery patch and worktree are preserved on the node.",
                        executor,
                    )
                deadline_at: int | None = None
                start_record = endpoint.get("start")
                if isinstance(start_record, dict):
                    expected_start = {
                        "task_id": state.task_id,
                        "attempt": state.attempt,
                        "payload_sha256": payload_sha256,
                    }
                    if any(
                        start_record.get(field) != expected
                        for field, expected in expected_start.items()
                    ):
                        acceptance_error = (
                            "the endpoint returned a start deadline for another execution"
                        )
                    else:
                        candidate = start_record.get("deadline_at")
                        if (
                            isinstance(candidate, int)
                            and not isinstance(candidate, bool)
                            and candidate > 0
                        ):
                            deadline_at = candidate
                        elif candidate is not None:
                            acceptance_error = (
                                "the endpoint returned a malformed start deadline"
                            )
                known_deadline = self.task(state.task_id).provider_start_deadline_at
                if known_deadline is not None and deadline_at not in (None, known_deadline):
                    acceptance_error = "the endpoint moved its immutable start deadline"
                    deadline_at = known_deadline
                if endpoint_state == "needs_finalize":
                    try:
                        self._record_provider_acceptance(
                            state, adapter, payload_sha256, status_result.stdout,
                            verify_existing=accepted,
                        )
                    except (ConflictError, ControlTransportError):
                        raise
                    except _PROOF_SHAPE_ERRORS as error:
                        if accepted:
                            return fail_invalid_accepted_status(
                                "finalization-proof", error
                            )
                        return self._defer_provider_start(
                            state, started_at, stdout, stderr, executor,
                            "invalid-binding",
                            "the Codex finalization acceptance proof was rejected "
                            f"({_proof_error_type(error)})",
                            deadline_at=deadline_at or known_deadline,
                        )
                    withhold_provider_transport(
                        b"[ai-link] verified Codex finalization binding; "
                        b"raw transport logs remain on the endpoint\n"
                    )
                    recovery = endpoint.get("recovery")
                    if not isinstance(recovery, dict):
                        return self._persist_failure(
                            state, started_at, stdout, stderr, 70,
                            "the Codex endpoint preserved work but returned no valid recovery "
                            "record; the remote marker/worktree must be salvaged by the owner",
                            executor,
                        )
                    try:
                        attempts = int(recovery.get("finalizer_attempts", 0))
                        changed = recovery.get("changed_paths")
                        generated = recovery.get("generated_paths")
                        if not isinstance(changed, list) or not isinstance(generated, list):
                            raise TypeError("path classifications are not bounded lists")
                        event = {
                            "attempt": state.attempt,
                            "lane": state.lane,
                            "work_preserved": recovery.get("work_preserved") is True,
                            "worktree": str(recovery["worktree"]),
                            "branch": str(recovery["branch"]),
                            "base": str(recovery["base"]),
                            "head": str(recovery["head"]),
                            "patch_sha256": str(recovery["patch_sha256"]),
                            "recovery_patch_complete": recovery.get(
                                "recovery_patch_complete"
                            ) is True,
                            "final_sha256": str(recovery["final_sha256"]),
                            "changed_path_count": len(changed),
                            "generated_path_count": len(generated),
                            "finalizer_attempts": attempts,
                        }
                        # The durable transition is recorded once. Polling may
                        # observe changing runner/attempt counters, but those
                        # mutable observations must not mutate an idempotency
                        # payload or overwrite the first recovery boundary.
                        if (state.finalization or {}).get("attempt") != state.attempt:
                            self._append(
                                state.task_id,
                                "codex_finalization_requested",
                                event,
                                f"codex-finalize:{state.attempt}",
                            )
                    except (AiLinkError, KeyError, TypeError, ValueError) as error:
                        return self._persist_failure(
                            state, started_at, stdout, stderr, 70,
                            "the Codex endpoint preserved work but its recovery record is "
                            "malformed "
                            f"({_proof_error_type(error)}); the remote marker/worktree "
                            "requires owner salvage",
                            executor,
                        )
                    if event["recovery_patch_complete"] is not True:
                        return self._persist_failure(
                            state, started_at, stdout, stderr, 70,
                            "the Codex implementation exceeded the bounded recovery patch; "
                            "the remote worktree is preserved for owner salvage",
                            executor,
                        )
                    # Old workers report claim failures without charging the
                    # retry budget. On new workers use only the bounded counter
                    # so prior queue timeouts cannot shorten the retry window.
                    broken_claim = recovery.get("last_finalizer_admission_error") == 70
                    failures = recovery.get("finalizer_admission_failures", 0)
                    legacy_exhausted = (
                        broken_claim and "finalizer_admission_counted" not in recovery
                        and isinstance(failures, int) and failures >= 2
                    )
                    if (attempts >= 2 or legacy_exhausted) and endpoint.get("running") is not True:
                        return self._persist_failure(
                            state, started_at, stdout, stderr, 70,
                            FINALIZER_ADMISSION_FAILURE if broken_claim else
                            "the bounded Codex finalizer exhausted two attempts; the remote "
                            "worktree is preserved and no third provider will be started",
                            executor,
                        )
                    if endpoint.get("running") is not True:
                        if adapter.provider == "claude":
                            try:
                                if not scope:
                                    raise AiLinkError(CLAUDE_WRITE_SCOPE_REQUIRED)
                                if (recovery.get("changed_paths_complete") is not True
                                        or type(recovery.get("changed_path_count")) is not int
                                        or recovery["changed_path_count"] != len(changed)
                                        or len(changed) > MAX_CHANGED_PATHS):
                                    raise AiLinkError("Claude recovery lacks complete changed-path evidence.")
                                if not changed_paths_within_scope(scope, changed):
                                    raise AiLinkError("Claude recovery paths exceed the authorized scope.")
                            except AiLinkError as error:
                                return self._persist_failure(
                                    state, started_at, stdout, stderr, 65,
                                    f"{error} The recovery patch and worktree are preserved on the node.",
                                    executor,
                                )
                        resumed = self._run(
                            executor,
                            adapter.start(
                                project,
                                state.task_id,
                                raw_packet,
                                attempt=attempt,
                                payload_sha256=payload_sha256,
                                write=True,
                                agent_capability=agent_capability,
                                execution_profile=state.packet.get(
                                    "execution_profile", "packet-review"
                                ),
                                model=state.packet.get("model"),
                                test_policy=state.packet.get("test_policy"),
                            ),
                            stdout,
                            stderr,
                        )
                        if resumed.exit_code != 0:
                            if adapter.provider == "claude":
                                try:
                                    self._raise_terminal_preflight_refusal(
                                        resumed.exit_code, resumed.stderr, state.packet,
                                    )
                                except AiLinkError as error:
                                    withhold_provider_transport(
                                        b"[ai-link] verified finalization binding; "
                                        b"the exact resume was refused\n"
                                    )
                                    return self._persist_failure(
                                        state, started_at, stdout, stderr, resumed.exit_code,
                                        f"{error}. The recovery patch and worktree are preserved on the node.",
                                        executor,
                                    )
                            return self._still_running(
                                state,
                                "the preserved Codex work is waiting for its bounded finalizer; "
                                "the exact resume was temporarily unavailable",
                            )
                    return self._still_running(
                        state,
                        "Codex produced useful uncommitted work; the exact worktree is preserved "
                        "and its bounded finalizer is running",
                    )
                if endpoint_state == "done":
                    # Completion can race the first manifest read. Retry once
                    # now before handing off to bounded transfer recovery.
                    fetched = self._run_result_frame(
                        executor,
                        adapter.fetch_manifest(project, state.task_id, attempt, payload_sha256, generation),
                        stdout,
                        stderr,
                        max_bytes=MAX_TRANSFER_BYTES,
                    )
                    if fetched.exit_code != 0 or not fetched.stdout.strip():
                        return self._park_terminal_transfer(
                            state, b"", fetched.exit_code,
                            MANIFEST_USAGE_DETAIL if _manifest_usage_error(fetched) else
                            "completed endpoint manifest is not readable; retry transfer only",
                        )
                elif endpoint_state in ("running", "finalizing"):
                    try:
                        self._record_provider_acceptance(
                            state, adapter, payload_sha256, status_result.stdout,
                            verify_existing=accepted,
                        )
                    except (ConflictError, ControlTransportError):
                        raise
                    except _PROOF_SHAPE_ERRORS as error:
                        if accepted:
                            return fail_invalid_accepted_status(
                                "acceptance-proof", error
                            )
                        return self._defer_provider_start(
                            state,
                            started_at,
                            stdout,
                            stderr,
                            executor,
                            "invalid-binding",
                            "the Codex endpoint returned a rejected acceptance proof "
                            f"({_proof_error_type(error)})",
                            deadline_at=deadline_at or known_deadline,
                        )
                    return self._still_running(
                        state,
                        "the Codex endpoint accepted the task and its persisted result is not ready yet",
                        running_poll_succeeded=endpoint_state == "running",
                    )
                if acceptance_error is not None:
                    return self._defer_provider_start(
                        state,
                        started_at,
                        stdout,
                        stderr,
                        executor,
                        "invalid-binding",
                        f"the Codex endpoint returned invalid start evidence: {acceptance_error}",
                        deadline_at=deadline_at or known_deadline,
                    )
                if endpoint_state == "crashed":
                    # The endpoint published a durable, classified start
                    # failure. Bounded and honest beats an eternal `running`.
                    failure = endpoint.get("start_failure")
                    failure = failure if isinstance(failure, dict) else {}
                    stated = _endpoint_stated_reason(failure)
                    if failure.get("classification") == "model-catalog":
                        # Only render the immutable packet binding, never raw endpoint text.
                        stated += " " + expected_codex_model(profile_for(state.packet), state.packet.get("model"))
                    if failure.get("retryable") is True:
                        cpu_reason = failure.get("reason", "")
                        if isinstance(cpu_reason, str):
                            cpu_reason = cpu_reason.removesuffix(" 75")
                        if (failure.get("classification") == "resources"
                                and self._provider_capacity_wait(cpu_reason)):
                            safe_detail = self._capacity_detail({"facts": {"resource_detail":
                                cpu_reason.removesuffix(" 75") if isinstance(cpu_reason, str) else ""}})
                            return self._defer_provider_start(
                                state, started_at, stdout, stderr, executor, "crashed",
                                safe_detail, capacity_wait=True,
                            )
                        return self._defer_provider_start(
                            state, started_at, stdout, stderr, executor, "crashed",
                            "the Codex start failed before acceptance and may be retried"
                            + stated,
                            deadline_at=known_deadline,
                        )
                    return self._defer_provider_start(
                        state,
                        started_at,
                        stdout,
                        stderr,
                        executor,
                        "crashed",
                        "the Codex endpoint durably failed to start this attempt before "
                        "acceptance" + stated,
                        deadline_at=known_deadline,
                        force_reconcile=True,
                    )
                if endpoint_state == "starting" and endpoint.get("admission") == "waiting":
                    # The endpoint owns the queue timeout. Keep the existing
                    # pre-acceptance event schema for rollback replay.
                    return self._defer_provider_start(
                        state, started_at, stdout, stderr, executor, "starting",
                        PRO_PROVIDER_QUEUE_DETAIL, capacity_wait=True,
                    )
                if (endpoint_state in ("prepared", "absent") and not accepted
                        and started.transport_wait and not started.process_started
                        and (self._clock() - parse_iso(self.task(state.task_id).session["started_at"],
                                                       "session.started_at")).total_seconds()
                        < PROVIDER_START_PAUSE_SECONDS):
                    # This start never left the coordinator: the pause belongs
                    # to the host, so it is not an error of the attempt.
                    return self._still_running(
                        state, "the Codex start waits for the shared host transport cooldown"
                    )
                if endpoint_state in ("prepared", "starting"):
                    return self._defer_provider_start(
                        state, started_at, stdout, stderr, executor, endpoint_state,
                        ("the Codex endpoint has prepared this attempt but published no "
                        "acceptance yet"
                        if endpoint_state == "prepared"
                        else "the Codex start is still admitting and has published no "
                        "acceptance yet") + "; " + _transport_failure_detail(
                            self.effective_target_host(state), started
                        ),
                        deadline_at=deadline_at or known_deadline,
                    )
                if endpoint_state == "absent":
                    if accepted:
                        withhold_provider_transport(
                            b"[ai-link] accepted Codex attempt is absent; "
                            b"raw transport logs remain on the endpoint\n"
                        )
                        return self._persist_failure(
                            state, started_at, stdout, stderr, 70,
                            "the Codex endpoint lost the attempt it had already "
                            "accepted; the execution is absent",
                            executor,
                        )
                    if started.exit_code != 0 or bound:
                        return self._defer_provider_start(
                            state, started_at, stdout, stderr, executor, "ambiguous",
                            "the Codex start had an ambiguous transport failure and the "
                            "endpoint has no record of it",
                            deadline_at=known_deadline,
                        )
                    withhold_provider_transport(
                        b"[ai-link] unaccepted Codex attempt is absent; "
                        b"raw transport logs remain on the endpoint\n"
                    )
                    return self._persist_failure(
                        state, started_at, stdout, stderr, fetched.exit_code or started.exit_code,
                        "the Codex endpoint has no record of this task; the accepted "
                        "execution is absent",
                        executor,
                    )
            # A malformed manifest stays in transfer handling so the
            # provider is never relaunched over incomplete result evidence.
            try:
                if len(fetched.stdout) > MAX_MANIFEST_BYTES:
                    parse_terminal_json_frame(
                        fetched.stdout, what="codex result manifest", maximum=MAX_TRANSFER_BYTES,
                    )
                    raise AiLinkError("codex result manifest exceeds its bound")
                manifest = TerminalManifest.parse(
                    fetched.stdout,
                    task_id=state.task_id,
                    attempt=attempt,
                    generation=generation,
                    packet_sha256=payload_sha256,
                )
                if pushed is not None:
                    pushed.validate_layout()

                def fetch(name, offset, length):
                    if pushed is not None:
                        return pushed.fetch(name, offset, length)
                    return self._fetch_result_chunk(
                        executor,
                        adapter.fetch_chunk(
                            project, state.task_id, attempt, payload_sha256,
                            generation, name, offset, length,
                        ),
                        length,
                    )

                transferred: dict[str, Any] = {}
                for descriptor in manifest.files:
                    if descriptor.name == "patch" and not write:
                        if descriptor.bytes:
                            withhold_provider_transport(b"[ai-link] read-only result unexpectedly carries a patch\n")
                            return self._persist_failure(
                                state, started_at, stdout, stderr, 70,
                                "read-only result unexpectedly carries a patch; remote work preserved", executor,
                            )
                        continue
                    if descriptor.name == "patch" and descriptor.bytes:
                        spool_dir = secure_dir(self.store.root / "transfer-spool")
                        require_storage_space(spool_dir, 3 * descriptor.bytes)
                        spool = spools.enter_context(tempfile.TemporaryFile(dir=spool_dir))
                        stream_file(descriptor, fetch, spool)
                        spool.flush()
                        transferred[descriptor.name] = FileArtifact("result.patch", spool,
                                                                    descriptor.sha256, descriptor.bytes)
                    else:
                        transferred[descriptor.name] = assemble_file(descriptor, fetch)
                    if descriptor.name == "meta":
                        # The manifest requires metadata first. Reject a
                        # wrong identity before downloading a large patch.
                        try:
                            early_meta = json.loads(transferred["meta"].decode("utf-8"))
                            if not isinstance(early_meta, dict):
                                raise AiLinkError("terminal metadata is not a JSON object")
                            adapter.verify_endpoint_identity(
                                early_meta, task_id=state.task_id, attempt=attempt,
                                payload_sha256=payload_sha256,
                                execution_profile=state.packet.get("execution_profile", "packet-review"),
                                model=state.packet.get("model"),
                            )
                        except ConflictError:
                            raise
                        except _PROOF_SHAPE_ERRORS as error:
                            withhold_provider_transport(
                                b"[ai-link] rejected invalid remote result identity; "
                                b"raw transport logs remain on the endpoint\n"
                            )
                            return self._persist_failure(
                                state, started_at, stdout, stderr, 70,
                                "the Codex result identity proof was rejected "
                                f"({_proof_error_type(error)})", executor,
                            )
                # ``meta`` is the sole JSON semantic boundary.  Every
                # artifact stays byte-exact until its individual consumer.
                meta_bytes = transferred["meta"]
                meta = json.loads(meta_bytes.decode("utf-8"))
                if not isinstance(meta, dict):
                    raise AiLinkError("terminal metadata is not a JSON object")
                payload_json = {"meta": meta, **{
                    key: value for key, value in transferred.items() if key != "meta"
                }}
            except (ConflictError, ControlTransportError):
                # A ledger CAS conflict is never malformed provider evidence,
                # even when it arises from a chunk callback or parser helper.
                raise
            except Exception as error:
                spools.close()  # Free partial patch bytes before any ledger write.
                if pushed is not None:
                    self.pushed_results.ignore(
                        state.task_id, str(error) if isinstance(error, PushedResultError) else "transfer-failure",
                    )
                if str(error) == "codex result manifest exceeds its bound":
                    withhold_provider_transport(
                        b"[ai-link] rejected oversized Codex terminal manifest; "
                        b"raw transport logs remain on the endpoint\n"
                    )
                    return self._persist_failure(
                        state, started_at, stdout, stderr, 70,
                        "the Codex endpoint published an oversized terminal manifest",
                        executor,
                    )
                # A valid terminal endpoint receipt must survive a broken
                # transfer. Do not relaunch the provider; this attempt is kept
                # in place for transfer-only reconciliation.
                live = live_accepted_provider(
                    "the exact accepted Codex provider is still running after an incomplete result; polling continues",
                    park_unprovable=True,
                )
                if live is not None:
                    return live
                # The status probe above appended another pre-identity frame.
                # Erase both frames and persist only a fixed classification;
                # _park_terminal_transfer retains a content hash, never bytes.
                withhold_provider_transport(
                    b"[ai-link] terminal result transfer failed before identity "
                    b"verification; raw transport logs remain on the endpoint\n"
                )
                return self._park_terminal_transfer(
                    state, fetched.stdout, fetched.exit_code,
                    "terminal result transfer failed before identity verification",
                )
            meta = payload_json.get("meta") or {}
            try:
                adapter.verify_endpoint_identity(
                    meta,
                    task_id=state.task_id,
                    attempt=attempt,
                    payload_sha256=payload_sha256,
                    execution_profile=state.packet.get(
                        "execution_profile", "packet-review"
                    ),
                    model=state.packet.get("model"),
                )
            except ConflictError:
                raise
            except _PROOF_SHAPE_ERRORS as error:
                withhold_provider_transport(
                    b"[ai-link] rejected invalid remote result identity; "
                    b"raw transport logs remain on the endpoint\n"
                )
                return self._persist_failure(
                    state, started_at, stdout, stderr, 70,
                    "the Codex result identity proof was rejected "
                    f"({_proof_error_type(error)})",
                    executor,
                )
            # A persisted result is the strongest acceptance evidence there is.
            try:
                self._record_provider_acceptance(
                    state, adapter, payload_sha256, canonical_json(meta)
                )
            except (ConflictError, ControlTransportError):
                raise
            except _PROOF_SHAPE_ERRORS as error:
                return self._defer_provider_start(
                    state,
                    started_at,
                    stdout,
                    stderr,
                    executor,
                    "invalid-binding",
                    "the persisted Codex result has no exact acceptance binding "
                    f"({_proof_error_type(error)})",
                    deadline_at=self.task(state.task_id).provider_start_deadline_at,
                    force_reconcile=True,
                )
            terminal_receipt.extend(hashlib.sha256(canonical_json(meta)).digest())
            # The remote endpoint response and the transport command line carry
            # capability/acceptance material used to authenticate this exact
            # poll.  They are control-plane evidence, not provider output.  A
            # successful identity check above is the boundary: retain raw logs
            # on the protected endpoint, and publish only a fixed marker plus
            # the separately verified final text/artifacts to the result CAS.
            # This also prevents our own credential scanner from quarantining a
            # legitimate result because it saw AI-Link's acceptance token.
            withhold_provider_transport(VERIFIED_PRO_STDOUT)
            final_bytes = payload_json.get("final") or b""
            if not isinstance(final_bytes, bytes):
                return self._park_terminal_transfer(
                    state, fetched.stdout, fetched.exit_code,
                    "terminal final message was not preserved by the transport",
                )
            try:
                final_text = final_bytes.decode("utf-8")
            except UnicodeDecodeError as error:
                return self._park_terminal_transfer(
                    state, fetched.stdout, fetched.exit_code,
                    f"terminal final message is not UTF-8: {error}",
                )
            raw_exit_code = int(meta.get("exit_code", 1))
            exit_code = raw_exit_code
            if meta.get("state") in {"failed", "crashed"} and exit_code == 0:
                exit_code = 70  # Endpoint failure cannot become read-only success.
            policy_reason = (CODEX_CYBER_POLICY_REASON
                             if final_text.startswith(CODEX_CYBER_POLICY_REASON) else None)
            if adapter.provider == "claude" and raw_exit_code == CLAUDE_MODEL_UNAVAILABLE:
                policy_reason = claude_model_refusal(state.packet.get("model", CLAUDE_MODEL))
            if final_bytes and (exit_code != 0 or meta.get("state") == "failed"):
                # Failure summaries may replace final_text below. Preserve the
                # identity-verified executor message through the same artifact API.
                artifacts.append(Artifact("executor-final.txt", final_bytes))
            if write:
                patch_bytes = payload_json.get("patch") or b""
                agent_bytes = payload_json.get("agent_result") or b""
                if not isinstance(patch_bytes, (bytes, FileArtifact)) or not isinstance(agent_bytes, bytes):
                    return self._park_terminal_transfer(
                        state, fetched.stdout, fetched.exit_code,
                        "terminal artifact bytes were not preserved by the transport",
                    )
                def patch_artifact(name):
                    return (replace(patch_bytes, path=name) if isinstance(patch_bytes, FileArtifact)
                            else Artifact(name, patch_bytes))
                patch_digest = (next(item.sha256 for item in manifest.files if item.name == "patch")
                                if isinstance(patch_bytes, FileArtifact) else hashlib.sha256(patch_bytes).hexdigest())
                failure_reason = policy_reason
                if exit_code == 70 and meta.get("finalizer_admission_error") == 70:
                    failure_reason = FINALIZER_ADMISSION_FAILURE
                if exit_code != 0 and failure_reason:
                    # Keep the work even if the provider left a stale result.
                    if agent_bytes:
                        artifacts.append(Artifact("result.json", agent_bytes))
                    return self._persist_failure(
                        state, started_at, stdout, stderr, exit_code,
                        failure_reason, executor,
                        artifacts=[*artifacts, patch_artifact("preserved-work.patch")]
                        if patch_bytes else artifacts,
                    )
                if meta.get("state") == "crashed":
                    # An identity-bound endpoint crash has no successful write
                    # contract to verify. Keep its evidence without calling the
                    # absent model result a protocol violation.
                    if agent_bytes:
                        artifacts.append(Artifact("result.json", agent_bytes))
                    return self._persist_failure(
                        state, started_at, stdout, stderr, exit_code,
                        _codex_crash_summary(final_bytes, raw_exit_code), executor,
                        artifacts=[*artifacts, patch_artifact("preserved-work.patch")]
                        if patch_bytes else artifacts,
                    )
                agent_parsed = None
                if agent_bytes:
                    artifacts.append(Artifact("result.json", agent_bytes))
                    try:
                        agent_parsed = parse_result_file(
                            agent_bytes,
                            task_id=state.task_id,
                            packet_sha256=state.packet_sha256,
                            mode=state.mode,
                            generation=generation,
                        )
                    except ConflictError:
                        raise
                    except AiLinkError as error:
                        live = live_accepted_provider(
                            "the exact accepted Codex provider is still running after an invalid protocol result; polling continues"
                        )
                        if live is not None:
                            return live
                        return self._persist_failure(
                            state, started_at, stdout, stderr, 70,
                            "the Codex protocol result is invalid "
                            f"({_proof_error_type(error)})",
                            executor,
                            artifacts=[*artifacts, patch_artifact("preserved-work.patch")]
                            if patch_bytes else artifacts,
                        )

                # A successfully finalized endpoint result is the mechanical
                # authority for a write.  A provider can leave a stale
                # question/failure in result.json even though the finalizer
                # subsequently produced and verified the exact scoped commit.
                # Real questions still surface normally when the endpoint did
                # not finish a successful write.
                endpoint_completed_write = (
                    meta.get("state") == "done" and exit_code == 0
                )
                if (
                    agent_parsed
                    and agent_parsed["status"] in {"question", "failed"}
                    and not endpoint_completed_write
                ):
                    if patch_bytes:
                        artifacts.append(
                            patch_artifact("preserved-work.patch")
                        )
                    parsed = {**agent_parsed, "remote_verified": True}
                    if meta.get("state") == "failed" or exit_code != 0:
                        # A stale question file cannot turn a crashed provider
                        # into a successful wait (or raise its question again).
                        report = (
                            f"Endpoint returned exit {raw_exit_code}. "
                            "See result.json and executor-final.txt. "
                            "Executor reported failure (reason not independently verified):\n"
                            + agent_parsed["report"]
                            if agent_parsed["status"] == "failed" and agent_parsed["report"].strip()
                            else _codex_crash_summary(final_bytes, raw_exit_code)
                        )
                        parsed = {**parsed, "status": "failed",
                                  "exit_code": int(exit_code or 70), "report": report}
                    final_text = parsed["report"]
                    exit_code = int(parsed["exit_code"])
                else:
                    try:
                        adapter.verify_write_result(
                            meta, base_sha=state.packet["base_sha"],
                            scope=state.packet["scope"] if adapter.provider == "claude" else None,
                        )
                    except ConflictError:
                        raise
                    except AiLinkError as error:
                        live = live_accepted_provider(
                            "the exact accepted Codex provider is still running while write verification is incomplete; polling continues"
                        )
                        if live is not None:
                            return live
                        failure_artifacts = []
                        if patch_bytes:
                            failure_artifacts.append(
                                patch_artifact("rejected-result.patch")
                            )
                        return self._persist_failure(
                            state, started_at, stdout, stderr,
                            int(raw_exit_code or 70),
                            ("the Codex write result failed verification "
                             f"({_proof_error_type(error)})"
                             + f"; AI-Link result exit {int(raw_exit_code or 70)}"
                             + "; " + _codex_crash_summary(final_bytes, raw_exit_code, verification=True)
                             + ("; changed files exceed the authorized scope" if meta.get("scope_ok") is False else "")
                             + ("; executor authentication/permission failure (exit 77)" if raw_exit_code == 77 else "")),
                            executor,
                            artifacts=[*artifacts, *failure_artifacts],
                        )
                    if patch_digest != meta.get(
                        "diff_sha256"
                    ):
                        live = live_accepted_provider(
                            "the exact accepted Codex provider is still running while patch bytes are incomplete; polling continues"
                        )
                        if live is not None:
                            return live
                        return self._persist_failure(
                            state, started_at, stdout, stderr, 70,
                            "the Codex patch bytes differ from the endpoint digest",
                            executor,
                            artifacts=[*artifacts, patch_artifact("rejected-result.patch")]
                            if patch_bytes else artifacts,
                        )
                    if agent_parsed and agent_parsed["status"] == "completed":
                        expected = {
                            "commit": meta.get("commit"),
                            "branch": meta.get("branch"),
                            "diff_sha256": meta.get("diff_sha256") or None,
                        }
                        actual = {key: agent_parsed.get(key) for key in expected}
                        if actual != expected and not endpoint_completed_write:
                            live = live_accepted_provider(
                                "the exact accepted Codex provider is still running while its protocol result is incomplete; polling continues"
                            )
                            if live is not None:
                                return live
                            return self._persist_failure(
                                state, started_at, stdout, stderr, 70,
                                "the Codex protocol result does not name the verified commit",
                                executor,
                                artifacts=[*artifacts, patch_artifact("preserved-work.patch")]
                                if patch_bytes else artifacts,
                            )
                        elif actual != expected:
                            # Git evidence and the exact patch digest were verified
                            # above. Model-written identifiers can predate finalization.
                            # Preserve the report, but publish only endpoint identities.
                            final_text = (
                                f"The Codex endpoint verified the completed scoped commit {meta.get('commit')}. "
                                "Provider-reported commit/branch/digest were stale; "
                                "the published result uses verified endpoint metadata.\n\n"
                                + (agent_parsed.get("report") or final_text or "")
                            )
                    elif agent_parsed:
                        final_text = (
                            "The Codex endpoint verified the completed scoped commit "
                            f"{meta.get('commit')}."
                        )
                    if patch_bytes:
                        artifacts.append(patch_artifact("result.patch" if exit_code == 0 else "preserved-work.patch"))
                    if exit_code != 0:
                        return self._persist_failure(
                            state, started_at, stdout, stderr, exit_code,
                            ("Codex executor reported authentication/permission failure (exit 77)."
                             if meta.get("exit_code") == 77 else "Codex run failed; unfinished work preserved."),
                            executor, artifacts=artifacts,
                        )
                    parsed = {
                        "status": "completed" if exit_code == 0 else "failed",
                        "commit": meta.get("commit"),
                        "branch": meta.get("branch"),
                        "diff_sha256": meta.get("diff_sha256") or None,
                        "report": final_text or "the Codex endpoint returned no final message",
                        "questions": [],
                        "worker_receipts": [],
                        "exit_code": exit_code,
                        "remote_verified": True,
                        "changed_paths": sorted(meta.get("changed_paths") or []),
                        "tests": list((agent_parsed or {}).get("tests") or []),
                    }
                    final_text = parsed["report"]
            elif exit_code != 0:
                return self._persist_failure(
                    state, started_at, stdout, stderr, exit_code,
                    policy_reason or ("Codex executor reported authentication/permission failure (exit 77)."
                     if meta.get("exit_code") == 77
                     else "the Codex run finished with a non-zero exit"), executor,
                    artifacts=artifacts,
                )
            else:
                # The identity-bound read-only endpoint cannot mutate the
                # repository. Give new inherited roots/children the same exact
                # structured provenance contract as implementations.
                parsed = {
                    "status": "completed",
                    "commit": None,
                    "branch": None,
                    "diff_sha256": None,
                    "report": final_text or "the Codex endpoint returned no final message",
                    "questions": [],
                    "worker_receipts": [],
                    "exit_code": exit_code,
                    "changed_paths": [],
                    "tests": [],
                }
                final_text = parsed["report"]

        elif self._agent_boundary(lane, "grok"):
            adapter = GrokAdapter(COORDINATOR)
            workdir = self.execution_workdir(state)
            envelope = managed_generation_envelope(state, memory, generation)
            answers = managed_generation_answers(state)
            session_generation = (
                int(state.session.get("result_generation", 1))
                if state.session is not None
                else 0
            )
            if session_generation > generation:
                raise AiLinkError("managed Grok session is ahead of task results")
            needs_generation_start = session_generation < generation
            if needs_generation_start:
                health = self._run(executor, adapter.kz_health(), stdout, stderr)
                condition = adapter.classify_health_output(
                    health.exit_code, health.stdout, health.stderr
                )
                if condition.classification != "ok":
                    return self._defer(
                        state, adapter, condition, stdout, stderr, started_at, executor
                    )
            review_operands = expected_operands(
                self.task(state.task_id), self.registry, "prepare-review"
            )
            prepared = self._run(
                executor,
                adapter.prepare_kz_review(
                    self._kz_capability(
                        self.task(state.task_id), "prepare-review", review_operands
                    ),
                    review_operands,
                ),
                stdout,
                stderr,
            )
            if prepared.exit_code != 0:
                return self._still_running(
                    state, f"{COORDINATOR_LABEL} Grok exact-base review context is temporarily unavailable"
                )
            run_operands = [str(workdir), state.task_id, str(state.attempt), str(generation)]
            session_id = managed_session_id(state, generation)
            if not needs_generation_start and answers:
                self._record_managed_generation_answers(
                    state, session_id, generation, answers
                )
                state = self.task(state.task_id)
            result = self._run(
                executor,
                adapter.kz_run(
                    self._kz_capability(
                        self.task(state.task_id), "grok-run", run_operands, envelope
                    ),
                    workdir,
                    state.task_id,
                    state.attempt,
                    generation,
                    envelope,
                ),
                stdout,
                stderr,
            )
            if result.exit_code == 66:
                return self._still_running(
                    state, "the exact managed Grok process is still running"
                )
            if result.exit_code != 0:
                return self._persist_failure(
                    state, started_at, stdout, stderr, result.exit_code,
                    f"managed {COORDINATOR_LABEL} Grok failed inside the read-only provider boundary",
                    executor,
                )
            if needs_generation_start:
                try:
                    running = self._managed_kz_running_receipt(
                        result.stdout, state, session_id, generation
                    )
                except AiLinkError as error:
                    return self._persist_failure(
                        state, started_at, stdout, stderr, 70, str(error), executor
                    )
                if running:
                    self._append(
                        state.task_id,
                        "session_started",
                        {
                            "adapter": adapter.name,
                            "session_id": session_id,
                            "workdir": str(workdir),
                            "plan_sha256": plan.sha256(),
                            "executor": executor.name,
                            "result_generation": generation,
                        },
                        f"session:{state.claims}:generation-{generation}",
                    )
                    if answers:
                        self._record_managed_generation_answers(
                            self.task(state.task_id), session_id, generation, answers
                        )
                    return self._still_running(
                        self.task(state.task_id),
                        "the exact managed Grok process is broker-bound and running",
                    )
                if executor.name != "fake":
                    return self._persist_failure(
                        state, started_at, stdout, stderr, 70,
                        f"managed {COORDINATOR_LABEL} Grok returned no process-bound start receipt",
                        executor,
                    )
                self._append(
                    state.task_id,
                    "session_started",
                    {
                        "adapter": adapter.name, "session_id": session_id,
                        "workdir": str(workdir), "plan_sha256": plan.sha256(),
                        "executor": executor.name,
                        "result_generation": generation,
                    },
                    f"session:{state.claims}:generation-{generation}",
                )
                if answers:
                    self._record_managed_generation_answers(
                        self.task(state.task_id), session_id, generation, answers
                    )
            try:
                parsed = parse_result_file(
                    result.stdout,
                    task_id=state.task_id,
                    packet_sha256=state.packet_sha256,
                    mode=state.mode,
                    generation=generation,
                )
            except AiLinkError as error:
                return self._persist_failure(
                    self.task(state.task_id), started_at, stdout, stderr, 70,
                    f"managed {COORDINATOR_LABEL} Grok returned an invalid trusted result: {error}",
                    executor,
                )
            final_text = parsed["report"]
            exit_code = parsed["exit_code"]
            artifacts.append(Artifact("result.json", result.stdout))

        elif self._remote_read_endpoint(lane) or self._lane_agent(lane) == "grok":
            remote = self._remote_read_endpoint(lane)
            adapter = (self._read_agent_adapter(lane) if remote
                       else GrokAdapter(self._lane_host(lane)))
            envelope = build_envelope(
                state.packet, memory, state.packet_sha256, generation
            )

            if remote:
                payload_sha256 = hashlib.sha256(envelope).hexdigest()
                attempt = state.attempt
                accepted = bool(state.session and state.session.get("adapter") == adapter.name)
                started = CommandOutcome(0)
                if not accepted:
                    health = self._run(executor, adapter.remote_health(), stdout, stderr)
                    if health.exit_code != 0:
                        return self._still_running(
                            state,
                            f"the {adapter.display} endpoint is temporarily unreachable; the task remains durable",
                        )
                    condition = adapter.health_from_endpoint(health.stdout)
                    if condition.classification != "ok":
                        return self._defer(state, adapter, condition, stdout, stderr, started_at, executor)
                    self._append(
                        state.task_id,
                        "session_started",
                        {
                            "adapter": adapter.name,
                            "session_id": state.task_id,
                            "workdir": adapter.host,
                            "plan_sha256": plan.sha256(),
                            "executor": executor.name,
                        },
                        f"session:{state.claims}",
                    )
                    started = self._run(
                        executor,
                        adapter.start(
                            state.task_id,
                            envelope,
                            attempt=attempt,
                            payload_sha256=payload_sha256,
                        ),
                        stdout,
                        stderr,
                    )
                fetched = self._run(
                    executor,
                    adapter.fetch(state.task_id, attempt, payload_sha256),
                    stdout,
                    stderr,
                )
                if fetched.exit_code != 0 or not fetched.stdout.strip():
                    status_result = self._run(
                        executor,
                        adapter.remote_status(state.task_id, attempt, payload_sha256),
                        stdout,
                        stderr,
                    )
                    if status_result.exit_code != 0:
                        return self._still_running(
                            state,
                            f"the {adapter.display} endpoint could not be polled; its durable task remains running",
                        )
                    endpoint = adapter.parse_endpoint_json(status_result.stdout, f"{adapter.agent} status")
                    endpoint_state = str(endpoint.get("state", ""))
                    if endpoint_state in ("running", "done"):
                        return self._still_running(
                            state,
                            f"the {adapter.display} endpoint accepted the task and its persisted result is not ready yet",
                        )
                    if endpoint_state == "absent":
                        if accepted:
                            retried = self._run(
                                executor,
                                adapter.start(
                                    state.task_id,
                                    envelope,
                                    attempt=attempt,
                                    payload_sha256=payload_sha256,
                                ),
                                stdout,
                                stderr,
                            )
                            return self._still_running(
                                state,
                                f"{adapter.display} has no record of the accepted task; idempotent start was retried"
                                if retried.exit_code == 0
                                else f"{adapter.display} has no record of the accepted task; start retry is deferred",
                            )
                        if started.exit_code != 0:
                            return self._still_running(
                                state,
                                f"{adapter.display} start had an ambiguous transport failure; the idempotent request will be retried",
                            )
                        return self._persist_failure(
                            state, started_at, stdout, stderr, fetched.exit_code,
                            f"the {adapter.display} endpoint authoritatively reports that the accepted task is absent", executor,
                        )
                payload_json = adapter.parse_endpoint_json(fetched.stdout, f"{adapter.agent} get")
                meta = payload_json.get("meta") or {}
                adapter.verify_endpoint_identity(
                    meta,
                    task_id=state.task_id,
                    attempt=attempt,
                    payload_sha256=payload_sha256,
                )
                exit_code = int(meta.get("exit_code", 1))
                text = str(payload_json.get("stdout") or "")
                errors = str(payload_json.get("stderr") or "")
                stdout.extend(text.encode("utf-8"))
                stderr.extend(errors.encode("utf-8"))
                condition, structured = adapter.interpret(
                    exit_code, text.encode("utf-8"), errors.encode("utf-8")
                )
            else:
                version = self._run(executor, adapter.version_probe(), stdout, stderr)
                adapter.negotiate(version.text())
                probe = self._run(executor, adapter.no_auto_update_probe(), stdout, stderr)
                adapter.probe_no_auto_update(probe_exit_code=probe.exit_code)
                auth = self._run(executor, adapter.auth_probe(), stdout, stderr)
                condition = adapter.classify_health_output(auth.exit_code, auth.stdout, auth.stderr)
                if condition.classification != "ok":
                    return self._defer(state, adapter, condition, stdout, stderr, started_at, executor)
                result = self._run(
                    executor, adapter.run_task(envelope.decode("utf-8")), stdout, stderr
                )
                exit_code = result.exit_code
                condition, structured = adapter.interpret(
                    exit_code, result.stdout, result.stderr
                )

            if condition.classification not in ("ok", "task"):
                return self._defer(state, adapter, condition, stdout, stderr, started_at, executor)
            final_text = str((structured or {}).get("text") or "") or "the provider returned no text"
            parsed = {
                "status": "completed" if condition.classification == "ok" else "failed",
                "commit": None,
                "branch": None,
                "diff_sha256": None,
                "report": final_text,
                "questions": [],
                "worker_receipts": [],
                "exit_code": exit_code,
                "changed_paths": [],
                "tests": [],
            }

        else:
            adapter = HeavyWorkerAdapter(lane, route=self.execution_route(state))
            command = adapter.run_command(state.packet["prompt"])
            request = self.receipts.request(
                adapter.worker, command.argv, state.packet["prompt"].encode("utf-8")
            )
            self._append(
                state.task_id,
                "worker_run_requested",
                request.to_payload(),
                f"workerreq:{state.claims}",
            )
            worker_started = now_iso()
            result = self._run(executor, command, stdout, stderr)
            receipt = self.receipts.sign(
                request,
                started_at=worker_started,
                finished_at=now_iso(),
                exit_code=result.exit_code,
                output=result.stdout,
            )
            self._append(
                state.task_id,
                "worker_receipt_recorded",
                self.receipts.to_payload(receipt),
                f"workerreceipt:{state.claims}",
            )
            exit_code = result.exit_code
            final_text = result.text()
            parsed = {
                "status": "completed" if exit_code == 0 else "failed",
                "commit": None,
                "branch": None,
                "diff_sha256": None,
                "report": final_text or f"heavy exited {exit_code}",
                "questions": [],
                "worker_receipts": [request.challenge_id],
                "exit_code": exit_code,
            }
            final_text = parsed["report"]

        if parsed and parsed["status"] == "question":
            # A run that stopped on a question is still a result worth reading:
            # `ai-link get` should show what was asked, not only the report.
            final_text = final_text + "\n\nOpen questions for the owner:\n" + "\n".join(
                f"- ({question['kind']}) {question['text']}" for question in parsed["questions"]
            )

        # A result can be durably recorded immediately before the terminal
        # ledger event loses its reply.  In that case ``generation`` names the
        # already-frozen ResultStore entry; reuse it and its idempotency key
        # instead of manufacturing a second result for the same provider run.
        current = self.task(state.task_id)
        if (
            self._agent_boundary(lane)
            and state.mode in {"ask", "review"}
        ):
            lane_results = sorted(
                kz_lane_results(current),
                key=lambda item: current.result_seq[item["result_id"]],
            )
            index = (
                result_global_index(current, lane_results[generation - 1])
                if generation <= len(lane_results)
                else self._next_result_index(state.task_id)
            )
        else:
            index = (
                generation
                if generation <= len(current.results)
                else self._next_result_index(state.task_id)
            )
        self._assert_active_execution(state.task_id)
        if exit_code != 0 or (parsed and parsed["status"] == "failed"):
            artifacts = self._with_coordinator_messages(state.task_id, artifacts)
        completed = bool(parsed and parsed["status"] == "completed")
        provenance = dict(
            base_sha=state.packet["base_sha"] if completed else None,
            result_sha=((parsed.get("commit") if state.mode == "implement" else None)
                        or state.packet["base_sha"]) if completed else None,
            changed_paths=(parsed.get("changed_paths") or []) if completed and state.mode == "implement" else [],
            tests=(parsed.get("tests") or []) if completed else [],
        )
        try:
            _validate_provenance(**provenance, artifacts=[])
        except AiLinkError:
            # A bad provider proof must not discard already retrieved bytes.
            # Storage/IO failures still propagate; they are not a saved result.
            return self._persist_failure(
                state, started_at, stdout, stderr, 70,
                "result provenance validation failed; work preserved for recovery", executor,
                artifacts=[replace(item, path="preserved-work.patch")
                           if item.path == "result.patch" else item for item in artifacts],
            )
        payload = self.results.persist(
            task_id=state.task_id,
            attempt=state.attempt,
            index=index,
            lane=lane,
            executor=executor.name,
            model=_result_model(state),
            execution_profile=state.packet.get(
                "execution_profile", "packet-review"
            ),
            exit_code=exit_code,
            started_at=started_at,
            finished_at=now_iso(),
            prompt_sha256=state.packet["prompt_sha256"],
            stdout=bytes(stdout),
            stderr=bytes(stderr),
            final=final_text,
            artifacts=artifacts,
            **provenance,
        )
        record = self._append(state.task_id, "run_result_recorded", payload, f"result:{index}")
        delivery.recorded_at = record.get("recorded_at") if isinstance(record, dict) else None

        if parsed and parsed["status"] == "question":
            for index, question in enumerate(parsed["questions"]):
                identifier = question_id(question["text"], f"{state.task_id}:{state.attempt}:{index}")
                self._append(
                    state.task_id,
                    "question_raised",
                    {
                        "question_id": identifier,
                        "text": question["text"],
                        "asked_by": state.active_provider_identity()[0],
                        "kind": question["kind"],
                    },
                    f"question:{identifier}",
                )
            return ExecutionOutcome(
                state.task_id, "waiting", payload["result_id"], exit_code,
                "the task is waiting for an owner answer",
            )

        if parsed and parsed["status"] == "failed":
            self._fail(
                state.task_id,
                parsed["report"][:4096],
                stage="task-reported",
                exit_code=exit_code,
                result_id=payload["result_id"],
            )
            return ExecutionOutcome(
                state.task_id, "failed", payload["result_id"], exit_code,
                "the task reported failure",
            )

        report = parsed["report"] if parsed else final_text
        self._append(
            state.task_id,
            "task_completed",
            {
                "result_id": payload["result_id"],
                "result_sha": (
                    parsed["commit"]
                    if parsed and state.mode == "implement"
                    else state.packet["base_sha"]
                ),
                "branch": parsed["branch"] if parsed and state.mode == "implement" else None,
                "diff_sha256": (
                    parsed["diff_sha256"]
                    if parsed and state.mode == "implement"
                    else None
                ),
                "report_sha256": sha256_text(report),
                "exit_code": exit_code,
                "memory_disclosure": memory.disclosure()[:1024],
                "receipt_ids": list(parsed["worker_receipts"]) if parsed else [],
                "provenance": payload.get("provenance"),
            },
            f"complete:{state.claims}",
        )
        self._ensure_terminal_cleanup_requested(state.task_id)
        return ExecutionOutcome(
            state.task_id, "completed", payload["result_id"], exit_code, "result persisted",
        )

    @staticmethod
    def _remote_state(outcome: CommandOutcome, adapter: Any, what: str) -> str:
        """`running`, `done` or `absent`, from an endpoint's status verb.

        An unreadable answer is treated as `running`, deliberately. The cost of
        polling a finished job again is one extra call; the cost of calling a
        live job absent is a duplicate run or a lost result.
        """
        if outcome.exit_code != 0:
            return "running"
        try:
            payload = adapter.parse_endpoint_json(outcome.stdout, what)
        except AiLinkError:
            return "running"
        reported = payload.get("state")
        if reported in ("running", "done", "absent"):
            return str(reported)
        return "running"

    def _defer(
        self,
        state: TaskState,
        adapter: Any,
        condition: Any,
        stdout: bytearray,
        stderr: bytearray,
        started_at: str,
        executor: Executor,
    ) -> ExecutionOutcome:
        """A provider condition, not a task failure.

        The host goes into bounded backoff, the attempt is refunded, and the task
        returns to its queue. If the owner pre-approved a compatible fallback and
        the policy allows one for this mode, it moves; otherwise it waits, or it
        asks, exactly as the policy says.
        """
        consecutive = (
            sum(
                1
                for entry in state.deferrals
                if entry["host"] == adapter.host
                and entry["classification"] == condition.classification
            )
            + 1
        )
        seconds = condition.retry_after_seconds
        until = (
            self._clock() + dt.timedelta(seconds=seconds)
            if seconds
            else cooldown_until(self._clock(), condition.classification, consecutive)
        )
        detail = (
            f"{adapter.provider} on {adapter.host} is unavailable: "
            f"{condition.classification}"
            + (f" ({condition.matched})" if condition.matched else "")
        )

        index = self._next_result_index(state.task_id)
        self._assert_active_execution(state.task_id)
        payload = self.results.persist(
            task_id=state.task_id,
            attempt=state.attempt,
            index=index,
            lane=state.lane,
            executor=executor.name,
            model=_result_model(state),
            execution_profile=state.packet.get(
                "execution_profile", "packet-review"
            ),
            exit_code=69,
            started_at=started_at,
            finished_at=now_iso(),
            prompt_sha256=state.packet["prompt_sha256"],
            stdout=bytes(stdout),
            stderr=bytes(stderr),
            final=detail,
        )
        self._append(state.task_id, "run_result_recorded", payload, f"result:{index}")
        self._append(
            state.task_id,
            "task_deferred",
            {
                "provider": adapter.provider,
                "host": adapter.host,
                "classification": condition.classification,
                "detail": detail,
                "evidence_sha256": condition.evidence_sha256,
                "cooldown_until": until.isoformat(timespec="seconds").replace("+00:00", "Z"),
                "consecutive": consecutive,
                "attempt": state.attempt,
                "lane": state.lane,
            },
            f"defer:{state.claims}",
        )
        self._consider_fallback(state.task_id, condition.classification, detail)
        return ExecutionOutcome(state.task_id, "queued", payload["result_id"], 69, detail)

    def _consider_fallback(self, task_id: str, classification: str, detail: str) -> None:
        """Move to a pre-approved lane, or leave the task waiting for the owner."""
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            if state.status != "queued":
                return
            allowed, reason = may_auto_fallback(
                state.mode, state.packet["provider_policy"], classification
            )
            candidates = [
                lane for lane in state.packet["fallback_lanes"] if lane != state.lane
            ]
            if allowed and candidates:
                for candidate in candidates:
                    decision = fallback_compatible(
                        mode=state.mode,
                        memory_policy=state.packet["memory_policy"],
                        from_lane=state.lane,
                        to_lane=candidate,
                        lanes=self.submittable_lanes(),
                        target_kind=self.topology.kind(candidate),
                    )
                    if decision.allowed:
                        txn.append(
                            "task_reassigned",
                            task_id,
                            {
                                "from_lane": state.lane,
                                "to_lane": candidate,
                                "reason": f"{detail}; {decision.reason}",
                                "classification": classification,
                                "decided_by": "policy",
                            },
                            f"reassign:{state.claims}",
                        )
                        return
    def _run(
        self, executor: Executor, command: Command, stdout: bytearray, stderr: bytearray
    ) -> CommandOutcome:
        outcome = executor.run(command)
        header = f"$ {' '.join(command.argv)}\n".encode("utf-8")
        stdout.extend(header)
        stdout.extend(outcome.stdout)
        if outcome.stderr:
            stderr.extend(header)
            stderr.extend(outcome.stderr)
        if outcome.exit_code != 0 and not command.allow_nonzero:
            raise UnavailableError(
                f"{command.purpose} failed with exit {outcome.exit_code}: "
                f"{outcome.stderr.decode('utf-8', 'replace')[:512]}"
            )
        return outcome

    def _fetch_result_chunk(self, executor: Executor, command: Command, length: int) -> bytes:
        for attempt in range(3):
            outcome = self._run_result_frame(
                executor, command, bytearray(), bytearray(), max_bytes=length,
            )
            if outcome.exit_code == 0:
                return outcome.stdout
            if attempt == 2 or not transport_outage(
                outcome.exit_code, outcome.stderr.decode("utf-8", "replace")
            ):
                # Never publish raw transport diagnostics or accept bytes from
                # an unsuccessful command, even if their length is plausible.
                raise AiLinkError(f"terminal chunk transport failed (exit {outcome.exit_code})")
        raise AssertionError("unreachable chunk retry")

    def _run_result_frame(
        self,
        executor: Executor,
        command: Command,
        stdout: bytearray,
        stderr: bytearray,
        *,
        max_bytes: int = MAX_TRANSFER_BYTES,
        alternate_frame: tuple[int, int] | None = None,
    ) -> CommandOutcome:
        """Run a terminal-result transport with an exact binary stdout path.

        The normal executor capture is intentionally capped for diagnostics.
        Use the pinned FileOutput primitive to verify the complete control frame.
        Fake executors retain the in-memory compatibility surface.
        """
        spool = self.store.root / "transfer-spool"
        spool.mkdir(mode=0o700, exist_ok=True)
        os.chmod(spool, 0o700)
        target = spool / f"{secrets.token_hex(16)}.frame"
        frame = FileOutput(target, max_bytes, alternate_frame=alternate_frame)
        framed = replace(command, stdout_file=frame)
        source = None
        try:
            outcome = self._run(executor, framed, stdout, stderr)
            source = outcome.stdout_file
            if source is None:
                return outcome
            data = source.path.read_bytes()
            if len(data) != source.bytes or hashlib.sha256(data).hexdigest() != source.sha256:
                raise AiLinkError("terminal transport spool differs from its receipt")
            return CommandOutcome(outcome.exit_code, data, outcome.stderr)
        finally:
            with suppress(OSError):
                target.unlink(missing_ok=True)
            if source is not None and source.path != target and source.path.parent == spool:
                with suppress(OSError):
                    source.path.unlink(missing_ok=True)

    def _park_terminal_transfer(
        self, state: TaskState, received: bytes, exit_code: int, detail: str
    ) -> ExecutionOutcome:
        """Park immutable endpoint output without holding capacity or relaunching."""
        forensic = transfer_forensics(
            received, declared_bytes=None, exit_code=exit_code,
            remote_state="done", truncated=False,
        )
        with self.ledger.transaction(True) as txn:
            current = txn.task(state.task_id)
            if current.status != "REMOTE_TERMINAL_TRANSFER_PENDING":
                txn.append(
                    "remote_terminal_transfer_pending",
                    state.task_id,
                    {
                        "attempt": current.attempt,
                        "lane": current.lane,
                        "receipt_sha256": forensic["received_sha256"],
                        "detail": detail[:4096] or "terminal transfer failed",
                    },
                    f"terminal-transfer:{current.attempt}:{forensic['received_sha256'][:32]}",
                )
        return ExecutionOutcome(
            state.task_id, "REMOTE_TERMINAL_TRANSFER_PENDING", None, None,
            "remote terminal result is preserved for transfer-only reconciliation",
        )

    def _with_coordinator_messages(self, task_id, artifacts):
        from .task_inputs import task_messages
        # Refresh: the runner's original snapshot predates live answers.
        conversation = task_messages(self.task(task_id))
        if not (conversation["messages"] or conversation["answers"]):
            return artifacts
        return [*(item for item in artifacts if item.path != "coordinator-messages.json"),
                Artifact("coordinator-messages.json",
                         json.dumps(conversation, ensure_ascii=False).encode("utf-8"))]

    def _persist_failure(
        self,
        state: TaskState,
        started_at: str,
        stdout: bytearray,
        stderr: bytearray,
        exit_code: int,
        reason: str,
        executor: Executor,
        *,
        artifacts: list[Artifact] | tuple[Artifact, ...] = (),
    ) -> ExecutionOutcome:
        """Persist diagnostics first, then fail. Never lose what did happen."""
        artifacts = self._with_coordinator_messages(state.task_id, artifacts)
        if any(item.path in {"preserved-work.patch", "rejected-result.patch"} for item in artifacts):
            reason += (
                "\nРабота сохранена, но не принята как проверенный результат. "
                "Не запускайте модель заново: исходная сессия может забрать патч "
                f"командой alink rescue {state.task_id} --output recovered.patch. "
                "Перед применением проверьте базу, область изменений и тесты."
            )
        index = self._next_result_index(state.task_id)
        self._assert_active_execution(state.task_id)
        payload = self.results.persist(
            task_id=state.task_id,
            attempt=state.attempt,
            index=index,
            lane=state.lane,
            executor=executor.name,
            model=_result_model(state),
            execution_profile=state.packet.get(
                "execution_profile", "packet-review"
            ),
            exit_code=exit_code,
            started_at=started_at,
            finished_at=now_iso(),
            prompt_sha256=state.packet["prompt_sha256"],
            stdout=bytes(stdout),
            stderr=bytes(stderr),
            final=reason,
            artifacts=artifacts,
        )
        record = self._append(state.task_id, "run_result_recorded", payload, f"result:{index}")
        self._fail(
            state.task_id, reason, stage="execute", exit_code=exit_code, result_id=payload["result_id"]
        )
        return ExecutionOutcome(
            state.task_id, "failed", payload["result_id"], exit_code, reason,
            recorded_at=record.get("recorded_at") if isinstance(record, dict) else None,
        )

    def _fail(
        self,
        task_id: str,
        reason: str,
        *,
        stage: str,
        exit_code: int | None = None,
        result_id: str | None = None,
    ) -> None:
        with self.ledger.transaction(True) as txn:
            state = txn.task(task_id)
            if state.is_terminal:
                return
            if state.status in ("claimed", "running", "waiting", "needs_finalize"):
                self._validate_execution_state(state)
            txn.append(
                "task_failed",
                task_id,
                {
                    "reason": reason[:60000] or "unspecified failure",
                    "stage": stage,
                    "exit_code": exit_code,
                    "result_id": result_id,
                    "attempt": state.attempt,
                },
                f"fail:{state.claims}" + (
                    ":rescued" if f"transfer-rescue:{state.attempt}" in state.idempotency_keys else ""
                ),
            )
            self._record_child_completion_in_transaction(txn, txn.task(task_id))
        self._ensure_terminal_cleanup_requested(task_id)

    def _verify_commit(
        self, state: TaskState, parsed: dict[str, Any]
    ) -> tuple[dict[str, Any], list[Artifact]]:
        """Ask Git the same questions the task answered about itself.

        A completed `implement` task is accepted only when Git agrees the commit
        exists, sits on the task branch, descends from the approved base, and
        produces the diff the task reported. Work that reached outside the
        declared scope is not silently accepted and not thrown away either: it
        becomes a question for the owner.
        """
        parsed = {
            **parsed,
            "changed_paths": list(parsed.get("changed_paths") or []),
            "tests": list(parsed.get("tests") or []),
        }
        if state.mode != "implement" or parsed["status"] != "completed":
            return parsed, []
        if self._remote_codex(state.lane) and parsed.get("remote_verified") is True:
            # The commit exists only in the isolated macOS checkout.  The
            # root-owned endpoint already proved exact branch, first parent,
            # single non-merge commit, scope, cleanliness and patch digest;
            # re-running Git against the coordinator checkout could reject a
            # valid remote commit or verify different bytes.
            return parsed, []
        commit = parsed["commit"]
        if commit is None:  # pragma: no cover - the parser already requires one
            return parsed, []
        if self._agent_boundary(state.lane, "claude") and self._requires_target_preflight(state):
            # The runner cannot inspect the provider checkout. Commit evidence
            # stays in the result file bound to the task and packet.
            return parsed, []
        repo_path = self.target_repo_path(state)
        evidence = verify_result_commit(
            self.git,
            repo_path,
            base_sha=state.packet["base_sha"],
            branch=state.packet["branch"],
            commit=commit,
            claimed_diff_sha256=parsed["diff_sha256"],
        )
        artifacts = [Artifact("result.patch", evidence.patch)]
        parsed = {
            **parsed,
            "diff_sha256": evidence.diff_sha256,
            "changed_paths": sorted(evidence.changed_paths),
        }
        outside = scope_violations(evidence, list(state.packet["scope"]), self.git, repo_path)
        if outside:
            listed = ", ".join(outside[:20])
            parsed = {
                **parsed,
                "status": "question",
                "questions": [
                    {
                        "kind": "expansion_request",
                        "text": (
                            f"The commit {commit} changed {len(outside)} file(s) outside the "
                            f"declared scope ({', '.join(state.packet['scope'])}): {listed}. "
                            "Accept the wider change, or answer with what to revert."
                        ),
                    }
                ],
            }
        return parsed, artifacts

    @staticmethod
    def _undelivered_answers(state: TaskState) -> list[Any]:
        """Answers recorded after the most recent persisted result.

        The boundary is the ledger sequence number, not a timestamp: two events
        in the same second are ordered by the ledger, and a wall clock would let
        an answer look older than the result it follows.
        """
        return [
            question
            for question in state.questions.values()
            if question.answer is not None and not question.delivered_seq
        ]

    def _retire_previous_result(self, state: TaskState, workdir: Path) -> None:
        """Archive only the exact result already persisted in the ledger.

        Claude waits with the question file still present.  Without consuming
        it, the next scheduler poll can read the same question immediately
        after delivering the owner's answer.  Exact hash matching prevents a
        race from moving a newly-written generation out of the way.
        """
        latest = state.latest_result()
        if latest is None:
            return
        expected = next(
            (
                item["sha256"]
                for item in latest.get("artifacts", [])
                if item.get("path") == "result.json"
            ),
            None,
        )
        if expected is None:
            raise ConflictError("the previous question result has no recorded artifact hash")
        path = Path(workdir) / RESULT_PATH
        try:
            if path.is_symlink():
                raise ConflictError(f"refusing symlink result file: {path}")
            data = path.read_bytes()
        except FileNotFoundError:
            return
        except OSError:
            # The runner cannot touch provider worktrees. The next generation
            # arrives through the boundary, and parsing ignores stale results.
            return
        from .util import sha256

        if sha256(data) != expected:
            raise ConflictError(
                "the result file changed while the owner answer was being prepared; "
                "refusing to move the newer bytes"
            )
        archive = path.parent / "consumed"
        archive.mkdir(mode=0o700, parents=True, exist_ok=True)
        if archive.is_symlink():
            raise ConflictError(f"refusing symlink consumed-result directory: {archive}")
        target = archive / f"{latest['result_id']}.json"
        if target.exists() or target.is_symlink():
            raise ConflictError(f"refusing to overwrite consumed result: {target}")
        os.replace(path, target)
        os.chmod(target, 0o600)
        descriptor = os.open(archive, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _next_result_index(self, task_id: str) -> int:
        return len(self.task(task_id).results) + 1

    def _append(
        self, task_id: str, event: str, payload: dict[str, Any], key: str,
        *, generation: tuple[str, str] | None = None,
    ) -> dict[str, Any] | None:
        with self.ledger.transaction(True) as txn:
            # Three total attempts absorb two consecutive heartbeat wins under
            # load.  Every retry independently proves the exact task-local
            # suffix and revalidates the execution fence; the third lost CAS is
            # surfaced, so this can never become an acceptance loop.
            for attempt in range(3):
                before = txn.task(task_id)
                if event in _EXECUTOR_EVENTS:
                    self._validate_execution_state(before, generation=generation)
                try:
                    record = txn.append(event, task_id, payload, key)
                    break
                except ConflictError as error:
                    # Never apply the exception to a renewal itself (its stale
                    # expiry could shorten the newer lease), to owner writes,
                    # or when any meaningful task-local event occurred.
                    if (
                        attempt == 2
                        or event not in _EXECUTOR_EVENTS
                        or event == "lease_renewed"
                        or "stale control snapshot" not in str(error)
                        or not txn.refresh_after_same_lease_renewals(
                            task_id, before, pending_event=event
                        )
                    ):
                        raise
                    self._validate_execution_state(txn.task(task_id))
            self._record_child_completion_in_transaction(txn, txn.task(task_id))
            return record

    def _assert_active_execution(self, task_id: str) -> None:
        """Fence filesystem result writes before they happen."""
        with self.ledger.transaction(False) as txn:
            self._validate_execution_state(txn.task(task_id))

    def _start_execution(self, state: TaskState, plan: Plan, executor: Executor) -> None:
        current = self.task(state.task_id)
        if current.status != "claimed":
            return
        assert current.lease is not None
        self._append(
            state.task_id,
            "execution_started",
            {
                "lease_id": current.lease["lease_id"],
                "executor": executor.name,
                "attempt": current.attempt,
                "plan_sha256": plan.sha256(),
            },
            f"start:{current.claims}",
        )

    def _record_memory(self, state: TaskState, memory: MemoryResult) -> None:
        self._append(
            state.task_id,
            "memory_snapshot_recorded",
            memory.to_payload(),
            f"memory:{state.claims}",
        )

    def _memory_for(
        self, state: TaskState, executor: Executor | None = None
    ) -> MemoryResult:
        if (
            state.packet["memory_policy"] == "project_readonly"
            and self.topology.kind(state.lane).coordinator_checkout()
        ):
            target_host = self.effective_target_host(state)
            checkout = self.registry.memory_checkout(state.repo, target_host)
            others = [
                self.registry.memory_checkout(repo, host)
                for repo, host, _ in self.registry.iter_locations()
            ]
        else:
            # `clean` returns before the provider inspects this path.  Keeping
            # the approved binding here also supports virtual worker hosts such
            # as `auto`, which intentionally are not repository checkouts.
            checkout = Path(state.packet["binding_facts"]["repo_path"])
            others = [Path(location["path"]) for _, _, location in self.registry.iter_locations()]
        if (
            self.memory_boundary
            and state.packet["memory_policy"] == "project_readonly"
            and self.topology.kind(state.lane).coordinator_checkout()
            and self.effective_target_host(state) == COORDINATOR
        ):
            if executor is None:
                # `plan` is read-only.  It may describe a coordinator launch before a
                # runner exists, but it must not cross the split-UID memory
                # boundary merely to render that plan.  The real executor
                # captures and binds the curated snapshot immediately before
                # the first provider start.
                return MemoryResult(
                    policy="project_readonly",
                    status="unavailable",
                    provider="claude-project-memory-boundary",
                    reason=f"curated memory is captured only by the {COORDINATOR_LABEL} runner",
                )
            if isinstance(self.memory_provider, ClaudeProjectMemory):
                clashes = self.memory_provider.ambiguous_with(checkout, others)
                if clashes:
                    return MemoryResult(
                        policy="project_readonly",
                        status="rejected",
                        provider="claude-project-memory-boundary",
                        reason="registered checkout memory identity is ambiguous",
                    )
            operands = [str(checkout), state.task_id]
            captured = executor.run(
                CoordinatorClaudeAdapter().capture_memory(
                    checkout,
                    state.task_id,
                    self._kz_capability(state, "memory-snapshot", operands),
                )
            )
            if captured.exit_code == 66:
                return MemoryResult(
                    policy="project_readonly",
                    status="unavailable",
                    provider="claude-project-memory-boundary",
                    reason=f"no curated project memory exists for the registered {COORDINATOR_LABEL} checkout",
                )
            if captured.exit_code != 0:
                return MemoryResult(
                    policy="project_readonly",
                    status="rejected",
                    provider="claude-project-memory-boundary",
                    reason=f"the curated {COORDINATOR_LABEL} memory boundary refused its snapshot",
                )
            try:
                return install_memory_archive(
                    captured.stdout,
                    task_id=state.task_id,
                    checkout=checkout,
                    snapshot_root=self.store.snapshots,
                    workdir=self.execution_workdir(state),
                )
            except AiLinkError:
                return MemoryResult(
                    policy="project_readonly",
                    status="rejected",
                    provider="claude-project-memory-boundary",
                    reason=f"the curated {COORDINATOR_LABEL} memory receipt failed exact validation",
                )
        return build_snapshot(
            task_id=state.task_id,
            policy=state.packet["memory_policy"],
            provider=self.memory_provider,
            checkout=checkout,
            snapshot_root=self.store.snapshots,
            other_checkouts=others,
            workdir=Path(state.packet["worktree"]) if state.packet["worktree"] else None,
        )

    def _recorded_memory(self, state: TaskState) -> MemoryResult:
        """Reconstruct the immutable memory binding for a later scheduler poll.

        A project-native snapshot is deliberately written read-only. Rebuilding
        it on every poll would both re-read private memory and try to truncate
        those 0400 files. The ledger receipt is the durable binding after the
        first tick; later ticks only reuse that exact receipt and directory.
        """
        recorded = state.memory
        if recorded is None:  # pragma: no cover - guarded by the caller
            raise AiLinkError("task has no recorded memory binding")
        receipt = None
        if recorded.get("selection") is not None:
            receipt = {
                "selection": recorded.get("selection"),
                "index_sha256": recorded.get("index_sha256"),
                "selection_sha256": recorded.get("snapshot_sha256"),
                "file_count": recorded.get("file_count", 0),
                "total_bytes": recorded.get("total_bytes", 0),
                "binding": recorded.get("binding"),
            }
        return MemoryResult(
            policy=str(recorded["policy"]),
            status=str(recorded["status"]),
            provider=str(recorded["provider"]),
            # The disclosure is part of the provider payload for Grok. Reuse
            # the exact ledger-bound reason so a scheduler restart cannot
            # change the payload SHA for the same task/attempt.
            reason=str(recorded["reason"]),
            snapshot_sha256=recorded.get("snapshot_sha256"),
            receipt=receipt,
            snapshot_dir=(
                self.store.snapshots / state.task_id
                if recorded.get("status") == "bound"
                else None
            ),
        )

    def _drift(self, state: TaskState) -> str | None:
        if state.mode == "dot":
            return None
        packet = state.packet
        if self._requires_target_preflight(state):
            try:
                self._require_target_preflight(state)
            except AiLinkError as error:
                return str(error)
            # The receipt proves the remote checkout binding. The endpoint
            # rechecks base, collisions, resources and tools before start.
            return None
        # The authority may deliberately prepare against the target checkout
        # even when a stateless adapter would normally launch from the source
        # host.  Re-check the host that actually produced the approved binding,
        # rather than recomputing a different host later.
        launch_host = (
            str(state.preflight.get("host"))
            if state.preflight and state.preflight.get("host")
            else launch_host_for(
                packet["target_agent"],
                packet["mode"],
                packet["source_host"],
                packet["target_host"],
            )
        )
        # Use the checkout path from the approved binding for the drift check.
        # A checkout selected by submit --source-path has its own state.
        approved_repo_path: Path | None = None
        approved_path_value = (packet.get("binding_facts") or {}).get("repo_path")
        if isinstance(approved_path_value, str) and approved_path_value.startswith("/"):
            approved_repo_path = Path(approved_path_value)
        preflight = run_preflight(
            self.registry,
            repo=packet["repo"],
            host=launch_host,
            base_sha=packet["base_sha"],
            mode=packet["mode"],
            branch=packet["branch"],
            worktree=Path(packet["worktree"]) if packet["worktree"] else None,
            git=self.git,
            scope=packet["scope"],
            existing_worktree_ok=state.attempt >= 1,
            repo_path_override=approved_repo_path,
        )
        drift = compare_binding_facts(packet["binding_facts"], preflight.binding_facts())
        if drift:
            return (
                "the repository changed after the owner approved this packet: "
                + "; ".join(drift)
            )
        if not preflight.ok:
            return "preflight failed at claim time: " + "; ".join(
                f"{check.name}: {check.detail or 'failed'}" for check in preflight.failures()
            )
        return None

    def _requires_target_preflight(self, state: TaskState) -> bool:
        if state.mode == "dot":
            return False
        # Inherited submissions carry the authenticated transport principal in
        # the immutable packet.  A legacy local preflight may have run on the
        # target checkout for convenience; that cannot erase the cross-host
        # source→target boundary or suppress exact-base transfer.
        source_host = str(
            state.packet.get("source_host")
            or (state.preflight or {}).get("host")
            or ""
        )
        target = self.effective_target_host(state)
        remote_provider = self._remote_codex(state.lane) or self._remote_read_endpoint(state.lane)
        inherited_cross_host = bool(state.packet.get("delegation_authority")) and source_host != target
        preflight_host = str((state.preflight or {}).get("host") or "")
        return remote_provider or (
            self._agent_boundary(state.lane)
            and (inherited_cross_host or preflight_host != target)
        )

    def _require_target_preflight(self, state: TaskState) -> None:
        if not self._requires_target_preflight(state):
            return
        target = state.target_preflight
        if target is None or not target.get("ok"):
            raise ConflictError("target preflight has not produced a successful receipt")
        expected_attempt = (
            state.attempt
            if state.status in {"claimed", "running", "waiting", "needs_finalize"}
            or state.lease_recovery is not None
            else state.attempt + 1
        )
        if target.get("attempt") != expected_attempt:
            raise ConflictError("target preflight belongs to a different attempt")
        if target.get("packet_sha256") != state.packet_sha256:
            raise ConflictError("target preflight belongs to a different packet")
        if target.get("target_host") != self.effective_target_host(state):
            raise ConflictError("target preflight belongs to a different host")
        expected_handoff = state.packet.get("handoff_expected_sha256")
        if expected_handoff:
            if state.handoff is None or state.handoff.get("blob_sha256") != expected_handoff:
                raise ConflictError("the packet-declared handoff has not been uploaded exactly")

    @staticmethod
    def _parse_target_receipt(document: bytes, label: str) -> dict[str, Any]:
        if not document or len(document) > 128 * 1024:
            raise AiLinkError(f"{label} returned an empty or oversized target receipt")
        try:
            value = json.loads(document.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError(f"{label} returned malformed target receipt JSON") from error
        if not isinstance(value, dict) or len(value) > 40:
            raise AiLinkError(f"{label} target receipt is not a bounded object")
        if canonical_json(value) != document.strip():
            raise AiLinkError(f"{label} target receipt is not canonically encoded")
        return value

    def _validate_target_receipt(
        self,
        state: TaskState,
        receipt: dict[str, Any],
        attempt: int,
        scope_sha: str,
    ) -> dict[str, Any]:
        expected = {
            "protocol_version": 1,
            "task_id": state.task_id,
            "attempt": attempt,
            "packet_sha256": state.packet_sha256,
            "base_sha": state.packet["base_sha"],
            "mode": state.mode,
            "scope_sha256": scope_sha,
            "repo_identity": state.packet["repo_identity"],
        }
        for field, value in expected.items():
            if receipt.get(field) != value:
                raise ConflictError(f"target receipt {field} differs from the task binding")
        if not isinstance(receipt.get("ok"), bool):
            raise AiLinkError("target receipt ok must be boolean")
        if not isinstance(receipt.get("host"), str) or not receipt["host"]:
            raise AiLinkError("target receipt has no host identity")
        if named_linux_base_target(state) and receipt["host"] != self.effective_target_host(state):
            raise ConflictError("target receipt names a different Linux node")
        endpoint_sha = receipt.get("endpoint_sha256")
        if not isinstance(endpoint_sha, str) or len(endpoint_sha) != 64 or any(
            character not in "0123456789abcdef" for character in endpoint_sha
        ):
            raise AiLinkError("target receipt has no exact endpoint digest")
        checked = parse_iso(receipt.get("checked_at"), "target receipt checked_at")
        age = (self._clock() - checked).total_seconds()
        if age > 600 or age < -120:
            # A slow endpoint or mild clock skew is not "this host is unsupported".
            # Fail the receipt for this tick so the scheduler retries preflight.
            raise UnavailableError("target receipt is stale or has an invalid future timestamp")
        if receipt["ok"]:
            profile_error = profile_receipt_error(state.packet, receipt)
            if profile_error:
                raise ConflictError(profile_error)
        if self._remote_codex(state.lane):
            if receipt.get("project") != self.remote_project(state):
                raise ConflictError(f"target receipt names a different {CODEX_MAC_LABEL} project")
            expected_branch = f"ai-link/{state.task_id.removeprefix('task-')}/attempt-{attempt}"
            if receipt.get("branch") != expected_branch:
                raise ConflictError("target receipt names a different worktree branch")
            worktree = receipt.get("worktree")
            expected_tail = f"/{state.task_id.removeprefix('task-')}/attempt-{attempt}"
            if not isinstance(worktree, str) or not worktree.startswith("/") or not worktree.endswith(expected_tail):
                raise ConflictError("target receipt names a different worktree")
            if receipt.get("expected_repo_identity") != state.packet["repo_identity"]:
                raise ConflictError("target receipt expected a different repository identity")
            features = receipt.get("features")
            if features is not None and (
                not isinstance(features, dict)
                or any(
                    not isinstance(name, str)
                    or not name
                    or isinstance(version, bool)
                    or not isinstance(version, int)
                    or version < 1
                    for name, version in features.items()
                )
            ):
                raise AiLinkError("target receipt has malformed endpoint features")
            if state.packet.get("test_policy") is not None and (
                not self._codex_on_darwin(state.lane)
                or not isinstance(features, dict)
                or features.get(TARGETED_TEST_FEATURE) != 1
            ):
                raise AiLinkError("target endpoint does not advertise targeted-v1 test policy support")
            if state.packet.get("execution_profile") == SPARK_EXECUTION_PROFILE:
                if receipt.get("execution_profile") != SPARK_EXECUTION_PROFILE:
                    raise ConflictError(
                        "target receipt execution profile differs from the task binding"
                    )
                if receipt.get("model") != SPARK_MODEL_RECEIPT:
                    raise ConflictError(
                        "target receipt fixed model differs from the Spark profile"
                    )
                if not isinstance(features, dict) or features.get("spark_apply") != 1:
                    raise AiLinkError(
                        f"Codex {CODEX_MAC_LABEL} does not advertise Spark apply endpoint support"
                    )
            elif state.packet.get("execution_profile") in {"investigate-readonly", ASTRA_INVESTIGATE, ASTRA_APPLY, *SELECTABLE_PROFILES}:
                profile = state.packet.get("execution_profile")
                if receipt.get("execution_profile") != profile:
                    raise ConflictError(
                        "target receipt execution profile differs from the task binding"
                    )
                model = state.packet.get("model") if self.effective_target_agent(state) == "codex" else None
                feature = astra_feature(profile, model) or (
                    "model_selection" if profile in SELECTABLE_PROFILES else "investigate_readonly"
                )
                if not isinstance(features, dict) or features.get(feature) != 1:
                    raise AiLinkError(
                        f"Codex {CODEX_MAC_LABEL} does not advertise {profile} endpoint support"
                    )
            profile = state.packet.get("execution_profile", "packet-review")
            is_claude = self.effective_target_agent(state) == "claude"
            if any(field in receipt for field in ("login_profile", "login_user", "login_uid")):
                if (not is_claude or receipt.get("login_profile") != "share-login"
                        or not isinstance(receipt.get("login_user"), str)
                        or not LOGIN_RE.fullmatch(receipt["login_user"])
                        or receipt["login_user"] in ("ai-link-claude", "root")
                        or type(receipt.get("login_uid")) is not int or receipt["login_uid"] <= 0):
                    raise ConflictError("target receipt has an invalid shared Claude login identity")
            model = state.packet.get("model")
            expected_model = (model or CLAUDE_MODEL) if is_claude else expected_codex_model(profile, model)
            if is_claude and expected_model != CLAUDE_MODEL and not supports_claude_models(receipt):
                raise AiLinkError(CLAUDE_MODEL_UPGRADE)
            if is_claude and receipt["ok"] and (
                error := (claude_write_scope_error(state.packet, receipt)
                          or claude_read_scope_error(state.packet, receipt))
            ):
                raise AiLinkError(error)
            if is_claude or profile in {SPARK_EXECUTION_PROFILE, ASTRA_EXECUTION_PROFILE, ASTRA_APPLY, *SELECTABLE_PROFILES}:
                if receipt.get("model") != expected_model:
                    raise ConflictError("target receipt fixed model differs from the task binding")
            elif receipt.get("model") is not None and receipt.get("model") != expected_model:
                raise ConflictError("target receipt model differs from the task binding")
        return self._target_binding(receipt)

    @staticmethod
    def _target_binding(receipt: dict[str, Any]) -> dict[str, Any]:
        fields = (
            "protocol_version", "task_id", "attempt", "packet_sha256", "base_sha",
            "mode", "scope_sha256", "repo_identity", "host", "endpoint_sha256",
            "project", "branch", "worktree",
            "features", "execution_profile", "model",
            "node_execution_profile", "node_execution_profile_sha256",
            "login_profile", "login_user", "login_uid",
        )
        return {field: receipt[field] for field in fields if field in receipt}

    def _unsupported_target_receipt(
        self,
        state: TaskState,
        attempt: int,
        scope_sha: str,
        detail: str = "no exact target preflight endpoint is installed for this lane",
    ) -> dict[str, Any]:
        return {
            "protocol_version": 1,
            "task_id": state.task_id,
            "attempt": attempt,
            "packet_sha256": state.packet_sha256,
            "base_sha": state.packet["base_sha"],
            "mode": state.mode,
            "scope_sha256": scope_sha,
            "repo_identity": state.packet["repo_identity"],
            "host": self.effective_target_host(state),
            "checked_at": now_iso(),
            "endpoint_sha256": hash_object({"unsupported": state.lane}),
            "ok": False,
            "checks": [{"name": "target_endpoint", "ok": False, "detail": detail[:4096]}],
            "facts": {},
        }

    @staticmethod
    def _receipt_failure_detail(receipt: dict[str, Any]) -> str:
        checks = receipt.get("checks")
        failures: list[str] = []
        if isinstance(checks, dict):
            failures = [str(name) for name, ok in checks.items() if ok is False]
        elif isinstance(checks, list):
            failures = [
                f"{item.get('name', 'check')}: {item.get('detail', 'failed')}"
                for item in checks
                if isinstance(item, dict) and item.get("ok") is False
            ]
        facts = receipt.get("facts") or {}
        # The catalog fact names the reason only when the catalog check itself
        # failed; otherwise a stale model cache would mask the real refusal.
        model_detail = (
            facts.get("model_detail")
            if any(name.startswith("model_catalog") for name in failures)
            else None
        )
        detail = str(
            model_detail
            or "; ".join(failures)
            or facts.get("resource_detail")
            or "target preflight refused"
        )
        return " ".join(detail.split())[:4096]

    @staticmethod
    def _raise_terminal_preflight_refusal(exit_code: int, stderr: bytes, packet: dict | None = None) -> None:
        detail = stderr.decode("utf-8", "replace")
        packet = packet or {}
        if packet.get("target_agent") == "claude" and exit_code == 65:
            model = packet.get("model", CLAUDE_MODEL)
            refusal = f"Claude model {model} is not allowed by the node capability declaration"
            if refusal in detail:
                raise AiLinkError(refusal)
            if model != CLAUDE_MODEL and "malformed remote capability claims" in detail:
                raise AiLinkError(CLAUDE_MODEL_UPGRADE)
        name = packet.get("node_execution_profile")
        if name and exit_code == 65:
            if "malformed remote capability claims" in detail:
                raise AiLinkError("узел не поддерживает профили исполнения")
            for refusal in (f"execution profile {name} exceeds the node capability declaration",
                            f"installed endpoint cannot enforce node execution profile {name}",
                            "node execution profile refused at preflight"):
                if refusal in detail:
                    raise AiLinkError(refusal)
        exact = "the remote capability operands differ from authoritative state"
        field_diff = "the remote capability " in detail and " differs from authoritative state" in detail
        if (exit_code in {64, 65} and "unknown Codex execution profile" in detail) or exact in detail or field_diff:
            raise AiLinkError(" ".join(detail.split())[:4096])

    def _cooldown(self, txn: Transaction, lane: str) -> dict[str, Any] | None:
        """The active cooldown for a lane's provider host, if any.

        Cooldowns are derived from the ledger rather than kept in a side file, so
        a restarted scheduler sees exactly the same backoff state.
        """
        now = self._clock()
        latest: dict[str, Any] | None = None
        for state in txn.states.values():
            for entry in state.deferrals:
                if entry["lane"] != lane:
                    continue
                if parse_iso(entry["cooldown_until"], "cooldown_until") <= now:
                    continue
                if latest is None or entry["cooldown_until"] > latest["cooldown_until"]:
                    latest = entry
        return latest

    def cooldowns(self) -> dict[str, dict[str, Any]]:
        """Active provider cooldowns by lane, for `status` and `lanes`."""
        with self.ledger.transaction(False) as txn:
            return {
                lane: entry
                for lane in sorted({*LANES, *self.topology.lanes})
                if (entry := self._cooldown(txn, lane)) is not None
            }

    def _claim_authority(self):
        """The one object that answers "may this be claimed, and where".

        The engine holds a reference so it can *ask in advance* whether an
        append is worth attempting. It is the same object the ledger consults
        when the append actually happens, so the advisory answer and the binding
        answer can never come from two different code paths.
        """
        from .placement import ClaimAuthority

        authority = getattr(self.ledger, "claim_authority", None)
        return authority or ClaimAuthority(lambda: self.topology)

    def _placeable(self, txn: Transaction, state: TaskState, lane: str) -> bool:
        return self._claim_authority().decide(
            lane=lane, task_id=state.task_id, states=txn.states
        ).ok

    def placement(self, lane: str, states: dict[str, TaskState] | None = None):
        """Why a lane is or is not accepting work, for `lanes` and `doctor`.

        Reported against the *live* lifecycle log and the current per-node
        occupancy, so `ai-link lanes` says the same thing the next claim will do
        rather than what was true when this process started.
        """
        from .placement import in_flight_by_node

        topology = self.topology.live()
        snapshot = states if states is not None else self.snapshot()
        return topology.placement(lane, in_flight_by_node(snapshot.values(), lane, topology=topology))

    def _gate(self, txn: Transaction, lane: str) -> ResourceGate:
        if self.gate_override is not None:
            return self.gate_override
        in_flight = len(lane_busy(txn.states.values(), lane))
        # Capacity is a property of the current generation, not of a constant:
        # two Codex nodes on one read lane really do have two slots, and a
        # drained node really does have none. Read live for the same reason the
        # placement decision is: a drain must reduce capacity now. In the legacy
        # generation this is exactly `LANES[lane].concurrency`.
        topology = self.topology.live()
        concurrency = topology.capacity(lane) if lane in topology.lanes else (
            LANES[lane].concurrency if lane in LANES else 1
        )
        return gate_for_lane(lane, concurrency, in_flight, self.host_gate)

    def _position(self, txn: Transaction, state: TaskState) -> int | None:
        if state.status != "queued":
            return None
        order = queue_order(txn.states.values(), state.lane)
        for index, candidate in enumerate(order, 1):
            if candidate.task_id == state.task_id:
                return index
        return None  # pragma: no cover - a queued task is always in its own queue

    @staticmethod
    def _conflicting_leases(
        txn: Transaction, branch: str | None, worktree: Path | None
    ) -> list[str]:
        """Active tasks that would write the same branch or worktree.

        Names derive from the task UUID, so this can only fire on a genuine
        collision. It deliberately does *not* fire merely because another task
        holds the same repository: separate worktrees are the isolation, and a
        busy lane is the queue's business, never a reason to refuse a submit.
        """
        if branch is None and worktree is None:
            return []
        return [
            state.task_id
            for state in txn.states.values()
            if not state.is_terminal
            and (
                (branch is not None and state.packet["branch"] == branch)
                or (worktree is not None and state.packet["worktree"] == str(worktree))
            )
        ]

    @staticmethod
    def _overlapping_implementations(
        states: Any, candidate: TaskState, policies: dict | None = None
    ) -> list[TaskState]:
        return overlapping_implementations(states, candidate, policies)

    @staticmethod
    def _resolve_question(state: TaskState, needle: str) -> str:
        if needle in state.questions:
            if state.questions[needle] in state.open_questions():
                return needle
            raise UsageError(f"no open question matches {needle!r}")
        matches = [
            question.question_id
            for question in state.open_questions()
            if needle in question.text or question.question_id.startswith(needle)
        ]
        if len(matches) == 1:
            return matches[0]
        if not matches:
            raise UsageError(f"no open question matches {needle!r}")
        raise UsageError(f"{needle!r} matches several open questions: {', '.join(matches)}")
