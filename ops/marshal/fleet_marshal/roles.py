"""Who may write which event — enforced on the server, not asked of the client.

Recording `SO_PEERCRED` is provenance, not authorization: a log that says
"the coordinator account approved this" is only an accurate record of a system
that let it approve things. Authorization is this module, applied inside the
broker's transaction, before an event is chained.

The following roles govern event writes:

``owner``
    The human. Approves, answers, cancels, retries. Nothing else in the system
    holds this role, and no automation is given it — the owner ingress runs as
    its own account precisely so that "owner" stays a person's decision.

``runner``
    The scheduler. Claims, leases, executes, records results, completes, fails,
    defers, reassigns. It moves work; it can never authorise work. A runner that
    is fully compromised can waste the attempt budget of tasks the owner already
    approved, and can do nothing to a task the owner did not.

``agent``
    A legacy proposal-only client. May prepare a task and ask for approval, but
    cannot authorize or link descendants. Shipped installs route agents through
    the separate high-level family socket instead of assigning this raw role.

``family-authority``
    Internal to the high-level family backend after it has verified a standing
    endpoint identity or a signed task capability. It is deliberately not
    assignable in the raw role map.

``retention``
    The center publishes verified checkpoint segments under this private role.

``observer``
    Reads. Appends nothing.

The mapping is exhaustive by construction — `test_roles.py` asserts that every
event in `EVENT_SPECS` appears here, so adding an event forces a decision about
who may write it instead of silently inheriting the widest rule.
"""

from __future__ import annotations

import json
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .compaction import RETENTION_ROLE, SEGMENT_EVENTS
from .errors import AiLinkError, ForbiddenError


ROLES = ("owner", "runner", "agent", "boundary", "observer")
WRITING_ROLES = frozenset({"owner", "runner", "agent"})

#: What a caller is when nobody has said who anybody is. A build with no role
#: map installed has no separation of duties, and this name says exactly that
#: rather than dressing it up as "owner". It is deliberately not in `ROLES`, so
#: a role map cannot assign it to an account.
UNRESTRICTED = "unrestricted"
# Used only by controld after the separate family protocol has verified a
# standing identity or signed capability. It is deliberately not assignable in
# roles.json: reaching raw control.sock must never confer inherited authority.
FAMILY_AUTHORITY = "family-authority"

#: Only the owner. These are the events that decide whether work is allowed to
#: happen at all, or that answer on the owner's behalf.
OWNER_ONLY = frozenset(
    {
        "task_approved",
        "task_queued",
        "answer_provided",
        "task_cancelled",
        "task_cancel_requested",
        "task_run_authorized",
        "task_retry_requested",
        "handoff_uploaded",
    }
)

#: Only the scheduler. Every one of these describes work in progress, and each
#: is meaningless unless the owner already approved the task.
RUNNER_ONLY = frozenset(
    {
        "task_claimed",
        "dot_sent",
        "dot_wait_observed",
        "dot_lookup_finished",
        "task_reclaimed",
        "execution_started",
        "lease_renewed",
        "lease_expired",
        "memory_snapshot_recorded",
        "target_preflight_recorded",
        "target_preflight_recovery_requested",
        "target_preflight_deferred",
        "handoff_restored",
        "session_started",
        "prompt_delivered",
        "prompt_delivery_deferred",
        "provider_start_deferred",
        "provider_start_reconcile_requested",
        "provider_start_reconcile_completed",
        "prompt_accepted",
        "codex_finalization_requested",
        "worker_run_requested",
        "worker_receipt_recorded",
        "question_raised",
        "waiting_question_expired",
        "answers_delivered",
        "run_result_recorded",
        "task_completed",
        "task_failed",
        "task_deferred",
        "task_reassigned",
        "task_cancel_reconciled",
        "terminal_cleanup_requested",
        "terminal_cleanup_deferred",
        "terminal_cleanup_salvaged",
        "terminal_cleanup_completed",
        "remote_terminal_transfer_pending",
        "task_preauthorized_queued",
        "task_child_completed",
        "task_scope_blocked",
    }
)

#: Proposing work. An agent gets exactly this much and no more.
PROPOSAL = frozenset({"task_prepared"})

# Authorization and lineage are reachable only through the private service
# role after the high-level family protocol has validated immutable authority.
# The legacy event remains appendable by owner for replay/recovery tooling, but
# a raw proposal client cannot activate even a shape-compatible packet.
FAMILY_EVENTS = frozenset(
    {"task_delegated_authorized", "task_inherited_authorized", "task_child_linked", "evidence_receipt_recorded"}
)


def _allowlist() -> dict[str, frozenset[str]]:
    table: dict[str, frozenset[str]] = {}
    # Only the center writes segment records, as part of a verified replacement.
    for event in SEGMENT_EVENTS:
        table[event] = frozenset({RETENTION_ROLE})
    for event in OWNER_ONLY:
        table[event] = frozenset({"owner"})
    for event in RUNNER_ONLY:
        table[event] = frozenset({"runner"})
    for event in PROPOSAL:
        table[event] = frozenset({"owner", "agent", FAMILY_AUTHORITY})
    table["remote_terminal_transfer_pending"] = frozenset({"runner", FAMILY_AUTHORITY})
    table["task_input_recorded"] = frozenset({"owner", FAMILY_AUTHORITY})
    table["task_live_updated"] = frozenset({FAMILY_AUTHORITY})
    table["question_raised"] = frozenset({"runner", FAMILY_AUTHORITY})
    table["answer_provided"] = frozenset({"owner", FAMILY_AUTHORITY})
    for event in FAMILY_EVENTS:
        table[event] = (
            frozenset({"owner", FAMILY_AUTHORITY})
            if event == "task_delegated_authorized"
            else frozenset({FAMILY_AUTHORITY})
        )
    # The owner may cancel any task. To let a task withdraw delegated work,
    # the control plane verifies strict ancestry within the family, and the
    # event validator requires the record to identify the cancelling task.
    for event in ("task_cancelled", "task_cancel_requested"):
        table[event] = frozenset({"owner", FAMILY_AUTHORITY})
    # The broker validates the runner's question deadline and exact payload.
    table["task_cancel_requested"] |= {"runner"}
    # The owner alone requests a retry. After that durable decision, the runner
    # is the principal that obtains the fresh target receipt and may complete
    # the exact prepared -> queued transition. State validation additionally
    # requires the original approval and the next-attempt receipt.
    table["task_requeued"] = frozenset({"owner", "runner"})
    # Owner cleanup-retry reopens blocked terminal cleanup, not task execution.
    table["terminal_cleanup_requested"] = frozenset({"owner", "runner"})
    table["dot_policy_queued"] = frozenset({FAMILY_AUTHORITY})
    table["dot_approval_expired"] = frozenset({"runner", FAMILY_AUTHORITY, "owner"})
    table["dot_lookup_requested"] = frozenset({"owner", FAMILY_AUTHORITY})
    table["result_accepted"] = frozenset({"owner", FAMILY_AUTHORITY})
    # Moving an already prepared proposal to the human approval gate is not an
    # approval. The runner does this only after recording target evidence.
    table["approval_requested"] = frozenset({"owner", "agent", "runner", FAMILY_AUTHORITY})
    return table


#: event name -> the roles permitted to append it.
EVENT_ROLES: dict[str, frozenset[str]] = _allowlist()


def authorize(role: str, event: str, idempotency_key: str = "") -> None:
    """Refuse before the event is chained. Unknown is refused, never allowed."""
    if role == UNRESTRICTED:
        # No role map: this build has no separation of duties at all. Enforcing
        # a partial one here would be worse than useless — the CLI would start
        # refusing its own single-process flow while the actual boundary (a
        # service with an installed map) still did not exist.
        return
    if event == "terminal_cleanup_requested" and idempotency_key.startswith("salvage:") and role != "owner":
        raise ForbiddenError("only the owner may authorize salvage")
    if role in (FAMILY_AUTHORITY, RETENTION_ROLE):
        allowed = EVENT_ROLES.get(event, frozenset())
        if role not in allowed:
            raise ForbiddenError(
                f"internal role {role} may not append {event}"
            )
        return
    if role not in ROLES:
        raise ForbiddenError(f"unknown role: {role!r}")
    allowed = EVENT_ROLES.get(event)
    if allowed is None:
        raise ForbiddenError(
            f"{event} has no role rule; refusing rather than guessing who may write it"
        )
    if role not in allowed:
        raise ForbiddenError(
            f"role {role!r} may not append {event}; that event is reserved for "
            f"{', '.join(sorted(allowed))}"
        )


def events_for(role: str) -> tuple[str, ...]:
    return tuple(sorted(event for event, roles in EVENT_ROLES.items() if role in roles))


# --------------------------------------------------------------------------
# who is which role
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class RoleMap:
    """UID -> role, resolved once at service start from a root-owned file.

    `default` exists for one reason: a build with no role map installed behaves
    exactly as this system behaved before roles existed, and says so out loud
    through `ping` and `ai-link doctor`. It is never a silent fallback in a
    configured install — a role map that exists and does not name a caller
    refuses that caller.
    """

    assignments: dict[int, str]
    default: str | None
    source: str

    @property
    def enforcing(self) -> bool:
        return self.default is None

    def role_for(self, uid: int) -> str:
        role = self.assignments.get(uid)
        if role is not None:
            return role
        if self.default is not None:
            return self.default
        raise ForbiddenError(
            f"uid {uid} has no ai-link role; add it to the role map or connect "
            "as an account that has one"
        )

    def describe(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "enforcing": self.enforcing,
            "default_role": self.default,
            "assignments": {str(uid): role for uid, role in sorted(self.assignments.items())},
        }


def permissive_role_map(role: str = UNRESTRICTED) -> RoleMap:
    """Every caller may do everything. The un-configured build, stated plainly."""
    if role != UNRESTRICTED and role not in ROLES:
        raise AiLinkError(f"unknown default role: {role!r}")
    return RoleMap(assignments={}, default=role, source="no-role-map")


def _resolve_uid(name: str) -> int:
    import pwd

    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError as error:
        raise AiLinkError(
            f"the role map names the account {name!r}, which does not exist on this "
            "host; create the accounts before installing the role map"
        ) from error


def load_role_map(
    path: Path | str, resolver: Callable[[str], int] = _resolve_uid
) -> RoleMap:
    """Read and validate the role map. Every failure here is fatal on purpose.

    A role map that cannot be read, or that names an account that does not
    exist, is a deployment error. Starting anyway would mean starting with
    weaker authorization than the operator asked for, which is the one outcome
    this file exists to prevent.
    """
    target = Path(path)
    if target.is_symlink():
        raise AiLinkError(f"refusing symlink role map: {target}")
    info = target.stat()
    if not stat.S_ISREG(info.st_mode):
        raise AiLinkError(f"role map must be a regular file: {target}")
    if info.st_uid != 0:
        raise AiLinkError(
            f"the role map must be owned by root, not uid {info.st_uid}: {target}"
        )
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AiLinkError(f"role map is group- or world-writable: {target}")
    if info.st_nlink != 1:
        raise AiLinkError(f"role map has more than one hard link: {target}")

    try:
        value = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise AiLinkError(f"cannot read the role map {target}: {error}") from error
    return parse_role_map(value, source=str(target), resolver=resolver)


def parse_role_map(
    value: Any, *, source: str, resolver: Callable[[str], int] = _resolve_uid
) -> RoleMap:
    if not isinstance(value, dict):
        raise AiLinkError("the role map must be a JSON object")
    unexpected = set(value) - {"schema_version", "roles"}
    if unexpected:
        raise AiLinkError(f"unknown role map keys: {', '.join(sorted(unexpected))}")
    if value.get("schema_version") != 1:
        raise AiLinkError("the role map must declare schema_version 1")
    roles = value.get("roles")
    if not isinstance(roles, dict) or not roles:
        raise AiLinkError("the role map must list at least one role")

    assignments: dict[int, str] = {}
    for role, members in sorted(roles.items()):
        if role not in ROLES:
            raise AiLinkError(f"unknown role in the role map: {role!r}")
        if role == "observer":
            # Harmless, but it would imply observers are a listed identity when
            # in fact they are anyone the map does not name. Say so.
            raise AiLinkError(
                "observer is not assignable: it is what an unlisted caller would "
                "be, and an unlisted caller is refused instead"
            )
        if not isinstance(members, list) or len(members) > 32:
            raise AiLinkError(f"roles.{role} must be a bounded list of accounts")
        for member in members:
            uid = _member_uid(member, role, resolver)
            existing = assignments.get(uid)
            if existing is not None and existing != role:
                raise AiLinkError(
                    f"uid {uid} is mapped to both {existing!r} and {role!r}; one "
                    "account holds one role, otherwise the separation is decorative"
                )
            assignments[uid] = role
    if "owner" not in assignments.values():
        raise AiLinkError(
            "the role map names no owner; nothing could ever be approved, so this "
            "is refused as a configuration error rather than accepted quietly"
        )
    return RoleMap(assignments=assignments, default=None, source=source)


def _member_uid(member: Any, role: str, resolver: Callable[[str], int]) -> int:
    if isinstance(member, bool):
        raise AiLinkError(f"roles.{role} entries must be a uid or an account name")
    if isinstance(member, int):
        if member < 0:
            raise AiLinkError(f"roles.{role} contains a negative uid")
        return member
    if isinstance(member, str) and member and len(member) <= 64:
        return resolver(member)
    raise AiLinkError(f"roles.{role} entries must be a uid or an account name")
