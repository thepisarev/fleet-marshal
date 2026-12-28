#!/usr/bin/env python3
"""ai-link control plane: the authority an executor cannot rewrite.

The shipped local ledger is owned by the same UID that runs executors, so a
process running as that UID can reseal the whole file. This service exists to
remove that: it runs as its own system account, owns the store, and exposes only
a unix socket. Clients may *ask* to append an event. They cannot rewrite one,
renumber one, or delete one, because they have no write access to the file at
all.

Protocol: newline-delimited JSON over `AF_UNIX`, one request per line.

    {"op": "ping"}
    {"op": "head"}
    {"op": "read", "since": 0}
    {"op": "append", "event": ..., "task_id": ..., "payload": {...},
     "idempotency_key": "..."}

Guarantees the server provides and a client cannot forge:

* **atomic sequence** — the row id is assigned inside the same transaction that
  validates the event, so two clients racing to claim the same task produce one
  winner and one refusal, not two claims;
* **fencing** — every append re-projects the stored history and enforces the
  transition table before committing, so a stale client holding an expired lease
  is rejected by the same rule that rejects an illegal transition;
* **idempotency** — a repeated `(task_id, idempotency_key)` is a no-op that
  returns the original record, so a client that crashed mid-reply can retry;
* **peer identity** — the connecting UID is read from `SO_PEERCRED`, mapped to a
  role by a root-owned role map, and recorded on every event;
* **authorization** — the role decides which events the caller may write, inside
  the same transaction. Recording who asked is provenance; refusing them is the
  boundary. See `fleet_marshal/roles.py`;
* **crash recovery** — SQLite WAL with `synchronous=FULL`. A killed server loses
  nothing that was acknowledged, and a corrupt page is a load-time error rather
  than a silently truncated history.

Run as::

    controld.py --socket /run/ai-link/control.sock \\
                --store  /var/lib/ai-link/control.sqlite3 \\
                --roles  /etc/ai-link/roles.json

Without `--roles` the service starts unenforcing — every caller is treated as
the owner, which is how this system behaved before roles existed. It is not a
silent default: `ping` reports it, `--check` reports it, and `ai-link doctor`
warns about it.
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import errno
import fcntl
import grp
import json
import logging
import os
import pwd
import re
import secrets
import socket
import sqlite3
import stat
import struct
import sys
import syslog
import threading
import time
import faulthandler
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator


def _admission_was_refused(response: object) -> bool:
    """True when the server already stated why it refused this admission.

    A refused admission creates no family, so no capability or binding exists
    to return. The absence of a binding is therefore a consequence, never the
    cause, and reporting it hides the only message that helps the operator.
    """
    if not isinstance(response, dict):
        return False
    if isinstance(response.get("refusal"), str) and response["refusal"].strip():
        return True
    task = response.get("task")
    return isinstance(task, dict) and str(task.get("status")) == "refused"



LOGGER = logging.getLogger("ai-link.controld")
SLOW_REQUEST_SECONDS = 1.0
SLOW_LOCK_SECONDS = 2.0
_LOCK_OPERATION = threading.local()
_CONTROL_OPERATIONS = frozenset({
    "ping", "head", "read", "refusals", "reserve", "release", "append",
    "node_mutate", "kz_begin", "kz_bind", "kz_release", "remote_mint",
    "remote_admit", "pro_service_digest", "agent_mint", "agent_admission_claim",
    "agent_admission_complete", "agent_admission_refuse", "agent_admission_defer",
})


_FAMILY_READ_OPERATIONS = frozenset({
    "children", "family_status", "family_result", "family_artifacts",
    "family_artifact", "family_messages",
})
# Request keys that narrow a family task listing; the last one is a flag.
_FAMILY_LIST_FILTERS = ("search", "prefix", "dedupe_key", "request_id", "repo", "submitted_by_caller")


class _TimedControlLock:
    """Measure the outer acquisition, including all nested work under it."""

    def __init__(self):
        self._lock = threading.RLock()
        self._thread = threading.local()

    def acquire(self, blocking=True, timeout=-1):
        depth = getattr(self._thread, "depth", 0)
        if depth:
            acquired = self._lock.acquire(blocking, timeout)
            if acquired:
                self._thread.depth = depth + 1
            return acquired
        operation = getattr(_LOCK_OPERATION, "name", "background")
        started = time.monotonic()
        acquired = self._lock.acquire(blocking, timeout)
        entered = time.monotonic()
        if acquired:
            self._thread.depth = 1
            self._thread.timing = (operation, entered - started, entered)
        elif entered - started >= SLOW_LOCK_SECONDS:
            LOGGER.warning("control lock wait: op=%s seconds=%.2f", operation, entered - started)
        return acquired

    def release(self):
        depth = getattr(self._thread, "depth", 0)
        if depth != 1:
            self._lock.release()
            self._thread.depth = depth - 1
            return
        operation, waited, entered = self._thread.timing
        held = time.monotonic() - entered
        self._lock.release()
        self._thread.depth = 0
        del self._thread.timing
        # The logging handler may perform I/O. Keep it out of the critical section.
        if waited >= SLOW_LOCK_SECONDS:
            LOGGER.warning("control lock wait: op=%s seconds=%.2f", operation, waited)
        if held >= SLOW_LOCK_SECONDS:
            LOGGER.warning("control lock held: op=%s seconds=%.2f", operation, held)

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *_):
        self.release()

# The installed daemon and package share a directory. In a checkout the
# package is one level above this script.
install_dir = Path(__file__).resolve().parent
for package_root in (install_dir, install_dir.parent):
    if (package_root / "fleet_marshal").is_dir():
        sys.path.insert(0, str(package_root))
        break
try:
    from fleet_marshal.errors import (
        AiLinkError, ConflictError, ForbiddenError, UnavailableError,
    )
    from fleet_marshal.owner_protocol import REQUEST_ID_RE as OWNER_REQUEST_ID_RE
    from fleet_marshal.question_notice import open_questions
    from fleet_marshal.events import EVENT_SPECS, TERMINAL_STATES
    from fleet_marshal.ledger import validate_idempotency_key, validate_record_shape
    from fleet_marshal.broker import ControlBackend, ControlLedger, expected_state
    from fleet_marshal.compaction import SEGMENT_EVENTS, RETAINED, original_record
    from fleet_marshal.control_compaction import (
        ADMISSION_SCHEMA, RETRY_SCHEMA, compact_control, retry_digest, verified_records,
    )
    from fleet_marshal.retention import retention_enabled
    from fleet_marshal.engine import Engine, admission_failure_detail
    from fleet_marshal.lanes import LANES, lane_for, resolve_lane
    from fleet_marshal.roles import authorize, load_role_map, permissive_role_map
    from fleet_marshal.resultfile import execution_result_channel, kz_result_channel
    from fleet_marshal.registry import LiveRegistry
    from fleet_marshal.kz_capability import (
        execution_paths,
        kz_result_generation,
        validate_request,
    )
    from fleet_marshal.remote_capability import mint as mint_remote_capability
    from fleet_marshal.remote_capability import expected_remote_request, require_pro_service_replay
    from fleet_marshal.remote_capability import token_claims as remote_token_claims
    from fleet_marshal.remote_capability import validate_mint_request
    from fleet_marshal.topology import recorded_kind
    from fleet_marshal.execution_routes import LEGACY_ENDPOINTS
    from fleet_marshal.config import load_question_ttl
    from fleet_marshal.state import apply_event, extend_projection, has_result, lane_busy, project
    from fleet_marshal.delegation import overlapping_implementations, with_scope_diagnostics, remote_quota_full, origin_principal
    from fleet_marshal.evidence import run as run_evidence
    from fleet_marshal.investigator import profile_for
    from fleet_marshal.util import TASK_ID_RE, canonical_json, hash_object, new_event_id, new_task_id, now_iso, result_link_sha256, sha256
    from fleet_marshal.util import check_choice, check_int, check_name, check_text, parse_iso, sha256_text
    from fleet_marshal.implement_brief import implement_spec_path, validate_implement_prompt
    from fleet_marshal.util import relative_path_entry
    from fleet_marshal.util import READ_ONLY_MODES, CONTROL_PROJECTION_VERSION
    from fleet_marshal.blobstore import BlobClient, RETENTION_EXPIRED
    from fleet_marshal.results import publishable_secret_findings
    from fleet_marshal.gitpreflight import SubprocessGit, run_preflight
    from fleet_marshal.naming import task_branch, task_worktree
    from fleet_marshal.providers import default_provider_policy
    from fleet_marshal.agent_protocol import ATTEMPT_RESULT, ATTEMPTS_SHADOW, parse_request as parse_agent_request
    from fleet_marshal.pushed_results import DIRECTORY as PUSHED_RESULTS, PushedResultInbox
    from fleet_marshal.shadow_reports import ShadowReports
    from fleet_marshal.agent_capability import (
        claims_for_state as agent_claims_for_state,
        claims_for_standing_submitter as agent_claims_for_standing_submitter,
        managed_provider_identity,
        load_key as load_agent_capability_key,
        mint as mint_agent_capability,
        renew_compact_standing_claims,
        verify as verify_agent_capability,
        verify_for_cancellation_replay as verify_agent_capability_for_cancellation_replay,
        verify_for_renewal as verify_agent_capability_for_renewal,
    )
    from fleet_marshal.delegation import (
        POLICY_ID as DELEGATION_POLICY_ID,
        MAX_DESCENDANTS,
        assert_family_access,
        claude_effect_route,
        delegated_claude_node,
        family_members,
        grant_value,
        inherited_authority_active,
        normalize_scope,
        prompt_expands_authority,
        root_grant,
        validate_child as validate_delegated_child,
        validate_grant as validate_delegation_grant,
    )
    from fleet_marshal.events import packet_sha256 as task_packet_sha256
    from fleet_marshal.broker import expected_state as broker_expected_state
    from fleet_marshal.events import RESULT_PATH, SCHEMA_VERSION as TASK_SCHEMA_VERSION
    from fleet_marshal.resultfile import parse_result_file
except ImportError:  # pragma: no cover - reported by --check
    EVENT_SPECS = None
    TERMINAL_STATES = None

try:
    from fleet_marshal.remote_capability import BINDING_CLAIM_KEYS
except ImportError:  # pragma: no cover - reported by --check
    # Deliberately separate and deliberately not fatal, for the same reason as
    # the authority import below: this file and the package beside it are
    # installed together, but an operator who copies one of them alone must get a
    # service that starts and says so, not one that cannot be imported at all.
    # Without the symbol the package predates route-bound capabilities, so no
    # binding is stored and no topology is passed — exactly the pre-migration
    # behaviour, and `--check` reports the mismatch.
    BINDING_CLAIM_KEYS = None

try:
    from fleet_marshal.authority import load_authority
except ImportError:  # pragma: no cover - a package generation from before Mobility v2
    # Deliberately separate from the block above, and deliberately not fatal.
    #
    # The authority epoch is the *optional* half of the fencing contract: a
    # control plane that cannot read one mints capabilities without one, and an
    # endpoint that has never been pinned admits them. That is exactly the
    # pre-migration behaviour, and it is what lets this file be deployed before
    # or after the package it sits next to without a flag day. Refusing to start
    # instead would turn an ordering detail into an outage.
    def load_authority(*_args, **_kwargs):  # type: ignore[misc]
        return None


MAX_LINE_BYTES = 4 * 1024 * 1024
MAX_AGENT_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_BODY_BYTES = 64 * 1024
MAX_EVIDENCE_ATTEMPT_BYTES = 1024 * 1024
MAX_EVIDENCE_ATTEMPT_RECEIPTS = 16
SOCKET_MODE = 0o660
#: Refusals are kept for forensics, not forever: an unauthorised caller in a
#: loop must not be able to grow the authority store without bound.
MAX_REFUSALS = 2000
#: How long a dedupe key stays held for a task that was reserved and never
#: prepared. Long enough that a client which died mid-submit deduplicates onto
#: its own reservation when it retries; short enough that one crash cannot block
#: a key for the rest of the day.
RESERVATION_GRACE_SECONDS = 300

MANUAL_BINDINGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_manual_bindings (
    peer_uid       INTEGER NOT NULL,
    principal      TEXT NOT NULL,
    session_id     INTEGER NOT NULL,
    session_start  TEXT NOT NULL,
    session_cgroup TEXT NOT NULL,
    session_audit_id INTEGER NOT NULL DEFAULT 0,
    binding_version INTEGER NOT NULL DEFAULT 2,
    repo           TEXT NOT NULL,
    root_task_id   TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (peer_uid, principal, session_cgroup, repo)
)
"""

_TABLE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq                    INTEGER PRIMARY KEY AUTOINCREMENT,
    event                  TEXT NOT NULL,
    event_id               TEXT NOT NULL UNIQUE,
    task_id                TEXT NOT NULL,
    idempotency_key        TEXT NOT NULL,
    recorded_at            TEXT NOT NULL,
    peer_uid               INTEGER NOT NULL,
    peer_role              TEXT NOT NULL DEFAULT 'owner',
    previous_record_sha256 TEXT NOT NULL,
    record_sha256          TEXT NOT NULL,
    payload                TEXT NOT NULL,
    UNIQUE (task_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS events_task ON events (task_id);
CREATE TABLE IF NOT EXISTS dedupe (
    dedupe_key    TEXT PRIMARY KEY,
    task_id       TEXT NOT NULL,
    prompt_sha256 TEXT NOT NULL,
    execution_profile TEXT,
    reserved_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS refusals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    refused_at  TEXT NOT NULL,
    peer_uid    INTEGER NOT NULL,
    peer_role   TEXT NOT NULL,
    event       TEXT NOT NULL,
    task_id     TEXT NOT NULL,
    detail      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kz_sessions (
    task_id       TEXT NOT NULL,
    attempt       INTEGER NOT NULL,
    state         TEXT NOT NULL CHECK(state IN ('pending','bound')),
    nonce         TEXT NOT NULL,
    session_id    TEXT UNIQUE,
    request_sha256 TEXT NOT NULL,
    result_generation INTEGER NOT NULL DEFAULT 1,
    agent_capability TEXT,
    provider_pid   INTEGER,
    provider_start TEXT,
    provider_cgroup TEXT,
    provider_audit_session INTEGER,
    launcher_pid   INTEGER,
    launcher_start TEXT,
    launcher_cgroup TEXT,
    created_at    TEXT NOT NULL,
    bound_at      TEXT,
    PRIMARY KEY (task_id, attempt)
);

CREATE TABLE IF NOT EXISTS remote_admissions (
    jti             TEXT PRIMARY KEY,
    token_sha256    TEXT NOT NULL UNIQUE,
    task_id         TEXT NOT NULL,
    attempt         INTEGER NOT NULL,
    request_json    TEXT NOT NULL,
    claims_json     TEXT NOT NULL,
    state           TEXT NOT NULL CHECK(state IN ('minted','admitted')),
    receipt         TEXT,
    expires_at      INTEGER NOT NULL,
    minted_at       TEXT NOT NULL,
    admitted_at     TEXT,
    -- The exact (node, instance, lane, profile, agent, endpoint, inventory
    -- generation, route generation, node epoch) tuple this capability was minted
    -- against, canonicalised.  Stored so a lost-reply replay returns the same
    -- receipt for the same binding, and so a receipt can never be reinterpreted
    -- as belonging to a different incarnation after a replace or a relocate.
    binding_json    TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS remote_admissions_task
    ON remote_admissions (task_id, attempt);

CREATE TABLE IF NOT EXISTS agent_capabilities (
    task_id          TEXT NOT NULL,
    attempt          INTEGER NOT NULL,
    purpose          TEXT NOT NULL,
    principal        TEXT NOT NULL,
    packet_sha256    TEXT NOT NULL,
    session_nonce    TEXT NOT NULL,
    token             TEXT NOT NULL,
    token_sha256      TEXT NOT NULL UNIQUE,
    created_at        TEXT NOT NULL,
    PRIMARY KEY (task_id, attempt, purpose, principal)
);

-- One lost-reply receipt per relay binding. Only the current token remains
-- stored, and only in agent_capabilities. An older writer can ignore this
-- table safely because a different successor invalidates the receipt.
CREATE TABLE IF NOT EXISTS agent_relay_renewals (
    task_id           TEXT NOT NULL,
    attempt           INTEGER NOT NULL,
    purpose           TEXT NOT NULL,
    principal         TEXT NOT NULL,
    previous_sha256   TEXT NOT NULL,
    successor_sha256  TEXT NOT NULL,
    PRIMARY KEY (task_id, attempt, purpose, principal)
);

CREATE TABLE IF NOT EXISTS family_dedupe (
    authority_key   TEXT NOT NULL,
    parent_task_id  TEXT NOT NULL,
    principal       TEXT NOT NULL,
    dedupe_key      TEXT NOT NULL,
    content_sha256  TEXT NOT NULL,
    task_id         TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    PRIMARY KEY (authority_key, parent_task_id, principal, dedupe_key)
);
CREATE INDEX IF NOT EXISTS family_dedupe_task ON family_dedupe (task_id);
CREATE INDEX IF NOT EXISTS family_dedupe_owner
    ON family_dedupe (principal, parent_task_id, authority_key, task_id);

-- Intent-only family submissions wait here until the runner has obtained
-- source-host evidence through the existing coordinator/macOS endpoint boundary.  These
-- rows are deliberately not ledger events: an inaccessible checkout or a fake
-- SHA must not create a task, authorization or parent link.  The immutable
-- event suffix is appended only by ``agent_admission_complete`` below.
CREATE TABLE IF NOT EXISTS agent_admissions (
    task_id          TEXT PRIMARY KEY,
    request_key      TEXT NOT NULL UNIQUE,
    request_id       TEXT NOT NULL,
    peer_uid         INTEGER NOT NULL,
    source_principal TEXT NOT NULL,
    packet_draft     TEXT NOT NULL,
    content_sha256   TEXT NOT NULL,
    state            TEXT NOT NULL CHECK(state IN ('pending','attesting','refused')),
    claim_nonce      TEXT,
    claimed_at       TEXT,
    refusal          TEXT,
    created_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS agent_admissions_source
    ON agent_admissions (source_principal, state, created_at);
CREATE INDEX IF NOT EXISTS agent_admissions_parent
    ON agent_admissions (json_extract(packet_draft, '$.parent_task_id'));
CREATE INDEX IF NOT EXISTS agent_admissions_peer
    ON agent_admissions (peer_uid, source_principal);

CREATE TABLE IF NOT EXISTS agent_admission_refusals (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id          TEXT NOT NULL,
    request_key      TEXT NOT NULL,
    source_principal TEXT NOT NULL,
    detail           TEXT NOT NULL,
    refused_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS agent_admission_refusals_task
    ON agent_admission_refusals (task_id, id);

CREATE TABLE IF NOT EXISTS evidence_bodies (
    task_id       TEXT NOT NULL,
    attempt       INTEGER NOT NULL,
    receipt_id    TEXT NOT NULL,
    result_sha256 TEXT NOT NULL,
    result_bytes  INTEGER NOT NULL,
    result        TEXT NOT NULL,
    PRIMARY KEY (task_id, attempt, receipt_id)
);
CREATE INDEX IF NOT EXISTS evidence_bodies_attempt
    ON evidence_bodies (task_id, attempt);

"""


_EVENT_LOOKUP_INDEX = """
CREATE INDEX IF NOT EXISTS events_by_actor ON events (event, peer_uid, peer_role, task_id);
"""

_SESSION_LOOKUP_INDEXES = (
    "CREATE INDEX IF NOT EXISTS kz_managed_providers ON kz_sessions"
    " (provider_pid, provider_start, provider_cgroup, task_id, attempt)"
    " WHERE state='bound' AND agent_capability IS NOT NULL AND provider_pid IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS kz_ordinary_providers ON kz_sessions"
    " (task_id, attempt, provider_pid, provider_start, provider_cgroup)"
    " WHERE state='bound' AND agent_capability IS NULL AND provider_pid IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS kz_managed_cgroups ON kz_sessions (provider_cgroup, task_id)"
    " WHERE state='bound' AND agent_capability IS NOT NULL",
)

SCHEMA = _TABLE_SCHEMA + _EVENT_LOOKUP_INDEX + ";\n".join(_SESSION_LOOKUP_INDEXES) + ";\n"


class ControlDeployment:
    """Deployment IDs used to compare, never rewrite, durable records."""

    def __init__(
        self,
        coordinator_host: str = "coordinator",
        mac_host: str = "mac-node",
        linux_host: str = "linux-node",
        standing_account: str = "marshal-claude",
        managed_claude_account: str = "claude-ai-link",
        managed_grok_account: str = "marshal-grok",
        relay_account: str = "ai-link-agent",
        linux_hosts: Iterable[str] | None = None,
        named_mac_hosts: Iterable[str] = (),
        node_agent_keys: Iterable[str] = (),
    ) -> None:
        self.coordinator_host = coordinator_host
        self.mac_host = mac_host
        self.linux_host = linux_host
        self.linux_hosts = frozenset((linux_host,) if linux_hosts is None else linux_hosts)
        self.named_mac_hosts = frozenset(named_mac_hosts)
        self.node_agent_keys = frozenset(node_agent_keys)
        self.hosts = self.linux_hosts | self.named_mac_hosts | {coordinator_host, mac_host}
        self.mac_lane = lane_for("codex", mac_host)
        self.standing_principal = f"claude@{coordinator_host}"
        self.grok_principal = f"grok@{coordinator_host}"
        self.relay_principal = f"codex@{mac_host}"
        self.local_principals = frozenset({self.standing_principal, self.grok_principal})
        self.managed_claude_account = managed_claude_account
        self.managed_grok_account = managed_grok_account
        self.principals = {
            standing_account: self.standing_principal,
            managed_claude_account: self.standing_principal,
            managed_grok_account: self.grok_principal,
            relay_account: self.relay_principal,
        }
        self.family_targets = {"claude": coordinator_host, "codex": mac_host, "grok": coordinator_host}

    def manual_namespace(self, uid: int, principal: str, cgroup: str) -> str:
        return sha256(f"{self.coordinator_host}-manual-v2:{uid}:{principal}:{cgroup}".encode("ascii"))


def _legacy_deployment() -> ControlDeployment:
    """Match the running built-in lane generation for embedded callers."""
    from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS

    coordinator = next((lane.host for lane in LANES.values() if lane.target_agent == "claude"), "coordinator")
    nodes = {profile: route.host_token for route in INSTALLED_TRANSPORTS.values()
             if route.target_agent == "codex" and route.served for profile in route.profiles}
    return ControlDeployment(
        coordinator, nodes.get("codex-darwin", "mac-node"), nodes.get("codex-linux", "linux-node"),
        standing_account=f"claude-{coordinator}", managed_grok_account=f"grok-{coordinator}",
    )


def load_deployment_profile(path: Path) -> ControlDeployment:
    sys.path.insert(0, str(install_dir))
    try:
        from install_profile import read_protected
    finally:
        sys.path.pop(0)
    value = json.loads(read_protected(path), object_pairs_hook=_profile_fields)
    host_fields = {"coordinator_host", "mac_host", "linux_host"}
    account_fields = {
        "standing_account", "managed_claude_account", "managed_grok_account", "relay_account",
    }
    if (not isinstance(value, dict) or set(value) != host_fields | account_fields | {"schema_version"}
            or type(value["schema_version"]) is not int or value["schema_version"] != 1):
        raise ValueError("unknown coordinator profile schema")
    for fields, pattern in ((host_fields, r"[a-z0-9][a-z0-9_.-]{0,63}"),
                            (account_fields, r"[a-z_][a-z0-9_-]{0,31}")):
        if any(not isinstance(value[key], str) or not re.fullmatch(pattern, value[key])
               for key in fields) or len({value[key] for key in fields}) != len(fields):
            raise ValueError("coordinator profile requires distinct, valid host and account IDs")
    if any(value[key] == "root" for key in account_fields):
        raise ValueError("the root UID cannot be a family account")
    from fleet_marshal.node_contract import NODE_AGENTS
    from fleet_marshal.linux_node_catalog import LEGACY_HOST, catalog_installed, load_linux_nodes

    # Non-public profiles still use their configured Linux-role transport.
    profile_hosts = {value["linux_host"]} - {LEGACY_HOST}
    nodes = load_linux_nodes(
        reserved_hosts={value["coordinator_host"], value["mac_host"]} | profile_hosts,
    )
    linux_hosts = {name for name, node in nodes.items() if node.serves_linux_codex} | profile_hosts
    return ControlDeployment(
        **{field: value[field] for field in host_fields | account_fields},
        linux_hosts=linux_hosts if linux_hosts or catalog_installed() else None,
        node_agent_keys={route.lane_id for node in nodes.values() for route in node.routes.values()
                         if route.agent != "codex" and route.agent in NODE_AGENTS and node.platform == "linux"},
        named_mac_hosts={name for name, node in nodes.items() if node.serves_macos_codex},
    )


def _profile_fields(items) -> dict[str, Any]:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate coordinator profile field: {key}")
        result[key] = value
    return result


def _validate_family_accounts(deployment: ControlDeployment, roles, registry) -> None:
    accounts = set(deployment.principals)
    principals = set(deployment.principals.values())
    for principal, policy in (registry.agents.items() if registry is not None else ()):
        account = policy["account"]
        if principal in principals or account in accounts:
            raise ValueError("remote registry identity overlaps the coordinator family profile")
        accounts.add(account)
        principals.add(principal)
    reserved_uids = {0, os.geteuid(), *(roles.assignments if roles is not None else ())}
    for account in accounts:
        uid = pwd.getpwnam(account).pw_uid
        if uid in reserved_uids:
            raise ValueError("family accounts must have unique UIDs separate from authority roles")
        reserved_uids.add(uid)


def _in_family(states: dict[str, Any], anchor_id: str, task_id: str) -> bool:
    """Follow the packet lineage, including historical children without a link event."""
    visited = set()
    while task_id in states and task_id not in visited:
        if task_id == anchor_id:
            return True
        visited.add(task_id)
        task_id = states[task_id].packet.get("parent_task_id")
    return False


def _family_descendants(
    states: dict[str, Any], roots: set[str], *, recursive: bool = True,
) -> set[str]:
    """Find descendants of one or more roots in a single pass over the projection."""
    if not roots:
        return set()
    children_by_parent: dict[str, list[str]] = {}
    for task_id, state in states.items():
        parent = state.packet.get("parent_task_id")
        if parent is not None and (recursive or parent in roots):
            children_by_parent.setdefault(parent, []).append(task_id)
    selected = set()
    frontier = list(roots)
    for parent_id in frontier:
        for task_id in children_by_parent.get(parent_id, []):
            if task_id not in selected:
                selected.add(task_id)
                if recursive:
                    frontier.append(task_id)
    return selected


class ControlStore:
    def __init__(
        self,
        path: Path,
        topology: Any | None = None,
        *,
        agent_blobs: Any | None = None,
        registry: Any | None = None,
        agent_source_attestor: Any | None = None,
        review_result_root: Path | None = None,
        deployment: ControlDeployment | None = None,
    ) -> None:
        self.path = Path(path)
        self.question_ttl = load_question_ttl()
        self.deployment = deployment or _legacy_deployment()
        self.explicit_deployment = deployment is not None
        self.agent_blobs = agent_blobs
        self.agent_registry = registry
        # Production deliberately leaves this unset: the control UID cannot
        # see provider checkouts and must not gain sudo/network merely to do a
        # Git query.  Unit fixtures may inject a pure attestor; installed work
        # is persisted in ``agent_admissions`` for the fenced runner/endpoints.
        self.agent_source_attestor = agent_source_attestor
        self.review_result_root = Path(review_result_root) if review_result_root else None
        #: The inventory generation, resolved once at start exactly as the
        #: engine does. `None` means the legacy lane table, the shipped state.
        #: The *lifecycle* half is never cached: `ClaimAuthority` re-reads it
        #: inside every claim transaction, so a drain committed a millisecond
        #: ago is honoured rather than a projection this process made at boot.
        self.topology = topology
        self.node_log = None
        self.claim_authority = None
        if topology is not None and EVENT_SPECS is not None:
            from fleet_marshal.nodes import NodeLog
            from fleet_marshal.placement import ClaimAuthority

            self.claim_authority = ClaimAuthority(lambda: self.topology)
            if topology.node_state_dir is not None:
                self.node_log = NodeLog(topology.node_state_dir)
        self.lock = _TimedControlLock()
        # Derived only: every read is fenced by SQLite's external-writer
        # version and the exact ledger head. Never retain raw history.
        self._projection_cache = None
        self._head_count_cache = None
        self._event_insert_generation = 0
        self._transport_report = None
        self.shadow_reports = ShadowReports(self.path.parent / "shadow-attempts", self, LOGGER)
        self.pushed_results = PushedResultInbox(self.path.parent / PUSHED_RESULTS, self, LOGGER)
        self.connection = sqlite3.connect(str(self.path), timeout=30, check_same_thread=False)
        try:
            self._checked_projection_version()
        except ValueError:
            self.connection.close()
            raise
        # A restored SQLite file may inherit 0644. Tighten it before reading
        # authority metadata and again after initialization.
        os.chmod(self.path, 0o600)
        try:
            self.connection.execute("PRAGMA journal_mode=WAL")
            self.connection.execute("PRAGMA synchronous=FULL")
            self.connection.execute("PRAGMA foreign_keys=ON")
            with self.connection:
                self.connection.executescript("BEGIN IMMEDIATE;\n" + _TABLE_SCHEMA)
                # Recheck under the writer lock before committing any DDL.
                version = self._checked_projection_version()
                self._migrate()
                # Legacy stores acquire actor and provider columns in _migrate.
                self.connection.execute(_EVENT_LOOKUP_INDEX)
                for statement in _SESSION_LOOKUP_INDEXES:
                    self.connection.execute(statement)
                self.connection.execute(RETRY_SCHEMA)
                self.connection.execute(ADMISSION_SCHEMA)
                self.connection.execute(
                    "CREATE INDEX IF NOT EXISTS retained_admissions_actor"
                    " ON retained_admissions(event,peer_uid,peer_role,task_id)"
                )
                # The compactor publishes the segment format version atomically with its rows.
                if version < 3:
                    self.connection.execute("PRAGMA user_version=3")
        finally:
            os.chmod(self.path, 0o600)

    def _checked_projection_version(self) -> int:
        version = self.connection.execute('PRAGMA user_version').fetchone()[0]
        if not 0 <= version <= CONTROL_PROJECTION_VERSION:
            raise ValueError(f'unsupported control projection version {version}; '
                             f'this code supports {CONTROL_PROJECTION_VERSION}')
        return version

    def publish_transport_cooldowns(self, report) -> None:
        # Only numeric host diagnostics cross this boundary, never task data,
        # paths, stderr or the runner's private status file.
        if not isinstance(report, dict) or set(report) - self.deployment.hosts:
            raise AiLinkError("invalid transport diagnostics hosts")
        cleaned = {}
        for host, entry in report.items():
            if not isinstance(entry, dict) or set(entry) != {"failures", "retry_after_seconds"}:
                raise AiLinkError("invalid transport diagnostics fields")
            failures, delay = entry["failures"], entry["retry_after_seconds"]
            if type(failures) is not int or not 1 <= failures <= 1000000:
                raise AiLinkError("invalid transport failure count")
            if type(delay) not in (int, float) or not 0 <= delay <= 900:
                raise AiLinkError("invalid transport retry delay")
            cleaned[host] = {"failures": failures, "retry_after_seconds": delay}
        with self.lock:
            self._transport_report = (time.monotonic(), cleaned)

    def transport_cooldowns(self):
        with self.lock:
            if self._transport_report is None:
                return None
            received, report = self._transport_report
            age = time.monotonic() - received
            if not 0 <= age <= 65:  # Same freshness bound as runner-status.json.
                return None
            return {host: {**entry, "retry_after_seconds": round(entry["retry_after_seconds"] - age, 1)}
                    for host, entry in report.items() if entry["retry_after_seconds"] > age}

    @contextmanager
    def _write_transaction(self, *, lifecycle: bool = False) -> Iterator[None]:
        """Take the one global mutation order and commit before releasing it.

        SQLite's writer reservation is the task-authority lock across processes.
        It is always acquired before ``nodes.lock``.  A claim and a lifecycle
        mutation both use this context, and the SQLite commit happens while the
        lifecycle lock is still held, so neither operation can observe a middle
        state.  No reverse-order acquisition exists in controld.
        """
        with self.lock:
            # Family admission deliberately appends prepared, inherited
            # authorization and the parent link as one SQLite transaction.
            # ``append`` still owns all normal validation/role/CAS checks; a
            # nested call merely joins the already-held writer transaction so
            # no intermediate suffix can become durable after a crash.
            if self.connection.in_transaction:
                yield
                return
            self.connection.execute("BEGIN IMMEDIATE")
            cached = self._projection_cache
            insert_generation = self._event_insert_generation
            before = None
            serialization = (
                self.node_log.locked()
                if lifecycle and self.node_log is not None
                else nullcontext()
            )
            try:
                before = self._projection_key_unlocked()
                # A different writer may have upgraded the DB after this
                # process started. Check under the SQLite writer reservation.
                self._checked_projection_version()
                with serialization:
                    yield
                    self.connection.commit()
            except Exception:
                self._projection_cache = None
                try:
                    failed = self._projection_key_unlocked()
                finally:
                    self.connection.rollback()
                # Only the pre-transaction snapshot can survive a rejection.
                # Count successful inserts as well as comparing heads, so an
                # inner rollback cannot hide a tentative event from this fence.
                if (cached is not None and cached[0] == before == failed
                        and self._event_insert_generation == insert_generation
                        and self._projection_key_unlocked() == before):
                    self._projection_cache = cached
                raise

    def _migrate(self) -> None:
        """Add columns a store written by an earlier build does not have.

        Ledger history remains append-only.  Derived process bindings may be
        invalidated when an older representation cannot satisfy a stronger
        kernel-identity fence; they never authorize a ledger mutation by
        themselves.
        """
        columns = {
            row[1] for row in self.connection.execute("PRAGMA table_info(events)").fetchall()
        }
        if columns and "peer_role" not in columns:
            self.connection.execute(
                "ALTER TABLE events ADD COLUMN peer_role TEXT NOT NULL DEFAULT 'owner'"
            )
        dedupe_columns = {
            row[1] for row in self.connection.execute("PRAGMA table_info(dedupe)").fetchall()
        }
        if dedupe_columns and "execution_profile" not in dedupe_columns:
            self.connection.execute("ALTER TABLE dedupe ADD COLUMN execution_profile TEXT")
        admission_columns = {
            row[1]
            for row in self.connection.execute(
                "PRAGMA table_info(remote_admissions)"
            ).fetchall()
        }
        if admission_columns and "binding_json" not in admission_columns:
            self.connection.execute(
                "ALTER TABLE remote_admissions ADD COLUMN binding_json TEXT NOT NULL"
                " DEFAULT '{}'"
            )
        kz_columns = {
            row[1]
            for row in self.connection.execute("PRAGMA table_info(kz_sessions)").fetchall()
        }
        if kz_columns and "agent_capability" not in kz_columns:
            self.connection.execute(
                "ALTER TABLE kz_sessions ADD COLUMN agent_capability TEXT"
            )
        if kz_columns and "result_generation" not in kz_columns:
            self.connection.execute(
                "ALTER TABLE kz_sessions ADD COLUMN result_generation"
                " INTEGER NOT NULL DEFAULT 1"
            )
        for column, declaration in (
            ("provider_pid", "INTEGER"),
            ("provider_start", "TEXT"),
            ("provider_cgroup", "TEXT"),
            ("provider_audit_session", "INTEGER"),
            ("launcher_pid", "INTEGER"),
            ("launcher_start", "TEXT"),
            ("launcher_cgroup", "TEXT"),
        ):
            if kz_columns and column not in kz_columns:
                self.connection.execute(
                    f"ALTER TABLE kz_sessions ADD COLUMN {column} {declaration}"
                )
        manual_columns = {
            row[1]
            for row in self.connection.execute(
                "PRAGMA table_info(agent_manual_bindings)"
            ).fetchall()
        }
        self.connection.execute("DROP INDEX IF EXISTS agent_manual_bindings_scope_v2")
        if "repo" in manual_columns:
            return
        if manual_columns:
            self.connection.execute(
                "ALTER TABLE agent_manual_bindings RENAME TO legacy_manual_bindings"
            )
        self.connection.execute(MANUAL_BINDINGS_SCHEMA)
        if not manual_columns:
            return
        # Pre-v2 bindings used the shared audit session and cannot confer
        # cgroup authority. For v2 retain the exact kernel identity and derive
        # the repository only from the originally prepared root packet.
        if "binding_version" in manual_columns:
            audit_column = "session_audit_id" if "session_audit_id" in manual_columns else "0"
            rows = self.connection.execute(
                "SELECT peer_uid,principal,session_id,session_start,session_cgroup,"
                f" {audit_column},binding_version,root_task_id,created_at"
                " FROM legacy_manual_bindings WHERE binding_version=2 ORDER BY rowid"
            ).fetchall()
            seen = {}
            for row in rows:
                uid, principal, _, _, cgroup, _, _, root_task_id, _ = row
                scope = uid, principal, cgroup
                if scope in seen:
                    if seen[scope] != root_task_id:
                        raise RuntimeError("manual provider cgroup owns conflicting authority roots")
                    continue  # Older setsid() retry for the identical authority.
                seen[scope] = root_task_id
                prepared = self.connection.execute(
                    "SELECT payload FROM events WHERE task_id=? AND event='task_prepared'",
                    (root_task_id,),
                ).fetchall()
                if len(prepared) != 1:
                    raise RuntimeError("manual binding has no unique prepared root")
                repo = json.loads(prepared[0][0])["packet"]["repo"]
                self.connection.execute(
                    "INSERT INTO agent_manual_bindings (peer_uid,principal,session_id,"
                    " session_start,session_cgroup,session_audit_id,binding_version,"
                    " root_task_id,created_at,repo) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (*row, repo),
                )
        self.connection.execute("DROP TABLE legacy_manual_bindings")

    def lane_capacity(self, lane: str) -> int | None:
        """How many claims this lane may hold, or None if it is not a lane.

        Answered from the generation this service resolved at start, falling
        back to the built-in table. Both the authority and the scheduler must
        answer this the same way, or a claim the scheduler considers legal is
        refused here for a reason nothing reports.
        """
        if self.topology is not None:
            live = self.topology.live()
            if lane in live.lanes:
                return live.capacity(lane)
        if lane in LANES:
            return LANES[lane].concurrency
        return None

    def close(self) -> None:
        self.connection.close()

    # -- reads ------------------------------------------------------------

    COLUMNS = (
        "seq, event, event_id, task_id, idempotency_key, recorded_at,"
        " peer_uid, peer_role, previous_record_sha256, record_sha256, payload"
    )

    def records(self, since: int = 0) -> list[dict[str, Any]]:
        with self.lock:
            return self._records_unlocked(since)

    def record_page(self, since: int, until: int, max_bytes: int) -> list[dict[str, Any]]:
        if since < 0 or until < since or max_bytes < 1:
            raise ValueError("invalid history page bounds")
        max_bytes = min(max_bytes, 4 * 1024 * 1024)
        page, size = [], 32
        with self.lock:
            records = self._records_unlocked(since, stream=True)
            try:
                for record in records:
                    if record["seq"] > until:
                        break
                    encoded_size = len(json.dumps(record).encode("utf-8")) + 2
                    # Never split an event; one large event still makes progress.
                    if page and size + encoded_size > max_bytes:
                        break
                    page.append(record)
                    size += encoded_size
                    if size >= max_bytes:
                        break
            finally:
                records.close()
        return page

    def _records_unlocked(self, since: int = 0, *, stream: bool = False) -> list[dict[str, Any]] | Iterator[dict[str, Any]]:
        """Consume streams under self.lock and close them before releasing it."""
        def iterate():
            rows = self.connection.execute(
                f"SELECT {self.COLUMNS} FROM events WHERE seq > ? ORDER BY seq",
                (since,),
            )
            try:
                for row in rows:
                    yield self._row(row)
            finally:
                rows.close()
        records = iterate()
        return records if stream else list(records)

    def _projection_key_unlocked(self) -> tuple[int, tuple[int, str] | None]:
        version = self.connection.execute("PRAGMA data_version").fetchone()[0]
        head = self.connection.execute(
            "SELECT seq, record_sha256 FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return version, tuple(head) if head else None

    def _projection_unlocked(self) -> dict[str, Any]:
        """Return the private projection, including tentative local events."""
        before = self._projection_key_unlocked()
        cached = self._projection_cache
        if cached is not None and cached[0] == before:
            return cached[1]
        self._projection_cache = None
        states = None
        old_head = cached[0][1] if cached is not None else None
        if old_head is not None and before[1] is not None and before[1][0] > old_head[0]:
            # Include the anchor in the same SELECT snapshot as the suffix;
            # an independent probe could race a different connection's write.
            records = self._records_unlocked(old_head[0] - 1, stream=True)
            try:
                anchor = next(records, None)
                if anchor is not None and (anchor["seq"], anchor["record_sha256"]) == old_head:
                    states = extend_projection(cached[1], verified_records(
                        records, expected=old_head[0] + 1, previous=old_head[1],
                    ))
            finally:
                records.close()
        if states is None:
            # Drop the last reference to the old projection first: a cold
            # rebuild must not hold two whole projections in memory at once.
            cached = None
            records = self._records_unlocked(stream=True)
            try:
                states = project(verified_records(records))
            finally:
                records.close()
        # A different connection may commit between the head probe and SELECT.
        # A single SELECT is a valid snapshot, but an unstable key must never
        # make that snapshot the authority for a later request.
        if self.agent_registry is not None:
            for state in states.values():
                self.agent_registry.ensure_packet_repository(state.packet)
        after = self._projection_key_unlocked()
        if before == after:
            self._projection_cache = (after, states)
        else:
            self._projection_cache = None
        return states

    @staticmethod
    def _row(row: tuple) -> dict[str, Any]:
        return {
            "schema_version": 2,
            "seq": row[0],
            "event": row[1],
            "event_id": row[2],
            "task_id": row[3],
            "idempotency_key": row[4],
            "recorded_at": row[5],
            "peer_uid": row[6],
            "peer_role": row[7],
            "previous_record_sha256": row[8],
            "record_sha256": row[9],
            "payload": json.loads(row[10]),
        }

    def refusals(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.connection.execute(
            "SELECT refused_at, peer_uid, peer_role, event, task_id, detail"
            " FROM refusals ORDER BY id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
        return [
            {
                "refused_at": row[0],
                "peer_uid": row[1],
                "peer_role": row[2],
                "event": row[3],
                "task_id": row[4],
                "detail": row[5],
            }
            for row in rows
        ]

    def record_refusal(
        self, *, peer_uid: int, role: str, event: str, task_id: str, detail: str
    ) -> None:
        """Keep the last `MAX_REFUSALS`. A refusal is evidence, not storage."""
        with self.lock, self.connection:
            self.connection.execute(
                "INSERT INTO refusals (refused_at, peer_uid, peer_role, event, task_id, detail)"
                " VALUES (?,?,?,?,?,?)",
                (now_iso(), peer_uid, role, event[:64], task_id[:64], detail[:512]),
            )
            self.connection.execute(
                "DELETE FROM refusals WHERE id <= ("
                " SELECT MAX(id) - ? FROM refusals)",
                (MAX_REFUSALS,),
            )

    def head(self) -> dict[str, Any]:
        with self.lock:
            key = self._projection_key_unlocked()
            cached = self._head_count_cache
            if cached is not None and cached[0] == key:
                seq, head_sha256 = key[1] or (0, "0" * 64)
                count, segment = cached[1:]
            else:
                # Read count and head in the same SQLite snapshot even when
                # a different connection can write outside self.lock.
                count, seq, head_sha256, segment = self.connection.execute(
                    "SELECT (SELECT COUNT(*) FROM events), seq, record_sha256,"
                    " (SELECT CASE WHEN event='ledger_checkpoint' THEN record_sha256 END"
                    "  FROM events ORDER BY seq LIMIT 1)"
                    " FROM (SELECT 1)"
                    " LEFT JOIN (SELECT seq, record_sha256 FROM events ORDER BY seq DESC LIMIT 1)"
                    " ON TRUE"
                ).fetchone()
                if key == self._projection_key_unlocked():
                    self._head_count_cache = (key, count, segment)
        return {
            "records": count,
            **({"segment_sha256": segment} if segment else {}),
            "seq": seq if seq is not None else 0,
            "head_sha256": head_sha256 if head_sha256 is not None else "0" * 64,
        }

    def authority_identity(self) -> dict[str, Any]:
        """A non-secret identity for binding two operator reads to this store.

        The path itself and the filesystem identifiers stay private.  Their
        hashes let the runner prove that a positive control and the subsequent
        zero gate came from the same production database, while the changing
        ledger head remains an explicit control generation rather than being
        confused with store identity.
        """
        resolved = str(self.path.resolve())
        info = self.path.stat()
        path_sha256 = sha256_text(resolved)
        instance_sha256 = sha256(
            canonical_json(
                {
                    "path_sha256": path_sha256,
                    "device": int(info.st_dev),
                    "inode": int(info.st_ino),
                }
            )
        )
        head = self.head()
        inventory_generation = getattr(self.topology, "generation_id", None)
        if not isinstance(inventory_generation, str) or not inventory_generation:
            # Static and bounded: neither topology repr nor a path may leak into
            # the service log.  The client publishes the matching exact
            # fail-closed diagnostic for operator triage.
            LOGGER.warning(
                "control_authority degraded: inventory generation is unattested"
            )
        return {
            "schema_version": 1,
            "store": {
                "path_sha256": path_sha256,
                "instance_sha256": instance_sha256,
            },
            # Missing generation metadata is structurally unattested.  Do not
            # invent a second copy of a legacy sentinel here: the runner's
            # existing non-empty-string check will keep admission closed.
            "inventory_generation": inventory_generation,
            "control_generation": {
                "records": head["records"],
                "head_sha256": head["head_sha256"],
            },
        }

    def remote_mint(self, request: dict[str, Any], registry, remote_keys) -> str:
        """Mint from one authoritative, bounded projection under the store lock.

        The runner names a task and exact operation, but never uploads a ledger
        projection or a lease. Holding this lock through validation and signing
        makes the signed fence the one in the same authoritative snapshot; an
        append/reclaim cannot race between those steps.
        """
        with self.lock, self.connection:
            state = self.agent_state(str(request.get("task_id", "")))
            if state is None:
                claims = {
                    **self._agent_admission_remote_claims(request, registry),
                    "jti": secrets.token_hex(32),
                }
                admission_task_id = str(request.get("task_id", ""))
            else:
                claims = {
                    **self._authoritative_claims(request, state, registry),
                    "jti": secrets.token_hex(32),
                }
                admission_task_id = state.task_id
            binding = {
                field: claims[field]
                for field in (BINDING_CLAIM_KEYS or ())
                if field in claims
            }
            # Which control plane minted this. Absent on an installation that
            # has not established an authority record yet, and the endpoint
            # accepts that shape until it has seen an epoch once. See
            # `fleet_marshal/authority.py` for the fencing contract.
            authority = load_authority()
            if authority is not None:
                claims.update(authority.claims())
            key_id = claims["host"]
            pair = f"{key_id}-{claims['provider']}"
            if (pair in self.deployment.node_agent_keys and
                    claims.get("endpoint") == f"{pair}-ssh"):
                key_id = pair
            key = remote_keys.get(key_id)
            if key is None:
                raise ValueError("the remote host has no capability key")
            token = mint_remote_capability(claims, key)
            signed_claims = remote_token_claims(token)
            if signed_claims.get("jti") != claims["jti"]:
                raise RuntimeError("the capability signer changed its reserved jti")
            # Expired tokens have no authority and no retry value. Bounded
            # pruning keeps this exact-receipt table from growing forever.
            self.connection.execute(
                "DELETE FROM remote_admissions WHERE expires_at < ?",
                (int(time.time()),),
            )
            self.connection.execute(
                "INSERT INTO remote_admissions"
                " (jti, token_sha256, task_id, attempt, request_json, claims_json,"
                " state, receipt, expires_at, minted_at, admitted_at, binding_json)"
                " VALUES (?,?,?,?,?,?,'minted',NULL,?,?,NULL,?)",
                (
                    claims["jti"], sha256(token.encode("ascii")), admission_task_id,
                    claims["attempt"], canonical_json(request).decode("utf-8"),
                    canonical_json(signed_claims).decode("utf-8"),
                    signed_claims["expires_at"], now_iso(),
                    canonical_json(binding).decode("utf-8"),
                ),
            )
            return token

    def pro_service_digest(self, request: dict[str, Any], registry) -> str:
        """Expose only the launch identity needed for a new service capability."""
        if (set(request) != {"task_id", "attempt", "verb"}
                or type(request["attempt"]) is not int):
            raise ForbiddenError("malformed Pro service replay request")
        with self.lock:
            state = self.agent_state(str(request["task_id"]))
            if (state is None or state.attempt != request["attempt"]
                    or not recorded_kind(state.lane, state.route_binding).codex_on_darwin()):
                raise ForbiddenError("Pro service replay has no exact ledger attempt")
            verb = request["verb"]
            require_pro_service_replay(state, verb)
            # The stored bytes contribute to the historical launch SHA. The
            # pending ledger operation is the authority for the new SSHSIG.
            capability = (None if verb == "cleanup" and state.cleanup_launch_sha256
                          else self._managed_remote_agent_capability(state))
            expected = expected_remote_request(
                state, registry, verb, self.topology, managed_agent_capability=capability,
            )
            return expected["operands"][3]

    def _agent_admission_remote_claims(
        self, request: dict[str, Any], registry
    ) -> dict[str, Any]:
        """Reconstruct a macOS node source-preflight capability from a pending draft."""
        task_id = str(request.get("task_id") or "")
        row = self.connection.execute(
            "SELECT state,packet_draft,source_principal FROM agent_admissions"
            " WHERE task_id=?",
            (task_id,),
        ).fetchone()
        if row is None or row[0] != "attesting":
            raise ValueError("unknown remote capability task")
        packet = json.loads(str(row[1]))
        if registry.admission_source(packet)["host"] != self.deployment.mac_host:
            raise ValueError("source admission is not physically on macOS node")
        project = Path(registry.host(packet["repo"], self.deployment.mac_host)["path"]).name
        operands = [
            project,
            task_id,
            "1",
            sha256(canonical_json(packet)),
            packet["base_sha"],
            packet["mode"],
            hash_object(list(packet["scope"])),
            packet["repo_identity"],
        ]
        # The source-preflight route still resolves through the legacy endpoint table.
        endpoint = LEGACY_ENDPOINTS.get(self.deployment.mac_lane)
        if endpoint is None:
            raise UnavailableError("the macOS source-preflight endpoint is not installed")
        exact = {
            "provider": "codex",
            "host": self.deployment.mac_host,
            "endpoint": endpoint,
            "verb": "preflight",
            "task_id": task_id,
            "attempt": 1,
            "operands": operands,
            "payload_sha256": sha256(b""),
        }
        if request != exact:
            raise ValueError("remote source preflight differs from pending admission")
        return {
            "schema_version": 1,
            "endpoint": exact["endpoint"],
            "lane": self.deployment.mac_lane,
            "target_agent": "codex",
            "provider": "codex",
            "host": self.deployment.mac_host,
            "verb": "preflight",
            "task_id": task_id,
            "attempt": 1,
            "packet_sha256": operands[3],
            "operands_sha256": hash_object(operands),
            "payload_sha256": sha256(b""),
            "lease_id": None,
            "lease_owner": None,
        }

    def remote_admit(self, request: dict[str, Any], registry) -> dict[str, Any]:
        """Consume one minted jti against the current authoritative fence.

        This is called only by the root transport immediately before SSH. A
        committed reply which is lost is recovered by returning the same
        receipt for the same exact token/frame; no second admission is created.
        """
        expected_keys = {
            "jti", "token_sha256", "provider", "host", "endpoint", "verb",
            "task_id", "attempt", "operands", "payload_sha256",
        }
        if set(request) != expected_keys or not isinstance(request.get("operands"), list):
            raise ValueError("malformed remote admission request")
        jti = request.get("jti")
        token_sha = request.get("token_sha256")
        if (
            not isinstance(jti, str) or len(jti) != 64
            or any(character not in "0123456789abcdef" for character in jti)
            or not isinstance(token_sha, str) or len(token_sha) != 64
            or any(character not in "0123456789abcdef" for character in token_sha)
        ):
            raise ValueError("malformed remote admission identity")
        with self.lock, self.connection:
            row = self.connection.execute(
                "SELECT token_sha256, request_json, claims_json, state, receipt,"
                " expires_at, binding_json FROM remote_admissions WHERE jti = ?",
                (jti,),
            ).fetchone()
            if row is None or not secrets.compare_digest(str(row[0]), token_sha):
                raise ValueError("unknown remote admission capability")
            stored_request = json.loads(row[1])
            stored_claims = json.loads(row[2])
            frame_request = {
                field: request[field]
                for field in (
                    "provider", "host", "endpoint", "verb", "task_id", "attempt",
                    "operands", "payload_sha256",
                )
            }
            if frame_request != stored_request or stored_claims.get("jti") != jti:
                raise ValueError("remote admission differs from its minted request")
            if int(row[5]) < int(time.time()):
                raise ValueError("remote admission capability expired")
            if row[3] == "admitted":
                # A lost reply.  The same exact token and frame returns the same
                # receipt and creates no second side effect.  It must not,
                # however, resurrect a fenced executor: if the incarnation this
                # capability names has since been replaced or revoked, the replay
                # is refused rather than answered from the row.
                if not isinstance(row[4], str) or len(row[4]) != 64:
                    raise RuntimeError("remote admission receipt is corrupt")
                self._assert_binding_current(json.loads(row[6] or "{}"))
                # Cleanup can name an unclaimed Linux attempt number that
                # will be reused after retry. Recheck the terminal binding.
                service_replay = (
                    stored_claims["verb"] == "cleanup"
                    or (stored_claims["verb"] == "cancel"
                        and recorded_kind(stored_claims.get("lane", ""), stored_claims).codex_on_darwin())
                )
                if (not service_replay and "expire_attempts" not in stored_claims
                        and "salvage" not in stored_claims):
                    return {"ok": True, "action": "retry", "receipt": row[4]}

            state = self.agent_state(str(request["task_id"]))
            if state is None:
                authoritative = self._agent_admission_remote_claims(
                    stored_request, registry
                )
            else:
                # Reprojected here, inside the transaction, against live inventory and
                # the live node lifecycle log.  A drain, revoke, replacement or
                # relocate committed between mint and admit is therefore seen by the
                # admission rather than by the machine at the far end.
                authoritative = self._authoritative_claims(
                    stored_request, state, registry
                )
            if stored_claims.get("expire_attempts") != authoritative.get("expire_attempts"):
                raise ValueError("remote attempt expiry was revoked by authoritative state")
            if stored_claims.get("discard_work") != authoritative.get("discard_work"):
                raise ValueError("remote work discard was revoked by authoritative state")
            if stored_claims.get("salvage") != authoritative.get("salvage"):
                raise ValueError("remote salvage was revoked by authoritative state")
            for field, value in authoritative.items():
                if stored_claims.get(field) != value:
                    raise ValueError(
                        f"remote admission {field} was revoked by authoritative state"
                    )
                    
            if row[3] == "admitted":
                # Expiry still has the same terminal authorization after replay.
                return {"ok": True, "action": "retry", "receipt": row[4]}
            receipt = secrets.token_hex(32)
            updated = self.connection.execute(
                "UPDATE remote_admissions SET state='admitted', receipt=?, admitted_at=?"
                " WHERE jti=? AND state='minted'",
                (receipt, now_iso(), jti),
            )
            if updated.rowcount != 1:
                raise RuntimeError("remote admission lost its atomic reservation")
            return {"ok": True, "action": "admit", "receipt": receipt}

    def _authoritative_claims(self, request, state, registry) -> dict[str, Any]:
        """Re-derive the exact claim set from authoritative state.

        The topology argument is passed only when the installed package knows
        what to do with it; see the `BINDING_CLAIM_KEYS` import above.
        """
        if self.topology is not None:
            self._check_named_mac_submission(state.packet, owner=True, lane=state.lane)
        # Target preflight and exact-base transfer happen before a provider
        # attempt exists, so there cannot be a managed-family launch token yet.
        # Only execution-bound verbs hash the token-bearing macOS node payload.
        managed_capability = None
        if (state.packet.get("mode") != "dot" and request.get("verb") not in {"preflight", "import-base", "export-base"}
                and not (request.get("verb") == "cleanup" and state.cleanup_launch_sha256)):
            managed_capability = self._managed_remote_agent_capability(state)
        if BINDING_CLAIM_KEYS is None:  # pragma: no cover - mismatched install
            claims = validate_mint_request(
                request,
                state,
                registry,
                managed_agent_capability=managed_capability,
            )
        else:
            claims = validate_mint_request(
                request,
                state,
                registry,
                self.topology,
                managed_agent_capability=managed_capability,
            )
        policies = getattr(registry, "agents", {})
        if policies and origin_principal(
            self._projection_unlocked(), state, require_root=False
        ) in policies:
            # Signed by control, inherited from the root, never caller supplied.
            claims["capacity_class"] = "partner"
        return claims

    def _managed_remote_agent_capability(self, state) -> bytes | None:
        """Return the exact authority-held token embedded in a macOS node launch.

        A managed Codex payload is the ordinary prompt plus this server-minted
        family token.  Remote SSHSIG minting must therefore hash the same
        envelope rather than the prompt alone.  The runner cannot supply this
        value: it is read back from the control-owned row under the same store
        lock as remote capability validation.
        """
        if state.packet.get("delegation_authority") is None:
            return None
        provider, host = managed_provider_identity(state)
        if (provider, host) != ("codex", self.deployment.mac_host):
            return None
        row = self.connection.execute(
            "SELECT token, token_sha256 FROM agent_capabilities"
            " WHERE task_id=? AND attempt=? AND purpose='managed-provider'"
            " AND principal=? AND packet_sha256=?",
            (state.task_id, state.attempt, self.deployment.relay_principal, state.packet_sha256),
        ).fetchone()
        if row is None:
            raise ValueError("managed macOS node start has no authority-held agent capability")
        try:
            token = base64.b64decode(str(row[0]).encode("ascii"), validate=True)
        except (UnicodeEncodeError, ValueError) as error:
            raise ValueError("stored managed macOS node agent capability is malformed") from error
        if sha256(token) != row[1]:
            raise ValueError("stored managed macOS node agent capability hash is stale")
        return token

    def _assert_binding_current(self, binding: dict[str, Any]) -> None:
        """Is the incarnation a stored admission names still the live one?

        Used on the idempotent replay path.  Returning a stored receipt is the
        whole point of `jti` — a lost reply must not create a second side effect —
        but a receipt is a statement about one incarnation, and re-issuing it
        after that incarnation was replaced or revoked would let a late executor
        walk back in through the retry door.  So the replay is answered only
        while the binding is still current; otherwise it is refused, which is
        also what an executor with a stale token deserves.
        """
        if not binding or self.topology is None:
            return
        from fleet_marshal.topology import RouteBinding

        node_id = binding.get("node_id")
        if not node_id:
            return
        payload = {
            "generation_id": binding.get("inventory_generation", ""),
            "node_id": node_id,
            "instance_id": binding.get("instance_id", ""),
            "route": "",
            "endpoint": binding.get("endpoint", ""),
            "authority_epoch": int(binding.get("node_authority_epoch", 1)),
            "lane": binding.get("lane", ""),
            "profile": binding.get("profile", ""),
            "target_agent": binding.get("target_agent", ""),
            "route_generation": int(binding.get("route_generation", 1)),
        }
        allowed, detail = self.topology.live().permits_execution(
            RouteBinding.from_payload(payload)
        )
        if not allowed:
            raise ValueError(f"remote admission replay is fenced: {detail}")

    @staticmethod
    def _kz_process_identity(pid: int | None) -> tuple[int | None, str | None, str | None]:
        """Return the authenticated boundary process identity, if available.

        Direct store tests and historical in-process callers have no socket
        peer PID.  Production always supplies ``SO_PEERCRED``; only that path
        may reclaim a reservation whose previous launcher has died.
        """
        if pid is None:
            return None, None, None
        try:
            _parent, start, cgroup = _proc_identity(pid)
        except (OSError, ValueError, ForbiddenError) as error:
            raise ValueError("cannot fence the coordinator boundary launcher") from error
        return pid, start, cgroup

    @staticmethod
    def _kz_exact_process_alive(
        pid: Any, start: Any, cgroup: Any
    ) -> bool | None:
        """Return a fail-closed, tri-state exact-process observation.

        ``False`` is reserved for proof that this incarnation is gone: procfs
        reports the PID absent, or the live PID has another start time.  A
        malformed stored fence, an unreadable/malformed procfs record, or a
        cgroup disagreement is not proof of death and returns ``None``.  Callers
        must retain the reservation on ``None``; otherwise a transient procfs
        failure could authorize a second provider while the first is live.
        """
        if (
            not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid < 1
            or not isinstance(start, str)
            or not isinstance(cgroup, str)
            or not re.fullmatch(r"[0-9a-f]{64}", start)
            or not re.fullmatch(r"[0-9a-f]{64}", cgroup)
        ):
            return None
        try:
            _parent, observed_start, observed_cgroup = _proc_identity(pid)
        except OSError as error:
            if error.errno in {errno.ENOENT, errno.ESRCH}:
                return False
            return None
        except (UnicodeError, ValueError, ForbiddenError):
            return None
        if not secrets.compare_digest(start, observed_start):
            return False
        if not secrets.compare_digest(cgroup, observed_cgroup):
            return None
        return True

    def kz_begin(
        self,
        request: dict[str, Any],
        registry,
        agent_key: bytes | None = None,
        *,
        peer_pid: int | None = None,
    ) -> dict[str, Any]:
        """Atomically authorize one exact boundary operation.

        Only the root-owned helper reaches this method (the dispatcher checks
        its kernel role).  Start reserves the task/attempt before invoking
        the session launcher, closing the double-start window between process creation and the
        later ``session_started`` ledger event.
        """
        from fleet_marshal.state import project
        from fleet_marshal.util import hash_object, session_display_name

        with self._write_transaction():
            task_id = str(request.get("task_id", ""))
            state = self.agent_state(task_id)
            if state is None:
                return self._agent_admission_kz_begin(request, registry)
            verb, _operands = validate_request(request, state, registry)
            managed_run = verb in {"claude-run", "grok-run"}
            result_generation = int(_operands[-1]) if managed_run else 1
            row = self.connection.execute(
                "SELECT state, nonce, session_id, request_sha256, result_generation,"
                " agent_capability,"
                " provider_pid, provider_start, provider_cgroup, provider_audit_session,"
                " launcher_pid, launcher_start, launcher_cgroup, created_at"
                " FROM kz_sessions"
                " WHERE task_id = ? AND attempt = ?",
                (state.task_id, state.attempt),
            ).fetchone()
            needs_agent_capability = isinstance(
                state.packet.get("delegation_authority"), dict
            )

            def mark_ordinary_result_provider(
                response: dict[str, Any], stored_capability: object
            ) -> dict[str, Any]:
                """Mark only the server-proven ordinary result-only session."""
                provider, host = managed_provider_identity(state)
                channel = execution_result_channel(
                    packet_channel=state.packet.get("result_channel"),
                    mode=state.mode,
                    target_agent=str(state.packet.get("target_agent")),
                    target_host=str(state.packet.get("target_host")),
                    delegation_authority=state.packet.get("delegation_authority"),
                    lane=state.lane,
                )
                if (
                    verb in {"start", "inspect"}
                    and stored_capability is None
                    and not needs_agent_capability
                    and state.mode in {"ask", "review"}
                    and provider == "claude"
                    and host == self.deployment.coordinator_host
                    and channel == "broker-submit"
                ):
                    response["ordinary_result_provider"] = True
                    response["result_generation"] = result_generation
                return response
            # Executor leases rotate across scheduler restarts.  The immutable
            # launch identity is the task/attempt/packet/verb/operands/payload;
            # validate_request already proves the current lease before this
            # stable retry fingerprint is consulted.
            request_sha = hash_object(
                {
                    key: value
                    for key, value in request.items()
                    if key not in {"lease_id", "lease_owner"}
                }
            )
            # A delegation-capability run is fenced at bind by launcher
            # identity, so its reservation must record that identity even
            # when it starts through the plain start verb; otherwise every
            # later bind fails as "another launch process".
            # Every production start has a kernel-authenticated boundary
            # process.  Fence ordinary starts too: otherwise a crash between
            # reservation and bind leaves an unowned ``pending`` row forever.
            launcher = self._kz_process_identity(peer_pid)
            if verb in {"start", "claude-run", "grok-run"}:
                display_name = session_display_name(
                    str(state.packet.get("prompt") or ""),
                    state.repo,
                    str(state.packet.get("target_agent") or "claude"),
                    state.task_id,
                )
                if row is not None:
                    (
                        row_state, _nonce, session_id, stored_sha, stored_generation,
                        stored_capability,
                        _provider_pid, _provider_start, _provider_cgroup,
                        _provider_audit_session, _launcher_pid, _launcher_start,
                        _launcher_cgroup, _created_at,
                    ) = row
                    if needs_agent_capability and agent_key is None:
                        raise ValueError("managed coordinator start has no agent capability authority")
                    if needs_agent_capability and stored_capability is None:
                        token = self.agent_mint(
                            {
                                "task_id": state.task_id,
                                "packet_sha256": state.packet_sha256,
                                "attempt": state.attempt,
                                "session_nonce": _nonce,
                            },
                            key=agent_key,
                        )
                        stored_capability = base64.b64encode(token).decode("ascii")
                        self.connection.execute(
                            "UPDATE kz_sessions SET agent_capability=?"
                            " WHERE task_id=? AND attempt=?",
                            (stored_capability, state.task_id, state.attempt),
                        )
                    if managed_run and stored_generation != result_generation:
                        if (
                            result_generation != stored_generation + 1
                            or result_generation != kz_result_generation(state)
                            or row_state != "bound"
                            or not session_id
                            or state.session is None
                            or int(state.session.get("result_generation", 1))
                            != stored_generation
                            or state.open_questions()
                            or not any(
                                item.answer is not None
                                and item.answered_seq
                                > state.latest_active_lane_result_seq()
                                for item in state.questions.values()
                            )
                        ):
                            raise ValueError(
                                "managed coordinator result generation cannot widen or skip"
                            )
                        provider_alive = self._kz_exact_process_alive(
                            _provider_pid, _provider_start, _provider_cgroup
                        )
                        if provider_alive is not False:
                            response = {
                                "ok": True,
                                "action": "pending",
                                "nonce": _nonce,
                                "display_name": display_name,
                                "result_generation": result_generation,
                            }
                            if provider_alive is None:
                                response["inspection_deferred"] = True
                            else:
                                response["previous_generation_running"] = True
                            if stored_capability is not None:
                                response["managed_agent"] = True
                            return response
                        if launcher[0] is None:
                            raise ValueError(
                                "managed coordinator continuation has no authenticated launcher"
                            )
                        updated = self.connection.execute(
                            "UPDATE kz_sessions SET state='pending', session_id=NULL,"
                            " request_sha256=?, result_generation=?,"
                            " provider_pid=NULL, provider_start=NULL, provider_cgroup=NULL,"
                            " provider_audit_session=NULL, launcher_pid=?, launcher_start=?,"
                            " launcher_cgroup=?, bound_at=NULL"
                            " WHERE task_id=? AND attempt=? AND state='bound'"
                            " AND result_generation=?",
                            (
                                request_sha,
                                result_generation,
                                *launcher,
                                state.task_id,
                                state.attempt,
                                stored_generation,
                            ),
                        )
                        if updated.rowcount != 1:
                            raise ValueError(
                                "managed coordinator continuation reservation changed concurrently"
                            )
                        response = {
                            "ok": True,
                            "action": "start",
                            "nonce": _nonce,
                            "display_name": display_name,
                            "result_generation": result_generation,
                            "continued": True,
                        }
                        if stored_capability is not None:
                            response["managed_agent"] = True
                        return mark_ordinary_result_provider(
                            response, stored_capability
                        )
                    if managed_run and stored_sha != request_sha:
                        raise ValueError(
                            "a different start is already reserved for this result generation"
                        )
                    if row_state == "bound" and session_id:
                        # A crash after process bind but before session_started
                        # is recoverable.  Adopt a live exact process; if it is
                        # authoritatively gone and the ledger has no session,
                        # return the same reservation to one new launcher.
                        ledger_generation = (
                            int(state.session.get("result_generation", 1))
                            if state.session is not None
                            else 0
                        )
                        needs_adoption = managed_run and (
                            state.session is None
                            or ledger_generation != stored_generation
                        )
                        provider_alive = (
                            self._kz_exact_process_alive(
                                _provider_pid, _provider_start, _provider_cgroup
                            )
                            if needs_adoption
                            else True
                        )
                        if needs_adoption and provider_alive is False:
                            if launcher[0] is None:
                                raise ValueError(
                                    "managed coordinator recovery has no authenticated launcher"
                                )
                            self.connection.execute(
                                "UPDATE kz_sessions SET state='pending', session_id=NULL,"
                                " provider_pid=NULL, provider_start=NULL, provider_cgroup=NULL,"
                                " provider_audit_session=NULL, launcher_pid=?, launcher_start=?,"
                                " launcher_cgroup=?, bound_at=NULL"
                                " WHERE task_id=? AND attempt=? AND state='bound'",
                                (*launcher, state.task_id, state.attempt),
                            )
                            response = {
                                "ok": True, "action": "start", "nonce": _nonce,
                                "display_name": display_name, "recovered": True,
                                "result_generation": stored_generation,
                            }
                            if stored_capability is not None:
                                response["managed_agent"] = True
                            return response
                        if needs_adoption and provider_alive is None:
                            response = {
                                "ok": True, "action": "pending", "nonce": _nonce,
                                "display_name": display_name,
                                "result_generation": stored_generation,
                                "inspection_deferred": True,
                            }
                            if stored_capability is not None:
                                response["managed_agent"] = True
                            return response
                        response = {
                            "ok": True, "action": "existing", "session_id": session_id,
                            "display_name": display_name,
                        }
                        if managed_run:
                            response["result_generation"] = stored_generation
                        if needs_adoption:
                            # The boundary committed the exact provider bind,
                            # but the runner may have crashed after receiving
                            # its reply and before appending session_started.
                            # Replay the same start receipt so a restarted
                            # engine can publish that missing ledger suffix;
                            # never start a second provider.
                            response["adopt_session"] = True
                        if stored_capability is not None:
                            # The MAC stays inside the trusted control plane.
                            # The provider is authorized later by its registered
                            # process ancestry, never by a readable bearer file.
                            response["managed_agent"] = True
                            response["provider_process"] = {
                                "pid": _provider_pid,
                                "start": _provider_start,
                                "cgroup": _provider_cgroup,
                            }
                        return mark_ordinary_result_provider(
                            response, stored_capability
                        )
                    if stored_sha != request_sha:
                        raise ValueError("a different start is already reserved for this attempt")
                    launcher_alive: bool | None = True
                    if launcher[0] is not None:
                        if (_launcher_pid, _launcher_start, _launcher_cgroup) == (
                            None, None, None
                        ):
                            # Rolling-upgrade rows have no process fence.  Keep
                            # a fresh reservation idempotent, then recover it
                            # after the same bounded grace used by dedupe rows.
                            try:
                                age = (
                                    dt.datetime.now(dt.timezone.utc)
                                    - dt.datetime.fromisoformat(
                                        str(_created_at).replace("Z", "+00:00")
                                    )
                                ).total_seconds()
                            except (TypeError, ValueError):
                                launcher_alive = None
                            else:
                                launcher_alive = (
                                    None if age < RESERVATION_GRACE_SECONDS else False
                                )
                        else:
                            launcher_alive = self._kz_exact_process_alive(
                                _launcher_pid, _launcher_start, _launcher_cgroup
                            )
                    if (
                        launcher[0] is not None
                        and launcher_alive is False
                    ):
                        self.connection.execute(
                            "UPDATE kz_sessions SET launcher_pid=?, launcher_start=?,"
                            " launcher_cgroup=? WHERE task_id=? AND attempt=?"
                            " AND state='pending'",
                            (*launcher, state.task_id, state.attempt),
                        )
                        response = {
                            "ok": True, "action": "start", "nonce": _nonce,
                            "display_name": display_name, "recovered": True,
                        }
                        if managed_run:
                            response["result_generation"] = stored_generation
                        if stored_capability is not None:
                            response["managed_agent"] = True
                        return response
                    response = {
                        "ok": True, "action": "pending", "nonce": _nonce,
                        "display_name": display_name,
                    }
                    if managed_run:
                        response["result_generation"] = stored_generation
                    if launcher[0] is not None and launcher_alive is None:
                        response["inspection_deferred"] = True
                    if stored_capability is not None:
                        response["managed_agent"] = True
                    return mark_ordinary_result_provider(
                        response, stored_capability
                    )
                nonce = secrets.token_hex(32)
                if needs_agent_capability and agent_key is None:
                    raise ValueError("managed coordinator start has no agent capability authority")
                encoded_capability = None
                if needs_agent_capability:
                    token = self.agent_mint(
                        {
                            "task_id": state.task_id,
                            "packet_sha256": state.packet_sha256,
                            "attempt": state.attempt,
                            "session_nonce": nonce,
                        },
                        key=agent_key,
                    )
                    encoded_capability = base64.b64encode(token).decode("ascii")
                self.connection.execute(
                    "INSERT INTO kz_sessions"
                    " (task_id, attempt, state, nonce, session_id, request_sha256,"
                    " result_generation,"
                    " agent_capability, launcher_pid, launcher_start, launcher_cgroup,"
                    " created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        state.task_id,
                        state.attempt,
                        "pending",
                        nonce,
                        None,
                        request_sha,
                        result_generation,
                        encoded_capability,
                        *launcher,
                        now_iso(),
                    ),
                )
                response = {
                    "ok": True, "action": "start", "nonce": nonce,
                    "display_name": display_name,
                }
                if managed_run:
                    response["result_generation"] = result_generation
                if encoded_capability is not None:
                    response["managed_agent"] = True
                return mark_ordinary_result_provider(response, encoded_capability)

            # Preflight is a gate before start. A previous failed start may
            # still hold a bound row for this attempt; that must not block a
            # fresh receipt. Session verbs below still require the bind.
            if verb in {"preflight", "prepare-review"}:
                return {"ok": True, "action": "allow"}

            if verb == "cancel-task":
                expected_session = request.get("session_id")
                if row is None:
                    response = {
                        "ok": True, "action": "allow",
                        "reservation_state": "absent",
                    }
                    if needs_agent_capability:
                        response["managed_agent"] = True
                    return response
                (
                    row_state, _nonce, session_id, _stored_sha, _stored_generation,
                    _agent_capability,
                    _provider_pid, _provider_start, _provider_cgroup,
                    _provider_audit_session, _launcher_pid, _launcher_start,
                    _launcher_cgroup, _created_at,
                ) = row
                if row_state == "pending":
                    response = {
                        "ok": True, "action": "allow", "nonce": _nonce,
                        "reservation_state": "pending",
                        "result_generation": _stored_generation,
                    }
                    if _agent_capability is not None:
                        response["managed_agent"] = True
                    return response
                ledger_session = (
                    str(state.session["session_id"])
                    if state.session is not None
                    else None
                )
                if (
                    not session_id
                    or (
                        session_id != expected_session
                        and not (
                            ledger_session == expected_session
                            and _stored_generation
                            > int(state.session.get("result_generation", 1))
                        )
                    )
                ):
                    raise ValueError("the coordinator cancellation names another bound session")
                response = {
                    "ok": True, "action": "allow", "nonce": _nonce,
                    "reservation_state": "bound",
                    "session_id": session_id,
                    "result_generation": _stored_generation,
                }
                if _provider_pid is not None:
                    response["provider_process"] = {
                        "pid": _provider_pid,
                        "start": _provider_start,
                        "cgroup": _provider_cgroup,
                    }
                if _agent_capability is not None:
                    response["managed_agent"] = True
                return response

            if row is not None:
                (
                    row_state, _nonce, session_id, _stored_sha, _stored_generation,
                    _agent_capability,
                    _provider_pid, _provider_start, _provider_cgroup,
                    _provider_audit_session, _launcher_pid, _launcher_start,
                    _launcher_cgroup, _created_at,
                ) = row
                expected_session = request.get("session_id")
                if row_state != "bound" or not session_id or session_id != expected_session:
                    raise ValueError("the coordinator session is not durably bound to this attempt")
            elif verb in {
                "deliver", "inspect", "result", "cancel-task", "terminal-cleanup"
            }:
                raise ValueError("the coordinator session has no durable broker binding")
            response = {"ok": True, "action": "allow"}
            if verb in {"export-base", "base-spool-cleanup", "import-base"}:
                source = registry.source_for_packet(state.packet)
                if "principal" in source:
                    response["source"] = source
            # Return the authority-created ownership marker for bound-session
            # operations. The root helper checks it against session metadata before
            # it can touch a session; runner input can never choose this nonce.
            if row is not None:
                response["nonce"] = _nonce
                if verb in {"cancel-task", "terminal-cleanup"} and _provider_pid is not None:
                    response["provider_process"] = {
                        "pid": _provider_pid,
                        "start": _provider_start,
                        "cgroup": _provider_cgroup,
                    }
                if _agent_capability is not None:
                    response["managed_agent"] = True
            return mark_ordinary_result_provider(
                response, _agent_capability if row is not None else None
            )

    def _agent_admission_kz_begin(
        self, request: dict[str, Any], registry
    ) -> dict[str, Any]:
        """Authorize one coordinator source preflight against a pending intent."""
        task_id = str(request.get("task_id") or "")
        row = self.connection.execute(
            "SELECT state,packet_draft,source_principal FROM agent_admissions"
            " WHERE task_id=?",
            (task_id,),
        ).fetchone()
        if (
            row is None
            or row[0] != "attesting"
        ):
            raise ValueError("unknown coordinator capability task")
        packet = json.loads(str(row[1]))
        host_record = registry.admission_source(packet)
        if host_record["host"] != self.deployment.coordinator_host:
            raise ValueError("source admission is not physically on coordinator")
        operands = [
            str(host_record["path"]),
            packet["base_sha"],
            packet["mode"],
            hash_object(list(packet["scope"])),
            packet["branch"] or "-",
            packet["worktree"] or "-",
            packet["repo_identity"],
        ]
        expected = {
            "schema_version": 1,
            "verb": "preflight",
            "task_id": task_id,
            "attempt": 0,
            "packet_sha256": sha256(canonical_json(packet)),
            "operands_sha256": hash_object(operands),
            "payload_sha256": sha256(b""),
            "session_id": None,
        }
        if request != expected:
            raise ValueError("coordinator source preflight differs from pending admission")
        response = {"ok": True, "action": "allow", "agent_admission": True}
        brief_spec = implement_spec_path(packet["mode"], packet["prompt"], packet["scope"])
        if brief_spec is not None:
            response["brief_spec"] = brief_spec
        if "principal" in host_record:
            response["source"] = host_record
            response["source_branch"] = packet.get("source_branch")
        return response

    def kz_bind(
        self, request: dict[str, Any], *, peer_pid: int | None = None
    ) -> dict[str, Any]:
        """Finish the start reservation with the id returned by the session launcher."""
        from fleet_marshal.state import project

        task_id = str(request.get("task_id", ""))
        attempt = request.get("attempt")
        nonce = str(request.get("nonce", ""))
        session_id = str(request.get("session_id", ""))
        provider_pid = request.get("provider_pid")
        provider_start = request.get("provider_start")
        provider_cgroup = request.get("provider_cgroup")
        provider_audit_session = request.get("provider_audit_session")
        result_generation = request.get("result_generation", 1)
        if not isinstance(attempt, int) or not session_id.startswith("s-"):
            raise ValueError("malformed coordinator session binding")
        if (
            not isinstance(result_generation, int)
            or isinstance(result_generation, bool)
            or result_generation < 1
            or result_generation > 99
        ):
            raise ValueError("malformed coordinator result generation binding")
        with self.lock, self.connection:
            row = self.connection.execute(
                "SELECT state, nonce, session_id, agent_capability, result_generation,"
                " provider_pid,"
                " provider_start, provider_cgroup, provider_audit_session,"
                " launcher_pid, launcher_start, launcher_cgroup"
                " FROM kz_sessions"
                " WHERE task_id = ? AND attempt = ?",
                (task_id, attempt),
            ).fetchone()
            if row is None:
                raise ValueError("no pending coordinator start to bind")
            state = self.agent_state(task_id)
            if (
                state is None
                or state.attempt != attempt
                or state.status not in {"running", "waiting"}
            ):
                raise ValueError("the coordinator task stopped before its process was bound")
            provider, host = managed_provider_identity(state)
            result_channel = execution_result_channel(
                packet_channel=state.packet.get("result_channel"),
                mode=state.mode,
                target_agent=str(state.packet.get("target_agent")),
                target_host=str(state.packet.get("target_host")),
                delegation_authority=state.packet.get("delegation_authority"),
                lane=state.lane,
            )
            ordinary_result_boundary = (
                row[3] is None
                and result_channel == "broker-submit"
                and state.mode in {"ask", "review"}
                and provider == "claude"
                and host == self.deployment.coordinator_host
            )
            if row[4] != result_generation:
                raise ValueError("the coordinator bind names another result generation")
            upgrade_ordinary_binding = False
            if row[0] == "bound":
                if row[2] != session_id:
                    raise ValueError("the coordinator attempt is already bound to another session")
                observed_identity = tuple(row[5:9])
                if ordinary_result_boundary and observed_identity == (
                    None, None, None, None
                ):
                    # Rolling-upgrade rows from the former provider-file path
                    # were bound to the exact provider session but carried no process
                    # identity. The already capability-authorized root endpoint
                    # may attach that identity once; every later retry compares
                    # all fields and can never replace it.
                    upgrade_ordinary_binding = True
                else:
                    if (row[3] is not None or ordinary_result_boundary) and (
                        row[5] != provider_pid
                        or row[6] != provider_start
                        or row[7] != provider_cgroup
                        or row[8] != provider_audit_session
                    ):
                        raise ValueError("the coordinator provider process binding differs on retry")
                    return {"ok": True, "duplicate": True}
            if not secrets.compare_digest(str(row[1]), nonce):
                raise ValueError("the coordinator start nonce does not match")
            if row[3] is not None and peer_pid is not None:
                launcher = self._kz_process_identity(peer_pid)
                if tuple(row[9:12]) == (None, None, None):
                    # Rolling-upgrade reservation: a capability-bearing start
                    # recorded no launcher identity before this release.  The
                    # nonce above already authenticated this binder; adopt its
                    # identity exactly once.  The compare-and-swap condition
                    # makes a concurrent adopter lose visibly instead of
                    # silently overwriting the first recorded identity.
                    adopted = self.connection.execute(
                        "UPDATE kz_sessions SET launcher_pid=?, launcher_start=?,"
                        " launcher_cgroup=? WHERE task_id=? AND attempt=?"
                        " AND launcher_pid IS NULL AND launcher_start IS NULL"
                        " AND launcher_cgroup IS NULL",
                        (*launcher, task_id, attempt),
                    )
                    if adopted.rowcount != 1:
                        raise ValueError(
                            "the coordinator bind came from another launch process"
                        )
                elif tuple(row[9:12]) != launcher:
                    raise ValueError("the coordinator bind came from another launch process")
            if row[3] is not None or ordinary_result_boundary:
                if (
                    not isinstance(provider_pid, int)
                    or isinstance(provider_pid, bool)
                    or provider_pid < 1
                    or not isinstance(provider_start, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", provider_start)
                    or not isinstance(provider_cgroup, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", provider_cgroup)
                ):
                    raise ValueError("coordinator bind has no exact provider process identity")
                if row[3] is not None:
                    if (
                        not isinstance(provider_audit_session, int)
                        or isinstance(provider_audit_session, bool)
                        or provider_audit_session < 1
                        or provider_audit_session >= 2**32 - 1
                    ):
                        raise ValueError(
                            "managed coordinator bind has no exact provider audit session"
                        )
                    manual = self.connection.execute(
                        "SELECT root_task_id FROM agent_manual_bindings"
                        " WHERE session_audit_id=? LIMIT 1",
                        (provider_audit_session,),
                    ).fetchone()
                    if manual is not None:
                        raise ValueError(
                            "managed coordinator process shares a standing audit session"
                        )
                    collision = self.connection.execute(
                        "SELECT task_id FROM kz_sessions WHERE state='bound'"
                        " AND provider_audit_session=? AND task_id<>? LIMIT 1",
                        (provider_audit_session, task_id),
                    ).fetchone()
                    if collision is not None:
                        raise ValueError(
                            "managed coordinator audit session belongs to another task"
                        )
                else:
                    collision = self.connection.execute(
                        "SELECT task_id FROM kz_sessions WHERE state='bound'"
                        " AND provider_pid=? AND provider_start=?"
                        " AND provider_cgroup=? AND task_id<>? LIMIT 1",
                        (
                            provider_pid, provider_start, provider_cgroup, task_id,
                        ),
                    ).fetchone()
                    if collision is not None:
                        raise ValueError(
                            "ordinary coordinator result process belongs to another task"
                        )
            if upgrade_ordinary_binding:
                cursor = self.connection.execute(
                    "UPDATE kz_sessions SET provider_pid=?,provider_start=?,"
                    " provider_cgroup=?,provider_audit_session=?,bound_at=?"
                    " WHERE task_id=? AND attempt=? AND state='bound'"
                    " AND provider_pid IS NULL AND provider_start IS NULL"
                    " AND provider_cgroup IS NULL AND provider_audit_session IS NULL",
                    (
                        provider_pid, provider_start, provider_cgroup,
                        provider_audit_session, now_iso(), task_id, attempt,
                    ),
                )
                if cursor.rowcount != 1:
                    raise ValueError(
                        "the ordinary coordinator provider binding changed during upgrade"
                    )
                return {"ok": True, "duplicate": False, "upgraded": True}
            cursor = self.connection.execute(
                "UPDATE kz_sessions SET state='bound', session_id=?, provider_pid=?,"
                " provider_start=?, provider_cgroup=?, provider_audit_session=?, bound_at=?"
                " WHERE task_id=? AND attempt=? AND state='pending'",
                (
                    session_id, provider_pid, provider_start, provider_cgroup,
                    provider_audit_session,
                    now_iso(), task_id, attempt,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError("the coordinator start changed while its provider was bound")
            return {"ok": True, "duplicate": False, "upgraded": False}

    def managed_claims_for_peer(
        self, peer_pid: int, *, principal: str | None = None,
        peer_start: str | None = None,
        include_state_seq: bool = False,
        states: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Resolve a provider descendant to its exact broker-held task binding.

        The provider never receives the family bearer. Its usable identity is
        the exact root-bound provider process ancestry and cgroup. This also
        distinguishes a managed run from an ordinary Claude process when both
        intentionally share the manual Claude UID.
        """
        match = self._managed_binding_for_peer(
            peer_pid,
            principal=principal,
            peer_start=peer_start,
            states=states,
        )
        if match is None:
            return None
        state, attempt, _root = match
        claims = agent_claims_for_state(
            state,
            session_nonce=sha256(b"server-process-binding"),
            ttl_seconds=60,
        )
        if include_state_seq:
            claims = {**claims, "_state_seq": state.last_seq}
        return claims

    def _managed_binding_for_peer(
        self, peer_pid: int, *, principal: str | None = None,
        peer_start: str | None = None,
        states: dict[str, Any] | None = None,
    ) -> tuple[Any, int, tuple[int, str, str]] | None:
        """Resolve one active bound root, metering before ledger projection."""
        if principal is not None and principal not in self.deployment.local_principals:
            return None
        if peer_start is not None:
            try:
                observed_peer_start = _proc_identity(peer_pid)[1]
            except (OSError, ValueError, ForbiddenError):
                return None
            if not secrets.compare_digest(observed_peer_start, peer_start):
                return None
        # Snapshot procfs outside the lock, then look up only the bounded set
        # of ancestor PIDs. A PID hit still requires its start and cgroup.
        ancestry = {pid: (start, cgroup) for pid, start, cgroup in _peer_ancestry_snapshot(peer_pid)}
        if not ancestry:
            return None
        matches: list[tuple[Any, int, tuple[int, str, str]]] = []
        placeholders = ",".join("?" for _ in ancestry)
        with self.lock:
            rows = self.connection.execute(
                "SELECT task_id,attempt,provider_pid,provider_start,provider_cgroup"
                " FROM kz_sessions WHERE state='bound' AND provider_pid IS NOT NULL"
                f" AND agent_capability IS NOT NULL AND provider_pid IN ({placeholders})",
                tuple(ancestry),
            ).fetchall()
            for task_id, attempt, pid, start, cgroup in rows:
                if ancestry.get(pid) != (str(start), str(cgroup)):
                    continue
                if states is None:
                    states = self._projection_unlocked()
                state = states.get(str(task_id))
                if state is None or state.attempt != int(attempt) or state.status not in {"claimed", "running", "waiting"}:
                    continue
                state_principal = "@".join(managed_provider_identity(state))
                if state_principal not in self.deployment.local_principals or (
                    principal is not None and state_principal != principal
                ):
                    continue
                matches.append((state, int(attempt), (pid, str(start), str(cgroup))))
        if len(matches) > 1:
            raise ForbiddenError("agent process belongs to multiple active managed sessions")
        if not matches:
            return None
        state, attempt, root = matches[0]
        if peer_start is not None:
            try:
                final_peer_start = _proc_identity(peer_pid)[1]
            except (OSError, ValueError, ForbiddenError):
                return None
            if not secrets.compare_digest(final_peer_start, peer_start):
                return None
        # Only this selected task escapes; the cached snapshot remains private.
        return copy.deepcopy(state), attempt, root

    def ordinary_result_claims_for_peer(
        self, peer_pid: int, *, principal: str
    ) -> dict[str, Any] | None:
        """Bind one ordinary owner task's result tool to its exact provider process.

        This is deliberately not family authority.  It can authorize only the
        structured ``submit_result`` operation for the task whose provider PID
        is the live ancestor of the calling MCP process.
        """
        if principal != self.deployment.standing_principal:
            return None
        with self.lock:
            rows = self.connection.execute(
                "SELECT task_id,attempt,provider_pid,provider_start,provider_cgroup"
                " FROM kz_sessions WHERE state='bound'"
                " AND agent_capability IS NULL AND provider_pid IS NOT NULL"
            ).fetchall()
            if not rows:
                return None
            states = self._projection_unlocked()
        matches: list[Any] = []
        for task_id, attempt, root_pid, root_start, root_cgroup in rows:
            state = states.get(str(task_id))
            if (
                state is None
                or state.attempt != int(attempt)
                or state.status not in {"running", "waiting"}
                or state.mode not in {"ask", "review"}
                or managed_provider_identity(state) != ("claude", self.deployment.coordinator_host)
                or execution_result_channel(
                    packet_channel=state.packet.get("result_channel"),
                        mode=state.mode,
                        target_agent=str(state.packet.get("target_agent")),
                        target_host=str(state.packet.get("target_host")),
                        delegation_authority=state.packet.get("delegation_authority"),
                        lane=state.lane,
                )
                != "broker-submit"
            ):
                continue
            try:
                exact_descendant = _process_descends_from(
                    peer_pid,
                    int(root_pid),
                    str(root_start),
                    str(root_cgroup),
                )
            except (OSError, ValueError, ForbiddenError):
                exact_descendant = False
            if exact_descendant:
                matches.append(state)
        if len(matches) > 1:
            raise ForbiddenError(
                "provider process belongs to multiple ordinary result sessions"
            )
        if not matches:
            return None
        state = matches[0]
        return {
            "purpose": "ordinary-provider-result",
            "principal": principal,
            "task_id": state.task_id,
            "packet_sha256": state.packet_sha256,
            "attempt": state.attempt,
        }

    @staticmethod
    def _manual_process_binding(peer_pid: int) -> tuple[int, str, str]:
        """Return one ordinary provider session/process-scope identity.

        Ordinary Claude sessions can share an unset or user-manager audit ID. The
        stable boundary available without changing the session launcher is their live POSIX
        session root, fenced by its start time, plus the caller's exact systemd
        scope cgroup. A helper moved into a sibling scope therefore has no
        existing family binding even when its UID and audit session are equal.
        """
        try:
            session_id = os.getsid(peer_pid)
        except OSError as error:
            raise ForbiddenError("agent peer session is unavailable") from error
        _parent, start, root_cgroup = _proc_identity(session_id)
        if not _process_descends_from(peer_pid, session_id, start, root_cgroup):
            raise ForbiddenError("agent peer left its fenced process session")
        try:
            _peer_parent, _peer_start, peer_cgroup = _proc_identity(peer_pid)
        except (OSError, ValueError, ForbiddenError) as error:
            raise ForbiddenError("agent peer process scope is unavailable") from error
        return session_id, start, peer_cgroup

    def _assert_manual_cgroup_not_managed(self, cgroup: str, *, principal: str) -> None:
        """Fence detached descendants of every durable managed coordinator session.

        A provider can change its session id with ``setsid`` but it cannot
        leave the systemd/cgroup boundary registered by the root helper.  Keep
        bound rows as tombstones after terminal completion so such a helper is
        never reclassified as an ordinary standing-policy coordinator.
        """
        row = self.connection.execute(
            "SELECT task_id FROM kz_sessions WHERE state='bound'"
            " AND provider_cgroup=? AND agent_capability IS NOT NULL LIMIT 1",
            (cgroup,),
        ).fetchone()
        if row is not None:
            raise ForbiddenError(
                f"{principal} process remains inside a managed provider boundary"
            )

    def manual_claims_for_peer(
        self, peer_pid: int, peer_uid: int, *, principal: str, recovery_read: bool = False,
        target_task_id: str | None = None, recovery_rescue: bool = False,
    ) -> dict[str, Any] | None:
        """Resolve the requested family, or the cgroup's sole repository default."""
        if target_task_id is not None and not isinstance(target_task_id, str):
            raise ForbiddenError("task identity must be text")
        _session_id, _start, cgroup = self._manual_process_binding(peer_pid)
        with self.lock:
            self._assert_manual_cgroup_not_managed(cgroup, principal=principal)
            bindings = dict(self.connection.execute(
                "SELECT repo,root_task_id FROM agent_manual_bindings WHERE"
                " peer_uid=? AND principal=? AND session_cgroup=?"
                " AND binding_version=2",
                (peer_uid, principal, cgroup),
            ))
            if not bindings:
                return None
            # Resolve the lineage against one protected projection snapshot.
            states = self._projection_unlocked()
            if target_task_id is None:
                if len(bindings) != 1:
                    raise ForbiddenError("manual session spans repositories; specify a task ID")
                state = states.get(next(iter(bindings.values())))
            else:
                state = states.get(target_task_id)
                visited = set()
                while state is not None and state.packet.get("parent_task_id"):
                    if state.task_id in visited:
                        raise ForbiddenError("cyclic task lineage")
                    visited.add(state.task_id)
                    state = states.get(state.packet["parent_task_id"])
                namespace = self.deployment.manual_namespace(peer_uid, principal, cgroup)
                if state is None or (
                    state.task_id != bindings.get(state.repo)
                    and not self._manual_owns_standing_root(state, peer_uid, principal, namespace)
                ):
                    raise ForbiddenError("task is outside this delegated task family")
                if state.repo not in bindings:
                    # First access after attestation (or recovery of a pre-upgrade
                    # historical root): install this repo's pointer only after
                    # proving its exact session above. Leave other pointers alone.
                    self.bind_manual_peer(
                        peer_pid, peer_uid, principal=principal, root_task_id=state.task_id,
                        expected_namespace=namespace, keep_existing=True,
                    )
            state = copy.deepcopy(state)
        if state is None:
            return None
        if not state.compacted and state.status in {"cancelled", "cancelling"}:
            # Server-local read context only: never mint a bearer or authorize
            # submission/answer/tell from a cancelled root. The original exact
            # cgroup may still inspect and retrieve its already preserved work.
            return {"task_id": state.task_id} if recovery_read or recovery_rescue else None
        return agent_claims_for_standing_submitter(
            state,
            session_nonce=sha256(
                f"manual:{peer_uid}:{principal}:{cgroup}".encode("utf-8")
            ),
            ttl_seconds=60, read_only=recovery_read,
        )

    def manual_namespace_for_peer(
        self, peer_pid: int, peer_uid: int, *, principal: str
    ) -> str:
        """Derive standing-root idempotency from the authenticated coordinator unit."""
        _session_id, _start, cgroup = self._manual_process_binding(peer_pid)
        with self.lock:
            self._assert_manual_cgroup_not_managed(cgroup, principal=principal)
        return self.deployment.manual_namespace(peer_uid, principal, cgroup)

    def _manual_root_owned_unlocked(
        self, task_id: str, packet: dict[str, Any], peer_uid: int,
        principal: str, namespace: str | None,
    ) -> bool:
        """Prove a standing root from its immutable admission suffix."""
        if (
            packet.get("parent_task_id") is not None
            or packet.get("delegation_submitter_role") != "standing-root"
            or f"{packet.get('source_agent')}@{packet.get('source_host')}" != principal
        ):
            return False
        if packet.get("mode") == "dot":
            row = self.connection.execute(
                "SELECT peer_uid,peer_role FROM events WHERE task_id=? AND event='task_prepared'",
                (task_id,),
            ).fetchone()
            if row is None or int(row[0]) != peer_uid or row[1] != "family-authority":
                return False
            if namespace is None:
                return True
            return self.connection.execute(
                "SELECT 1 FROM family_dedupe WHERE authority_key=?"
                " AND parent_task_id='root' AND principal=? AND task_id=?",
                (f"standing:{principal}:{packet['repo']}:{namespace}", principal, task_id),
            ).fetchone() is not None
        rows = self.connection.execute(
            "SELECT idempotency_key,peer_uid,peer_role,json_extract(payload, '$.request_id') FROM events"
            " WHERE task_id=? AND event='task_inherited_authorized'"
            " UNION ALL SELECT idempotency_key,peer_uid,peer_role,request_id FROM retained_admissions"
            " WHERE task_id=? AND event='task_inherited_authorized'",
            (task_id, task_id),
        ).fetchall()
        if len(rows) != 1:
            return False
        row = rows[0]
        if int(row[1]) != peer_uid or row[2] != "family-authority":
            return False
        request_id = row[3]
        if not isinstance(request_id, str):
            return False
        request_key = (sha256((namespace + ":" + request_id).encode("utf-8"))[:32]
                       if namespace is not None else str(row[0]).removeprefix("agent-authorize:"))
        if not re.fullmatch(r"[0-9a-f]{32}", request_key):
            return False
        if row[0] != f"agent-authorize:{request_key}":
            return False
        prepared = self.connection.execute(
            "SELECT peer_uid,peer_role FROM events WHERE task_id=? AND event='task_prepared'"
            " AND idempotency_key=?"
            " UNION ALL SELECT peer_uid,peer_role FROM retained_admissions"
            " WHERE task_id=? AND event='task_prepared' AND idempotency_key=?",
            (task_id, f"agent-prepare:{request_key}", task_id, f"agent-prepare:{request_key}"),
        ).fetchone()
        return (
            prepared is not None and int(prepared[0]) == peer_uid
            and prepared[1] == "family-authority"
        )

    def _inherited_tasks_for_peer_unlocked(self, peer_uid: int) -> set[str]:
        return {row[0] for row in self.connection.execute(
            "SELECT DISTINCT task_id FROM events WHERE event='task_inherited_authorized'"
            " AND peer_uid=? AND peer_role='family-authority'"
            " UNION ALL SELECT task_id FROM retained_admissions WHERE event='task_inherited_authorized'"
            " AND peer_uid=? AND peer_role='family-authority'", (peer_uid, peer_uid),
        )}

    def _pending_admission_exists(self, task_id: str) -> bool:
        """A routing hint only; recovery rechecks ownership in one transaction."""
        if not TASK_ID_RE.fullmatch(task_id):
            return False
        with self.lock:
            return self.connection.execute(
                "SELECT 1 FROM agent_admissions WHERE task_id=?", (task_id,)
            ).fetchone() is not None

    def _filter_family_summaries(self, selected, request, *, principal=None, submission_parent=None):
        """Filter only identities the caller has already been authorized to read."""
        filters = {key: request[key] for key in _FAMILY_LIST_FILTERS[:-1] if key in request}
        if any(not isinstance(value, str) or not value or len(value) > 512
               for value in filters.values()):
            raise ForbiddenError("task search filters must be nonempty text up to 512 characters")
        submitted_only = request.get("submitted_by_caller") is True
        if submitted_only and not principal:
            raise ForbiddenError("submission recovery requires an authenticated principal")
        if not filters and not submitted_only:
            return selected
        found = []
        with self.lock:
            states = self._projection_unlocked()
            for summary in selected:
                task_id = summary["task_id"]
                if "prefix" in filters and not (task_id.startswith(filters["prefix"])
                        or task_id.removeprefix("task-").startswith(filters["prefix"])):
                    continue
                if "dedupe_key" in filters and not self.connection.execute(
                    "SELECT 1 FROM family_dedupe WHERE task_id=? AND dedupe_key=?",
                    (task_id, filters["dedupe_key"]),
                ).fetchone():
                    continue
                pending = self.connection.execute(
                    "SELECT packet_draft,request_id FROM agent_admissions WHERE task_id=?",
                    (task_id,),
                ).fetchone()
                if "request_id" in filters:
                    ids = {row[0] for row in self.connection.execute(
                        "SELECT json_extract(payload, '$.request_id') FROM events"
                        " WHERE task_id=? AND event='task_inherited_authorized'"
                        " UNION ALL SELECT request_id FROM retained_admissions"
                        " WHERE task_id=? AND event='task_inherited_authorized'",
                        (task_id, task_id),
                    ).fetchall()}
                    if pending is not None:
                        ids.add(pending[1])
                    candidate = states.get(task_id)
                    dot_match = (candidate is not None and candidate.mode == "dot"
                                 and candidate.packet.get("dot_request_sha256")
                                 == sha256_text(filters["request_id"]))
                    if filters["request_id"] not in ids and not dot_match:
                        continue
                state = states.get(task_id)
                packet = state.packet if state else json.loads(pending[0]) if pending else {}
                if "repo" in filters and filters["repo"] not in (packet.get("repo"), packet.get("repo_identity")):
                    continue
                if submitted_only and (packet.get("parent_task_id") != submission_parent
                        or f"{packet.get('source_agent')}@{packet.get('source_host')}" != principal):
                    continue
                if "search" in filters:
                    prompt = packet.get("prompt")
                    if not isinstance(prompt, str) or filters["search"].casefold() not in prompt.casefold():
                        continue
                found.append({**summary, "submission_request_id": filters["request_id"]}
                             if "request_id" in filters and submitted_only else summary)
        return found

    def remote_principal(self, peer_uid):
        policies = self.agent_registry.agents if self.agent_registry is not None else {}
        try:
            account = pwd.getpwuid(peer_uid).pw_name
        except KeyError:
            return None
        return next((principal for principal, policy in policies.items()
                     if policy["account"] == account), None)

    def agent_ping(self, request):
        response = {"ok": True, "surface": "task-family"}
        if request.get("stuck_nodes") is True:
            response["stuck_nodes"] = self.topology.drained_nodes() if self.topology is not None else []
        return response

    def remote_request(self, frame, *, peer_uid, principal, key):
        """A configured SSH peer may operate only its nonce-bound families.

        Reuse immutable standing admissions and server-local claims, not a new
        session table or a caller-selected bearer. Owner/kernel binding remains
        entirely on the existing path.
        """
        namespace = frame.get("server_session_namespace")
        if not isinstance(namespace, str) or "capability" in frame:
            raise ForbiddenError("remote family request needs its gateway namespace, not a bearer")
        operation, request = frame["op"], dict(frame["request"])
        permitted = _FAMILY_READ_OPERATIONS | {
            "family_rescue", "ping", "submit_prepared", "family_cancel", "family_tell",
            "family_interrupt", "family_answer", "family_accept_result",
        }
        if operation not in permitted:
            raise ForbiddenError("remote requester cannot act as a provider or owner")
        all_mine = request.pop("all_mine", False)
        if type(all_mine) is not bool or (
            all_mine and operation not in _FAMILY_READ_OPERATIONS | {"family_cancel", "family_answer"}
        ):
            raise ForbiddenError("all-mine permits only explicit reads, answers and cancellation")
        ownership_namespace = None if all_mine else namespace

        def owned_root(state):
            seen = set()
            while state is not None and state.packet.get("parent_task_id"):
                if state.task_id in seen:
                    raise ForbiddenError("cyclic task lineage")
                seen.add(state.task_id)
                state = states.get(state.packet["parent_task_id"])
            if state is not None and self._manual_root_owned_unlocked(state.task_id, state.packet, peer_uid, principal, ownership_namespace):
                return state
            return None

        def owns_pending(row, packet):
            if packet.get("parent_task_id"):
                # A pending descendant was already authorized by the server
                # against this parent. Its submitting provider may have another
                # UID/principal/nonce; visibility still belongs to the root.
                return owned_root(states.get(packet["parent_task_id"])) is not None
            return (int(row[2]) == peer_uid and row[3] == principal
                    and packet.get("delegation_submitter_role") == "standing-root"
                    and f"{packet.get('source_agent')}@{packet.get('source_host')}" == principal
                    and (all_mine or row[0] == sha256((namespace + ":" + row[1]).encode())[:32]))

        if operation == "ping":
            return {**self.agent_ping(request), "server_bound": True}
        if operation == "children" and request.get("own_session") is True:
            # Check ownership under the lock using SQLite and the projection.
            # Published projection objects are copy-on-write, so summaries and
            # pagination can use the snapshot outside the lock and let admissions
            # proceed.
            cursor = request.get("cursor", "")
            if not isinstance(cursor, str) or len(cursor) > 100:
                raise ForbiddenError("invalid task-list cursor")
            with self.lock:
                states = self._projection_unlocked()
                roots = {
                    task_id for task_id in self._inherited_tasks_for_peer_unlocked(peer_uid)
                    if task_id in states and self._manual_root_owned_unlocked(
                        task_id, states[task_id].packet, peer_uid, principal, ownership_namespace,
                    )
                }
                family = roots | _family_descendants(states, roots)
                pending = {}
                for row in self.connection.execute(
                    "SELECT request_key,request_id,peer_uid,source_principal,packet_draft,state,refusal"
                    " FROM agent_admissions WHERE (peer_uid=? AND source_principal=?)"
                    " OR json_extract(packet_draft, '$.parent_task_id')"
                    " IN (SELECT value FROM json_each(?)) ORDER BY rowid",
                    (peer_uid, principal, json.dumps(sorted(family))),
                ):
                    packet = json.loads(row[4])
                    if packet["task_id"] not in states and owns_pending(row, packet):
                        pending[packet["task_id"]] = self._pending_agent_response(
                            packet, created=False, state=row[5], refusal=row[6])["task"]
            if any(key in request for key in _FAMILY_LIST_FILTERS):
                selected = {task_id: states[task_id].summary() for task_id in family}
                selected.update(pending)
                # Filters read SQLite and take the lock themselves.
                selected = self._filter_family_summaries(list(selected.values()), request, principal=principal)
                summaries = (item for item in sorted(selected, key=lambda item: item["task_id"])
                             if item["task_id"] > cursor)
            else:
                # Unfiltered: every task is listed, so summarise only this page
                # (and one more to know there is a next page). Summarising all
                # of an all-mine family per page made a listing quadratic.
                summaries = (pending[task_id] if task_id in pending else states[task_id].summary()
                             for task_id in sorted(family | pending.keys()) if task_id > cursor)
            page, size, more = [], 0, False
            for summary in summaries:
                item_size = len(json.dumps(summary, ensure_ascii=True).encode())
                if item_size > 2 * 1024 * 1024:
                    # Keep current questions when unrelated history takes the
                    # summary over the discovery budget.
                    questions = open_questions(summary)
                    last_seq = summary.get("last_seq")
                    summary = {"task_id": summary["task_id"], "status": summary.get("status"),
                               "summary_truncated": True}
                    item_size = len(json.dumps(summary).encode())
                    if questions:
                        with_questions = {**summary, "questions": questions, "last_seq": last_seq}
                        question_size = len(json.dumps(with_questions).encode())
                        if question_size <= 2 * 1024 * 1024:
                            summary, item_size = with_questions, question_size
                if page and (len(page) >= 100 or size + item_size > 2 * 1024 * 1024):
                    more = True
                    break
                page.append(summary)
                size += item_size
            if more and "cursor" not in request:
                raise ForbiddenError("task list requires pagination; update the remote client")
            return {"ok": True, "children": page,
                    "next_cursor": page[-1]["task_id"] if more else None}
        with self.lock:
            states = self._projection_unlocked()
            root_submission = operation == "submit_prepared" and request.get("intent", {}).get("standing_root") is True
            if root_submission and request["intent"].get("parent_task_id"):
                raise ForbiddenError("a standing root cannot specify a parent task")
            claims = None
            if not root_submission:
                target = (request.get("intent", {}).get("parent_task_id") if operation == "submit_prepared"
                          else request.get("task_id"))
                state = states.get(str(target))
                if state is None:
                    pending = self.connection.execute(
                        "SELECT request_key,request_id,peer_uid,source_principal,packet_draft,state,refusal"
                        " FROM agent_admissions WHERE task_id=?", (str(target),)
                    ).fetchone()
                    pending_owned = pending is not None and owns_pending(pending, json.loads(pending[4]))
                    if pending_owned and operation in {"family_status", "family_cancel"}:
                        if operation == "family_cancel":
                            if set(request) - {"task_id", "reason"}:
                                raise ForbiddenError("family cancellation takes one task and one reason")
                            if request.get("reason") is not None:
                                check_text(request["reason"], "request.reason", max_bytes=1024)
                            with self._write_transaction():
                                if str(target) in self._projection_unlocked():
                                    raise ConflictError("admission changed; retry cancellation by task ID")
                                self.connection.execute(
                                    "UPDATE agent_admissions SET state='refused',claim_nonce=NULL,refusal=?"
                                    " WHERE task_id=? AND state IN ('pending','attesting')",
                                    ("cancelled by requester before source admission", str(target)))
                                pending = self.connection.execute(
                                    "SELECT request_key,request_id,peer_uid,source_principal,packet_draft,state,refusal"
                                    " FROM agent_admissions WHERE task_id=?", (str(target),)).fetchone()
                        response = self._pending_agent_response(json.loads(pending[4]), created=False, state=pending[5], refusal=pending[6])
                        response["server_bound_pending" if response["admission_pending"] else "server_bound_refused"] = True
                        return response
                    if pending_owned and operation == "family_result":
                        detail = ("задача ещё на проверке источника" if pending[5] in {"pending", "attesting"}
                                  else "подача задачи отклонена")
                        if pending[6]:
                            detail += ": " + admission_failure_detail(str(pending[6]))
                        raise ForbiddenError(detail)
                    raise ForbiddenError("task is outside this remote session; use --all-mine to find tasks from other sessions")
                state = owned_root(state)
                if state is None:
                    raise ForbiddenError("task is outside this remote session; use --all-mine to find tasks from other sessions")
                if (not state.compacted and state.status in {"cancelled", "cancelling"}
                        and operation in _FAMILY_READ_OPERATIONS | {"family_cancel", "family_rescue"}):
                    claims = {"task_id": state.task_id, "purpose": "standing-submitter"}
                else:
                    claims = agent_claims_for_standing_submitter(
                        state, session_nonce=namespace, ttl_seconds=60,
                        read_only=operation in _FAMILY_READ_OPERATIONS,
                    )
            if operation == "children":
                anchor = str(request.get("task_id") or claims["task_id"])
                if not _in_family(states, claims["task_id"], anchor):
                    raise ForbiddenError("task is outside this delegated task family")
                recursive = bool(request.get("recursive", False))
                descendants = _family_descendants(states, {anchor}, recursive=recursive)
                response = self._family_children_response_unlocked(states, descendants, anchor, request, claims)
                visible = {anchor} | descendants if recursive else {anchor}
                for row in self.connection.execute(
                    "SELECT request_key,request_id,peer_uid,source_principal,packet_draft,state,refusal"
                    " FROM agent_admissions WHERE json_extract(packet_draft, '$.parent_task_id')"
                    " IN (SELECT value FROM json_each(?)) ORDER BY rowid",
                    (json.dumps(sorted(visible)),),
                ):
                    packet = json.loads(row[4])
                    if packet["task_id"] not in states and owns_pending(row, packet):
                        response["children"].extend(self._filter_family_summaries([
                            self._pending_agent_response(packet, created=False, state=row[5], refusal=row[6])["task"]],
                            request, principal=principal, submission_parent=anchor))
                return response
        if operation == "submit_prepared":
            response = self.agent_submit_prepared(request, peer_uid=peer_uid, claims=claims, key=key,
                source_principal=principal, manual_session_namespace=namespace if root_submission else None)
            response.pop("agent_capability", None)
            response["server_bound"] = True
            if response.get("admission_pending"):
                response["server_bound_pending"] = True
            elif _admission_was_refused(response):
                response["server_bound_refused"] = True
            return response
        if operation == "family_cancel":
            return self.agent_family_cancel(request, claims, peer_uid=peer_uid)
        if operation in {"family_tell", "family_interrupt"}:
            return self.agent_family_tell(request, claims, peer_uid=peer_uid,
                request_id=frame["request_id"], operation="interrupt" if operation == "family_interrupt" else "tell")
        if operation == "family_answer":
            return self.agent_family_answer(request, claims, peer_uid=peer_uid)
        if operation == "family_accept_result":
            return self.agent_family_accept_result(request, claims, peer_uid=peer_uid)
        if operation == "family_rescue":
            return self.agent_family_rescue(request, claims, peer_uid=peer_uid)
        return self.agent_family_read(operation, request, claims, peer_uid=peer_uid)

    def manual_family_list(self, peer_pid, peer_uid, *, principal, request):
        """Discover this process session's roots without changing its binding."""
        if principal != self.deployment.standing_principal:
            raise ForbiddenError("manual discovery requires the coordinator coordinator principal")
        namespace = self.manual_namespace_for_peer(peer_pid, peer_uid, principal=principal)
        with self.lock:
            _session_id, _start, cgroup = self._manual_process_binding(peer_pid)
            if not secrets.compare_digest(namespace,
                    self.deployment.manual_namespace(peer_uid, principal, cgroup)):
                raise ForbiddenError("manual process session changed during discovery")
            self._assert_manual_cgroup_not_managed(cgroup, principal=principal)
            states = self._projection_unlocked()
            owned = dict(self.connection.execute(
                "SELECT task_id,authority_key FROM family_dedupe WHERE"
                " principal=? AND parent_task_id='root' AND authority_key LIKE ?",
                (principal, f"standing:{principal}:%:{namespace}"),
            ).fetchall())
            candidates = set(owned) | self._inherited_tasks_for_peer_unlocked(peer_uid)
            roots = set()
            for task_id in candidates:
                state = states.get(task_id)
                if state is None or state.packet.get("parent_task_id") is not None:
                    continue
                if (owned.get(state.task_id) == f"standing:{principal}:{state.repo}:{namespace}"
                        or self._manual_root_owned_unlocked(
                            state.task_id, state.packet, peer_uid, principal, namespace)):
                    roots.add(task_id)
            family = roots | _family_descendants(states, roots)
            selected = {task_id: states[task_id].summary() for task_id in family}
            for row in self.connection.execute(
                "SELECT task_id,request_key,request_id,packet_draft,state,refusal FROM agent_admissions"
                " WHERE peer_uid=? AND source_principal=?", (peer_uid, principal),
            ).fetchall():
                task_id, request_key, request_id, raw_packet, phase, refusal = row
                if task_id in states:
                    continue
                if request_key != sha256((namespace + ":" + request_id).encode("utf-8"))[:32]:
                    continue
                packet = json.loads(raw_packet)
                if (packet.get("task_id") != task_id or packet.get("parent_task_id") is not None
                        or packet.get("delegation_submitter_role") != "standing-root"):
                    continue
                selected[task_id] = self._pending_agent_response(
                    packet, created=False, state=phase, refusal=refusal)["task"]
            return {"ok": True, "children": self._filter_family_summaries(
                [selected[key] for key in sorted(selected)], request, principal=principal)}

    def manual_family_recover(
        self, peer_pid: int, peer_uid: int, *, principal: str,
        operation: str, request: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Read an exact pending root or bind its already-attested successor."""
        task_id = str(request.get("task_id") or "")
        if principal != self.deployment.standing_principal or not TASK_ID_RE.fullmatch(task_id):
            return None
        namespace = self.manual_namespace_for_peer(peer_pid, peer_uid, principal=principal)
        with self._write_transaction():
            _session_id, _start, cgroup = self._manual_process_binding(peer_pid)
            if not secrets.compare_digest(
                namespace,
                self.deployment.manual_namespace(peer_uid, principal, cgroup),
            ):
                raise ForbiddenError("manual process session changed during recovery")
            self._assert_manual_cgroup_not_managed(cgroup, principal=principal)
            pending = self.connection.execute(
                "SELECT request_key,request_id,peer_uid,source_principal,packet_draft,"
                " state,refusal FROM agent_admissions WHERE task_id=?",
                (task_id,),
            ).fetchone()
            if pending is not None:
                request_key, request_id, stored_uid, stored_principal, raw_packet, phase, refusal = pending
                expected_key = sha256((namespace + ":" + str(request_id)).encode("utf-8"))[:32]
                packet = json.loads(raw_packet)
                if (
                    request_key != expected_key or int(stored_uid) != peer_uid
                    or stored_principal != principal or packet.get("task_id") != task_id
                    or packet.get("parent_task_id") is not None
                    or packet.get("delegation_submitter_role") != "standing-root"
                    or f"{packet.get('source_agent')}@{packet.get('source_host')}" != principal
                ):
                    raise ForbiddenError("pending root belongs to another process session")
                if self.connection.execute(
                    "SELECT 1 FROM events WHERE task_id=? LIMIT 1", (task_id,)
                ).fetchone():
                    raise ForbiddenError("pending root already has durable events")
                response = self._pending_agent_response(
                    packet, created=False, state=str(phase), refusal=refusal,
                )
                if operation != "family_status":
                    if response["admission_pending"]:
                        raise UnavailableError("task is preflighting; no persisted result")
                    raise ForbiddenError(
                        "task source admission was refused; no persisted result: "
                        + str(response.get("refusal") or "source admission refused")
                    )
                response[
                    "server_bound_pending" if response["admission_pending"]
                    else "server_bound_refused"
                ] = True
                return response
            state = self._projection_unlocked().get(task_id)
            if (
                state is None or not self._manual_root_owned_unlocked(
                    state.task_id, state.packet, peer_uid, principal, namespace
                )
            ):
                return None
            claims = self.manual_claims_for_peer(
                peer_pid, peer_uid, principal=principal, target_task_id=task_id,
                recovery_read=True,
            )
            if claims is None:
                self.bind_manual_peer(
                    peer_pid, peer_uid, principal=principal, root_task_id=task_id,
                    expected_namespace=namespace,
                )
                claims = self.manual_claims_for_peer(
                    peer_pid, peer_uid, principal=principal, target_task_id=task_id,
                    recovery_read=True,
                )
                if claims is None:
                    raise ForbiddenError("attested standing root has no manual binding")
        return self.agent_family_read(operation, request, claims, peer_uid=peer_uid)

    def _manual_owns_standing_root(self, state, peer_uid, principal, namespace):
        return self.connection.execute(
            "SELECT 1 FROM family_dedupe WHERE authority_key=?"
            " AND parent_task_id='root' AND principal=? AND task_id=?",
            (f"standing:{principal}:{state.repo}:{namespace}", principal, state.task_id),
        ).fetchone() is not None or self._manual_root_owned_unlocked(
            state.task_id, state.packet, peer_uid, principal, namespace
        )

    def bind_manual_peer(
        self,
        peer_pid: int,
        peer_uid: int,
        *,
        principal: str,
        root_task_id: str,
        expected_namespace: str,
        keep_existing: bool = False,
    ) -> None:
        """Persist the default standing root for this cgroup and repository."""
        session_id, start, cgroup = self._manual_process_binding(peer_pid)
        if not secrets.compare_digest(
            expected_namespace,
            self.deployment.manual_namespace(peer_uid, principal, cgroup),
        ):
            raise ForbiddenError("manual process session changed before root binding")
        with self._write_transaction():
            self._assert_manual_cgroup_not_managed(cgroup, principal=principal)
            state = self.agent_state(root_task_id)
            if (
                state is None
                or state.packet.get("parent_task_id") is not None
                or state.packet.get("delegation_submitter_role") != "standing-root"
                or f"{state.packet['source_agent']}@{state.packet['source_host']}"
                != principal
            ):
                raise ForbiddenError("manual session root binding is not an exact standing root")
            if not self._manual_owns_standing_root(state, peer_uid, principal, expected_namespace):
                raise ForbiddenError("new root does not belong to this manual session")
            # A read recovering a missing pointer must not displace one installed
            # concurrently by a submission. Explicit submit/retry sets the default.
            on_conflict = "DO NOTHING" if keep_existing else (
                "DO UPDATE SET root_task_id=excluded.root_task_id,"
                " session_id=excluded.session_id, session_start=excluded.session_start,"
                " created_at=excluded.created_at WHERE root_task_id<>excluded.root_task_id"
            )
            self.connection.execute(
                "INSERT INTO agent_manual_bindings"
                " (peer_uid,principal,session_id,session_start,session_cgroup,"
                " session_audit_id,binding_version,root_task_id,created_at,repo)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)"
                f" ON CONFLICT(peer_uid,principal,session_cgroup,repo) {on_conflict}",
                (
                    peer_uid, principal, session_id, start, cgroup, 0, 2,
                    root_task_id, now_iso(), state.repo,
                ),
            )

    def kz_release(self, request: dict[str, Any]) -> dict[str, Any]:
        """Release only a failed, not-yet-bound exact start reservation."""
        task_id = str(request.get("task_id", ""))
        attempt = request.get("attempt")
        nonce = str(request.get("nonce", ""))
        if not isinstance(attempt, int):
            raise ValueError("malformed coordinator start release")
        with self.lock, self.connection:
            cursor = self.connection.execute(
                "DELETE FROM kz_sessions WHERE task_id=? AND attempt=?"
                " AND state='pending' AND nonce=?",
                (task_id, attempt, nonce),
            )
            return {"ok": True, "released": cursor.rowcount == 1}

    # -- node lifecycle ---------------------------------------------------

    def node_mutate(
        self,
        *,
        operation: str,
        args: dict[str, Any],
        mutation_id: str,
        mutation_sha256: str,
        role: str,
    ) -> dict[str, Any]:
        """Commit one owner lifecycle decision beside the claim authority.

        Ownerd submits authenticated intent but never opens ``nodes.jsonl`` or
        ``nodes.lock`` for writing.  This method runs as ai-link-control and
        takes the SQLite writer reservation before ``nodes.lock`` — the same
        order as a claim.  Request identity is stored in the append-only node
        record, making a lost reply or a service restart replay exactly once.
        """
        from fleet_marshal.errors import ConflictError
        from fleet_marshal.nodes import HEX64_RE, MUTATION_ID_RE, NodeAdmin

        operations = {
            "node_enroll", "node_approve", "node_drain", "node_enable",
            "node_disable", "node_relocate", "node_replace", "node_revoke",
            "node_remove", "node_observe_health",
        }
        if role != "owner":
            raise ForbiddenError("only the owner role may mutate node lifecycle")
        if operation not in operations:
            raise ValueError(f"unknown node mutation: {operation!r}")
        if self.topology is None or self.topology.inventory is None or self.node_log is None:
            raise ValueError("node mutation requires an activated inventory generation")
        if not isinstance(args, dict):
            raise ValueError("node mutation args must be an object")
        if not isinstance(mutation_id, str) or not MUTATION_ID_RE.fullmatch(mutation_id):
            raise ValueError("node mutation id is malformed")
        if not isinstance(mutation_sha256, str) or not HEX64_RE.fullmatch(
            mutation_sha256
        ):
            raise ValueError("node mutation digest is malformed")

        with self._write_transaction(lifecycle=True):
            records = self.node_log.read_verified()
            matching = [
                record for record in records
                if record.get("mutation_id") == mutation_id
            ]
            for record in matching:
                if not secrets.compare_digest(
                    str(record.get("mutation_sha256", "")), mutation_sha256
                ):
                    raise ValueError(
                        "node mutation id was already used for different signed intent"
                    )
            committed = next(
                (
                    record for record in matching
                    if record.get("mutation_phase") == "commit"
                ),
                None,
            )
            if committed is not None:
                return self._node_mutation_result(committed, duplicate=True)

            recovering = bool(matching)
            if recovering and records[-1].get("mutation_id") != mutation_id:
                raise ConflictError(
                    "an incomplete node mutation was overtaken by a later lifecycle "
                    "decision; refusing to apply stale intent"
                )
            admin = NodeAdmin(
                self.topology.inventory,
                self.node_log,
                actor="owner",
                mutation_id=mutation_id,
                mutation_sha256=mutation_sha256,
            )
            node_id = str(args.get("node_id", ""))
            if not recovering:
                self._node_cas(admin, node_id, args)
            reason = str(args.get("reason") or "")
            if operation == "node_enroll":
                record = admin.enroll(
                    node_id,
                    profile=args["profile"],
                    fingerprints=args["fingerprints"],
                    instance_id=args.get("instance_id"),
                    reason=reason,
                )
            elif operation == "node_approve":
                record = admin.approve(node_id, args["fingerprint"], reason=reason)
            elif operation == "node_drain":
                record = admin.drain(node_id, reason=reason)
            elif operation == "node_enable":
                record = admin.enable(node_id, reason=reason)
            elif operation == "node_disable":
                record = admin.disable(node_id, reason=reason)
            elif operation == "node_relocate":
                record = admin.relocate(node_id, args["route"], reason=reason)
            elif operation == "node_replace":
                record = admin.replace_instance(
                    node_id, args["instance_id"], reason=reason
                )
            elif operation == "node_revoke":
                record = admin.revoke(node_id, reason=reason)
            elif operation == "node_remove":
                record = admin.remove(node_id, reason=reason)
            else:
                record = admin.observe_health(
                    node_id,
                    args["status"],
                    reason=reason,
                    ttl_seconds=args["ttl_seconds"],
                )
            return self._node_mutation_result(record, duplicate=False)

    def _node_cas(self, admin, node_id: str, args: dict[str, Any]) -> None:
        if args.get("expected_generation") != admin.inventory.generation_id:
            raise ValueError(
                "node request is stale: it names inventory generation "
                f"{args.get('expected_generation')}, and this control plane is "
                f"running {admin.inventory.generation_id}"
            )
        lifecycle = admin.lifecycles().get(node_id)
        actual_state = lifecycle.state if lifecycle is not None else None
        actual_epoch = lifecycle.authority_epoch if lifecycle is not None else None
        if args.get("expected_state") != actual_state:
            raise ValueError(
                f"node request is stale: expected {node_id} to be "
                f"{args.get('expected_state')!r}, it is {actual_state!r}"
            )
        expected_epoch = args.get("expected_epoch")
        if expected_epoch is not None and expected_epoch != actual_epoch:
            raise ValueError(
                "node request is stale: expected authority epoch "
                f"{expected_epoch}, current {actual_epoch}"
            )

    def _node_mutation_result(
        self, record: dict[str, Any], *, duplicate: bool
    ) -> dict[str, Any]:
        from fleet_marshal.nodes import effective_nodes, project as project_nodes

        records = self.node_log.read_verified()
        cutoff = int(record["seq"])
        lifecycles = project_nodes(records[:cutoff])
        lifecycle = lifecycles.get(record["node_id"])
        # Validate both the exact response snapshot and all later history while
        # both locks are held. A retry after later node decisions must reproduce
        # the original committed node/head, not return a hybrid of the old
        # record and today's lifecycle projection.
        effective_nodes(self.topology.inventory, lifecycles)
        effective_nodes(self.topology.inventory, project_nodes(records))
        return {
            "duplicate": duplicate,
            "record": {
                key: record[key]
                for key in (
                    "seq", "event", "node_id", "recorded_at", "authority_epoch",
                    "record_sha256",
                )
            },
            "node": lifecycle.describe() if lifecycle else None,
            "lifecycle_head": record["record_sha256"],
            "inventory_generation": self.topology.inventory.generation_id,
        }

    def _check_named_mac_submission(self, packet, *, owner: bool, lane: str) -> None:
        if self.topology is not None:
            self.topology.check_named_mac_submission(
                lane, packet["mode"], packet.get("fallback_lanes", ()),
                owner=owner and packet["source_agent"] == "owner",
                delegated=any(packet.get(field) for field in (
                    "parent_task_id", "delegation_authority", "delegated_implement_intent",
                )),
            )

    def _named_claude_lane(self, host: str, mode: str):
        from fleet_marshal.node_execution_profiles import linux_profile_route

        lane = lane_for("claude", host)
        if lane not in self.deployment.node_agent_keys or self.topology is None:
            raise ForbiddenError(f"Claude node {host} must be enrolled")
        topology = self.topology.live()
        kind = topology.kind(lane)
        if (not any(node.authorized for node in topology.lane_nodes(lane))
                or not linux_profile_route(kind, "claude", mode) or not kind.remote_codex()):
            raise ForbiddenError(f"Claude node {host} must be active and serve {mode}")
        return resolve_lane(lane, "claude", host, topology.lanes)

    def _standing_claude_nodes(self) -> dict[str, bool]:
        from fleet_marshal.agent_node_grants import load_policy
        from fleet_marshal.node_execution_profiles import linux_profile_route

        if self.topology is None or not self.deployment.node_agent_keys:
            return {}
        try:
            policy = load_policy()
        except (AiLinkError, OSError, ValueError) as error:
            LOGGER.warning("Agent node grants unavailable: %s", error)
            return {}
        allowed = {}
        if not any(entry["allow"] for entry in policy.values()):
            return allowed
        topology = self.topology.live()
        for host, entry in policy.items():
            lane = lane_for("claude", host)
            if (not entry["allow"] or host in {self.deployment.coordinator_host, "local"}
                    or lane not in self.deployment.node_agent_keys):
                continue
            kind = topology.kind(lane)
            active_ids = {node.node_id for node in topology.lane_nodes(lane) if node.authorized}
            if (kind.remote_codex() and linux_profile_route(kind, "claude", "review")
                    and active_ids == {entry["node_id"]}):
                allowed[host] = entry["write"] and linux_profile_route(kind, "claude", "implement")
        return allowed

    def _standing_claude_profile(self, host: str) -> str:
        """The owner-granted node execution profile for agent tasks on this node."""
        from fleet_marshal.agent_node_grants import DEFAULT_PROFILE, grant_profile, load_policy

        try:
            entry = load_policy().get(host)
        except (AiLinkError, OSError, ValueError):
            return DEFAULT_PROFILE
        return grant_profile(entry) if entry and entry["allow"] else DEFAULT_PROFILE

    def _standing_claude_refusal(self, packet, states, *, standing_nodes=None):
        """Require both the family's route grant and the current owner decision."""
        host, mode = packet["target_host"], packet["mode"]
        if packet["target_agent"] != "claude" or host == self.deployment.coordinator_host:
            return None
        if mode == "implement" and not packet["scope"]:
            return "Claude node implementation requires a non-empty explicit --scope."
        authority = packet["delegation_authority"]
        if authority["origin"] != "standing-policy":
            return None
        root = packet
        if packet["parent_task_id"] is not None:
            family_root = states.get(authority["root_task_id"])
            if family_root is None:
                return "Claude node implementation or review requires an available authority root."
            root = family_root.packet
        if f"{root['source_agent']}@{root['source_host']}" != self.deployment.standing_principal:
            return None
        if standing_nodes is None:
            standing_nodes = self._standing_claude_nodes()
        write = mode == "implement"
        effect = "scoped write access" if write else "read access"
        command = f"marshal node allow-agents {host}" + (" --write" if write else "")
        if host not in standing_nodes or (write and not standing_nodes[host]):
            return f"Claude node {host} has no standing {effect}. Owner command: {command}"
        granted = self._standing_claude_profile(host)
        if packet.get("node_execution_profile") != granted:
            return (f"Claude node {host} now runs agent tasks under profile {granted}; "
                    "submit the task again.")
        if claude_effect_route(host, mode) not in grant_value(authority, "allowed_effect_routes"):
            return (
                f"This standing grant has no {effect} to Claude node {host}. "
                f"Start a new standing root after owner approval with: {command}"
            )
        return None

    # -- the one write path ----------------------------------------------

    def append(
        self,
        *,
        event: str,
        task_id: str,
        payload: dict[str, Any],
        idempotency_key: str,
        peer_uid: int,
        expected: dict[str, Any] | None = None,
        role: str = "owner",
        post_insert: Callable[[dict[str, Any]], None] | None = None,
        queue_after_approval: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate, authorize, chain and commit — or refuse. Never partial."""
        if EVENT_SPECS is None:  # pragma: no cover - unimportable install
            raise RuntimeError("the fleet_marshal package is not installed for this service")
        if event in SEGMENT_EVENTS:
            raise ForbiddenError("ledger segment records may only be published by retention")
        if event not in EVENT_SPECS:
            raise ValueError(f"unknown event: {event}")
        # The role decides before anything is hashed or sequenced. A refusal
        # here never reaches the chain, so an unauthorised caller cannot even
        # consume a sequence number.
        validate_idempotency_key(idempotency_key)
        authorize(role, event, idempotency_key)
        if queue_after_approval is not None and event != "task_approved":
            raise ValueError("queue_after_approval requires task_approved")
        if role == "agent" and event == "task_prepared":
            packet = payload.get("packet") if isinstance(payload, dict) else None
            inherited_fields = {
                "delegation_authority",
                "delegation_submitter_role",
                "delegation_submitter_task_id",
            }
            if isinstance(packet, dict) and (
                inherited_fields.intersection(packet)
                or packet.get("delegated_implement_intent") is True
            ):
                raise ForbiddenError(
                    "raw agent proposals cannot carry inherited delegation authority"
                )
        # The broker is the installed write authority.  Projecting a candidate
        # record enforces transitions, but projection intentionally assumes an
        # already shape-validated ledger (the local Store validates before
        # projection).  Validate here as well so malformed packets/unknown
        # fields cannot enter the SQLite ledger through the raw socket.
        EVENT_SPECS[event].validate(payload)

        with self._write_transaction(
            lifecycle=event in ("task_claimed", "task_reclaimed")
        ):
            if queue_after_approval is not None:
                # Both appends join this writer transaction with the same
                # authenticated principal. Check the second key even when
                # replaying a duplicate approval from an older broker.
                approved = self.append(
                    event=event, task_id=task_id, payload=payload,
                    idempotency_key=idempotency_key, expected=expected,
                    peer_uid=peer_uid, role=role, post_insert=post_insert,
                )
                self.append(
                    event="task_queued", task_id=task_id,
                    payload=queue_after_approval["payload"],
                    idempotency_key=queue_after_approval["idempotency_key"],
                    peer_uid=peer_uid, role=role,
                )
                return approved
            receipt = self.connection.execute(
                "SELECT event,payload_digest FROM compacted_event_keys WHERE task_id=? AND idempotency_key=?",
                (task_id, idempotency_key),
            ).fetchone()
            if receipt is not None:
                if receipt != (event, retry_digest(event, payload)):
                    raise ValueError("idempotency key was already used for a different event or payload")
                return self._duplicate_reply(task_id, event, role, record=None)
            existing = self.connection.execute(
                f"SELECT {self.COLUMNS}"
                " FROM events WHERE task_id = ? AND idempotency_key = ?",
                (task_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                # A retry after a lost reply: return what was actually stored.
                # The stored payload of a claim carries the route this authority
                # derived, and the client never sent one, so the comparison is
                # made over what the client is actually responsible for. Anything
                # else would turn a legitimate retry into an error the moment a
                # node was relocated between the two attempts.
                stored = self._row(existing)
                if stored["event"] == RETAINED:
                    original = original_record(stored)
                    stored = {**original, "peer_uid": stored["peer_uid"], "peer_role": stored["peer_role"]}
                same_result_acceptance = (
                    event == stored["event"] == "result_accepted"
                    and stored["payload"].get("result_id") == payload["result_id"]
                )
                if stored["event"] != event or (not same_result_acceptance and _client_payload(
                    stored["payload"]
                ) != _client_payload(payload)):
                    raise ValueError(
                        "idempotency key was already used for a different event or payload"
                    )
                return self._duplicate_reply(task_id, event, role, record=stored)

            if event == "task_prepared":
                packet = payload["packet"]
                from fleet_marshal.node_execution_profiles import check_prepared_profile, linux_profile_route

                if packet.get("parent_task_id") and packet.get("delegation_authority") and delegated_claude_node(packet):
                    self._named_claude_lane(packet["target_host"], packet["mode"])
                if self.topology is not None:
                    kind = self.topology.kind(packet["lane"])
                    agent = packet["target_agent"]
                    if agent != "codex" and kind.profiles == {f"{agent}-linux"} and "node_execution_profile" not in packet:
                        raise ForbiddenError("named Linux agent requires a bound execution profile")
                    if "node_execution_profile" in packet and not linux_profile_route(kind, agent, packet["mode"]):
                        raise ForbiddenError("node execution profiles require a served Linux node route")
                elif "node_execution_profile" in packet:
                    raise ForbiddenError("node execution profile requires installed topology")
                if packet["mode"] == "dot" and role != "family-authority":
                    raise ForbiddenError("Dot tasks require authenticated session admission")
                check_prepared_profile(packet)
                self._check_named_mac_submission(packet, owner=role == "owner", lane=packet["lane"])
                validate_implement_prompt(
                    packet["mode"], packet["prompt"], scope=packet["scope"],
                    verified_spec=payload["preflight"]["facts"].get("brief_spec"),
                )

            # A transition mutates its own task (and retry reopens its parent
            # link). Other tasks are consulted, not changed. Do not deepcopy
            # the entire historical ledger under the global writer lock.
            states = dict(self._projection_unlocked())
            current = states.get(task_id)
            if (event == "approval_requested" and role == "family-authority"
                    and (current is None or current.mode != "dot")):
                raise ForbiddenError("family approval requests are limited to Dot")
            if event == "terminal_cleanup_requested" and role == "owner":
                cleanup = current.terminal_cleanup if current is not None else None
                retryable = bool(cleanup and cleanup.get("state") == "blocked")
                if (cleanup and cleanup.get("state") == "completed"
                        and current.lane == self.deployment.mac_lane):
                    retryable = Engine.macos_cleanup_eligible(current, dt.datetime.now(dt.timezone.utc))
                if current is None or not current.is_terminal or not retryable:
                    raise ForbiddenError(
                        "owner may retry only blocked cleanup or completed macOS node cleanup of a terminal task"
                    )
            if event == "waiting_question_expired" and not retention_enabled():
                raise ForbiddenError("waiting question expiry is disabled")
            if current is not None:
                states[task_id] = copy.deepcopy(current)
                parent_id = current.packet.get("parent_task_id")
                if parent_id in states:
                    states[parent_id] = copy.deepcopy(states[parent_id])
            head = self.connection.execute(
                "SELECT seq, record_sha256 FROM events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            actual = expected_state(states.get(task_id))
            if expected is not None and expected != actual:
                raise ValueError(
                    "stale control snapshot: expected "
                    f"{canonical_json(expected).decode('utf-8')}, current "
                    f"{canonical_json(actual).decode('utf-8')}"
                )
            if (current is not None and current.mode == "dot"
                    and event in {"task_run_authorized", "task_inherited_authorized",
                                  "task_delegated_authorized", "task_retry_requested"}):
                raise ForbiddenError("Dot uses its own approval and one execution attempt")
            if event == "dot_lookup_requested" and current is not None:
                from fleet_marshal.dot import lookup_due

                if not lookup_due(current) or current.dot_lookup_seq:
                    raise ConflictError("Dot reply lookup is already running or resolved")
            if event in ("task_claimed", "task_reclaimed"):
                lane = str(payload.get("lane", ""))
                candidate = states.get(task_id)
                if candidate is not None:
                    self._check_named_mac_submission(candidate.packet, owner=True, lane=lane)
                if candidate is not None and candidate.mode != "dot" and remote_quota_full(states, candidate, self.agent_registry.agents if self.agent_registry else {}):
                    raise ValueError("remote agent quota is already occupied")
                overlapping = overlapping_implementations(
                    states.values(), candidate,
                    self.agent_registry.agents if self.agent_registry else {})
                if overlapping:
                    raise ValueError(
                        "write scope overlaps active implementation(s): "
                        + ", ".join(sorted(state.task_id for state in overlapping))
                    )
                # Capacity is a property of the running generation, not of a
                # constant. A generation that adds a second read node really
                # does add a slot, and one that adds a lane really does add a
                # lane; refusing either here would make the authority disagree
                # with the scheduler it is supposed to arbitrate. The legacy
                # table is the fallback and is byte-identical to before.
                concurrency = self.lane_capacity(lane)
                if concurrency is None:
                    raise ValueError(f"unknown claim lane: {lane!r}")
                if len(lane_busy(states.values(), lane)) >= concurrency and (lane != self.deployment.mac_lane or concurrency == 0):
                    raise ValueError(f"lane capacity is already occupied: {lane}")
                # And *which* node runs it is decided here, from the live
                # lifecycle log, inside this transaction. A client that supplied
                # its own binding is refused; one that did not gets the binding
                # this authority derived. See `fleet_marshal/placement.py`.
                if self.claim_authority is not None:
                    payload = self.claim_authority.authorise(
                        event=event, task_id=task_id, payload=payload, states=states
                    )
                elif "route" in payload:
                    raise ValueError(
                        "this control plane serves the legacy generation and cannot "
                        "authorise a route binding; refusing a client-supplied one"
                    )
                EVENT_SPECS[event].validate(payload)
            previous = head[1] if head else "0" * 64
            recorded_at = now_iso()
            if event == "task_approved" and current is not None and current.mode == "dot":
                from fleet_marshal.dot import DOT_APPROVAL_EXPIRED, approval_expired

                if approval_expired(current, parse_iso(recorded_at)):
                    raise ForbiddenError(DOT_APPROVAL_EXPIRED)
            if event == "waiting_question_expired" and (
                current is None or any(q.kind != "clarification" for q in current.open_questions())
            ):
                raise ForbiddenError("cannot expire a question that requires an owner decision")
            if event == "task_cancel_requested" and role == "runner":
                if current is None or payload != current.question_expiry_request(
                    parse_iso(recorded_at), self.question_ttl
                ):
                    raise ForbiddenError("runner may cancel only an expired unanswered question")
            unsigned = {
                "schema_version": 2,
                "seq": (head[0] if head else 0) + 1,
                "event": event,
                "event_id": new_event_id(),
                "recorded_at": recorded_at,
                "task_id": task_id,
                "idempotency_key": idempotency_key,
                "previous_record_sha256": previous,
                "payload": payload,
            }
            validate_record_shape(unsigned)
            record = {**unsigned, "record_sha256": hash_object(unsigned)}

            # The transition table decides, inside the transaction. A stale or
            # illegal request is refused here, not detected later.
            from fleet_marshal.node_execution_profiles import admission_grant

            grant = admission_grant(event, current)
            apply_event(states, copy.deepcopy(record))
            if grant:
                self.connection.execute("CREATE TABLE IF NOT EXISTS used_profile_grants (grant_id TEXT PRIMARY KEY)")
                consumed = self.connection.execute("INSERT OR IGNORE INTO used_profile_grants VALUES (?)", (grant,))
                if consumed.rowcount != 1:
                    raise ForbiddenError("packet approval was already consumed")

            # Mark compatibility with the first committed event from this
            # writer, in its transaction. Failed appends must not raise it.
            # Old readers can still replay ordinary events until the first
            # retention-specific transition commits. Never lower this floor.
            retention_event = (
                event == "waiting_question_expired"
                or (event == "terminal_cleanup_requested" and states[task_id].terminal_cleanup.get("expire_attempts"))
                or (event == "terminal_cleanup_completed" and "attempt_expiry" in payload)
            )
            minimum_version = 2 if retention_event else 1
            if self.connection.execute("PRAGMA user_version").fetchone()[0] < minimum_version:
                self.connection.execute(f"PRAGMA user_version={minimum_version}")
            self.connection.execute(
                "INSERT INTO events (seq, event, event_id, task_id, idempotency_key,"
                " recorded_at, peer_uid, peer_role, previous_record_sha256,"
                " record_sha256, payload)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    record["seq"],
                    event,
                    record["event_id"],
                    task_id,
                    idempotency_key,
                    record["recorded_at"],
                    peer_uid,
                    role,
                    previous,
                    record["record_sha256"],
                    canonical_json(payload).decode("utf-8"),
                ),
            )
            # Keep this transaction's validated successor for its next append.
            # A later rollback discards it together with the SQLite suffix.
            self._event_insert_generation += 1
            self._projection_cache = (self._projection_key_unlocked(), states)
            if post_insert is not None:
                post_insert(record)
            bookkeeping_gap = None
            if event == "task_cancelled" and role == "owner":
                # Owner cancellation decides only that the child is terminal.
                # The reverse family link is a control-plane consequence, so
                # append it here under the runner role while this SQLite
                # transaction remains atomic. This never gives the owner a
                # runner verb and lost replies replay one deterministic suffix.
                bookkeeping_gap = self._record_owner_cancelled_child_completion(task_id)
            # `peer_uid` and `peer_role` are reported back but are deliberately
            # *not* part of the hashed record: who asked is service-side
            # provenance, and including it would let a client's identity change
            # a record's identity.
            return {
                "ok": True,
                "duplicate": False,
                "record": {**record, "peer_uid": peer_uid, "peer_role": role},
                "bookkeeping_gap": bookkeeping_gap,
            }

    def _duplicate_reply(self, task_id, event, role, record):
        # A lost owner cancellation reply can leave the reverse link missing,
        # including when the child's events have since aged into a summary.
        gap = None
        if event == "task_cancelled" and role == "owner":
            gap = self._record_owner_cancelled_child_completion(task_id)
        return {"ok": True, "duplicate": True, "record": record, "bookkeeping_gap": gap}

    def _record_owner_cancelled_child_completion(self, task_id: str) -> str | None:
        """Materialise a direct terminal-child link after owner cancellation.

        Every field is derived from the just-committed child and immutable
        parent link. This is deliberately not a general owner capability.
        """
        states = self._projection_unlocked()
        child = states.get(task_id)
        if child is None or child.status != "cancelled":
            return None
        parent_id = child.packet.get("parent_task_id")
        if parent_id is None:
            return "cancelled child has no parent link"
        parent = states.get(str(parent_id))
        if parent is None:
            return "cancelled child names a missing parent"
        if parent.compacted and "prompt" not in parent.packet:
            return None
        link = parent.children.get(child.task_id)
        if link is None:
            return "cancelled child has no durable parent completion link"
        if link.get("completed_at") is not None:
            return None
        self.append(
            event="task_child_completed",
            task_id=parent.task_id,
            payload={
                "child_task_id": child.task_id,
                "child_packet_sha256": child.packet_sha256,
                "terminal_status": child.status,
                "attempt": child.attempt,
                "result_id": child.result["result_id"] if child.result else None,
                "result_sha256": result_link_sha256(child.result),
            },
            idempotency_key=(
                f"child-completed:{child.task_id}:attempt-{child.attempt}:{child.status}"
            ),
            peer_uid=0,
            expected=broker_expected_state(parent),
            role="runner",
        )
        return None


    # -- dedupe ------------------------------------------------------------

    def reserve(
        self,
        *,
        dedupe_key: str,
        task_id: str,
        prompt_sha256: str,
        execution_profile: str = "packet-review",
        role: str = "owner",
    ) -> dict[str, Any]:
        """Claim a dedupe key for one task, atomically.

        A client cannot do this for itself. Two submissions racing with the same
        key both read "nothing is queued" from their own snapshots and both
        create a task; the only place that can be decided is here, inside the
        transaction, against a `PRIMARY KEY` the loser cannot talk its way past.

        A key held by a task that has reached a terminal state is free again —
        the point is one *live* task per key, not one ever.
        """
        if EVENT_SPECS is None:  # pragma: no cover - unimportable install
            raise RuntimeError("the fleet_marshal package is not installed for this service")
        # Reserving is part of proposing work, so it takes the same permission.
        authorize(role, "task_prepared")
        with self.lock, self.connection:
            row = self.connection.execute(
                "SELECT task_id, prompt_sha256, execution_profile, reserved_at FROM dedupe WHERE dedupe_key = ?",
                (dedupe_key,),
            ).fetchone()
            if row is not None:
                holder, held_prompt, held_profile, reserved_at = row
                if self._holder_is_live(holder, reserved_at):
                    if (held_prompt != prompt_sha256
                            or (held_profile or "packet-review") != execution_profile):
                        raise ValueError(
                            f"dedupe key {dedupe_key!r} is held by {holder} with "
                            "different content; one key names one piece of work"
                        )
                    return {"ok": True, "created": False, "task_id": holder}
                self.connection.execute(
                    "DELETE FROM dedupe WHERE dedupe_key = ?", (dedupe_key,)
                )
            self.connection.execute(
                "INSERT INTO dedupe (dedupe_key, task_id, prompt_sha256, execution_profile, reserved_at)"
                " VALUES (?,?,?,?,?)",
                (dedupe_key, task_id, prompt_sha256, execution_profile, now_iso()),
            )
            return {"ok": True, "created": True, "task_id": task_id}

    def release(self, *, dedupe_key: str, task_id: str) -> dict[str, Any]:
        """Give a key back. Only its holder can, and only before it is used."""
        with self.lock, self.connection:
            cursor = self.connection.execute(
                "DELETE FROM dedupe WHERE dedupe_key = ? AND task_id = ?",
                (dedupe_key, task_id),
            )
        return {"ok": True, "released": cursor.rowcount > 0}

    # -- bounded managed-agent surface ---------------------------------

    def agent_states(
        self, task_ids: Iterable[str] | None = None, *, family_root: str | None = None,
    ) -> dict[str, Any]:
        """Detach selected tasks; an unfiltered snapshot is compatibility-only.

        Production callers select exact IDs or one family. Family discovery
        only reads the private projection; nested state leaves it via deepcopy.
        """
        with self.lock:
            states = self._projection_unlocked()
            if family_root is not None:
                anchor = states.get(family_root)
                states = family_members(states, anchor) if anchor is not None else {}
            if task_ids is not None:
                states = {task_id: states[task_id] for task_id in task_ids if task_id in states}
            return copy.deepcopy(states)

    def agent_state(self, task_id: str, *, required: bool = False) -> Any:
        """Return one detached task state from the fenced projection."""
        with self.lock:
            state = self._projection_unlocked().get(task_id)
            if state is None and required:
                raise KeyError(task_id)
            return copy.deepcopy(state)

    def verify_agent_token(
        self, token: bytes, key: bytes, *, principal: str, read_only: bool = False
    ) -> dict[str, Any]:
        """Verify against the private projection without exposing its states."""
        with self.lock:
            return verify_agent_capability(
                token, key, states=self._projection_unlocked(), principal=principal, read_only=read_only
            )

    def agent_mint(
        self,
        request: dict[str, Any],
        *,
        key: bytes,
    ) -> bytes:
        """Mint one task-bound family token; every claim is ledger-derived."""
        task_id = str(request.get("task_id", ""))
        session_nonce = str(request.get("session_nonce", ""))
        purpose = str(request.get("purpose") or "managed-provider")
        existing_only = request.get("existing_only", False)
        if not isinstance(existing_only, bool):
            raise ForbiddenError("agent capability existing_only fence is malformed")
        if purpose not in {"managed-provider", "standing-submitter"}:
            raise ForbiddenError("unknown agent capability purpose")
        if existing_only and purpose != "managed-provider":
            raise ForbiddenError("only a managed launch can replay an existing capability")
        with self._write_transaction():
            states = self._projection_unlocked()
            state = states.get(task_id)
            if state is None:
                raise ForbiddenError("unknown managed task")
            provider, host = managed_provider_identity(state)
            principal = (
                f"{state.packet['source_agent']}@{state.packet['source_host']}"
                if purpose == "standing-submitter"
                else f"{provider}@{host}"
            )
            expected_attempt = 0 if purpose == "standing-submitter" else state.attempt
            # Optional caller assertions are replay fences, never authority.
            for field, actual in (
                ("packet_sha256", state.packet_sha256),
                ("attempt", expected_attempt),
            ):
                if field in request and request[field] != actual:
                    raise ForbiddenError(f"agent capability request has stale {field}")
            row = self.connection.execute(
                "SELECT packet_sha256, session_nonce, token, token_sha256"
                " FROM agent_capabilities"
                " WHERE task_id=? AND attempt=? AND purpose=? AND principal=?",
                (state.task_id, expected_attempt, purpose, principal),
            ).fetchone()
            if row is not None:
                if row[0] != state.packet_sha256 or row[1] != session_nonce:
                    raise ForbiddenError(
                        "managed attempt already has a differently bound capability"
                    )
                try:
                    existing = base64.b64decode(
                        str(row[2]).encode("ascii"), validate=True
                    )
                except (UnicodeEncodeError, ValueError) as error:
                    raise ForbiddenError("stored agent capability is malformed") from error
                if sha256(existing) != row[3]:
                    raise ForbiddenError("stored agent capability hash is stale")
                if existing_only:
                    verify_agent_capability_for_cancellation_replay(
                        existing,
                        key,
                        states=states,
                        principal=principal,
                    )
                    return existing
                existing_claims = verify_agent_capability_for_renewal(
                    existing,
                    key,
                    states=states,
                    principal=principal,
                )
                if int(existing_claims["expires_at"]) > int(time.time()) + 300:
                    return existing
            elif existing_only:
                raise ForbiddenError("cancellation replay has no stored launch capability")
            claim_builder = (
                agent_claims_for_standing_submitter
                if purpose == "standing-submitter"
                else agent_claims_for_state
            )
            claims = claim_builder(
                state,
                session_nonce=session_nonce,
                ttl_seconds=int(request.get("ttl_seconds", 7 * 24 * 60 * 60)),
            )
            token = mint_agent_capability(claims, key)
            encoded = base64.b64encode(token).decode("ascii")
            values = (
                state.packet_sha256,
                session_nonce,
                encoded,
                sha256(token),
                now_iso(),
                state.task_id,
                expected_attempt,
                purpose,
                principal,
            )
            if row is None:
                self.connection.execute(
                    "INSERT INTO agent_capabilities"
                    " (packet_sha256,session_nonce,token,token_sha256,created_at,"
                    " task_id,attempt,purpose,principal) VALUES (?,?,?,?,?,?,?,?,?)",
                    values,
                )
            else:
                self.connection.execute(
                    "UPDATE agent_capabilities SET packet_sha256=?,session_nonce=?,token=?,"
                    " token_sha256=?,created_at=? WHERE task_id=? AND attempt=?"
                    " AND purpose=? AND principal=?",
                    values,
                )
            return token

    def agent_renew(
        self,
        request: dict[str, Any],
        *,
        key: bytes,
        principal: str,
        old_capability: str,
    ) -> bytes:
        """Rotate one authenticated server-held family token without widening it."""
        if set(request) != {"task_id"} or not TASK_ID_RE.fullmatch(
            str(request.get("task_id") or "")
        ):
            raise ForbiddenError("agent renewal request has no exact task")
        encoded = old_capability
        if not isinstance(encoded, str) or len(encoded) > 24 * 1024:
            raise ForbiddenError("agent renewal has no bounded old capability")
        try:
            old = base64.b64decode(encoded.encode("ascii"), validate=True)
        except (UnicodeEncodeError, ValueError) as error:
            raise ForbiddenError("agent renewal capability encoding is malformed") from error
        with self.lock, self.connection:
            states = self._projection_unlocked()
            requested_state = states.get(request["task_id"])
            if requested_state is not None and requested_state.compacted:
                # The relay rotates its stored bearer before forwarding a read.
                # Derive only from the signed old token; the CAS below also
                # binds its exact bytes, nonce and packet to this task.
                rotated_claims = renew_compact_standing_claims(
                    old, key, states=states, principal=principal,
                )
            else:
                claims = verify_agent_capability_for_renewal(
                    old, key, states=states, principal=principal,
                )
                state = states[claims["task_id"]]
                if state.status in {"cancelled", "cancelling"}:
                    raise ForbiddenError("cancelled agent authority is inactive")
                builder = (
                    agent_claims_for_state
                    if claims["purpose"] == "managed-provider"
                    else agent_claims_for_standing_submitter
                )
                rotated_claims = builder(state, session_nonce=claims["session_nonce"])
            if rotated_claims["task_id"] != request["task_id"]:
                raise ForbiddenError("agent renewal names another task")
            state = states[rotated_claims["task_id"]]
            binding = (state.task_id, rotated_claims["attempt"], rotated_claims["purpose"], principal)
            previous = sha256(old)
            expected = previous
            # Only an authenticated relay can retry a lost renewal reply. The
            # old signature and live authority were checked above, even on replay.
            if principal == self.deployment.relay_principal:
                replay = self.connection.execute(
                    "SELECT c.token,c.token_sha256 FROM agent_capabilities c"
                    " JOIN agent_relay_renewals r USING(task_id,attempt,purpose,principal)"
                    " WHERE c.task_id=? AND c.attempt=? AND c.purpose=? AND c.principal=?"
                    " AND r.previous_sha256=? AND r.successor_sha256=c.token_sha256"
                    " AND c.packet_sha256=? AND c.session_nonce=?",
                    (*binding, previous, state.packet_sha256, rotated_claims["session_nonce"]),
                ).fetchone()
                if replay is not None:
                    try:
                        stored = base64.b64decode(str(replay[0]), validate=True)
                    except ValueError as error:
                        raise ForbiddenError("stored agent capability is malformed") from error
                    if sha256(stored) != replay[1]:
                        raise ForbiddenError("stored agent capability hash is stale")
                    if json.loads(stored)["claims"]["expires_at"] > int(time.time()):
                        return stored
                    # A relay offline for a full TTL cannot install an expired
                    # managed token. CAS against that successor, retaining the
                    # original request digest in case this reply is lost too.
                    encoded, expected = replay
            token = mint_agent_capability(rotated_claims, key)
            cursor = self.connection.execute(
                "UPDATE agent_capabilities SET token=?,token_sha256=?,created_at=?"
                " WHERE task_id=? AND attempt=? AND purpose=? AND principal=?"
                " AND token_sha256=? AND packet_sha256=? AND session_nonce=?",
                (
                    base64.b64encode(token).decode("ascii"),
                    sha256(token),
                    now_iso(),
                    *binding,
                    expected,
                    state.packet_sha256,
                    rotated_claims["session_nonce"],
                ),
            )
            if cursor.rowcount != 1:
                raise ForbiddenError("agent renewal lost its exact token binding")
            if principal == self.deployment.relay_principal:
                self.connection.execute(
                    "INSERT OR REPLACE INTO agent_relay_renewals"
                    " (task_id,attempt,purpose,principal,previous_sha256,successor_sha256)"
                    " VALUES (?,?,?,?,?,?)",
                    (*binding, previous, sha256(token)),
                )
            self.connection.execute(
                "UPDATE kz_sessions SET agent_capability=?"
                " WHERE task_id=? AND attempt=? AND agent_capability=?",
                (
                    base64.b64encode(token).decode("ascii"),
                    state.task_id,
                    state.attempt,
                    encoded,
                ),
            )
            return token

    def agent_submit_prepared(
        self,
        request: dict[str, Any],
        *,
        peer_uid: int,
        claims: dict[str, Any] | None,
        key: bytes,
        source_principal: str | None = None,
        manual_session_namespace: str | None = None,
    ) -> dict[str, Any]:
        """Serialize reservation and immutable event suffix as one admission."""
        with self.lock:
            return self._agent_submit_prepared_locked(
                request,
                peer_uid=peer_uid,
                claims=claims,
                key=key,
                source_principal=source_principal,
                manual_session_namespace=manual_session_namespace,
            )

    def _append_agent_admission(
        self,
        *,
        packet: dict[str, Any],
        digest: str,
        preflight: dict[str, Any],
        request_id: str,
        request_key: str,
        peer_uid: int,
        dedupe_binding: tuple[str, str, str, str, str] | None = None,
    ) -> Any:
        """Commit the complete immutable descendant suffix or none of it."""
        task_id = str(packet["task_id"])
        parent_id = packet.get("parent_task_id")
        with self._write_transaction():
            if dedupe_binding is not None:
                authority_key, parent_key, principal, dedupe_key, content_sha = dedupe_binding
                self.connection.execute(
                    "INSERT INTO family_dedupe"
                    " (authority_key,parent_task_id,principal,dedupe_key,content_sha256,"
                    " task_id,created_at) VALUES (?,?,?,?,?,?,?)",
                    (
                        authority_key, parent_key, principal, dedupe_key,
                        content_sha, task_id, now_iso(),
                    ),
                )
            self.append(
                event="task_prepared",
                task_id=task_id,
                payload={"packet": packet, "packet_sha256": digest, "preflight": preflight},
                idempotency_key=f"agent-prepare:{request_key}",
                peer_uid=peer_uid,
                expected=broker_expected_state(None),
                role="family-authority",
            )
            state = self.agent_state(task_id, required=True)
            authority = state.packet["delegation_authority"]
            submission_role = state.packet.get("delegation_submitter_role")
            authorization_payload = {
                "packet_sha256": state.packet_sha256,
                "authorized_by": state.packet["source_agent"],
                "policy": DELEGATION_POLICY_ID,
                "origin": authority["origin"],
                "authority_root_task_id": authority["root_task_id"],
                "parent_task_id": state.packet["parent_task_id"],
                "request_id": request_id,
                "priority": state.priority,
            }
            if submission_role in {
                "standing-root", "standing-coordinator", "managed-provider",
                "ancestor-coordinator",
            }:
                authorization_payload.update(
                    {
                        "submitted_by_principal": (
                            f"{state.packet['source_agent']}@{state.packet['source_host']}"
                        ),
                        "submission_role": submission_role,
                        "submitted_by_task_id": state.packet.get(
                            "delegation_submitter_task_id"
                        ),
                    }
                )
            self.append(
                event="task_inherited_authorized",
                task_id=task_id,
                payload=authorization_payload,
                idempotency_key=f"agent-authorize:{request_key}",
                peer_uid=peer_uid,
                expected=broker_expected_state(state),
                role="family-authority",
            )
            if parent_id is not None:
                states = self.agent_states((task_id, str(parent_id)))
                child = states[task_id]
                parent = states[str(parent_id)]
                self.append(
                    event="task_child_linked",
                    task_id=parent.task_id,
                    payload={
                        "child_task_id": child.task_id,
                        "child_packet_sha256": child.packet_sha256,
                        "authority_root_task_id": authority["root_task_id"],
                        "policy": authority["policy"],
                        "mode": child.mode,
                        "scope": list(child.packet["scope"]),
                    },
                    idempotency_key=f"agent-child:{request_key}",
                    peer_uid=peer_uid,
                    expected=broker_expected_state(parent),
                    role="family-authority",
                )
            return self.agent_state(task_id, required=True)

    def _live_standing_roots(self, bound_roots: list[Any]) -> list[Any]:
        """Keep only bound roots that can still constrain this session.

        One projection snapshot serves the whole list: a session that has
        finished N roots must not pay N state reconstructions per submission.
        Terminal statuses come from the canonical event model rather than a
        local copy, so a future terminal state cannot silently strand a session.
        """
        if not bound_roots:
            return []
        if TERMINAL_STATES is None:  # pragma: no cover - unimportable install
            raise RuntimeError("the fleet_marshal package is not installed for this service")
        try:
            states = self.agent_states(str(bound[1]) for bound in bound_roots)
        except Exception:
            # Never turn a projection hiccup into a permanent binding: treating
            # unreadable roots as live keeps the old, conservative behaviour.
            return list(bound_roots)
        live = []
        for bound in bound_roots:
            state = states.get(str(bound[1]))
            if state is None:
                continue
            if str(getattr(state, "status", "")) in TERMINAL_STATES:
                continue
            live.append(bound)
        return live

    def _agent_submit_prepared_locked(
        self,
        request: dict[str, Any],
        *,
        peer_uid: int,
        claims: dict[str, Any] | None,
        key: bytes,
        source_principal: str | None = None,
        manual_session_namespace: str | None = None,
    ) -> dict[str, Any]:
        """Construct and admit one descendant/root from bounded intent only."""
        if set(request) != {"intent", "request_id"} or not isinstance(
            request.get("intent"), dict
        ):
            raise ForbiddenError(
                "agent submission accepts bounded intent only; packet/preflight are server-derived"
            )
        intent = dict(request["intent"])
        allowed_intent = {
            "mode", "execution_profile", "model", "target_agent", "target_host", "prompt", "scope",
            "dedupe_key", "standing_root", "parent_task_id", "repo", "base_sha", "source_branch",
        }
        if intent.get("mode") == "dot":
            allowed_intent |= {"dot_wait", "dot_reply_to", "dot_category"}
        if set(intent) - allowed_intent:
            raise ForbiddenError("agent submission intent has unknown or authoritative fields")
        request_id = str(request.get("request_id", ""))
        if not request_id or len(request_id.encode("utf-8")) > 128:
            raise ForbiddenError("agent submission request id is malformed")
        request_key = sha256(
            (
                (manual_session_namespace + ":")
                if claims is None and isinstance(manual_session_namespace, str)
                else ""
            ).encode("ascii")
            + request_id.encode("utf-8")
        )[:32]
        if self.agent_registry is None:
            raise ForbiddenError("agent admission has no authoritative repository registry")
        remote_policy = self.agent_registry.agents.get(source_principal)
        if source_principal is None or source_principal not in (self.deployment.local_principals | {self.deployment.relay_principal}) | self.agent_registry.agents.keys():
            raise ForbiddenError("agent submission has no installed domestic principal")
        # Admission holds self.lock. Use the current projection even when the
        # caller was authenticated just before compaction.
        states = self._projection_unlocked()
        submitter = states.get(claims["task_id"]) if claims is not None else None
        if submitter is not None and submitter.compacted:
            raise ForbiddenError("Задача сжата. Для новой работы создай новую задачу.")
        claim_root = (states.get(claims.get("root_task_id", claims["task_id"]))
                      if claims is not None else None)
        remote_family = remote_policy or (claim_root is not None and
            f"{claim_root.packet['source_agent']}@{claim_root.packet['source_host']}" in self.agent_registry.agents)
        if remote_family and claims is not None:
            request_key = sha256((f"{source_principal}:{claims.get('root_task_id', claims['task_id'])}:"
                f"{intent.get('parent_task_id') or claims['task_id']}:{claims['session_nonce']}:{request_id}").encode())[:32]
        mode = check_choice(intent.get("mode"), "intent.mode", ("ask", "review", "implement", "dot"))
        from fleet_marshal.investigator import (
            catalog_snapshot, compatible_profile, matches_model, profile_intent, resolve_model, validate_profile,
        )
        target_agent = check_choice(
            intent.get("target_agent"), "intent.target_agent", ("claude", "codex", "grok")
        )
        target_host = self.deployment.family_targets[target_agent]
        host_hint = intent.get("target_host")
        if remote_policy and target_agent != "codex":
            raise ForbiddenError("remote family policy permits only Codex on macOS node")
        coordinator_session = (
            claims is None and source_principal == self.deployment.standing_principal and not remote_family
        )
        named_claude = (
            target_agent == "claude" and host_hint not in (None, target_host)
            and (claims is not None or coordinator_session)
            and not remote_family and mode in {"ask", "review", "implement"}
        )
        execution_profile = validate_profile(
            intent.get("execution_profile", "packet-review"), mode, "intent.execution_profile"
        )
        if named_claude:
            from fleet_marshal.node_contract import CLAUDE_MODEL, CLAUDE_PROFILES, valid_claude_model

            target_host = check_name(host_hint, "intent.target_host")
            resolved_lane = self._named_claude_lane(target_host, mode)
            model = intent.get("model", CLAUDE_MODEL)
            if execution_profile not in CLAUDE_PROFILES or not valid_claude_model(model):
                raise ForbiddenError("Claude node requires an exact Claude model ID and a Claude execution profile")
            requested_profile = execution_profile
        else:
            if host_hint not in (None, target_host):
                raise ForbiddenError("domestic target host is server-derived")
            if mode == "implement" and (target_agent, target_host) != ("codex", self.deployment.mac_host):
                raise ForbiddenError(
                    f"domestic inherited implementation requires the isolated Codex "
                    f"{self.deployment.mac_host.capitalize()} route"
                )
            requested_profile, model = profile_intent(execution_profile, intent.get("model"))
            catalog = catalog_snapshot(states.values()) if model is not None else None
            execution_profile = compatible_profile(requested_profile, model, catalog)
        prompt = check_text(
            intent.get("prompt"), "intent.prompt", max_bytes=512 * 1024,
            allow_newlines=True,
        )
        marker = prompt_expands_authority(prompt) if mode != "dot" else None
        if marker is not None:
            raise ForbiddenError(
                f"domestic policy cannot authorize material expansion ({marker})"
            )
        requested_scope = None
        if "scope" in intent:
            raw_scope = intent["scope"]
            if not isinstance(raw_scope, list):
                raise ForbiddenError("intent.scope must be a list")
            requested_scope = normalize_scope(raw_scope)
        if named_claude and mode == "implement" and not requested_scope:
            raise ForbiddenError("Claude node implementation requires a non-empty explicit --scope.")
        dedupe_key = intent.get("dedupe_key")
        if dedupe_key is not None:
            dedupe_key = check_text(dedupe_key, "intent.dedupe_key", max_bytes=256)
        standing_root = intent.get("standing_root") is True
        requested_parent = intent.get("parent_task_id")
        if claims is None:
            if not standing_root or requested_parent is not None:
                raise ForbiddenError("an unauthenticated family request may create only a standing root")
            if (
                not isinstance(manual_session_namespace, str)
                or not re.fullmatch(r"[0-9a-f]{64}", manual_session_namespace)
            ):
                raise ForbiddenError(
                    "standing root has no authenticated manual-session namespace"
                )
            parent = None
            submitter = None
            submission_role = "standing-root"
        else:
            if manual_session_namespace is not None:
                raise ForbiddenError(
                    "descendant submission cannot select a manual-session namespace"
                )
            if standing_root:
                raise ForbiddenError("a family capability cannot escape into a new standing root")
            if submitter is None:
                raise ForbiddenError("task is outside this delegated task family")
            parent_id = submitter.task_id if requested_parent is None else requested_parent
            parent = assert_family_access(states, submitter.task_id, str(parent_id))
            if claims["purpose"] == "managed-provider":
                submission_role = (
                    "managed-provider"
                    if parent.task_id == submitter.task_id
                    else "ancestor-coordinator"
                )
            else:
                submission_role = "standing-coordinator"
            if parent.compacted:
                raise ForbiddenError("Задача сжата. Для новой работы создай новую задачу.")
            if parent.task_id != submitter.task_id and parent.status not in {
                "completed", "failed"
            }:
                raise ForbiddenError(
                    "a coordinator may attach follow-up only to a completed descendant"
                )
            if (submitter.mode == "dot" or submitter.status in {"cancelled", "cancelling"}
                    or not inherited_authority_active(submitter)):
                raise ForbiddenError("submitting task authority is inactive")
        task_id = new_task_id()
        source_agent, source_host = source_principal.split("@", 1)
        standing_nodes = None
        if parent is not None:
            expected_principal = (
                "@".join(managed_provider_identity(submitter))
                if claims is not None and claims["purpose"] == "managed-provider"
                else f"{submitter.packet['source_agent']}@{submitter.packet['source_host']}"
            )
            if source_principal != expected_principal:
                raise ForbiddenError(
                    "authenticated submitting principal differs from its immutable submitter task"
                )
            repo = parent.repo
            base_sha = (
                str(parent.result.get("result_sha"))
                if parent.mode == "implement" and parent.status == "completed" and parent.result
                else str(parent.packet["base_sha"])
            )
            authority = copy.deepcopy(parent.packet["delegation_authority"])
            depth = int(parent.packet["delegation_depth"]) + 1
            scope = (
                list(parent.packet["scope"])
                if requested_scope is None
                else requested_scope
            )
            if intent.get("repo") is not None or intent.get("base_sha") is not None:
                raise ForbiddenError("descendant repository and base are ledger-derived")
        else:
            scope = [] if requested_scope is None else requested_scope
            repo_hint = intent.get("repo")
            if not isinstance(repo_hint, str) or not repo_hint:
                raise ForbiddenError("standing root needs a registered repository name")
            if mode == "dot" and repo_hint.isascii():
                repo_hint = repo_hint.lower()
            repo = (self.agent_registry.remote_repository(source_principal, repo_hint)
                    if remote_policy else self.agent_registry.canonical_name(repo_hint))
            self.agent_registry.repository(repo)
            if remote_policy and not self.agent_registry.agent_repository_allowed(source_principal, repo):
                raise ForbiddenError("repository is outside the configured remote policy")
            base_hint = intent.get("base_sha")
            if not isinstance(base_hint, str) or len(base_hint) != 40:
                raise ForbiddenError("standing root needs an exact commit SHA")
            base_sha = base_hint.lower()
            if coordinator_session and mode != "dot":
                standing_nodes = self._standing_claude_nodes()
            authority = root_grant(
                task_id=task_id, origin="standing-policy", repo=repo,
                repo_identity=self.agent_registry.identity(repo), scope=scope,
                execution_profile=execution_profile,
                bounded_standing=True,
                codex_only=bool(remote_policy),
                standing_claude_nodes=(standing_nodes or {}).items(),
            )
            if remote_policy and "profiles" in remote_policy:
                if execution_profile not in remote_policy["profiles"]:
                    raise ForbiddenError("execution profile is outside the remote agent policy")
                authority["allowed_execution_profiles"] = sorted(set(authority["allowed_execution_profiles"]) & set(remote_policy["profiles"]))
            depth = 0
        if mode == "dot":
            if ((target_agent, target_host) != ("codex", self.deployment.mac_host)
                    or requested_scope or "dedupe_key" in intent or "execution_profile" in intent):
                raise ForbiddenError("Dot requires the fixed macOS route without a repository scope")
            session = claims["session_nonce"] if claims else manual_session_namespace
            return self._submit_dot(
                intent, prompt=prompt, repo=repo, base_sha=base_sha, source_principal=source_principal,
                parent=parent, session=session,
                short_session=claims["task_id"].removeprefix("task-")[:8] if claims else session[:8],
                request_key=request_key, request_id=request_id, peer_uid=peer_uid,
                key=key, manual_session_namespace=manual_session_namespace,
            )
        validate_implement_prompt(mode, prompt, scope=scope, pending_source=True)
        try:
            self.agent_registry.host(repo, target_host)
        except Exception as error:
            raise ForbiddenError(
                f"repository {repo!r} has no registered host {target_host!r}. "
                f"In its checkout on the coordinator run: marshal repo add --node {target_host}"
            ) from error
        profile_binding = {}
        if named_claude:
            from fleet_marshal.node_execution_profiles import submission_binding

            if mode in {"ask", "review"} and scope:
                execution_profile = "investigate-readonly"
            if execution_profile == "investigate-readonly" and not scope:
                raise ForbiddenError("investigate-readonly requires a non-empty read scope")
            profile_binding = submission_binding(target_host, "claude", self._standing_claude_profile(target_host), mode)
        else:
            resolved_lane = resolve_lane(lane_for(target_agent, target_host), target_agent, target_host)
        # Keep the family in the durable intent. Only a new packet needs a
        # concrete model from the current Pro snapshot.
        content = {
            "mode": mode, "execution_profile": requested_profile,
            **({"model": model} if model is not None else {}),
            "target_agent": target_agent, "prompt": prompt,
            "scope": scope, "repo": repo, "base_sha": base_sha,
            **({"lane": resolved_lane.name, **profile_binding} if named_claude else {}),
        }
        content_sha = sha256(canonical_json(content))
        # A friendly manual command has no durable client outbox.  If its
        # endpoint attestation or authenticated reply outlives the caller, a
        # fresh invocation must recover the same standing root instead of
        # minting an orphan sibling. Descendants keep request identity sticky
        # even after their pending-admission row is gone and the task is
        # terminal: the surrounding family_dedupe tuple also binds authority
        # root, exact parent and authenticated source principal. A different
        # request id remains an intentional duplicate unless the caller gives
        # a wider explicit dedupe identity.
        if dedupe_key is None:
            dedupe_key = (
                "standing-intent:" + content_sha
                if parent is None
                else "request-id:" + sha256(request_id.encode("utf-8"))
            )
        branch = task_branch(task_id) if mode == "implement" else None
        worktree = task_worktree(task_id) if mode == "implement" else None
        source = self.agent_registry.resolve_source(repo, principal=source_principal)
        if parent is not None:
            inherited_source = self.agent_registry.source_for_packet(parent.packet)
            if "principal" in inherited_source or (
                remote_family and target_host == self.deployment.mac_host and inherited_source["host"] == self.deployment.mac_host
            ):
                source = inherited_source
            if (remote_family and target_host == self.deployment.mac_host
                    and parent.mode == "implement" and parent.status == "completed"
                    and parent.result and parent.packet["target_host"] == self.deployment.mac_host):
                # The verified implementation result is pinned on its macOS node
                # endpoint; the requester's coordinator clone need not have fetched it.
                source = {**self.agent_registry.host(repo, self.deployment.mac_host), "host": self.deployment.mac_host}
        source_branch = intent.get("source_branch")
        if source_branch is not None and (not isinstance(source_branch, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._/-]{0,254}", source_branch
        ) or ".." in source_branch or "//" in source_branch or source_branch.endswith(("/", ".", ".lock"))):
            raise ForbiddenError("source branch is not a lexical Git branch")
        # Source evidence is host-native.  The installed control service is
        # intentionally unable to open coordinator ProtectHome paths and has no macOS node
        # filesystem at all, so it may never fall back to SubprocessGit here.
        # A source-test fixture may inject a pure attestor; production persists
        # the draft below and lets the runner obtain an endpoint-bound receipt.
        preflight = None
        binding_facts = None
        if self.agent_source_attestor is not None:
            attested = self.agent_source_attestor(
                {
                    "task_id": task_id,
                    "request_key": request_key,
                    "repo": repo,
                    "repo_path": str(source["path"]),
                    "repo_identity": self.agent_registry.identity(repo),
                    "source_agent": source_agent,
                    "source_host": source["host"],
                    "base_sha": base_sha,
                    "mode": mode,
                    "scope": list(scope),
                    "branch": branch,
                    "worktree": str(worktree) if worktree else None,
                }
            )
            preflight, binding_facts = self._validate_agent_source_attestation(
                attested,
                task_id=task_id,
                repo=repo,
                source_host=source["host"],
                base_sha=base_sha,
                mode=mode,
                branch=branch,
                source=source,
            )
            if binding_facts is None:
                raise ForbiddenError("source attestation returned no binding facts")
        packet = {
            "schema_version": TASK_SCHEMA_VERSION,
            "task_id": task_id,
            "created_at": now_iso(),
            "mode": mode,
            "effect_class": (
                "repo_write_scoped" if mode == "implement" else "repo_read_only"
            ),
            "repo": repo,
            "repo_identity": self.agent_registry.identity(repo),
            "base_sha": base_sha,
            "source_agent": source_agent,
            "source_host": source_host,
            "target_agent": target_agent,
            "target_host": target_host,
            "lane": resolved_lane.name,
            "scope": scope,
            "memory_policy": "clean",
            "prompt": prompt,
            "prompt_sha256": sha256_text(prompt),
            "branch": branch,
            "worktree": str(worktree) if worktree else None,
            "result_path": RESULT_PATH,
            "parent_task_id": parent.task_id if parent is not None else None,
            "delegation_depth": depth,
            "max_attempts": min(2, int(parent.packet["max_attempts"])) if parent else 2,
            "dedupe_key": dedupe_key,
            "provider_policy": "wait",
            "fallback_lanes": [],
            "binding_facts": binding_facts if binding_facts is not None else (
                {"canonical_remote": self.agent_registry.identity(repo), "repo_path": source["path"],
                 "base_sha_present": False, "worktree_dirty": False}
                if "principal" in source or source["host"] == self.deployment.mac_host else {}),
            "handoff_expected_sha256": None,
            "delegated_implement_intent": False,
            "delegation_authority": authority,
            "delegation_submitter_role": submission_role,
            "delegation_submitter_task_id": (
                submitter.task_id if submitter is not None else task_id
            ),
            **profile_binding,
        }
        if named_claude:
            packet["model"] = model
        if execution_profile != "packet-review":
            packet["execution_profile"] = execution_profile
        from fleet_marshal.investigator import validate_profile_contract
        validate_profile_contract(
            execution_profile,
            mode=mode,
            target_agent=target_agent,
            target_host=target_host,
            lane=resolved_lane.name,
            scope=scope,
            memory_policy=packet["memory_policy"],
            fallback_lanes=packet["fallback_lanes"],
            provider_policy=packet["provider_policy"],
            field="intent.execution_profile",
        )
        result_channel = kz_result_channel(
            mode=mode,
            target_agent=target_agent,
            target_host=target_host,
            delegation_authority=authority,
        )
        if result_channel is not None:
            packet["result_channel"] = result_channel
        authority_key = str(
            authority["root_task_id"]
            if parent
            else (
                f"standing:{source_principal}:{repo}:"
                f"{manual_session_namespace}"
            )
        )
        parent_key = parent.task_id if parent is not None else "root"
        node_refusal = self._standing_claude_refusal(packet, states, standing_nodes=standing_nodes)
        dedupe_binding = None
        if dedupe_key:
            def owned_packet(owned_task_id):
                # Call only after matching this caller's authority namespace.
                holder = states.get(str(owned_task_id))
                old_packet = holder.packet if holder is not None else {}
                if holder is None:
                    pending = self.connection.execute(
                        "SELECT packet_draft FROM agent_admissions WHERE task_id=?",
                        (str(owned_task_id),),
                    ).fetchone()
                    if pending is not None:
                        try:
                            old_packet = json.loads(pending[0])
                        except (TypeError, ValueError):
                            return {}
                return old_packet if isinstance(old_packet, dict) else {}

            def same_content(binding):
                if binding[0] == content_sha:
                    return True
                # Early dynamic submissions hashed the resolved ID. Verify
                # that original digest without relaxing any other field.
                if not model or not model.startswith("family:"):
                    return False
                bound = owned_packet(binding[1]).get("model")
                return matches_model(model, bound) and binding[0] == sha256(
                    canonical_json({**content, "model": bound})
                )

            def changed_fields(owned_task_id):
                old_packet = owned_packet(owned_task_id)
                if not old_packet:
                    return "unavailable"
                fields = ("mode", "execution_profile", "target_agent", "prompt_sha256",
                          "scope", "repo", "base_sha")
                if "node_execution_profile" in packet or "node_execution_profile" in old_packet:
                    fields += ("lane", "node_execution_profile", "node_execution_profile_sha256")
                changed = [field for field in fields if old_packet.get(field) != packet.get(field)]
                if not matches_model(model, old_packet.get("model")):
                    changed.append("model")
                return ", ".join(changed) or "unavailable"

            row = None
            if parent is None and not ((source_principal == self.deployment.standing_principal or remote_policy) and manual_session_namespace):
                bound_roots = self.connection.execute(
                    "SELECT content_sha256,task_id FROM family_dedupe WHERE"
                    " authority_key=? AND parent_task_id='root' AND principal=?",
                    (authority_key, source_principal),
                ).fetchall()
                # A finished root holds nothing: keeping the session bound to it
                # leaves the agent with no way back. It cannot start a new root
                # (bound to the old intent), cannot reuse the old one (it is
                # terminal) and cannot cancel it (owner-only) - a dead end the
                # system itself created. Only live roots constrain the session.
                bound_roots = self._live_standing_roots(bound_roots)
                if len({str(bound[1]) for bound in bound_roots}) > 1:
                    raise ForbiddenError(
                        "manual session namespace owns conflicting authority roots"
                    )
                if bound_roots and all(
                    not same_content(bound) for bound in bound_roots
                ):
                    raise ForbiddenError(
                        "manual session is already bound to a different standing "
                        f"intent that is still live: {bound_roots[0][1]}. Finish "
                        "or cancel it before starting another root; changed fields: "
                        + changed_fields(bound_roots[0][1])
                    )
                if bound_roots:
                    row = bound_roots[0]
            if row is None:
                row = self.connection.execute(
                    "SELECT content_sha256,task_id FROM family_dedupe WHERE"
                    " authority_key=? AND parent_task_id=? AND principal=? AND dedupe_key=?",
                    (authority_key, parent_key, source_principal, dedupe_key),
                ).fetchone()
            if row is not None:
                if not same_content(row):
                    # This row already matched authority + parent + principal;
                    # reveal identity/field names, never another family's text.
                    raise ForbiddenError(
                        "family dedupe identity was reused with different content; "
                        f"existing task: {row[1]}; changed fields: "
                        + changed_fields(row[1])
                    )
                holder_task_id = str(row[1])
                historical_refusal = self.connection.execute(
                    "SELECT detail FROM agent_admission_refusals"
                    " WHERE task_id=? AND request_key=? AND source_principal=?"
                    " ORDER BY id DESC LIMIT 1",
                    (holder_task_id, request_key, source_principal),
                ).fetchone()
                holder = states.get(holder_task_id)
                if historical_refusal is not None:
                    # A request generation that was semantically refused stays
                    # refused forever, even after another request generation
                    # rearms (or eventually admits) the same dedupe-bound task.
                    # The append-only history, not the mutable current admission
                    # row, is authoritative for lost/replayed responses.
                    if holder is not None:
                        historical_packet = {**holder.packet, "task_id": holder.task_id}
                    else:
                        historical_pending = self.connection.execute(
                            "SELECT packet_draft FROM agent_admissions WHERE task_id=?",
                            (holder_task_id,),
                        ).fetchone()
                        if historical_pending is None:
                            raise ForbiddenError(
                                "refusal history has no durable task or admission"
                            )
                        historical_packet = json.loads(str(historical_pending[0]))
                    return self._pending_agent_response(
                        historical_packet,
                        created=False,
                        state="refused",
                        refusal=str(historical_refusal[0]),
                    )
                if holder is None:
                    pending = self.connection.execute(
                        "SELECT state,packet_draft,refusal,request_key FROM agent_admissions"
                        " WHERE task_id=?",
                        (holder_task_id,),
                    ).fetchone()
                    if pending is None:
                        raise ForbiddenError("family dedupe row has no durable child")
                    draft = json.loads(str(pending[1]))
                    if str(pending[0]) == "refused" and str(pending[3]) != request_key:
                        if node_refusal is not None:
                            raise ForbiddenError(node_refusal)
                        # A fresh request identity with the same explicit family
                        # dedupe/content rearms the *same* admission. The prior
                        # refusal remains append-only in agent_admission_refusals.
                        with self._write_transaction():
                            refused_generations = self.connection.execute(
                                "SELECT COUNT(DISTINCT request_key)"
                                " FROM agent_admission_refusals"
                                " WHERE task_id=? AND source_principal=?",
                                (holder_task_id, source_principal),
                            ).fetchone()[0]
                            if int(refused_generations) >= MAX_DESCENDANTS:
                                raise ForbiddenError(
                                    "source admission refusal history guard reached"
                                )
                            cursor = self.connection.execute(
                                "UPDATE agent_admissions SET request_key=?,request_id=?,"
                                " peer_uid=?,state='pending',claim_nonce=NULL,claimed_at=NULL,"
                                " refusal=NULL,created_at=? WHERE task_id=? AND state='refused'"
                                " AND request_key=? AND content_sha256=?",
                                (
                                    request_key, request_id, peer_uid, now_iso(), holder_task_id,
                                    str(pending[3]), row[0],
                                ),
                            )
                            if cursor.rowcount != 1:
                                raise ForbiddenError(
                                    "refused source admission changed while it was rearmed"
                                )
                        return {
                            **self._pending_agent_response(
                                draft, created=False, state="pending"
                            ),
                            "rearmed": True,
                        }
                    return self._pending_agent_response(
                        draft,
                        created=False,
                        state=str(pending[0]),
                        refusal=pending[2],
                    )
                response = {
                    "ok": True,
                    "created": False,
                    "task": copy.deepcopy(holder.summary()),
                }
                if claims is None:
                    token = self.agent_mint(
                        {
                            "task_id": holder.task_id,
                            "attempt": 0,
                            "purpose": "standing-submitter",
                            "session_nonce": sha256(
                                ("standing:" + holder.task_id + ":" + holder.packet_sha256).encode(
                                    "utf-8"
                                )
                            ),
                        },
                        key=key,
                    )
                    response["agent_capability"] = base64.b64encode(token).decode("ascii")
                return response
            dedupe_binding = (
                authority_key, parent_key, source_principal, str(dedupe_key), content_sha
            )
        if node_refusal is not None:
            raise ForbiddenError(node_refusal)
        if model is not None and not named_claude:
            bound_model = resolve_model(execution_profile, model, catalog)
            if bound_model is not None:
                packet["model"] = bound_model
        validate_delegation_grant(authority)
        if parent is not None:
            # Binding facts are source evidence, not an authority dimension.
            # Validate the immutable grant/scope/budget shape before creating a
            # pending row, then validate the complete packet once attested.
            validation_packet = dict(packet)
            validation_packet["binding_facts"] = dict(parent.packet["binding_facts"])
            validate_delegated_child(
                parent=parent, child_packet=validation_packet, states=states
            )
            pending_descendants = 0
            root_id = str(authority["root_task_id"])
            for (raw_pending,) in self.connection.execute(
                "SELECT packet_draft FROM agent_admissions"
                " WHERE state IN ('pending','attesting')"
            ).fetchall():
                candidate = json.loads(str(raw_pending))
                if (
                    (candidate.get("delegation_authority") or {}).get("root_task_id")
                    == root_id
                ):
                    pending_descendants += 1
            durable_descendants = sum(
                1
                for state in states.values()
                if state.task_id != root_id
                and (state.packet.get("delegation_authority") or {}).get("root_task_id")
                == root_id
            )
            if durable_descendants + pending_descendants >= MAX_DESCENDANTS:
                raise ForbiddenError("delegation descendant guard reached")

        if preflight is None:
            if "principal" in source:
                packet["source_branch"] = source_branch
            # Request-id replay is sticky even without a user dedupe key.  A
            # crash/lost response before endpoint attestation must not reserve a
            # second future task ID.
            existing = self.connection.execute(
                "SELECT source_principal,content_sha256,state,packet_draft,refusal"
                " FROM agent_admissions WHERE request_key=?",
                (request_key,),
            ).fetchone()
            if existing is not None:
                if existing[0] != source_principal or existing[1] != content_sha:
                    raise ForbiddenError(
                        "agent request id was already used for different intent"
                    )
                return self._pending_agent_response(
                    json.loads(str(existing[3])),
                    created=False,
                    state=str(existing[2]),
                    refusal=existing[4],
                )
            with self._write_transaction():
                if dedupe_binding is not None:
                    self.connection.execute(
                        "INSERT INTO family_dedupe"
                        " (authority_key,parent_task_id,principal,dedupe_key,content_sha256,"
                        " task_id,created_at) VALUES (?,?,?,?,?,?,?)",
                        (*dedupe_binding, task_id, now_iso()),
                    )
                self.connection.execute(
                    "INSERT INTO agent_admissions"
                    " (task_id,request_key,request_id,peer_uid,source_principal,packet_draft,"
                    " content_sha256,state,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        task_id,
                        request_key,
                        request_id,
                        peer_uid,
                        source_principal,
                        canonical_json(packet).decode("utf-8"),
                        content_sha,
                        "pending",
                        now_iso(),
                    ),
                )
            return self._pending_agent_response(packet, created=True, state="pending")

        digest = task_packet_sha256(packet)

        with self._write_transaction():
            if refusal := self._standing_claude_refusal(packet, states):
                raise ForbiddenError(refusal)
            self._append_agent_admission(
                packet=packet,
                digest=digest,
                preflight=preflight,
                request_id=request_id,
                request_key=request_key,
                peer_uid=peer_uid,
                dedupe_binding=dedupe_binding,
            )
        response = {
            "ok": True,
            "created": True,
            "task": self.agent_state(task_id, required=True).summary(),
        }
        if claims is None:
            token = self.agent_mint(
                {
                    "task_id": task_id,
                    "attempt": 0,
                    "purpose": "standing-submitter",
                    "session_nonce": sha256(
                        ("standing:" + task_id + ":" + self.agent_state(task_id, required=True).packet_sha256).encode(
                            "utf-8"
                        )
                    ),
                },
                key=key,
            )
            response["agent_capability"] = base64.b64encode(token).decode("ascii")
        return response

    def _submit_dot(
        self, intent, *, prompt, repo, base_sha, source_principal, parent, session,
        short_session, request_key, request_id, peer_uid, key, manual_session_namespace,
    ):
        from fleet_marshal.dot import (
            DOT_AUTO_REPLAY_TTL, DOT_AUTO_REQUEST, DOT_DEFAULT_WAIT, DOT_HOURLY_LIMIT,
            DOT_MODE_FIELD, DOT_UNSENT, approval_expired, options, policy_categories,
        )

        fields = options(prompt, intent.get("dot_wait", DOT_DEFAULT_WAIT),
                         intent.get("dot_reply_to"), intent.get("dot_category"))
        source_agent, source_host = source_principal.split("@", 1)
        parent_id = parent.task_id if parent is not None else None
        automatic_id = DOT_AUTO_REQUEST.fullmatch(request_id) is not None
        id_parts = [source_principal, session, request_key]
        if automatic_id:
            id_parts.extend([repo, parent_id])
        task_id = "task-" + str(uuid.UUID(sha256(canonical_json(id_parts))[:32], version=4))
        identity = self.agent_registry.identity(repo)
        mac = self.deployment.mac_host
        mac_path = self.agent_registry.host(repo, mac)["path"]
        packet = {
            "schema_version": TASK_SCHEMA_VERSION,
            "task_id": task_id, "created_at": now_iso(), "mode": "dot",
            "effect_class": "personal_message",
            "repo": repo, "repo_identity": identity, "base_sha": base_sha,
            "source_agent": source_agent, "source_host": source_host,
            "target_agent": "codex", "target_host": mac, "lane": self.deployment.mac_lane,
            "scope": [], "memory_policy": "clean", "prompt": prompt,
            "prompt_sha256": sha256_text(prompt), "branch": None, "worktree": None,
            "result_path": RESULT_PATH, "parent_task_id": parent_id,
            "delegation_depth": parent.packet["delegation_depth"] + 1 if parent else 0,
            "max_attempts": 1, "dedupe_key": None, "provider_policy": "wait",
            "fallback_lanes": [], "binding_facts": {
                "canonical_remote": identity, "repo_path": mac_path,
                "base_sha_present": False, "worktree_dirty": False,
            },
            "dot_session": short_session, "dot_request_sha256": sha256_text(request_id), **fields,
        }
        with self._write_transaction():
            now = parse_iso(now_iso())
            states = self._projection_unlocked()
            for state in states.values():
                if approval_expired(state, now):
                    self.append(event="dot_approval_expired", task_id=state.task_id,
                                payload={}, idempotency_key="dot:approval-expired",
                                role="family-authority", peer_uid=peer_uid)
            states = self._projection_unlocked()
            existing = states.get(task_id)
            while automatic_id and existing is not None and existing.is_terminal:
                finished_at = ((existing.result or {}).get("completed_at")
                               or (existing.failure or {}).get("failed_at")
                               or (existing.cancellation or {}).get("cancelled_at")
                               or existing.updated_at)
                unsent = (existing.failure or existing.result or {}).get("exit_code") == DOT_UNSENT
                if not unsent and now - parse_iso(finished_at) < DOT_AUTO_REPLAY_TTL:
                    break
                # Derive a successor under the same transaction. The boundary
                # between time buckets cannot duplicate an in-flight message.
                task_id = "task-" + str(uuid.UUID(
                    sha256(canonical_json([*id_parts, task_id]))[:32], version=4
                ))
                existing = states.get(task_id)
            if existing is None:
                recent = now - dt.timedelta(hours=1)
                dots = [state for state in states.values() if state.mode == "dot"]
                if sum(
                    (state.packet["source_agent"], state.packet["source_host"]) == (source_agent, source_host)
                    and parse_iso(state.created_at) > recent for state in dots
                ) >= DOT_HOURLY_LIMIT:
                    raise ForbiddenError(f"Лимит Dot — {DOT_HOURLY_LIMIT} задач в час")
                if any(not state.is_terminal for state in dots):
                    raise ForbiddenError("Комната Dot занята другой задачей")
                bypass = fields["dot_category"] in policy_categories()
                packet.update(task_id=task_id, created_at=now_iso(),
                              **{DOT_MODE_FIELD: "reference" if bypass else "owner"})
                if parent is None:
                    packet.update(
                        delegation_authority=root_grant(
                            task_id=task_id, origin="standing-policy", repo=repo,
                            repo_identity=identity, scope=[], execution_profile="packet-review",
                            bounded_standing=True, codex_only=True,
                        ),
                        delegation_submitter_role="standing-root",
                        delegation_submitter_task_id=task_id,
                    )
                digest = task_packet_sha256(packet)
                self.append(
                    event="task_prepared", task_id=task_id, role="family-authority",
                    peer_uid=peer_uid, idempotency_key="dot:prepare",
                    payload={"packet": packet, "packet_sha256": digest, "preflight": {
                        "ok": True, "host": source_host, "checked_at": now_iso(),
                        "checks": [{"name": "authenticated_session", "ok": True, "detail": ""}],
                        "facts": {},
                    }},
                )
                self.append(
                    event="dot_policy_queued" if bypass else "approval_requested",
                    task_id=task_id, role="family-authority", peer_uid=peer_uid,
                    idempotency_key="dot:approval",
                    payload={"packet_sha256": digest, **(
                        {} if bypass else {"requested_by": source_agent, "channel": "telegram"}
                    )},
                )
                if parent is None:
                    authority_key = f"standing:{source_principal}:{repo}:{manual_session_namespace}"
                    self.connection.execute(
                        "INSERT INTO family_dedupe"
                        " (authority_key,parent_task_id,principal,dedupe_key,content_sha256,task_id,created_at)"
                        " VALUES (?,?,?,?,?,?,?)",
                        (authority_key, "root", source_principal,
                         "dot:" + (task_id if automatic_id else request_key),
                         digest, task_id, now_iso()),
                    )
            elif (existing.mode != "dot" or existing.repo != repo
                  or existing.packet.get("parent_task_id") != parent_id
                  or existing.packet.get("prompt") != prompt
                  or any(existing.packet.get(field) != value for field, value in fields.items()
                         if not (automatic_id and field == "dot_wait"))):
                raise ForbiddenError("Dot request id was reused for a different message")
        state = self.agent_state(task_id, required=True)
        response = {"ok": True, "created": existing is None, "task": state.summary()}
        if parent is None and state.status not in {"cancelled", "cancelling"}:
            token = self.agent_mint(
                {"task_id": task_id, "attempt": 0, "purpose": "standing-submitter",
                 "session_nonce": sha256(("standing:" + task_id + ":" + state.packet_sha256).encode())},
                key=key,
            )
            response["agent_capability"] = base64.b64encode(token).decode("ascii")
        return response

    @staticmethod
    def _pending_agent_response(
        packet: dict[str, Any],
        *,
        created: bool,
        state: str,
        refusal: str | None = None,
    ) -> dict[str, Any]:
        """Return only safe draft identity while no ledger task exists yet."""
        task = {
            "task_id": packet["task_id"],
            "status": "preflighting" if state in {"pending", "attesting"} else "refused",
            "lane": packet["lane"],
            "packet_sha256": None,
            "parent_task_id": packet.get("parent_task_id"),
            "mode": packet["mode"],
            "repo": packet["repo"],
        }
        response: dict[str, Any] = {
            "ok": True,
            "created": created,
            "admission_pending": state in {"pending", "attesting"},
            "task": task,
        }
        if refusal:
            response["refusal"] = admission_failure_detail(str(refusal))
            task["refusal"] = response["refusal"]
        return response

    def _validate_agent_source_attestation(
        self,
        value: Any,
        *,
        task_id: str,
        repo: str,
        source_host: str,
        base_sha: str,
        mode: str,
        branch: str | None,
        source: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Validate endpoint evidence against the server-derived draft.

        The runner transports this object but does not choose any binding.  In
        particular, the repository path/identity and source host are compared
        with the root-owned registry before any event is appended.
        """
        if not isinstance(value, dict):
            raise ForbiddenError("source endpoint returned no attestation object")
        required = {"ok", "host", "checked_at", "checks", "facts"}
        if set(value) != required or value.get("ok") is not True:
            known = {"checkout_clean", "base_sha_available", "remote_matches_registry",
                     "repo_path_present", "repo_path_not_symlink", "git_work_tree",
                     "checkout_is_repository_root", "task_branch_free", "task_worktree_free",
                     "scope_confined", "scope_entries_are_separate", "no_conflicting_lease"}
            checks = value.get("checks")
            failed = sorted({item["name"] for item in checks
                             if isinstance(item, dict) and item.get("ok") is False
                             and isinstance(item.get("name"), str) and item["name"] in known}) if isinstance(checks, list) else []
            suffix = ": " + ", ".join(failed) if failed else ""
            raise ForbiddenError("source endpoint refused the exact repository/base" + suffix)
        if value.get("host") != source_host:
            raise ForbiddenError("source attestation came from a different host")
        if not isinstance(value.get("checks"), list) or not value["checks"]:
            raise ForbiddenError("source attestation has no bounded checks")
        if any(
            not isinstance(item, dict)
            or set(item) != {"name", "ok", "detail"}
            or item.get("ok") is not True
            for item in value["checks"]
        ):
            raise ForbiddenError("source attestation contains a failed check")
        facts = value.get("facts")
        if not isinstance(facts, dict):
            raise ForbiddenError("source attestation facts are malformed")
        registered = source or self.agent_registry.host(repo, source_host)
        expected_path = str(registered["path"])
        expected_identity = self.agent_registry.identity(repo)
        exact = {
            "repo": repo,
            "repo_path": expected_path,
            "base_sha": base_sha,
            "mode": mode,
            "base_sha_present": True,
            "canonical_remote": expected_identity,
        }
        for field, expected in exact.items():
            actual = facts.get(
                field,
                facts.get("registered_identity") if field == "canonical_remote" else None,
            )
            if actual != expected:
                raise ForbiddenError(f"source attestation changed {field}")
        if source_host == self.deployment.coordinator_host and facts.get("branch") != branch:
            raise ForbiddenError("source attestation changed branch")
        if not isinstance(facts.get("worktree_dirty"), bool):
            raise ForbiddenError("source attestation omitted dirty-state evidence")
        # Dirt is evidence, and it decides admission only for a writing mode -
        # exactly the rule the source preflight already applies and documents.
        # A read-only consultation is executed against the exact base commit in
        # the target's own isolated checkout, so an uncommitted file here can
        # neither reach it nor change what it reads. Refusing one for local
        # dirt made consultation unusable from any session doing actual work.
        # Stated as "not read-only" rather than "in WRITE_MODES" so an
        # unknown or future mode fails closed here instead of inheriting the
        # relaxation. `mode` is already one of ask/review/implement by
        # construction, and `facts["mode"]` was compared with it above.
        if (
            facts["worktree_dirty"]
            and mode not in READ_ONLY_MODES
            and facts.get("source_snapshot_policy") != "exact-base-unchanged"
        ):
            raise ForbiddenError("dirty source lacks exact-base snapshot evidence")
        preflight = {
            "ok": True,
            "host": source_host,
            "checked_at": check_text(
                value["checked_at"], "source attestation.checked_at", max_bytes=64
            ),
            "checks": list(value["checks"]),
            "facts": dict(facts),
        }
        binding = {
            "canonical_remote": expected_identity,
            "repo_path": expected_path,
            "base_sha_present": True,
            "worktree_dirty": facts["worktree_dirty"],
        }
        return preflight, binding

    def agent_admission_claim(self, *, source_host: str) -> dict[str, Any] | None:
        """Reserve one durable pending source attestation for the runner."""
        if source_host not in {self.deployment.coordinator_host, self.deployment.mac_host}:
            raise ForbiddenError("unknown domestic source host")
        with self._write_transaction():
            # A killed runner loses only the short claim, never the intent.
            now = now_iso()
            cutoff = int(time.time()) - 300
            expired = self.connection.execute(
                "SELECT task_id,claim_nonce,refusal FROM agent_admissions"
                " WHERE state='attesting' AND CAST(strftime('%s', claimed_at) AS INTEGER) < ?",
                (cutoff,),
            ).fetchall()
            for task_id, claim_nonce, refusal in expired:
                # A lost runner still consumed an attestation lease. Apply the
                # same deadline and append-only refusal history as a failed call.
                self.agent_admission_defer(
                    task_id=task_id, claim_nonce=claim_nonce,
                    detail=refusal or "source attestation claim expired",
                )
            rows = self.connection.execute(
                "SELECT task_id,request_key,source_principal,packet_draft,"
                " CAST(strftime('%s', created_at) AS INTEGER),"
                " CAST(strftime('%s', claimed_at) AS INTEGER)"
                " FROM agent_admissions WHERE state='pending'"
                " ORDER BY COALESCE(claimed_at,created_at),task_id",
            ).fetchall()
            row = None
            for candidate in rows:
                if candidate[5] is not None:
                    # Cumulative retry ages 0, 5, 15, 35, 75 imply waits
                    # 5, 10, 20, 40, 60 without adding a persisted counter.
                    age = candidate[5] - candidate[4]
                    delay = next((wait for boundary, wait in ((5, 5), (15, 10), (35, 20), (75, 40))
                                  if age < boundary), 60)
                    if time.time() - candidate[5] < delay:
                        continue
                try:
                    host = self.agent_registry.admission_source(json.loads(candidate[3]))["host"]
                except (AiLinkError, KeyError, ValueError):
                    self.connection.execute("UPDATE agent_admissions SET state='refused',claim_nonce=NULL,refusal=? WHERE task_id=?",
                        ("source policy no longer authorizes this admission", candidate[0]))
                    continue
                if host == source_host:
                    row = candidate
                    break
            if row is None:
                return None
            nonce = secrets.token_hex(32)
            self.connection.execute(
                "UPDATE agent_admissions SET state='attesting',claim_nonce=?,claimed_at=?"
                " WHERE task_id=? AND state='pending'",
                (nonce, now, row[0]),
            )
            return {
                "task_id": row[0],
                "request_key": row[1],
                "source_principal": row[2],
                "claim_nonce": nonce,
                "packet_draft": json.loads(str(row[3])),
            }

    def agent_admission_refuse(
        self, *, task_id: str, claim_nonce: str, detail: str
    ) -> dict[str, Any]:
        """Persist a semantic endpoint refusal without manufacturing a task."""
        with self._write_transaction():
            row = self.connection.execute(
                "SELECT request_key,source_principal FROM agent_admissions"
                " WHERE task_id=? AND state='attesting' AND claim_nonce=?",
                (task_id, claim_nonce),
            ).fetchone()
            if row is None:
                raise ForbiddenError("source admission refusal has a stale claim")
            normalized = admission_failure_detail(detail)
            cursor = self.connection.execute(
                "UPDATE agent_admissions SET state='refused',refusal=?"
                " WHERE task_id=? AND state='attesting' AND claim_nonce=?",
                (normalized, task_id, claim_nonce),
            )
            if cursor.rowcount != 1:
                raise ForbiddenError("source admission refusal has a stale claim")
            self.connection.execute(
                "INSERT INTO agent_admission_refusals"
                " (task_id,request_key,source_principal,detail,refused_at)"
                " VALUES (?,?,?,?,?)",
                (task_id, str(row[0]), str(row[1]), normalized, now_iso()),
            )
        return {"ok": True, "task_id": task_id, "state": "refused"}

    def agent_admission_defer(
        self, *, task_id: str, claim_nonce: str, detail: str, attempted: bool = True
    ) -> dict[str, Any]:
        """Bound failed source checks; local queue waits do not supply evidence."""
        if not isinstance(attempted, bool):
            raise ForbiddenError("source admission attempted flag must be boolean")
        with self._write_transaction():
            row = self.connection.execute(
                "SELECT CAST(strftime('%s', created_at) AS INTEGER),refusal FROM agent_admissions"
                " WHERE task_id=? AND state='attesting' AND claim_nonce=?",
                (task_id, claim_nonce),
            ).fetchone()
            if row is None:
                raise ForbiddenError("source admission deferral has a stale claim")
            if attempted and time.time() - row[0] > 30 * 60:
                return self.agent_admission_refuse(task_id=task_id, claim_nonce=claim_nonce, detail=detail)
            cursor = self.connection.execute(
                "UPDATE agent_admissions SET state='pending',claim_nonce=NULL,"
                " claimed_at=?,refusal=? WHERE task_id=? AND state='attesting'"
                " AND claim_nonce=?",
                (now_iso(), admission_failure_detail(detail) if attempted else row[1],
                 task_id, claim_nonce),
            )
            if cursor.rowcount != 1:
                raise ForbiddenError("source admission deferral has a stale claim")
        return {"ok": True, "task_id": task_id, "state": "pending"}

    def agent_admission_complete(
        self,
        *,
        task_id: str,
        claim_nonce: str,
        attestation: dict[str, Any],
    ) -> dict[str, Any]:
        """Validate host evidence and atomically publish the family suffix."""
        with self._write_transaction():
            row = self.connection.execute(
                "SELECT request_key,request_id,peer_uid,source_principal,packet_draft,state,refusal"
                " FROM agent_admissions WHERE task_id=? AND state IN ('attesting','refused')"
                " AND claim_nonce=?",
                (task_id, claim_nonce),
            ).fetchone()
            if row is None:
                # Lost completion reply after the suffix committed.
                state = self.agent_state(task_id)
                if state is not None:
                    return {"ok": True, "duplicate": True, "task": state.summary()}
                raise ForbiddenError("source admission completion has a stale claim")
            request_key, request_id, peer_uid, source_principal, raw_packet, status, refusal = row
            packet = json.loads(str(raw_packet))
            source_agent, source_host = str(source_principal).split("@", 1)
            if (
                packet.get("task_id") != task_id
                or packet.get("source_agent") != source_agent
                or packet.get("source_host") != source_host
            ):
                raise ForbiddenError("pending source admission binding is corrupt")
            if status == "refused":
                return self._pending_agent_response(packet, created=False, state="refused", refusal=refusal)
            source = self.agent_registry.admission_source(packet)
            preflight, binding = self._validate_agent_source_attestation(
                attestation,
                task_id=task_id,
                repo=str(packet["repo"]),
                source_host=source["host"],
                base_sha=str(packet["base_sha"]),
                mode=str(packet["mode"]),
                branch=packet.get("branch"),
                source=source,
            )
            packet.pop("source_branch", None)
            packet["binding_facts"] = binding
            # Validation reads the full ancestry; append detaches its writes.
            states = self._projection_unlocked()
            parent_id = packet.get("parent_task_id")
            validate_delegation_grant(packet["delegation_authority"])
            if parent_id is not None:
                parent = states.get(str(parent_id))
                submitter = states.get(packet.get("delegation_submitter_task_id"))
                if (parent is not None and parent.compacted) or (submitter is not None and submitter.compacted):
                    raise ForbiddenError("Задача сжата. Для новой работы создай новую задачу.")
                if parent is None or not inherited_authority_active(parent):
                    raise ForbiddenError("pending admission parent authority became inactive")
                validate_delegated_child(parent=parent, child_packet=packet, states=states)
            digest = task_packet_sha256(packet)
            if refusal := self._standing_claude_refusal(packet, states):
                self.agent_admission_refuse(task_id=task_id, claim_nonce=claim_nonce, detail=refusal)
                return self._pending_agent_response(packet, created=False, state="refused", refusal=refusal)
            self._append_agent_admission(
                packet=packet,
                digest=digest,
                preflight=preflight,
                request_id=str(request_id),
                request_key=str(request_key),
                peer_uid=int(peer_uid),
                dedupe_binding=None,
            )
            self.connection.execute(
                "DELETE FROM agent_admissions WHERE task_id=?", (task_id,)
            )
            state = self.agent_state(task_id, required=True)
            return {"ok": True, "duplicate": False, "task": state.summary()}

    def agent_family_cancel(
        self, request: dict[str, Any], claims: dict[str, Any], *, peer_uid: int
    ) -> dict[str, Any]:
        """Cancel descendants or the coordinator's own standing root.

        Managed providers cannot cancel themselves, ancestors or siblings.
        """
        if set(request) - {"task_id", "reason"}:
            raise ForbiddenError("family cancellation takes one task and one reason")
        anchor_id = str(claims["task_id"])
        target_id = str(request.get("task_id") or "")
        supplied = request.get("reason")
        if supplied is not None:
            supplied = check_text(supplied, "request.reason", max_bytes=1024)
        with self.lock:
            states = self.agent_states(family_root=anchor_id)
            target = assert_family_access(states, anchor_id, target_id)
            own_root = (
                target.task_id == anchor_id
                and claims.get("purpose") == "standing-submitter"
                and target.packet.get("parent_task_id") is None
                and (target.packet.get("delegation_authority") or {}).get("origin") == "standing-policy"
            )
            if target.task_id == anchor_id and not own_root:
                raise ForbiddenError(
                    "a task cannot cancel itself; finishing is a result, not a cancellation"
                )
            walker = target
            seen = {target.task_id}
            while not own_root:
                parent_id = walker.packet.get("parent_task_id")
                if parent_id is None:
                    raise ForbiddenError(
                        "cancellation reaches only below the calling task; this one "
                        "is not its descendant"
                    )
                parent_id = str(parent_id)
                if parent_id == anchor_id:
                    break
                if parent_id in seen:  # pragma: no cover - a chained cycle
                    raise ForbiddenError("family lineage does not terminate")
                seen.add(parent_id)
                walker = states.get(parent_id)
                if walker is None:
                    raise ForbiddenError("family lineage names a task this ledger lacks")
            if target.status == "cancelling":
                # Already on its way out, by this caller or the owner. Saying so
                # is more useful than an error the agent can do nothing about.
                return {
                    "ok": True, "task": target.summary(), "already_cancelling": True,
                }
            if target.is_terminal:
                raise ForbiddenError(f"{target.task_id} is already {target.status}")
            reason = f"cancelled by {'own standing coordinator' if own_root else 'ancestor task'} {anchor_id}"
            if supplied:
                reason = f"{reason}: {supplied}"
            payload: dict[str, Any] = {
                "reason": reason,
                "cancelled_by": "family",
                "cancelled_by_task_id": anchor_id,
            }
            if target.status in {"claimed", "running", "waiting", "needs_finalize"}:
                event = "task_cancel_requested"
                payload["attempt"] = target.attempt
                payload["lane"] = target.lane
            else:
                event = "task_cancelled"
            with self._write_transaction():
                self.append(
                    event=event,
                    task_id=target.task_id,
                    payload=payload,
                    idempotency_key=(
                        f"family-cancel:{anchor_id}:{target.task_id}:{target.attempt}"
                    ),
                    peer_uid=peer_uid,
                    expected=broker_expected_state(target),
                    role="family-authority",
                )
            return {"ok": True, "task": self.agent_state(target.task_id, required=True).summary()}

    def agent_provider_live(self, request, claims, *, peer_uid):
        from fleet_marshal.task_inputs import initial_inputs, validate_live
        validate_live(request)
        with self.lock:
            state = self._projection_unlocked()[claims["task_id"]]
            if (claims.get("purpose") != "managed-provider"
                    or claims.get("principal") != self.deployment.relay_principal
                    or claims.get("attempt") != state.attempt
                    or claims.get("packet_sha256") != state.packet_sha256
                    or state.status not in {"running", "waiting", "cancelling", "needs_finalize"}):
                raise ForbiddenError("live update requires the exact managed Codex attempt")
            old = {key: state.live.get(key) for key in request} if state.live else None
            if old != request:
                self.append(event="task_live_updated", task_id=state.task_id, payload=request,
                    idempotency_key=f"live:{state.attempt}:{hash_object(request)}",
                    peer_uid=peer_uid, expected=broker_expected_state(state), role="family-authority")
                state = self._projection_unlocked()[state.task_id]
            for question in request.get("questions", []):
                identifier = question["question_id"]
                existing = state.questions.get(identifier)
                if existing is not None:
                    if existing.text != question["text"] or existing.kind != question["kind"]:
                        raise ForbiddenError("question id was reused with different content")
                    continue
                if request["phase"] != "waiting" or state.status not in {"running", "waiting"}:
                    raise ForbiddenError("questions require a waiting live turn")
                self.append(event="question_raised", task_id=state.task_id, payload=question,
                    idempotency_key=f"question:{identifier}", peer_uid=peer_uid,
                    expected=broker_expected_state(state), role="family-authority")
                state = self._projection_unlocked()[state.task_id]
            initial = {item["request_id"] for item in initial_inputs(state)}
            pending = [{**item, "initial": item["request_id"] in initial}
                       for item in state.inputs.values()
                       if item["attempt"] == state.attempt and not item.get("delivery")]
            return {"ok": True, "task_id": state.task_id, "attempt": state.attempt,
                    "inputs": pending[:64], "cancelling": state.status == "cancelling",
                    "answers": [{"question_id": q.question_id, "text": q.answer}
                                for q in state.questions.values() if q.answer is not None and not q.delivered_seq]}

    def agent_family_answer(self, request, claims, *, peer_uid):
        if set(request) != {"task_id", "question_id", "text"}:
            raise ForbiddenError("answer requires a task, question id and text")
        with self.lock:
            states = self.agent_states(family_root=claims["task_id"])
            target = assert_family_access(states, claims["task_id"], str(request["task_id"]))
            walker, seen = target, set()
            while walker.task_id != claims["task_id"]:
                if walker.task_id in seen or not walker.packet.get("parent_task_id"):
                    raise ForbiddenError("answer reaches only descendants")
                seen.add(walker.task_id)
                walker = states[walker.packet["parent_task_id"]]
            if target.task_id == claims["task_id"] and claims.get("purpose") != "standing-submitter":
                raise ForbiddenError("executor cannot answer its own question")
            question = target.questions.get(request["question_id"])
            if question is None or question.kind != "clarification":
                raise ForbiddenError("scope changes and destructive decisions require the owner")
            text = check_text(request["text"], "answer.text", max_bytes=65536, allow_newlines=True)
            if not text.strip():
                raise ForbiddenError("empty answer")
            if question.answer is not None:
                if question.answer != text:
                    raise ForbiddenError("question already has another answer")
            else:
                self.append(event="answer_provided", task_id=target.task_id,
                    payload={"question_id": question.question_id, "text": text, "answered_by": claims["task_id"]},
                    idempotency_key=f"answer:{question.question_id}", peer_uid=peer_uid,
                    expected=broker_expected_state(target), role="family-authority")
            return {"ok": True, "task": self.agent_state(target.task_id, required=True).summary()}

    def agent_family_accept_result(self, request, claims, *, peer_uid):
        """A coordinator may acknowledge a descendant or its own standing root."""
        if set(request) != {"task_id", "result_id"}:
            raise ForbiddenError("acceptance requires an exact task and result id")
        anchor_id, target_id = str(claims["task_id"]), str(request["task_id"])
        with self._write_transaction():
            states = self._projection_unlocked()
            target = assert_family_access(states, anchor_id, target_id)
            own_root = (
                target_id == anchor_id
                and claims.get("purpose") == "standing-submitter"
                and target.packet.get("parent_task_id") is None
                and (target.packet.get("delegation_authority") or {}).get("origin") == "standing-policy"
            )
            if target_id == anchor_id and not own_root:
                raise ForbiddenError("a task cannot accept its own result")
            result_id = str(request["result_id"])
            if not has_result(target, result_id):
                raise ForbiddenError("result id is not bound to this descendant")
            if result_id not in target.accepted_results:
                self.append(
                    event="result_accepted", task_id=target_id,
                    payload={"result_id": result_id, "accepted_by": anchor_id},
                    idempotency_key=f"accept:{result_id}", peer_uid=peer_uid,
                    role="family-authority",
                )
            return {"ok": True, "task_id": target_id, "result_id": result_id, "accepted": True}

    def agent_family_tell(self, request, claims, *, peer_uid, request_id, operation="tell"):
        from fleet_marshal.task_inputs import recordable_input
        if set(request) != ({"task_id", "text"} if operation == "tell" else {"task_id"}):
            raise ForbiddenError("tell takes a task id and text")
        text = request.get("text", "Interrupt active turn")
        with self.lock:
            states = self.agent_states(family_root=claims["task_id"])
            target = assert_family_access(states, claims["task_id"], str(request["task_id"]))
            walker, seen = target, set()
            while walker.task_id != claims["task_id"]:
                if walker.task_id in seen or not walker.packet.get("parent_task_id"):
                    raise ForbiddenError("tell reaches only this task and its descendants")
                seen.add(walker.task_id)
                walker = states[walker.packet["parent_task_id"]]
            author = claims["task_id"]
            existing = target.inputs.get(request_id)
            if existing is not None:
                if existing["text"] != text or existing["author"] != author or existing.get("operation", "tell") != operation:
                    raise ForbiddenError("clarification request id was reused with different content")
            else:
                payload = recordable_input(target, request_id=request_id, author=author, text=text, operation=operation)
                self.append(event="task_input_recorded", task_id=target.task_id,
                    payload=payload, idempotency_key=f"input:{request_id}", peer_uid=peer_uid,
                    expected=broker_expected_state(target), role="family-authority")
            return {"ok": True, "task_id": target.task_id, "request_id": request_id,
                    "status": "saved", "message": self.agent_state(target.task_id, required=True).inputs[request_id]}

    def agent_family_rescue(self, request, claims, *, peer_uid):
        if set(request) != {"task_id"}:
            raise ForbiddenError("rescue takes only a task id")
        with self.lock:
            states = self.agent_states(family_root=claims["task_id"])
            target = assert_family_access(states, claims["task_id"], str(request["task_id"]))
            walker = target
            seen = set()
            while walker.task_id != claims["task_id"]:
                if walker.task_id in seen or not walker.packet.get("parent_task_id"):
                    raise ForbiddenError("rescue reaches only this task and its descendants")
                seen.add(walker.task_id)
                walker = states[walker.packet["parent_task_id"]]
            if target.status != "failed" or (target.failure or {}).get("stage") != "terminal-transfer":
                return {"ok": True, "task": target.summary()}
            if target.compacted:
                raise ForbiddenError("This task was compacted after seven days. Submit a new task.")
            key = f"transfer-rescue:{target.attempt}"
            if key in target.idempotency_keys:
                raise ForbiddenError("transfer rescue budget already used; remote work remains preserved")
            if target.terminal_transfer is None:
                raise ForbiddenError("no recorded terminal transfer to recover")
            self.append(
                event="remote_terminal_transfer_pending", task_id=target.task_id,
                payload=dict(target.terminal_transfer), idempotency_key=key,
                peer_uid=peer_uid, expected=broker_expected_state(target), role="family-authority",
            )
            return {"ok": True, "task": self.agent_state(target.task_id, required=True).summary()}

    def _family_children_response_unlocked(self, states, descendants, anchor_id, request, claims):
        selected = self._filter_family_summaries(
            [states[task_id].summary() for task_id in sorted(descendants)],
            request, principal=claims.get("principal"), submission_parent=anchor_id,
        )
        return {"ok": True, "children": copy.deepcopy(selected)}

    def agent_family_read(
        self,
        operation: str,
        request: dict[str, Any],
        claims: dict[str, Any],
        *,
        peer_uid: int = 0,
    ) -> dict[str, Any]:
        anchor_id = claims["task_id"]
        requested_id = str(request.get("task_id") or anchor_id)
        with self.lock:
            states = self._projection_unlocked()
            if not _in_family(states, anchor_id, requested_id):
                raise ForbiddenError("task is outside this delegated task family")
            state = states[requested_id]
            if operation == "family_status":
                state = with_scope_diagnostics(
                    states.values(), state, now_iso(),
                    self.agent_registry.agents if self.agent_registry else {})
                summary = copy.deepcopy(state.summary())
                for block in summary.get("scope_blocks", ()):
                    ids = block["conflicting_task_ids"]
                    block["conflicting_task_ids"] = [
                        key for key in ids if _in_family(states, anchor_id, key)
                    ]
                    hidden = len(ids) - len(block["conflicting_task_ids"])
                    if hidden:
                        block["external_conflicts"] = hidden
                return {"ok": True, "task": summary}
            if operation == "family_result" and state.mode == "dot":
                from fleet_marshal.dot import lookup_due

                refresh = request.get("dot_refresh", True)
                if not isinstance(refresh, bool):
                    raise ForbiddenError("dot_refresh must be boolean")
                recent = (state.dot_lookup_finished_at is not None and
                          (dt.datetime.now(dt.timezone.utc) - parse_iso(state.dot_lookup_finished_at)).total_seconds() < 10)
                if (refresh and "result_id" not in request and lookup_due(state)
                        and not state.dot_lookup_seq and not recent):
                    self.append(
                        event="dot_lookup_requested", task_id=state.task_id, payload={},
                        idempotency_key="dot:lookup:" + uuid.uuid4().hex, peer_uid=peer_uid,
                        expected=broker_expected_state(state), role="family-authority",
                    )
                    state = self._projection_unlocked()[requested_id]
            if operation == "family_result" and state.compacted:
                return {"ok": True, "task_id": state.task_id, "task": state.summary(), "result": None}
            if operation == "family_messages":
                from fleet_marshal.task_inputs import task_messages
                return {"ok": True, **copy.deepcopy(task_messages(state))}
            if operation == "children":
                descendants = _family_descendants(
                    states, {requested_id}, recursive=bool(request.get("recursive", False)),
                )
                return self._family_children_response_unlocked(states, descendants, requested_id, request, claims)
            # Only the authorized task leaves the lock for result/artifact I/O.
            state = copy.deepcopy(state)
        if operation in {"family_result", "family_artifacts", "family_artifact"}:
            requested_result = request.get("result_id")
            if requested_result is None:
                result = state.latest_result()
            else:
                result = state.results.get(str(requested_result))
            if result is None:
                if requested_result is None and state.status not in TERMINAL_STATES:
                    raise UnavailableError(f"task has no persisted result yet: it is {state.status}")
                raise ForbiddenError("task has no persisted result")
        if operation == "family_result":
            if self.agent_blobs is None:
                raise ForbiddenError("bounded result byte proxy is unavailable")
            part = request.get("part")
            offset = request.get("offset", 0)
            if part is not None and (not isinstance(part, str) or part not in {"stdout", "stderr", "final"} or type(offset) is not int or offset < 0):
                raise ForbiddenError("invalid result stream range")
            streams: dict[str, str] = {}
            for name in ((part,) if part is not None else ("stdout", "stderr", "final")):
                data = self._agent_blob("result", result["blobs"][name])
                text = data.decode("utf-8", "replace")
                if publishable_secret_findings(data, f"family-result:{name}"):
                    raise ForbiddenError("persisted result failed credential re-scan")
                if part is not None and offset > len(text):
                    raise ForbiddenError("result stream offset exceeds saved text")
                streams[name] = text[offset:offset + 262144] if part is not None else text
            return {
                "ok": True,
                **({"offset": offset, "done": offset + len(streams[part]) == len(text)} if part is not None else {}),
                "task_id": state.task_id,
                "result": {**dict(result), **streams},
                "completion": dict(state.result) if state.result else None,
                **({"mode": "dot", "dot_pending_lookup": bool(state.dot_lookup_seq)}
                   if state.mode == "dot" else {}),
                "accepted": result["result_id"] in state.accepted_results,
            }
        if operation == "family_artifacts":
            if any(self._agent_artifact_forbidden(item["path"]) for item in result["artifacts"]):
                raise ForbiddenError("persisted artifact manifest contains session material")
            return {
                "ok": True, "task_id": state.task_id,
                "result_id": result["result_id"], "artifacts": list(result["artifacts"]),
                "accepted": result["result_id"] in state.accepted_results,
                "availability": ("accepted; artifact bytes may have been cleaned"
                                 if result["result_id"] in state.accepted_results else
                                 "cancelled; artifact bytes may have expired"
                                 if state.status == "cancelled" else "retained"),
            }
        if operation == "family_artifact":
            if self.agent_blobs is None:
                raise ForbiddenError("bounded artifact byte proxy is unavailable")
            path = relative_path_entry(str(request.get("path") or ""), "artifact.path")
            if self._agent_artifact_forbidden(path):
                raise ForbiddenError("session transcripts are never family artifacts")
            matches = [item for item in result["artifacts"] if item["path"] == path]
            if len(matches) != 1:
                raise ForbiddenError("artifact is not bound to this result generation")
            artifact = matches[0]
            ranged = "offset" in request or "length" in request
            if ranged:
                offset, length = request.get("offset"), request.get("length")
                if (type(offset) is not int or offset < 0 or type(length) is not int
                        or not 1 <= length <= 4 * 1024 * 1024 or offset + length > artifact["bytes"]):
                    raise ForbiddenError("invalid range for the bound artifact")
                blob = self.agent_blobs.get_range(artifact["sha256"], offset, length)
                if not blob.ok and getattr(blob, "error", None) == RETENTION_EXPIRED:
                    raise ForbiddenError(RETENTION_EXPIRED)
                data = blob.body
                if (not blob.ok or blob.sha256 != artifact["sha256"]
                        or blob.stored_bytes != artifact["bytes"] or len(data) != length):
                    if result["result_id"] in state.accepted_results:
                        raise ForbiddenError("accepted result artifact is unavailable (cleaned or changed)")
                    raise ForbiddenError("CAS returned a range outside the ledger binding")
            else:
                if artifact["bytes"] > MAX_AGENT_ARTIFACT_BYTES:
                    raise ForbiddenError("large artifact requires ranged retrieval; update the client")
                try:
                    data = self._agent_blob("artifact", artifact)
                except AiLinkError as error:
                    if str(error) == RETENTION_EXPIRED:
                        raise
                    if result["result_id"] in state.accepted_results:
                        raise ForbiddenError("accepted result artifact is unavailable (cleaned or changed)") from error
                    raise
            if publishable_secret_findings(data, f"family-artifact:{path}"):
                raise ForbiddenError("persisted artifact failed credential re-scan")
            return {
                "ok": True, "task_id": state.task_id, "result_id": result["result_id"],
                "path": path, "sha256": artifact["sha256"], "bytes": len(data),
                **({"offset": offset, "total_bytes": artifact["bytes"]} if ranged else {}),
                "encoding": "base64", "body": base64.b64encode(data).decode("ascii"),
            }
        raise ForbiddenError("unknown family operation")

    def _evidence_receipt(self, state, receipt: dict[str, Any]) -> dict[str, Any]:
        """Attach a separately persisted result to its compact ledger receipt."""
        row = self.connection.execute(
            "SELECT result,result_sha256,result_bytes FROM evidence_bodies"
            " WHERE task_id=? AND attempt=? AND receipt_id=?",
            (state.task_id, state.attempt, receipt["receipt_id"]),
        ).fetchone()
        if row is None:
            raise ForbiddenError("evidence body is unavailable for this exact task attempt")
        body, digest, size = str(row[0]), str(row[1]), int(row[2])
        if digest != receipt["result_sha256"] or size != len(body.encode("utf-8")):
            raise ForbiddenError("evidence body no longer matches its durable receipt")
        return {**receipt, "result": body}

    def _store_evidence_body(self, state, receipt: dict[str, Any]) -> None:
        body = receipt["result"]
        size = len(body.encode("utf-8"))
        if size > MAX_EVIDENCE_BODY_BYTES:
            raise ForbiddenError("evidence body exceeds the fixed per-receipt bound")
        row = self.connection.execute(
            "SELECT COUNT(*),COALESCE(SUM(result_bytes),0) FROM evidence_bodies"
            " WHERE task_id=? AND attempt=?", (state.task_id, state.attempt)
        ).fetchone()
        if int(row[0]) >= MAX_EVIDENCE_ATTEMPT_RECEIPTS or int(row[1]) + size > MAX_EVIDENCE_ATTEMPT_BYTES:
            raise ForbiddenError("evidence attempt storage cap is exhausted")
        self.connection.execute(
            "INSERT INTO evidence_bodies (task_id,attempt,receipt_id,result_sha256,result_bytes,result)"
            " VALUES (?,?,?,?,?,?)",
            (state.task_id, state.attempt, receipt["receipt_id"], receipt["result_sha256"], size, body),
        )

    def agent_evidence(self, request: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        """Serve one probe for the PID-bound caller task, never a chosen family task."""
        task_id = check_text(claims.get("task_id"), "evidence.claimed_task_id")
        state = self.agent_state(task_id)
        if state is None or state.status not in {"claimed", "running", "waiting"}:
            raise ForbiddenError("evidence requires one active PID-bound task attempt")
        request_digest = sha256(canonical_json({
            "operation": request.get("operation"), "target": request.get("target"),
            "query": request.get("query"),
        }))
        for prior in state.evidence_receipts.values():
            if prior["request_sha256"] == request_digest:
                return {"ok": True, "receipt": self._evidence_receipt(state, prior), "duplicate": True}
        receipt = run_evidence(
            repo=state.repo, root_task_id=str(state.authority_root_task_id or state.task_id),
            task_id=state.task_id, attempt=state.attempt, profile=profile_for(state.packet),
            operation=str(request.get("operation") or ""), target=str(request.get("target") or ""),
            query=request.get("query"),
        )
        compact = {**receipt, "result": ""}
        self.append(
            event="evidence_receipt_recorded", task_id=state.task_id,
            payload={"receipt": compact}, idempotency_key=f"evidence:{receipt['receipt_id']}",
            peer_uid=0, expected=broker_expected_state(state), role="family-authority",
            post_insert=lambda _record: self._store_evidence_body(state, receipt),
        )
        return {"ok": True, "receipt": receipt, "duplicate": False}

    def agent_evidence_fetch(self, request: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
        if set(request) != {"receipt_id"}:
            raise ForbiddenError("evidence fetch requires one receipt id")
        receipt_id = check_text(request["receipt_id"], "evidence.receipt_id", max_bytes=64)
        task_id = check_text(claims.get("task_id"), "evidence.claimed_task_id")
        state = self.agent_state(task_id)
        if state is None:
            raise ForbiddenError("evidence fetch has no PID-bound task")
        receipt = state.evidence_receipts.get(receipt_id)
        if receipt is None:
            raise ForbiddenError("evidence receipt is not bound to this task attempt")
        return {"ok": True, "receipt": self._evidence_receipt(state, receipt)}

    def agent_provider_result(
        self, request: dict[str, Any], claims: dict[str, Any]
    ) -> dict[str, Any]:
        """Publish one read-only provider result without granting a Write tool."""
        if self.review_result_root is None:
            raise ForbiddenError("managed review result boundary is unavailable")
        purpose = claims.get("purpose")
        if purpose not in {"managed-provider", "ordinary-provider-result"}:
            raise ForbiddenError("only an exact active provider may submit a result")
        claimed_task_id = check_text(
            claims.get("task_id"), "provider_result.claimed_task_id"
        )
        supplied_task_id = request.get("task_id")
        if purpose == "ordinary-provider-result":
            # A pre-upgrade ordinary Claude session has no AI_LINK_TASK_ID in its
            # environment. Its exact process ancestry is the task selector;
            # caller bytes may omit the redundant field but can never select a
            # different task.
            if supplied_task_id is not None:
                supplied_task_id = check_text(
                    supplied_task_id, "provider_result.task_id"
                )
                if supplied_task_id != claimed_task_id:
                    raise ForbiddenError(
                        "provider result differs from the exact process task binding"
                    )
            task_id = claimed_task_id
        else:
            task_id = check_text(supplied_task_id, "provider_result.task_id")
            if task_id != claimed_task_id:
                raise ForbiddenError(
                    "provider result differs from the managed task binding"
                )
        state = self.agent_state(task_id)
        if state is None or state.status not in {"claimed", "running", "waiting"}:
            raise ForbiddenError("provider result requires one active task attempt")
        if state.open_questions():
            raise ForbiddenError(
                "provider result cannot advance while an owner question is unanswered"
            )
        if any(
            question.answer is not None and not question.delivered_seq
            for question in state.questions.values()
        ):
            raise ForbiddenError(
                "provider result cannot precede exact owner-answer delivery"
            )
        provider, host = managed_provider_identity(state)
        if (
            state.mode not in {"ask", "review"}
            or host != self.deployment.coordinator_host
            or claims.get("principal")
            != f"{provider}@{host}"
            or claims.get("attempt") != state.attempt
            or claims.get("packet_sha256") != state.packet_sha256
        ):
            raise ForbiddenError("provider result is outside its read-only coordinator authority")
        generation = kz_result_generation(state)
        result_channel = execution_result_channel(
            packet_channel=state.packet.get("result_channel"),
            mode=state.mode,
            target_agent=str(state.packet.get("target_agent")),
            target_host=str(state.packet.get("target_host")),
            delegation_authority=state.packet.get("delegation_authority"),
            lane=state.lane,
        )
        if result_channel != "broker-submit":
            raise ForbiddenError("provider result differs from its immutable result channel")
        allowed = {"task_id", "status", "report", "exit_code", "questions", "tests"}
        required = allowed - ({"task_id"} if purpose == "ordinary-provider-result" else set())
        if set(request) - allowed or not required.issubset(request):
            raise ForbiddenError("provider result has missing or unknown fields")
        value = {
            "schema_version": TASK_SCHEMA_VERSION,
            "task_id": task_id,
            "packet_sha256": state.packet_sha256,
            "generation": generation,
            "status": request["status"],
            "commit": None,
            "branch": None,
            "diff_sha256": None,
            "report": request["report"],
            "questions": request["questions"],
            "worker_receipts": [],
            "exit_code": request["exit_code"],
            "changed_paths": [],
            "tests": request["tests"],
        }
        document = canonical_json(value) + b"\n"
        parse_result_file(
            document, task_id=task_id, packet_sha256=state.packet_sha256,
            mode=state.mode, generation=generation,
        )
        if publishable_secret_findings(document, "managed-provider-result"):
            raise ForbiddenError("provider result failed credential scanning")

        root_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

        def read_binding(directory_fd: int, name: str, label: str) -> dict[str, Any]:
            descriptor = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=directory_fd,
            )
            try:
                info = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_uid not in {0, os.geteuid()}
                    or info.st_gid != os.getegid()
                    or stat.S_IMODE(info.st_mode) != 0o640
                ):
                    raise ForbiddenError(f"{label} is not one control-bound file")
                raw = os.read(descriptor, 4097)
            finally:
                os.close(descriptor)
            if len(raw) > 4096:
                raise ForbiddenError(f"{label} exceeds its fixed bound")
            try:
                value = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as error:
                raise ForbiddenError(f"{label} is malformed") from error
            if not isinstance(value, dict) or raw != canonical_json(value) + b"\n":
                raise ForbiddenError(f"{label} is not canonical")
            return value

        root_fd = os.open(self.review_result_root, root_flags)
        try:
            root_info = os.fstat(root_fd)
            if (
                root_info.st_uid not in {0, os.geteuid()}
                or stat.S_IMODE(root_info.st_mode) not in {0o710, 0o750}
            ):
                raise ForbiddenError("managed review result root is not boundary-owned")
            context_fd = os.open(task_id, root_flags, dir_fd=root_fd)
            try:
                context_info = os.fstat(context_fd)
                if (
                    context_info.st_uid not in {0, os.geteuid()}
                    or stat.S_IMODE(context_info.st_mode) not in {0o710, 0o750}
                ):
                    raise ForbiddenError("managed review task context is not boundary-owned")
                _repo, _memory, worktree = execution_paths(state, self.agent_registry)
                repo_path = str(self.agent_registry.host(state.repo, self.deployment.coordinator_host)["path"])
                expected_task_binding = {
                    "schema_version": 1,
                    "base_sha": state.packet["base_sha"],
                    "repo": repo_path,
                    "task_id": state.task_id,
                    "worktree": str(worktree),
                    "provider": provider,
                    "result_channel": result_channel,
                }
                if read_binding(context_fd, "binding.json", "review task binding") != expected_task_binding:
                    raise ForbiddenError("review task binding differs from the ledger")
                generations_fd = os.open("generations", root_flags, dir_fd=context_fd)
                try:
                    generations_info = os.fstat(generations_fd)
                    if (
                        generations_info.st_uid not in {0, os.geteuid()}
                        or generations_info.st_gid != os.getegid()
                        or stat.S_IMODE(generations_info.st_mode)
                        not in {0o710, 0o750}
                    ):
                        raise ForbiddenError("review generations root is not control-bound")
                    leaf_name = f"attempt-{state.attempt}-generation-{generation}"
                    leaf_fd = os.open(leaf_name, root_flags, dir_fd=generations_fd)
                    try:
                        leaf_info = os.fstat(leaf_fd)
                        if (
                            leaf_info.st_uid not in {0, os.geteuid()}
                            or leaf_info.st_gid != os.getegid()
                            or stat.S_IMODE(leaf_info.st_mode)
                            not in {0o1730, 0o1770}
                        ):
                            raise ForbiddenError(
                                "managed result generation differs from its control channel"
                            )
                        # One controld process serves several connection
                        # threads, and rolling restarts can briefly overlap
                        # processes. Lock the immutable generation directory
                        # itself so no auxiliary lock file becomes provider
                        # visible or violates the exact leaf manifest. The
                        # lock covers binding verification, the existence/read
                        # comparison, temporary publication, rename and fsync.
                        fcntl.flock(leaf_fd, fcntl.LOCK_EX)
                        try:
                            expected_leaf_binding = {
                                "schema_version": 1,
                                "task_id": state.task_id,
                                "packet_sha256": state.packet_sha256,
                                "attempt": state.attempt,
                                "result_generation": generation,
                                "result_channel": result_channel,
                                "base_sha": state.packet["base_sha"],
                                "repo": repo_path,
                                "worktree": str(worktree),
                            }
                            if read_binding(
                                leaf_fd, "binding.json", "review generation binding"
                            ) != expected_leaf_binding:
                                raise ForbiddenError(
                                    "review generation binding differs from the ledger"
                                )
                            temporary = (
                                f".result.{os.getpid()}.{secrets.token_hex(8)}.tmp"
                            )
                            try:
                                output = os.open(
                                    temporary,
                                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                    | os.O_NOFOLLOW | os.O_CLOEXEC,
                                    0o600,
                                    dir_fd=leaf_fd,
                                )
                                try:
                                    view = memoryview(document)
                                    while view:
                                        written = os.write(output, view)
                                        if written <= 0:
                                            raise OSError(
                                                "managed result write ended early"
                                            )
                                        view = view[written:]
                                    os.fsync(output)
                                finally:
                                    os.close(output)
                                try:
                                    existing = os.open(
                                        "result.json",
                                        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                        dir_fd=leaf_fd,
                                    )
                                except FileNotFoundError:
                                    os.rename(
                                        temporary, "result.json", src_dir_fd=leaf_fd,
                                        dst_dir_fd=leaf_fd,
                                    )
                                    temporary = ""
                                    os.fsync(leaf_fd)
                                else:
                                    try:
                                        existing_info = os.fstat(existing)
                                        if (
                                            not stat.S_ISREG(existing_info.st_mode)
                                            or existing_info.st_nlink != 1
                                            or existing_info.st_uid != os.geteuid()
                                            or stat.S_IMODE(existing_info.st_mode) != 0o600
                                        ):
                                            raise ForbiddenError(
                                                "managed result is not one control-private file"
                                            )
                                        prior = os.read(existing, len(document) + 1)
                                    finally:
                                        os.close(existing)
                                    if prior != document:
                                        raise ForbiddenError(
                                            "managed provider already submitted different result bytes"
                                        )
                            finally:
                                if temporary:
                                    try:
                                        os.unlink(temporary, dir_fd=leaf_fd)
                                    except FileNotFoundError:
                                        pass
                        finally:
                            fcntl.flock(leaf_fd, fcntl.LOCK_UN)
                    finally:
                        os.close(leaf_fd)
                finally:
                    os.close(generations_fd)
            finally:
                os.close(context_fd)
        finally:
            os.close(root_fd)
        return {
            "ok": True, "task_id": task_id, "generation": generation,
            "state": "published", "sha256": sha256(document),
        }

    @staticmethod
    def _agent_artifact_forbidden(path: str) -> bool:
        lowered = path.casefold()
        parts = lowered.split("/")
        return (
            lowered.endswith(".jsonl")
            or any(
                marker in part
                for part in parts
                for marker in ("transcript", "conversation", "session-log", "chat-log")
            )
        )

    def _agent_blob(self, kind: str, specification: dict[str, Any]) -> bytes:
        size = int(specification["bytes"])
        if size > MAX_AGENT_ARTIFACT_BYTES:
            raise ForbiddenError("family result blob exceeds its transfer bound")
        response = self.agent_blobs.get(specification["sha256"], kind)
        if not response.ok and getattr(response, "error", None) == RETENTION_EXPIRED:
            raise ForbiddenError(RETENTION_EXPIRED)
        data = getattr(response, "body", b"")
        if (
            not getattr(response, "ok", False)
            or not isinstance(data, bytes)
            or len(data) != size
            or sha256(data) != specification["sha256"]
        ):
            raise ForbiddenError("CAS returned bytes outside the ledger binding")
        return data

    def _holder_is_live(self, task_id: str, reserved_at: str) -> bool:
        """Is the task holding this key still worth deduplicating onto?"""
        state = self.agent_state(task_id)
        if state is not None:
            return not state.is_terminal
        # Reserved but never prepared: a client that died between the two. The
        # key is held briefly so a retry deduplicates onto it, then released, so
        # one crash cannot block a key forever.
        try:
            age = (
                dt.datetime.now(dt.timezone.utc)
                - dt.datetime.fromisoformat(reserved_at.replace("Z", "+00:00"))
            ).total_seconds()
        except ValueError:  # pragma: no cover - malformed row
            return False
        return age < RESERVATION_GRACE_SECONDS


def _client_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """The part of a payload the client is responsible for.

    `route` is derived by this service, never sent, so it is excluded from the
    idempotent-replay comparison. Everything else must match byte for byte.
    """
    return {key: value for key, value in payload.items() if key != "route"}


class UnsupportedPlatform(RuntimeError):
    """This host cannot identify the peer on a unix socket."""


def peer_credentials_supported() -> bool:
    return hasattr(socket, "SO_PEERCRED")


def socket_peer_credentials(connection: socket.socket) -> tuple[int, int, int]:
    """Return kernel-authenticated ``(pid, uid, gid)`` for an AF_UNIX peer."""
    if not peer_credentials_supported():
        raise UnsupportedPlatform(
            f"{sys.platform} does not expose SO_PEERCRED; the ai-link control "
            "service identifies callers from the kernel and will not run without it"
        )
    credentials = connection.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII")
    )
    # Linux ``struct ucred`` is ``pid_t, uid_t, gid_t``.  The PID is signed,
    # while UID/GID are unsigned 32-bit values; decoding all three as signed
    # would turn valid high identities such as 4294967294 into negatives.
    return struct.unpack("iII", credentials)


def socket_peer_uid(connection: socket.socket) -> int:
    """The connecting process's UID, from the kernel rather than the client.

    `SO_PEERCRED` is Linux. macOS has `getpeereid(3)`, which Python does not
    expose, so rather than guess an ABI this service refuses to start on a
    platform where it cannot identify its callers. Production is coordinator Linux; a
    control plane that cannot say who asked is not a control plane.
    """
    if not peer_credentials_supported():
        raise UnsupportedPlatform(
            f"{sys.platform} does not expose SO_PEERCRED; the ai-link control "
            "service identifies callers from the kernel and will not run without it"
        )
    _pid, uid, _gid = socket_peer_credentials(connection)
    return uid


def _proc_identity(pid: int) -> tuple[int, str, str]:
    """Return parent, PID-reuse fence and cgroup digest from procfs."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
        raise ForbiddenError("agent peer PID is malformed")
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    # comm is parenthesized and may contain spaces or ')'; fields after its
    # final ')' begin with state, ppid. Linux starttime is field 22 overall.
    tail = raw[raw.rfind(")") + 2 :].split()
    if len(tail) < 20:
        raise ForbiddenError("agent peer process identity is incomplete")
    parent = int(tail[1])
    start = sha256(tail[19].encode("ascii"))
    cgroup = sha256(Path(f"/proc/{pid}/cgroup").read_bytes())
    return parent, start, cgroup


def _linux_audit_session(pid: int) -> int:
    """Return the fork/setsid/cgroup-invariant Linux audit session id.

    Production controld is Linux-only.  The non-Linux branch exists solely so
    source tests can exercise the binding reducer without fabricating procfs;
    service startup already refuses a platform without SO_PEERCRED.
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
        raise ForbiddenError("agent peer PID is malformed")
    if not sys.platform.startswith("linux"):
        try:
            value = os.getsid(pid)
        except OSError as error:
            raise ForbiddenError("agent peer audit session is unavailable") from error
    else:
        try:
            raw = Path(f"/proc/{pid}/sessionid").read_text(encoding="ascii").strip()
            value = int(raw)
        except (OSError, UnicodeError, ValueError) as error:
            raise ForbiddenError("agent peer audit session is unavailable") from error
    if value < 1 or value >= 2**32 - 1:
        raise ForbiddenError("agent peer has no established audit session")
    return value


def _process_descends_from(
    peer_pid: int, root_pid: int, root_start: str, root_cgroup: str
) -> bool:
    """Walk a bounded live ancestry chain, fenced against PID reuse."""
    current = peer_pid
    seen: set[int] = set()
    for _depth in range(64):
        if current in seen or current < 1:
            return False
        seen.add(current)
        try:
            parent, start, cgroup = _proc_identity(current)
        except (OSError, ValueError, ForbiddenError):
            return False
        if current == root_pid:
            return secrets.compare_digest(start, root_start) and secrets.compare_digest(
                cgroup, root_cgroup
            )
        if parent == current:
            return False
        current = parent
    return False


def _peer_ancestry_snapshot(peer_pid: int) -> tuple[tuple[int, str, str], ...]:
    """Read one bounded PID/start/cgroup ancestry snapshot from procfs."""
    current = peer_pid
    seen: set[int] = set()
    ancestry: list[tuple[int, str, str]] = []
    for _depth in range(64):
        if current in seen or current < 1:
            break
        seen.add(current)
        try:
            parent, start, cgroup = _proc_identity(current)
        except (OSError, ValueError, ForbiddenError):
            break
        ancestry.append((current, start, cgroup))
        if parent == current:
            break
        current = parent
    return tuple(ancestry)


def start_connection(target, connection, *args) -> bool:
    """A transient thread shortage must not kill either accept loop."""
    def run():
        try:
            # Bounds idle I/O operations, not request execution or total lifetime.
            connection.settimeout(30)
            target(connection, *args)
        except (socket.timeout, TimeoutError, ConnectionError):
            pass  # Disconnected/idle clients do not own a permanent worker.
        finally:
            connection.close()

    try:
        threading.Thread(target=run, daemon=True).start()
    except (RuntimeError, OSError):
        connection.close()
        return False
    return True


def handle(
    connection: socket.socket,
    store: ControlStore,
    resolve_uid=socket_peer_credentials,
    role_map=None,
    registry=None,
    remote_keys=None,
    agent_key: bytes | None = None,
) -> None:
    # `with connection` first: a connection must be closed even when the peer
    # cannot be identified, otherwise the client waits out its whole timeout on
    # a socket nobody will ever answer.
    with connection:
        try:
            resolved = resolve_uid(connection)
            if isinstance(resolved, tuple):
                peer_pid, uid, _peer_gid = resolved
            else:
                # Compatibility for source fixtures. Production always uses
                # the full SO_PEERCRED tuple so launch ownership is fenced.
                peer_pid, uid = None, int(resolved)
        except Exception as error:  # noqa: BLE001 - answer, then close
            _refuse(connection, f"peer identity: {error}")
            return
        if role_map is None:
            role_map = permissive_role_map()
        try:
            role = role_map.role_for(uid)
        except Exception as error:  # noqa: BLE001 - an unlisted caller gets nothing
            _refuse(connection, f"role: {error}")
            return
        _serve_connection(
            connection, store, uid, role, role_map, registry, remote_keys, agent_key,
            peer_pid=peer_pid,
        )


def _refuse(connection: socket.socket, message: str) -> None:
    try:
        connection.sendall(json.dumps({"ok": False, "error": message}).encode() + b"\n")
    except OSError:  # pragma: no cover - peer already gone
        pass


def _write_control_response(stream, response) -> None:
    # A history refresh already owns a detached list of records. Avoid adding
    # whole-history Unicode, UTF-8 and newline copies on top of that snapshot.
    if (list(response) == ["ok", "records"] and response["ok"] is True
            and isinstance(response["records"], list)):
        stream.write(b'{"ok": true, "records": [')
        for index, record in enumerate(response["records"]):
            if index:
                stream.write(b", ")
            stream.write(json.dumps(record).encode("utf-8"))
        stream.write(b"]}\n")
    else:
        stream.write(json.dumps(response).encode("utf-8") + b"\n")
    stream.flush()


def _serve_connection(
    connection: socket.socket, store: ControlStore, uid: int, role: str, role_map, registry,
    remote_keys=None,
    agent_key: bytes | None = None,
    *,
    peer_pid: int | None = None,
) -> None:
    with connection.makefile("rwb") as stream:
        for raw in stream:
            if len(raw) > MAX_LINE_BYTES:
                stream.write(b'{"ok":false,"error":"request too large"}\n')
                stream.flush()
                return
            started = time.monotonic()
            operation = None
            log_operation = "unknown"
            previous_operation = getattr(_LOCK_OPERATION, "name", "background")
            try:
                request = json.loads(raw.decode("utf-8"))
                operation = request.get("op")
                if isinstance(operation, str) and operation in _CONTROL_OPERATIONS:
                    log_operation = operation
                _LOCK_OPERATION.name = log_operation
                if operation == "ping":
                    if "transport_cooldowns" in request:
                        if role != "runner":
                            raise ForbiddenError("only runner may publish transport diagnostics")
                        store.publish_transport_cooldowns(request["transport_cooldowns"])
                    response = {
                        "ok": True,
                        "uid": uid,
                        "role": role,
                        "enforcing": role_map.enforcing,
                    }
                    if role == "owner":
                        response["transport_cooldowns"] = store.transport_cooldowns()
                    # The authority attestation is a rollout gate, not a
                    # general liveness field.  Agents need a cheap identity
                    # ping and must not receive a global ledger activity
                    # oracle.  If the gated filesystem/DB read fails, preserve
                    # ping liveness and omit the attestation; the runner treats
                    # that exact shape as unbound.
                    if role in {"runner", "owner"}:
                        try:
                            response["control_authority"] = store.authority_identity()
                        except Exception as error:  # noqa: BLE001 - omission is fail-closed
                            # Never log the exception text: it can contain a
                            # private path or DB detail.  A sanitized, bounded
                            # class name is enough to distinguish an identity
                            # read failure from a broker transport failure.
                            error_kind = re.sub(
                                r"[^A-Za-z0-9_.-]", "_", type(error).__name__
                            )[:64] or "Exception"
                            LOGGER.warning(
                                "control_authority omitted: authority_identity failed (%s)",
                                error_kind,
                            )
                    if store.node_log is not None:
                        # The lifecycle lock is deliberately private to this
                        # authority.  Agent-side doctor must not open it merely
                        # to prove that the authority can.  Report the verified
                        # hash-chain head over the already authenticated broker
                        # socket instead.
                        response["node_authority"] = {
                            "verified": True,
                            "path": str(store.node_log.root),
                            "head_sha256": store.node_log.head(),
                        }
                elif operation == "head":
                    response = {"ok": True, **store.head()}
                    if role == "runner":
                        response["question_ttl"] = store.question_ttl
                elif operation == "read":
                    since = int(request.get("since", 0))
                    records = (store.record_page(since, int(request["until"]), int(request["max_bytes"]))
                               if "max_bytes" in request else store.records(since))
                    response = {"ok": True, "records": records}
                elif operation == "refusals":
                    # Readable by anyone who can reach the socket: seeing that
                    # you were refused is not a privilege.
                    response = {"ok": True, "refusals": store.refusals(int(request.get("limit", 50)))}
                elif operation == "reserve":
                    response = store.reserve(
                        dedupe_key=str(request["dedupe_key"]),
                        task_id=str(request["task_id"]),
                        prompt_sha256=str(request["prompt_sha256"]),
                        execution_profile=str(request.get("execution_profile", "packet-review")),
                        role=role,
                    )
                elif operation == "release":
                    response = store.release(
                        dedupe_key=str(request["dedupe_key"]),
                        task_id=str(request["task_id"]),
                    )
                elif operation == "append":
                    event = str(request["event"])
                    task_id = str(request["task_id"])
                    try:
                        response = store.append(
                            event=event,
                            task_id=task_id,
                            payload=dict(request["payload"]),
                            idempotency_key=request["idempotency_key"],
                            peer_uid=uid,
                            expected=dict(request["expected"]),
                            role=role,
                            queue_after_approval=request.get("queue_after_approval"),
                        )
                    except Exception as error:
                        store.record_refusal(
                            peer_uid=uid,
                            role=role,
                            event=event,
                            task_id=task_id,
                            detail=str(error),
                        )
                        print(
                            f"controld: refused uid={uid} role={role} event={event} "
                            f"task={task_id}: {error}",
                            file=sys.stderr,
                            flush=True,
                        )
                        raise
                elif operation == "node_mutate":
                    response = {
                        "ok": True,
                        "result": store.node_mutate(
                            operation=str(request["operation"]),
                            args=dict(request["args"]),
                            mutation_id=str(request["mutation_id"]),
                            mutation_sha256=str(request["mutation_sha256"]),
                            role=role,
                        ),
                    }
                elif operation == "kz_begin":
                    if role != "boundary":
                        raise ForbiddenError("only the root-owned coordinator boundary may authorize sessions")
                    if registry is None:
                        raise RuntimeError("the coordinator capability registry is unavailable")
                    response = store.kz_begin(
                        dict(request["request"]), registry, agent_key,
                        peer_pid=peer_pid,
                    )
                elif operation == "kz_bind":
                    if role != "boundary":
                        raise ForbiddenError("only the root-owned coordinator boundary may bind sessions")
                    response = store.kz_bind(
                        dict(request["request"]), peer_pid=peer_pid
                    )
                elif operation == "kz_release":
                    if role != "boundary":
                        raise ForbiddenError("only the root-owned coordinator boundary may release starts")
                    response = store.kz_release(dict(request["request"]))
                elif operation == "remote_mint":
                    if role != "runner":
                        raise ForbiddenError(
                            "only the fenced scheduler may request remote capabilities"
                        )
                    if registry is None or remote_keys is None:
                        raise RuntimeError("the remote capability authority is unavailable")
                    response = {
                        "ok": True,
                        "token": store.remote_mint(
                            dict(request["request"]), registry, remote_keys
                        ),
                    }
                elif operation == "remote_admit":
                    if role != "boundary":
                        raise ForbiddenError(
                            "only the root-owned transport may admit remote capabilities"
                        )
                    if registry is None:
                        raise RuntimeError("the remote admission registry is unavailable")
                    response = store.remote_admit(
                        dict(request["request"]), registry
                    )
                elif operation == "pro_service_digest":
                    if role != "runner":
                        raise ForbiddenError("only the fenced scheduler may request Pro service replay")
                    if registry is None:
                        raise RuntimeError("the remote capability registry is unavailable")
                    response = {
                        "ok": True,
                        "digest": store.pro_service_digest(dict(request["request"]), registry),
                    }
                elif operation == "agent_mint":
                    if role != "runner":
                        raise ForbiddenError(
                            "only the fenced scheduler may mint managed-agent capabilities"
                        )
                    if agent_key is None:
                        raise RuntimeError("the agent capability authority is unavailable")
                    token = store.agent_mint(dict(request["request"]), key=agent_key)
                    response = {
                        "ok": True,
                        "capability": base64.b64encode(token).decode("ascii"),
                    }
                elif operation == "agent_admission_claim":
                    if role != "runner":
                        raise ForbiddenError(
                            "only the fenced scheduler may claim source admissions"
                        )
                    response = {
                        "ok": True,
                        "admission": store.agent_admission_claim(
                            source_host=str(request.get("source_host") or "")
                        ),
                    }
                elif operation == "agent_admission_complete":
                    if role != "runner":
                        raise ForbiddenError(
                            "only the fenced scheduler may complete source admissions"
                        )
                    response = store.agent_admission_complete(
                        task_id=str(request.get("task_id") or ""),
                        claim_nonce=str(request.get("claim_nonce") or ""),
                        attestation=dict(request.get("attestation") or {}),
                    )
                elif operation == "agent_admission_refuse":
                    if role != "runner":
                        raise ForbiddenError(
                            "only the fenced scheduler may refuse source admissions"
                        )
                    response = store.agent_admission_refuse(
                        task_id=str(request.get("task_id") or ""),
                        claim_nonce=str(request.get("claim_nonce") or ""),
                        detail=str(request.get("detail") or "source endpoint refused"),
                    )
                elif operation == "agent_admission_defer":
                    if role != "runner":
                        raise ForbiddenError(
                            "only the fenced scheduler may defer source admissions"
                        )
                    response = store.agent_admission_defer(
                        task_id=str(request.get("task_id") or ""),
                        claim_nonce=str(request.get("claim_nonce") or ""),
                        detail=str(request.get("detail") or "source endpoint unavailable"),
                        attempted=request.get("attempted", True),
                    )
                else:
                    response = {"ok": False, "error": f"unknown op: {operation!r}"}
            except Exception as error:  # noqa: BLE001 - a client must not kill the service
                response = {"ok": False, "error": f"{type(error).__name__}: {error}"}
            finally:
                _LOCK_OPERATION.name = previous_operation
            _write_control_response(stream, response)
            elapsed = time.monotonic() - started
            if elapsed >= SLOW_REQUEST_SECONDS:
                # Finds which request stalls the others; names only, no payload.
                LOGGER.warning(
                    "slow control request: op=%s role=%s seconds=%.2f records=%s threads=%d",
                    log_operation, role, elapsed,
                    len(response["records"]) if isinstance(response.get("records"), list) else "-",
                    threading.active_count(),
                )


def _agent_claims(
    request: dict[str, Any], store: ControlStore, key: bytes, *, principal: str
) -> dict[str, Any]:
    encoded = request.get("capability")
    if not isinstance(encoded, str) or len(encoded) > 24 * 1024:
        raise ForbiddenError("agent request has no bounded capability")
    try:
        token = base64.b64decode(encoded.encode("ascii"), validate=True)
        json.loads(token.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, TypeError) as error:
        raise ForbiddenError("agent capability encoding is malformed") from error
    return store.verify_agent_token(
        token, key, principal=principal, read_only=request.get("op") in _FAMILY_READ_OPERATIONS,
    )


def _standing_principal(peer_uid: int, deployment: ControlDeployment | None = None) -> str:
    """Map the authenticated kernel UID through the installed account policy."""
    try:
        account = pwd.getpwuid(peer_uid).pw_name
    except KeyError as error:
        raise ForbiddenError("agent peer UID has no installed standing identity") from error
    principals = (deployment or _legacy_deployment()).principals
    try:
        return principals[account]
    except KeyError as error:
        raise ForbiddenError("account has no installed standing delegation policy") from error


def _managed_only_peer(peer_uid: int, deployment: ControlDeployment | None = None) -> bool:
    deployment = deployment or _legacy_deployment()
    try:
        return pwd.getpwuid(peer_uid).pw_name in {
            deployment.managed_claude_account, deployment.managed_grok_account,
        }
    except KeyError as error:
        raise ForbiddenError("agent peer UID has no installed identity") from error


def _peer_principal(store: ControlStore, peer_uid: int) -> str:
    if store.explicit_deployment:
        return _standing_principal(peer_uid, store.deployment)
    return _standing_principal(peer_uid)


def _provider_peer_context(
    store: ControlStore, peer_pid: int | None, peer_uid: int
) -> tuple[str, bool, dict[str, Any] | None]:
    """Require the exact process binding for managed providers."""
    principal = _peer_principal(store, peer_uid)
    local_principals = store.deployment.local_principals
    managed_claims = None
    if peer_pid is not None and principal in local_principals:
        managed_claims = store.managed_claims_for_peer(peer_pid)
    if managed_claims is not None:
        bound_principal = managed_claims.get("principal")
        if bound_principal not in local_principals:
            raise ForbiddenError("managed process binding has no provider principal")
        return str(bound_principal), True, managed_claims
    managed_only = (_managed_only_peer(peer_uid, store.deployment)
                    if store.explicit_deployment else _managed_only_peer(peer_uid))
    return principal, managed_only, None


def handle_agent(
    connection: socket.socket,
    store: ControlStore,
    key: bytes,
    resolve_uid=socket_peer_credentials,
) -> None:
    """High-level task-family surface: no raw ledger or owner mutation verbs."""
    with connection:
        try:
            resolved = resolve_uid(connection)
            if isinstance(resolved, tuple):
                peer_pid, uid, _peer_gid = resolved
            else:
                # Test/legacy resolver compatibility. Production always uses
                # SO_PEERCRED and therefore has a PID for managed binding.
                peer_pid, uid = None, int(resolved)
        except Exception as error:  # noqa: BLE001
            _refuse(connection, f"peer identity: {error}")
            return
        with connection.makefile("rwb") as stream:
            for raw in iter(lambda: stream.readline(MAX_LINE_BYTES + 1), b""):
                if len(raw) > MAX_LINE_BYTES:
                    stream.write(b'{"ok":false,"error":"request too large"}\n')
                    stream.flush()
                    return
                started = time.monotonic()
                operation = "unknown"
                principal = None
                previous_operation = getattr(_LOCK_OPERATION, "name", "background")
                try:
                    request = parse_agent_request(raw)
                    operation = request.get("op")
                    _LOCK_OPERATION.name = operation
                    if "client_session" in request:
                        raise ForbiddenError("client session nonce must pass through the forced gateway")
                    remote_principal = store.remote_principal(uid)
                    if operation in {ATTEMPTS_SHADOW, ATTEMPT_RESULT}:
                        if remote_principal is not None:
                            raise ForbiddenError("node observations require the authenticated node relay")
                        principal = _peer_principal(store, uid)
                        if (principal != store.deployment.relay_principal
                                or "capability" in request or "server_session_namespace" in request):
                            raise ForbiddenError("node observations require the authenticated node relay")
                        if canonical_json(request) + b"\n" != raw:
                            raise AiLinkError("node observation request must be canonical")
                        receiver = store.pushed_results if operation == ATTEMPT_RESULT else store.shadow_reports
                        response = receiver.receive(principal, request["request"])
                    elif isinstance(remote_principal, str):
                        principal = remote_principal
                        response = store.remote_request(request, peer_uid=uid, principal=remote_principal, key=key)
                    elif "all_mine" in request["request"]:
                        principal, managed_only, _ = _provider_peer_context(store, peer_pid, uid)
                        if (peer_pid is None or managed_only or principal != store.deployment.standing_principal
                                or "capability" in request or "server_session_namespace" in request
                                or request["request"]["all_mine"] is not True):
                            raise ForbiddenError("local all-mine requires the authenticated standing coordinator")
                        if store.ordinary_result_claims_for_peer(peer_pid, principal=principal) is not None:
                            raise ForbiddenError("ordinary provider session has result-only authority")
                        namespace = store.manual_namespace_for_peer(peer_pid, uid, principal=principal)
                        response = store.remote_request(
                            {**request, "server_session_namespace": namespace},
                            peer_uid=uid, principal=principal, key=key,
                        )
                    elif operation == "ping":
                        response = {
                            **store.agent_ping(request["request"]),
                            "operations": [
                                "submit_prepared",
                                "children",
                                "family_status",
                                "family_tell",
                                "family_interrupt",
                                "family_messages",
                                "family_result",
                                "family_artifacts",
                                "family_artifact",
                                "family_accept_result",
                                "provider_result",
                            ],
                        }
                        try:
                            principal = _peer_principal(store, uid)
                        except ForbiddenError:
                            pass  # Ping remains available before authentication.
                        if principal == store.deployment.relay_principal:
                            response["operations"].append(ATTEMPTS_SHADOW)
                            if store.pushed_results.enabled():
                                response["operations"].append(ATTEMPT_RESULT)
                    elif operation == "renew":
                        principal = _peer_principal(store, uid)
                        if principal != store.deployment.relay_principal:
                            raise ForbiddenError(
                                "token rotation is reserved for the authenticated macOS node relay"
                            )
                        encoded = request.get("capability")
                        if not isinstance(encoded, str):
                            raise ForbiddenError("agent renewal omitted its old capability")
                        token = store.agent_renew(
                            dict(request.get("request") or {}),
                            key=key,
                            principal=principal,
                            old_capability=encoded,
                        )
                        response = {
                            "ok": True,
                            "agent_capability": base64.b64encode(token).decode("ascii"),
                        }
                    elif operation == "submit_prepared":
                        principal, managed_only, managed_claims = _provider_peer_context(
                            store, peer_pid, uid
                        )
                        manual_peer = (
                            peer_pid is not None
                            and principal == store.deployment.standing_principal
                            and not managed_only
                        )
                        if managed_only and managed_claims is None:
                            raise ForbiddenError(
                                "managed-only provider identity requires an active process binding"
                            )
                        ordinary_result_claims = (
                            store.ordinary_result_claims_for_peer(
                                peer_pid, principal=principal
                            )
                            if manual_peer
                            else None
                        )
                        if ordinary_result_claims is not None:
                            raise ForbiddenError(
                                "ordinary provider session has result-only authority"
                            )
                        intent = (request.get("request") or {}).get("intent", {})
                        if not isinstance(intent, dict):
                            raise ForbiddenError("agent submission requires a bounded intent object")
                        standing_attempt = (
                            intent.get("standing_root") is True
                            and intent.get("parent_task_id") is None
                        )
                        manual_claims = (
                            store.manual_claims_for_peer(
                                peer_pid, uid, principal=principal,
                                target_task_id=intent.get("parent_task_id"),
                            )
                            if manual_peer and not standing_attempt
                            else None
                        )
                        supplied_namespace = request.get(
                            "server_session_namespace"
                        )
                        manual_namespace = None
                        if manual_peer:
                            if supplied_namespace is not None:
                                raise ForbiddenError(
                                    "local provider cannot supply a server session namespace"
                                )
                            manual_namespace = store.manual_namespace_for_peer(
                                peer_pid, uid, principal=principal
                            )
                        elif supplied_namespace is not None:
                            if principal != store.deployment.relay_principal or not standing_attempt:
                                raise ForbiddenError(
                                    "server session namespace is not valid on this request"
                                )
                            manual_namespace = supplied_namespace
                        elif (
                            principal == store.deployment.relay_principal
                            and request.get("capability") is None
                            and standing_attempt
                        ):
                            raise ForbiddenError(
                                "macOS node standing root omitted its server session namespace"
                            )
                        if (
                            peer_pid is not None
                            and request.get("capability") is not None
                            and principal != store.deployment.relay_principal
                        ):
                            raise ForbiddenError(
                                "agent process authority is server-bound; bearer input is refused"
                            )
                        claims = managed_claims or manual_claims or (
                            _agent_claims(request, store, key, principal=principal)
                            if request.get("capability") is not None
                            else None
                        )
                        submit_claims = (
                            None
                            if manual_peer and standing_attempt
                            else claims
                        )
                        response = store.agent_submit_prepared(
                            dict(request["request"]),
                            peer_uid=uid,
                            claims=submit_claims,
                            key=key,
                            source_principal=principal,
                            manual_session_namespace=(
                                manual_namespace if submit_claims is None else None
                            ),
                        )
                        if submit_claims is None and manual_peer:
                            if response.get("admission_pending"):
                                # No family exists yet, so there is nothing to
                                # bind or mint. The exact retry after endpoint
                                # attestation binds this same kernel session.
                                response["server_bound_pending"] = True
                            else:
                                task = response.get("task")
                                token = response.pop("agent_capability", None)
                                if response.get("ok") is True and _admission_was_refused(
                                    response
                                ):
                                    # A refused admission mints nothing, so
                                    # there is nothing to bind. Return the
                                    # server's own primary reason instead of
                                    # reporting a missing binding, which is
                                    # only its consequence.
                                    response["server_bound_refused"] = True
                                elif not isinstance(task, dict) or not isinstance(token, str):
                                    raise ForbiddenError(
                                        "standing root response omitted its server binding"
                                    )
                                else:
                                    store.bind_manual_peer(
                                        peer_pid,
                                        uid,
                                        principal=principal,
                                        root_task_id=str(task.get("task_id") or ""),
                                        expected_namespace=manual_namespace,
                                    )
                                    response["server_bound"] = True
                    elif operation == "provider_result":
                        principal = _peer_principal(store, uid)
                        if request.get("capability") is not None:
                            if principal != store.deployment.relay_principal:
                                raise ForbiddenError(
                                    "provider bearer is accepted only from the authenticated macOS node relay"
                                )
                            managed_claims = _agent_claims(
                                request, store, key, principal=principal
                            )
                        else:
                            principal, _managed_only, managed_claims = (
                                _provider_peer_context(store, peer_pid, uid)
                            )
                            if managed_claims is None:
                                managed_claims = (
                                    store.ordinary_result_claims_for_peer(
                                        peer_pid, principal=principal
                                    )
                                    if peer_pid is not None
                                    else None
                                )
                        if managed_claims is None:
                            raise ForbiddenError(
                                "provider result requires one exact active provider session"
                            )
                        response = store.agent_provider_result(
                            dict(request.get("request") or {}), managed_claims
                        )
                    elif operation in {
                        "children",
                        "family_tell",
                        "family_answer",
                        "family_interrupt",
                        "family_messages",
                        "provider_live",
                        "family_cancel",
                        "family_rescue",
                        "family_status",
                        "family_result",
                        "family_artifacts",
                        "family_artifact",
                        "family_accept_result",
                        "evidence",
                        "evidence_fetch",
                    }:
                        principal, managed_only, managed_claims = _provider_peer_context(
                            store, peer_pid, uid
                        )
                        manual_peer = (
                            peer_pid is not None
                            and principal == store.deployment.standing_principal
                            and not managed_only
                        )
                        if managed_only and managed_claims is None:
                            raise ForbiddenError(
                                "managed-only provider identity requires an active process binding"
                            )
                        ordinary_result_claims = (
                            store.ordinary_result_claims_for_peer(
                                peer_pid, principal=principal
                            )
                            if manual_peer
                            else None
                        )
                        if ordinary_result_claims is not None:
                            raise ForbiddenError(
                                "ordinary provider session has result-only authority"
                            )
                        recovery_read = (
                            manual_peer and request.get("capability") is None
                            and operation in _FAMILY_READ_OPERATIONS
                        )
                        recovered = None
                        family_request = dict(request.get("request") or {})
                        if (recovery_read and operation == "children"
                                and family_request.get("own_session") is True
                                and not family_request.get("task_id")):
                            recovered = store.manual_family_list(
                                peer_pid, uid, principal=principal, request=family_request)
                        if recovery_read and store._pending_admission_exists(
                            str(family_request.get("task_id") or "")
                        ):
                            recovered = store.manual_family_recover(
                                peer_pid, uid, principal=principal,
                                operation=operation, request=family_request,
                            )
                        manual_claims = (
                            store.manual_claims_for_peer(
                                peer_pid, uid, principal=principal,
                                recovery_read=operation in _FAMILY_READ_OPERATIONS,
                                recovery_rescue=operation == "family_rescue",
                                target_task_id=family_request.get("task_id"),
                            )
                            if manual_peer and recovered is None else None
                        )
                        if (
                            peer_pid is not None
                            and request.get("capability") is not None
                            and principal != store.deployment.relay_principal
                        ):
                            raise ForbiddenError(
                                "agent process authority is server-bound; bearer input is refused"
                            )
                        claims = managed_claims or manual_claims
                        # The macOS node relay authenticates the Darwin provider
                        # process, then forwards its exact root-held family
                        # bearer through the forced-command account.  That
                        # gateway has a local coordinator peer PID, so PID presence
                        # cannot mean that the authenticated relay bearer is
                        # absent. Non-relay bearer use was refused just above.
                        if claims is None and request.get("capability") is not None:
                            claims = _agent_claims(
                                request, store, key, principal=principal
                            )
                        if (
                            claims is None and recovered is None and recovery_read
                        ):
                            recovered = store.manual_family_recover(
                                peer_pid, uid, principal=principal,
                                operation=operation,
                                request=family_request,
                            )
                        if claims is None and recovered is None:
                            raise ForbiddenError(
                                "agent process session has no standing family binding"
                            )
                        if recovered is not None:
                            response = recovered
                        elif operation == "provider_live":
                            response = store.agent_provider_live(
                                dict(request.get("request") or {}), claims, peer_uid=uid,
                            )
                        elif operation in {"family_tell", "family_interrupt"}:
                            response = store.agent_family_tell(
                                dict(request.get("request") or {}), claims, peer_uid=uid,
                                request_id=request["request_id"],
                                operation=operation.removeprefix("family_"),
                            )
                        elif operation == "family_answer":
                            response = store.agent_family_answer(
                                dict(request.get("request") or {}), claims, peer_uid=uid)
                        elif operation == "family_rescue":
                            response = store.agent_family_rescue(
                                dict(request.get("request") or {}), claims, peer_uid=uid
                            )
                        elif operation == "family_cancel":
                            response = store.agent_family_cancel(
                                dict(request.get("request") or {}), claims, peer_uid=uid
                            )
                        elif operation == "family_accept_result":
                            response = store.agent_family_accept_result(
                                dict(request.get("request") or {}), claims, peer_uid=uid
                            )
                        elif operation == "evidence":
                            response = store.agent_evidence(
                                dict(request.get("request") or {}), claims
                            )
                        elif operation == "evidence_fetch":
                            response = store.agent_evidence_fetch(
                                dict(request.get("request") or {}), claims
                            )
                        else:
                            response = store.agent_family_read(
                                str(operation), dict(request.get("request") or {}), claims, peer_uid=uid
                            )
                    else:
                        raise ForbiddenError("operation is not on the task-family surface")
                except Exception as error:  # noqa: BLE001
                    response = {"ok": False, "error": f"{type(error).__name__}: {error}"}
                finally:
                    _LOCK_OPERATION.name = previous_operation
                stream.write(json.dumps(response).encode("utf-8") + b"\n")
                stream.flush()
                elapsed = time.monotonic() - started
                if elapsed >= SLOW_REQUEST_SECONDS:
                    if principal is None:
                        # A ping needs no delegation identity. Resolve it only for diagnostics.
                        try:
                            principal = _peer_principal(store, uid)
                        except Exception:  # noqa: BLE001 - diagnostics cannot affect the RPC
                            principal = "unknown"
                    LOGGER.warning(
                        "slow agent request: op=%s principal=%s seconds=%.2f",
                        operation, re.sub(r"[^A-Za-z0-9_.@-]", "_", principal)[:64], elapsed,
                    )


def serve(
    socket_path: Path,
    store_path: Path,
    *,
    ready=None,
    resolve_uid=None,
    stop=None,
    role_map=None,
    registry=None,
    remote_keys=None,
    topology=None,
    agent_socket_path: Path | None = None,
    agent_key: bytes | None = None,
    agent_group_gid: int | None = None,
    socket_group_gid: int | None = None,
    review_result_root: Path | None = None,
    deployment: ControlDeployment | None = None,
) -> None:
    """Bind, then answer.

    `resolve_uid` exists so a test can run the real service on a platform
    without `SO_PEERCRED`. It is a parameter, never an environment variable:
    the production entry point below passes nothing, so peer identification
    cannot be weakened from outside the process.

    `role_map` is resolved by the caller — `main` reads it from a root-owned
    file — for the same reason. Omitting it starts the service unenforcing, and
    every `ping` says so.
    """
    if resolve_uid is None:
        if not peer_credentials_supported():
            raise UnsupportedPlatform(
                f"refusing to start on {sys.platform}: peer credentials are "
                "unavailable, so callers could not be identified"
            )
        resolve_uid = socket_peer_credentials
    if role_map is None:
        role_map = permissive_role_map()
    store = ControlStore(
        store_path,
        topology=topology,
        agent_blobs=BlobClient() if agent_socket_path is not None else None,
        registry=registry,
        review_result_root=review_result_root,
        deployment=deployment,
    )
    # Rebuild the cold projection before either socket starts serving polls.
    previous_operation = getattr(_LOCK_OPERATION, "name", "background")
    _LOCK_OPERATION.name = "startup_projection"
    try:
        with store.lock:
            store._projection_unlocked()
    except Exception as error:
        # Keep head and raw history available for diagnostics if replay fails.
        # Projection-dependent RPCs retry through their normal error path.
        LOGGER.error("startup projection failed: error=%s", type(error).__name__)
    finally:
        _LOCK_OPERATION.name = previous_operation
    if socket_path.exists():
        socket_path.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(socket_path))
    os.chmod(socket_path, SOCKET_MODE)
    if socket_group_gid is not None:
        os.chown(socket_path, -1, socket_group_gid)
    server.listen(16)
    server.settimeout(0.5)
    agent_server = None
    agent_thread = None
    failures = {}

    def admission_failed(listener):
        now = time.monotonic()
        episode = failures.get(listener)
        first = episode[0] if episode is not None else now
        if episode is None:
            try:
                print(f"broker {listener} admission unavailable; threads={threading.active_count()}",
                      file=sys.stderr, flush=True)
                faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
            except Exception:
                pass  # Failure reporting must not break admission recovery.
        failures[listener] = (first, now)
        time.sleep(0.05)

    if agent_socket_path is not None:
        if agent_key is None or agent_group_gid is None:
            raise ValueError("agent socket requires its capability key and group")
        if agent_socket_path == socket_path:
            raise ValueError("agent family socket must be distinct from the raw control socket")
        if agent_socket_path.exists():
            agent_socket_path.unlink()
        agent_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        agent_server.bind(str(agent_socket_path))
        os.chmod(agent_socket_path, SOCKET_MODE)
        os.chown(agent_socket_path, -1, agent_group_gid)
        agent_server.listen(16)
        agent_server.settimeout(0.5)

        def serve_agents() -> None:
            _LOCK_OPERATION.name = "agent_accept"
            while stop is None or not stop.is_set():
                try:
                    agent_connection, _ = agent_server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if agent_server.fileno() == -1 or (stop is not None and stop.is_set()):
                        return
                    admission_failed("agent")
                    continue
                if not start_connection(
                    handle_agent, agent_connection, store, agent_key, resolve_uid,
                ):
                    admission_failed("agent")
                else:
                    failures.pop("agent", None)

        agent_thread = threading.Thread(target=serve_agents, daemon=True)
        agent_thread.start()
    if ready is not None:
        ready.set()
    notify_systemd_ready()
    try:
        while stop is None or not stop.is_set():
            if (agent_thread is not None and not agent_thread.is_alive()
                    and not (stop is not None and stop.is_set())):
                raise RuntimeError("agent accept loop exited; restarting broker")
            now = time.monotonic()
            if any(now - last <= 5 and now - first > 90
                   for first, last in tuple(failures.values())):
                raise RuntimeError("broker admission unavailable for 90s; restarting")
            try:
                connection, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                admission_failed("control")
                continue
            if not start_connection(
                handle, connection, store, resolve_uid, role_map,
                registry, remote_keys, agent_key,
            ):
                admission_failed("control")
            else:
                failures.pop("control", None)
    finally:
        server.close()
        if agent_server is not None:
            agent_server.close()
        if agent_thread is not None:
            agent_thread.join(timeout=1)
        store.close()
        if socket_path.exists():
            socket_path.unlink()
        if agent_socket_path is not None and agent_socket_path.exists():
            agent_socket_path.unlink()


def notify_systemd_ready() -> bool:
    """Tell systemd we are listening, for `Type=notify`.

    Without this the unit hangs until its start timeout and is then restarted
    forever, so the unit file and this function have to agree.
    """
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return False
    if address.startswith("@"):  # abstract namespace
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifier:
            notifier.connect(address)
            notifier.sendall(b"READY=1")
    except OSError:  # pragma: no cover - notification is best effort
        return False
    return True


def load_remote_keys(path: Path, deployment: ControlDeployment | None = None) -> dict[str, Path]:
    """Resolve authority-only Ed25519 keys from one protected directory.

    The macOS node key is required. A Linux key can be provisioned later.
    Minting for a node without its own key fails closed.
    """
    directory = os.stat(path, follow_symlinks=False)
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid not in (0, os.geteuid()):
        raise ValueError("remote signing key directory has an unexpected owner or type")
    if directory.st_mode & 0o077:
        raise ValueError("remote signing key directory must be private to the authority")
    result: dict[str, Path] = {}
    deployment = deployment or _legacy_deployment()
    for host in (deployment.mac_host, *sorted(deployment.linux_hosts | deployment.named_mac_hosts | deployment.node_agent_keys)):
        candidate = path / f"{host}.ed25519"
        try:
            descriptor = os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            if host == deployment.mac_host:
                raise
            continue
        try:
            info = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077
            or info.st_size <= 0 or info.st_size > 4096
        ):
            raise ValueError(f"remote signing key for {host} is not one private key file")
        # Startup is the deployment gate: an old ssh-keygen without SSHSIG or
        # a malformed key must keep the authority offline, not fail at first use.
        mint_remote_capability({"schema_version": 1, "probe": host}, candidate, now=0)
        result[host] = candidate
    return result


def _inventory_present(path: str) -> bool:
    """Absent is the shipped state, not a misconfiguration.

    The unit names the inventory unconditionally so that staging one needs no
    unit edit. An installation that has not staged a generation runs the legacy
    lane table, exactly as before. A *malformed* one is different and is fatal.
    """
    try:
        return Path(path).exists()
    except OSError:  # pragma: no cover - unreadable prefix
        return False


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="controld")
    operator_gc = "--gc-results" in argv or "--compact-ledger" in argv
    parser.add_argument("--socket", required="--check" not in argv and not operator_gc)
    parser.add_argument("--store", required="--check" not in argv and not operator_gc)
    parser.add_argument(
        "--socket-group",
        default="ai-link-control-client",
        help="group owning the raw control broker socket",
    )
    parser.add_argument(
        "--roles",
        help="root-owned role map; without it every caller is treated as the owner",
    )
    parser.add_argument("--deployment-profile", help="root-owned coordinator identity profile")
    parser.add_argument("--registry", help="root-owned canonical repository registry")
    parser.add_argument("--remote-keys", help="private per-host Ed25519 signing key directory")
    parser.add_argument(
        "--agent-socket",
        help="distinct high-level task-family socket; never exposes raw ledger operations",
    )
    parser.add_argument(
        "--agent-capability-key",
        help="control-only MAC key for managed task-family capabilities",
    )
    parser.add_argument(
        "--agent-group",
        default="ai-link-agent",
        help="group owning the bounded task-family socket",
    )
    parser.add_argument(
        "--review-result-root",
        default="/var/lib/ai-link-review-contexts",
        help="root-owned coordinator read-only provider result backing",
    )
    parser.add_argument(
        "--inventory",
        help="activated node inventory; without it the built-in lane table is the "
        "running generation",
    )
    parser.add_argument(
        "--node-state-dir",
        help="directory holding the shared node lifecycle log",
    )
    parser.add_argument("--check", action="store_true", help="validate and exit")
    parser.add_argument("--gc-results", action="store_true", help="root-only expired result GC (dry run)")
    parser.add_argument("--gc-execute", action="store_true", help="execute expired result GC")
    parser.add_argument("--compact-ledger", action="store_true", help="compact the coordinator event ledger")
    parser.add_argument("--scheduled", action="store_true", help="only compact a previously migrated control store")
    compact_mode = parser.add_mutually_exclusive_group()
    compact_mode.add_argument("--dry-run", action="store_true", help="preview ledger compaction (default)")
    compact_mode.add_argument("--execute", action="store_true", help="publish the compacted ledger atomically")
    args = parser.parse_args(argv)

    if args.compact_ledger:
        if args.gc_results or args.gc_execute or args.check:
            parser.error("--compact-ledger must run as a separate command")
        if args.scheduled and not args.execute:
            parser.error("--scheduled requires --compact-ledger --execute")
        path = Path(args.store or "/var/lib/ai-link/control.sqlite3")
        try:
            stats = compact_control(path, execute=args.execute, scheduled=args.scheduled)
        except (AiLinkError, OSError, ValueError, sqlite3.Error, MemoryError) as error:
            print(f"ledger compaction failed for {path} ({type(error).__name__}): {error}", file=sys.stderr)
            return 1
        print(json.dumps(stats, sort_keys=True))
        return 0
    if args.execute or args.dry_run or args.scheduled:
        parser.error("--execute and --dry-run require --compact-ledger")
    if args.gc_execute and not args.gc_results:
        parser.error("--gc-execute requires --gc-results")
    if args.gc_results:
        if os.geteuid() != 0:
            raise ForbiddenError("accepted result GC requires the root operator")
        # The installed runner config is the only supported producer root.
        # Include the historical owner client root even while empty so a
        # future local publisher cannot race this operator scan.
        runner_config = Path("/etc/ai-link/runner.json")
        if runner_config.is_symlink():
            raise AiLinkError("runner config is a symlink")
        config = json.loads(runner_config.read_text(encoding="utf-8"))
        state_dir = config.get("state_dir")
        if state_dir != "/var/lib/ai-link-runner/state":
            raise AiLinkError("unsupported runner result root; GC is refused")
        agent_config = Path("/etc/ai-link/config.json")
        if agent_config.exists():
            if agent_config.is_symlink():
                raise AiLinkError("agent config is a symlink")
            agent_state = json.loads(agent_config.read_text(encoding="utf-8")).get("state_dir")
            if not isinstance(agent_state, str) or not Path(agent_state).is_absolute():
                raise AiLinkError("agent state directory is not canonical; GC is refused")
            extra = Path(agent_state) / "results"
            if extra.is_symlink() or (extra.exists() and any(extra.iterdir())):
                raise AiLinkError("unsupported agent result root is nonempty; GC is refused")
        from fleet_marshal.results import gc_accepted_results
        report = gc_accepted_results(
            Path("/var/lib/ai-link/control.sqlite3"),
            (Path(state_dir) / "results", Path("/var/lib/ai-link-owner/client/results")),
            Path("/var/lib/ai-link/blobstore"), execute=args.gc_execute,
        )
        print(json.dumps({"executed": args.gc_execute, **report}, sort_keys=True))
        return 0

    roles = None
    role_problem = None
    if args.roles and EVENT_SPECS is not None:
        try:
            roles = load_role_map(args.roles)
        except Exception as error:  # noqa: BLE001 - reported, then fatal
            role_problem = f"role map: {error}"
    registry = None
    registry_problem = None
    if args.registry and EVENT_SPECS is not None:
        try:
            registry = LiveRegistry(Path(args.registry), require_authority=True)
        except Exception as error:  # noqa: BLE001 - reported, then fatal
            registry_problem = f"registry: {error}"
    deployment = ControlDeployment() if EVENT_SPECS is not None else None
    deployment_problem = None
    if args.deployment_profile and deployment is not None:
        try:
            deployment = load_deployment_profile(Path(args.deployment_profile))
        except (ImportError, OSError, ValueError) as error:
            deployment_problem = f"deployment profile: {error}"
    elif args.agent_socket or args.remote_keys:
        deployment_problem = "family sockets and remote signing require --deployment-profile"
    remote_keys = None
    remote_keys_problem = None
    if args.remote_keys and deployment is not None and deployment_problem is None:
        try:
            remote_keys = load_remote_keys(Path(args.remote_keys), deployment)
        except Exception as error:  # noqa: BLE001 - reported, then fatal
            remote_keys_problem = f"remote keys: {error}"

    agent_key = None
    agent_group_gid = None
    agent_problem = None
    if args.agent_socket:
        if not args.agent_capability_key:
            agent_problem = "agent socket requires --agent-capability-key"
        elif deployment is not None and deployment_problem is None:
            try:
                _validate_family_accounts(deployment, roles, registry)
                agent_key = load_agent_capability_key(Path(args.agent_capability_key))
                agent_group_gid = grp.getgrnam(args.agent_group).gr_gid
            except Exception as error:  # noqa: BLE001 - reported, then fatal
                agent_problem = f"agent authority: {error}"
    elif args.agent_capability_key:
        agent_problem = "--agent-capability-key requires --agent-socket"

    topology = None
    topology_problem = None
    if args.inventory and EVENT_SPECS is not None and _inventory_present(args.inventory):
        try:
            from fleet_marshal.topology import current_topology

            topology = current_topology(
                inventory_path=Path(args.inventory),
                state_dir=Path(args.node_state_dir) if args.node_state_dir else None,
            )
        except Exception as error:  # noqa: BLE001 - reported, then fatal
            # A named-but-unreadable inventory is a deployment error. Quietly
            # serving the legacy generation instead would mean the authority and
            # the scheduler disagreed about the park, which is worse than not
            # starting.
            topology_problem = f"inventory: {error}"

    if args.check:
        problems = []
        if EVENT_SPECS is None:
            problems.append("the fleet_marshal package is not importable")
        elif BINDING_CLAIM_KEYS is None and topology is not None:
            # Only fatal once a generation is actually staged.  A contour running
            # the legacy lane table has no node to bind to, so a package without
            # route-bound capabilities is simply the pre-migration build and is
            # not a misconfiguration.  With an inventory installed it is: this
            # service would mint capabilities naming no node, instance or
            # endpoint while the scheduler believed placement was fenced.
            problems.append(
                "an inventory generation is staged and the installed fleet_marshal "
                "package predates route-bound remote capabilities; controld.py "
                "and fleet_marshal/ must be installed together"
            )
        if not peer_credentials_supported():
            problems.append(f"{sys.platform} does not expose SO_PEERCRED")
        if role_problem:
            problems.append(role_problem)
        if deployment_problem:
            problems.append(deployment_problem)
        if args.registry and registry_problem:
            problems.append(registry_problem)
        if args.remote_keys and remote_keys_problem:
            problems.append(remote_keys_problem)
        if agent_problem:
            problems.append(agent_problem)
        if args.inventory and topology_problem:
            problems.append(topology_problem)
        for problem in problems:
            print(f"controld: {problem}", file=sys.stderr)
        if not problems:
            print(
                "controld: ready, enforcing roles from " + roles.source
                if roles is not None
                else "controld: ready, NOT enforcing roles (every caller is the owner)"
            )
        else:
            print("controld: not runnable here")
        return 1 if problems else 0

    if EVENT_SPECS is None:
        # The import block intentionally tolerates an adjacent package from an
        # older/missing generation so --check can diagnose a rolling install.
        # Serving cannot: the broker would lack its event/state/role rules, and
        # names imported in that block are deliberately unavailable.  Refuse
        # explicitly instead of reaching a misleading NameError or starting a
        # weaker authority.
        print(
            "controld: the fleet_marshal package is not importable; refusing to serve",
            file=sys.stderr,
        )
        return 78

    if topology is not None and BINDING_CLAIM_KEYS is None:  # pragma: no cover
        print(
            "controld: an inventory generation is staged and the installed fleet_marshal "
            "package cannot bind a route into a remote capability; refusing to "
            "serve unbound capabilities",
            file=sys.stderr,
        )
        return 78
    if (role_problem or deployment_problem or registry_problem or remote_keys_problem
            or topology_problem or agent_problem):
        # A role map that was asked for and could not be loaded is fatal. The
        # alternative is starting with weaker authorization than the operator
        # asked for, silently.
        print(
            "controld: "
            + (
                role_problem
                or deployment_problem
                or registry_problem
                or remote_keys_problem
                or topology_problem
                or agent_problem
            ),
            file=sys.stderr,
        )
        return 78
    try:
        socket_group_gid = grp.getgrnam(args.socket_group).gr_gid
    except (KeyError, OSError) as error:
        print(
            f"controld: raw control socket group {args.socket_group!r} is unavailable: {error}",
            file=sys.stderr,
        )
        return 78
    serve(
        Path(args.socket), Path(args.store), role_map=roles, registry=registry,
        remote_keys=remote_keys, topology=topology,
        agent_socket_path=Path(args.agent_socket) if args.agent_socket else None,
        agent_key=agent_key,
        agent_group_gid=agent_group_gid,
        socket_group_gid=socket_group_gid,
        deployment=deployment,
        review_result_root=(
            Path(args.review_result_root)
            if args.agent_socket
            else None
        ),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
