"""Node lifecycle: the part of a node's state that changes without a redeploy.

The inventory is the owner's written description of the park.  It is deliberately
static: editing it is a root-owned, reviewed act.  But `drain` has to take effect
now, `relocate` has to take effect now, and a revocation has to take effect now
and be impossible to undo by re-uploading yesterday's file.

So lifecycle lives in its own append-only, hash-chained log next to the task
ledger, and the effective state of a node is *the inventory entry overlaid by
its lifecycle history*, with four rules that make the overlay safe:

* **the inventory bounds the log, never the other way round.**  A node that
  exists only in the log is `pending` and is never schedulable.  History cannot
  invent an executor;
* **epochs only go up.**  Every record carries the node's authority epoch.
  `revoke` and `replace` raise it, and a raised epoch is what makes an older
  capability, an older instance and an older writer stale everywhere at once;
* **transitions are a table, not a preference.**  Revoking an active node is
  refused: drain it first, so the admitted task finishes rather than dying
  mid-write.  Re-enabling a revoked node is refused outright — a revoked
  identity is retired, and a replacement is a new node with new keys;
* **authorization and observation are different logs of the same node.**
  `pending -> active -> draining -> disabled -> revoked` is what the *owner*
  decided.  Whether the machine answered a probe five minutes ago is an
  observation with a timestamp and an expiry, recorded by whoever observed it.
  A machine that stopped answering must not need an owner `enable` to come back,
  and an observation must never rewrite the owner's decision — that is the whole
  reason the two are not one word.

The log is what `ai-link node …` writes and what `topology.py` reads.  Nothing
here talks to a machine; discovering that a node is unreachable is the
scheduler's job, and recording that observation is what `observe_health` is.
"""

from __future__ import annotations

import datetime as dt
import errno
import fcntl
import json
import os
import re
import stat
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from .errors import AiLinkError, ConflictError, UsageError
from .inventory import (
    FINGERPRINT_RE,
    Inventory,
    NODE_STATES,
    Node,
    ROUTE_NAME_RE,
    assert_instance_id,
    assert_opaque_node_id,
)
from .util import (
    ZERO_HASH,
    canonical_json,
    check_text,
    hash_object,
    now_iso,
    parse_iso,
)


SCHEMA_VERSION = 1
NODE_LOG_NAME = "nodes.jsonl"
NODE_LOCK_NAME = "nodes.lock"
MAX_NODE_LOG_BYTES = 8 * 1024 * 1024
MAX_RECORD_BYTES = 64 * 1024

#: The mode the installer gives the lifecycle log and its lock.  Only controld
#: mutates either file.  Ownerd and the runner may read the log through the
#: shared group, but neither receives a write bit or a sandbox write path.  Node
#: decisions cross the broker instead; granting the shared group write access
#: would also grant every runner and agent able to reach that group the power to
#: invent a drain.  See `install/ai-link-control.manifest.tsv`.
NODE_LOG_MODE = 0o640
NODE_LOCK_MODE = 0o600

MUTATION_FIELDS = frozenset(
    {"mutation_id", "mutation_sha256", "mutation_phase"}
)
MUTATION_ID_RE = re.compile(
    r"^req-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

#: How long an observation of a node's health is worth anything.  After this it
#: is simply unknown again, and unknown is schedulable: the alternative is a
#: contour that quietly stops working because nothing refreshed a probe.
HEALTH_TTL_SECONDS = 900

#: What an observer may say.  None of these is an authorization state.
HEALTH_STATES = ("online", "offline", "unavailable")
#: The observations that stop new claims while they are unexpired.
NEGATIVE_HEALTH = frozenset({"offline", "unavailable"})

RECORD_FIELDS = {
    "schema_version",
    "seq",
    "event",
    "node_id",
    "recorded_at",
    "actor",
    "authority_epoch",
    "payload",
    "previous_record_sha256",
    "record_sha256",
}

#: What each event means for the node's *authorization* state.  `None` means the
#: event carries information without changing the word the owner decided.
EVENT_TARGETS: dict[str, str | None] = {
    # A node the owner wrote into the inventory directly does not go through the
    # enrollment ceremony — the root-owned file *is* the owner's decision. It
    # still needs a first record before anything can be said about it, so the
    # first lifecycle operation adopts it explicitly and states which incarnation
    # and which compatibility class it adopted. That keeps the log self-verifying
    # without the inventory, and it is what a later generation is checked against.
    "node_adopted": "active",
    "node_enrolled": "pending",
    "node_approved": "active",
    "node_drained": "draining",
    "node_enabled": "active",
    "node_disabled": "disabled",
    "node_relocated": None,
    "node_replaced": None,
    "node_revoked": "revoked",
    "node_removed": None,
    # Observation, not authorization: no target state, legal from anywhere, and
    # it expires on its own.
    "node_health_observed": None,
}

#: The legal transition table.  A source of `None` means "only as the first
#: record for this node"; `ANY_STATE` means the event does not depend on the
#: authorization state at all.
ANY_STATE = frozenset({"pending", "active", "draining", "disabled", "revoked"})

EVENT_SOURCES: dict[str, frozenset[str] | None] = {
    "node_adopted": None,
    "node_enrolled": None,
    "node_approved": frozenset({"pending"}),
    # Draining an already draining node is refused as a no-op the owner did not
    # mean to repeat; draining a disabled node is meaningless.
    "node_drained": frozenset({"active"}),
    "node_enabled": frozenset({"draining", "disabled"}),
    "node_disabled": frozenset({"active", "draining"}),
    "node_relocated": frozenset({"active", "draining", "disabled"}),
    "node_replaced": frozenset({"draining", "disabled"}),
    "node_revoked": frozenset({"draining", "disabled"}),
    "node_removed": frozenset({"revoked"}),
    "node_health_observed": ANY_STATE,
}

EVENTS = tuple(sorted(EVENT_TARGETS))

#: Only the owner writes authorization.  The runner may not drain the node it is
#: about to be denied work by, and an agent may not touch this at all.
OWNER_EVENTS = frozenset(EVENTS) - {"node_health_observed"}
#: Health is the one record a scheduler may write about a node, because it is
#: the only one that is a fact rather than a decision.
OBSERVER_EVENTS = frozenset({"node_health_observed"})


@dataclass
class NodeHealth:
    """One observation, with the two things that make it an observation."""

    status: str = "unknown"
    observed_at: str | None = None
    expires_at: str | None = None
    reason: str = ""

    def expired(self, now: dt.datetime) -> bool:
        if self.expires_at is None:
            return True
        return parse_iso(self.expires_at, "health.expires_at") <= now

    def effective(self, now: dt.datetime) -> str:
        """`unknown` once the observation has aged out.  Unknown is not a fence."""
        return "unknown" if self.expired(now) else self.status

    def describe(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "observed_at": self.observed_at,
            "expires_at": self.expires_at,
            "reason": self.reason,
        }


@dataclass
class NodeLifecycle:
    """Everything the log says about one node."""

    node_id: str
    state: str = "pending"
    authority_epoch: int = 1
    instance_id: str | None = None
    #: The compatibility class the log has bound this identity to.  Once set, no
    #: inventory generation may give the same `node_id` another profile, provider
    #: or logical queue; that is a different machine wearing a known name.
    profile: str | None = None
    lane: str | None = None
    #: The pinned route name the owner last selected, or None for "the node's
    #: own default".  Relocation changes exactly this and nothing else.
    active_route: str | None = None
    #: Bumped by every relocation and every replacement.  Remote admission
    #: compares it exactly, so a token minted for the previous transport cannot
    #: be admitted through the new one.
    route_generation: int = 1
    fingerprints: tuple[str, ...] = ()
    approved: bool = False
    removed: bool = False
    health: NodeHealth = field(default_factory=NodeHealth)
    last_event: str | None = None
    updated_at: str | None = None
    reason: str = ""
    history: list[dict[str, Any]] = field(default_factory=list)

    def describe(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "state": self.state,
            "authority_epoch": self.authority_epoch,
            "instance_id": self.instance_id,
            "profile": self.profile,
            "lane": self.lane,
            "active_route": self.active_route,
            "route_generation": self.route_generation,
            "approved": self.approved,
            "removed": self.removed,
            "health": self.health.describe(),
            "fingerprints": list(self.fingerprints),
            "last_event": self.last_event,
            "updated_at": self.updated_at,
            "reason": self.reason,
        }


def _validate_payload(event: str, payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise AiLinkError("node record payload must be an object")
    reason = check_text(
        payload.get("reason", ""), "payload.reason", max_bytes=512, allow_empty=True
    )
    checked: dict[str, Any] = {"reason": reason}
    if event == "node_adopted":
        checked["profile"] = check_text(payload["profile"], "payload.profile", max_bytes=64)
        checked["lane"] = check_text(payload["lane"], "payload.lane", max_bytes=64)
        checked["instance_id"] = assert_instance_id(payload["instance_id"])
        checked["inventory_generation"] = check_text(
            payload["inventory_generation"], "payload.inventory_generation", max_bytes=64
        )
    elif event == "node_enrolled":
        fingerprints = payload.get("fingerprints", [])
        if not isinstance(fingerprints, list) or not fingerprints or len(fingerprints) > 8:
            raise AiLinkError(
                "node_enrolled must carry between one and eight host fingerprints; "
                "an enrollment with nothing to compare is not a boundary"
            )
        for fingerprint in fingerprints:
            if not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint):
                raise AiLinkError("node fingerprints must be OpenSSH SHA256 fingerprints")
        checked["fingerprints"] = list(fingerprints)
        checked["profile"] = check_text(payload["profile"], "payload.profile", max_bytes=64)
        checked["instance_id"] = assert_instance_id(payload["instance_id"])
    elif event == "node_approved":
        fingerprint = payload.get("fingerprint")
        if not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint):
            raise AiLinkError(
                "node_approved must name the exact fingerprint the owner compared; "
                "approving without naming it would approve whatever arrived"
            )
        checked["fingerprint"] = fingerprint
    elif event == "node_relocated":
        route = payload.get("route")
        if not isinstance(route, str) or not ROUTE_NAME_RE.fullmatch(route):
            raise AiLinkError("node_relocated must name one pinned route")
        checked["route"] = route
        previous = payload.get("previous_route")
        if previous is not None and (
            not isinstance(previous, str) or not ROUTE_NAME_RE.fullmatch(previous)
        ):
            raise AiLinkError("node_relocated.previous_route must be a pinned route name")
        checked["previous_route"] = previous
    elif event == "node_replaced":
        checked["instance_id"] = assert_instance_id(payload["instance_id"])
    elif event == "node_health_observed":
        status = payload.get("status")
        if status not in HEALTH_STATES:
            raise AiLinkError(
                "node_health_observed.status must be one of "
                f"{', '.join(HEALTH_STATES)}; an observation is not an authorization "
                "state and may not name one"
            )
        checked["status"] = status
        checked["observed_at"] = check_text(
            payload["observed_at"], "payload.observed_at", max_bytes=64
        )
        checked["expires_at"] = check_text(
            payload["expires_at"], "payload.expires_at", max_bytes=64
        )
        observed = parse_iso(checked["observed_at"], "payload.observed_at")
        expires = parse_iso(checked["expires_at"], "payload.expires_at")
        if expires <= observed:
            raise AiLinkError(
                "an observation that never expires is an authorization state in "
                "disguise; node_health_observed.expires_at must be after observed_at"
            )
        if (expires - observed).total_seconds() > 24 * 3600:
            raise AiLinkError("a health observation may not be valid for more than a day")
    unexpected = set(payload) - set(checked)
    if unexpected:
        raise AiLinkError(
            f"{event} payload has unexpected fields: {', '.join(sorted(unexpected))}"
        )
    return checked


def validate_record_shape(record: dict[str, Any]) -> None:
    unsigned = {key: value for key, value in record.items() if key != "record_sha256"}
    missing = (RECORD_FIELDS - {"record_sha256"}) - set(unsigned)
    unexpected = set(unsigned) - RECORD_FIELDS - MUTATION_FIELDS
    if missing or unexpected:
        raise AiLinkError(
            "malformed node record"
            + (f"; missing {', '.join(sorted(missing))}" if missing else "")
            + (f"; unexpected {', '.join(sorted(unexpected))}" if unexpected else "")
        )
    if record.get("schema_version") != SCHEMA_VERSION:
        raise AiLinkError("node record schema_version mismatch")
    if record["event"] not in EVENT_TARGETS:
        raise AiLinkError(f"unknown node event: {record['event']!r}")
    assert_opaque_node_id(record["node_id"], "record.node_id")
    if not isinstance(record["seq"], int) or record["seq"] < 1:
        raise AiLinkError("node record seq must be a positive integer")
    epoch = record["authority_epoch"]
    if not isinstance(epoch, bool) and isinstance(epoch, int) and 1 <= epoch <= 2**31 - 1:
        pass
    else:
        raise AiLinkError("node record authority_epoch must be a bounded positive integer")
    check_text(record["actor"], "record.actor", max_bytes=64)
    check_text(record["recorded_at"], "record.recorded_at", max_bytes=64)
    present_mutation = MUTATION_FIELDS & set(record)
    if present_mutation and present_mutation != MUTATION_FIELDS:
        raise AiLinkError("a node mutation record must carry its complete identity")
    if present_mutation:
        if not isinstance(record["mutation_id"], str) or not MUTATION_ID_RE.fullmatch(
            record["mutation_id"]
        ):
            raise AiLinkError("node record mutation_id is malformed")
        if not isinstance(record["mutation_sha256"], str) or not HEX64_RE.fullmatch(
            record["mutation_sha256"]
        ):
            raise AiLinkError("node record mutation_sha256 is malformed")
        if record["mutation_phase"] not in {"prepare", "commit"}:
            raise AiLinkError("node record mutation_phase must be prepare or commit")
    _validate_payload(record["event"], record["payload"])


def project(records: Sequence[dict[str, Any]]) -> dict[str, NodeLifecycle]:
    """Replay the log.  Every rule that gates a write is re-checked here."""
    lifecycles: dict[str, NodeLifecycle] = {}
    #: Which node each incarnation has ever belonged to.  An `instance_id` names
    #: one running machine; letting a second identity adopt it would make the
    #: fence meaningless, because "the same instance" would no longer mean "the
    #: same machine".
    instances: dict[str, str] = {}

    def bind_instance(node_id: str, instance_id: str) -> None:
        owner = instances.get(instance_id)
        if owner is not None and owner != node_id:
            raise AiLinkError(
                f"incarnation {instance_id} already belongs to node {owner}; a node "
                f"id may not adopt another node's instance ({node_id})"
            )
        instances[instance_id] = node_id

    for record in records:
        event = record["event"]
        node_id = record["node_id"]
        current = lifecycles.get(node_id)
        sources = EVENT_SOURCES[event]
        if sources is None:
            if current is not None:
                raise AiLinkError(f"node {node_id} is enrolled twice")
            current = NodeLifecycle(node_id=node_id)
            lifecycles[node_id] = current
        else:
            if current is None:
                raise AiLinkError(f"{event} references an unenrolled node {node_id}")
            if current.removed:
                raise AiLinkError(f"{event} references a removed node {node_id}")
            if current.state not in sources:
                raise AiLinkError(
                    f"illegal node transition: {event} is not allowed from "
                    f"{current.state} (node {node_id})"
                )
        epoch = int(record["authority_epoch"])
        if epoch < current.authority_epoch:
            raise AiLinkError(
                f"node {node_id} authority epoch went backwards "
                f"({current.authority_epoch} -> {epoch}); fencing would be undone"
            )
        if event in ("node_revoked", "node_replaced") and epoch <= current.authority_epoch:
            raise AiLinkError(
                f"{event} must raise the authority epoch of {node_id}; a fence that "
                "does not move fences nothing"
            )
        current.authority_epoch = epoch
        payload = record["payload"]
        target = EVENT_TARGETS[event]
        if target is not None:
            current.state = target
        if event == "node_adopted":
            current.instance_id = payload["instance_id"]
            current.profile = payload["profile"]
            current.lane = payload["lane"]
            current.approved = True
            bind_instance(node_id, payload["instance_id"])
        elif event == "node_enrolled":
            current.fingerprints = tuple(payload["fingerprints"])
            current.instance_id = payload["instance_id"]
            current.profile = payload["profile"]
            bind_instance(node_id, payload["instance_id"])
        elif event == "node_approved":
            if payload["fingerprint"] not in current.fingerprints:
                raise AiLinkError(
                    f"node {node_id} was approved with a fingerprint it never enrolled"
                )
            current.approved = True
        elif event == "node_relocated":
            current.active_route = payload["route"]
            current.route_generation += 1
        elif event == "node_replaced":
            current.instance_id = payload["instance_id"]
            current.route_generation += 1
            bind_instance(node_id, payload["instance_id"])
        elif event == "node_removed":
            current.removed = True
        elif event == "node_health_observed":
            current.health = NodeHealth(
                status=payload["status"],
                observed_at=payload["observed_at"],
                expires_at=payload["expires_at"],
                reason=payload.get("reason", ""),
            )
        current.last_event = event
        current.updated_at = record["recorded_at"]
        # A health observation is not a lifecycle reason and must not overwrite
        # the owner's last stated one.
        if event != "node_health_observed":
            current.reason = payload.get("reason", "")
        current.history.append(
            {
                "seq": record["seq"],
                "event": event,
                "recorded_at": record["recorded_at"],
                "actor": record["actor"],
                "authority_epoch": epoch,
                "reason": payload.get("reason", ""),
            }
        )
    return lifecycles


def _open_trusted(
    path: Path,
    *,
    mode_mask: int = stat.S_IWGRP | stat.S_IWOTH,
    expected_owner_uid: int | None = None,
    expected_group_gid: int | None = None,
) -> int | None:
    """Open a durable node file, or return None for an exact ENOENT.

    Everything that is not "the file is not there" is terminal.  `Path.exists()`
    answers False for a permission error, a dangling symlink and a broken mount
    alike, so using it as a trust decision turns three different failures into
    "no lifecycle history", which reads as "no node was ever drained".
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise AiLinkError(f"refusing symlink node log: {path}") from error
        if error.errno == errno.ENOTDIR:
            raise AiLinkError(f"the node log path is not a directory: {path}") from error
        raise AiLinkError(f"cannot open the node log {path}: {error}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise AiLinkError(f"the node log must be a regular file: {path}")
        if info.st_nlink != 1:
            raise AiLinkError(f"node log has more than one hard link: {path}")
        groups = set(os.getgroups()) | {os.getegid()}
        group_readable_authority = (
            info.st_gid in groups
            and bool(info.st_mode & stat.S_IRGRP)
            and not bool(info.st_mode & stat.S_IWGRP)
        )
        exact_expected_owner = (
            expected_owner_uid is not None and info.st_uid == expected_owner_uid
        )
        if expected_owner_uid is not None and not exact_expected_owner:
            raise AiLinkError(
                f"the node log owner uid {info.st_uid} does not match the "
                f"expected authority uid {expected_owner_uid}: {path}"
            )
        if expected_group_gid is not None and info.st_gid != expected_group_gid:
            raise AiLinkError(
                f"the node log group gid {info.st_gid} does not match the "
                f"expected client gid {expected_group_gid}: {path}"
            )
        if (
            info.st_uid not in (os.getuid(), 0)
            and not group_readable_authority
            and not exact_expected_owner
        ):
            raise AiLinkError(
                f"the node log is owned by untrusted uid/gid "
                f"{info.st_uid}/{info.st_gid}: {path}"
            )
        if info.st_mode & mode_mask:
            raise AiLinkError(f"the node log is group- or world-writable: {path}")
        if info.st_size > MAX_NODE_LOG_BYTES:
            raise AiLinkError(f"node log exceeds {MAX_NODE_LOG_BYTES} bytes")
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


class NodeLog:
    """Locked, hash-chained, append-only node lifecycle log.

    Deliberately its own file rather than a new family of task events: node
    lifecycle is not per-task history, it survives a task ledger rotation, and
    a reader that only wants "may this lane be claimed" should not have to
    replay every task in the contour to find out.

    Three principals observe it, but only one writes it.  The control authority
    owns and appends the 0640 log.  Ownerd and the runner receive shared-group
    read access only; an owner decision is sent to controld over its role-mapped
    socket.  The lock is 0600 because no client is allowed to participate in the
    authority by opening its serialization primitive directly.
    """

    def __init__(
        self, root: Path, *, expected_owner_uid: int | None = None,
        expected_group_gid: int | None = None,
    ) -> None:
        self.root = Path(root)
        self.path = self.root / NODE_LOG_NAME
        self.lock_path = self.root / NODE_LOCK_NAME
        self.expected_owner_uid = expected_owner_uid
        self.expected_group_gid = expected_group_gid
        self._process_lock = threading.RLock()
        self._held_lock: _exclusive | None = None
        self._lock_depth = 0

    # -- reading -------------------------------------------------------

    def read_verified(self) -> list[dict[str, Any]]:
        descriptor = _open_trusted(
            self.path, expected_owner_uid=self.expected_owner_uid,
            expected_group_gid=self.expected_group_gid,
        )
        if descriptor is None:
            return []
        try:
            with os.fdopen(descriptor, "r", encoding="utf-8", closefd=True) as handle:
                lines = handle.readlines()
        except (OSError, UnicodeDecodeError) as error:
            raise AiLinkError(f"cannot read the node log {self.path}: {error}") from error
        if lines and not lines[-1].endswith("\n"):
            raise AiLinkError("node log ends in a partial record")
        records: list[dict[str, Any]] = []
        previous = ZERO_HASH
        for index, line in enumerate(lines, 1):
            if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
                raise AiLinkError(f"node record {index} is too large")
            try:
                record = json.loads(line)
            except ValueError as error:
                raise AiLinkError(f"node record {index} is not JSON: {error}") from error
            if not isinstance(record, dict):
                raise AiLinkError(f"node record {index} is not an object")
            if record.get("seq") != index:
                raise AiLinkError(f"node log sequence gap at record {index}")
            if record.get("previous_record_sha256") != previous:
                raise AiLinkError(f"node log chain mismatch at record {index}")
            validate_record_shape(record)
            unsigned = {
                key: value for key, value in record.items() if key != "record_sha256"
            }
            if record.get("record_sha256") != hash_object(unsigned):
                raise AiLinkError(f"node record {index} hash mismatch")
            records.append(record)
            previous = str(record["record_sha256"])
        project(records)
        return records

    def lifecycles(self) -> dict[str, NodeLifecycle]:
        return project(self.read_verified())

    def head(self) -> str:
        records = self.read_verified()
        return str(records[-1]["record_sha256"]) if records else ZERO_HASH

    # -- writing -------------------------------------------------------

    def append(
        self,
        event: str,
        node_id: str,
        payload: dict[str, Any],
        *,
        actor: str,
        authority_epoch: int,
        recorded_at: str | None = None,
        mutation_id: str | None = None,
        mutation_sha256: str | None = None,
        mutation_phase: str | None = None,
    ) -> dict[str, Any]:
        """One record, under an exclusive lock, re-verified before it is written.

        The lock is what makes drain atomic against a concurrent claim.  It is
        *not* enough on its own: the claim has to consult this log inside its own
        transaction rather than a projection it cached at start, which is what
        `placement.ClaimAuthority` does.  Here we only guarantee that two writers
        never interleave and that a record is never appended to a history it was
        not validated against.
        """
        if event not in EVENT_TARGETS:
            raise UsageError(f"unknown node event: {event}")
        assert_opaque_node_id(node_id)
        checked = _validate_payload(event, dict(payload))
        with self.locked():
            records = self.read_verified()
            previous = str(records[-1]["record_sha256"]) if records else ZERO_HASH
            record = {
                "schema_version": SCHEMA_VERSION,
                "seq": len(records) + 1,
                "event": event,
                "node_id": node_id,
                "recorded_at": recorded_at or now_iso(),
                "actor": actor,
                "authority_epoch": int(authority_epoch),
                "payload": checked,
                "previous_record_sha256": previous,
            }
            mutation = (mutation_id, mutation_sha256, mutation_phase)
            if any(value is not None for value in mutation):
                if not all(value is not None for value in mutation):
                    raise AiLinkError("node mutation identity must be complete")
                record.update(
                    {
                        "mutation_id": mutation_id,
                        "mutation_sha256": mutation_sha256,
                        "mutation_phase": mutation_phase,
                    }
                )
            record["record_sha256"] = hash_object(record)
            validate_record_shape(record)
            # Re-projecting with the candidate appended is the transition check.
            project([*records, record])
            line = canonical_json(record) + b"\n"
            descriptor = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
                NODE_LOG_MODE,
            )
            try:
                written = 0
                while written < len(line):
                    count = os.write(descriptor, line[written:])
                    if count <= 0:  # pragma: no cover - os.write raises instead
                        raise AiLinkError("short write to the node log")
                    written += count
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            return record

    @contextmanager
    def locked(self) -> Iterator["NodeLog"]:
        """Hold the lifecycle serialization point, re-entrantly per instance.

        Lock ordering is deliberately external: callers that also touch task
        state acquire the task-ledger/ControlStore lock first, then enter here,
        and release this only after the durable task or lifecycle commit.  A
        ``NodeAdmin`` reached inside controld reuses the same ``NodeLog`` object,
        so its append does not deadlock trying to take its already-held flock.
        """
        with self._process_lock:
            if self._lock_depth == 0:
                held = _exclusive(self.lock_path)
                held.__enter__()
                self._held_lock = held
            self._lock_depth += 1
            try:
                yield self
            finally:
                self._lock_depth -= 1
                if self._lock_depth == 0:
                    held = self._held_lock
                    self._held_lock = None
                    if held is not None:
                        held.__exit__(None, None, None)


class _exclusive:  # noqa: N801 - used as a context manager
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.descriptor: int | None = None

    def __enter__(self) -> "_exclusive":
        self.descriptor = os.open(
            self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, NODE_LOCK_MODE
        )
        try:
            opened = os.fstat(self.descriptor)
            if not stat.S_ISREG(opened.st_mode):
                raise AiLinkError(f"node lock must be a regular file: {self.path}")
            if opened.st_nlink != 1:
                raise AiLinkError(
                    f"node lock has {opened.st_nlink} hard links: {self.path}"
                )
            if opened.st_uid != os.geteuid():
                raise AiLinkError(
                    f"node lock is owned by uid {opened.st_uid}, not lifecycle "
                    f"authority uid {os.geteuid()}: {self.path}"
                )
            if stat.S_IMODE(opened.st_mode) != NODE_LOCK_MODE:
                raise AiLinkError(
                    f"node lock mode is {stat.S_IMODE(opened.st_mode):04o}, "
                    f"expected {NODE_LOCK_MODE:04o}: {self.path}"
                )
            fcntl.flock(self.descriptor, fcntl.LOCK_EX)
            # Validate the name after waiting too. Otherwise an attacker could
            # replace the path while we blocked and create two independent
            # serialization domains, each with a legitimate-looking fd.
            current = os.stat(self.path, follow_symlinks=False)
            if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
                raise ConflictError(
                    f"node lock was replaced while held: {self.path}"
                )
        except OSError as error:  # pragma: no cover - defensive
            os.close(self.descriptor)
            self.descriptor = None
            raise ConflictError(f"cannot lock the node log: {error}") from error
        except Exception:
            os.close(self.descriptor)
            self.descriptor = None
            raise
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.descriptor is None:  # pragma: no cover - defensive
            return
        try:
            fcntl.flock(self.descriptor, fcntl.LOCK_UN)
        finally:
            os.close(self.descriptor)
            self.descriptor = None


# ---------------------------------------------------------------------------
# effective state
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EffectiveNode:
    """The inventory entry as the lifecycle log leaves it."""

    node: Node
    state: str
    authority_epoch: int
    instance_id: str
    active_route: str
    lifecycle: NodeLifecycle | None
    #: The *observed* condition, already aged out if the observation expired.
    health: str = "unknown"
    route_generation: int = 1

    @property
    def node_id(self) -> str:
        return self.node.node_id

    @property
    def lane(self) -> str:
        return self.node.lane

    @property
    def profile(self) -> str:
        return self.node.profile

    @property
    def target_agent(self) -> str:
        return self.node.target_agent

    @property
    def authorized(self) -> bool:
        """What the owner decided, with no reference to whether it answered."""
        return self.state == "active"

    @property
    def schedulable(self) -> bool:
        """Authorized *and* not currently observed to be down.

        The two halves are deliberately separate: an expired observation leaves
        this True again with no owner action, and a drained node stays False no
        matter how healthy it looks.
        """
        return self.authorized and self.health not in NEGATIVE_HEALTH

    def route(self):
        return self.node.route(self.active_route)

    def describe(self) -> dict[str, Any]:
        return {
            **self.node.describe(),
            "state": self.state,
            "authority_epoch": self.authority_epoch,
            "instance_id": self.instance_id,
            "active_route": self.active_route,
            "route_generation": self.route_generation,
            "route": self.route().describe(),
            "health": self.health,
            "authorized": self.authorized,
            "schedulable": self.schedulable,
            "lifecycle": self.lifecycle.describe() if self.lifecycle else None,
        }


def assert_identity_stable(node: Node, lifecycle: NodeLifecycle) -> None:
    """A generation may not repurpose an identity the log already bound.

    The failure this prevents is subtle and total: keep `node_id` and
    `instance_id`, change the lane or the profile, and every capability, task
    binding and fence that named that identity now names a different machine
    class while still verifying.  Identity has to mean the same thing across
    generations or it is only a label.
    """
    if lifecycle.profile is not None and node.profile != lifecycle.profile:
        raise AiLinkError(
            f"node {node.node_id} was adopted as profile {lifecycle.profile!r} and "
            f"this generation declares {node.profile!r}; a node id names one "
            "compatibility class for its whole life — enroll a new identity instead"
        )
    if lifecycle.lane is not None and node.lane != lifecycle.lane:
        raise AiLinkError(
            f"node {node.node_id} was adopted into lane {lifecycle.lane!r} and this "
            f"generation moves it to {node.lane!r}; work already bound to it names "
            "the old queue"
        )


def effective_nodes(
    inventory: Inventory,
    lifecycles: dict[str, NodeLifecycle] | None = None,
    *,
    now: dt.datetime | None = None,
) -> dict[str, EffectiveNode]:
    """Overlay the log on the inventory.

    Precedence is not "the newest wins": it is "the more restrictive wins".  An
    inventory that says `active` cannot re-enable a node the log revoked, and a
    log that says `active` cannot schedule a node the inventory disabled.  A
    node the log knows and the inventory does not is absent from the result, so
    it can never be scheduled.

    Health is applied on top and is *not* part of that ordering: it is an
    observation with an expiry, so it can stop a claim without ever touching the
    authorization word the owner wrote.
    """
    overlay = lifecycles or {}
    moment = now or dt.datetime.now(dt.timezone.utc)
    result: dict[str, EffectiveNode] = {}
    for node_id, node in sorted(inventory.nodes.items()):
        lifecycle = overlay.get(node_id)
        if lifecycle is None:
            result[node_id] = EffectiveNode(
                node=node,
                state=node.state,
                authority_epoch=node.authority_epoch,
                instance_id=node.instance_id,
                active_route=node.default_route,
                lifecycle=None,
                health="unknown",
            )
            continue
        if lifecycle.removed:
            continue
        assert_identity_stable(node, lifecycle)
        state = _most_restrictive(node.state, lifecycle.state)
        route = lifecycle.active_route or node.default_route
        if route not in node.routes:
            raise AiLinkError(
                f"node {node_id} was relocated onto {route!r}, which the current "
                "inventory generation does not pin; refusing an unpinned route"
            )
        result[node_id] = EffectiveNode(
            node=node,
            state=state,
            authority_epoch=max(node.authority_epoch, lifecycle.authority_epoch),
            instance_id=lifecycle.instance_id or node.instance_id,
            active_route=route,
            lifecycle=lifecycle,
            health=lifecycle.health.effective(moment),
            route_generation=lifecycle.route_generation,
        )
    return result


#: Ordered from least to most restrictive.  `_most_restrictive` picks the later
#: of two words, so a revoked node stays revoked no matter what a re-uploaded
#: inventory generation claims.  `offline` is deliberately absent: it is an
#: observation, and observations do not belong in an authorization ordering.
_RESTRICTION_ORDER = ("active", "draining", "disabled", "pending", "revoked")


def _most_restrictive(left: str, right: str) -> str:
    if left not in _RESTRICTION_ORDER or right not in _RESTRICTION_ORDER:
        raise AiLinkError(f"unknown node state in overlay: {left!r}/{right!r}")
    return max((left, right), key=_RESTRICTION_ORDER.index)


def pending_enrollments(
    inventory: Inventory, lifecycles: dict[str, NodeLifecycle]
) -> list[NodeLifecycle]:
    """Enrolled identities that no inventory generation admits yet.

    These are visible on purpose: an owner who enrolled a machine and then
    forgot to stage the inventory should see the half-finished ceremony rather
    than a node that silently never runs.
    """
    return [
        lifecycle
        for node_id, lifecycle in sorted(lifecycles.items())
        if node_id not in inventory.nodes and not lifecycle.removed
    ]


def assert_states_known() -> None:
    """`NODE_STATES` and the overlay order must describe the same world."""
    if set(NODE_STATES) != set(_RESTRICTION_ORDER):
        raise AiLinkError(
            "the inventory states and the lifecycle overlay disagree about which "
            "states exist"
        )


def iter_lanes(nodes: Iterable[EffectiveNode]) -> dict[str, list[EffectiveNode]]:
    lanes: dict[str, list[EffectiveNode]] = {}
    for node in nodes:
        lanes.setdefault(node.lane, []).append(node)
    return lanes


# ---------------------------------------------------------------------------
# owner operations
# ---------------------------------------------------------------------------


class NodeAdmin:
    """The owner-facing operations, with the inventory as the outer boundary.

    Every method refuses before it writes.  A node the inventory does not
    declare cannot be drained, relocated or revoked here — the answer to "this
    machine is not in my park" is to stage an inventory generation, not to grow
    the log a record that nothing will ever honour.

    Enroll/approve/revoke are deliberately only the *record* half of the key
    ceremony.  Creating the transport key, installing the forced command and
    pinning the host identity stay manual, root-owned steps performed by the
    owner (see `docs/runbooks/`), because a queue that could install its own
    trust anchor would defeat the boundary it is installing.

    This class is the *implementation* of a node mutation, and on the control
    host it is reached through the owner RPC (`fleet_marshal.owner_protocol`), never by
    a workstation-side CLI writing a local log.  A lifecycle record written where the
    scheduler cannot read it is a decision that never happens.
    """

    def __init__(
        self,
        inventory: Inventory,
        log: NodeLog,
        *,
        actor: str = "owner",
        mutation_id: str | None = None,
        mutation_sha256: str | None = None,
    ) -> None:
        self.inventory = inventory
        self.log = log
        self.actor = actor
        self.mutation_id = mutation_id
        self.mutation_sha256 = mutation_sha256

    def _append(
        self,
        event: str,
        node_id: str,
        payload: dict[str, Any],
        *,
        actor: str,
        authority_epoch: int,
        recorded_at: str | None = None,
        mutation_phase: str = "commit",
    ) -> dict[str, Any]:
        """Append with the durable owner-RPC identity when one exists."""
        return self.log.append(
            event,
            node_id,
            payload,
            actor=actor,
            authority_epoch=authority_epoch,
            recorded_at=recorded_at,
            mutation_id=self.mutation_id,
            mutation_sha256=self.mutation_sha256,
            mutation_phase=(mutation_phase if self.mutation_id is not None else None),
        )

    # -- reads ---------------------------------------------------------

    def lifecycles(self) -> dict[str, NodeLifecycle]:
        return self.log.lifecycles()

    def effective(self) -> dict[str, EffectiveNode]:
        return effective_nodes(self.inventory, self.lifecycles())

    def status(self, node_id: str) -> dict[str, Any]:
        nodes = self.effective()
        if node_id in nodes:
            return nodes[node_id].describe()
        lifecycle = self.lifecycles().get(node_id)
        if lifecycle is None:
            raise UsageError(f"unknown node: {node_id}")
        return {
            **lifecycle.describe(),
            "schedulable": False,
            "detail": (
                "this identity exists only in the lifecycle log; no inventory "
                "generation admits it, so it can never be scheduled"
            ),
        }

    def listing(self) -> dict[str, Any]:
        lifecycles = self.lifecycles()
        return {
            "inventory_generation": self.inventory.generation_id,
            "lifecycle_head": self.log.head(),
            "nodes": [
                node.describe()
                for _, node in sorted(effective_nodes(self.inventory, lifecycles).items())
            ],
            "pending_enrollments": [
                lifecycle.describe()
                for lifecycle in pending_enrollments(self.inventory, lifecycles)
            ],
        }

    # -- writes --------------------------------------------------------

    def _declared(self, node_id: str) -> Node:
        """For operations that need the inventory entry itself, such as routes."""
        node = self.inventory.nodes.get(node_id)
        if node is None:
            raise UsageError(
                f"node {node_id} is not declared by inventory generation "
                f"{self.inventory.generation_id}; stage an inventory generation first"
            )
        return node

    def _known(self, node_id: str) -> None:
        """For operations that only move a node's state.

        Declared nodes qualify, and so does an identity that exists only as an
        enrollment: a candidate the owner decides against must be retirable
        without first being added to the park it was rejected from. Anything
        else is a typo, and a typo that grew a lifecycle record would be a
        record nothing will ever honour.
        """
        if node_id in self.inventory.nodes or node_id in self.lifecycles():
            return
        raise UsageError(
            f"node {node_id} is neither declared by inventory generation "
            f"{self.inventory.generation_id} nor enrolled; stage an inventory "
            "generation or enroll it first"
        )

    def _adopt(self, node_id: str) -> NodeLifecycle | None:
        """Give an inventory-declared node its first lifecycle record."""
        lifecycles = self.lifecycles()
        current = lifecycles.get(node_id)
        if current is not None:
            return current
        node = self._declared(node_id)
        self._append(
            "node_adopted",
            node_id,
            {
                "profile": node.profile,
                "lane": node.lane,
                "instance_id": node.instance_id,
                "inventory_generation": self.inventory.generation_id,
                "reason": "first lifecycle operation on an inventory-declared node",
            },
            actor=self.actor,
            authority_epoch=node.authority_epoch,
            mutation_phase="prepare",
        )
        return self.lifecycles().get(node_id)

    def _adopt_if_declared(self, node_id: str) -> None:
        """Declared nodes need adoption; an enrollment already has a record."""
        if node_id in self.inventory.nodes:
            self._adopt(node_id)

    def _epoch(self, node_id: str, *, bump: bool = False) -> int:
        lifecycle = self.lifecycles().get(node_id)
        declared = self.inventory.nodes.get(node_id)
        current = max(
            lifecycle.authority_epoch if lifecycle else 1,
            declared.authority_epoch if declared else 1,
        )
        return current + 1 if bump else current

    def drain(self, node_id: str, *, reason: str = "") -> dict[str, Any]:
        """Stop new claims; let an already admitted task finish.

        The two halves are separate on purpose.  This record is what the claim
        authority consults *inside* the transaction that would create the claim,
        so the race has exactly two outcomes: the claim commits first and that
        one task runs to completion, or the drain commits first and no further
        claim is ever made.
        """
        self._known(node_id)
        self._adopt_if_declared(node_id)
        return self._append(
            "node_drained",
            node_id,
            {"reason": reason or "owner drain"},
            actor=self.actor,
            authority_epoch=self._epoch(node_id),
        )

    def enable(self, node_id: str, *, reason: str = "") -> dict[str, Any]:
        self._known(node_id)
        self._adopt_if_declared(node_id)
        return self._append(
            "node_enabled",
            node_id,
            {"reason": reason or "owner re-enable"},
            actor=self.actor,
            authority_epoch=self._epoch(node_id),
        )

    def disable(self, node_id: str, *, reason: str = "") -> dict[str, Any]:
        self._known(node_id)
        self._adopt_if_declared(node_id)
        return self._append(
            "node_disabled",
            node_id,
            {"reason": reason or "owner disable"},
            actor=self.actor,
            authority_epoch=self._epoch(node_id),
        )

    def observe_health(
        self,
        node_id: str,
        status: str,
        *,
        reason: str = "",
        ttl_seconds: int = HEALTH_TTL_SECONDS,
        observed_at: str | None = None,
    ) -> dict[str, Any]:
        """Record what was observed, with an expiry.  Never an authorization.

        This is the record a scheduler writes when a probe fails.  It stops new
        claims while it is fresh, it ages out on its own, and a later `online`
        observation clears it — none of which requires the owner to `enable`
        anything, because the owner never disabled anything.
        """
        if status not in HEALTH_STATES:
            raise UsageError(
                f"health status must be one of {', '.join(HEALTH_STATES)}"
            )
        if not 60 <= int(ttl_seconds) <= 24 * 3600:
            raise UsageError("a health observation is valid between a minute and a day")
        self._known(node_id)
        self._adopt_if_declared(node_id)
        moment = parse_iso(observed_at, "observed_at") if observed_at else None
        moment = moment or dt.datetime.now(dt.timezone.utc)
        expires = moment + dt.timedelta(seconds=int(ttl_seconds))
        return self._append(
            "node_health_observed",
            node_id,
            {
                "status": status,
                "observed_at": _iso(moment),
                "expires_at": _iso(expires),
                "reason": reason or f"observed {status}",
            },
            actor=self.actor,
            authority_epoch=self._epoch(node_id),
        )

    def mark_offline(self, node_id: str, *, reason: str = "") -> dict[str, Any]:
        """Backwards-compatible spelling of an `offline` observation."""
        return self.observe_health(node_id, "offline", reason=reason or "unreachable")

    def relocate(self, node_id: str, route: str, *, reason: str = "") -> dict[str, Any]:
        """Select another *already pinned* transport record.

        Identity, history and epoch are untouched.  A route the inventory does
        not pin is refused here rather than at connect time, so an operator finds
        out before a task is waiting on it.
        """
        node = self._declared(node_id)
        if route not in node.routes:
            raise UsageError(
                f"node {node_id} has no pinned route {route!r} "
                f"(pinned: {', '.join(sorted(node.routes))}); relocation chooses "
                "between approved transport records and never invents one"
            )
        lifecycle = self._adopt(node_id)
        previous = (lifecycle.active_route if lifecycle else None) or node.default_route
        if previous == route:
            raise UsageError(f"node {node_id} already answers on route {route!r}")
        return self._append(
            "node_relocated",
            node_id,
            {
                "route": route,
                "previous_route": previous,
                "reason": reason or "owner relocate",
            },
            actor=self.actor,
            authority_epoch=self._epoch(node_id),
        )

    def replace_instance(
        self, node_id: str, instance_id: str, *, reason: str = ""
    ) -> dict[str, Any]:
        """Same identity, new machine.  Everything bound to the old one is fenced."""
        self._known(node_id)
        self._adopt_if_declared(node_id)
        return self._append(
            "node_replaced",
            node_id,
            {
                "instance_id": assert_instance_id(instance_id),
                "reason": reason or "hardware replacement",
            },
            actor=self.actor,
            authority_epoch=self._epoch(node_id, bump=True),
        )

    def enroll(
        self,
        node_id: str,
        *,
        profile: str,
        fingerprints: Sequence[str],
        instance_id: str | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        """Record a candidate.  It is not schedulable and holds no authority.

        Staged deliberately: this writes the fingerprints the owner will compare
        out of band.  No key is transported, nothing is installed, and the node
        stays `pending` until both an explicit approval *and* an inventory
        generation that declares it exist.
        """
        from .inventory import new_instance_id

        assert_opaque_node_id(node_id)
        return self._append(
            "node_enrolled",
            node_id,
            {
                "profile": profile,
                "fingerprints": list(fingerprints),
                "instance_id": instance_id or new_instance_id(),
                "reason": reason or "owner enrollment",
            },
            actor=self.actor,
            authority_epoch=1,
        )

    def approve(self, node_id: str, fingerprint: str, *, reason: str = "") -> dict[str, Any]:
        """Owner-authorized entry into service, bound to one exact fingerprint."""
        return self._append(
            "node_approved",
            node_id,
            {"fingerprint": fingerprint, "reason": reason or "owner approval"},
            actor=self.actor,
            authority_epoch=self._epoch(node_id),
        )

    def revoke(self, node_id: str, *, reason: str = "") -> dict[str, Any]:
        """Retire an identity.  Only after it has stopped taking work.

        Refusing to revoke an active node is the point: a revocation that raced
        a running write would leave a half-finished commit on a machine whose
        keys were just removed.  Drain first, then revoke.
        """
        self._known(node_id)
        self._adopt_if_declared(node_id)
        return self._append(
            "node_revoked",
            node_id,
            {"reason": reason or "owner revocation"},
            actor=self.actor,
            authority_epoch=self._epoch(node_id, bump=True),
        )

    def remove(self, node_id: str, *, reason: str = "") -> dict[str, Any]:
        """Drop the inventory entry.  Task history is never touched."""
        return self._append(
            "node_removed",
            node_id,
            {"reason": reason or "owner removal"},
            actor=self.actor,
            authority_epoch=self._epoch(node_id),
        )


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )
