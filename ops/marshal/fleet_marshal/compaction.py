"""Verified ledger segment format and the seven-day retention transform.

The physical sequence advances across cuts. Retained events keep their original
signed identity inside the new chain, including logical seqs cited by receipts.
"""
from __future__ import annotations

import base64
import binascii
import copy
import datetime as dt
from collections import Counter, defaultdict
import json
import itertools
import pickle
import tempfile
import zlib

from .errors import AiLinkError
from .util import (
    CONTROL_PROJECTION_VERSION, ZERO_HASH, TASK_ID_RE, TOKEN_RE, SCHEMA_VERSION, canonical_json, check_hex64,
    check_keys, hash_object, new_event_id, new_task_id, parse_iso, sha256,
)

CHECKPOINT = "ledger_checkpoint"
SUMMARY = "ledger_task_summary"
RETAINED = "ledger_retained"
LINK = "ledger_link_reopened"
PART = "ledger_segment_part"
RETENTION_ROLE = "retention"
SEGMENT_EVENTS = {CHECKPOINT, SUMMARY, RETAINED, LINK, PART}
PART_BYTES = 512 * 1024
INLINE_BYTES = 1536 * 1024
RETENTION = dt.timedelta(days=7)


def _integer(value, minimum=0):
    if type(value) is not int or value < minimum:
        raise AiLinkError("invalid integer in ledger checkpoint")


def validate_checkpoint(p):
    check_keys(p, CHECKPOINT, {"old_seq", "old_head", "tasks", "body_count", "body_sha256", "retained_sha256"},
               {"format_version"})
    if "format_version" in p:
        _integer(p["format_version"], 1)
        if p["format_version"] > CONTROL_PROJECTION_VERSION:
            raise AiLinkError("unsupported ledger checkpoint format version")
    for key in ("old_seq", "tasks", "body_count"):
        _integer(p[key], 1)
    for key in ("old_head", "body_sha256", "retained_sha256"):
        check_hex64(p[key], key)
    if p["body_count"] < p["tasks"]:
        raise AiLinkError("checkpoint is missing task summaries")


# JSON-native attributes plus the identity and result manifests used directly
# by checkpoint validators. Other field types use the explicit codecs below.
_SUMMARY_FIELDS = (
    "task_id", "status", "packet", "packet_sha256", "created_at", "updated_at",
    "last_progress_at", "last_seq", "event_count", "attempt", "active_lane",
    "enqueued_at", "priority", "claims", "approval", "run_authorization",
    "result", "failure", "cancellation", "children", "route_binding",
    "session", "terminal_cleanup", "terminal_transfer", "results", "result_seq", "accepted_results",
    "deferrals", "lease", "lease_recovery", "route_history", "preflight", "target_preflight",
    "target_preflight_failures", "target_preflight_retry_at", "target_preflight_defer_detail",
    "delegated_authorization_pending", "memory", "handoff", "prompt_delivered", "prompt_accepted",
    "prompt_acceptance", "prompt_delivery_failures", "provider_start_failures", "provider_start_detail",
    "provider_start_errors", "provider_start_first_error_at", "provider_start_last_error_at",
    "target_preflight_errors", "provider_start_deadline_at", "finalization", "live",
    "worker_requests", "evidence_receipts", "transfer_parked_seq", "scope_blocks",
)


# Canonical JSON sorts object keys. Encode these maps as pairs to retain
# integer keys and the order seen by status, family_messages and worker receipts.
_PAIR_MAPS = ("handoff_restores", "input_cutoffs", "inputs", "receipts")
_ENCODED_FIELDS = set(_PAIR_MAPS) | {
    "result_order", "questions", "attempt_lease_fences", "idempotency_keys", "unfinished_transfers",
}


def summary(state):
    from .compact_task import encode
    return encode(state)


def validate_summary(p):
    from .events import EVENT_SPECS, TERMINAL_STATES, validate_packet, validate_route_binding
    if isinstance(p, dict) and set(p) == {"parts"}:
        _validate_parts(p["parts"])
        return
    if isinstance(p, dict) and p.get("version") == 2:
        from .compact_task import validate
        validate(p)
        return
    check_keys(p, SUMMARY, set(_SUMMARY_FIELDS) | _ENCODED_FIELDS)
    validate_packet(p["packet"])
    if (p["packet"]["task_id"] != p["task_id"] or p["status"] not in TERMINAL_STATES
            or hash_object(p["packet"]) != p["packet_sha256"]):
        raise AiLinkError("invalid terminal checkpoint identity")
    for key in ("created_at", "updated_at"):
        parse_iso(p[key], key)
    for key in ("enqueued_at", "last_progress_at"):
        if p[key] is not None:
            parse_iso(p[key], key)
    for key in ("last_seq", "event_count", "attempt", "priority", "claims"):
        _integer(p[key])
    keys = p["idempotency_keys"]
    if not isinstance(keys, list) or any(not isinstance(k, str) for k in keys):
        raise AiLinkError("invalid checkpoint idempotency keys")
    if keys != sorted(set(keys)) or len(keys) != p["event_count"]:
        raise AiLinkError("checkpoint idempotency keys differ from event count")
    if not isinstance(p["unfinished_transfers"], list):
        raise AiLinkError("invalid unfinished transfers")
    for number in p["unfinished_transfers"]:
        _integer(number)
    for key in ("result", "failure", "cancellation", "approval", "run_authorization",
                "route_binding", "session", "terminal_cleanup", "terminal_transfer"):
        if p[key] is not None and not isinstance(p[key], dict):
            raise AiLinkError("invalid checkpoint " + key)
    for key in ("children", "results", "result_seq", "accepted_results"):
        if not isinstance(p[key], dict):
            raise AiLinkError("invalid checkpoint " + key)
    if p["result_seq"].keys() != p["results"].keys():
        raise AiLinkError("checkpoint result sequence map differs from result manifests")
    for result_id, manifest in p["results"].items():
        EVENT_SPECS["run_result_recorded"].validate(manifest)
        _integer(p["result_seq"][result_id], 1)
        if manifest["result_id"] != result_id:
            raise AiLinkError("misbound checkpoint result")
    for result_id, acceptance in p["accepted_results"].items():
        check_keys(acceptance, "checkpoint acceptance", {"result_id", "accepted_by", "accepted_seq", "accepted_at"})
        EVENT_SPECS["result_accepted"].validate({k: acceptance[k] for k in ("result_id", "accepted_by")})
        if acceptance["result_id"] != result_id or result_id not in p["results"]:
            raise AiLinkError("checkpoint acceptance has no matching result")
        _integer(acceptance["accepted_seq"], 1)
        parse_iso(acceptance["accepted_at"])
    auth = p["run_authorization"]
    if auth is not None:
        if "authority_root_task_id" in auth:
            event = "task_inherited_authorized"
        elif "policy" in auth:
            event = "task_delegated_authorized"
        else:
            event = "task_run_authorized"
        EVENT_SPECS[event].validate(auth)
        if auth["packet_sha256"] != p["packet_sha256"]:
            raise AiLinkError("misbound checkpoint authorization")
    if p["active_lane"] is not None and not isinstance(p["active_lane"], str):
        raise AiLinkError("invalid checkpoint lane")
    if p["route_binding"] is not None:
        validate_route_binding(p["route_binding"])
    if p["terminal_transfer"] is not None:
        EVENT_SPECS["remote_terminal_transfer_pending"].validate(p["terminal_transfer"])
    for field, event, time_key in (
        ("failure", "task_failed", "failed_at"),
        ("result", "task_completed", "completed_at"),
        ("session", "session_started", "started_at"),
    ):
        if p[field] is not None:
            parse_iso(p[field].get(time_key), time_key)
            EVENT_SPECS[event].validate({k: v for k, v in p[field].items() if k != time_key})
    source, key = {"failed": ("failure", "failed_at"), "completed": ("result", "completed_at"),
                   "cancelled": ("cancellation", "cancelled_at")}[p["status"]]
    parse_iso((p[source] or {}).get(key), "checkpoint terminal time")


def _restore(p):
    if p.get("version") == 2:
        from .compact_task import restore
        return restore(p)
    from .state import Question, TaskState
    data = {k: p[k] for k in _SUMMARY_FIELDS}
    try:
        for key in _PAIR_MAPS:
            data[key] = dict(p[key])
            if len(data[key]) != len(p[key]):
                raise AiLinkError("duplicate key in checkpoint " + key)
        data["questions"] = {q["question_id"]: Question(**q) for q in p["questions"]}
        if len(data["questions"]) != len(p["questions"]):
            raise AiLinkError("duplicate checkpoint question")
        order = p["result_order"]
        if set(order) != p["results"].keys() or len(order) != len(p["results"]):
            raise AiLinkError("invalid result order in checkpoint")
        data["results"] = {k: p["results"][k] for k in order}
        data["attempt_lease_fences"] = {tuple(fence) for fence in p["attempt_lease_fences"]}
    except (TypeError, ValueError, KeyError) as error:
        raise AiLinkError("malformed checkpoint task state") from error
    return TaskState(**copy.deepcopy(data), compacted=True,
                     idempotency_keys=set(p["idempotency_keys"]),
                     unfinished_transfers=set(p["unfinished_transfers"]))


def retained_payload(wrapper):
    """Read the original payload of any retained event without its envelope."""
    from .ledger import MAX_RECORD_BYTES
    if "record" in wrapper:
        return wrapper["record"]["payload"]
    if "payload" in wrapper:
        return wrapper["payload"]
    packed = wrapper.get("zlib")
    if not isinstance(packed, str) or len(packed) > 4 * ((MAX_RECORD_BYTES + 2) // 3):
        raise AiLinkError("invalid compressed retained event size")
    try:
        decoder = zlib.decompressobj()
        raw = decoder.decompress(base64.b64decode(packed, validate=True), MAX_RECORD_BYTES + 1)
        if len(raw) > MAX_RECORD_BYTES or not decoder.eof or decoder.unused_data:
            raise AiLinkError("invalid compressed retained event length")
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError, zlib.error) as error:
        raise AiLinkError("invalid compressed retained event") from error


def _retained_body(record, peers):
    from .ledger import MAX_RECORD_BYTES
    body = {"event": record["event"], "seq": record["seq"], "previous": record["previous_record_sha256"]}
    if peers:
        body["peers"] = peers
    raw = canonical_json(record["payload"])
    # Ordinary rows stay directly inspectable. Compress only if the entire
    # replacement payload, including its replay proof, fits the original.
    if 256 <= len(raw) <= MAX_RECORD_BYTES:
        compressed = base64.b64encode(zlib.compress(raw, 1)).decode("ascii")
        packed = {**body, "zlib": compressed}
        if len(canonical_json(packed)) <= len(raw):
            return packed
    return {**body, "payload": record["payload"]}


def original_record(r):
    if r["event"] == RETAINED:
        p = r["payload"]
        if "record" in p:  # first-generation segment
            return p["record"]
        original = {**r, "event": p["event"], "seq": p["seq"],
                    "previous_record_sha256": p["previous"], "payload": retained_payload(p)}
        original["record_sha256"] = hash_object(_unsigned(original))
        return original
    return None if r["event"] in SEGMENT_EVENTS else r


def _unsigned(r):
    return {k: v for k, v in r.items() if k not in {"record_sha256", "peer_uid", "peer_role"}}


# Only fields read by cross-task checks can differ from the sealed final summary.
_PEER_FIELDS = ("status", "attempt", "active_lane", "approval", "run_authorization", "result")


def validate_retained(p):
    from .ledger import validate_record_shape
    from .events import STATES
    if "record" in p:
        check_keys(p, RETAINED, {"record", "peers"}, {"parts"})
        r = p["record"]
        if not isinstance(r, dict) or r.get("event") in SEGMENT_EVENTS:
            raise AiLinkError("invalid nested ledger record")
        unsigned = _unsigned(r)
        validate_record_shape(unsigned, historical=True)
        if hash_object(unsigned) != r.get("record_sha256"):
            raise AiLinkError("invalid retained record hash")
    else:
        from .events import EVENT_SPECS
        data_key = "zlib" if "zlib" in p else "payload"
        check_keys(p, RETAINED, {"event", "seq", "previous", data_key}, {"peers", "parts"})
        _integer(p["seq"], 1)
        check_hex64(p["previous"], "retained previous hash")
        name = p["event"]
        if not isinstance(name, str) or name not in EVENT_SPECS or name in SEGMENT_EVENTS:
            raise AiLinkError("invalid retained event")
        EVENT_SPECS[name].validate(retained_payload(p))
    if "parts" in p:
        _validate_parts(p["parts"])
        if p.get("peers"):
            raise AiLinkError("chunked peer context also has inline peers")
    if not isinstance(p.get("peers", {}), dict):
        raise AiLinkError("invalid retained cross-task context")
    for task, value in p.get("peers", {}).items():
        required = set(_PEER_FIELDS) if "record" in p else {"status", "attempt"}
        check_keys(value, "historical task", required,
                   {*_PEER_FIELDS, "packet", "compacted_result_link", "grant_sha256"})
        if not TASK_ID_RE.fullmatch(task) or value["status"] not in STATES:
            raise AiLinkError("malformed historical task context")
        _integer(value["attempt"])


def validate_link(p):
    check_keys(p, LINK, {"child", "attempt"})
    if not isinstance(p["child"], str) or not TASK_ID_RE.fullmatch(p["child"]):
        raise AiLinkError("invalid checkpoint child link")
    _integer(p["attempt"], 1)


def _cross_event(record):
    return (record["event"] in {"task_child_linked", "task_child_completed", "task_scope_blocked",
                                "result_accepted", "task_retry_requested"}
            or (record["event"] == "task_prepared"
                and record["payload"]["packet"]["parent_task_id"] is not None))


def _historical_view(states, wrapper, original):
    if wrapper["event"] != RETAINED or not _cross_event(original):
        return states
    view = {k: v for k, v in states.items() if not v.compacted}
    for task, fields in wrapper["payload"].get("peers", {}).items():
        if task not in states or not states[task].compacted:
            raise AiLinkError("historical context does not name a compacted task")
        peer = copy.copy(states[task])
        for key, value in fields.items():
            if key != "grant_sha256":
                setattr(peer, key, value)
        if "grant_sha256" in fields:
            if original["event"] != "task_prepared":
                raise AiLinkError("inherited peer grant requires a delegated prepare")
            grant = original["payload"]["packet"].get("delegation_authority")
            if not grant or hash_object(grant) != fields["grant_sha256"]:
                raise AiLinkError("invalid inherited peer grant")
            peer.packet = {**peer.packet, "delegation_authority": grant}
        peer.children = copy.deepcopy(peer.children)
        view[task] = peer
    # A terminal event after a previous cut replays on its own actual summary.
    task = wrapper["task_id"]
    if task in states and states[task].compacted:
        view[task] = states[task]
    return view


def _reopen(parent, child, attempt):
    link = parent.children.get(child)
    if link is None:
        raise AiLinkError("checkpoint retry refers to missing child link")
    parent.children[child] = {**link, "status": "prepared", "result_id": None,
                              "result_sha256": None, "completed_at": None, "attempt": attempt}


def apply_segment_event(states, record):
    from .state import apply_event
    event, p, task = record["event"], record["payload"], record["task_id"]
    if event == CHECKPOINT:
        if states or record["seq"] != p["old_seq"] + 1 or record["previous_record_sha256"] != ZERO_HASH:
            raise AiLinkError("invalid checkpoint position")
        return None
    if event == SUMMARY:
        if task != p["task_id"] or task in states:
            raise AiLinkError("duplicate or misbound task summary")
        states[task] = _restore(p)
    elif event == LINK:
        child = states.get(p["child"])
        if (task not in states or child is None
                or not (child.compacted or states[task].compacted)
                or child.packet.get("parent_task_id") != task):
            raise AiLinkError("checkpoint retry names inconsistent parent and child tasks")
        _reopen(states[task], p["child"], p["attempt"])
    else:
        original = original_record(record)
        if task in states and states[task].compacted and original["seq"] <= states[task].last_seq:
            raise AiLinkError("retained event overlaps a compacted task summary")
        if any(record[k] != original[k] for k in ("task_id", "event_id", "idempotency_key")):
            raise AiLinkError("retained event identity changed")
        view = _historical_view(states, record, original)
        states[task] = apply_event(view, original)
    return states[task]


def _validate_parts(spec):
    from .ledger import MAX_LEDGER_BYTES
    check_keys(spec, "split checkpoint payload", {"count", "bytes", "sha256"})
    for key in ("count", "bytes"):
        _integer(spec[key], 1)
    if spec["count"] != (spec["bytes"] + PART_BYTES - 1) // PART_BYTES or spec["bytes"] > MAX_LEDGER_BYTES:
        raise AiLinkError("invalid split checkpoint payload length")
    check_hex64(spec["sha256"], "split checkpoint hash")


def validate_part(p):
    check_keys(p, PART, {"index", "data"})
    _integer(p["index"])
    if not isinstance(p["data"], str) or len(p["data"]) > 4 * ((PART_BYTES + 2) // 3):
        raise AiLinkError("invalid checkpoint part length")


def _join_parts(record, buffer, count):
    spec = record["payload"]["parts"]
    if (len(buffer) != spec["bytes"] or count != spec["count"]
            or sha256(buffer) != spec["sha256"]):
        raise AiLinkError("inconsistent split checkpoint payload")
    try:
        value = json.loads(buffer)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AiLinkError("invalid JSON in checkpoint parts") from error
    if record["event"] == SUMMARY:
        # Only a fully materialized terminal state can seed the projection.
        if not isinstance(value, dict) or "parts" in value:
            raise AiLinkError("invalid chunked task summary")
        validate_summary(value)
    else:
        value = {**{k: v for k, v in record["payload"].items() if k != "parts"}, "peers": value}
        validate_retained(value)
    return {**record, "payload": value}


def verified_segment(records):
    """Verify segment structure and materialize split payloads for replay."""
    from .ledger import MAX_LEDGER_BYTES
    headers = None
    digests = []
    retained_hashes = []
    summaries = last_original = count = 0
    buffer = bytearray()
    task = None
    for index, r in enumerate(records):
        event = r["event"]
        if index == 0 and event == CHECKPOINT:
            headers = r["payload"]
            validate_checkpoint(headers)
        elif headers is not None and len(digests) < headers["body_count"]:
            digests.append(hash_object([event, r["task_id"], r["payload"]]))
            if event == PART:
                part = r["payload"]
                validate_part(part)
                if part["index"] != count or (count and task != r["task_id"]):
                    raise AiLinkError("interleaved or unordered checkpoint parts")
                task = r["task_id"]
                try:
                    data = base64.b64decode(part["data"], validate=True)
                except (ValueError, binascii.Error) as error:
                    raise AiLinkError("invalid checkpoint part encoding") from error
                if not 0 < len(data) <= PART_BYTES or len(buffer) + len(data) > MAX_LEDGER_BYTES:
                    raise AiLinkError("checkpoint parts exceed the supported size")
                buffer.extend(data)
                count += 1
                continue
            if event not in {SUMMARY, RETAINED, LINK} or (event == SUMMARY) != (summaries < headers["tasks"]):
                raise AiLinkError("invalid checkpoint body order")
            if count or "parts" in r["payload"]:
                if task != r["task_id"] or "parts" not in r["payload"] or event not in {SUMMARY, RETAINED}:
                    raise AiLinkError("orphaned or missing checkpoint parts")
                r = _join_parts(r, buffer, count)
                buffer.clear()
                task, count = None, 0
            if event == SUMMARY:
                if not 0 < r["payload"]["last_seq"] <= headers["old_seq"]:
                    raise AiLinkError("checkpoint summary sequence is outside the previous segment")
                summaries += 1
            if event == RETAINED:
                original = original_record(r)
                retained_hashes.append(original["record_sha256"])
                seq = original["seq"]
                if not last_original < seq <= headers["old_seq"]:
                    raise AiLinkError("invalid retained sequence order")
                last_original = seq
        elif event in SEGMENT_EVENTS:
            raise AiLinkError("unexpected checkpoint record")
        yield r
    if headers and (count or summaries != headers["tasks"] or len(digests) != headers["body_count"]
                    or hash_object(digests) != headers["body_sha256"]):
        raise AiLinkError("incomplete or inconsistent ledger checkpoint")
    if headers and hash_object([headers["old_head"], retained_hashes]) != headers["retained_sha256"]:
        raise AiLinkError("retained history differs from source checkpoint commitment")


def _split_body(body, marker):
    for row in body:
        event = row["event"]
        payload = row["payload"]
        if (event not in {SUMMARY, RETAINED} or (event == RETAINED and not payload.get("peers"))
                or len(canonical_json(payload)) <= INLINE_BYTES):
            yield row
            continue
        value = payload if event == SUMMARY else payload["peers"]
        raw = canonical_json(value)
        count = (len(raw) + PART_BYTES - 1) // PART_BYTES
        for index in range(count):
            piece = raw[index * PART_BYTES:(index + 1) * PART_BYTES]
            yield marker(PART, row["task_id"], {"index": index, "data": base64.b64encode(piece).decode("ascii")})
        spec = {"count": count, "bytes": len(raw), "sha256": sha256(raw)}
        result = {"parts": spec} if event == SUMMARY else {**payload, "parts": spec, "peers": {}}
        yield {**row, "payload": result}


def _peer_context(view, old, record):
    if not _cross_event(record):
        return {}
    p = record["payload"]
    ids = set(p.get("conflicting_task_ids", ()))
    ids.update([p.get("child_task_id"), p.get("accepted_by")])
    packet = p.get("packet") or (view[record["task_id"]].packet if record["task_id"] in view else {})
    ids.add(packet.get("parent_task_id"))
    # Authority replay counts descendants and walks parents in this family.
    if record["event"] == "task_prepared" and packet.get("delegation_authority"):
        root = packet["delegation_authority"]["root_task_id"]
        ids.update(k for k in old if k in view and (k == root or view[k].authority_root_task_id == root))
    if record["event"] == "result_accepted":
        parent = packet.get("parent_task_id")
        while parent in view:
            ids.add(parent)
            parent = view[parent].packet.get("parent_task_id")
    contexts = {}
    for key in ids & old:
        if key not in view:
            continue
        peer = view[key]
        event = record["event"]
        context = {"status": peer.status, "attempt": peer.attempt}
        packet_fields = ("parent_task_id",)
        authority = peer.packet.get("delegation_authority")
        if event in {"task_child_linked", "task_scope_blocked"}:
            packet_fields += ("mode", "repo", "scope")
        elif event == "task_child_completed":
            context["result"] = {"result_id": peer.result["result_id"]} if peer.result else None
            # Already validated against the source child, including old
            # completion links that hashed the projection-local timestamp.
            digest = peer.completion_link_sha256()
            if peer.result and hash_object(peer.result) == record["payload"]["result_sha256"]:
                digest = hash_object(peer.result)
            context["compacted_result_link"] = digest
        elif event == "task_prepared":
            packet_fields += ("delegation_depth",)
            if packet.get("delegation_authority"):
                packet_fields += ("delegated_implement_intent", "test_policy", "execution_profile",
                                  "source_agent", "source_host", "target_agent", "target_host", "mode",
                                  "lane", "base_sha", "scope", "repo", "max_attempts", "memory_policy",
                                  "fallback_lanes")
                context["active_lane"] = peer.active_lane
                context["approval"] = {} if peer.approval is not None else None
                auth = peer.run_authorization or {}
                context["run_authorization"] = {k: auth[k] for k in (
                    "policy", "authorized_by", "authority_root_task_id", "origin", "parent_task_id"
                ) if k in auth}
                context["result"] = {"result_sha": peer.result.get("result_sha")} if peer.result else None
        context["packet"] = {k: peer.packet[k] for k in packet_fields if k in peer.packet}
        if authority:
            if event == "task_prepared" and authority == packet.get("delegation_authority"):
                context["grant_sha256"] = hash_object(authority)
            else:
                context["packet"]["delegation_authority"] = {
                    k: authority[k] for k in ("root_task_id", "policy") if k in authority}
        contexts[key] = context
    return contexts


class _Spool:
    """Private append-only scratch stream; only objects written here are read."""
    def __init__(self, scratch):
        self.file = scratch.enter_context(tempfile.TemporaryFile())
        self.count = 0

    def append(self, item):
        pickle.dump(item, self.file, protocol=pickle.HIGHEST_PROTOCOL)
        self.count += 1

    def __iter__(self):
        self.file.seek(0)
        for _ in range(self.count):
            yield pickle.load(self.file)


def _family_holds(states, retained):
    """Keep all links to a retained task, including siblings through a common parent."""
    neighbors = defaultdict(list)
    for task, state in states.items():
        parent = state.packet.get("parent_task_id")
        if parent in states:
            neighbors[parent].append(task)
            neighbors[task].append(parent)
    pending = list(retained)
    protected = set(retained)
    while pending:
        for peer in neighbors.get(pending.pop(), ()):
            if peer not in protected:
                protected.add(peer)
                pending.append(peer)
    return protected


def _check_projection(actual, expected):
    from .task_inputs import task_messages
    if (actual != expected or actual.summary() != expected.summary()
            or task_messages(actual) != task_messages(expected)):
        raise AiLinkError("compaction changed the verified task projection")


def _tail_references(record):
    """Task identities carried by the event, including admission and actor bindings."""
    payload = record["payload"]
    packet = payload.get("packet") or {}
    receipt = payload["receipt"] if record["event"] == "evidence_receipt_recorded" else {}
    return {
        record["task_id"], packet.get("parent_task_id"), packet.get("delegation_submitter_task_id"),
        (packet.get("delegation_authority") or {}).get("root_task_id"),
        payload.get("child_task_id"), payload.get("parent_task_id"), payload.get("accepted_by"),
        payload.get("authority_root_task_id"), payload.get("submitted_by_task_id"),
        payload.get("cancelled_by_task_id"), receipt.get("root_task_id"),
        *payload.get("conflicting_task_ids", ()),
    }


def _wrap_retained(record, view, summarized):
    context = _peer_context(view, summarized, record)
    return {**record, "event": RETAINED, "payload": _retained_body(record, context)}


class TailReplay:
    """State prepared off-lock for a possible append-only extension of the cut."""

    def _extend_body(self, tail, extra):
        """Replay the source and the retained envelopes, preserving logical seqs."""
        from .ledger import validate_record_shape
        from .state import apply_event

        # build_segment proved the retained states identical. Fork only those
        # objects the source replay will mutate, including a retry's parent.
        source = self.projected.copy()
        changed = set()
        stats = self.stats
        for raw in tail:
            task, event, payload = raw["task_id"], raw["event"], raw["payload"]
            if event in SEGMENT_EVENTS or _tail_references(raw) & self.protected:
                raise AiLinkError("ledger head changed during compaction; retry")

            affected = [task]
            parent = None
            if event == "task_retry_requested" and task in source:
                parent = source[task].packet.get("parent_task_id")
                if parent in source:
                    affected.append(parent)
            for key in affected:
                if key not in changed and key in source:
                    source[key] = copy.deepcopy(source[key])
                changed.add(key)

            wrapper = _wrap_retained(raw, source, self.summarized)
            rows = [wrapper]
            if parent in self.summarized and task in source[parent].children:
                rows.append(self.marker(LINK, parent, {"child": task, "attempt": payload["attempt"]}))

            apply_event(source, raw)
            for row in rows:
                apply_event(self.projected, row)
            for row in _split_body(rows, self.marker):
                validate_record_shape(_unsigned({**row, "seq": raw["seq"],
                                                 "previous_record_sha256": ZERO_HASH}),
                                      historical=row["event"] == RETAINED)
                self.digests.append(hash_object([row["event"], row["task_id"], row["payload"]]))
                extra.append(row)
                size = len(canonical_json(row["payload"]))
                stats["payload_bytes_after"] += size
                if row["event"] in (PART, RETAINED):
                    stats["retained_payload_bytes_after"] += size
            self.retained_hashes.append(raw["record_sha256"])
            size = len(canonical_json(payload))
            stats["bytes_before"] += len(canonical_json(raw)) + 1
            stats["payload_bytes_before"] += size
            stats["retained_payload_bytes_original"] += size
            stats["retained_events"] += 1
            if not TOKEN_RE.fullmatch(raw["idempotency_key"]):
                stats["legacy_idempotency_keys"] += 1
            if task not in self.reasons:
                self.reasons[task] = "live"
                reasons = stats["retained_tasks_by_reason"]
                reasons["live"] = reasons.get("live", 0) + 1
            reason = self.reasons[task]
            counts = stats["retained_events_by_reason"]
            counts[reason] = counts.get(reason, 0) + 1
            head = raw

        for key in changed:
            _check_projection(self.projected[key], source[key])

        return head

    def reseal(self, tail, segment):
        """Reseal the staged prefix and a verified, nonempty suffix in format v5."""
        extra = self.row_store()
        head = self._extend_body(tail, extra)
        stats = self.stats
        prefix = iter(segment)
        header = next(prefix)
        old_payload = header["payload"]
        payload = {**old_payload, "old_seq": head["seq"], "old_head": head["record_sha256"],
                   "body_count": len(self.digests), "body_sha256": hash_object(self.digests),
                   "retained_sha256": hash_object([head["record_sha256"], self.retained_hashes])}
        delta = len(canonical_json(payload)) - len(canonical_json(old_payload))
        stats["payload_bytes_after"] += delta
        stats["bytes_after"] += delta
        header = {**header, "payload": payload}
        previous = ZERO_HASH
        seq = head["seq"]
        for row in itertools.chain([header], prefix):
            seq += 1
            stats["bytes_after"] += len(str(seq)) - len(str(row["seq"]))
            row = {**row, "seq": seq, "previous_record_sha256": previous}
            previous = row["record_sha256"] = hash_object(_unsigned(row))
            yield row
        for row in extra:
            seq += 1
            row = {**row, "seq": seq, "previous_record_sha256": previous}
            previous = row["record_sha256"] = hash_object(_unsigned(row))
            stats["bytes_after"] += len(canonical_json(row)) + 1
            yield row


def build_segment(records, states, now, *, control_uid=None, prepare_summary=None, scratch=None,
                  tail_replay=None):
    from .ledger import record_limit, validate_record_shape
    from .state import apply_event, project
    from .results import recovery_hold
    cutoff = now - RETENTION
    summarized = {k for k, s in states.items() if s.compacted}
    touched, recent, legacy = set(), set(), set()
    counts = Counter()
    logical_payload_bytes = Counter()
    physical_payload_bytes = Counter()
    part_bytes = 0
    before = payload_before = 0
    split_summaries = set()
    # Age is measured on original timestamps, never the checkpoint timestamp.
    # Repeated endpoint housekeeping is folded into the cleanup binding.
    for physical in records:
        before += len(canonical_json(physical)) + 1
        size = len(canonical_json(physical["payload"]))
        payload_before += size
        if physical["event"] == PART:
            part_bytes += size
            continue
        record = original_record(physical)
        if record is not None:
            task = record["task_id"]
            touched.add(task)
            counts[task] += 1
            physical_payload_bytes[task] += size + part_bytes
            logical_payload_bytes[task] += (len(canonical_json(record["payload"]))
                                            if physical["event"] == RETAINED else size)
            if (record["event"] == "terminal_cleanup_salvaged"
                    and parse_iso(record["recorded_at"]) >= now - dt.timedelta(days=30)):
                recent.add(task)
            if (record["event"] not in {"terminal_cleanup_requested", "terminal_cleanup_deferred",
                                        "terminal_cleanup_completed"}
                    and parse_iso(record["recorded_at"]) >= cutoff):
                recent.add(task)
        elif physical["event"] == SUMMARY and physical["payload"].get("version") != 2:
            if "parts" in physical["payload"]:
                split_summaries.add(physical["task_id"])
            else:
                legacy.add(physical["task_id"])
        part_bytes = 0
    if split_summaries:
        for row in verified_segment(records):
            if (row["event"] == SUMMARY and row["task_id"] in split_summaries
                    and row["payload"].get("version") != 2):
                legacy.add(row["task_id"])
    candidates = {k for k in (touched | legacy) - recent if states[k].is_terminal}
    holds = {}
    prepared = {}
    summary_errors = {}
    for k in candidates:
        reason = recovery_hold(states[k])
        if reason == "endpoint_cleanup":
            reason = ("unconfirmed_cancellation" if
                      (states[k].cancellation or {}).get("remote_state") == "unconfirmed" else None)
        if not reason:
            # The control store can add a derived launch digest. Keep it off
            # the source projection in case a family member needs full history.
            state = copy.copy(states[k])
            try:
                if prepare_summary is not None and prepare_summary(state) is False:
                    reason = "missing_cleanup_identity"
                else:
                    payload = summary(state)
                    validate_summary(payload)
                    prepared[k] = payload
            except (AiLinkError, KeyError) as error:
                reason = "summary_unavailable"
                summary_errors[k] = str(error)
        if reason:
            holds[k] = reason
    selected = candidates.difference(holds)
    # An untouched current-format summary is already folded. It cannot
    # require keeping its relatives' history merely by existing.
    full = states.keys() - selected - (summarized - touched - legacy)
    for k in selected & _family_holds(states, full):
        holds[k] = "retained_family"
        selected.remove(k)
        del prepared[k]
    reasons = {}
    for k in states:
        if k not in selected:
            reasons[k] = (holds.get(k) or ("live" if not states[k].is_terminal else
                          "recent" if k in recent else "already_compacted"))
    retained_counts = Counter()
    for k, reason in reasons.items():
        retained_counts[reason] += counts[k]
    stats = dict(compacted_tasks=len(selected), compacted_records=0, bytes_before=before,
                 bytes_after=before, payload_bytes_before=payload_before, payload_bytes_after=payload_before,
                 retained_payload_bytes_original=sum(logical_payload_bytes[k] for k in reasons),
                 retained_payload_bytes_after=sum(physical_payload_bytes[k] for k in reasons),
                 retained_events=sum(retained_counts.values()), retained_tasks_by_reason=dict(Counter(reasons.values())),
                 retained_events_by_reason=dict(retained_counts))
    stats["legacy_idempotency_keys"] = sum(
        1 for state in states.values() for key in state.idempotency_keys if not TOKEN_RE.fullmatch(key)
    )
    stats["recovery_tasks"] = holds
    stats["summary_errors"] = summary_errors
    if not selected:
        return records, stats
    if tail_replay is not None:
        tail_replay.protected = _family_holds(states, selected)
    preserved_summaries = summarized - selected
    summarized |= selected
    history = {}

    def row_store():
        return [] if scratch is None else _Spool(scratch)

    body = row_store()
    stamp = records[-1]["recorded_at"]
    peers = {} if control_uid is None else {"peer_uid": control_uid, "peer_role": RETENTION_ROLE}

    def marker(event, task, payload):
        return {"schema_version": SCHEMA_VERSION, "event": event, "task_id": task,
                "payload": payload, "event_id": new_event_id(), "recorded_at": stamp,
                "idempotency_key": new_event_id(), **peers}

    summary_rows = {task: marker(SUMMARY, task, prepared[task]) for task in selected}
    # Drop the heavy final state for folded tasks before replaying history.
    expected_full = row_store()
    for task, state in states.items():
        if task not in selected:
            expected_full.append(state)
    # The SQLite caller supplies a private projection and a disk scratch
    # stream. Release that projection before replaying historical peer views.
    if scratch is not None:
        states.clear()
    retained_hashes = []
    for physical in verified_segment(records):
        r = original_record(physical)
        task = physical["task_id"]
        if physical["event"] == SUMMARY and task not in selected:
            summary_rows[task] = marker(SUMMARY, task, physical["payload"])
        if physical["event"] == LINK and task not in selected:
            body.append(marker(LINK, task, physical["payload"]))
        if r is not None:
            if task not in selected:
                retained_hashes.append(r["record_sha256"])
                body.append(_wrap_retained(r, _historical_view(history, physical, r), summarized))
            else:
                stats["compacted_records"] += 1
            if r["event"] == "task_retry_requested":
                parent = history[task].packet.get("parent_task_id")
                # A retained retry uses a historical copy of a summarized
                # parent. Reproduce the original parent-side mutation once.
                parent_needs_link = (
                    parent in preserved_summaries and physical["event"] != RETAINED
                    or task in selected and parent not in summarized
                )
                if parent_needs_link and parent in history and task in history[parent].children:
                    body.append(marker(LINK, parent, {"child": task, "attempt": r["payload"]["attempt"]}))
        apply_event(history, physical)

    del history
    # Commit to originals from the verified source, independently of the
    # replacement envelopes. The body is streamed twice on SQLite.
    summaries = [summary_rows[t] for t in sorted(summary_rows)]
    split_body = row_store()
    digests = []
    for row in _split_body(itertools.chain(summaries, body), marker):
        split_body.append(row)
        digests.append(hash_object([row["event"], row["task_id"], row["payload"]]))
    head = records[-1]
    header = marker(CHECKPOINT, new_task_id(), {"old_seq": head["seq"], "old_head": head["record_sha256"],
                    "retained_sha256": hash_object([head["record_sha256"], retained_hashes]),
                    "tasks": len(summarized), "body_count": len(digests), "body_sha256": hash_object(digests)})
    if control_uid is None:
        # File ledgers have no SQLite user_version to record the manual migration.
        header["payload"]["format_version"] = CONTROL_PROJECTION_VERSION
    result = row_store()
    previous = ZERO_HASH
    for seq, r in enumerate(itertools.chain([header], split_body), head["seq"] + 1):
        r["seq"], r["previous_record_sha256"] = seq, previous
        previous = r["record_sha256"] = hash_object(_unsigned(r))
        result.append(r)
    after = payload_after = retained_after = part_bytes = 0
    for r in result:
        validate_record_shape(_unsigned(r), historical=r["event"] == RETAINED)
        length = len(canonical_json(r)) + 1
        if control_uid is None and length > record_limit(r["event"]):
            raise AiLinkError("compacted record exceeds the maximum ledger record size")
        after += length
        size = len(canonical_json(r["payload"]))
        payload_after += size
        if r["event"] == PART:
            part_bytes += size
        else:
            if r["event"] == RETAINED:
                retained_after += part_bytes + size
            part_bytes = 0
    verified = project(result)
    if any(task not in verified or summary(verified[task]) != expected
           for task, expected in prepared.items()):
        raise AiLinkError("compaction changed the verified terminal task summary")
    for expected in expected_full:
        _check_projection(verified.get(expected.task_id), expected)
    if verified.keys() != reasons.keys() | selected:
        raise AiLinkError("compaction introduced unexpected tasks")
    if tail_replay is not None:
        tail_replay.projected = verified
        tail_replay.summarized = summarized
        tail_replay.retained_hashes = retained_hashes
        tail_replay.digests = digests
        tail_replay.marker = marker
        tail_replay.row_store = row_store
        tail_replay.stats = stats
        tail_replay.reasons = reasons
    stats["bytes_after"] = after
    stats["payload_bytes_after"] = payload_after
    stats["retained_payload_bytes_after"] = retained_after
    return result, stats
