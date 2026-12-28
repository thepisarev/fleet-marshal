"""Terminal ledger rows and the private bindings needed for outstanding cleanup."""

import base64
import copy
import json
import zlib

from .errors import AiLinkError
from .util import (
    RESULT_ID_RE, TASK_ID_RE, canonical_json, check_hex64, check_int, check_keys,
    check_text, hash_object, parse_iso, sha256,
)


IDENTITY = ("mode", "repo", "repo_identity", "source_agent", "source_host", "target_agent",
            "target_host", "dedupe_key", "parent_task_id")
FAMILY = ("delegation_submitter_role", "delegation_submitter_task_id", "execution_profile", "test_policy")
TIMES = ("created_at", "updated_at", "last_progress_at", "enqueued_at")
TERMINAL_TIME = {"completed": "completed_at", "failed": "failed_at", "cancelled": "cancelled_at"}


def terminal_details(state):
    return {"completed": state.result, "failed": state.failure, "cancelled": state.cancellation}[state.status] or {}


def public(state):
    terminal = terminal_details(state)
    latest = state.latest_result() or {}
    receipt = (state.target_preflight or {}).get("receipt") or {}
    return {
        "compacted": True, "task_id": state.task_id, "status": state.status, "lane": state.lane,
        "model": state.compacted_model or latest.get("model") or receipt.get("model") or state.packet.get("model"),
        "attempt": state.attempt, "packet_sha256": state.packet_sha256, "last_seq": state.last_seq,
        "result_id": terminal.get("result_id"), "exit_code": terminal.get("exit_code"),
        **{k: getattr(state, k) for k in TIMES},
        TERMINAL_TIME[state.status]: terminal.get(TERMINAL_TIME[state.status]),
        **{k: state.packet.get(k) for k in IDENTITY},
        "idempotency_keys": sorted(state.idempotency_keys),
    }


def needs_cleanup_digest(state):
    from .state import pro_expiry_key, terminal_cleanup_binding
    from .topology import recorded_kind
    if state.compacted and "prompt" not in state.packet and not state.cleanup_launch_sha256:
        return False
    lifecycle = state.terminal_cleanup or {}
    if not recorded_kind(state.lane, state.route_binding).codex_on_darwin() or not terminal_cleanup_binding(state):
        return False
    if lifecycle.get("attempt_expiry") == "unsupported":
        return False
    return pro_expiry_key(state) not in state.idempotency_keys or lifecycle.get("state") != "completed"


def cleanup_digest(state, capability=None):
    from .remote_capability import execution_payload
    if state.cleanup_launch_sha256 or not needs_cleanup_digest(state):
        return state.cleanup_launch_sha256
    return sha256(execution_payload(state, "codex", managed_agent_capability=capability,
                                    require_recorded_match=True))


def _cleanup(state):
    from .kz_capability import result_global_index
    from .state import pro_result_delivered
    from .topology import recorded_kind
    darwin = needs_cleanup_digest(state)
    coordinator = (state.session and recorded_kind(state.lane, state.route_binding).agent_boundary()
                   and (state.terminal_cleanup or {}).get("state") != "completed")
    if not (darwin or coordinator):
        return {}
    # A completed receipt prevents a duplicate request. Only a Darwin attempt
    # awaiting expiry needs its session, route, and result proof after cleanup.
    lifecycle_fields = ("attempt", "lane", "session_id", "worktree", "terminal_status",
                        "state", "next_retry_at", "failure_count", "request_seq", "expire_attempts",
                        "salvage")
    out = {}
    if state.terminal_cleanup:
        out["lifecycle"] = {k: state.terminal_cleanup[k] for k in lifecycle_fields
                            if k in state.terminal_cleanup}
    session = state.session or {}
    if session:
        out["session"] = {k: session[k] for k in ("adapter", "session_id", "workdir")}
    out["route"] = state.route_binding
    if coordinator:
        path = (state.packet.get("binding_facts") or {}).get("repo_path")
        if path:
            out["repo_path"] = path
    if darwin:
        out["launch_sha256"] = cleanup_digest(state)
        result_id = (state.result or {}).get("result_id")
        result = state.results.get(result_id)
        # The hashed CAS metadata carries the artifact names, digests and
        # provenance. The compactor never needs to read or retain their bytes.
        if result or state.cleanup_blobs:
            out["blobs"] = result["blobs"] if result else state.cleanup_blobs
            out["artifacts_sha256"] = (hash_object(result["artifacts"]) if result
                                       else state.cleanup_artifacts_sha256)
            if (bool((result.get("provenance") or {}).get("changed_paths")) if result
                    else state.cleanup_has_changes):
                out["has_changes"] = True
        generations = dict(state.cleanup_generations)
        if not generations:
            for item in state.results.values():
                if pro_result_delivered(state, item):
                    generations.setdefault(str(item["attempt"]), []).append(result_global_index(state, item))
        out["generations"] = generations
    return {k: v for k, v in out.items() if v is not None}


def gc_bindings(state):
    """Seal the artifact list and the referenced CAS objects, starting with meta.json."""
    rows = dict(state.compacted_gc)
    for result_id, result in state.results.items():
        digests = {entry["sha256"] for entry in result["blobs"].values()}
        digests.update(entry["sha256"] for entry in result["artifacts"])
        meta = result["blobs"]["meta"]["sha256"]
        raw = bytes.fromhex(hash_object(result["artifacts"]) + meta + "".join(sorted(digests - {meta})))
        rows[result_id] = base64.b64encode(raw).decode("ascii")
    return rows


def gc_digests(packed):
    if not isinstance(packed, str):
        raise AiLinkError("invalid compacted CAS bindings")
    try:
        raw = base64.b64decode(packed, validate=True)
    except ValueError as error:
        raise AiLinkError("invalid compacted CAS bindings") from error
    if not 2 * 32 <= len(raw) <= 69 * 32 or len(raw) % 32:
        raise AiLinkError("invalid compacted CAS digest count")
    return [raw[i:i + 32].hex() for i in range(0, len(raw), 32)]


# Dense historical scheduler keys share long prefixes. Keep very large lists
# inline for segment splitting; a compressed stream has a fixed decode bound.
MAX_PACKED_KEYS = 2 * 1024 * 1024


def pack_keys(keys):
    raw = canonical_json(keys)
    if len(raw) < 192 or len(raw) > MAX_PACKED_KEYS:
        return keys
    encoded = base64.b64encode(zlib.compress(raw, 1)).decode("ascii")
    return encoded if len(encoded) + 2 < len(raw) else keys


def unpack_keys(value):
    if isinstance(value, list):
        return value
    if not isinstance(value, str) or len(value) > MAX_PACKED_KEYS:
        raise AiLinkError("invalid packed retry keys")
    try:
        decoder = zlib.decompressobj()
        raw = decoder.decompress(base64.b64decode(value, validate=True), MAX_PACKED_KEYS + 1)
        if len(raw) > MAX_PACKED_KEYS or not decoder.eof or decoder.unused_data:
            raise AiLinkError("invalid packed retry key length")
        return json.loads(raw)
    except (ValueError, zlib.error, RecursionError) as error:
        raise AiLinkError("malformed packed retry keys") from error


def encode(state):
    row = public(state)
    row.pop("compacted")
    row["idempotency_keys"] = pack_keys(row["idempotency_keys"])
    row["version"] = 2
    row.update({k: state.packet[k] for k in FAMILY if k in state.packet})
    if gc := gc_bindings(state):
        row["gc"] = gc
    if state.accepted_results:
        row["accepted_at"] = {k: v["accepted_at"] for k, v in state.accepted_results.items()}
    authority = state.packet.get("delegation_authority") or {}
    if root := authority.get("root_task_id"):
        row["root_task_id"] = root
        if authority.get("origin") == "standing-policy":
            row["standing_origin"] = True
    if state.result:
        row["result_link_sha256"] = state.completion_link_sha256()
    if cleanup := _cleanup(state):
        row["cleanup"] = cleanup
    return {k: v for k, v in row.items() if v is not None}


def validate(row):
    from .events import MODES, check_lane_name, validate_route_binding
    required = {"version", "task_id", "status", "lane", "attempt", "packet_sha256", "created_at",
                "updated_at", "last_seq", "idempotency_keys", "repo", "mode", "repo_identity",
                "source_agent", "source_host", "target_agent", "target_host"}
    optional = {*IDENTITY, *TIMES, *TERMINAL_TIME.values(), "exit_code", "result_id", "model",
                "root_task_id", "standing_origin", "cleanup", "result_link_sha256", "gc", "accepted_at", *FAMILY}
    check_keys(row, "terminal summary", required, optional)
    if (type(row["version"]) != int or row["version"] != 2 or not isinstance(row["status"], str)
            or row["status"] not in TERMINAL_TIME or not isinstance(row["mode"], str) or row["mode"] not in MODES
            or not TASK_ID_RE.fullmatch(str(row["task_id"]))):
        raise AiLinkError("invalid terminal summary identity")
    check_lane_name(row["lane"], "summary lane")
    for k in ("model", *IDENTITY, *FAMILY):
        if k in row:
            check_text(row[k], k, allow_empty=k == "model")
    for k in ("parent_task_id", "root_task_id"):
        if k in row and not TASK_ID_RE.fullmatch(str(row[k])):
            raise AiLinkError("invalid terminal summary lineage")
    if "standing_origin" in row and (row["standing_origin"] is not True or "root_task_id" not in row):
        raise AiLinkError("invalid standing origin")
    if row["status"] == "completed" and not {"result_id", "exit_code", "result_link_sha256"} <= row.keys():
        raise AiLinkError("terminal summary missing completion identity")
    if "result_id" in row and not RESULT_ID_RE.fullmatch(str(row["result_id"])):
        raise AiLinkError("invalid terminal summary result")
    if "exit_code" in row:
        check_int(row["exit_code"], "exit_code", minimum=-255, maximum=255)
    for k in (*TIMES, TERMINAL_TIME[row["status"]]):
        if k in row or k == TERMINAL_TIME[row["status"]]:
            parse_iso(row.get(k), k)
    check_hex64(row["packet_sha256"], "packet_sha256")
    if "result_link_sha256" in row:
        check_hex64(row["result_link_sha256"], "result_link_sha256")
    keys = unpack_keys(row["idempotency_keys"])
    if (not isinstance(keys, list) or any(not isinstance(k, str) for k in keys)
            or keys != sorted(set(keys)) or type(row["last_seq"]) != int or row["last_seq"] < 1
            or type(row["attempt"]) != int or row["attempt"] < 0):
        raise AiLinkError("invalid terminal summary sequence or retry keys")
    gc = row.get("gc", {})
    if not isinstance(gc, dict):
        raise AiLinkError("invalid compacted GC identities")
    for result_id, packed in gc.items():
        if not RESULT_ID_RE.fullmatch(str(result_id)):
            raise AiLinkError("invalid compacted GC result id")
        gc_digests(packed)
    accepted = row.get("accepted_at", {})
    if not isinstance(accepted, dict) or not accepted.keys() <= gc.keys():
        raise AiLinkError("invalid compacted GC acceptance")
    for stamp in accepted.values():
        parse_iso(stamp)
    cleanup = row.get("cleanup", {})
    check_keys(cleanup, "terminal cleanup binding", set(), {
        "lifecycle", "session", "route", "launch_sha256", "blobs", "artifacts_sha256", "has_changes", "generations", "repo_path",
    })
    if "lifecycle" in cleanup:
        binding = cleanup["lifecycle"]
        check_keys(binding, "cleanup lifecycle", {"attempt", "lane", "session_id", "worktree",
                   "terminal_status", "state", "failure_count", "request_seq", "next_retry_at"}, {"expire_attempts", "salvage"})
        check_int(binding["attempt"], "cleanup attempt", minimum=1, maximum=5)
        if (binding["state"] not in ("pending", "blocked", "completed")
                or binding["attempt"] != row["attempt"] or binding["lane"] != row["lane"]
                or binding["terminal_status"] != row["status"]):
            raise AiLinkError("invalid terminal cleanup binding")
        for key in ("session_id", "worktree"):
            check_text(binding[key], key)
        check_int(binding["failure_count"], "failure_count", minimum=0, maximum=1000000)
        check_int(binding["request_seq"], "request_seq", minimum=1, maximum=row["last_seq"])
        if binding["next_retry_at"] is not None:
            parse_iso(binding["next_retry_at"])
        if "salvage" in binding and binding["salvage"] is not True:
            from .events import validate_salvage_archives
            validate_salvage_archives(binding["salvage"], binding["attempt"])
        if "expire_attempts" in binding and binding["expire_attempts"] is not True:
            raise AiLinkError("invalid attempt expiry flag")
    session = cleanup.get("session")
    if "session" in cleanup:
        check_keys(session, "cleanup session", {"session_id", "adapter", "workdir"})
        for k, value in session.items():
            check_text(value, k)
        if "lifecycle" in cleanup and (session["session_id"] != binding["session_id"]
                                      or session["workdir"] != binding["worktree"]):
            raise AiLinkError("cleanup session differs from terminal binding")
    if "repo_path" in cleanup:
        check_text(cleanup["repo_path"], "cleanup repository")
    if "blobs" in cleanup:
        if row["status"] != "completed":
            raise AiLinkError("cleanup blobs have no matching completion")
        check_hex64(cleanup.get("artifacts_sha256"), "cleanup artifacts digest")
        if "has_changes" in cleanup and cleanup["has_changes"] is not True:
            raise AiLinkError("invalid cleanup change flag")
        check_keys(cleanup["blobs"], "cleanup blobs", {"stdout", "stderr", "final", "meta"})
        for blob in cleanup["blobs"].values():
            check_keys(blob, "cleanup blob", {"sha256", "bytes"})
            check_hex64(blob["sha256"], "cleanup blob digest")
            check_int(blob["bytes"], "cleanup blob size", minimum=0, maximum=1 << 30)
    if "generations" in cleanup:
        generations = cleanup["generations"]
        if not isinstance(generations, dict):
            raise AiLinkError("invalid cleanup generations")
        for attempt, indexes in generations.items():
            if attempt not in ("1", "2", "3", "4", "5") or not isinstance(indexes, list):
                raise AiLinkError("invalid cleanup generation attempt")
            for index in indexes:
                check_int(index, "cleanup generation index", minimum=1, maximum=99)
    if "launch_sha256" in cleanup:
        check_hex64(cleanup["launch_sha256"], "cleanup launch digest")
    if "route" in cleanup:
        validate_route_binding(cleanup["route"])


def restore(row):
    from .state import TaskState
    packet = {k: row.get(k) for k in IDENTITY}
    packet.update({k: row[k] for k in FAMILY if k in row})
    from .investigator import CODEX_PROFILES
    if packet.get("execution_profile") in CODEX_PROFILES:
        packet["model"] = row.get("model")
    packet["lane"] = row["lane"]
    # A compacted task can never run again: its retry budget is spent.
    packet["max_attempts"] = max(1, int(row["attempt"]))
    if "root_task_id" in row:
        packet["delegation_authority"] = {
            "root_task_id": row["root_task_id"],
            "origin": "standing-policy" if row.get("standing_origin") else "owner",
        }
    cleanup = copy.deepcopy(row.get("cleanup", {}))
    if "repo_path" in cleanup:
        packet["binding_facts"] = {"repo_path": cleanup["repo_path"]}
    terminal = {k: row[k] for k in (TERMINAL_TIME[row["status"]], "result_id", "exit_code") if k in row}
    keys = unpack_keys(row["idempotency_keys"])
    return TaskState(task_id=row["task_id"], status=row["status"], packet=packet,
                     packet_sha256=row["packet_sha256"], compacted=True, attempt=row["attempt"],
                     last_seq=row["last_seq"], event_count=len(keys),
                     idempotency_keys=set(keys), compacted_model=row.get("model"),
                     compacted_result_link=row.get("result_link_sha256"),
                     result=terminal if row["status"] == "completed" else None,
                     failure=terminal if row["status"] == "failed" else None,
                     cancellation=terminal if row["status"] == "cancelled" else None,
                     session=cleanup.get("session") or None, route_binding=cleanup.get("route"),
                     terminal_cleanup=cleanup.get("lifecycle"),
                     compacted_gc=dict(row.get("gc", {})),
                     accepted_results={k: {"accepted_at": v} for k, v in row.get("accepted_at", {}).items()},
                     cleanup_launch_sha256=cleanup.get("launch_sha256"), cleanup_blobs=cleanup.get("blobs"),
                     cleanup_artifacts_sha256=cleanup.get("artifacts_sha256"),
                     cleanup_has_changes=cleanup.get("has_changes", False),
                     cleanup_generations=cleanup.get("generations", {}),
                     **{k: row.get(k) for k in TIMES})
