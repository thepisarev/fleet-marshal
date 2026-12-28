"""Monotonic identity history for inventory generations.

An inventory is the current desired park, not durable history.  In particular,
retained inventory generations are intentionally pruned.  They therefore cannot
answer whether an opaque ``node_id`` used ten generations ago is being reused as
a different machine today.  This module keeps the small part that may never be
forgotten:

* one node id has one lane/profile/provider compatibility class for life;
* one route name has one endpoint/transport meaning for life;
* the current incarnation advances only after a verified ``node_replaced``;
* the selected route advances only after a verified ``node_relocated``.

The floor is root-owned configuration beside the live inventory.  It never
authorizes either mutable field by itself: advancement requires the verified
append-only lifecycle log.  The activation journal makes replacing the floor
and live inventory a recoverable transaction.  While a journal exists, readers
can select the coherent old or new floor for whichever live bytes are visible.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import stat
from copy import deepcopy
from pathlib import Path
from typing import Any, Sequence

from .errors import AiLinkError
from .inventory import Inventory, assert_instance_id, assert_opaque_node_id
from .nodes import effective_nodes, project
from .util import canonical_json, hash_object, sha256


SCHEMA_VERSION = 1
JOURNAL_SCHEMA_VERSION = 1
FLOOR_MODE = 0o644
JOURNAL_MODE = 0o644
MAX_FLOOR_BYTES = 1024 * 1024
MAX_JOURNAL_BYTES = 4 * 1024 * 1024
SYSTEM_IDENTITY_FLOOR_PATH = Path("/etc/ai-link/node-identity-floor.json")
SYSTEM_ACTIVATION_JOURNAL_PATH = Path("/etc/ai-link/inventory-activation.json")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AiLinkError(f"duplicate key in identity authority: {key!r}")
        result[key] = value
    return result


def _object(data: bytes, *, what: str) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs)
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError(f"{what} is not canonical UTF-8 JSON: {error}") from error
    if not isinstance(value, dict):
        raise AiLinkError(f"{what} must be a JSON object")
    return value


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 256:
        raise AiLinkError(f"{field} must be bounded non-empty text")
    return value


def _integer(value: Any, field: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise AiLinkError(f"{field} must be an integer >= {minimum}")
    return value


def _string_history(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise AiLinkError(f"{field} must be a non-empty list")
    result = [_text(item, field) for item in value]
    if len(result) != len(set(result)):
        raise AiLinkError(f"{field} contains a duplicate")
    return result


def validate_floor(value: Any) -> dict[str, Any]:
    """Validate and normalize one complete identity floor."""
    if not isinstance(value, dict):
        raise AiLinkError("identity floor must be an object")
    expected = {"schema_version", "revision", "nodes"}
    if set(value) != expected:
        raise AiLinkError("identity floor keys must be exactly " + ", ".join(sorted(expected)))
    if value["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError(f"identity floor schema_version must be {SCHEMA_VERSION}")
    revision = _integer(value["revision"], "identity floor revision", minimum=1)
    if not isinstance(value["nodes"], dict):
        raise AiLinkError("identity floor nodes must be an object")
    nodes: dict[str, Any] = {}
    for node_id, raw in sorted(value["nodes"].items()):
        assert_opaque_node_id(node_id, "identity floor node_id")
        if not isinstance(raw, dict):
            raise AiLinkError(f"identity floor node {node_id} must be an object")
        node_keys = {
            "lane", "profile", "target_agent", "instances", "current_instance",
            "instance_event_seq", "instance_authority_epoch", "routes",
            "selected_routes", "selected_route", "route_event_seq", "route_generation",
            "inventory_authority_epoch",
        }
        if set(raw) != node_keys:
            raise AiLinkError(
                f"identity floor node {node_id} keys must be exactly "
                + ", ".join(sorted(node_keys))
            )
        instances = _string_history(raw["instances"], f"{node_id}.instances")
        for instance in instances:
            assert_instance_id(instance, f"{node_id}.instances")
        current_instance = assert_instance_id(
            raw["current_instance"], f"{node_id}.current_instance"
        )
        if current_instance not in instances:
            raise AiLinkError(f"{node_id}.current_instance is absent from its history")
        routes_raw = raw["routes"]
        if not isinstance(routes_raw, dict) or not routes_raw:
            raise AiLinkError(f"{node_id}.routes must be a non-empty object")
        routes: dict[str, dict[str, Any]] = {}
        for route_name, route in sorted(routes_raw.items()):
            name = _text(route_name, f"{node_id}.route name")
            route_keys = {
                "endpoint", "transport", "preference", "wrapper_path", "via"
            }
            if not isinstance(route, dict) or set(route) != route_keys:
                raise AiLinkError(
                    f"identity floor route {node_id}/{name} must pin its canonical "
                    "executable fields"
                )
            routes[name] = {
                "endpoint": _text(route["endpoint"], f"{node_id}.{name}.endpoint"),
                "transport": _text(route["transport"], f"{node_id}.{name}.transport"),
                "preference": _integer(
                    route["preference"], f"{node_id}.{name}.preference", minimum=1
                ),
                "wrapper_path": (
                    None
                    if route["wrapper_path"] is None
                    else _text(route["wrapper_path"], f"{node_id}.{name}.wrapper_path")
                ),
                "via": (
                    None
                    if route["via"] is None
                    else _text(route["via"], f"{node_id}.{name}.via")
                ),
            }
        selected_routes = _string_history(
            raw["selected_routes"], f"{node_id}.selected_routes"
        )
        selected_route = _text(raw["selected_route"], f"{node_id}.selected_route")
        if selected_route not in selected_routes or selected_route not in routes:
            raise AiLinkError(
                f"{node_id}.selected_route must exist in route and selection history"
            )
        if any(name not in routes for name in selected_routes):
            raise AiLinkError(f"{node_id}.selected_routes names an unknown route")
        nodes[node_id] = {
            "lane": _text(raw["lane"], f"{node_id}.lane"),
            "profile": _text(raw["profile"], f"{node_id}.profile"),
            "target_agent": _text(raw["target_agent"], f"{node_id}.target_agent"),
            "instances": instances,
            "current_instance": current_instance,
            "instance_event_seq": _integer(
                raw["instance_event_seq"], f"{node_id}.instance_event_seq"
            ),
            "instance_authority_epoch": _integer(
                raw["instance_authority_epoch"],
                f"{node_id}.instance_authority_epoch",
                minimum=1,
            ),
            "inventory_authority_epoch": _integer(
                raw["inventory_authority_epoch"],
                f"{node_id}.inventory_authority_epoch",
                minimum=1,
            ),
            "routes": routes,
            "selected_routes": selected_routes,
            "selected_route": selected_route,
            "route_event_seq": _integer(
                raw["route_event_seq"], f"{node_id}.route_event_seq"
            ),
            "route_generation": _integer(
                raw["route_generation"], f"{node_id}.route_generation", minimum=1
            ),
        }
    return {"schema_version": SCHEMA_VERSION, "revision": revision, "nodes": nodes}


def floor_bytes(value: dict[str, Any]) -> bytes:
    return canonical_json(validate_floor(value)) + b"\n"


def floor_digest(value: dict[str, Any]) -> str:
    return hash_object(validate_floor(value))


def assert_monotonic_floor(
    previous: dict[str, Any] | None, candidate: dict[str, Any]
) -> None:
    """Refuse forgetting or rewriting any fact an older floor remembered."""
    new = validate_floor(candidate)
    if previous is None:
        return
    old = validate_floor(previous)
    if new["revision"] <= old["revision"]:
        raise AiLinkError(
            f"identity floor revision must advance ({old['revision']} -> "
            f"{new['revision']})"
        )
    for node_id, before in old["nodes"].items():
        after = new["nodes"].get(node_id)
        if after is None:
            raise AiLinkError(f"identity floor may not forget removed node {node_id}")
        for field in ("lane", "profile", "target_agent"):
            if after[field] != before[field]:
                raise AiLinkError(f"identity floor may not rewrite {node_id}.{field}")
        if after["inventory_authority_epoch"] != before["inventory_authority_epoch"]:
            raise AiLinkError(
                f"identity floor may not rewrite {node_id}.inventory_authority_epoch"
            )
        for name, route in before["routes"].items():
            if after["routes"].get(name) != route:
                raise AiLinkError(
                    f"identity floor may not forget or rewrite {node_id} route {name!r}"
                )
        if not set(before["instances"]).issubset(after["instances"]):
            raise AiLinkError(f"identity floor may not forget an instance of {node_id}")
        if not set(before["selected_routes"]).issubset(after["selected_routes"]):
            raise AiLinkError(f"identity floor may not forget a selected route of {node_id}")
        for field in (
            "instance_event_seq", "instance_authority_epoch", "route_event_seq",
            "route_generation",
        ):
            if after[field] < before[field]:
                raise AiLinkError(f"identity floor may not lower {node_id}.{field}")


def _routes(node: Any) -> dict[str, dict[str, Any]]:
    return {
        name: {
            "endpoint": route.endpoint,
            "transport": route.transport,
            "preference": route.preference,
            "wrapper_path": route.wrapper_path,
            "via": route.via,
        }
        for name, route in sorted(node.routes.items())
    }


def _last_event(
    records: Sequence[dict[str, Any]],
    node_id: str,
    event: str,
    field: str,
    value: str,
    *,
    after: int = -1,
) -> dict[str, Any] | None:
    matches = [
        record
        for record in records
        if record.get("node_id") == node_id
        and record.get("event") == event
        and int(record.get("seq", 0)) > after
        and record.get("payload", {}).get(field) == value
    ]
    return matches[-1] if matches else None


def bootstrap_floor(
    inventory: Inventory, records: Sequence[dict[str, Any]] = ()
) -> dict[str, Any]:
    """Pin one already-trusted live inventory as the first durable floor."""
    lifecycles = project(records)
    effective = effective_nodes(inventory, lifecycles)
    nodes: dict[str, Any] = {}
    for node_id, declared in sorted(inventory.nodes.items()):
        lifecycle = lifecycles.get(node_id)
        live = effective.get(node_id)
        live_instance = (
            live.instance_id
            if live is not None
            else (lifecycle.instance_id if lifecycle and lifecycle.instance_id else declared.instance_id)
        )
        active_route = (
            live.active_route
            if live is not None
            else (lifecycle.active_route if lifecycle and lifecycle.active_route else declared.default_route)
        )
        authority_epoch = (
            live.authority_epoch
            if live is not None
            else max(declared.authority_epoch, lifecycle.authority_epoch if lifecycle else 1)
        )
        route_generation = live.route_generation if live is not None else (
            lifecycle.route_generation if lifecycle else 1
        )
        replacement = _last_event(
            records, node_id, "node_replaced", "instance_id", live_instance
        )
        relocation = _last_event(
            records, node_id, "node_relocated", "route", active_route
        )
        instances = [declared.instance_id]
        if live_instance not in instances:
            instances.append(live_instance)
        selected = [declared.default_route]
        if active_route not in selected:
            selected.append(active_route)
        nodes[node_id] = {
            "lane": declared.lane,
            "profile": declared.profile,
            "target_agent": declared.target_agent,
            "instances": instances,
            "current_instance": live_instance,
            "instance_event_seq": int(replacement["seq"]) if replacement else 0,
            "instance_authority_epoch": authority_epoch,
            "inventory_authority_epoch": declared.authority_epoch,
            "routes": _routes(declared),
            "selected_routes": selected,
            "selected_route": active_route,
            "route_event_seq": int(relocation["seq"]) if relocation else 0,
            "route_generation": route_generation,
        }
    return validate_floor(
        {"schema_version": SCHEMA_VERSION, "revision": 1, "nodes": nodes}
    )


def _append_once(history: list[str], value: str) -> None:
    if value not in history:
        history.append(value)


def advance_floor(
    floor: dict[str, Any],
    previous: Inventory | None,
    candidate: Inventory,
    records: Sequence[dict[str, Any]] = (),
    *,
    rollback: bool = False,
) -> dict[str, Any]:
    """Return the only monotonic floor that may accompany ``candidate``.

    ``records`` must come from ``NodeLog.read_verified``.  The floor can remember
    an old replace/relocate but cannot manufacture a new one: every advancement
    below requires a later matching lifecycle record and its projected fence.
    """
    current = validate_floor(floor)
    result = deepcopy(current)
    lifecycles = project(records)
    live_nodes = effective_nodes(candidate, lifecycles)

    for node_id, declared in sorted(candidate.nodes.items()):
        lifecycle = lifecycles.get(node_id)
        if lifecycle is not None and lifecycle.removed:
            raise AiLinkError(
                f"node {node_id} was removed by verified lifecycle history and may "
                "not be re-added by an inventory generation; allocate a new node_id"
            )
        effective = live_nodes[node_id]
        pinned = result["nodes"].get(node_id)
        if pinned is None:
            addition = bootstrap_floor(
                Inventory(
                    generation=candidate.generation,
                    nodes={node_id: declared},
                    source=candidate.source,
                    content_sha256=candidate.content_sha256,
                    raw=candidate.raw,
                ),
                [record for record in records if record.get("node_id") == node_id],
            )["nodes"][node_id]
            result["nodes"][node_id] = addition
            continue

        actual_class = (declared.lane, declared.profile, declared.target_agent)
        pinned_class = (pinned["lane"], pinned["profile"], pinned["target_agent"])
        if actual_class != pinned_class:
            raise AiLinkError(
                f"node {node_id} is permanently pinned as "
                f"{'/'.join(pinned_class)} and candidate {candidate.generation_id} "
                f"repurposes it as {'/'.join(actual_class)}; allocate a new node_id"
            )
        if declared.authority_epoch != pinned["inventory_authority_epoch"]:
            raise AiLinkError(
                f"node {node_id} changes raw inventory authority_epoch "
                f"{pinned['inventory_authority_epoch']} -> {declared.authority_epoch}; "
                "epochs advance only in verified lifecycle fences"
            )

        for name, route in sorted(_routes(declared).items()):
            prior_route = pinned["routes"].get(name)
            if prior_route is not None and prior_route != route:
                raise AiLinkError(
                    f"node {node_id} route name {name!r} is permanently pinned to "
                    f"{prior_route['transport']}/{prior_route['endpoint']} and cannot "
                    f"be redefined as {route['transport']}/{route['endpoint']}; use a "
                    "new route name"
                )
            if prior_route is None:
                pinned["routes"][name] = route

        previous_node = previous.nodes.get(node_id) if previous is not None else None
        if effective.instance_id != pinned["current_instance"]:
            evidence = _last_event(
                records,
                node_id,
                "node_replaced",
                "instance_id",
                effective.instance_id,
                after=pinned["instance_event_seq"],
            )
            if (
                evidence is None
                or lifecycle is None
                or lifecycle.instance_id != effective.instance_id
                or effective.authority_epoch <= pinned["instance_authority_epoch"]
            ):
                raise AiLinkError(
                    f"node {node_id} changes instance "
                    f"{pinned['current_instance']} -> {effective.instance_id} without "
                    "a newer verified broker node_replaced fence"
                )
            _append_once(pinned["instances"], effective.instance_id)
            pinned["current_instance"] = effective.instance_id
            pinned["instance_event_seq"] = int(evidence["seq"])
            pinned["instance_authority_epoch"] = effective.authority_epoch
            # Replacement invalidates every route-bound capability even when
            # the selected route name itself stays unchanged.
            pinned["route_generation"] = max(
                pinned["route_generation"], effective.route_generation
            )

        allowed_instances = {pinned["current_instance"]}
        if previous_node is not None:
            allowed_instances.add(previous_node.instance_id)
        if rollback:
            allowed_instances.update(pinned["instances"])
        if declared.instance_id not in allowed_instances:
            raise AiLinkError(
                f"node {node_id} declares instance {declared.instance_id}, but the "
                f"previous generation and verified replacement authorize only "
                f"{', '.join(sorted(allowed_instances))}"
            )

        if effective.active_route != pinned["selected_route"]:
            evidence = _last_event(
                records,
                node_id,
                "node_relocated",
                "route",
                effective.active_route,
                after=pinned["route_event_seq"],
            )
            if (
                evidence is None
                or lifecycle is None
                or lifecycle.active_route != effective.active_route
                or effective.route_generation <= pinned["route_generation"]
            ):
                raise AiLinkError(
                    f"node {node_id} selects route {effective.active_route!r} instead "
                    f"of {pinned['selected_route']!r} without a newer verified broker "
                    "node_relocated decision"
                )
            _append_once(pinned["selected_routes"], effective.active_route)
            pinned["selected_route"] = effective.active_route
            pinned["route_event_seq"] = int(evidence["seq"])
            pinned["route_generation"] = effective.route_generation

        allowed_defaults = {pinned["selected_route"]}
        if previous_node is not None:
            allowed_defaults.add(previous_node.default_route)
        if rollback:
            allowed_defaults.update(pinned["selected_routes"])
        if declared.default_route not in allowed_defaults:
            raise AiLinkError(
                f"node {node_id} changes default route to {declared.default_route!r}, "
                "but route selection may change only through a verified "
                f"node_relocated decision ({', '.join(sorted(allowed_defaults))})"
            )

    result["revision"] = current["revision"] + 1
    return validate_floor(result)


def assert_inventory_authorized(
    floor: dict[str, Any],
    inventory: Inventory,
    records: Sequence[dict[str, Any]] = (),
) -> None:
    """Validate an installed generation against durable history and lifecycle.

    Runtime accepts historical declared instance/default values for an exact
    rollback, while effective placement stays on the newest verified lifecycle
    fence.  It never learns new identity facts from the inventory: activation
    must have advanced the floor first.
    """
    pinned = validate_floor(floor)
    for node_id, node in sorted(inventory.nodes.items()):
        prior = pinned["nodes"].get(node_id)
        if prior is None:
            raise AiLinkError(
                f"installed inventory introduces node {node_id} absent from the "
                "identity floor; activation did not commit its identity history"
            )
        for name, route in _routes(node).items():
            if prior["routes"].get(name) != route:
                raise AiLinkError(
                    f"installed inventory route {node_id}/{name} is absent from or "
                    "differs from the identity floor"
                )
    # No previous generation is supplied, so declared values must already be in
    # monotonic history. rollback=True admits an exact historical declaration;
    # effective instance/route advancement still requires newer lifecycle proof.
    advance_floor(pinned, None, inventory, records, rollback=True)


def _trusted_read(
    path: Path,
    *,
    expected_uid: int,
    mode: int,
    maximum: int,
    optional: bool = False,
) -> bytes | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        if optional:
            return None
        raise AiLinkError(f"required identity authority is missing: {path}")
    except OSError as error:
        raise AiLinkError(f"cannot open identity authority {path}: {error}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise AiLinkError(f"identity authority must be a regular file: {path}")
        if info.st_nlink != 1:
            raise AiLinkError(f"identity authority has {info.st_nlink} hard links: {path}")
        if info.st_uid != expected_uid:
            raise AiLinkError(
                f"identity authority {path} is owned by uid {info.st_uid}, expected "
                f"exact root authority uid {expected_uid}"
            )
        if stat.S_IMODE(info.st_mode) != mode:
            raise AiLinkError(
                f"identity authority mode is {stat.S_IMODE(info.st_mode):04o}, "
                f"expected {mode:04o}: {path}"
            )
        if info.st_size > maximum:
            raise AiLinkError(f"identity authority exceeds {maximum} bytes: {path}")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > maximum:
            raise AiLinkError(f"identity authority exceeds {maximum} bytes: {path}")
        after = os.fstat(descriptor)
        current = os.stat(path, follow_symlinks=False)
        identity = lambda item: (
            item.st_dev,
            item.st_ino,
            item.st_size,
            item.st_mtime_ns,
            item.st_mode,
            item.st_uid,
            item.st_gid,
            item.st_nlink,
        )
        if identity(after) != identity(info) or len(data) != info.st_size:
            raise AiLinkError(f"identity authority changed while read: {path}")
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise AiLinkError(f"identity authority was replaced while read: {path}")
        return data
    finally:
        os.close(descriptor)


def load_floor(path: Path, *, expected_uid: int = 0) -> dict[str, Any]:
    data = _trusted_read(
        Path(path), expected_uid=expected_uid, mode=FLOOR_MODE, maximum=MAX_FLOOR_BYTES
    )
    assert data is not None
    return validate_floor(_object(data, what="identity floor"))


def _trusted_directory(path: Path, *, expected_uid: int) -> None:
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError as error:
        raise AiLinkError(f"cannot inspect identity authority directory {path}: {error}")
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid:
        raise AiLinkError(
            f"identity authority directory must be owned by uid {expected_uid}: {path}"
        )
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AiLinkError(f"identity authority directory is group/world-writable: {path}")


def _write_atomic(
    path: Path, data: bytes, *, mode: int, expected_uid: int, expected_gid: int = -1
) -> None:
    directory = path.parent
    _trusted_directory(directory, expected_uid=expected_uid)
    temporary = directory / (
        f".{path.name}.{os.getpid()}.{secrets.token_hex(12)}.tmp"
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(temporary, flags, mode)
    try:
        os.fchmod(descriptor, mode)
        uid = expected_uid if os.geteuid() == 0 else -1
        if uid != -1 or expected_gid != -1:
            os.fchown(descriptor, uid, expected_gid)
        written = 0
        while written < len(data):
            count = os.write(descriptor, data[written:])
            if count <= 0:  # pragma: no cover - os.write raises
                raise AiLinkError(f"short write to identity authority {temporary}")
            written += count
        os.fsync(descriptor)
    except Exception:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(descriptor)
    os.replace(temporary, path)
    parent = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _encoded(data: bytes | None) -> str | None:
    return None if data is None else base64.b64encode(data).decode("ascii")


def _decoded(value: Any, field: str) -> bytes | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise AiLinkError(f"activation journal {field} must be base64 text or null")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as error:
        raise AiLinkError(f"activation journal {field} is not base64") from error


def _journal_payload(
    previous_live: bytes | None,
    next_live: bytes,
    previous_floor: dict[str, Any] | None,
    next_floor: dict[str, Any],
) -> dict[str, Any]:
    old_floor_bytes = floor_bytes(previous_floor) if previous_floor is not None else None
    new_floor_bytes = floor_bytes(next_floor)
    return {
        "schema_version": JOURNAL_SCHEMA_VERSION,
        "previous_live": _encoded(previous_live),
        "previous_live_sha256": sha256(previous_live) if previous_live is not None else None,
        "next_live": _encoded(next_live),
        "next_live_sha256": sha256(next_live),
        "previous_floor": _encoded(old_floor_bytes),
        "previous_floor_sha256": (
            sha256(old_floor_bytes) if old_floor_bytes is not None else None
        ),
        "next_floor": _encoded(new_floor_bytes),
        "next_floor_sha256": sha256(new_floor_bytes),
    }


def _validate_journal(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AiLinkError("activation journal must be an object")
    keys = {
        "schema_version", "previous_live", "previous_live_sha256", "next_live",
        "next_live_sha256", "previous_floor", "previous_floor_sha256", "next_floor",
        "next_floor_sha256",
    }
    if set(value) != keys or value["schema_version"] != JOURNAL_SCHEMA_VERSION:
        raise AiLinkError("activation journal has an unknown schema or fields")
    decoded = {
        "previous_live": _decoded(value["previous_live"], "previous_live"),
        "next_live": _decoded(value["next_live"], "next_live"),
        "previous_floor": _decoded(value["previous_floor"], "previous_floor"),
        "next_floor": _decoded(value["next_floor"], "next_floor"),
    }
    if decoded["next_live"] is None or decoded["next_floor"] is None:
        raise AiLinkError("activation journal must contain its next live and floor bytes")
    for name, data in decoded.items():
        digest = value[f"{name}_sha256"]
        if data is None:
            if digest is not None:
                raise AiLinkError(f"activation journal {name} digest must be null")
        elif not isinstance(digest, str) or digest != sha256(data):
            raise AiLinkError(f"activation journal {name} digest mismatch")
    previous_floor = (
        validate_floor(_object(decoded["previous_floor"], what="journal previous floor"))
        if decoded["previous_floor"] is not None
        else None
    )
    next_floor = validate_floor(
        _object(decoded["next_floor"], what="journal next floor")
    )
    assert_monotonic_floor(previous_floor, next_floor)
    return {
        **value, **decoded,
        "previous_floor_value": previous_floor,
        "next_floor_value": next_floor,
    }


def load_journal(path: Path, *, expected_uid: int = 0) -> dict[str, Any] | None:
    data = _trusted_read(
        Path(path), expected_uid=expected_uid, mode=JOURNAL_MODE,
        maximum=MAX_JOURNAL_BYTES, optional=True,
    )
    return None if data is None else _validate_journal(_object(data, what="activation journal"))


def begin_activation(
    journal_path: Path,
    *,
    previous_live: bytes | None,
    next_live: bytes,
    previous_floor: dict[str, Any] | None,
    next_floor: dict[str, Any],
    expected_uid: int = 0,
) -> None:
    """Durably record both sides before either authoritative file moves."""
    path = Path(journal_path)
    if path.exists() or path.is_symlink():
        raise AiLinkError(
            f"an inventory activation transaction already needs recovery: {path}"
        )
    assert_monotonic_floor(previous_floor, next_floor)
    payload = _journal_payload(previous_live, next_live, previous_floor, next_floor)
    _write_atomic(
        path, canonical_json(payload) + b"\n", mode=JOURNAL_MODE,
        expected_uid=expected_uid,
    )


def finish_activation(
    live_path: Path,
    floor_path: Path,
    journal_path: Path,
    *,
    expected_uid: int = 0,
    expected_gid: int = -1,
    fail_after: str | None = None,
) -> None:
    """Complete or recover the journaled floor-before-live transaction."""
    journal = load_journal(journal_path, expected_uid=expected_uid)
    if journal is None:
        raise AiLinkError("there is no inventory activation transaction to finish")
    live = Path(live_path)
    floor = Path(floor_path)
    current_live = _trusted_read(
        live, expected_uid=expected_uid, mode=FLOOR_MODE,
        maximum=MAX_FLOOR_BYTES, optional=True,
    )
    current_floor_bytes = _trusted_read(
        floor, expected_uid=expected_uid, mode=FLOOR_MODE,
        maximum=MAX_FLOOR_BYTES, optional=True,
    )
    old_live, new_live = journal["previous_live"], journal["next_live"]
    if current_live not in (old_live, new_live):
        raise AiLinkError("live inventory differs from both sides of activation journal")
    current_floor = (
        validate_floor(_object(current_floor_bytes, what="identity floor"))
        if current_floor_bytes is not None else None
    )
    if current_floor not in (journal["previous_floor_value"], journal["next_floor_value"]):
        raise AiLinkError("identity floor differs from both sides of activation journal")
    new_floor = journal["next_floor"]
    if current_floor_bytes != new_floor or (expected_gid != -1 and floor.lstat().st_gid != expected_gid):
        _write_atomic(
            floor, new_floor, mode=FLOOR_MODE, expected_uid=expected_uid, expected_gid=expected_gid
        )
    if fail_after == "floor":
        raise RuntimeError("injected crash after floor replace")
    if current_live != new_live or (expected_gid != -1 and live.lstat().st_gid != expected_gid):
        _write_atomic(live, new_live, mode=FLOOR_MODE, expected_uid=expected_uid, expected_gid=expected_gid)
    if fail_after == "live":
        raise RuntimeError("injected crash after live replace")
    Path(journal_path).unlink()
    parent = os.open(Path(journal_path).parent, os.O_RDONLY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def coherent_floor_for_live(
    live_bytes: bytes,
    floor_path: Path,
    journal_path: Path,
    *,
    expected_uid: int = 0,
) -> dict[str, Any]:
    """Select the floor belonging to the visible live bytes, even mid-crash."""
    journal = load_journal(journal_path, expected_uid=expected_uid)
    if journal is None:
        return load_floor(floor_path, expected_uid=expected_uid)
    current_floor_bytes = _trusted_read(
        Path(floor_path), expected_uid=expected_uid, mode=FLOOR_MODE,
        maximum=MAX_FLOOR_BYTES, optional=True,
    )
    current_floor = (
        validate_floor(_object(current_floor_bytes, what="identity floor"))
        if current_floor_bytes is not None else None
    )
    previous_floor, next_floor = journal["previous_floor_value"], journal["next_floor_value"]
    if live_bytes == journal["previous_live"] and current_floor in (
        previous_floor, next_floor
    ):
        if previous_floor is None:
            raise AiLinkError("journal has no previous floor for an installed inventory")
        return previous_floor
    if (
        live_bytes == journal["next_live"]
        and current_floor == next_floor
    ):
        return next_floor
    raise AiLinkError("inventory activation journal and visible authority files disagree")
