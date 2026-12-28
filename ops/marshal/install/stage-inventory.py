#!/usr/bin/env python3
"""Stage, validate, activate and roll back one node inventory generation.

The contract this implements is deliberately boring, because the interesting
version — edit the live file and hope — is how a topology change takes a whole
contour down.

    stage      write a candidate generation into /etc/ai-link/inventory.d
    validate   parse it, project it, and check it against the running generation
    activate   atomically replace the live file, retaining the previous one
    list       what is retained and which one is live
    rollback   activate an exact retained generation again
    diff       what activating a candidate would change
    source     print a generation as a schema-2 source to edit and stage again

Three properties matter and are enforced here rather than documented:

* **the old generation stays runnable.**  Activation retains the file it
  replaced under its own generation id, so rollback selects an exact artifact
  instead of regenerating one that "should" be the same;
* **nothing is activated that is not compatible.**  A generation that renames a
  served lane, moves it to another provider or shrinks it below its current
  concurrency is refused before the live path is touched;
* **no service is started, stopped or reloaded.**  A running scheduler keeps
  serving the generation it resolved at startup.  Making the new one take effect
  is a separate, deliberate restart, which is what makes the switch observable.

This tool never touches the SQLite authority store, the ledger, any key or any
unit file.  A topology change is configuration; it is not a data migration.
"""

from __future__ import annotations

import argparse
import configparser
import grp
import json
import os
import pwd
import shlex
import stat
import subprocess
import sys
from pathlib import Path


for _candidate in (Path(__file__).resolve().parent, Path(__file__).resolve().parent.parent):
    if (_candidate / "fleet_marshal").is_dir():
        sys.path.insert(0, str(_candidate))
        break

from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.inventory import (  # noqa: E402
    SYSTEM_INVENTORY_DIR,
    SYSTEM_INVENTORY_PATH,
    load_inventory,
    load_inventory_bytes,
    open_trusted,
    parse_inventory,
    render,
    to_agents_document,
)
from fleet_marshal.identity_floor import (  # noqa: E402
    SYSTEM_ACTIVATION_JOURNAL_PATH,
    SYSTEM_IDENTITY_FLOOR_PATH,
    advance_floor,
    begin_activation,
    bootstrap_floor,
    finish_activation,
    load_floor,
    load_journal,
)
from fleet_marshal.nodes import NodeLog  # noqa: E402
from fleet_marshal.execution_routes import installed_transports  # noqa: E402
from fleet_marshal.linux_node_catalog import load_candidate_catalog  # noqa: E402
from fleet_marshal.topology import (  # noqa: E402
    build_topology,
    compatibility_violations,
    generation_digest,
    legacy_projection,
    legacy_topology,
    project_lanes,
)


#: How many superseded generations are kept.  Enough that a rollback has more
#: than one step to fall back through; bounded so /etc does not accumulate.
RETAIN = 10
SYSTEM_NODE_STATE_DIR = Path("/var/lib/ai-link")
CONTROL_UNIT = Path("/etc/systemd/system/ai-link-control.service")
BLOB_SOCKET = Path("/etc/systemd/system/ai-link-blob.socket")


class StagingError(RuntimeError):
    pass


def _assert_root_owned_dir(path: Path) -> None:
    if path.is_symlink():
        raise StagingError(f"refusing symlink directory: {path}")
    if not path.exists():
        return
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode):
        raise StagingError(f"not a directory: {path}")
    if info.st_uid not in (0, os.getuid()):
        raise StagingError(f"{path} is owned by uid {info.st_uid}")
    if info.st_mode & stat.S_IWOTH:
        raise StagingError(f"{path} is world-writable")


def _write_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode
    )
    try:
        os.write(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    parent = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _retained(directory: Path) -> list[Path]:
    if not directory.exists():
        return []
    retained = [
        entry
        for entry in directory.iterdir()
        if entry.is_file() and not entry.is_symlink() and entry.name.endswith(".json")
    ]

    def generation_order(entry: Path) -> tuple[int, str]:
        # The filename is content-bound, but its decimal component is not
        # lexicographically sortable (gen-10 precedes gen-2). Parse the exact
        # artifact so a misleading filename cannot decide what gets deleted.
        inventory = load_inventory(entry)
        if entry.name != f"{inventory.generation_id}.json":
            raise StagingError(
                f"retained inventory filename {entry.name} does not match "
                f"its exact generation {inventory.generation_id}.json"
            )
        return inventory.generation, inventory.generation_id

    return sorted(retained, key=generation_order)


#: Identities of the reference documents in install/inventory-examples. They
#: name no machine, so a generation carrying one is refused, never activated.
PLACEHOLDER_PREFIXES = ("nd-" + "0" * 24, "in-" + "0" * 24)


def _on_disk(inventory, data: bytes) -> bytes:
    """Bytes a generation is retained and served as.

    Schema 2 is accepted as a source but always written as the canonical
    schema-1 rendering of the same generation, so readers of earlier releases
    (and a rollback to one) never meet a schema they cannot parse.
    """
    for node in inventory.nodes.values():
        if node.node_id.startswith(PLACEHOLDER_PREFIXES) or node.instance_id.startswith(
                PLACEHOLDER_PREFIXES):
            raise StagingError(
                f"node {node.node_id} carries a placeholder identity from a reference "
                "example; generate real identities before staging"
            )
    if inventory.raw.get("schema_version") == 1:
        return data
    return render(inventory)


def command_stage(args: argparse.Namespace) -> int:
    directory = Path(args.inventory_dir)
    _assert_root_owned_dir(directory)
    directory.mkdir(parents=True, exist_ok=True)
    if args.from_legacy:
        inventory = legacy_projection(generation=args.generation)
        data = render(inventory)
    else:
        source = Path(args.source)
        if source.is_symlink():
            raise StagingError(f"refusing symlink source: {source}")
        data = source.read_bytes()
        inventory = parse_inventory(
            json.loads(data.decode("utf-8")), source=str(source)
        )
        data = _on_disk(inventory, data)
    target = directory / f"{inventory.generation_id}.json"
    if target.exists() and target.read_bytes() != data:
        raise StagingError(
            f"{target} already holds different bytes for generation "
            f"{inventory.generation_id}; a generation id names exact content"
        )
    _write_atomic(target, data)
    problems = _validate(inventory, args=args)
    print(
        json.dumps(
            {
                "staged": str(target),
                "generation_id": inventory.generation_id,
                "nodes": len(inventory.nodes),
                "compatible": not problems,
                "problems": problems,
            },
            indent=2,
        )
    )
    return 0 if not problems else 65


def _node_log(state_dir: Path) -> NodeLog:
    if state_dir != SYSTEM_NODE_STATE_DIR:
        return NodeLog(state_dir)

    # The installer uses the same rendered control account and client group
    # for these unit settings and for ownership of nodes.jsonl. Resolve the
    # names from the installed unit even when sudo has neither of its groups.
    unit = configparser.ConfigParser(interpolation=None)
    try:
        descriptor = open_trusted(CONTROL_UNIT)
        with os.fdopen(descriptor, encoding="utf-8") as stream:
            unit.read_file(stream, source=str(CONTROL_UNIT))
        service = unit["Service"]
        command = shlex.split(service["ExecStart"])
        group_index = command.index("--socket-group") + 1
        uid = pwd.getpwnam(service["User"]).pw_uid
        gid = grp.getgrnam(command[group_index]).gr_gid
    except (AiLinkError, configparser.Error, IndexError, KeyError, OSError, ValueError) as error:
        raise StagingError(f"cannot resolve the node log owner from {CONTROL_UNIT}: {error}") from error
    return NodeLog(state_dir, expected_owner_uid=uid, expected_group_gid=gid)


def _identity_transition(args, inventory, *, rollback: bool = False):
    """Validate against monotonic history using one verified lifecycle snapshot."""
    live = Path(args.live)
    floor_path = Path(args.identity_floor)
    records = _node_log(Path(args.state_dir)).read_verified()
    if live.exists():
        previous = load_inventory(live)
        if floor_path.exists() or floor_path.is_symlink():
            floor = load_floor(floor_path, expected_uid=os.geteuid())
        else:
            # One-time upgrade bootstrap: the currently live root-owned
            # generation is already authoritative.  Once activation commits,
            # absence of this floor becomes fatal at runtime.
            floor = bootstrap_floor(previous, records)
        return previous, floor, advance_floor(
            floor, previous, inventory, records, rollback=rollback
        )
    if floor_path.exists() or floor_path.is_symlink():
        raise StagingError(
            "identity floor exists without a live inventory; recover the activation "
            "journal instead of inventing which generation it belongs to"
        )
    return None, None, bootstrap_floor(inventory, records)


def _transport_records(args):
    candidate = getattr(args, "candidate_catalog", None)
    if candidate is None:
        return None
    return installed_transports(linux_nodes=load_candidate_catalog(candidate))


def _validate(inventory, *, args=None) -> list[str]:
    """Everything that must hold before a generation may be activated."""
    problems: list[str] = []
    try:
        nodes = build_topology(inventory, require_compatible=False,
                               transport_records=_transport_records(args))
        problems.extend(compatibility_violations(nodes.lanes))
    except AiLinkError as error:
        return [str(error)]
    projected = project_lanes(nodes.nodes)
    for name, lane in sorted(projected.items()):
        if lane.concurrency < 1:
            problems.append(f"lane {name} projects zero capacity")
    if args is not None:
        try:
            _identity_transition(args, inventory)
        except (AiLinkError, StagingError) as error:
            problems.append(str(error))
    return problems


def command_validate(args: argparse.Namespace) -> int:
    inventory = load_inventory(Path(args.source))
    problems = _validate(inventory, args=args)
    topology = build_topology(inventory, require_compatible=not problems,
                              transport_records=_transport_records(args))
    print(
        json.dumps(
            {
                "source": str(args.source),
                "generation_id": inventory.generation_id,
                "digest": generation_digest(topology),
                "lanes": sorted(topology.lanes),
                "compatible": not problems,
                "problems": problems,
            },
            indent=2,
        )
    )
    return 0 if not problems else 65


def command_diff(args: argparse.Namespace) -> int:
    candidate = load_inventory(Path(args.source))
    candidate_topology = build_topology(candidate, require_compatible=False)
    if Path(args.live).exists():
        live_topology = build_topology(
            load_inventory(Path(args.live)), require_compatible=False
        )
    else:
        live_topology = legacy_topology()
    changes = []
    for lane in sorted({*live_topology.lanes, *candidate_topology.lanes}):
        before = live_topology.lanes.get(lane)
        after = candidate_topology.lanes.get(lane)
        if before is None:
            changes.append({"lane": lane, "change": "added", "capacity": after.concurrency})
        elif after is None:
            changes.append({"lane": lane, "change": "removed"})
        elif before != after:
            changes.append(
                {
                    "lane": lane,
                    "change": "redefined",
                    "before": {
                        "host": before.host,
                        "agent": before.target_agent,
                        "concurrency": before.concurrency,
                    },
                    "after": {
                        "host": after.host,
                        "agent": after.target_agent,
                        "concurrency": after.concurrency,
                    },
                }
            )
    print(
        json.dumps(
            {
                "live_generation": live_topology.generation_id,
                "candidate_generation": candidate_topology.generation_id,
                "changes": changes,
                "problems": _validate(candidate, args=args),
            },
            indent=2,
        )
    )
    return 0


WRITER_SOCKETS = (
    Path("/run/ai-link/control.sock"),
    Path("/run/ai-link/owner.sock"),
)
GENERATION_CACHE_UNITS = (
    "ai-link-control.service",
    "ai-link-owner.service",
    "ai-link-owner.socket",
    "ai-link-runner.service",
)


def _assert_writers_stopped(args: argparse.Namespace) -> None:
    """Activation is a generation cutover. Live controld/ownerd must not
    cache or write across the floor/inventory replace.

    Only the system live path is gated. Tests and disposable roots stay free
    to activate without a production control plane.
    """
    if Path(args.live).resolve() != SYSTEM_INVENTORY_PATH.resolve():
        return
    live = [
        str(path)
        for path in WRITER_SOCKETS
        if path.exists() or path.is_symlink()
    ]
    if live:
        raise StagingError(
            "refusing to activate while writer sockets still exist: " + ", ".join(live)
        )
    active_units = []
    unproved_units = []
    for unit in GENERATION_CACHE_UNITS:
        try:
            checked = subprocess.run(
                ["systemctl", "is-active", unit],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                check=False,
                timeout=5,
            )
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as error:
            unproved_units.append(f"{unit}=probe-error:{type(error).__name__}")
            continue
        state = checked.stdout.strip()
        if state in {"active", "activating", "reloading", "deactivating"}:
            active_units.append(unit)
        elif state not in {"inactive", "failed"}:
            unproved_units.append(f"{unit}={state or 'probe-error'}")
    if active_units:
        raise StagingError(
            "refusing inventory cutover while generation caches/writers are active: "
            + ", ".join(active_units)
        )
    if unproved_units:
        raise StagingError(
            "cannot prove generation caches/writers stopped: "
            + ", ".join(unproved_units)
        )


def _inventory_gid(live: Path) -> int:
    if live.resolve() != SYSTEM_INVENTORY_PATH.resolve():
        return -1
    # The inventory manifest uses the coordinator profile's blob group,
    # which the installer also writes into the blob socket unit.
    unit = configparser.ConfigParser(interpolation=None)
    try:
        with os.fdopen(open_trusted(BLOB_SOCKET), encoding="utf-8") as stream:
            unit.read_file(stream, source=str(BLOB_SOCKET))
        return grp.getgrnam(unit["Socket"]["SocketGroup"]).gr_gid
    except (AiLinkError, configparser.Error, KeyError, OSError, ValueError) as error:
        raise StagingError(f"cannot resolve the inventory group from {BLOB_SOCKET}: {error}") from error


def command_activate(args: argparse.Namespace) -> int:
    _assert_writers_stopped(args)
    directory = Path(args.inventory_dir)
    live = Path(args.live)
    gid = _inventory_gid(live)
    candidate = Path(args.source)
    # A prior crash is completed before another transaction can start.  The
    # journal contains exact old/new bytes, so recovery never guesses.
    journal_path = Path(args.activation_journal)
    journal = load_journal(journal_path, expected_uid=os.geteuid())
    expected_live = getattr(args, "expect_live", None)
    if expected_live is not None:
        if journal is not None:
            inventory, data = load_inventory_bytes(candidate)
            data = _on_disk(inventory, data)
            if journal["next_live"] != data or journal["previous_live"] is None:
                raise StagingError("a different inventory transaction needs recovery")
            expected_bytes = journal["previous_live"]
            previous = parse_inventory(json.loads(expected_bytes), source=str(journal_path))
        else:
            previous = load_inventory(live) if live.exists() else None
        if previous is None or previous.generation_id != expected_live:
            raise StagingError("live inventory differs from the expected generation")
    if journal is not None:
        finish_activation(
            live,
            Path(args.identity_floor),
            journal_path,
            expected_uid=os.geteuid(),
            expected_gid=gid,
        )
        if expected_live is not None:
            print(json.dumps({"activated": inventory.generation_id, "live": str(live)}))
            return 0
    inventory, data = load_inventory_bytes(candidate)
    data = _on_disk(inventory, data)
    previous, previous_floor, next_floor = _identity_transition(args, inventory)
    problems = _validate(inventory)
    if problems and not args.force:
        raise StagingError(
            "refusing to activate an incompatible generation: " + "; ".join(problems)
        )
    if live.exists():
        if previous.generation > inventory.generation and not args.force:
            raise StagingError(
                f"the live generation {previous.generation_id} is newer than the "
                f"candidate {inventory.generation_id}; use rollback to select an "
                "exact earlier generation deliberately"
            )
        _assert_root_owned_dir(directory)
        directory.mkdir(parents=True, exist_ok=True)
        retained = directory / f"{previous.generation_id}.json"
        if not retained.exists():
            _write_atomic(retained, live.read_bytes())
    previous_bytes = None
    if live.exists():
        exact_previous, previous_bytes = load_inventory_bytes(live)
        if previous is None or exact_previous.generation_id != previous.generation_id:
            raise StagingError("live inventory changed during activation validation")
        if expected_live is not None and exact_previous.generation_id != expected_live:
            raise StagingError("live inventory differs from the expected generation")
    begin_activation(
        journal_path,
        previous_live=previous_bytes,
        next_live=data,
        previous_floor=previous_floor,
        next_floor=next_floor,
        expected_uid=os.geteuid(),
    )
    finish_activation(
        live,
        Path(args.identity_floor),
        journal_path,
        expected_uid=os.geteuid(),
        expected_gid=gid,
    )
    _prune(directory)
    topology = build_topology(inventory, require_compatible=False)
    print(
        json.dumps(
            {
                "activated": inventory.generation_id,
                "live": str(live),
                "digest": generation_digest(topology),
                "note": (
                    "no service was restarted; a running scheduler keeps serving the "
                    "generation it resolved at startup"
                ),
            },
            indent=2,
        )
    )
    return 0


def command_rollback(args: argparse.Namespace) -> int:
    _assert_writers_stopped(args)
    directory = Path(args.inventory_dir)
    target = directory / f"{args.generation_id}.json"
    if not target.is_file() or target.is_symlink():
        raise StagingError(
            f"generation {args.generation_id} is not retained at {target}; rollback "
            "selects an exact retained artifact and never reconstructs one"
        )
    inventory = load_inventory(target)
    if inventory.generation_id != args.generation_id:
        raise StagingError(
            f"{target} contains {inventory.generation_id}, not {args.generation_id}"
        )
    live = Path(args.live)
    gid = _inventory_gid(live)
    journal_path = Path(args.activation_journal)
    if load_journal(journal_path, expected_uid=os.geteuid()) is not None:
        finish_activation(
            live,
            Path(args.identity_floor),
            journal_path,
            expected_uid=os.geteuid(),
            expected_gid=gid,
        )
    current = load_inventory(live) if live.exists() else None
    previous, previous_floor, next_floor = _identity_transition(
        args, inventory, rollback=True
    )
    if live.exists():
        retained = directory / f"{current.generation_id}.json"
        if not retained.exists():
            _write_atomic(retained, live.read_bytes())
    begin_activation(
        journal_path,
        previous_live=(load_inventory_bytes(live)[1] if live.exists() else None),
        next_live=target.read_bytes(),
        previous_floor=previous_floor,
        next_floor=next_floor,
        expected_uid=os.geteuid(),
    )
    finish_activation(
        live,
        Path(args.identity_floor),
        journal_path,
        expected_uid=os.geteuid(),
        expected_gid=gid,
    )
    print(
        json.dumps(
            {
                "rolled_back_to": inventory.generation_id,
                "live": str(live),
                "note": (
                    "tasks already admitted keep the node they were bound to; only "
                    "the next claim is decided by this generation"
                ),
            },
            indent=2,
        )
    )
    return 0


def _prune(directory: Path) -> None:
    retained = _retained(directory)
    if len(retained) <= RETAIN:
        return
    for entry in retained[: len(retained) - RETAIN]:
        entry.unlink()


def command_list(args: argparse.Namespace) -> int:
    directory = Path(args.inventory_dir)
    live = Path(args.live)
    live_generation = None
    if live.exists():
        live_generation = load_inventory(live).generation_id
    print(
        json.dumps(
            {
                "live": live_generation,
                "live_path": str(live) if live_generation else None,
                "retained": [entry.name[: -len(".json")] for entry in _retained(directory)],
                "note": (
                    "no inventory installed means the legacy lane table is the "
                    "running generation"
                ),
            },
            indent=2,
        )
    )
    return 0


def command_source(args: argparse.Namespace) -> int:
    """The schema-2 source of the live (or one retained) generation.

    This is where a topology edit starts: edit the printed source, raise its
    `generation`, and stage it.  The live file is never the thing edited."""
    if args.generation_id:
        path = Path(args.inventory_dir) / f"{args.generation_id}.json"
    else:
        path = Path(args.live)
    if not path.is_file() or path.is_symlink():
        raise StagingError(f"no such generation: {path}")
    inventory = load_inventory(path)
    if args.generation_id and inventory.generation_id != args.generation_id:
        raise StagingError(f"{path} contains {inventory.generation_id}, not {args.generation_id}")
    print(json.dumps(to_agents_document(inventory), indent=2, sort_keys=True))
    return 0


def command_lifecycle(args: argparse.Namespace) -> int:
    """Print the node lifecycle log head, for verification after an install."""
    log = _node_log(Path(args.state_dir))
    records = log.read_verified()
    print(
        json.dumps(
            {
                "records": len(records),
                "head_sha256": log.head(),
                "nodes": sorted(log.lifecycles()),
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="stage-inventory.py")
    parser.add_argument("--inventory-dir", default=str(SYSTEM_INVENTORY_DIR))
    parser.add_argument("--live", default=str(SYSTEM_INVENTORY_PATH))
    parser.add_argument("--identity-floor", default=str(SYSTEM_IDENTITY_FLOOR_PATH))
    parser.add_argument(
        "--activation-journal", default=str(SYSTEM_ACTIVATION_JOURNAL_PATH)
    )
    parser.add_argument("--state-dir", default=str(SYSTEM_NODE_STATE_DIR))
    parser.add_argument("--candidate-catalog", type=Path, help=argparse.SUPPRESS)
    groups = parser.add_subparsers(dest="command", required=True)

    stage = groups.add_parser("stage", help="write a candidate generation")
    stage.add_argument("source", nargs="?", help="a candidate inventory file")
    stage.add_argument(
        "--from-legacy",
        action="store_true",
        help="generate the projection of the built-in lane table",
    )
    stage.add_argument("--generation", type=int, default=1)

    validate = groups.add_parser("validate", help="parse and check one generation")
    validate.add_argument("source")

    diff = groups.add_parser("diff", help="what activating a candidate would change")
    diff.add_argument("source")

    activate = groups.add_parser("activate", help="make one generation live")
    activate.add_argument("source")
    activate.add_argument("--force", action="store_true", help=argparse.SUPPRESS)
    activate.add_argument("--expect-live", help=argparse.SUPPRESS)

    rollback = groups.add_parser("rollback", help="activate an exact retained generation")
    rollback.add_argument("generation_id")

    groups.add_parser("list", help="what is retained and what is live")

    source = groups.add_parser("source", help="print a generation as a schema-2 source")
    source.add_argument("generation_id", nargs="?", help="a retained generation (default: live)")

    groups.add_parser("lifecycle", help="node lifecycle log head")
    return parser


COMMANDS = {
    "stage": command_stage,
    "validate": command_validate,
    "diff": command_diff,
    "activate": command_activate,
    "rollback": command_rollback,
    "list": command_list,
    "source": command_source,
    "lifecycle": command_lifecycle,
}


def main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "stage" and not args.from_legacy and not args.source:
        raise StagingError("stage needs a source file or --from-legacy")
    if args.candidate_catalog is not None and (args.command not in {"stage", "validate"}
                                              or not args.candidate_catalog.is_absolute()):
        raise StagingError("candidate catalog requires an absolute path and stage or validate")
    try:
        return COMMANDS[args.command](args)
    except (StagingError, AiLinkError, ValueError) as error:
        print(f"stage-inventory: {error}", file=sys.stderr)
        return 65
    except OSError as error:
        print(f"stage-inventory: {error}", file=sys.stderr)
        return 74


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
