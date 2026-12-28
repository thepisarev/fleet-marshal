#!/usr/bin/env python3
"""Check the installed control plane against its manifest, row by row.

`verify-endpoints.py` compares source bytes with installed bytes. This one
checks the things that have no bytes: accounts, groups, directory ownership,
file modes, the socket. A deployment where the store is world-readable, or where
the role map is owned by the executor, is not a smaller version of the boundary
— it is the absence of one, and it should fail loudly.

    verify-ai-link-control.py                 # check this machine
    verify-ai-link-control.py --source-only   # check the manifest itself

Exit codes: 0 everything matches, 1 something does not, 64 a bad manifest.
"""

from __future__ import annotations

import argparse
import errno
import grp
import json
import os
import pwd
import re
import sqlite3
import stat
import sys
from importlib.machinery import ModuleSpec
from pathlib import Path


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from coordinator_profile import (
    account, fixture_path, manifest as render_manifest, project_path, render, runtime,
    served_lanes_document, settings,
)
from install_profile import read_protected, source_package

__package__ = source_package(Path(__file__).resolve().parent.parent).name
__spec__ = ModuleSpec(f"{__package__}.{Path(__file__).stem}", globals().get("__loader__"))
from .errors import AiLinkError
from .host_lanes import MAX_BYTES as MAX_SERVED_LANES_BYTES
from .host_lanes import SYSTEM_SERVED_LANES_PATH, host_served_lanes, parse_served_lanes

MANIFEST = HERE / "ai-link-control.manifest.tsv"
#: `optional-file` and `optional-dir` exist for one narrow, real case: an
#: artifact a *staged* migration introduces, which a correct installation may
#: legitimately not have yet.  The node inventory is the first of these — a
#: contour with no inventory runs on the legacy lane table and is not
#: misconfigured.  The looseness is exactly one bit wide: absent is fine,
#: present is checked with the same owner and mode rules as anything else.  A
#: row that is merely inconvenient to satisfy does not qualify.
KINDS = (
    "account", "group", "dir", "file", "socket", "optional-file",
    "optional-dir", "optional-socket",
)
OPTIONAL_KINDS = ("optional-file", "optional-dir", "optional-socket")
NODE_ROOT = "/var/lib/ai-link"
NODE_LOG = f"{NODE_ROOT}/nodes.jsonl"
NODE_LOCK = f"{NODE_ROOT}/nodes.lock"
CONTROL_CONFIG = "/etc/ai-link/config.json"
RUNNER_CONFIG = "/etc/ai-link/runner.json"
CONTROL_UNIT = "/etc/systemd/system/ai-link-control.service"
RUNNER_UNIT = "/etc/systemd/system/ai-link-runner.service"


class ManifestError(Exception):
    """The manifest itself is wrong, which is a different failure entirely."""



def rows(path: Path, *, body=None) -> list[dict[str, str]]:
    parsed: list[dict[str, str]] = []
    if body is None:
        body = path.read_text(encoding="utf-8")
    for number, line in enumerate(body.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 6:
            raise ManifestError(f"{path}:{number}: expected 6 tab-separated fields")
        kind, target, owner, group, mode, notes = fields
        if kind not in KINDS:
            raise ManifestError(f"{path}:{number}: unknown kind {kind!r}")
        if kind != "account" and kind != "group" and not target.startswith("/"):
            raise ManifestError(f"{path}:{number}: {target!r} is not an absolute path")
        if kind not in ("account", "group"):
            if not mode.isdigit() or len(mode) != 4:
                raise ManifestError(f"{path}:{number}: mode {mode!r} must be four digits")
        if not notes.strip():
            raise ManifestError(f"{path}:{number}: every row states why it is what it is")
        parsed.append(
            {
                "kind": kind,
                "target": target,
                "owner": owner,
                "group": group,
                "mode": mode,
                "notes": notes,
            }
        )
    return parsed


def deployment_rows(path: Path, values, *, test_mode=False):
    entries = rows(path, body=render_manifest(path.read_text(encoding="utf-8"), values))
    for row in entries:
        if row["kind"] in ("account", "group"):
            row["target"] = account(row["target"], values, group=row["kind"] == "group")
        else:
            row["target"] = project_path(row["target"], values)
        if row["target"] == str(SYSTEM_SERVED_LANES_PATH) and values["served_lanes_json"]:
            row["kind"] = "file"
        row["owner"] = account(row["owner"], values)
        row["group"] = account(row["group"], values, group=True)
    if values["private_module"]:
        extension = Path(values["private_module"]).with_name("coordinator-extension.manifest.tsv")
        entries.extend(rows(extension, body=read_protected(extension, test_mode=test_mode).decode()))
    targets = [row["target"] for row in entries]
    if len(set(targets)) != len(targets):
        raise ManifestError("duplicate deployment manifest paths or principals")
    return entries


def _physical(target: str, root: Path) -> Path:
    return root.joinpath(*Path(target).parts[1:])


def check(row: dict[str, str], *, root: Path = Path("/")) -> str | None:
    """None when the row matches reality, otherwise what is wrong with it."""
    kind, target = row["kind"], row["target"]
    if kind == "account":
        try:
            pwd.getpwnam(target)
        except KeyError:
            return "the account does not exist"
        return None
    if kind == "group":
        try:
            grp.getgrnam(target)
        except KeyError:
            return "the group does not exist"
        return None

    path = _physical(target, root)
    try:
        info = path.lstat()
    except FileNotFoundError:
        if kind in OPTIONAL_KINDS:
            # Not yet staged. That is a supported state, not a partly applied
            # boundary: the contour runs the legacy generation until it is.
            return None
        return "is missing"
    except PermissionError:
        # Several of these are deliberately unreadable from anything but root,
        # which is the point of them. Say so rather than claiming a mismatch.
        return "cannot be inspected from this account; re-run as root"
    if stat.S_ISLNK(info.st_mode):
        return "is a symlink; every one of these must be the real thing"
    if kind in ("dir", "optional-dir") and not stat.S_ISDIR(info.st_mode):
        return "is not a directory"
    if kind in ("file", "optional-file") and not stat.S_ISREG(info.st_mode):
        return "is not a regular file"
    if kind in ("socket", "optional-socket") and not stat.S_ISSOCK(info.st_mode):
        return "is not a socket"

    if kind in ("file", "optional-file"):
        if info.st_nlink != 1:
            return f"has {info.st_nlink} hard links, expected exactly one"
        try:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as error:
            if error.errno == errno.ELOOP:
                return "is a symlink; every one of these must be the real thing"
            return f"cannot be read safely: {error}"
        try:
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                return "changed identity while being inspected"
        finally:
            os.close(descriptor)

    problems = []
    actual_mode = f"{stat.S_IMODE(info.st_mode):04o}"
    if actual_mode != row["mode"]:
        problems.append(f"mode {actual_mode}, expected {row['mode']}")
    if row["owner"] != "-":
        try:
            expected_uid = pwd.getpwnam(row["owner"]).pw_uid
        except KeyError:
            problems.append(f"owner {row['owner']} does not exist")
        else:
            if info.st_uid != expected_uid:
                actual = _name(pwd.getpwuid, info.st_uid)
                problems.append(f"owned by {actual}, expected {row['owner']}")
    if row["group"] != "-":
        try:
            expected_gid = grp.getgrnam(row["group"]).gr_gid
        except KeyError:
            problems.append(f"group {row['group']} does not exist")
        else:
            if info.st_gid != expected_gid:
                actual = _name(grp.getgrgid, info.st_gid)
                problems.append(f"group {actual}, expected {row['group']}")
    return "; ".join(problems) or None


def _read_bounded_json(path: Path, maximum: int = 1024 * 1024) -> dict:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > maximum:
            raise ManifestError(f"unsafe bounded JSON file: {path}")
        data = os.read(descriptor, maximum + 1)
        if len(data) != info.st_size:
            raise ManifestError(f"short or changing JSON file: {path}")
    finally:
        os.close(descriptor)
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ManifestError(f"corrupt JSON file {path}: {error}") from error
    if not isinstance(value, dict):
        raise ManifestError(f"JSON file is not an object: {path}")
    return value


def check_served_lanes(row, root, values):
    path = _physical(row["target"], root)
    try:
        if not values["served_lanes_json"]:
            host_served_lanes(path)
            return None
        problem = check(row, root=root)
        if problem:
            return problem
        document = _read_bounded_json(path, MAX_SERVED_LANES_BYTES)
        lanes = parse_served_lanes(document, str(path))
        if document != served_lanes_document(values, root, lanes):
            return "lane list differs from the coordinator profile"
    except (AiLinkError, ManifestError, OSError, ValueError) as error:
        return str(error)
    return None


def _read_bounded_text(path: Path, maximum: int = 1024 * 1024) -> str:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > maximum:
            raise ManifestError(f"unsafe bounded text file: {path}")
        data = os.read(descriptor, maximum + 1)
        if len(data) != info.st_size:
            raise ManifestError(f"short or changing text file: {path}")
    finally:
        os.close(descriptor)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ManifestError(f"non-UTF-8 text file: {path}") from error


def shared_node_contract(*, root: Path, source_only: bool = False, values=None) -> list[str]:
    """Prove every service/client resolves the one lifecycle authority path."""
    problems: list[str] = []
    manifest = {row["target"]: row for row in rows(MANIFEST)}
    expected = {
        NODE_LOG: ("file", "ai-link-control", "ai-link-control-client", "0640"),
        NODE_LOCK: ("file", "ai-link-control", "ai-link-control", "0600"),
        NODE_ROOT: ("dir", "ai-link-control", "ai-link-control", "0751"),
        f"{NODE_ROOT}/control.sqlite3": (
            "file", "ai-link-control", "ai-link-control", "0600"
        ),
        f"{NODE_ROOT}/backups": (
            "dir", "ai-link-control", "ai-link-control", "0700"
        ),
        "/etc/ai-link/roles.json": (
            "file", "root", "ai-link-control", "0640"
        ),
    }
    for path, contract in expected.items():
        row = manifest.get(path)
        actual = None if row is None else (row["kind"], row["owner"], row["group"], row["mode"])
        if actual != contract:
            problems.append(f"manifest node authority contract {path} is {actual!r}, expected {contract!r}")

    if source_only:
        unit = _read_bounded_text(HERE / "ai-link-control.service")
        installer = _read_bounded_text(HERE / "install-ai-link-control")
        unit_lines = {line.strip() for line in unit.splitlines()}
        if "--node-state-dir /var/lib/ai-link" not in unit:
            problems.append("control unit does not pin --node-state-dir /var/lib/ai-link")
        if "Group=ai-link-control" not in unit_lines:
            problems.append("control unit primary group is not private authority state")
        if "SupplementaryGroups=ai-link-control-client ai-link ai-link-agent" not in unit:
            problems.append("control unit does not name all three separated client groups")
        if "--socket-group ai-link-control-client" not in unit:
            problems.append("control unit does not explicitly re-group the raw socket")
        if "StateDirectoryMode=0751" not in unit:
            problems.append("control state root is not search-only for the shared node log")
        generated = re.findall(r'"node_state_dir": "\$state_dir_logical"', installer)
        if len(generated) != 2:
            problems.append("installer must generate the same node_state_dir in control and runner configs")
        if '"state_dir": "$runner_state_logical"' not in installer:
            problems.append("runner config no longer separates its writable cache from node authority")
        if '"control": {"backend": "agent-only"}' not in installer:
            problems.append("Claude config no longer refuses the raw broker backend")
        if (
            '"agent": {"transport": "unix", "socket": "$runtime_dir_logical/agent.sock", '
            '"server_bound": true}' not in installer
        ):
            problems.append("Claude config does not pin the server-bound family socket")
        owner_unit = _read_bounded_text(HERE / "ai-link-owner.service")
        if "ReadWritePaths=/var/lib/ai-link-owner" not in owner_unit:
            problems.append("owner unit no longer pins its private writable root")
        if "/var/lib/ai-link\n" in owner_unit or "/var/lib/ai-link " in owner_unit:
            problems.append("owner unit has a write grant to the control authority root")
        return problems

    values = values or settings()
    if _read_bounded_json(_physical("/etc/ai-link/deployment.json", root)) != runtime(values):
        problems.append("deployed authority IDs or accounts differ from the installation profile")
    control = _read_bounded_json(_physical(CONTROL_CONFIG, root))
    runner = _read_bounded_json(_physical(RUNNER_CONFIG, root))
    for label, value in (("Claude config", control), ("runner config", runner)):
        if value.get("node_state_dir") != NODE_ROOT:
            problems.append(f"{label} node_state_dir is not {NODE_ROOT}")
        if value.get("trust_environment") is not False:
            problems.append(f"{label} permits environment-selected authority paths")
    if control.get("control") != {"backend": "agent-only"}:
        problems.append("Claude config does not refuse the raw broker backend")
    if control.get("agent") != {
        "transport": "unix",
        "socket": "/run/ai-link/agent.sock",
        "server_bound": True,
    }:
        problems.append("Claude config does not name the server-bound family socket exactly")
    if control.get("state_dir") == control.get("node_state_dir"):
        problems.append("Claude writable cache aliases the node lifecycle authority")
    broker = runner.get("control")
    if broker != {"backend": "broker", "socket": "/run/ai-link/control.sock"}:
        problems.append("runner config does not name the shared broker socket exactly")
    if runner.get("client_role") != "runner":
        problems.append("runner config does not declare client_role=runner")
    if runner.get("state_dir") == runner.get("node_state_dir"):
        problems.append("runner writable cache aliases the node lifecycle authority")
    unit = _read_bounded_text(_physical(CONTROL_UNIT, root))
    unit_lines = {line.strip() for line in unit.splitlines()}
    if "--node-state-dir /var/lib/ai-link" not in unit:
        problems.append("installed controld unit does not pin the shared node state directory")
    if f'Group={values["service_group"]}' not in unit_lines:
        problems.append("installed controld primary group is not private authority state")
    if f'--socket-group {values["client_group"]}' not in unit:
        problems.append("installed controld does not explicitly re-group the raw socket")
    owner_unit = _read_bounded_text(_physical("/etc/systemd/system/ai-link-owner.service", root))
    if "ReadWritePaths=/var/lib/ai-link-owner" not in owner_unit:
        problems.append("installed owner unit lacks its private writable root")
    if "/var/lib/ai-link\n" in owner_unit or "/var/lib/ai-link " in owner_unit:
        problems.append("installed owner unit can write the control authority root")
    runner_unit = _read_bounded_text(_physical(RUNNER_UNIT, root))
    if "ai-link runner serve --executor live" not in runner_unit:
        problems.append("installed runner unit is not the declared scheduler entrypoint")
    try:
        package = _physical("/usr/local/lib/ai-link", root)
        sys.path.insert(0, str(package))
        from .nodes import NodeLog  # type: ignore

        if root == Path("/"):
            authority_uid = pwd.getpwnam(values["service_user"]).pw_uid
            client_gid = grp.getgrnam(values["client_group"]).gr_gid
        else:
            # Fixture roots cannot provide production passwd entries.  The
            # row-by-row manifest check proves the real installation's owner
            # and group before this content/hash-chain proof runs.
            info = _physical(NODE_LOG, root).lstat()
            authority_uid, client_gid = info.st_uid, info.st_gid
        NodeLog(
            _physical(NODE_ROOT, root), expected_owner_uid=authority_uid,
            expected_group_gid=client_gid,
        ).read_verified()
    except Exception as error:  # noqa: BLE001 - exact corruption must fail the proof
        problems.append(f"shared node lifecycle log is not verifiable: {error}")
    finally:
        if sys.path and sys.path[0] == str(_physical("/usr/local/lib/ai-link", root)):
            sys.path.pop(0)
    return problems


def _name(lookup, identifier: int) -> str:
    try:
        entry = lookup(identifier)
    except KeyError:
        return str(identifier)
    return entry[0]


def verify_journal(path: Path, *, idle_lanes=(), require_idle_kz: bool = False, require_idle: bool = False) -> tuple[int, int]:
    """Replay one consistent read-only SQLite snapshot with this candidate.

    Do not construct ControlStore: its constructor migrates and chmods the DB.
    This checks hashes and transitions without changing or logging task data.
    """
    sys.path.insert(0, str(HERE.parent))
    from .ledger import segment_start, validate_record_shape
    from .state import project
    from .util import ZERO_HASH, hash_object, CONTROL_PROJECTION_VERSION

    path = path.absolute()
    if path.is_symlink() or not path.is_file():
        raise ValueError('journal must be an existing regular non-symlink file')
    connection = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
    try:
        connection.execute('PRAGMA query_only=ON')
        connection.execute('BEGIN')
        version = connection.execute('PRAGMA user_version').fetchone()[0]
        if not 0 <= version <= CONTROL_PROJECTION_VERSION:
            raise ValueError(f'unsupported control projection version {version}; '
                             f'this code supports {CONTROL_PROJECTION_VERSION}')
        columns = ('seq', 'event', 'event_id', 'task_id', 'idempotency_key',
                   'recorded_at', 'previous_record_sha256', 'record_sha256', 'payload')
        count = 0

        def verified():
            nonlocal count
            previous, start = ZERO_HASH, 1
            for row in connection.execute('SELECT ' + ','.join(columns) + ' FROM events ORDER BY seq'):
                record = dict(zip(columns, row))
                record['payload'] = json.loads(record['payload'])
                record['schema_version'] = 2  # Current SQLite event envelope, not packet schema.
                count += 1
                if count == 1:
                    start = segment_start(record)
                unsigned = {key: value for key, value in record.items() if key != 'record_sha256'}
                validate_record_shape(unsigned, historical=True)
                if (record['seq'] != start + count - 1 or record['previous_record_sha256'] != previous
                        or record['record_sha256'] != hash_object(unsigned)):
                    raise ValueError(f'journal chain/hash mismatch at record {count}')
                yield record
                previous = record['record_sha256']

        states = project(verified())
        # The old read-only API is used by existing upgrade tests. Production
        # callers pass their exact configured lane list.
        if require_idle_kz:
            legacy = settings(fixture_path(), test_mode=True)
            idle_lanes = legacy["local_lanes"].split(",")
        if idle_lanes or require_idle:
            busy = [f'{s.task_id} ({s.status})' for s in states.values()
                    if (require_idle or s.lane in idle_lanes) and not s.is_terminal]
            if busy:
                label = legacy["coordinator_host"].upper() if require_idle_kz else "Local coordinator"
                raise ValueError(f'{label} tasks must finish before installation: ' + ', '.join(busy))
        return count, len(states)
    finally:
        connection.close()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="verify-ai-link-control")
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--manifest", default=str(MANIFEST))
    parser.add_argument(
        "--source-only",
        action="store_true",
        help="validate the manifest without inspecting this machine",
    )
    parser.add_argument("--root", default="/", help=argparse.SUPPRESS)
    parser.add_argument('--journal', type=Path, help='only replay a SQLite journal read-only with this source')
    parser.add_argument('--require-idle-lanes', default='', help='comma-separated exact local lanes that must be idle')
    parser.add_argument('--require-idle', action='store_true', help='reject any unfinished task in the journal')
    args = parser.parse_args(argv)
    if args.journal is not None:
        try:
            records, tasks = verify_journal(args.journal, idle_lanes=tuple(filter(None, args.require_idle_lanes.split(","))),
                                            require_idle=args.require_idle)
        except Exception as error:
            print(f'journal incompatible: {type(error).__name__}: {error}', file=sys.stderr)
            return 1
        print(f'OK: journal records={records} tasks={tasks}')
        return 0

    manifest = Path(args.manifest)
    if not manifest.is_file():
        print(f"verify: no manifest at {manifest}", file=sys.stderr)
        return 64
    try:
        values = settings(args.profile)
        entries = deployment_rows(manifest, values)
    except (ManifestError, OSError, ValueError, KeyError) as error:
        print(f"verify: {error}", file=sys.stderr)
        return 64
    if args.source_only:
        # A manifest that names nothing, or names one thing twice, would pass
        # every later check by having nothing to check.
        targets = [row["target"] for row in entries]
        duplicates = sorted({name for name in targets if targets.count(name) > 1})
        if duplicates:
            print(f"verify: duplicate rows: {', '.join(duplicates)}", file=sys.stderr)
            return 64
        try:
            contract_problems = shared_node_contract(root=Path("/"), source_only=True)
        except (ManifestError, OSError) as error:
            print(f"verify: {error}", file=sys.stderr)
            return 64
        if contract_problems:
            print("verify: " + "; ".join(contract_problems), file=sys.stderr)
            return 64
        print(f"OK: {len(entries)} manifest row(s), well formed")
        return 0

    root = Path(args.root)
    failures = 0
    for row in entries:
        if row["target"] == str(SYSTEM_SERVED_LANES_PATH):
            problem = check_served_lanes(row, root, values)
        else:
            problem = check(row, root=root)
        if problem is None:
            print(f"ok      {row['kind']:<8} {row['target']}")
        else:
            failures += 1
            print(f"FAIL    {row['kind']:<8} {row['target']}: {problem}", file=sys.stderr)
    try:
        contract_problems = shared_node_contract(root=root, values=values)
    except (ManifestError, OSError) as error:
        contract_problems = [str(error)]
    for problem in contract_problems:
        failures += 1
        print(f"FAIL    contract {NODE_ROOT}: {problem}", file=sys.stderr)
    if failures:
        print(
            f"\n{failures} of {len(entries)} manifest row(s) do not match this machine.\n"
            "A partly applied boundary is not a smaller boundary.",
            file=sys.stderr,
        )
        return 1
    print(f"\nOK: {len(entries)} manifest row(s) match, running as uid {os.getuid()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
