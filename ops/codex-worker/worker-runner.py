#!/usr/bin/python3
"""Run one worker invocation with a hard process-tree timeout."""

from __future__ import annotations

import argparse
import ctypes
import errno
import functools
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import stat
import struct
import shutil
import tempfile
import threading
from pathlib import Path
from typing import NamedTuple


# Leave 60 seconds of the central 2700-second budget for bounded cleanup
# and result transport. Queue waiting consumes this same execution deadline.
TIMEOUT_SECONDS = 44 * 60
CAPACITY_WAIT_SECONDS = 300
CLEANUP_RESERVE_SECONDS = 60
CLEANUP_TIMEOUT_SECONDS = 10
CENSUS_INTERVAL_SECONDS = 1.0
GROUP_REAP_INTERVAL_SECONDS = 0.02
PROBE_TIMEOUT_SECONDS = 1.0
process: subprocess.Popen[bytes] | None = None
handling_signal = False
cleaning_up = False
received_signal = 0


class ProcessIdentity(NamedTuple):
    pid: int
    started: str


seen_descendants: set[ProcessIdentity] = set()
lease_members: set[ProcessIdentity] = set()
owned_lease = ""
lease_owner = ""
leader_identity: ProcessIdentity | None = None
observed_unique_ids: set[int] = set()
cleanup_root = os.environ.get("AI_LINK_WORKER_CLEANUP_ROOT") or os.environ.get("KZC_WORKER_CLEANUP_ROOT", "")
# Standalone entry points share this bootstrap before any adjacent code can run.
def private_settings(path, role, entry, public_validator=None):
    anchor = Path("/")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(anchor, directory_flags)
    try:
        for part in (*path.parent.relative_to(anchor).parts, None):
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("unsafe installation directory")
            if part is not None:
                if part == "..":
                    raise ValueError("invalid installation directory")
                child = os.open(part, directory_flags, dir_fd=fd)
                os.close(fd)
                fd = child

        def read_file(name, limit, exact_mode=True):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
                info = os.fstat(stream.fileno())
                mode = stat.S_IMODE(info.st_mode)
                if (info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or mode & 0o022
                        or (exact_mode and mode != 0o644)
                        or info.st_nlink != 1 or info.st_size > limit):
                    raise ValueError("unsafe installation file: " + name)
                data = stream.read(limit + 1)
                if len(data) > limit:
                    raise ValueError("oversized installation file: " + name)
                return data
        if public_validator is not None:
            return public_validator(read_file(path.name, 16384, exact_mode=False)), {}
        reader = {"__name__": "worker_profile"}
        exec(compile(read_file("worker-profile.py", 65536), "worker-profile.py", "exec"), reader)
        return reader["settings_for"](read_file(path.name, 16384), role, entry)
    finally:
        os.close(fd)


ENDPOINT_PROFILE = Path("/usr/local/libexec/ai-link/ai-link-codex-task.json")
entry = Path(__file__).absolute()
PROFILE = {}
if str(entry).endswith("/.local/libexec/worker-runner.py"):
    PROFILE, _ = private_settings(ENDPOINT_PROFILE, "runner", entry)
capacity_helper = PROFILE.get("capacity_helper") or str(Path(__file__).with_name("ai-link-provider-capacity"))
phase_times: dict[str, float] | None = None
exec_trace: threading.Thread | None = None

EXEC_PHASES = ("exec_start", "exec_validated", "exec_seeded", "exec_environment",
               "sandbox_launch", "sandbox_ready", "exec_exit")


def mark(phase: str) -> None:
    if phase_times is not None:
        phase_times.setdefault(phase, time.monotonic())


def read_exec_trace(fd: int) -> None:
    with os.fdopen(fd, encoding="ascii", errors="replace") as stream:
        for line in stream:
            phase = line.rstrip("\n")
            if phase in EXEC_PHASES:
                mark(phase)


def report_phases() -> None:
    assert phase_times is not None
    spans = (
        ("admission_probe", "admission_start", "admission_checked"),
        ("launch_registration", "launch_start", "launch_registered"),
        ("exec_startup", "launch_registered", "exec_start"),
        ("exec_validation", "exec_start", "exec_validated"),
        ("exec_seed", "exec_validated", "exec_seeded"),
        ("exec_environment", "exec_seeded", "exec_environment"),
        ("exec_dependencies", "exec_environment", "sandbox_launch"),
        ("sandbox_startup", "sandbox_launch", "sandbox_ready"),
        ("user_command", "sandbox_ready", "exec_exit"),
        ("exec_tmp_cleanup", "exec_exit", "cleanup_start"),
        ("cleanup_ps", "cleanup_start", "cleanup_snapshot"),
        ("cleanup_cwd", "cleanup_snapshot", "cleanup_cwd_done"),
        ("cleanup_lsof", "cleanup_lsof_start", "cleanup_lsof_done"),
        ("cleanup_members", "cleanup_cwd_done", "cleanup_release_start"),
        ("cleanup_release", "cleanup_release_start", "cleanup_release_done"),
        ("cleanup_reap", "cleanup_release_done", "cleanup_reap_done"),
        ("cleanup_cache", "cleanup_cache_start", "cleanup_cache_done"),
    )
    fields = [f"{name}={phase_times[end] - phase_times[start]:.3f}" for name, start, end in spans
              if start in phase_times and end in phase_times and phase_times[end] >= phase_times[start]]
    if fields:
        print("[heavy] runner-stages " + " ".join(fields), file=sys.stderr, flush=True)


def exec_supports_trace(path: Path) -> bool:
    if phase_times is None:
        return False
    # The profile names the installed executor; unprofiled test and legacy
    # layouts keep the adjacent-file rule under any of its generation names.
    if PROFILE.get("exec_helper"):
        if str(path) != PROFILE["exec_helper"]:
            return False
    elif (path.parent != Path(__file__).parent
            or path.name not in {"ai-link-worker-exec", "claude-worker-exec", "worker-exec"}):
        return False
    # Mixed installations are supported. An older executor would pass fd 9
    # all the way to the task instead of closing it at the sandbox boundary.
    marker = b"#!/bin/bash\n# KZC_WORKER_TIMING_FD=9\n"
    try:
        if not path.is_file():
            return False
        with path.open("rb") as source:
            return source.read(len(marker)) == marker
    except OSError:
        return False  # The regular exec path reports any launch failure.


def process_table(deadline: float | None = None, *,
                  pids: set[int] | None = None) -> dict[int, tuple[int, int, str]] | None:
    """Return pid -> (ppid, pgid, birth) in the shared cleanup helper's format."""
    fields = "pid=,ppid=,pgid=,lstart="
    argv = (["/bin/ps", "-p", ",".join(map(str, sorted(pids))), "-o", fields]
            if pids is not None else ["/bin/ps", "-axo", fields])
    try:
        result = subprocess.run(argv,
            check=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            timeout=min(PROBE_TIMEOUT_SECONDS, max(.001, deadline - time.monotonic())) if deadline else PROBE_TIMEOUT_SECONDS,
            env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    table: dict[int, tuple[int, int, str]] = {}
    for line in result.stdout.splitlines():
        fields = line.split(None, 3)
        if len(fields) != 4:
            continue
        try:
            pid, ppid, pgid = map(int, fields[:3])
        except ValueError:
            continue
        table[pid] = (ppid, pgid, fields[3].strip())  # ps pads lstart
    return table


@functools.lru_cache(maxsize=1)
def darwin_pid_queries():
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    children = libproc.proc_listchildpids
    members = libproc.proc_listpgrppids
    for query in (children, members):
        query.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_int)
        query.restype = ctypes.c_int
    info = libproc.proc_pidinfo
    info.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int)
    info.restype = ctypes.c_int
    return children, members, info


def darwin_process_lineage(identity: ProcessIdentity) -> tuple[int, int] | None:
    # PROC_PIDT_BSDINFOWITHUNIQID concatenates the 136-byte proc_bsdinfo
    # from sys/proc_info.h and the 56-byte proc_uniqidentifierinfo ABI.
    info = ctypes.create_string_buffer(136 + 56)
    try:
        _, _, probe = darwin_pid_queries()
        if probe(identity.pid, 18, 0, info, len(info)) != len(info):
            return None
    except (OSError, AttributeError):
        return None
    started, = struct.unpack_from("=Q", info, 120)  # pbi_start_tvsec
    if time.asctime(time.localtime(started)) != identity.started:
        return None  # PID replaced since the ps snapshot.
    # Skip the executable UUID to read the process and original parent's IDs.
    return struct.unpack_from("=QQ", info, 136 + 16)


def remember_descendant(identity: ProcessIdentity) -> None:
    if identity in seen_descendants:
        return
    seen_descendants.add(identity)
    if sys.platform == "darwin":
        lineage = darwin_process_lineage(identity)
        if lineage is not None:
            observed_unique_ids.add(lineage[0])


def query_pids(query, pid: int) -> set[int]:
    capacity = 64
    while True:
        buffer = (ctypes.c_int * capacity)()
        ctypes.set_errno(0)
        count = query(pid, buffer, ctypes.sizeof(buffer))
        error = ctypes.get_errno()
        if count < 0 or (count == 0 and error):
            code = error or errno.EIO
            raise OSError(code, os.strerror(code))
        if count < capacity:
            return set(buffer[:count])
        capacity *= 2


def runtime_census(deadline: float) -> None:
    """Discover the worker's group and descendants, then fence by PID and birth."""
    assert process is not None
    deadline = min(deadline, time.monotonic() + PROBE_TIMEOUT_SECONDS)
    if sys.platform != "darwin":
        table = process_table(deadline)
    else:
        try:
            children, members, _ = darwin_pid_queries()
            pids = {process.pid} | query_pids(members, process.pid)
            for identity in seen_descendants:
                try:
                    os.kill(identity.pid, 0)
                except ProcessLookupError:
                    continue
                except PermissionError:
                    pass
                pids.add(identity.pid)
            pending = list(pids)
            while pending and time.monotonic() < deadline:
                new_pids = query_pids(children, pending.pop()) - pids
                pids.update(new_pids)
                pending.extend(new_pids)
            pids.add(os.getpid())  # lease owner birth for persistence
            table = process_table(deadline, pids=pids)
        except (OSError, AttributeError):
            # Preserve detached-process discovery on a host that denies libproc.
            table = process_table(deadline)
    if table is not None:
        census_descendants(table)


def lease_directory(table: dict[int, tuple[int, int, str]]) -> int:
    """Open the owned slot and fence writes against lease/PID replacement."""
    birth = table.get(os.getpid())
    if birth is None:
        raise OSError("cannot verify capacity lease owner birth")
    expected = {"owner": lease_owner, "pid": str(os.getpid()),
                "start": hashlib.sha256(birth[2].encode()).hexdigest()}
    directory = os.open(owned_lease, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for field, value in expected.items():
            fd = os.open(field, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise OSError("invalid capacity lease identity file")
                try:
                    actual = os.read(fd, 512).decode("ascii").strip()
                except UnicodeError as error:
                    raise OSError("invalid capacity lease identity encoding") from error
                if actual != value:
                    raise OSError("capacity lease owner identity changed")
            finally:
                os.close(fd)
        return directory
    except BaseException:
        os.close(directory)
        raise


def remember_lease_members(table: dict[int, tuple[int, int, str]]) -> None:
    """Keep crash recovery in the existing lease, outside the task sandbox."""
    if not owned_lease:
        return
    members = seen_descendants | ({leader_identity} if leader_identity is not None else set())
    if members == lease_members:
        return
    payload = member_payload()
    directory = lease_directory(table)
    temporary = f".members.{os.getpid()}.{time.time_ns()}"
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            json.dump(payload, stream, sort_keys=True)
        os.replace(temporary, "members", src_dir_fd=directory, dst_dir_fd=directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.close(directory)
    lease_members.clear()
    lease_members.update(members)


def census_descendants(table: dict[int, tuple[int, int, str]], *, remember: bool = True) -> None:
    global leader_identity
    if process is None:
        return
    if leader_identity is None and process.pid in table:
        leader_identity = ProcessIdentity(process.pid, table[process.pid][2])
    leader_live = (leader_identity is not None and process.pid in table
                   and table[process.pid][2] == leader_identity.started)
    descendants = {process.pid} if leader_live else set()
    descendants.update(identity.pid for identity in seen_descendants
                       if identity.pid in table and table[identity.pid][2] == identity.started)
    changed = True
    while changed:
        changed = False
        for pid, (ppid, _pgid, started) in table.items():
            if (ppid in descendants or (leader_live and _pgid == process.pid)) and pid not in descendants:
                descendants.add(pid)
                remember_descendant(ProcessIdentity(pid, started))
                changed = True
    if remember:
        remember_lease_members(table)


def darwin_cwd_paths(table: dict, deadline: float) -> list[tuple[int, str]] | None:
    """Read kernel vnode cwd paths without asking lsof to walk the host's FDs."""
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    # proc_listpids(PROC_UID_ONLY) returns bytes, unlike proc_listchildpids.
    capacity = 256
    while time.monotonic() < deadline:
        pids = (ctypes.c_int * capacity)()
        size = ctypes.sizeof(pids)
        used = libproc.proc_listpids(4, os.getuid(), pids, size)
        if used <= 0 or used % ctypes.sizeof(ctypes.c_int):
            return None
        if used < size:
            break
        capacity *= 2
    else:
        return None
    selected = set(pids[:used // ctypes.sizeof(ctypes.c_int)])
    if os.getpid() not in selected:
        return None
    # sys/proc_info.h: proc_vnodepathinfo consists of cwd and root. Each
    # vnode_info_path has 152 bytes of vnode info followed by MAXPATHLEN.
    info = ctypes.create_string_buffer(2 * (152 + 1024))
    cwd_paths = []
    _, _, probe = darwin_pid_queries()
    # Only processes this job is known to have started may make the census
    # undecidable. Another process of the same uid (Codex, a browser) with a
    # deleted cwd, a zombie or an over-long path says nothing about this tree.
    known = {identity.pid for identity in seen_descendants}
    if leader_identity is not None:
        known.add(leader_identity.pid)
    for pid in selected.intersection(table):
        if time.monotonic() >= deadline:
            return None
        ctypes.set_errno(0)
        if probe(pid, 9, 0, info, len(info)) != len(info):
            if ctypes.get_errno() == errno.ESRCH:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    continue
                # A zombie has no cwd left to hold the tree open.
                if pid not in known:
                    continue
            return None
        path, terminator, _ = info.raw[152:1176].partition(b"\0")
        if not terminator or not path.startswith(b"/") or len(path) >= 1023:
            if pid not in known:
                continue
            return None
        cwd_paths.append((pid, os.fsdecode(path)))
    return cwd_paths


def census_cleanup_root_processes(table: dict[int, tuple[int, int, str]], deadline: float | None = None) -> bool:
    """Recover reparented normal build daemons still rooted in the job tree."""
    if not cleanup_root or not os.path.isabs(cleanup_root) or not os.path.isdir(cleanup_root):
        return True
    paths = None
    if sys.platform == "darwin" and deadline is not None:
        try:
            paths = darwin_cwd_paths(table, min(deadline, time.monotonic() + PROBE_TIMEOUT_SECONDS))
        except (OSError, AttributeError):
            pass
    if paths is None:
        # Runtime probes have a one-second budget. A terminal host-wide lsof
        # can take longer even for a no-op job. Reserve time for the helper.
        timeout = PROBE_TIMEOUT_SECONDS if deadline is None else min(3.0, max(.001, deadline - time.monotonic()))
        mark("cleanup_lsof_start")
        try:
            result = subprocess.run(
                ["/usr/sbin/lsof", "-nPl", "-a", "-u", str(os.getuid()), "-d", "cwd", "-Fn0"],
                check=False, capture_output=True, timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"worker cwd census failed: {error}", file=sys.stderr)
            return False
        finally:
            mark("cleanup_lsof_done")
        if result.returncode or result.stderr:
            print(f"worker cwd census failed: lsof rc={result.returncode}", file=sys.stderr)
            return False
        paths = []
        pid = None
        for field in result.stdout.split(b"\0"):
            line = os.fsdecode(field.lstrip(b"\n"))  # record separators precede the field tag
            if line.startswith("p") and line[1:].isdigit():
                pid = int(line[1:])
            elif line.startswith("n") and pid is not None:
                if not line[1:].startswith("/"):
                    print("worker cleanup: unresolved cwd in lsof snapshot", file=sys.stderr)
                    return False
                paths.append((pid, os.path.realpath(line[1:])))
    if deadline is not None:
        try:
            canary = (os.getpid(), os.path.realpath(os.getcwd()))
        except OSError as error:
            print(f"worker cleanup: cannot verify supervisor cwd: {error}", file=sys.stderr)
            return False
        if canary not in paths:
            print("worker cleanup: supervisor cwd missing from snapshot", file=sys.stderr)
            return False
    # The supervisor (and cache/endpoint ancestors) can share the disposable
    # cwd; root recovery must never turn them into cleanup targets.
    protected: set[int] = set()
    ancestor = os.getpid()
    while ancestor > 1 and ancestor not in protected:
        protected.add(ancestor)
        current = table.get(ancestor)
        if current is None:
            break
        ancestor = current[0]
    root = os.path.realpath(cleanup_root)
    for pid, cwd in paths:
        if cwd == root or cwd.startswith(root + os.sep):
            current = table.get(pid)
            if current is not None and pid not in protected and (process is None or pid != process.pid):
                remember_descendant(ProcessIdentity(pid, current[2]))
    return True


def census_reparented_children(table: dict[int, tuple[int, int, str]], deadline: float | None) -> bool:
    """Link orphans to the observed tree by their original parent IDs.

    A dead intermediary that was never observed has no surviving link. The
    cwd census covers those daemons when they stay inside the task directory.
    """
    if not observed_unique_ids:
        return True
    complete = True
    orphans: dict[int, list[tuple[ProcessIdentity, int]]] = {}
    for pid, (parent, _group, birth) in table.items():
        if parent != 1 or pid == os.getpid():
            continue
        if deadline is not None and time.monotonic() >= deadline:
            complete = False
            break
        identity = ProcessIdentity(pid, birth)
        lineage = darwin_process_lineage(identity)
        if lineage is not None:
            unique_id, original_parent_id = lineage
            orphans.setdefault(original_parent_id, []).append((identity, unique_id))
    pending = set(observed_unique_ids)
    while pending:
        for identity, unique_id in orphans.pop(pending.pop(), ()):
            seen_descendants.add(identity)
            if unique_id not in observed_unique_ids:
                observed_unique_ids.add(unique_id)
                pending.add(unique_id)
    return complete


def member_payload() -> dict:
    members = seen_descendants | ({leader_identity} if leader_identity else set())
    return {"version": 1, "members": [
        {"pid": identity.pid, "start": hashlib.sha256(identity.started.encode()).hexdigest(),
         **({"group": True, "born": identity.started} if identity == leader_identity else {})}
        for identity in sorted(members)
    ]}


def census_tree(deadline: float | None = None) -> tuple[dict[int, tuple[int, int, str]] | None, bool]:
    """Use one bounded ps snapshot per cleanup pass; unknown is never empty."""
    table = process_table(deadline)
    mark("cleanup_snapshot")
    if table is None:
        print("worker cleanup: process census unavailable", file=sys.stderr)
        return None, False
    complete = census_cleanup_root_processes(table, deadline)
    mark("cleanup_cwd_done")
    if not census_reparented_children(table, deadline):
        print("worker cleanup: orphan census exceeded its deadline", file=sys.stderr)
        complete = False
    census_descendants(table, remember=False)
    try:
        remember_lease_members(table)
    except OSError as error:
        print(f"worker cleanup: cannot persist lease members: {error}", file=sys.stderr)
        # Still signal the known tree during cleanup, but keep its lease until
        # persistence and process disappearance are both confirmed.
        complete = False
    return table, complete


def cleanup_group() -> bool:
    """Heavy and Codex use the capacity helper's single bounded cleanup policy."""
    deadline = time.monotonic() + CLEANUP_TIMEOUT_SECONDS
    complete = True
    if process is not None:
        process.poll()  # Reap a dead leader before the helper's census.
        _table, complete = census_tree(deadline)
    mark("cleanup_release_start")
    try:
        if owned_lease and complete:
            release_capacity(deadline)
        elif process is not None:
            with tempfile.NamedTemporaryFile(mode="w", encoding="ascii") as members:
                json.dump(member_payload(), members)
                members.flush()
                subprocess.run([capacity_helper, "cleanup", "--members", members.name],
                               check=True, timeout=max(.001, deadline - time.monotonic()))
        mark("cleanup_release_done")
        if process is not None:
            process.wait(timeout=max(.001, deadline - time.monotonic()))
            # The helper ignores zombies; reap our leader, then let init reap
            # orphaned group members before reporting the group gone.
            while True:
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    break
                if time.monotonic() >= deadline:
                    print("worker cleanup: process group survived reaping deadline", file=sys.stderr)
                    return False
                time.sleep(min(GROUP_REAP_INTERVAL_SECONDS, max(0, deadline - time.monotonic())))
        mark("cleanup_reap_done")
        return complete  # An incomplete census retains its lease for recovery.
    except (OSError, subprocess.SubprocessError) as error:
        print(f"worker cleanup failed: {error}", file=sys.stderr)
        return False


def remove_review_directory() -> None:
    root = Path(cleanup_root)
    review_root = Path(PROFILE.get("worker_root") or os.environ.get("AI_LINK_WORKER_ROOT")
                       or Path.home() / ".local/share/ai-link-worker") / "codex-review"
    if not review_root.is_absolute() or ".." in review_root.parts:
        return
    if root.parent == review_root and root.is_dir() and not root.is_symlink():
        shutil.rmtree(root)


def handle_signal(signum: int, _frame: object) -> None:
    global handling_signal, received_signal
    if not received_signal:
        received_signal = signum
    if handling_signal or cleaning_up:
        return
    handling_signal = True
    # main's finally owns tree cleanup and the lease, including interruption
    # between admission and Popen.
    raise SystemExit(128 + signum)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(usage="ai-link-worker-runner.py [OPTIONS] -- COMMAND [ARG ...]")
    parser.add_argument("--capacity-helper")
    parser.add_argument("--capacity-owner")
    parser.add_argument("--budget-seconds", type=float, default=TIMEOUT_SECONDS + CLEANUP_RESERVE_SECONDS)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command[:1] == ["--"]:
        args.command = args.command[1:]
    if not args.command:
        parser.error("command is required")
    if bool(args.capacity_helper) != bool(args.capacity_owner):
        parser.error("capacity helper and owner must be specified together")
    if not 0 < args.budget_seconds <= 2700:
        parser.error("budget must be greater than zero and at most 2700 seconds")
    return args


def acquire_capacity(args: argparse.Namespace, deadline: float) -> None:
    global owned_lease, lease_owner
    wait = min(CAPACITY_WAIT_SECONDS, max(0, deadline - time.monotonic()))
    admitted = subprocess.run(
        [args.capacity_helper, "claim", args.capacity_owner, str(os.getpid()), "--wait", str(wait)],
        check=True, stdout=subprocess.PIPE, text=True, timeout=wait + 10,
    )
    lease = admitted.stdout.strip()
    if not lease:
        raise RuntimeError("capacity helper returned no lease")
    owned_lease, lease_owner = lease, args.capacity_owner
    lease_members.clear()


def release_capacity(deadline: float) -> None:
    global owned_lease
    subprocess.run(
        [capacity_helper, "release", owned_lease, lease_owner, str(os.getpid()), "--cleanup"],
        check=True, timeout=max(.001, deadline - time.monotonic()),
    )
    owned_lease = ""
    lease_members.clear()


def launch_process(command: list[str]) -> None:
    global process, leader_identity, exec_trace
    # If the supervisor dies between fork and registration, EOF makes the
    # child exit without starting task work. The registered pid survives exec.
    read_fd, write_fd = os.pipe()
    trace_read = trace_write = -1
    env = dict(os.environ)
    env.pop("KZC_WORKER_TIMING", None)
    try:
        pass_fds = (read_fd,)
        if exec_supports_trace(Path(command[0])):
            trace_read, trace_write = os.pipe()
            pass_fds += (trace_write,)
        # Privileged shell mode ignores BASH_ENV and imported shell functions;
        # no user code runs prior to the persisted birth/EOF handshake.
        # Only the two numeric descriptors from os.pipe() enter eval.
        launcher = '''
            IFS= read -r -n 1 -u "$1" ready && [[ "$ready" == 1 ]] || exit 70
            eval "exec $1<&-"
            if [[ "$2" != -1 ]]; then
                if [[ "$2" != 9 ]]; then
                    exec 9>&"$2"
                    eval "exec $2>&-"
                fi
                export KZC_WORKER_TIMING=1
            fi
            shift 2
            exec "$@"
        '''
        process = subprocess.Popen(["/bin/bash", "-p", "-c", launcher, "worker launch",
                                    str(read_fd), str(trace_write), *command],
                                   start_new_session=True, pass_fds=pass_fds, env=env)
        os.close(read_fd)
        read_fd = -1
        if trace_read >= 0:
            exec_trace = threading.Thread(target=read_exec_trace, args=(trace_read,), daemon=True)
            exec_trace.start()
            trace_read = -1
        table = process_table(pids={os.getpid(), process.pid})
        if table is None or process.pid not in table:
            raise RuntimeError("cannot register worker birth in its capacity lease")
        leader_identity = ProcessIdentity(process.pid, table[process.pid][2])
        if sys.platform == "darwin":
            lineage = darwin_process_lineage(leader_identity)
            if lineage is not None:
                observed_unique_ids.add(lineage[0])
        remember_lease_members(table)
        mark("launch_registered")
        os.write(write_fd, b"1")
    finally:
        for fd in (read_fd, write_fd, trace_read, trace_write):
            if fd >= 0:
                os.close(fd)


def main() -> int:
    global process, cleaning_up, owned_lease, lease_owner, capacity_helper, phase_times
    args = parse_args()
    capacity_helper = args.capacity_helper or capacity_helper
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, handle_signal)
    rc = 70
    command_started = None
    heavy = bool(args.capacity_owner and "heavy-worker:" in args.capacity_owner)
    phase_times = {} if heavy else None
    gate_start = os.environ.pop("KZC_GATE_START_NS", "")
    if heavy and gate_start.isascii() and gate_start.isdigit() and len(gate_start) <= 20:
        elapsed = (time.time_ns() - int(gate_start)) / 1e9
        if elapsed >= 0:
            print(f"[heavy] gate-to-runner={elapsed:.3f}s", file=sys.stderr, flush=True)
    deadline = time.monotonic() + max(0, args.budget_seconds - CLEANUP_RESERVE_SECONDS)
    try:
        if time.monotonic() >= deadline:
            return 124
        if args.capacity_helper:
            # Inheritance is verified by the host helper using process ancestry.
            mark("admission_start")
            inherited = subprocess.run(
                [args.capacity_helper, "inherited", str(os.getpid())],
                check=False, stdout=subprocess.PIPE, text=True,
                timeout=PROBE_TIMEOUT_SECONDS * 5,
            )
            mark("admission_checked")
            if inherited.returncode not in (0, 1):
                return inherited.returncode
            if inherited.returncode == 0 and not inherited.stdout.strip():
                raise RuntimeError("capacity helper returned no inherited lease")
            if inherited.returncode != 0:
                queued = time.monotonic()
                try:
                    acquire_capacity(args, deadline)
                except subprocess.CalledProcessError as error:
                    return error.returncode
                if "heavy-worker:" in args.capacity_owner:
                    # The worker adapter copies this exact line into its journal as
                    # t_wait_pool; Codex and review tasks never see it.
                    print(f"[heavy] pool-wait={time.monotonic() - queued:.1f}s",
                          file=sys.stderr, flush=True)
        if time.monotonic() >= deadline:
            return 124
        if heavy:
            command_started = time.monotonic()
            mark("launch_start")
        launch_process(args.command)
        while (result := process.poll()) is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print("heavy job exceeded total queue and runtime budget", file=sys.stderr)
                rc = 124
                break
            try:
                rc = process.wait(timeout=min(CENSUS_INTERVAL_SECONDS, remaining))
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() < deadline:
                    runtime_census(deadline)
        else:
            rc = result
    finally:
        cleaning_up = True
        cleanup_started = time.monotonic() if heavy else 0.0
        mark("cleanup_start")
        clean = cleanup_group()
        if not clean:
            print("worker process-tree cleanup incomplete", file=sys.stderr)
            rc = rc or 70
        if clean:
            remove_review_directory()
            cache_fd = os.environ.get("AI_LINK_WORKER_CACHE_FD") or os.environ.get("PRO_WORKER_CACHE_FD")
            if process is not None and cache_fd:
                mark("cleanup_cache_start")
                helper = PROFILE.get("cache_helper") or str(Path(__file__).resolve().with_name("ai-link-worker-cache"))
                project = os.environ.get("AI_LINK_WORKER_CACHE_WRAPPED") or os.environ["PRO_WORKER_CACHE_WRAPPED"]
                try:
                    subprocess.run([helper, "finish", project],
                                   env=dict(os.environ, AI_LINK_WORKER_SCHEDULE_PRUNE="1",
                                            PRO_WORKER_SCHEDULE_PRUNE="1"),
                                   pass_fds=(int(cache_fd),), check=False,
                                   timeout=CLEANUP_TIMEOUT_SECONDS)
                except (OSError, subprocess.SubprocessError) as error:
                    print(f"worker cache cleanup deferred: {error}", file=sys.stderr)
                mark("cleanup_cache_done")
        if heavy:
            if exec_trace is not None:
                exec_trace.join(timeout=.02)
            report_phases()
            command_elapsed = cleanup_started - command_started if command_started is not None else 0.0
            print(f"[heavy] runner-times command={command_elapsed:.3f} "
                  f"cleanup={time.monotonic() - cleanup_started:.3f}", file=sys.stderr, flush=True)
    return (128 + received_signal) if received_signal else rc


if __name__ == "__main__":
    raise SystemExit(main())
