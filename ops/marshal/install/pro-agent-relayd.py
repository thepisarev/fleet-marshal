#!/usr/bin/env python3
"""Root-owned macOS family relay with kernel-bound managed/manual sessions.

The Codex provider never receives a family bearer or the SSH identity used to
reach the coordinator.  A signed endpoint start reserves a managed token here, then binds it
to one stopped provider PID before that provider is resumed.  Ordinary manual
sessions use the stable socket and are bound to their kernel session leader on
their first standing-root response.  Both paths forward only canonical
``agent_protocol`` frames through one root-configured fixed argv.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import errno
import hashlib
import hmac
import importlib
import json
import os
import re
import secrets
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import syslog
import threading
import time
import uuid
from contextlib import contextmanager
from concurrent.futures import Future, TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

# The installer binds this standalone program to its package generation.
PACKAGE_NAME = "fleet_marshal"
if PACKAGE_NAME not in ("ai_link", "fleet_marshal"):
    raise ImportError(f"unsupported relay package name: {PACKAGE_NAME}")
_source_root = Path(__file__).resolve().parent.parent
if _source_root.name == "libexec":
    _source_root = _source_root.parent / "lib/ai-link"
elif not (_source_root / PACKAGE_NAME).is_dir():
    _source_root = Path("/usr/local/lib/ai-link")
_package_dir = _source_root / PACKAGE_NAME
if _package_dir.is_symlink() or not (_package_dir / "__init__.py").is_file():
    raise ImportError(f"missing physical relay package: {_package_dir}")
sys.dont_write_bytecode = True
sys.path.insert(0, str(_source_root))

if PACKAGE_NAME == "ai_link":
    from ai_link.agent_protocol import (
        ATTEMPT_RESULT, ATTEMPTS_SHADOW,
        MAX_REQUEST_BYTES,
        MAX_RESPONSE_BYTES,
        build_request,
        parse_request,
    )
    from ai_link.codex_records import expire_managed_reservations
    from ai_link.errors import AiLinkError, UnavailableError
    from ai_link.investigator import PROFILES, READ_PROFILES, WRITE_PROFILES, validate_model
    from ai_link.node_books import NodeBooks, ProcessInfo as _ProcessInfo, publish
    from ai_link.util import TASK_ID_RE, canonical_json, sha256
else:
    from fleet_marshal.agent_protocol import (
        ATTEMPT_RESULT, ATTEMPTS_SHADOW,
        MAX_REQUEST_BYTES,
        MAX_RESPONSE_BYTES,
        build_request,
        parse_request,
    )
    from fleet_marshal.codex_records import expire_managed_reservations
    from fleet_marshal.errors import AiLinkError, UnavailableError
    from fleet_marshal.investigator import PROFILES, READ_PROFILES, WRITE_PROFILES, validate_model
    from fleet_marshal.node_books import NodeBooks, ProcessInfo as _ProcessInfo, publish
    from fleet_marshal.util import TASK_ID_RE, canonical_json, sha256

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



def _test_endpoint_identity() -> tuple[str, str, str]:
    """Load the private checkout's fixture for in-process compatibility tests."""
    fixture = Path(__file__).resolve().parent / "private/mac-node.json"
    if __name__ != "__main__" and fixture.is_file():
        value = json.loads(fixture.read_text(encoding="utf-8"))
        return value["host_id"], value["family_principal"], value["manual_session_domain"]
    return "mac-node", "codex@mac-node", "mac-node-manual-v1"


DEFAULT_HOST_ID, DEFAULT_FAMILY_PRINCIPAL, DEFAULT_MANUAL_DOMAIN = _test_endpoint_identity()
DEFAULT_CONFIG = Path("/usr/local/etc/ai-link/agent-relay.json")
DEFAULT_STORE = Path("/usr/local/var/db/ai-link/agent-relay.sqlite3")
DEFAULT_MANUAL_SOCKET = Path("/usr/local/var/run/ai-link-agent/agent.sock")
DEFAULT_REGISTER_SOCKET = Path("/usr/local/var/run/ai-link-agent/register.sock")
DEFAULT_MANAGED_SOCKET_ROOT = Path("/usr/local/var/run/ai-link-agent/tasks")
MAX_REGISTER_BYTES = 2 * 1024 * 1024
MAX_BINDINGS = 64
LOCAL_FRAME_TIMEOUT = 10.0
STOP = threading.Event()


def kernel_boot_identity() -> bytes:
    """Kernel boot UUID, independent of wall clock, timezone and relay restarts."""
    try:
        if sys.platform == "darwin":
            result = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"],
                capture_output=True, text=True, timeout=5, check=True,
            )
            value = result.stdout.strip()
        else:
            value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        parsed = uuid.UUID(value)
        if parsed.int == 0 or str(parsed) != value.lower():
            raise ValueError("invalid boot UUID")
        return str(parsed).encode("ascii")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise AiLinkError("kernel boot identity unavailable") from error


@dataclass(frozen=True)
class RelayConfig:
    gateway_command: tuple[str, ...]
    endpoint_verifier: Path
    endpoint_tasks_root: Path
    endpoint_uid: int
    manual_uid: int
    host_id: str = DEFAULT_HOST_ID
    family_principal: str = DEFAULT_FAMILY_PRINCIPAL
    manual_session_domain: str = DEFAULT_MANUAL_DOMAIN


def _safe_absolute(value: Any, field: str) -> Path:
    if not isinstance(value, str):
        raise AiLinkError(f"{field} must be a path")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise AiLinkError(f"{field} must be an absolute lexical path")
    return path


def load_config(path: Path, *, allow_current_owner: bool = False) -> RelayConfig:
    """Load exact root authority; development tests may allow their own UID."""
    if path.is_symlink():
        raise AiLinkError("relay config is symlinked")
    info = path.stat()
    allowed_owners = {0}
    if allow_current_owner:
        allowed_owners.add(os.geteuid())
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in allowed_owners
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise AiLinkError("relay config must be a private root-owned regular file")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise AiLinkError("relay config is not JSON") from error
    expected = {
        "schema_version",
        "gateway_command",
        "endpoint_verifier",
        "endpoint_tasks_root",
        "endpoint_uid",
        "manual_uid",
        "host_id",
        "family_principal",
        "manual_session_domain",
    }
    if not isinstance(value, dict) or set(value) != expected:
        raise AiLinkError("relay config fields are not exact")
    command = value["gateway_command"]
    if (
        value["schema_version"] != 2
        or not isinstance(command, list)
        or not command
        or len(command) > 24
        or any(not isinstance(item, str) or not item or len(item) > 1024 for item in command)
        or not Path(command[0]).is_absolute()
    ):
        raise AiLinkError("relay gateway command is malformed")
    for field in ("endpoint_uid", "manual_uid"):
        if isinstance(value[field], bool) or not isinstance(value[field], int) or value[field] < 1:
            raise AiLinkError(f"relay {field} is malformed")
    for field in ("host_id", "family_principal", "manual_session_domain"):
        token = value[field]
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_@.:-]{1,255}", token):
            raise AiLinkError(f"relay {field} is malformed")
    return RelayConfig(
        gateway_command=tuple(command),
        endpoint_verifier=_safe_absolute(value["endpoint_verifier"], "endpoint_verifier"),
        endpoint_tasks_root=_safe_absolute(value["endpoint_tasks_root"], "endpoint_tasks_root"),
        endpoint_uid=value["endpoint_uid"],
        manual_uid=value["manual_uid"],
        host_id=value["host_id"],
        family_principal=value["family_principal"],
        manual_session_domain=value["manual_session_domain"],
    )


_libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True) if sys.platform == "darwin" else None
if _libproc is not None:
    _libproc.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    _libproc.proc_pidinfo.restype = ctypes.c_int
    _libproc.proc_listchildpids.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    _libproc.proc_listchildpids.restype = ctypes.c_int


def _native_process(pid: int) -> _ProcessInfo:
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid < 2**31:
        raise AiLinkError("invalid process pid")
    info = _ProcessInfo()
    size = ctypes.sizeof(info)
    ctypes.set_errno(0)
    if size != 136 or _libproc.proc_pidinfo(pid, 3, 0, ctypes.byref(info), size) != size:
        raise AiLinkError(f"kernel process identity is unavailable (errno {ctypes.get_errno()})")
    if info.pid != pid or not info.seconds:
        raise AiLinkError("kernel process identity differs")
    return info


def process_start(pid: int) -> str:
    if _libproc is not None:
        # Preserve the existing LC_ALL=C ps lstart identity, including seconds
        # resolution, so live bindings survive a rolling daemon replacement.
        try:
            value = time.asctime(time.localtime(_native_process(pid).seconds)).encode("ascii")
        except (OverflowError, OSError, ValueError) as error:
            raise AiLinkError("kernel process start is invalid") from error
        return hashlib.sha256(value).hexdigest()
    completed = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", "lstart="],
        capture_output=True,
        check=False,
        timeout=5,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    value = completed.stdout.strip()
    if completed.returncode or not value:
        raise AiLinkError("process is absent")
    return hashlib.sha256(value).hexdigest()


def process_parent(pid: int) -> int:
    if _libproc is not None:
        return int(_native_process(pid).ppid)
    completed = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", "ppid="],
        capture_output=True,
        check=False,
        timeout=5,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    value = completed.stdout.strip()
    if completed.returncode or not value.isdigit():
        raise AiLinkError("process parent is unavailable")
    return int(value)


def provider_alive(pid: int, start: str) -> bool:
    if pid < 1:
        raise AiLinkError("invalid provider pid")
    try:
        return process_start(pid) == start
    except AiLinkError:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        raise  # A failed ps with an existing PID is unknown, not exit.


def process_uid(pid: int) -> int:
    if _libproc is not None:
        return int(_native_process(pid).uid)
    completed = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", "uid="],
        capture_output=True,
        check=False,
        timeout=5,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    value = completed.stdout.strip()
    if completed.returncode or not value.isdigit():
        raise AiLinkError("process uid is unavailable")
    return int(value)


def peer_credentials(connection: socket.socket) -> tuple[int, int, int]:
    if hasattr(socket, "SO_PEERCRED"):
        import struct

        raw = connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        return tuple(int(item) for item in struct.unpack("3i", raw))
    try:
        # Darwin LOCAL_PEERPID.  CPython does not expose getpeereid on every
        # supported macOS, so the root daemon resolves that kernel PID's UID
        # through the kernel and applies the same PID/start fence used everywhere
        # else. A caller cannot select either value.
        raw = connection.getsockopt(0, 2, 4)
        pid = int.from_bytes(raw, sys.byteorder, signed=True)
        return pid, process_uid(pid), -1
    except OSError as error:
        raise AiLinkError("kernel Unix peer identity is unavailable") from error


def descendant(pid: int, root_pid: int, root_start: str) -> bool:
    current = pid
    seen: set[int] = set()
    for _ in range(64):
        if current < 1 or current in seen:
            return False
        seen.add(current)
        if current == root_pid:
            try:
                return process_start(current) == root_start
            except AiLinkError:
                return False
        try:
            current = process_parent(current)
        except AiLinkError:
            return False
    return False


def session_identity(pid: int) -> tuple[int, str]:
    try:
        sid = os.getsid(pid)
    except OSError as error:
        raise AiLinkError("peer session is unavailable") from error
    return sid, process_start(sid)


def process_audit_session(pid: int) -> int:
    """Return Darwin's unforgeable audit-session id for a managed process."""
    if sys.platform != "darwin":
        raise AiLinkError("managed process audit sessions require Darwin")
    # Source tests run the daemon as the invoking user. Production main()
    # requires root, which uses audit_get_pinfo for an arbitrary provider PID.
    if os.geteuid() != 0:
        # Test-root fixtures launch the provider below this process and cannot
        # query another PID with libbsm.  Read this process's kernel token; the
        # fixture child inherits the same audit session exactly as production.
        left, right = socket.socketpair()
        try:
            return peer_audit_session(left)
        finally:
            left.close()
            right.close()

    class AuditMask(ctypes.Structure):
        _fields_ = [("success", ctypes.c_uint32), ("failure", ctypes.c_uint32)]

    class AuditTerm(ctypes.Structure):
        _fields_ = [("port", ctypes.c_uint32), ("machine", ctypes.c_uint32)]

    class AuditPinfo(ctypes.Structure):
        _fields_ = [
            ("pid", ctypes.c_int32),
            ("auid", ctypes.c_uint32),
            ("mask", AuditMask),
            ("term", AuditTerm),
            ("asid", ctypes.c_int32),
        ]

    library = ctypes.CDLL("/usr/lib/libbsm.dylib", use_errno=True)
    library.audit_get_pinfo.argtypes = [ctypes.POINTER(AuditPinfo), ctypes.c_size_t]
    library.audit_get_pinfo.restype = ctypes.c_int
    value = AuditPinfo()
    value.pid = pid
    if library.audit_get_pinfo(ctypes.byref(value), ctypes.sizeof(value)) != 0:
        raise AiLinkError("managed provider audit session is unavailable")
    if value.pid != pid or value.asid <= 0:
        raise AiLinkError("managed provider audit session is malformed")
    return int(value.asid)


def peer_audit_session(connection: socket.socket) -> int:
    """Read the peer's kernel audit token; fork/setsid cannot change its ASID."""
    if sys.platform != "darwin":
        raise AiLinkError("manual relay audit sessions require Darwin")
    try:
        raw = connection.getsockopt(0, 0x006, 32)  # SOL_LOCAL/LOCAL_PEERTOKEN
        fields = struct.unpack("=8I", raw)
    except (OSError, struct.error) as error:
        raise AiLinkError("kernel peer audit token is unavailable") from error
    audit_session = int(fields[6])
    if audit_session <= 0:
        raise AiLinkError("kernel peer audit session is malformed")
    return audit_session


def live_audit_sessions(uid: int) -> set[int]:
    """Return exact live Darwin audit sessions for one installed account.

    This is used only when the manual binding capacity guard is full. A failed
    inventory or an audit lookup for a still-live process is an error, never a
    reason to reap authority state. Fork/setsid cannot change an audit session.
    """
    if sys.platform != "darwin" or uid < 1:
        raise AiLinkError("manual audit-session inventory is unavailable")
    completed = subprocess.run(
        ["/bin/ps", "-axo", "pid=,uid="],
        capture_output=True,
        check=False,
        timeout=10,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    if completed.returncode:
        raise AiLinkError("manual audit-session inventory failed")
    sessions: set[int] = set()
    try:
        lines = completed.stdout.decode("ascii", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise AiLinkError("manual audit-session inventory is malformed") from error
    for raw in lines:
        fields = raw.split()
        if len(fields) != 2 or not all(field.isdigit() for field in fields):
            raise AiLinkError("manual audit-session inventory is malformed")
        pid, owner = (int(field) for field in fields)
        if owner != uid:
            continue
        try:
            sessions.add(process_audit_session(pid))
        except AiLinkError:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                # The exact process from the trusted ps snapshot exited. It
                # cannot create a new descendant after disappearing.
                continue
            except PermissionError as error:
                raise AiLinkError(
                    "manual audit-session liveness cannot be proved"
                ) from error
            raise AiLinkError("live process audit session cannot be proved")
    return sessions


_managed_inventory_lock = threading.Lock()
_managed_inventory_pending = None


def _retire_managed_inventory(pending: Future) -> None:
    global _managed_inventory_pending
    with _managed_inventory_lock:
        if _managed_inventory_pending is pending:
            _managed_inventory_pending = None


def managed_process_inventory() -> bytes:
    """Coalesce overlapping scans only; never cache an old process snapshot."""
    global _managed_inventory_pending
    with _managed_inventory_lock:
        leader = _managed_inventory_pending is None
        if leader:
            _managed_inventory_pending = Future()
        pending = _managed_inventory_pending
    if not leader:
        try:
            return pending.result(timeout=6)
        except FutureTimeout as error:
            raise AiLinkError("managed provider process inventory timed out") from error
    try:
        completed = subprocess.run(
            ["/bin/ps", "-axo", "pid=,ppid=,uid="],
            capture_output=True, check=False, timeout=5,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
        if completed.returncode:
            raise AiLinkError("managed provider process inventory is unavailable")
    except BaseException as error:
        _retire_managed_inventory(pending)
        pending.set_exception(error)
        raise
    _retire_managed_inventory(pending)
    pending.set_result(completed.stdout)
    return completed.stdout


def _native_children(pid: int) -> list[int]:
    # libproc returns a count of PIDs, not bytes. Retry a full buffer since
    # another child may have appeared while the kernel copied the list.
    size = 16
    while size <= 1 << 20:
        children = (ctypes.c_int * size)()
        ctypes.set_errno(0)
        count = _libproc.proc_listchildpids(pid, children, ctypes.sizeof(children))
        error = ctypes.get_errno()
        if count <= 0 and error == errno.ESRCH:
            return []  # Parent exited between the identity and child probes.
        if count < 0 or (count == 0 and error):
            raise AiLinkError("managed child process inventory is unavailable")
        if count < size:
            return children[:count]
        size *= 2
    raise AiLinkError("managed child process inventory is too large")


def _native_owned_tree(root_pid: int, uid: int) -> set[int]:
    owned: set[int] = set()
    visited: set[int] = set()
    pending = [(root_pid, 0, 0)]
    while pending:
        pid, expected_parent, depth = pending.pop()
        if pid in visited:
            continue
        visited.add(pid)
        try:
            info = _native_process(pid)
        except AiLinkError:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                continue
            raise
        if expected_parent and info.ppid != expected_parent:
            continue
        if info.uid == uid:
            owned.add(pid)
        if depth < 63:
            pending.extend((child, pid, depth + 1) for child in _native_children(pid))
    return owned


def _ps_owned_tree(root_pid: int, uid: int) -> set[int]:
    inventory = managed_process_inventory()
    parents: dict[int, int] = {}
    owned: set[int] = set()
    for raw in inventory.decode("ascii", "strict").splitlines():
        fields = raw.split()
        if len(fields) != 3 or not all(field.isdigit() for field in fields):
            raise AiLinkError("managed provider process inventory is malformed")
        pid, parent, process_owner = (int(field) for field in fields)
        parents[pid] = parent
        if process_owner == uid:
            owned.add(pid)

    def below(candidate: int) -> bool:
        current = candidate
        seen: set[int] = set()
        for _ in range(64):
            if current == root_pid:
                return True
            if current < 1 or current in seen:
                return False
            seen.add(current)
            current = parents.get(current, 0)
        return False

    return {pid for pid in owned if below(pid)}


def managed_descendant_sessions(
    root_pid: int, root_start: str, uid: int
) -> set[tuple[int, str]]:
    """Snapshot session identities below one live managed provider tree."""
    if process_start(root_pid) != root_start:
        raise AiLinkError("managed provider process was replaced")
    if _libproc is not None:
        owned = _native_owned_tree(root_pid, uid)
    else:
        owned = _ps_owned_tree(root_pid, uid)
    if process_start(root_pid) != root_start:
        raise AiLinkError("managed provider process was replaced during inventory")
    sessions: set[tuple[int, str]] = set()
    seen_sessions: set[int] = set()
    for pid in owned:
        try:
            sid = os.getsid(pid)
            if sid in seen_sessions:
                continue
            start = process_start(sid)
            # The tree may change during a native walk. Fence the candidate
            # before recording a new session from a possibly recycled PID.
            if _libproc is not None and (
                not descendant(pid, root_pid, root_start)
                or process_uid(pid) != uid or os.getsid(pid) != sid
            ):
                continue
            sessions.add((sid, start))
            seen_sessions.add(sid)
        except (AiLinkError, OSError):
            # A process can disappear between inventory and its session lookup.
            continue
    return sessions


def _read_line(connection: socket.socket, maximum: int, *, deadline: float | None = None) -> bytes:
    value = bytearray()
    while len(value) <= maximum:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AiLinkError("relay frame deadline expired")
            connection.settimeout(remaining)
        chunk = connection.recv(min(65536, maximum + 1 - len(value)))
        if not chunk:
            break
        value.extend(chunk)
        if b"\n" in chunk:
            line, trailing = bytes(value).split(b"\n", 1)
            if trailing:
                raise AiLinkError("relay frame has trailing bytes")
            return line + b"\n"
    raise AiLinkError("relay frame is absent, unterminated or oversized")


def _send_local(connection: socket.socket, response: bytes) -> None:
    # sendall applies the timeout to the entire frame. Give it a fresh budget
    # even if the last read used almost all of its deadline.
    try:
        connection.settimeout(LOCAL_FRAME_TIMEOUT)
        connection.sendall(response)
    except OSError:
        pass


def _response(value: dict[str, Any]) -> bytes:
    raw = canonical_json(value) + b"\n"
    if len(raw) > MAX_RESPONSE_BYTES + 1:
        raise AiLinkError("relay response exceeds its protocol bound")
    return raw


def standing_request_sha256(raw: bytes) -> str:
    """Hash exact standing intent while allowing a fresh transport request id."""
    request = parse_request(raw)
    body = request.get("request")
    intent = body.get("intent") if isinstance(body, dict) else None
    if (
        request.get("op") != "submit_prepared"
        or not isinstance(intent, dict)
        or intent.get("standing_root") is not True
        or intent.get("parent_task_id") is not None
    ):
        raise AiLinkError("manual standing retry shape is invalid")
    return sha256(canonical_json(intent))


def inject_server_session_namespace(raw: bytes, namespace: str) -> bytes:
    """Add root-relay authority context that a provider cannot supply."""
    request = parse_request(raw)
    if request.get("server_session_namespace") is not None:
        raise AiLinkError("provider cannot supply a server session namespace")
    if (
        not isinstance(namespace, str)
        or len(namespace) != 64
        or any(character not in "0123456789abcdef" for character in namespace)
    ):
        raise AiLinkError("root relay session namespace is malformed")
    request["server_session_namespace"] = namespace
    return canonical_json(request) + b"\n"


#: Root-private directory for the reusable SSH master to the family gateway.
RELAY_MUX_DIR = Path("/var/run/ai-link-mux")
RELAY_MUX_PERSIST_SECONDS = 120
#: ControlPersist limits idle time, so a busy master can outlive that timeout
#: even if transport keepalives succeed while session traffic stalls. Once
#: the master reaches this age, new sessions use a fresh connection and
#: existing sessions can finish.
RELAY_MUX_MAX_AGE_SECONDS = 600


def relay_mux_dir_ready() -> bool:
    """Create or accept only a private directory owned by this process."""
    try:
        os.mkdir(RELAY_MUX_DIR, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return False
    try:
        info = os.lstat(RELAY_MUX_DIR)
    except OSError:
        return False
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not stat.S_IMODE(info.st_mode) & 0o077
    )


def relay_mux_socket(command: tuple[str, ...]) -> Path:
    """One socket per exact argv: a changed key, pin or target never shares it.

    Short on purpose: Darwin limits a socket path to 104 bytes and OpenSSH
    appends a 17-byte temporary suffix while the master binds.
    """
    return RELAY_MUX_DIR / sha256(canonical_json(list(command)))[:16]


def relay_mux_control(command: tuple[str, ...], socket_path: Path, operation: str) -> None:
    """Best effort `ssh -O stop|exit` on our own socket; never raises."""
    try:
        if not stat.S_ISSOCK(os.lstat(socket_path).st_mode):
            return
        subprocess.run(
            [command[0], "-F", "/dev/null", "-S", str(socket_path), "-O", operation, command[-1]],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False, timeout=5, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        pass


def relay_mux_reset(command: tuple[str, ...]) -> None:
    """At relay start no request is in flight: close every older master.

    A reinstall that rotates the identity or host pin in place restarts the
    relay, so this is also the point where a master authenticated with the
    previous key or pin goes away.
    """
    if not command or Path(command[0]).name != "ssh" or not relay_mux_dir_ready():
        return
    try:
        sockets = list(RELAY_MUX_DIR.iterdir())
    except OSError:
        return
    for path in sockets:
        relay_mux_control(command, path, "exit")


def multiplexed_command(command: tuple[str, ...]) -> tuple[tuple[str, ...], Path] | None:
    """Prefix reuse options to the fixed OpenSSH argv; never touch anything else.

    Destination, key, host pin and forced command stay exactly as configured:
    every channel on the master is a new session that sshd runs through the
    same forced command.  OpenSSH keeps the first value of an option, so the
    inserted keepalive wins over the configured one.  An argv that already
    names its own Control* policy, or is not ssh, is left alone.  If the
    master refuses a session, ssh itself opens a dedicated connection.
    """
    if not command or Path(command[0]).name != "ssh":
        return None
    if any(
        item.lower().startswith(("-ocontrol", "control")) or item.startswith("-S")
        for item in command[1:]
    ):
        return None
    if not relay_mux_dir_ready():
        return None
    socket_path = relay_mux_socket(command)
    try:
        age = time.time() - os.lstat(socket_path).st_mtime
    except OSError:
        age = 0.0
    if age > RELAY_MUX_MAX_AGE_SECONDS:
        # `stop` unlinks the socket; channels already on it are not cut.
        relay_mux_control(command, socket_path, "stop")
    return (
        command[0],
        "-oControlMaster=auto",
        f"-oControlPersist={RELAY_MUX_PERSIST_SECONDS}",
        f"-oControlPath={socket_path}",
        # A dead master must die quickly instead of holding its channels
        # until the 90 s request deadline.
        "-oServerAliveInterval=5",
        "-oServerAliveCountMax=3",
        *command[1:],
    ), socket_path


def forward(command: tuple[str, ...], frame: bytes) -> bytes:
    shared = multiplexed_command(command)
    try:
        completed = subprocess.run(
            list(shared[0] if shared else command),
            input=frame,
            capture_output=True,
            check=False,
            timeout=90,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        if shared is not None:
            relay_mux_control(command, shared[1], "stop")
        raise AiLinkError("fixed family gateway is unavailable") from error
    if completed.returncode == 255 and shared is not None:
        # Never replayed: the request may have run.  Only retire the master,
        # so a stalled connection is not reused by the next request.
        relay_mux_control(command, shared[1], "stop")
    if completed.returncode:
        raise AiLinkError("fixed family gateway refused the request")
    raw = completed.stdout
    if not raw.endswith(b"\n") or len(raw) > MAX_RESPONSE_BYTES + 1:
        raise AiLinkError("fixed family gateway returned an invalid response")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("fixed family gateway response is not JSON") from error
    if not isinstance(value, dict) or not isinstance(value.get("ok"), bool):
        raise AiLinkError("fixed family gateway response has no status")
    return raw


def report_attempts(config: RelayConfig, state_dir: Path) -> None:
    def log(kind):
        syslog.syslog(syslog.LOG_WARNING, "ai-link attempt publisher: " + kind)

    try:
        books = NodeBooks(state_dir / "node-books.sqlite3", config.endpoint_tasks_root)
        try:
            publish(books, lambda frame: forward(config.gateway_command, frame), STOP, log)
        finally:
            books.close()
    except Exception as error:
        # The auxiliary observer cannot take down either local relay socket.
        log(type(error).__name__)


def _managed_token(
    encoded: str, task_id: str, attempt: int, *,
    host_id: str = DEFAULT_HOST_ID, principal: str = DEFAULT_FAMILY_PRINCIPAL,
) -> dict[str, Any]:
    try:
        token = base64.b64decode(encoded.encode("ascii"), validate=True)
        value = json.loads(token.decode("utf-8"))
        claims = value["claims"]
    except (UnicodeEncodeError, UnicodeDecodeError, ValueError, KeyError, TypeError) as error:
        raise AiLinkError("managed family token is malformed") from error
    if token != canonical_json(value) + b"\n":
        raise AiLinkError("managed family token is not canonical")
    if (
        not isinstance(value, dict)
        or set(value) != {"schema_version", "kind", "claims", "mac"}
        or value["schema_version"] != 1
        or value["kind"] != "ai-link-task-family"
        or not isinstance(claims, dict)
        or claims.get("purpose") != "managed-provider"
        or claims.get("principal") != principal
        or claims.get("provider") != "codex"
        or claims.get("host") != host_id
        or claims.get("task_id") != task_id
        or claims.get("attempt") != attempt
        or isinstance(claims.get("expires_at"), bool)
        or not isinstance(claims.get("expires_at"), int)
        or claims["expires_at"] <= int(time.time())
        or not isinstance(value.get("mac"), str)
        or len(value["mac"]) != 64
    ):
        raise AiLinkError("managed family token binding is invalid")
    return claims


def parse_managed_launch(
    raw: bytes, task_id: str, attempt: int, *,
    host_id: str = DEFAULT_HOST_ID, principal: str = DEFAULT_FAMILY_PRINCIPAL,
) -> tuple[bytes, str, dict[str, Any]]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("managed launch is not JSON") from error
    if raw != canonical_json(value):
        raise AiLinkError("managed launch is not canonical JSON")
    expected = {
        "schema_version", "kind", "task_id", "attempt", "prompt",
        "agent_capability", "agent_capability_sha256",
    }
    if (
        not isinstance(value, dict)
        or set(value) != expected
        or value.get("schema_version") != 1
        or value.get("kind") != "ai-link-managed-launch"
        or value.get("task_id") != task_id
        or value.get("attempt") != attempt
    ):
        raise AiLinkError("managed launch binding is invalid")
    prompt = value["prompt"]
    if not isinstance(prompt, dict) or set(prompt) != {"encoding", "bytes", "sha256", "body"}:
        raise AiLinkError("managed launch prompt fields are invalid")
    try:
        prompt_bytes = base64.b64decode(prompt["body"].encode("ascii"), validate=True)
        token = base64.b64decode(value["agent_capability"].encode("ascii"), validate=True)
    except (AttributeError, UnicodeEncodeError, ValueError) as error:
        raise AiLinkError("managed launch has invalid base64") from error
    if (
        prompt.get("encoding") != "base64"
        or prompt.get("bytes") != len(prompt_bytes)
        or not prompt_bytes
        or len(prompt_bytes) > 512 * 1024
        or prompt.get("sha256") != sha256(prompt_bytes)
        or value.get("agent_capability_sha256") != sha256(token)
    ):
        raise AiLinkError("managed launch content hash differs")
    encoded = value["agent_capability"]
    claims = _managed_token(encoded, task_id, attempt, host_id=host_id, principal=principal)
    return prompt_bytes, encoded, claims


class RelayStore:
    def __init__(
        self, path: Path, *, principal: str = DEFAULT_FAMILY_PRINCIPAL,
        manual_session_domain: str = DEFAULT_MANUAL_DOMAIN,
    ):
        self.principal = principal
        self.manual_session_domain = manual_session_domain
        current_boot = kernel_boot_identity()
        path.parent.mkdir(parents=True, exist_ok=True)
        previous_umask = os.umask(0o077)
        try:
            self.connection = sqlite3.connect(path, check_same_thread=False)
        finally:
            os.umask(previous_umask)
        self.connection.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        previous_umask = os.umask(0o077)
        try:
            with self.connection:
                self.connection.executescript(
                    """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS managed_bindings (
                    task_id TEXT PRIMARY KEY,
                    attempt INTEGER NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    project TEXT NOT NULL,
                    token TEXT NOT NULL,
                    token_sha256 TEXT NOT NULL,
                    provider_pid INTEGER,
                    provider_start TEXT,
                    socket_path TEXT,
                    state TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS manual_bindings (
                    uid INTEGER NOT NULL,
                    session_id INTEGER NOT NULL,
                    session_start TEXT NOT NULL,
                    root_task_id TEXT NOT NULL,
                    token TEXT NOT NULL,
                    token_sha256 TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    audit_session INTEGER,
                    standing_request_sha256 TEXT,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(uid, session_id, session_start)
                );
                CREATE TABLE IF NOT EXISTS managed_session_tombstones (
                    uid INTEGER NOT NULL,
                    session_id INTEGER NOT NULL,
                    session_start TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(uid, session_id, session_start)
                );
                CREATE TABLE IF NOT EXISTS managed_audit_tombstones (
                    uid INTEGER NOT NULL,
                    audit_session INTEGER NOT NULL,
                    task_id TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(uid, audit_session)
                );
                CREATE TABLE IF NOT EXISTS relay_secrets (
                    name TEXT PRIMARY KEY,
                    value BLOB NOT NULL
                );
                    """
                )
        finally:
            os.umask(previous_umask)
        columns = {
            str(row[1])
            for row in self.connection.execute(
                "PRAGMA table_info(manual_bindings)"
            ).fetchall()
        }
        if "audit_session" not in columns:
            with self.connection:
                self.connection.execute(
                    "ALTER TABLE manual_bindings ADD COLUMN audit_session INTEGER"
                )
                # A pre-upgrade row cannot be tied to Darwin's unforgeable
                # audit session. Refuse to reinterpret it as standing policy.
                self.connection.execute("DELETE FROM manual_bindings")
        if "standing_request_sha256" not in columns:
            with self.connection:
                self.connection.execute(
                    "ALTER TABLE manual_bindings"
                    " ADD COLUMN standing_request_sha256 TEXT"
                )
        with self.connection:
            secret = self.connection.execute(
                "SELECT value FROM relay_secrets WHERE name='manual-session-namespace'"
            ).fetchone()
            if secret is None:
                self.connection.execute(
                    "INSERT INTO relay_secrets(name,value) VALUES (?,?)",
                    ("manual-session-namespace", secrets.token_bytes(32)),
                )
                secret = self.connection.execute(
                    "SELECT value FROM relay_secrets"
                    " WHERE name='manual-session-namespace'"
                ).fetchone()
        if secret is None or not isinstance(secret["value"], bytes) or len(secret["value"]) != 32:
            raise AiLinkError("relay manual-session namespace key is invalid")
        self.manual_namespace_key = bytes(secret["value"])
        # Darwin audit-session IDs are unique only within one boot. PID 1's
        # start identity keeps a recycled numeric ASID from reacquiring an old
        # standing-root namespace after a reboot, while daemon restarts remain
        # stable.
        self.boot_identity = process_start(1)
        for candidate in (path, Path(str(path) + "-wal"), Path(str(path) + "-shm")):
            if candidate.exists():
                if candidate.is_symlink() or not stat.S_ISREG(candidate.stat().st_mode):
                    raise AiLinkError("relay store path has an unsafe type")
                os.chmod(candidate, 0o600)
        # Initial migration retains ALL legacy fences: their boot is unknown.
        # Only a later proven reboot can invalidate kernel-bound registrations.
        # This transaction commits cleanup and the new boot marker together.
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            previous = self.connection.execute(
                "SELECT value FROM relay_secrets WHERE name='kernel-boot-identity'"
            ).fetchone()
            if previous is not None:
                old_boot = previous["value"]
                try:
                    valid = isinstance(old_boot, bytes) and (
                        str(uuid.UUID(old_boot.decode("ascii"))).encode("ascii") == old_boot
                        and uuid.UUID(old_boot.decode("ascii")).int != 0
                    )
                except (ValueError, UnicodeError):
                    valid = False
                if not valid:
                    raise AiLinkError("stored kernel boot identity is invalid")
                if old_boot != current_boot:
                    # These are local process credentials, not tasks/results.
                    for table in ("managed_session_tombstones", "managed_audit_tombstones",
                                  "managed_bindings", "manual_bindings"):
                        self.connection.execute(f"DELETE FROM {table}")
            self.connection.execute(
                "INSERT OR REPLACE INTO relay_secrets(name,value) VALUES (?,?)",
                ("kernel-boot-identity", current_boot),
            )

    def manual_session_namespace(self, *, uid: int, audit_session: int) -> str:
        """Return one opaque root-held namespace for a Darwin login session."""
        if uid < 1 or audit_session <= 0:
            raise AiLinkError("manual audit session is malformed")
        binding = (
            f"{self.manual_session_domain}:{self.boot_identity}:{uid}:{audit_session}"
        ).encode("ascii")
        return hmac.new(
            self.manual_namespace_key, binding, hashlib.sha256
        ).hexdigest()

    def reserve(
        self, *, task_id: str, attempt: int, payload: str, project: str, token: str
    ) -> None:
        with self.lock, self.connection:
            expire_managed_reservations(self.connection, int(time.time()))
            row = self.connection.execute(
                "SELECT * FROM managed_bindings WHERE task_id=?", (task_id,)
            ).fetchone()
            binding = (attempt, payload, project, sha256(token.encode("ascii")))
            if row is not None:
                current = (
                    row["attempt"], row["payload_sha256"], row["project"], row["token_sha256"]
                )
                if current != binding:
                    if row["state"] != "reserved" or attempt <= row["attempt"] or project != row["project"]:
                        raise AiLinkError("managed relay reservation conflicts with the existing task")
                    # register() already verified the signed newer attempt.
                    # Replacing an unbound reservation fences its late bind.
                    self.connection.execute("DELETE FROM managed_bindings WHERE task_id=?", (task_id,))
                else:
                    return
            count = self.connection.execute(
                "SELECT COUNT(*) FROM managed_bindings WHERE state IN ('reserved','active')"
            ).fetchone()[0]
            if count >= MAX_BINDINGS:
                raise AiLinkError("managed relay binding guard reached")
            self.connection.execute(
                "INSERT INTO managed_bindings"
                " (task_id,attempt,payload_sha256,project,token,token_sha256,state,created_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (task_id, attempt, payload, project, token, binding[3], "reserved", int(time.time())),
            )

    def bind(
        self,
        *,
        task_id: str,
        attempt: int,
        payload: str,
        pid: int,
        start: str,
        path: Path,
        uid: int,
        audit_session: int,
    ) -> sqlite3.Row:
        if uid < 1 or audit_session <= 0:
            raise AiLinkError("managed audit session is malformed")
        with self.lock, self.connection:
            expire_managed_reservations(self.connection, int(time.time()))
            row = self.connection.execute(
                "SELECT * FROM managed_bindings WHERE task_id=?", (task_id,)
            ).fetchone()
            if row is None or row["attempt"] != attempt or row["payload_sha256"] != payload:
                raise AiLinkError("managed relay has no exact launch reservation")
            manual = self.connection.execute(
                "SELECT root_task_id FROM manual_bindings"
                " WHERE uid=? AND audit_session=? LIMIT 1",
                (uid, audit_session),
            ).fetchone()
            if manual is not None:
                raise AiLinkError(
                    "managed provider shares an established manual audit session"
                )
            audit_row = self.connection.execute(
                "SELECT task_id FROM managed_audit_tombstones"
                " WHERE uid=? AND audit_session=?",
                (uid, audit_session),
            ).fetchone()
            if audit_row is not None and audit_row["task_id"] != task_id:
                raise AiLinkError("managed audit session belongs to another task")
            if row["state"] == "active":
                if (row["provider_pid"], row["provider_start"], row["socket_path"]) != (
                    pid, start, str(path)
                ):
                    raise AiLinkError("managed relay retry differs from the active binding")
                if audit_row is None:
                    self.connection.execute(
                        "INSERT INTO managed_audit_tombstones"
                        " (uid,audit_session,task_id,created_at) VALUES (?,?,?,?)",
                        (uid, audit_session, task_id, int(time.time())),
                    )
                return row
            self.connection.execute(
                "UPDATE managed_bindings SET provider_pid=?,provider_start=?,socket_path=?,state='active'"
                " WHERE task_id=?",
                (pid, start, str(path), task_id),
            )
            if audit_row is None:
                self.connection.execute(
                    "INSERT INTO managed_audit_tombstones"
                    " (uid,audit_session,task_id,created_at) VALUES (?,?,?,?)",
                    (uid, audit_session, task_id, int(time.time())),
                )
            return self.connection.execute(
                "SELECT * FROM managed_bindings WHERE task_id=?", (task_id,)
            ).fetchone()

    def active(self) -> list[sqlite3.Row]:
        with self.lock:
            return self.connection.execute(
                "SELECT * FROM managed_bindings WHERE state='active'"
            ).fetchall()

    def managed(self, task_id: str) -> sqlite3.Row | None:
        with self.lock:
            return self.connection.execute(
                "SELECT * FROM managed_bindings WHERE task_id=? AND state='active'",
                (task_id,),
            ).fetchone()

    def rotate_managed(self, binding: sqlite3.Row, new_token: str) -> sqlite3.Row:
        # Release and a new bind can overtake SSH, even for the same launch.
        task_id = binding["task_id"]
        with self.lock, self.connection:
            cursor = self.connection.execute(
                "UPDATE managed_bindings SET token=?,token_sha256=?"
                " WHERE task_id=? AND state='active' AND token_sha256=?"
                " AND attempt=? AND payload_sha256=? AND project=?"
                " AND provider_pid=? AND provider_start=?",
                (
                    new_token,
                    sha256(new_token.encode("ascii")),
                    task_id,
                    sha256(binding["token"].encode("ascii")),
                    binding["attempt"], binding["payload_sha256"], binding["project"],
                    binding["provider_pid"], binding["provider_start"],
                ),
            )
            row = self.managed(task_id)
            if cursor.rowcount != 1 or row is None:
                raise AiLinkError("managed relay token rotation lost its binding")
            return row

    def release(self, task_id: str, exact: tuple[int, str, str] | None = None) -> bool | None:
        with self.lock, self.connection:
            if exact is not None:
                row = self.connection.execute("SELECT * FROM managed_bindings WHERE task_id=?", (task_id,)).fetchone()
                if row is None:
                    return None
                if (row["attempt"], row["payload_sha256"], row["project"]) != exact:
                    return False
            self.connection.execute("DELETE FROM managed_bindings WHERE task_id=?", (task_id,))
            return True

    def remember_managed_session(
        self, *, uid: int, sid: int, start: str, task_id: str
    ) -> None:
        """Persist a PID-reuse-fenced session tombstone before provider exit."""
        with self.lock, self.connection:
            row = self.connection.execute(
                "SELECT task_id FROM managed_session_tombstones"
                " WHERE uid=? AND session_id=? AND session_start=?",
                (uid, sid, start),
            ).fetchone()
            if row is not None:
                if row["task_id"] != task_id:
                    raise AiLinkError("managed process session belongs to another task")
                return
            # Durable history is not concurrent capacity. Never evict identity
            # fences or deny new work merely because old jobs filled a counter.
            self.connection.execute(
                "INSERT INTO managed_session_tombstones"
                " (uid,session_id,session_start,task_id,created_at) VALUES (?,?,?,?,?)",
                (uid, sid, start, task_id, int(time.time())),
            )

    def managed_session(self, *, uid: int, sid: int, start: str) -> bool:
        with self.lock:
            return self.connection.execute(
                "SELECT 1 FROM managed_session_tombstones"
                " WHERE uid=? AND session_id=? AND session_start=?",
                (uid, sid, start),
            ).fetchone() is not None

    def remember_managed_audit_session(
        self, *, uid: int, audit_session: int, task_id: str
    ) -> None:
        """Persist the fork/setsid-invariant identity of one provider launch."""
        if audit_session <= 0:
            raise AiLinkError("managed audit session is malformed")
        with self.lock, self.connection:
            manual = self.connection.execute(
                "SELECT root_task_id FROM manual_bindings"
                " WHERE uid=? AND audit_session=? LIMIT 1",
                (uid, audit_session),
            ).fetchone()
            if manual is not None:
                raise AiLinkError(
                    "managed provider shares an established manual audit session"
                )
            row = self.connection.execute(
                "SELECT task_id FROM managed_audit_tombstones"
                " WHERE uid=? AND audit_session=?",
                (uid, audit_session),
            ).fetchone()
            if row is not None:
                if row["task_id"] != task_id:
                    raise AiLinkError("managed audit session belongs to another task")
                return
            self.connection.execute(
                "INSERT INTO managed_audit_tombstones"
                " (uid,audit_session,task_id,created_at) VALUES (?,?,?,?)",
                (uid, audit_session, task_id, int(time.time())),
            )

    def managed_audit_task(self, *, uid: int, audit_session: int) -> str | None:
        with self.lock:
            row = self.connection.execute(
                "SELECT task_id FROM managed_audit_tombstones"
                " WHERE uid=? AND audit_session=?",
                (uid, audit_session),
            ).fetchone()
        return str(row["task_id"]) if row is not None else None

    def manual(self, uid: int, sid: int, start: str) -> sqlite3.Row | None:
        with self.lock:
            return self.connection.execute(
                "SELECT * FROM manual_bindings WHERE uid=? AND session_id=? AND session_start=?",
                (uid, sid, start),
            ).fetchone()

    def manual_for_peer(
        self, *, uid: int, sid: int, start: str, audit_session: int
    ) -> sqlite3.Row | None:
        """Resolve one manual family by exact process session or audit session."""
        with self.lock:
            exact = self.connection.execute(
                "SELECT * FROM manual_bindings"
                " WHERE uid=? AND session_id=? AND session_start=?",
                (uid, sid, start),
            ).fetchone()
            if exact is not None:
                if exact["audit_session"] != audit_session:
                    raise AiLinkError(
                        "manual process session changed its kernel audit identity"
                    )
                return exact
            rows = self.connection.execute(
                "SELECT * FROM manual_bindings WHERE uid=? AND audit_session=?",
                (uid, audit_session),
            ).fetchall()
            if len(rows) > 1:
                raise AiLinkError("manual audit session has conflicting family bindings")
            return rows[0] if rows else None

    def ensure_manual_capacity(self, *, uid: int, audit_session: int) -> None:
        """Reap only provably dead manual sessions at the capacity boundary."""
        with self.lock, self.connection:
            existing = self.connection.execute(
                "SELECT 1 FROM manual_bindings WHERE uid=? AND audit_session=?",
                (uid, audit_session),
            ).fetchone()
            if existing is not None:
                return
            count = self.connection.execute(
                "SELECT COUNT(*) FROM manual_bindings"
            ).fetchone()[0]
            if count < MAX_BINDINGS:
                return
            live = live_audit_sessions(uid)
            rows = self.connection.execute(
                "SELECT uid,audit_session FROM manual_bindings WHERE uid=?",
                (uid,),
            ).fetchall()
            dead = [
                (int(row["uid"]), int(row["audit_session"]))
                for row in rows
                if int(row["audit_session"]) not in live
            ]
            self.connection.executemany(
                "DELETE FROM manual_bindings WHERE uid=? AND audit_session=?",
                dead,
            )
            count = self.connection.execute(
                "SELECT COUNT(*) FROM manual_bindings"
            ).fetchone()[0]
            if count >= MAX_BINDINGS:
                raise AiLinkError("manual relay binding guard reached")

    def bind_manual(
        self, *, uid: int, sid: int, start: str, audit_session: int,
        task_id: str, token: str, standing_request_sha256: str
    ) -> None:
        if (
            len(standing_request_sha256) != 64
            or any(character not in "0123456789abcdef" for character in standing_request_sha256)
        ):
            raise AiLinkError("manual standing request hash is malformed")
        claims = _standing_token(token, task_id, principal=self.principal)
        with self.lock, self.connection:
            if self.managed_audit_task(uid=uid, audit_session=audit_session) is not None:
                raise AiLinkError("managed audit session cannot bind a manual root")
            row = self.manual_for_peer(
                uid=uid, sid=sid, start=start, audit_session=audit_session
            )
            if row is not None:
                if (
                    row["root_task_id"] != task_id
                    or row["token_sha256"] != sha256(token.encode("ascii"))
                    or row["standing_request_sha256"] != standing_request_sha256
                ):
                    raise AiLinkError("manual process session already belongs to another family")
                return
            self.ensure_manual_capacity(uid=uid, audit_session=audit_session)
            self.connection.execute(
                "INSERT INTO manual_bindings"
                " (uid,session_id,session_start,root_task_id,token,token_sha256,principal,"
                " audit_session,standing_request_sha256,created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    uid, sid, start, task_id, token, sha256(token.encode("ascii")),
                    str(claims["principal"]), audit_session,
                    standing_request_sha256, int(time.time()),
                ),
            )

    def rotate_manual(
        self,
        *,
        uid: int,
        sid: int,
        start: str,
        old_token: str,
        new_token: str,
    ) -> sqlite3.Row:
        with self.lock, self.connection:
            cursor = self.connection.execute(
                "UPDATE manual_bindings SET token=?,token_sha256=?"
                " WHERE uid=? AND session_id=? AND session_start=? AND token_sha256=?",
                (
                    new_token,
                    sha256(new_token.encode("ascii")),
                    uid,
                    sid,
                    start,
                    sha256(old_token.encode("ascii")),
                ),
            )
            row = self.manual(uid, sid, start)
            if cursor.rowcount != 1 or row is None:
                raise AiLinkError("manual relay token rotation lost its binding")
            return row

    def close(self) -> None:
        self.connection.close()


def _standing_token(
    encoded: str, task_id: str, *, principal: str = DEFAULT_FAMILY_PRINCIPAL,
) -> dict[str, Any]:
    try:
        token = base64.b64decode(encoded.encode("ascii"), validate=True)
        value = json.loads(token.decode("utf-8"))
        claims = value["claims"]
    except (UnicodeError, ValueError, KeyError, TypeError) as error:
        raise AiLinkError("standing family token is malformed") from error
    if (
        token != canonical_json(value) + b"\n"
        or value.get("kind") != "ai-link-task-family"
        or claims.get("purpose") != "standing-submitter"
        or claims.get("principal") != principal
        or claims.get("task_id") != task_id
        or claims.get("root_task_id") != task_id
    ):
        raise AiLinkError("standing family token has the wrong binding")
    return claims


def _stored_token_claims(
    encoded: str, *, task_id: str, purpose: str, principal: str = DEFAULT_FAMILY_PRINCIPAL,
) -> dict[str, Any]:
    """Inspect only root-held token metadata to decide when the coordinator must rotate it."""
    try:
        token = base64.b64decode(encoded.encode("ascii"), validate=True)
        value = json.loads(token.decode("utf-8"))
        claims = value["claims"]
    except (UnicodeError, ValueError, KeyError, TypeError) as error:
        raise AiLinkError("stored family token is malformed") from error
    if (
        token != canonical_json(value) + b"\n"
        or not isinstance(value, dict)
        or set(value) != {"schema_version", "kind", "claims", "mac"}
        or value.get("schema_version") != 1
        or value.get("kind") != "ai-link-task-family"
        or not isinstance(claims, dict)
        or claims.get("purpose") != purpose
        or claims.get("principal") != principal
        or claims.get("task_id") != task_id
        or isinstance(claims.get("expires_at"), bool)
        or not isinstance(claims.get("expires_at"), int)
        or not isinstance(value.get("mac"), str)
        or len(value["mac"]) != 64
    ):
        raise AiLinkError("stored family token binding is invalid")
    return claims


class Relay:
    def __init__(
        self,
        config: RelayConfig,
        store: RelayStore,
        *,
        managed_socket_root: Path = DEFAULT_MANAGED_SOCKET_ROOT,
    ):
        self.config = config
        self.endpoint_host = config.host_id if isinstance(config, RelayConfig) else DEFAULT_HOST_ID
        self.store = store
        self.managed_socket_root = managed_socket_root
        self.managed_servers: dict[str, tuple[socket.socket, threading.Thread, Path]] = {}
        self.lock = threading.RLock()
        self.registration_lock_guard = threading.Lock()
        self.registration_locks: dict[str, tuple[threading.RLock, int]] = {}
        self.manual_admission_lock = threading.RLock()
        self.database_cleanup_thread = None
        self.database_cleanup_after = 0.0

    def reconcile_databases(self) -> None:
        """Recover abandoned helpers without delaying relay requests."""
        with self.lock:
            if (time.monotonic() < self.database_cleanup_after or
                    (self.database_cleanup_thread is not None and
                     self.database_cleanup_thread.is_alive())):
                return
            self.database_cleanup_after = time.monotonic() + 300
            self.database_cleanup_thread = threading.Thread(
                target=self._cleanup_abandoned_databases, daemon=True)
            self.database_cleanup_thread.start()

    def _cleanup_abandoned_databases(self) -> None:
        try:
            pg_test = importlib.import_module(f"{PACKAGE_NAME}.pg_test")
            # Bindings are an exclusion, not deletion authority. The existing
            # non-root cleaner rechecks directory identity and live holders.
            if not pg_test.ROOT.exists() or pg_test.ROOT.is_symlink():
                return
            paths = sorted(pg_test.ROOT.iterdir())
            for path in paths:
                if STOP.is_set():
                    return
                if (not pg_test.CLUSTER_NAME.fullmatch(path.name)
                        or path.is_symlink() or not path.is_dir()):
                    continue
                active = {f"{row['task_id']}-attempt-{row['attempt']}"
                          for row in self.store.active()}
                if path.name in active:
                    continue
                task_id, attempt = path.name.rsplit('-attempt-', 1)
                bridge = pg_test.DatabaseBridge(self.config.endpoint_uid, task_id, int(attempt))
                bridge.cleanup_required = True
                try:
                    bridge.close()  # Same fixed UID-dropped --cleanup path.
                except Exception as error:
                    syslog.syslog(syslog.LOG_WARNING,
                        'ai-link abandoned database retained: ' + path.name + ': ' + type(error).__name__)
        except Exception as error:
            syslog.syslog(syslog.LOG_WARNING,
                'ai-link database reconciliation failed: ' + type(error).__name__)

    def _task_registration(self, task_id: str, *, blocking: bool = True):
        return self._binding_lock(task_id, blocking=blocking)

    @contextmanager
    def _binding_lock(self, key: str, *, blocking: bool = True):
        """Serialize one binding operation. Renewals use separate keys so a
        stalled network request cannot stall release or registration.
        """
        with self.registration_lock_guard:
            lock, users = self.registration_locks.get(key, (threading.RLock(), 0))
            self.registration_locks[key] = (lock, users + 1)
        acquired = False
        try:
            acquired = lock.acquire(blocking=blocking)
            if not acquired:
                raise UnavailableError("root relay temporarily unavailable")
            yield
        finally:
            if acquired:
                lock.release()
            with self.registration_lock_guard:
                _, users = self.registration_locks[key]
                if users == 1:
                    del self.registration_locks[key]
                else:
                    self.registration_locks[key] = (lock, users - 1)

    def verify_endpoint(
        self,
        capability: str,
        *,
        project: str,
        task_id: str,
        attempt: int,
        payload: str,
        write: bool,
        read_only_base: str | None,
        execution_profile: str = "packet-review",
        model: str | None = None,
    ) -> None:
        if not capability or len(capability) > 8192 or not capability.replace("_", "a").replace("-", "a").replace(".", "a").isalnum():
            raise AiLinkError("endpoint capability is malformed")
        argv = [
            str(self.config.endpoint_verifier), "codex", self.endpoint_host, "start", capability,
            f"sha256:{payload}", "--", project, task_id, str(attempt), payload,
        ]
        if write:
            argv.append("--write")
        elif read_only_base is not None:
            argv.extend(["--read-only-base", read_only_base])
        if execution_profile != "packet-review":
            argv.append(execution_profile)
        validate_model(execution_profile, model)
        if model is not None:
            argv.append(model)
        with subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        ) as verifier:
            try:
                # The verifier gives ssh-keygen 15s. Allow interpreter startup
                # too, while staying below the registration client's 30s.
                returncode = verifier.wait(timeout=20)
            except subprocess.TimeoutExpired:
                # The verifier spawns ssh-keygen. Killing only its Python
                # parent leaves that child outside the enforced deadline.
                try:
                    os.killpg(verifier.pid, signal.SIGKILL)
                except ProcessLookupError:
                    verifier.kill()
                verifier.wait()
                raise subprocess.TimeoutExpired([argv[0]], 20) from None
        if returncode < 0:
            raise UnavailableError("root relay temporarily unavailable")
        if returncode:
            raise AiLinkError("endpoint start capability was refused")

    @staticmethod
    def _register_request(raw: bytes) -> dict[str, Any]:
        if not raw or len(raw) > MAX_REGISTER_BYTES:
            raise AiLinkError("relay registration is oversized")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError("relay registration is not JSON") from error
        if canonical_json(value) + b"\n" != raw:
            raise AiLinkError("relay registration is not canonical")
        if not isinstance(value, dict) or value.get("schema_version") != 1:
            raise AiLinkError("relay registration schema is unsupported")
        return value

    def register(
        self, raw: bytes, *, peer_pid: int, peer_uid: int,
        peer_audit_session_id: int, deadline: float | None = None,
    ) -> dict[str, Any]:
        if peer_uid != self.config.endpoint_uid:
            raise AiLinkError("relay registration peer is not the endpoint account")
        value = self._register_request(raw)
        task_id = value.get("task_id")
        if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError("relay registration binding is malformed")
        with self._task_registration(task_id, blocking=False):
            self._registration_available(deadline)
            return self._register_value(
                value, peer_pid=peer_pid, peer_uid=peer_uid,
                peer_audit_session_id=peer_audit_session_id,
                deadline=deadline,
            )

    @staticmethod
    def _registration_available(deadline: float | None) -> None:
        # Direct callers retain their existing semantics; only socket requests
        # carry the bounded worker deadline and STOP fence.
        if deadline is not None and (STOP.is_set() or time.monotonic() >= deadline):
            raise UnavailableError("root relay temporarily unavailable")

    def _register_value(
        self, value: dict[str, Any], *, peer_pid: int, peer_uid: int,
        peer_audit_session_id: int, deadline: float | None = None,
    ) -> dict[str, Any]:
        operation = value.get("op")
        common = {
            "schema_version", "op", "endpoint_capability", "project", "task_id",
            "attempt", "payload_sha256", "write", "read_only_base",
        }
        profile_field = {"execution_profile"} if "execution_profile" in value else set()
        if value.get("model") is not None:
            profile_field.add("model")
        if operation == "admit":
            if set(value) != common | profile_field | {"launch"}:
                raise AiLinkError("managed admission fields are not exact")
        elif operation == "bind":
            if set(value) != common | profile_field | {"provider_pid", "provider_start"}:
                raise AiLinkError("managed bind fields are not exact")
        elif operation == "release":
            if set(value) != common | profile_field:
                raise AiLinkError("managed release fields are not exact")
        else:
            raise AiLinkError("unknown relay registration operation")
        task_id = value.get("task_id")
        attempt = value.get("attempt")
        payload = value.get("payload_sha256")
        project = value.get("project")
        write = value.get("write")
        read_only_base = value.get("read_only_base")
        execution_profile = value.get("execution_profile", "packet-review")
        if (
            not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id)
            or isinstance(attempt, bool) or not isinstance(attempt, int) or not 1 <= attempt <= 5
            or not isinstance(payload, str) or len(payload) != 64
            or not isinstance(project, str) or not project or len(project) > 64
            or not isinstance(write, bool)
            or (
                read_only_base is not None
                and (
                    not isinstance(read_only_base, str)
                    or len(read_only_base) != 40
                    or any(character not in "0123456789abcdef" for character in read_only_base)
                )
            )
            or (write and read_only_base is not None)
            or execution_profile not in PROFILES
            or (execution_profile in WRITE_PROFILES and not write)
            or (
                execution_profile in READ_PROFILES
                and (write or read_only_base is None)
            )
        ):
            raise AiLinkError("relay registration binding is malformed")
        capability = str(value.get("endpoint_capability") or "")
        self.verify_endpoint(
            capability, project=project, task_id=task_id, attempt=attempt,
            payload=payload, write=write, read_only_base=read_only_base,
            execution_profile=execution_profile,
            model=value.get("model"),
        )
        self._registration_available(deadline)
        if operation == "admit":
            try:
                launch = base64.b64decode(str(value["launch"]).encode("ascii"), validate=True)
            except (UnicodeEncodeError, ValueError) as error:
                raise AiLinkError("managed launch transport is invalid") from error
            if sha256(launch) != payload:
                raise AiLinkError("managed launch differs from the endpoint payload")
            prompt, token, claims = parse_managed_launch(
                launch, task_id, attempt,
                host_id=self.config.host_id, principal=self.config.family_principal,
            )
            self._registration_available(deadline)
            self.store.reserve(
                task_id=task_id, attempt=attempt, payload=payload, project=project, token=token
            )
            return {
                "ok": True,
                "managed": True,
                "prompt": base64.b64encode(prompt).decode("ascii"),
                "prompt_sha256": sha256(prompt),
                "root_task_id": claims.get("root_task_id"),
            }
        if operation == "release":
            self._registration_available(deadline)
            self.release(task_id, (attempt, payload, project))
            return {"ok": True, "released": task_id}

        pid = value.get("provider_pid")
        start = value.get("provider_start")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1 or not isinstance(start, str) or len(start) != 64:
            raise AiLinkError("provider process binding is malformed")
        if process_uid(pid) != self.config.endpoint_uid or process_start(pid) != start:
            raise AiLinkError("provider process identity differs from the endpoint binding")
        # The registration client is a direct helper child of the endpoint
        # worker, while the stopped provider is its sibling. Require one exact
        # live common endpoint ancestor; same-UID callers outside that tree fail.
        endpoint_pid = process_parent(peer_pid)
        endpoint_start = process_start(endpoint_pid)
        if not descendant(peer_pid, endpoint_pid, endpoint_start) or not descendant(pid, endpoint_pid, endpoint_start):
            raise AiLinkError("provider and registration client do not share the endpoint worker")
        provider_audit_session = process_audit_session(pid)
        if provider_audit_session != peer_audit_session_id:
            raise AiLinkError(
                "provider audit session differs from its endpoint registration"
            )
        socket_path = self._managed_socket(task_id, attempt)
        self._registration_available(deadline)
        row = self.store.bind(
            task_id=task_id, attempt=attempt, payload=payload,
            pid=pid, start=start, path=socket_path,
            uid=self.config.endpoint_uid,
            audit_session=provider_audit_session,
        )
        sid, sid_start = session_identity(pid)
        self.store.remember_managed_session(
            uid=self.config.endpoint_uid,
            sid=sid,
            start=sid_start,
            task_id=task_id,
        )
        self.start_managed(row)
        return {"ok": True, "socket": str(socket_path), "provider_pid": pid}

    def _managed_socket(self, task_id: str, attempt: int) -> Path:
        path = self.managed_socket_root / f"{task_id.removeprefix('task-').replace('-', '')}.{attempt}.sock"
        if not path.is_absolute() or ".." in path.parts:
            raise AiLinkError("derived managed relay socket is unsafe")
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.parent.is_symlink():
            raise AiLinkError("managed relay runtime directory is symlinked")
        info = path.parent.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise AiLinkError("managed relay runtime directory has the wrong owner")
        os.chmod(path.parent, 0o711)
        return path

    def start_managed(self, row: sqlite3.Row) -> None:
        task_id = str(row["task_id"])
        with self.lock:
            row = self.store.managed(task_id)
            if row is None:
                return  # A release may have overtaken restore's snapshot.
            current = self.managed_servers.get(task_id)
            if current is not None and current[1].is_alive() and current[0].fileno() >= 0:
                return
            path = Path(str(row["socket_path"]))
            if path.exists() or path.is_symlink():
                info = path.lstat()
                if not stat.S_ISSOCK(info.st_mode):
                    raise AiLinkError("managed relay path is occupied")
                path.unlink()
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
            os.chown(path, self.config.endpoint_uid, -1)
            os.chmod(path, 0o600)
            server.listen(8)
            server.settimeout(0.5)
            thread = threading.Thread(
                target=self._serve_managed, args=(server, row, path), daemon=True
            )
            self.managed_servers[task_id] = (server, thread, path)
            thread.start()

    def _serve_managed(self, server: socket.socket, row: sqlite3.Row, path: Path) -> None:
        task_id = str(row["task_id"])
        database = None
        try:
            pg_test = importlib.import_module(f"{PACKAGE_NAME}.pg_test")
            database = pg_test.DatabaseBridge(self.config.endpoint_uid, task_id, int(row["attempt"]))
            # A new listener owns no previous helper, even for an active row
            # restored after relay death. Inspect leftovers before claiming stopped.
            database.cleanup_required = True
        except Exception as error:
            syslog.syslog(syslog.LOG_ERR, "ai-link test database unavailable: " + type(error).__name__)
        pid = int(row["provider_pid"])
        start = str(row["provider_start"])
        provider_exited = False
        retry_delay = 0.5
        try:
            while not STOP.is_set() and server.fileno() >= 0:
                try:
                    if not provider_alive(pid, start):
                        provider_exited = True
                        break
                    if database is not None:
                        database.check()
                    self._remember_managed_descendant_sessions(row)
                    connection, _ = server.accept()
                except socket.timeout:
                    retry_delay = 0.5
                    continue
                except Exception as error:
                    # Unknown identity/resource pressure is not provider exit.
                    # Never accept until both identity and inventory succeed.
                    syslog.syslog(syslog.LOG_WARNING, "ai-link managed probe failed: " + type(error).__name__)
                    STOP.wait(retry_delay)
                    retry_delay = min(5, retry_delay * 2)
                    continue
                retry_delay = 0.5
                try:
                    threading.Thread(
                        target=self._managed_connection,
                        args=(connection, row, database),
                        daemon=True,
                    ).start()
                except Exception:
                    connection.close()
                    raise
        finally:
            server.close()
            try:
                if database is not None:
                    database.close()
            except Exception as error:
                syslog.syslog(syslog.LOG_ERR, "ai-link test database cleanup failed: " + type(error).__name__)
            with self._task_registration(task_id), self.lock:
                current = self.managed_servers.get(task_id)
                if current is not None and current[0] is server:
                    try:
                        path.unlink()
                    except FileNotFoundError:
                        pass
                    if provider_exited:
                        self.store.release(task_id, (row["attempt"], row["payload_sha256"], row["project"]))
                    self.managed_servers.pop(task_id, None)

    def _remember_managed_descendant_sessions(self, row: sqlite3.Row) -> None:
        task_id = str(row["task_id"])
        for sid, start in managed_descendant_sessions(
            int(row["provider_pid"]),
            str(row["provider_start"]),
            self.config.endpoint_uid,
        ):
            self.store.remember_managed_session(
                uid=self.config.endpoint_uid,
                sid=sid,
                start=start,
                task_id=task_id,
            )

    def _managed_connection(self, connection: socket.socket, row: sqlite3.Row, database=None) -> None:
        with connection:
            try:
                peer_pid, peer_uid, _ = peer_credentials(connection)
                if peer_uid != self.config.endpoint_uid or not descendant(
                    peer_pid, int(row["provider_pid"]), str(row["provider_start"])
                ):
                    raise AiLinkError("relay peer is outside the managed provider tree")
                audit_task = self.store.managed_audit_task(
                    uid=peer_uid, audit_session=peer_audit_session(connection)
                )
                if audit_task != str(row["task_id"]):
                    raise AiLinkError("relay peer audit session differs from its managed task")
                raw = _read_line(connection, MAX_REQUEST_BYTES,
                                 deadline=time.monotonic() + LOCAL_FRAME_TIMEOUT)
                request = parse_request(raw)
                if request["op"] in {ATTEMPTS_SHADOW, ATTEMPT_RESULT}:
                    raise AiLinkError("node observations are reserved for the node relay")
                if request["op"] == "provider_live" and peer_pid != int(row["provider_pid"]):
                    raise AiLinkError("live transport is reserved for the bound supervisor process")
                if request.get("capability") is not None:
                    raise AiLinkError("provider-supplied family bearer is refused")
                if request["op"] == "renew":
                    raise AiLinkError("provider cannot invoke relay token rotation")
                if request["op"] == "test_database":
                    body = request["request"]
                    if (set(body) != {"action"} or not isinstance(body["action"], str)
                            or body["action"] not in {"start", "stop", "status"}
                            or database is None):
                        raise AiLinkError("test database accepts only start, stop or status on its bound macOS task")
                    if body["action"] == "start":
                        row = self._renew_managed(row)
                    try:
                        response = _response(database.call(body["action"]))
                    except Exception as error:
                        detail = str(error) if isinstance(error, RuntimeError) else type(error).__name__
                        response = _response({"ok": False, "error": "test database: " + detail})
                    _send_local(connection, response)
                    return
                row = self._renew_managed(row)
                if request["op"] == "submit_prepared":
                    body = request["request"]
                    if set(body) != {"intent", "request_id"} or not isinstance(body.get("intent"), dict):
                        raise AiLinkError("managed submit shape is malformed")
                    intent = dict(body["intent"])
                    if intent.get("standing_root") is True:
                        raise AiLinkError("managed provider cannot create a standing root")
                    if intent.get("parent_task_id") is None:
                        intent["parent_task_id"] = row["task_id"]
                    intent.pop("standing_root", None)
                    request["request"] = {**body, "intent": intent}
                request["capability"] = row["token"]
                response = forward(self.config.gateway_command, canonical_json(request) + b"\n")
            except (AiLinkError, OSError) as error:
                response = _response({"ok": False, "error": str(error)})
            _send_local(connection, response)

    def _rotate(
        self, *, token: str, task_id: str, purpose: str
    ) -> str:
        claims = _stored_token_claims(
            token, task_id=task_id, purpose=purpose, principal=self.config.family_principal,
        )
        if int(claims["expires_at"]) > int(time.time()) + 300:
            return token
        frame = build_request(
            "renew", {"task_id": task_id}, capability=token
        )
        raw = forward(self.config.gateway_command, frame)
        try:
            value = json.loads(raw.decode("utf-8"))
            rotated = value["agent_capability"]
        except (UnicodeDecodeError, ValueError, KeyError, TypeError) as error:
            raise AiLinkError("family token rotation returned malformed output") from error
        if value.get("ok") is not True or not isinstance(rotated, str) or rotated == token:
            raise AiLinkError("family token rotation was refused")
        if purpose == "managed-provider":
            fresh = _managed_token(
                rotated, task_id, int(claims.get("attempt") or 0),
                host_id=self.config.host_id, principal=self.config.family_principal,
            )
        else:
            fresh = _standing_token(rotated, task_id, principal=self.config.family_principal)
        if fresh.get("root_task_id") != claims.get("root_task_id"):
            raise AiLinkError("family token rotation changed the authority root")
        return rotated

    def _renew_managed(self, row: sqlite3.Row) -> sqlite3.Row:
        with self._binding_lock(f"renew:managed:{row['task_id']}"):
            current = self.store.managed(str(row["task_id"]))
            if current is None or any(
                current[field] != row[field]
                for field in ("attempt", "payload_sha256", "project", "provider_pid", "provider_start")
            ):
                raise AiLinkError("managed relay binding disappeared")
            token = str(current["token"])
            rotated = self._rotate(
                token=token,
                task_id=str(current["task_id"]),
                purpose="managed-provider",
            )
            if rotated != token:
                current = self.store.rotate_managed(current, rotated)
            return current

    def _renew_manual(
        self, row: sqlite3.Row, *, uid: int, sid: int, start: str
    ) -> sqlite3.Row:
        with self._binding_lock(f"renew:manual:{uid}:{sid}:{start}"):
            current = self.store.manual(uid, sid, start)
            if current is None or current["root_task_id"] != row["root_task_id"]:
                raise AiLinkError("manual relay binding disappeared")
            token = str(current["token"])
            rotated = self._rotate(
                token=token,
                task_id=str(current["root_task_id"]),
                purpose="standing-submitter",
            )
            if rotated != token:
                current = self.store.rotate_manual(
                    uid=uid,
                    sid=sid,
                    start=start,
                    old_token=token,
                    new_token=rotated,
                )
            return current

    def release(self, task_id: str, exact: tuple[int, str, str] | None = None) -> None:
        with self._task_registration(task_id), self.lock:
            released = self.store.release(task_id, exact)
            if released is None:
                return
            if not released:
                raise AiLinkError("managed relay release differs from the current attempt")
            current = self.managed_servers.pop(task_id, None)
            if current is not None:
                current[0].close()
                try:
                    current[2].unlink()
                except FileNotFoundError:
                    pass

    def restore(self) -> None:
        for row in self.store.active():
            try:
                # The listener checks exact identity before accepting. A slow
                # probe must not prevent other tasks or registration starting.
                self.start_managed(row)
            except Exception as error:
                syslog.syslog(syslog.LOG_WARNING, "ai-link managed restore failed: " + type(error).__name__)
                try:
                    os.kill(int(row["provider_pid"]), 0)
                except ProcessLookupError:
                    try:
                        with self._task_registration(str(row["task_id"]), blocking=False), self.lock:
                            current = self.store.managed(str(row["task_id"]))
                            if (current is not None and str(row["task_id"]) not in self.managed_servers
                                    and (current["provider_pid"], current["provider_start"]) == (row["provider_pid"], row["provider_start"])):
                                self.store.release(str(row["task_id"]), (row["attempt"], row["payload_sha256"], row["project"]))
                    except UnavailableError:
                        pass  # The next restore pass can retry this task.
                except (OSError, KeyError, TypeError, ValueError):
                    pass

    def _recover_manual_root(
        self, binding: sqlite3.Row, raw: bytes, *, uid: int
    ) -> bytes:
        """Return the already-bound root only for the exact standing request."""
        if binding["standing_request_sha256"] != standing_request_sha256(raw):
            raise AiLinkError("manual process session is already bound to another root")
        binding = self._renew_manual(
            binding,
            uid=uid,
            sid=int(binding["session_id"]),
            start=str(binding["session_start"]),
        )
        root = str(binding["root_task_id"])
        status = forward(
            self.config.gateway_command,
            build_request(
                "family_status", {"task_id": root}, capability=str(binding["token"])
            ),
        )
        value = json.loads(status)
        if value.get("ok") is not True or not isinstance(value.get("task"), dict):
            raise AiLinkError("bound manual root status is unavailable")
        value["created"] = False
        value["server_bound"] = True
        return _response(value)

    def _create_or_recover_manual_root(
        self,
        *,
        raw: bytes,
        peer_uid: int,
        sid: int,
        start: str,
        audit_session: int,
    ) -> bytes:
        """Serialize capacity, the coordinator mint and root-held binding as one local flow."""
        with self.manual_admission_lock:
            binding = self.store.manual_for_peer(
                uid=peer_uid,
                sid=sid,
                start=start,
                audit_session=audit_session,
            )
            if binding is None:
                return self._admit_manual_root(
                    raw=raw, peer_uid=peer_uid, sid=sid, start=start, audit_session=audit_session,
                )
        return self._recover_manual_root(binding, raw, uid=peer_uid)

    def _admit_manual_root(
        self, *, raw: bytes, peer_uid: int, sid: int, start: str, audit_session: int,
    ) -> bytes:
        """Called under manual_admission_lock only for a new binding."""
        # Refuse capacity before the coordinator authority can mint a root; a bind
        # failure after forwarding would orphan that family.
        self.store.ensure_manual_capacity(
            uid=peer_uid, audit_session=audit_session
        )
        namespace = self.store.manual_session_namespace(
            uid=peer_uid, audit_session=audit_session
        )
        response = forward(
            self.config.gateway_command,
            inject_server_session_namespace(raw, namespace),
        )
        value = json.loads(response)
        if value.get("admission_pending") is True:
            # Endpoint evidence is still durable on the coordinator. Keep the local
            # session unbound and let the exact request retry finish it.
            return _response(value)
        token = value.pop("agent_capability", None)
        task = value.get("task")
        if value.get("ok") is True and _admission_was_refused(value):
            # Refused admissions mint no family. Relay the server's primary
            # reason instead of a binding error that only describes its
            # consequence, and leave this session unbound.
            value["server_bound_refused"] = True
            return _response(value)
        if (
            value.get("ok") is not True
            or not isinstance(token, str)
            or not isinstance(task, dict)
        ):
            raise AiLinkError(
                "standing root response omitted its private family binding"
            )
        root = str(task.get("task_id") or "")
        self.store.bind_manual(
            uid=peer_uid,
            sid=sid,
            start=start,
            audit_session=audit_session,
            task_id=root,
            token=token,
            standing_request_sha256=standing_request_sha256(raw),
        )
        value["server_bound"] = True
        return _response(value)

    def manual_connection(self, connection: socket.socket) -> None:
        with connection:
            try:
                peer_pid, peer_uid, _ = peer_credentials(connection)
                if peer_uid != self.config.manual_uid:
                    raise AiLinkError("manual relay peer is not the installed account")
                audit_session = peer_audit_session(connection)
                if self.store.managed_audit_task(
                    uid=peer_uid, audit_session=audit_session
                ) is not None:
                    raise AiLinkError(
                        "managed provider audit session cannot become a manual coordinator"
                    )
                sid, start = session_identity(peer_pid)
                if self.store.managed_session(uid=peer_uid, sid=sid, start=start):
                    raise AiLinkError(
                        "managed provider descendant cannot become a manual coordinator"
                    )
                for row in self.store.active():
                    if descendant(peer_pid, int(row["provider_pid"]), str(row["provider_start"])):
                        raise AiLinkError("managed provider cannot use the manual standing socket")
                binding = self.store.manual_for_peer(
                    uid=peer_uid,
                    sid=sid,
                    start=start,
                    audit_session=audit_session,
                )
                raw = _read_line(connection, MAX_REQUEST_BYTES,
                                 deadline=time.monotonic() + LOCAL_FRAME_TIMEOUT)
                request = parse_request(raw)
                if request["op"] in {ATTEMPTS_SHADOW, ATTEMPT_RESULT}:
                    raise AiLinkError("node observations are reserved for the node relay")
                if request.get("server_session_namespace") is not None:
                    raise AiLinkError(
                        "manual provider cannot supply a server session namespace"
                    )
                if request.get("capability") is not None:
                    raise AiLinkError("manual relay accepts no provider bearer")
                if request["op"] == "test_database":
                    raise AiLinkError("test database requires a managed macOS task, not a manual session")
                if binding is None:
                    if request["op"] != "submit_prepared":
                        raise AiLinkError("manual session has no standing family binding")
                    body = request["request"]
                    intent = body.get("intent") if isinstance(body, dict) else None
                    if not isinstance(intent, dict) or intent.get("standing_root") is not True or intent.get("parent_task_id") is not None:
                        raise AiLinkError("an unbound manual session may create only one standing root")
                    response = self._create_or_recover_manual_root(
                        raw=raw,
                        peer_uid=peer_uid,
                        sid=sid,
                        start=start,
                        audit_session=audit_session,
                    )
                else:
                    if (
                        request["op"] == "submit_prepared"
                        and isinstance(request.get("request"), dict)
                        and isinstance(request["request"].get("intent"), dict)
                        and request["request"]["intent"].get("standing_root") is True
                    ):
                        response = self._recover_manual_root(
                            binding, raw, uid=peer_uid
                        )
                        _send_local(connection, response)
                        return
                    binding = self._renew_manual(
                        binding,
                        uid=peer_uid,
                        sid=int(binding["session_id"]),
                        start=str(binding["session_start"]),
                    )
                    if request["op"] == "submit_prepared":
                        body = request["request"]
                        intent = dict(body.get("intent") or {})
                        if intent.get("standing_root") is True:
                            raise AiLinkError("manual process session is already bound to a root")
                        if intent.get("parent_task_id") is None:
                            intent["parent_task_id"] = binding["root_task_id"]
                        intent.pop("standing_root", None)
                        request["request"] = {**body, "intent": intent}
                    if request["op"] == "renew":
                        raise AiLinkError("manual provider cannot invoke relay token rotation")
                    request["capability"] = binding["token"]
                    response = forward(self.config.gateway_command, canonical_json(request) + b"\n")
            except (AiLinkError, OSError, ValueError) as error:
                response = _response({"ok": False, "error": str(error)})
            _send_local(connection, response)


def _bind_listener(path: Path, *, mode: int, uid: int = 0, gid: int = -1) -> socket.socket:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        path.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    os.chown(path, uid, gid)
    os.chmod(path, mode)
    server.listen(16)
    server.settimeout(0.5)
    return server


def serve(
    relay: Relay,
    *,
    manual_socket: Path,
    registration_socket: Path,
    socket_gid: int,
    socket_uid: int = 0,
    credentials: Callable[[socket.socket], tuple[int, int, int]] = peer_credentials,
) -> None:
    global peer_credentials
    original_credentials = peer_credentials
    peer_credentials = credentials
    manual = _bind_listener(manual_socket, mode=0o660, uid=socket_uid, gid=socket_gid)
    registration = _bind_listener(
        registration_socket, mode=0o660, uid=socket_uid, gid=socket_gid
    )
    relay.restore()
    relay.reconcile_databases()

    def registrations() -> None:
        while not STOP.is_set():
            try:
                connection, _ = registration.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                if STOP.is_set():
                    return
                connection.settimeout(10)
                started = time.monotonic()
                try:
                    pid, uid, _ = credentials(connection)
                    response = relay.register(
                        _read_line(connection, MAX_REGISTER_BYTES,
                                   deadline=started + 10),
                        peer_pid=pid,
                        peer_uid=uid,
                        peer_audit_session_id=peer_audit_session(connection),
                        deadline=started + 28,
                    )
                    reply = _response(response)
                except (AiLinkError, OSError) as error:
                    reply = _response({"ok": False, "error": str(error)})
                except Exception as error:
                    # A verifier timeout or DB exception must fail this request,
                    # not silently kill a registration consumer.
                    detail = type(error).__name__
                    if isinstance(error, subprocess.TimeoutExpired):
                        # Never stringify TimeoutExpired: its argv can contain
                        # the signed capability. Only fixed executable labels.
                        command = error.cmd
                        executable = command[0] if isinstance(command, (list, tuple)) and command and isinstance(command[0], str) else ""
                        verifier = getattr(getattr(relay, "config", None), "endpoint_verifier", None)
                        label = "ps" if executable == "/bin/ps" else "verifier" if verifier and executable == str(verifier) else "other"
                        detail += " stage=" + label
                    syslog.syslog(syslog.LOG_ERR, "ai-link relay registration failed: " + detail)
                    reply = _response({"ok": False, "error": "root relay temporarily unavailable"
                        if isinstance(error, subprocess.TimeoutExpired) else "root relay registration failed"})
                if time.monotonic() - started >= 5:
                    syslog.syslog(syslog.LOG_WARNING, "ai-link relay registration slow")
                try:
                    connection.settimeout(10)
                    connection.sendall(reply)
                except OSError:
                    syslog.syslog(syslog.LOG_WARNING, "ai-link relay registration response disconnected")

    # Signature verification may consume its full bounded deadline. Keep
    # independent task registrations moving without spawning per-request work.
    registration_workers = [
        threading.Thread(target=registrations, name=f"relay-registration-{index}")
        for index in range(4)
    ]
    started_workers: list[threading.Thread] = []
    next_restore = time.monotonic() + 5
    try:
        for worker in registration_workers:
            worker.start()
            started_workers.append(worker)
        while not STOP.is_set():
            if any(not worker.is_alive() for worker in started_workers) and not STOP.is_set():
                raise AiLinkError("relay registration worker stopped")
            if time.monotonic() >= next_restore:
                relay.restore()
                relay.reconcile_databases()
                next_restore = time.monotonic() + 5
            try:
                connection, _ = manual.accept()
            except socket.timeout:
                continue
            threading.Thread(target=relay.manual_connection, args=(connection,), daemon=True).start()
    finally:
        STOP.set()
        manual.close()
        registration.close()
        for worker in started_workers:
            worker.join()
        peer_credentials = original_credentials
        for path in (manual_socket, registration_socket):
            try:
                path.unlink()
            except FileNotFoundError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--store", type=Path, default=DEFAULT_STORE)
    parser.add_argument("--manual-socket", type=Path, default=DEFAULT_MANUAL_SOCKET)
    parser.add_argument("--registration-socket", type=Path, default=DEFAULT_REGISTER_SOCKET)
    parser.add_argument("--socket-gid", required=True, type=int)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        if os.geteuid() != 0:
            raise AiLinkError("macOS agent relay must run as root")
        for path in (args.store, args.manual_socket, args.registration_socket):
            if not path.is_absolute() or ".." in path.parts:
                raise AiLinkError("relay runtime paths must be absolute lexical paths")
        if args.check:
            print("agent-relayd: configuration valid")
            return 0
        relay_mux_reset(config.gateway_command)
        # SQLite may recreate WAL/SHM files after checkpoints. Keep every
        # future sidecar private, not only the files present during startup.
        os.umask(0o077)
        store = RelayStore(
            args.store, principal=config.family_principal,
            manual_session_domain=config.manual_session_domain,
        )
        relay = Relay(config, store)

        def stop(_signum, _frame) -> None:
            STOP.set()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        try:
            try:
                threading.Thread(target=report_attempts, args=(config, args.store.parent),
                                 name="relay-shadow-attempts", daemon=True).start()
            except RuntimeError as error:
                syslog.syslog(syslog.LOG_WARNING, "ai-link shadow reports: " + type(error).__name__)
            serve(
                relay,
                manual_socket=args.manual_socket,
                registration_socket=args.registration_socket,
                socket_gid=args.socket_gid,
            )
        finally:
            store.close()
        return 0
    except (AiLinkError, OSError, sqlite3.Error) as error:
        print(f"agent-relayd: {error}", file=sys.stderr)
        return 69


if __name__ == "__main__":
    raise SystemExit(main())
