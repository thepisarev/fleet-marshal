"""Bounded client for the managed task-family broker surface."""

from __future__ import annotations

import os
import errno
import base64
import json
import socket
import stat
import subprocess
import time
import secrets
import fcntl
import re
from pathlib import Path
from typing import Any, Sequence

from .agent_protocol import MAX_RESPONSE_BYTES, build_request, parse_response
from .core_profile import PROFILE
from .delegation import MAX_DESCENDANTS
from .errors import AiLinkError, UnavailableError
from .util import TASK_ID_RE


DEFAULT_SOCKET = Path("/run/ai-link/agent.sock")
CAPABILITY_ENV = "AI_LINK_TASK_CAPABILITY"
TASK_ID_ENV = "AI_LINK_TASK_ID"
# The installed session launcher owns these unit, environment and state names.
SESSION_UNIT_PREFIX = "kzc-"
SESSION_ID_ENV = "KZC_SESSION_ID"
SESSION_STATE = Path(".local/state/kzc")
# The private launcher already diagnoses this failure using its command name.
SESSION_LAUNCHER = SESSION_STATE.name if PROFILE.name == "private" else "coordinator"
SESSION_REQUIRED = f"remote agent requires a {SESSION_LAUNCHER} session with a persistent nonce"


def transport_unavailable(message: str, *, returncode: int | None = None) -> bool:
    """Shared observation/recovery classifier, never an authority retry."""
    text = message.strip().removeprefix("ai-link: ").removeprefix("ai-link-agent-gateway: ")
    if "\n" in text or "Permission denied" in text:
        return False
    if returncode == 255 and any(marker in text for marker in (
        "Connection timed out", "Connection refused", "Connection reset",
        "Broken pipe", "Connection closed", "No route to host",
        "Network is unreachable", "Could not resolve hostname",
    )):
        return True
    if text.startswith("agent gateway is unavailable:"):
        return True
    if text == "agent family backend returned an invalid response":
        return True
    for prefix in ("agent broker is unavailable: ", "agent family backend is unavailable: "):
        if text.startswith(prefix):
            reason = text[len(prefix):]
            return reason == "timed out" or any(reason.startswith(f"[Errno {number}] ")
                for number in (2, 32, 54, 60, 61, 104, 110, 111))
    return False


def _remote_pane_pids(identifier: str) -> set[int]:
    """Only an owned live session socket may identify a tmux-spawn process tree."""
    if not re.fullmatch(r"s-[A-Za-z0-9._-]+", identifier):
        return set()
    path = Path.home() / SESSION_STATE / "tmux" / (identifier + ".sock")
    try:
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            return set()
        active = subprocess.run(
            ["systemctl", "--user", "is-active", "--quiet",
             f"{SESSION_UNIT_PREFIX}{identifier}.service"],
            capture_output=True, timeout=2, check=False)
        if active.returncode:
            return set()
        panes = subprocess.run(
            ["tmux", "-S", str(path), "list-panes", "-a", "-F", "#{pane_pid}"],
            capture_output=True, text=True, timeout=2, check=False)
        if panes.returncode:
            return set()
        return {int(line) for line in panes.stdout.splitlines()
                if line.isascii() and line.isdigit()}
    except (OSError, subprocess.TimeoutExpired):
        return set()


def _remote_ancestors(identifier: str, proc: Path = Path("/proc")) -> list[tuple[int, str, float]]:
    """Nearest Claude process first; PID alone is not a process identity."""
    found, seen, pid = [], set(), os.getpid()
    lineage, candidates = [], []
    try:
        boot = time.time() - float((proc / "uptime").read_text().split()[0])
        while pid > 1 and pid not in seen and len(seen) < 64:
            seen.add(pid)
            directory = proc / str(pid)
            if directory.stat().st_uid != os.getuid():
                break
            fields = (directory / "stat").read_text().rsplit(")", 1)[1].split()
            command = (directory / "cmdline").read_bytes().split(b"\0")[:3]
            cgroup = (directory / "cgroup").read_text()
            executable = command[1] if Path(os.fsdecode(command[0])).name in {"node", "nodejs"} and len(command) > 1 else command[0]
            lineage.append(pid)
            if Path(os.fsdecode(executable)).name in {"claude", "claude-code"} or b"/claude/versions/" in executable:
                candidate = (pid, fields[19], boot + int(fields[19]) / os.sysconf("SC_CLK_TCK"))
                candidates.append((len(lineage) - 1, candidate))
                unit = re.escape(f"{SESSION_UNIT_PREFIX}{identifier}.service")
                if re.search(rf"/{unit}(?:/|\n|$)", cgroup):
                    found.append(candidate)
            pid = int(fields[1])
    except (OSError, ValueError, IndexError):
        pass
    if found:
        return found
    panes = _remote_pane_pids(identifier) if candidates else set()
    return [candidate for index, candidate in candidates
            if any(ancestor in panes for ancestor in lineage[index:])]


def remote_client_session() -> str:
    """Resolve a resumed Claude transcript to its original session nonce.

    A bare Claude resume picker decides its UUID after launch, so resolve the
    provider's existing PID registry lazily, before sending any remote intent.
    The nonce is not authority: the gateway still binds it to its SSH principal.
    """
    identifier = os.environ.get(SESSION_ID_ENV, "")
    nonce = os.environ.get("AI_LINK_CLIENT_SESSION", "")
    if not re.fullmatch(r"s-[A-Za-z0-9._-]+", identifier):
        raise AiLinkError(SESSION_REQUIRED)
    home = Path.home()
    state = home / SESSION_STATE / "sessions"
    archive = state.with_name("archive")
    metadata = state / (identifier + ".json")
    ancestors = _remote_ancestors(identifier)
    starts = {pid: started for pid, _ticks, started in ancestors}
    candidates = {}
    provider = None
    for entry in (home / ".claude/sessions").glob("*.json"):
        try:
            value = json.loads(entry.read_text())
            pid = value.get("pid")
            stamp = entry.stat().st_mtime
            if pid in starts and stamp >= starts[pid] - 0.1 and re.fullmatch(
                r"[0-9a-fA-F-]{36}", str(value.get("sessionId", ""))
            ):
                if pid not in candidates or stamp > candidates[pid][0]:
                    candidates[pid] = (stamp, value["sessionId"])
        except (OSError, ValueError, TypeError):
            continue
    for pid, ticks, _started in ancestors[:1]:
        if pid in candidates and any(other_pid == pid and other_ticks == ticks
                for other_pid, other_ticks, _ in _remote_ancestors(identifier)):
            provider = candidates[pid][1]
            break
    if provider is None:
        raise AiLinkError("remote agent cannot bind the active Claude transcript yet")
    try:
        with (state / ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not metadata.exists():
                metadata = archive / metadata.name
            current = json.loads(metadata.read_text())
            original = dict(current)
            mapping = dict(current.get("client_sessions", {}))
            if current.get("claude_session_id"):
                mapping.setdefault(current["claude_session_id"], current.get("client_session"))
            if provider not in mapping:
                for directory in (state, archive):
                    for entry in directory.glob("*.json"):
                        try:
                            previous = json.loads(entry.read_text())
                            candidate = previous.get("client_sessions", {}).get(provider)
                            if candidate is None and previous.get("claude_session_id") == provider:
                                candidate = previous.get("client_session")
                            if isinstance(candidate, str) and re.fullmatch(r"[0-9a-f]{64}", candidate):
                                mapping[provider] = candidate
                        except (OSError, ValueError, TypeError, AttributeError):
                            continue
            nonce = mapping.get(provider) or (
                secrets.token_hex(32) if current.get("claude_session_id") else
                current.get("client_session") or nonce or secrets.token_hex(32))
            if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce):
                raise AiLinkError(SESSION_REQUIRED)
            mapping[provider] = nonce
            current.update(client_session=nonce, claude_session_id=provider, client_sessions=mapping)
            if current == original:
                return nonce
            temporary = metadata.with_name(metadata.name + "." + secrets.token_hex(8))
            try:
                with open(temporary, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
                    json.dump(current, output)
                os.replace(temporary, metadata)
            finally:
                temporary.unlink(missing_ok=True)
    except (OSError, ValueError, TypeError) as error:
        raise AiLinkError(f"remote agent session metadata is unavailable: {error}") from error
    return nonce


def read_capability(path: Path | str) -> str:
    """Read the wrapper-created bearer-risk token without following a link."""
    target = Path(path)
    if target.is_symlink():
        raise AiLinkError("refusing symlink task capability")
    info = target.stat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_nlink != 1
        or info.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
    ):
        raise AiLinkError("task capability must be a private single-link regular file")
    data = target.read_bytes()
    if not data or len(data) > 24 * 1024:
        raise AiLinkError("task capability file is empty or oversized")
    try:
        encoded = data.decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise AiLinkError("task capability file is not base64 text") from error
    if not encoded or any(character.isspace() for character in encoded):
        raise AiLinkError("task capability file contains malformed base64 text")
    _validate_capability_text(encoded)
    return encoded


def _validate_capability_text(encoded: str) -> dict[str, Any]:
    try:
        token = base64.b64decode(encoded.encode("ascii"), validate=True)
        document = json.loads(token.decode("utf-8"))
        claims = document["claims"]
    except (UnicodeDecodeError, ValueError, KeyError, TypeError) as error:
        raise AiLinkError("task capability is not signed canonical JSON text") from error
    if (
        document.get("schema_version") != 1
        or document.get("kind") != "ai-link-task-family"
        or not isinstance(claims, dict)
        or not isinstance(claims.get("expires_at"), int)
        or claims["expires_at"] < int(time.time())
    ):
        raise AiLinkError("task capability is expired or malformed")
    return claims


def capability_claims(encoded: str) -> dict[str, Any]:
    """Return locally shape/expiry-validated claims; the broker verifies MAC."""
    return _validate_capability_text(encoded)


def capability_cache_path(state_dir: Path | str, task_id: str) -> Path:
    if not TASK_ID_RE.fullmatch(task_id):
        raise AiLinkError("task capability cache key is malformed")
    return Path(state_dir) / "agent-capabilities" / f"{task_id}.cap"


def _private_cache_directory(state_dir: Path | str) -> Path:
    directory = Path(state_dir) / "agent-capabilities"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink():
        raise AiLinkError("refusing symlink agent capability cache")
    info = directory.stat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
    ):
        raise AiLinkError("agent capability cache must be a private owned directory")
    os.chmod(directory, 0o700)
    return directory


def _prune_and_count_family(directory: Path, root_task_id: str) -> int:
    """Remove expired private entries and count aliases for one signed root."""
    count = 0
    now = int(time.time())
    for path in directory.iterdir():
        if path.suffix != ".cap":
            continue
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
        ):
            raise AiLinkError("agent capability cache contains an unsafe entry")
        try:
            claims = _validate_capability_text(path.read_text(encoding="ascii").strip())
        except AiLinkError as error:
            # Expiry is the only cache condition that is safe to clean up.
            try:
                raw = base64.b64decode(path.read_bytes().strip(), validate=True)
                expires_at = json.loads(raw.decode("utf-8"))["claims"]["expires_at"]
            except (ValueError, UnicodeDecodeError, KeyError, TypeError):
                raise AiLinkError("agent capability cache contains malformed data") from error
            if not isinstance(expires_at, int) or expires_at >= now:
                raise
            path.unlink()
            continue
        if claims.get("root_task_id") == root_task_id:
            count += 1
    return count


def persist_capability(
    state_dir: Path | str,
    task_id: str,
    encoded: str,
    *,
    family_alias: bool = False,
) -> Path:
    """Atomically cache a task-family token without ever printing it.

    A standing token is root-bound in its signed claims, but authenticated
    broker responses may safely alias the same token under returned descendant
    IDs.  The server remains authoritative: the alias is only local lookup
    convenience and cannot widen the signed family.
    """
    claims = _validate_capability_text(encoded)
    if claims.get("task_id") != task_id and not family_alias:
        raise AiLinkError("standing capability belongs to a different root task")
    if family_alias and claims.get("purpose") != "standing-submitter":
        raise AiLinkError("only a standing family capability may be cached as an alias")
    directory = _private_cache_directory(state_dir)
    target = capability_cache_path(state_dir, task_id)
    if target.exists() or target.is_symlink():
        info = target.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise AiLinkError("refusing unsafe existing task capability cache entry")
        current = read_capability(target)
        if current == encoded:
            return target
    family_entries = _prune_and_count_family(directory, str(claims["root_task_id"]))
    if not target.exists() and family_entries >= MAX_DESCENDANTS + 1:
        raise AiLinkError("task-family capability cache reached its descendant guard")
    temporary = directory / f".{task_id}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        data = encoded.encode("ascii") + b"\n"
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise AiLinkError("capability cache write ended early")
            view = view[written:]
        os.fsync(descriptor)
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(descriptor)
    os.replace(temporary, target)
    directory_descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)
    return target


def cache_family_aliases(
    state_dir: Path | str, task_ids: Sequence[str], encoded: str
) -> list[Path]:
    """Cache one authenticated standing token under bounded descendant IDs."""
    unique = sorted(set(task_ids))
    if len(unique) > MAX_DESCENDANTS:
        raise AiLinkError("agent response exceeds the descendant cache guard")
    return [
        persist_capability(state_dir, task_id, encoded, family_alias=True)
        for task_id in unique
    ]


def cached_capability(state_dir: Path | str, task_id: str) -> str:
    return read_capability(capability_cache_path(state_dir, task_id))


def capability_from_environment(*, required: bool = True) -> str | None:
    path = os.environ.get(CAPABILITY_ENV)
    if not path:
        if required:
            raise AiLinkError(f"{CAPABILITY_ENV} is not set by a managed session")
        return None
    return read_capability(path)


class AgentClient:
    """One exact unix or purpose-limited command transport.

    Command transport is for an already-registered endpoint SSH identity. The argv
    comes from root-owned config and is executed without a shell; the client
    never accepts a hostname, private key or arbitrary remote command from a
    managed task.
    """

    def __init__(
        self,
        *,
        socket_path: Path | str | None = DEFAULT_SOCKET,
        command: Sequence[str] | None = None,
        timeout: int = 30,
        server_bound: bool = False,
    ) -> None:
        if (socket_path is None) == (command is None):
            raise AiLinkError("agent client needs exactly one configured transport")
        self.socket_path = Path(socket_path) if socket_path is not None else None
        self.command = tuple(command) if command is not None else None
        if self.command is not None and (
            not self.command or any(not isinstance(item, str) or not item for item in self.command)
        ):
            raise AiLinkError("agent command transport argv is malformed")
        self.timeout = timeout
        self.server_bound = bool(server_bound)

    @classmethod
    def from_config(cls, value: dict[str, Any] | None) -> "AgentClient":
        config = dict(value or {"transport": "unix", "socket": str(DEFAULT_SOCKET)})
        transport = config.get("transport")
        if transport == "unix" and set(config) in (
            {"transport", "socket"},
            {"transport", "socket", "server_bound"},
        ):
            path = Path(str(config["socket"]))
            if not path.is_absolute() or ".." in path.parts:
                raise AiLinkError("config.agent.socket must be an absolute lexical path")
            server_bound = config.get("server_bound", False)
            if not isinstance(server_bound, bool):
                raise AiLinkError("config.agent.server_bound must be boolean")
            return cls(socket_path=path, server_bound=server_bound)
        if transport == "command" and set(config) in (
            {"transport", "command"}, {"transport", "command", "server_bound"}
        ):
            command = config["command"]
            if not isinstance(command, list):
                raise AiLinkError("config.agent.command must be an argv array")
            server_bound = config.get("server_bound", False)
            if not isinstance(server_bound, bool):
                raise AiLinkError("config.agent.server_bound must be boolean")
            return cls(socket_path=None, command=command, server_bound=server_bound, timeout=90 if server_bound else 30)
        raise AiLinkError("config.agent must select one exact unix or command transport")

    def call(
        self,
        operation: str,
        request: dict[str, Any] | None = None,
        *,
        capability: str | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        frame = build_request(
            operation, request, capability=capability, request_id=request_id
        )
        if self.command is not None and self.server_bound:
            if capability is not None:
                raise AiLinkError("server-bound remote transport does not accept bearer capabilities")
            value = json.loads(frame)
            value["client_session"] = remote_client_session()
            from .util import canonical_json
            frame = canonical_json(value) + b"\n"
        raw = self._unix(frame) if self.socket_path is not None else self._command(frame)
        response = parse_response(raw)
        if not response["ok"]:
            error = str(response.get("error") or "agent broker refused request")
            raise (UnavailableError if error.startswith("UnavailableError:") else AiLinkError)(error)
        return response

    def _unix(self, frame: bytes) -> bytes:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(self.timeout)
        try:
            connection.connect(str(self.socket_path))
            connection.sendall(frame)
            try:
                connection.shutdown(socket.SHUT_WR)
            except OSError as error:
                # A one-frame server may send its complete reply and close
                # before the client half-closes. The sent bytes are already
                # fixed; ENOTCONN/EPIPE here is not a transport retry signal.
                if error.errno not in {getattr(errno, "ENOTCONN", 57), errno.EPIPE}:
                    raise
            return _readline(connection)
        except (OSError, socket.timeout) as error:
            raise UnavailableError(f"agent broker is unavailable: {error}") from error
        finally:
            connection.close()

    def _command(self, frame: bytes) -> bytes:
        assert self.command is not None
        try:
            completed = subprocess.run(
                list(self.command),
                input=frame,
                capture_output=True,
                check=False,
                timeout=self.timeout,
                env={"PATH": "/usr/bin:/bin"},
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise UnavailableError(f"agent gateway is unavailable: {error}") from error
        if completed.returncode != 0:
            detail = " ".join(completed.stderr.decode("utf-8", "replace").split())
            if transport_unavailable(detail, returncode=completed.returncode):
                if completed.returncode == 255:
                    raise UnavailableError(f"agent gateway is unavailable: SSH transport exited 255: {detail[:240]}")
                raise UnavailableError(detail.removeprefix("ai-link: ").removeprefix("ai-link-agent-gateway: "))
            raise AiLinkError(
                f"agent gateway failed with {completed.returncode}"
                + (f": {detail[:240]}" if detail else "")
            )
        if len(completed.stdout) > MAX_RESPONSE_BYTES + 1:
            raise AiLinkError("agent gateway response exceeds its protocol bound")
        return completed.stdout.rstrip(b"\n")


def _readline(connection: socket.socket) -> bytes:
    result = bytearray()
    while len(result) <= MAX_RESPONSE_BYTES:
        chunk = connection.recv(min(65536, MAX_RESPONSE_BYTES + 1 - len(result)))
        if not chunk:
            break
        result.extend(chunk)
        if b"\n" in chunk:
            line, trailing = bytes(result).split(b"\n", 1)
            if trailing:
                raise AiLinkError("agent broker returned trailing bytes")
            return line
    if len(result) > MAX_RESPONSE_BYTES:
        raise AiLinkError("agent broker response exceeds its protocol bound")
    if not result:
        raise AiLinkError("agent broker closed without a response")
    return bytes(result)
