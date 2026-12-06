"""One isolated Codex App Server, owned by the existing endpoint supervisor.

No listener, implicit resume, automatic resend, or task authorization lives here.
The caller authenticates the task/attempt and persists inputs and delivery state.
Only observable messages enter the public stream; reasoning/auth frames do not.
"""
from __future__ import annotations

import json
import os
import pwd
import queue
import stat
import subprocess
import sys
import threading
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

from .install_trust import trusted_shared_parent


class AppServerError(RuntimeError):
    pass


class DeliveryUnknown(AppServerError):
    """The caller must reconcile, never silently send the input a second time."""


PUBLIC_ITEMS = frozenset({
    "userMessage", "agentMessage", "commandExecution", "fileChange",
    "mcpToolCall", "dynamicToolCall", "webSearch", "imageView",
})
PUBLIC_NOTIFICATIONS = frozenset({
    "turn/started", "turn/completed", "turn/plan/updated", "turn/diff/updated",
    "item/agentMessage/delta", "item/commandExecution/outputDelta",
    "item/fileChange/outputDelta", "item/started", "item/completed",
})


_ADVISOR_SOURCE = Path(__file__).with_name("private") / "advisors.py"
_PRO_LIB = Path("/usr/local/lib")
_PRO_INSTALL = _PRO_LIB / "ai-link"


def _trusted_pro_lib(info: os.stat_result) -> bool:
    # Use the same account group list as the installer.
    uid = os.geteuid()
    groups = ()
    if uid != 0 and info.st_uid == uid:
        try:
            account = pwd.getpwuid(uid)
        except KeyError:
            return False
        groups = os.getgrouplist(account.pw_name, account.pw_gid)
    return trusted_shared_parent(info, root_uid=0, wheel_gid=0,
                                 executor_uid=uid, executor_groups=groups)


def read_trusted_installation_file(path: Path) -> bytes:
    """Read a pinned installation file using the macOS policy for its shared parent."""
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise AppServerError("invalid installation path")
    directories = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    opened = []
    try:
        opened.append(os.open("/", directories))
        for part in path.parts[1:-1]:
            opened.append(os.open(part, directories, dir_fd=opened[-1]))
        opened.append(os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                              dir_fd=opened[-1]))
        pro_install = sys.platform == "darwin" and _PRO_INSTALL in path.parents
        for component, fd in zip((*reversed(path.parents), path), opened):
            info = os.fstat(fd)
            if pro_install and component == _PRO_LIB:
                if not _trusted_pro_lib(info):
                    raise AppServerError(f"unsafe shared installation parent: {component}")
            elif info.st_uid != 0 or info.st_mode & 0o022:
                raise AppServerError("installation files and parents must be root-owned "
                                     "and protected from group/other writes")
        if not stat.S_ISREG(info.st_mode):
            raise AppServerError("installation file must be a regular file")
        with os.fdopen(opened[-1], "rb", closefd=False) as stream:
            return stream.read()
    except FileNotFoundError:
        raise
    except OSError as error:
        raise AppServerError(f"cannot securely open {path}: {error}") from error
    finally:
        for fd in reversed(opened):
            os.close(fd)


def advisor_policy_installed() -> bool:
    """A missing policy is expected on public installations."""
    try:
        read_trusted_installation_file(_ADVISOR_SOURCE)
    except FileNotFoundError:
        return False
    return True


def load_advisor_policy() -> ModuleType:
    try:
        source = read_trusted_installation_file(_ADVISOR_SOURCE)
    except FileNotFoundError as error:
        raise AppServerError("advisor MCP policy requested but not installed") from error
    # A normal import would reopen the path and could execute package initializers
    # or bytecode that was never inspected. Compile only the bytes just verified.
    name = f"{__package__}.private.advisors"
    module = ModuleType(name)
    module.__file__ = str(_ADVISOR_SOURCE)
    module.__package__ = name.rpartition(".")[0]
    exec(compile(source, module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module


def __getattr__(name: str) -> Any:
    """Expose compatibility constants supplied by the installed policy."""
    if name.isupper() and advisor_policy_installed():
        exports = load_advisor_policy().LEGACY_EXPORTS
        if name in exports:
            return exports[name]
    raise AttributeError(name)


def codex_helper_limit() -> int:
    """Endpoint setting, shared by live sessions and ordinary CLI launches."""
    value = os.environ.get("AI_LINK_CODEX_MAX_HELPERS", "3")
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 2147483647:
        raise AppServerError("AI_LINK_CODEX_MAX_HELPERS must be an integer from 1 to 2147483647")
    return int(value)


def endpoint_overrides(effective: dict[str, Any], *, writable_roots: list[str],
                       agents: bool, network: bool, advisors: bool = False,
                       operator_mode: str = "off", **private_options: Any) -> dict[str, Any]:
    """Disable personal integrations except explicitly granted tools.

    Empty tables MERGE with lower-priority config; mcp_servers={} is not enough.
    Keys use App Server's dotted override paths. Do not copy secrets/options
    back from config/read: auth stays in the owner's installed MCP config.
    """
    result: dict[str, Any] = {
        "web_search": "live", "approval_policy": "never", "notify": [],
        "agents.enabled": agents,
        "agents.max_concurrent_threads_per_session": codex_helper_limit(),
        "sandbox_workspace_write.writable_roots": writable_roots,
        "sandbox_workspace_write.network_access": network,
        "apps._default.enabled": False, "features.memories": False,
        "features.apps": False, "features.hooks": False, "features.plugins": False,
    }
    if operator_mode not in {"off", "read", "write"}:
        raise AppServerError("invalid operator mode")
    for table in ("mcp_servers", "plugins"):
        for name in effective.get(table) or {}:
            if any(c in name for c in '."\\'):
                raise AppServerError("integration name is not supported by dotted config overrides")
            result[f"{table}.{name}.enabled"] = False
    if private_options.keys() == {"activated_mcp"} and private_options["activated_mcp"] is False:
        advisors = False
    elif private_options:
        advisors = load_advisor_policy().advisor_request(private_options)
    if advisors or operator_mode != "off":
        servers = effective.get("mcp_servers") or {}
        grants = load_advisor_policy().tool_grants(
            servers, advisors=advisors, operator_mode=operator_mode)
        for name, tools in grants.items():
            if name not in servers:
                raise AppServerError("MCP policy granted an unconfigured server")
            result[f"mcp_servers.{name}.enabled"] = True
            result[f"mcp_servers.{name}.enabled_tools"] = list(tools)
            result[f"mcp_servers.{name}.default_tools_approval_mode"] = "approve"
    for name, value in (effective.get("hooks") or {}).items():
        if isinstance(value, list):
            result[f"hooks.{name}"] = []
    return result


def validate_mcp_status(status: dict[str, Any], config: dict[str, Any]) -> None:
    """Do not accidentally expose personal integrations through a task launch."""
    if status.get("nextCursor"):
        raise AppServerError("unexpected paginated MCP inventory; refusing live launch")
    for item in status.get("data", []):
        tools = item.get("tools") or {}
        name = item.get("name")
        if not tools:
            continue
        if (not isinstance(name, str) or any(c in name for c in '."\\')
                or config.get(f"mcp_servers.{name}.enabled") is not True
                or not set(tools).issubset(config.get(f"mcp_servers.{name}.enabled_tools", []))):
            raise AppServerError("unapproved MCP tools remain enabled; refusing live launch")


def public_notification(frame: dict[str, Any], thread_id: str) -> dict[str, Any] | None:
    """Filter legacy duplicate events, other threads and hidden reasoning."""
    method, params = frame.get("method"), frame.get("params", {})
    if method not in PUBLIC_NOTIFICATIONS or not isinstance(params, dict):
        return None
    if params.get("threadId") != thread_id:
        return None
    if method in {"item/started", "item/completed"}:
        if params.get("item", {}).get("type") not in PUBLIC_ITEMS:
            return None
    # turn objects can contain the entire history, including reasoning items.
    if method in {"turn/started", "turn/completed"}:
        turn = params.get("turn", {})
        params = {"threadId": thread_id, "turn": {
            key: turn[key] for key in ("id", "status", "error") if key in turn
        }}
    return {"method": method, "params": params}


class CodexAppServer:
    """Synchronous RPC with a continuously drained stdio reader.

    Operation serialization belongs to the caller. The reader never invokes
    RPC/caller callbacks, so tools and large notification streams cannot block
    acknowledgements. Each instance starts a new server, never the GUI daemon.
    """

    def __init__(self, argv: list[str], *, cwd: Path, stderr: Any,
                 env: dict[str, str] | None = None,
                 process_factory: Callable[..., Any] = subprocess.Popen):
        self.process = process_factory(argv, cwd=str(cwd), env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
            text=True, encoding="utf-8", bufsize=1)
        self._lock = threading.RLock()
        self._writes = threading.Lock()
        self._pending: dict[int, queue.Queue] = {}
        self._serial = 0
        self._closed = False
        self._notifications: queue.Queue = queue.Queue(maxsize=1024)
        self._stream_fault: str | None = None
        self.thread_id: str | None = None
        self.turn_id: str | None = None
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _send(self, frame: dict[str, Any]) -> None:
        with self._writes:
            self.process.stdin.write(json.dumps(frame, ensure_ascii=False) + "\n")
            self.process.stdin.flush()

    def _read(self) -> None:
        try:
            for line in self.process.stdout:
                frame = json.loads(line)
                if not isinstance(frame, dict):
                    raise ValueError("non-object App Server frame")
                if "method" in frame and "id" in frame:
                    # No automatic permissions, dynamic tools or user answers.
                    # Endpoint approvalPolicy=never should prevent approvals.
                    self._send({"id": frame["id"], "error": {
                        "code": -32601, "message": "Interactive client requests are unavailable"}})
                elif "id" in frame:
                    with self._lock:
                        waiter = self._pending.get(frame["id"])
                    if waiter is not None:
                        waiter.put(frame)
                else:
                    visible = public_notification(frame, self.thread_id or "")
                    if visible is not None:
                        # Incremental previews are expendable: completed items
                        # and turn lifecycle events are authoritative. Reserve
                        # room for those while synchronous RPC waits drain no
                        # notifications. Never block the RPC reader on output.
                        if (visible["method"] in {
                            "item/agentMessage/delta", "item/commandExecution/outputDelta",
                            "item/fileChange/outputDelta", "turn/diff/updated",
                            "turn/plan/updated",
                        } and self._notifications.qsize() >= 960):
                            continue
                        try:
                            self._notifications.put_nowait(visible)
                        except queue.Full:
                            self._stream_fault = "App Server observer fell behind; stream is incomplete"
        except (ValueError, OSError, TypeError) as error:
            self._stream_fault = f"App Server stream invalid: {error}"
        finally:
            with self._lock:
                self._closed = True
                for waiter in self._pending.values():
                    waiter.put({"transport_closed": True})

    def rpc(self, method: str, params: dict[str, Any], *, timeout: float = 30) -> dict[str, Any]:
        waiter: queue.Queue = queue.Queue()
        with self._lock:
            if self._closed:
                raise AppServerError("App Server is closed; input was not sent")
            self._serial += 1
            identifier = self._serial
            self._pending[identifier] = waiter
        try:
            try:
                self._send({"id": identifier, "method": method, "params": params})
                frame = waiter.get(timeout=timeout)
            except (OSError, ValueError, queue.Empty) as error:
                raise DeliveryUnknown(f"{method}: acknowledgement unavailable; do not resend") from error
            if frame.get("transport_closed"):
                raise DeliveryUnknown(f"{method}: transport closed before acknowledgement")
            if "error" in frame:
                raise AppServerError(f"{method}: {frame['error']}")
            return frame["result"]
        finally:
            with self._lock:
                self._pending.pop(identifier, None)

    def initialize(self) -> None:
        self.rpc("initialize", {"clientInfo": {"name": "ai_link", "version": "1"},
                                "capabilities": {"experimentalApi": True}})
        self._send({"method": "initialized", "params": {}})

    def start_thread(self, *, model: str, cwd: Path, sandbox: str,
                     config: dict[str, Any], instructions: str | None = None) -> dict[str, Any]:
        if self.thread_id is not None:
            raise AppServerError("this supervisor already owns a thread")
        if sandbox not in {"read-only", "workspace-write"}:
            raise AppServerError("unsupported endpoint sandbox")
        params = {"model": model, "cwd": str(cwd), "sandbox": sandbox,
                  "approvalPolicy": "never", "config": config}
        if instructions is not None:
            params["developerInstructions"] = instructions
        result = self.rpc("thread/start", params)
        self.thread_id = result["thread"]["id"]
        if result.get("model") != model or result.get("cwd") != str(cwd):
            raise AppServerError("App Server did not preserve model/cwd")
        expected_sandbox = "readOnly" if sandbox == "read-only" else "workspaceWrite"
        if (result.get("approvalPolicy") != "never"
                or result.get("sandbox", {}).get("type") != expected_sandbox):
            raise AppServerError("App Server did not preserve approval/sandbox")
        return result

    def start_turn(self, text: str, *, effort: str = "high") -> str:
        if not self.thread_id or self.turn_id:
            raise AppServerError("no idle owned thread")
        result = self.rpc("turn/start", {"threadId": self.thread_id,
            "input": [{"type": "text", "text": text}], "effort": effort})
        self.turn_id = result["turn"]["id"]
        return self.turn_id

    def steer(self, text: str, *, expected_turn: str) -> dict[str, Any]:
        if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > 65536:
            raise AppServerError("clarification must be nonempty text of at most 64 KiB")
        if not self.thread_id or not expected_turn or self.turn_id != expected_turn:
            raise AppServerError("no matching active turn; input was not sent")
        result = self.rpc("turn/steer", {"threadId": self.thread_id,
            "expectedTurnId": expected_turn, "input": [{"type": "text", "text": text}]})
        if result.get("turnId") != expected_turn:
            raise DeliveryUnknown("steer acknowledgement names a different turn")
        return result

    def interrupt(self, *, expected_turn: str) -> dict[str, Any]:
        if not self.thread_id or not expected_turn or self.turn_id != expected_turn:
            raise AppServerError("no matching active turn")
        # ACK only requests interruption. Wait for turn/completed separately.
        return self.rpc("turn/interrupt", {"threadId": self.thread_id, "turnId": expected_turn})

    def notification(self, timeout: float = 0) -> dict[str, Any] | None:
        while True:
            if self._stream_fault:
                raise AppServerError(self._stream_fault)
            try:
                frame = self._notifications.get(timeout=timeout)
            except queue.Empty:
                if self._closed:
                    raise AppServerError("App Server stream closed")
                return None
            if "transport_closed" in frame or "transport_error" in frame:
                raise AppServerError("App Server stream closed")
            visible = public_notification(frame, self.thread_id or "")
            if visible is not None:
                if visible["method"] == "turn/completed":
                    if visible["params"]["turn"].get("id") == self.turn_id:
                        self.turn_id = None
                return visible
            # Do not wait again for each ignored frame.
            timeout = 0

    def transcript(self) -> dict[str, Any]:
        if not self.thread_id:
            raise AppServerError("no owned thread")
        result = self.rpc("thread/read", {"threadId": self.thread_id, "includeTurns": True})
        thread = result["thread"]
        if thread["id"] != self.thread_id:
            raise AppServerError("history belongs to another thread")
        return {"threadId": self.thread_id, "turns": [{
            "id": turn["id"], "status": turn["status"],
            "items": [item for item in turn["items"] if item.get("type") in PUBLIC_ITEMS],
        } for turn in thread["turns"]]}

    def close(self) -> None:
        # Close only this adapter's child; never tmux, another task or GUI.
        with self._writes:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self._reader.join(timeout=1)
        self.process.stdout.close()
