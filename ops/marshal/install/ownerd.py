#!/usr/bin/env python3
"""Coordinator-local AF_UNIX owner RPC backend.

Only the forced-SSH gateway account may connect.  The service runs as that same
``ai-link-owner`` account, while all state mutation still crosses the separate
control socket where SO_PEERCRED maps it to the owner role.
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
import threading
from pathlib import Path

for _candidate in (Path(__file__).resolve().parent, Path(__file__).resolve().parent.parent):
    if (_candidate / "fleet_marshal").is_dir():
        sys.path.insert(0, str(_candidate))
        break

from fleet_marshal.blobstore import BlobClient, RequestReceiptStore
from fleet_marshal.broker import BrokerBackend, ControlLedger
from fleet_marshal.engine import Engine
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.ledger import Store
from fleet_marshal.owner_backend import (
    MAX_BACKEND_HEADER_BYTES,
    BackendRequest,
    OwnerBackend,
    parse_backend_request,
)
from fleet_marshal.registry import LiveRegistry


SOCKET_MODE = 0o600
MAX_CONNECTIONS = 16


def peer_uid(connection: socket.socket) -> int:
    if not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("SO_PEERCRED is required for the owner backend")
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def read_request(connection: socket.socket) -> BackendRequest:
    with connection.makefile("rb", buffering=0) as stream:
        header = stream.readline(MAX_BACKEND_HEADER_BYTES + 2)
        if not header.endswith(b"\n") or len(header) > MAX_BACKEND_HEADER_BYTES + 1:
            raise AiLinkError("owner backend request header is missing or oversized")
        # The exact wire size is inside the strict canonical header.  Decode it
        # only to bound the read; parse_backend_request validates every field.
        import json

        try:
            declared = json.loads(header[:-1])["wire_bytes"]
        except (ValueError, KeyError, TypeError) as error:
            raise AiLinkError("owner backend request cannot declare its body") from error
        if not isinstance(declared, int) or isinstance(declared, bool) or not 0 <= declared <= 24 * 1024 * 1024:
            raise AiLinkError("owner backend wire body is outside its bound")
        chunks: list[bytes] = []
        remaining = declared
        while remaining:
            chunk = stream.read(remaining)
            if not chunk:
                raise AiLinkError("owner backend wire body ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        if stream.read(1):
            raise AiLinkError("owner backend request carries trailing bytes")
    return parse_backend_request(header[:-1], b"".join(chunks))


def handle(
    connection: socket.socket,
    backend: OwnerBackend,
    *,
    owner_uid: int,
    resolve_uid=peer_uid,
) -> None:
    with connection:
        try:
            caller = resolve_uid(connection)
            if caller != owner_uid:
                raise ForbiddenError(f"uid {caller} may not use the owner authority socket")
            request = read_request(connection)
            response = backend.handle(request)
        except Exception as error:  # no authenticated request id => no semantic frame
            try:
                connection.sendall(
                    (
                        '{"ok":false,"error":'
                        + __import__("json").dumps(f"{type(error).__name__}: {error}")
                        + "}\n"
                    ).encode("utf-8")
                )
            except OSError:
                pass
            return
        try:
            connection.sendall(response)
        except (BrokenPipeError, ConnectionResetError):
            # The caller timed out and hung up while the backend was working.
            # That is the caller's outcome to report; the authority is fine.
            print("ownerd: caller closed the connection before the response", file=sys.stderr)


def serve(
    socket_path: Path,
    backend: OwnerBackend,
    *,
    owner_uid: int,
    listener: socket.socket | None = None,
    ready=None,
    stop=None,
    resolve_uid=None,
) -> None:
    owns_socket_path = listener is None
    if listener is None:
        socket_path.parent.mkdir(parents=True, exist_ok=True)
        if socket_path.exists() or socket_path.is_symlink():
            socket_path.unlink()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(socket_path))
        os.chmod(socket_path, SOCKET_MODE)
        listener.listen(MAX_CONNECTIONS)
    listener.settimeout(0.5)
    if ready is not None:
        ready.set()
    try:
        while stop is None or not stop.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            threading.Thread(
                target=handle,
                args=(connection, backend),
                kwargs={
                    "owner_uid": owner_uid,
                    "resolve_uid": resolve_uid or peer_uid,
                },
                daemon=True,
            ).start()
    finally:
        listener.close()
        if owns_socket_path and socket_path.exists():
            socket_path.unlink()


def systemd_listener() -> socket.socket | None:
    """Adopt exactly one systemd AF_UNIX socket, never a caller-chosen fd."""
    try:
        listen_pid = int(os.environ.get("LISTEN_PID", "0"))
        listen_fds = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError as error:
        raise AiLinkError("systemd socket activation variables are malformed") from error
    if listen_pid == 0 and listen_fds == 0:
        return None
    if listen_pid != os.getpid() or listen_fds != 1:
        raise AiLinkError("ownerd requires exactly one socket from its own systemd service")
    inherited = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
    if inherited.family != socket.AF_UNIX or inherited.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
        inherited.close()
        raise AiLinkError("systemd passed ownerd a non-AF_UNIX stream socket")
    return inherited


def build_backend(arguments) -> OwnerBackend:
    store = Store(Path(arguments.state))
    control = BrokerBackend(arguments.control, role="owner")
    engine = Engine(
        store=store,
        ledger=ControlLedger(control),
        control=control,
        registry=LiveRegistry(Path(arguments.registry)),
        node_state_dir=Path(arguments.node_state) if arguments.node_state else None,
    )
    return OwnerBackend(
        engine,
        receipts=RequestReceiptStore(arguments.receipts),
        blobs=BlobClient(arguments.blob),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai-link-ownerd")
    parser.add_argument("--socket", default="/run/ai-link/owner.sock")
    parser.add_argument("--control", default="/run/ai-link/control.sock")
    parser.add_argument("--blob", default="/run/ai-link/blob.sock")
    parser.add_argument("--state", default="/var/lib/ai-link-owner/client")
    parser.add_argument("--receipts", default="/var/lib/ai-link-owner/backend-rpc")
    parser.add_argument("--registry", default="/etc/ai-link/registry.json")
    parser.add_argument(
        "--node-state", default="/var/lib/ai-link",
        help="shared node lifecycle directory (read-only for ownerd; controld writes it)",
    )
    parser.add_argument("--owner-uid", type=int, default=os.getuid())
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.check:
        if not hasattr(socket, "SO_PEERCRED"):
            print("ownerd: SO_PEERCRED is unavailable", file=sys.stderr)
            return 78
        try:
            build_backend(arguments).engine.control.ping()
        except Exception as error:
            print(f"ownerd: not ready: {error}", file=sys.stderr)
            return 69
        print("ownerd: ready")
        return 0
    serve(
        Path(arguments.socket),
        build_backend(arguments),
        owner_uid=arguments.owner_uid,
        listener=systemd_listener(),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
