#!/usr/bin/env python3
"""Private socket-activated CAS daemon for AI-Link handoffs and artifacts.

The daemon never listens on TCP.  Linux SO_PEERCRED, not caller data, assigns
the owner/runner role.  Each connection carries exactly one bounded canonical
frame and receives exactly one bounded canonical response.
"""

from __future__ import annotations

import argparse
import errno
import os
import pwd
import socket
import struct
import sys
from pathlib import Path

from fleet_marshal.blobstore import BlobStore, blob_root_lock, encode_blob_response, parse_blob_header
from fleet_marshal.errors import AiLinkError, ForbiddenError, UnavailableError
from fleet_marshal.util import sha256


DEFAULT_ROOT = "/var/lib/ai-link-blob"
DEFAULT_SOCKET = "/run/ai-link/blob.sock"
EMPTY_SHA256 = sha256(b"")


class BlobDaemon:
    def __init__(
        self,
        store: BlobStore,
        *,
        owner_uid: int,
        runner_uid: int,
        control_uid: int | None = None,
    ) -> None:
        if owner_uid == runner_uid:
            raise AiLinkError("owner and runner blob roles must use different UIDs")
        if control_uid is not None and control_uid in (owner_uid, runner_uid):
            raise AiLinkError("control and blob client roles must use different UIDs")
        self.store = store
        self.owner_uid = owner_uid
        self.runner_uid = runner_uid
        self.control_uid = control_uid

    def handle(self, connection: socket.socket, *, peer_uid: int | None = None) -> None:
        digest = EMPTY_SHA256
        try:
            uid = peer_uid if peer_uid is not None else linux_peer_uid(connection)
            with connection.makefile("rb", buffering=0) as stream:
                request = parse_blob_header(stream, stream_artifact=True)
                digest = str(request["sha256"])
                role = self._role(uid)
                self._authorize(role, str(request["op"]), str(request["kind"]))
                with blob_root_lock(self.store.root, exclusive=False):
                    if request["op"] == "put":
                        receipt = self.store.put_stream(
                            stream, expected_sha256=digest, size=int(request["bytes"])
                        )
                        self.store.bind_kind(digest, str(request["kind"]))
                    elif stream.read(1):
                        raise AiLinkError("blob read request contains trailing bytes")
                    response_body = b""
                    if request["op"] == "put":
                        response_digest = receipt.sha256
                        stored_bytes = receipt.bytes
                    else:
                        kind = str(request["kind"])
                        if not self.store.has_kind(digest, kind):
                            raise AiLinkError(f"blob is not registered as kind {kind}")
                        if request["op"] == "get":
                            if "offset" in request:
                                response_body, stored_bytes = self.store.get_range(
                                    digest, int(request["offset"]), int(request["length"])
                                )
                            else:
                                response_body = self.store.get(digest)
                                stored_bytes = len(response_body)
                        else:
                            stored_bytes = self.store.stat(digest).bytes
                        response_digest = digest
            frame = encode_blob_response(
                ok=True, code=0, error=None, digest=response_digest, body=response_body,
                stored_bytes=stored_bytes,
            )
        except Exception as error:  # one sanitized protocol error per connection
            if isinstance(error, AiLinkError):
                code = error.exit_code
                detail = str(error)
            elif isinstance(error, OSError) and error.errno in {errno.ENOSPC, errno.EDQUOT, errno.EIO}:
                code = UnavailableError.exit_code
                detail = f"blob storage unavailable ({errno.errorcode[error.errno]})"
            else:
                code = 70
                detail = "internal blob daemon error"
            frame = encode_blob_response(
                ok=False,
                code=code,
                error=detail[:4096],
                digest=digest if len(digest) == 64 else EMPTY_SHA256,
            )
        try:
            connection.sendall(frame)
            connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _role(self, uid: int) -> str:
        if uid == self.owner_uid:
            return "owner"
        if uid == self.runner_uid:
            return "runner"
        if self.control_uid is not None and uid == self.control_uid:
            return "control"
        raise ForbiddenError(f"uid {uid} has no AI-Link blob role")

    @staticmethod
    def _authorize(role: str, operation: str, kind: str) -> None:
        allowed = {
            "owner": {
                ("put", "handoff"),
                ("get", "handoff"),
                ("get", "result"),
                ("get", "artifact"),
                ("stat", "handoff"),
                ("stat", "result"),
                ("stat", "artifact"),
            },
            "runner": {
                ("get", "handoff"),
                # Verify durable bytes before deleting the remote working copy.
                ("get", "result"),
                ("get", "artifact"),
                ("stat", "handoff"),
                ("put", "result"),
                ("put", "artifact"),
                ("stat", "result"),
                ("stat", "artifact"),
            },
            # controld resolves only the result/artifact digests already bound
            # by the family-scoped agent backend.  It cannot publish, probe,
            # enumerate, or remove CAS objects.
            "control": {
                ("get", "result"),
                ("get", "artifact"),
            },
        }
        if (operation, kind) not in allowed.get(role, set()):
            raise ForbiddenError(f"{role} may not {operation} a {kind} blob")


def linux_peer_uid(connection: socket.socket) -> int:
    if not hasattr(socket, "SO_PEERCRED"):
        raise AiLinkError("SO_PEERCRED is unavailable; refusing unauthenticated blob peer")
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def activated_listener() -> socket.socket | None:
    try:
        listen_pid = int(os.environ.get("LISTEN_PID", "0"))
        listen_fds = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError as error:
        raise AiLinkError("invalid systemd socket activation environment") from error
    if listen_pid != os.getpid() or listen_fds == 0:
        return None
    if listen_fds != 1:
        raise AiLinkError("blob daemon requires exactly one activated socket")
    listener = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
    if listener.family != socket.AF_UNIX:
        listener.close()
        raise AiLinkError("activated blob listener is not AF_UNIX")
    return listener


def direct_listener(path: Path) -> socket.socket:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    if path.exists() or path.is_symlink():
        raise AiLinkError(f"refusing to replace existing blob socket path: {path}")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    os.chmod(path, 0o660)
    listener.listen(16)
    return listener


def resolve_uid(name: str) -> int:
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError as error:
        raise AiLinkError(f"required blob role user is missing: {name}") from error


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--root", default=DEFAULT_ROOT)
    value.add_argument("--socket", default=DEFAULT_SOCKET)
    value.add_argument("--owner-user", default="ai-link-owner")
    value.add_argument("--runner-user", default="ai-link-runner")
    value.add_argument("--control-user", default="ai-link-control")
    return value


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        daemon = BlobDaemon(
            BlobStore(arguments.root),
            owner_uid=resolve_uid(arguments.owner_user),
            runner_uid=resolve_uid(arguments.runner_user),
            control_uid=resolve_uid(arguments.control_user),
        )
        listener = activated_listener()
        created = listener is None
        listener = listener or direct_listener(Path(arguments.socket))
        try:
            while True:
                connection, _address = listener.accept()
                connection.settimeout(30)
                try:
                    daemon.handle(connection)
                finally:
                    connection.close()
        finally:
            listener.close()
            if created:
                try:
                    Path(arguments.socket).unlink()
                except FileNotFoundError:
                    pass
    except KeyboardInterrupt:
        return 0
    except AiLinkError as error:
        print(f"ai-link-blobd: {error}", file=sys.stderr)
        return error.exit_code
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
