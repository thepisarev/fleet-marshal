"""Immutable content-addressed blobs and durable owner request receipts.

Large handoff bundles and result artifacts do not belong in the event ledger.
The ledger records their SHA-256 and size; this store holds the bytes under that
digest.  There is no mutable update operation and deliberately no delete API.

Request receipts solve the other half of a lossy SSH transport: a client may
lose the response after the coordinator has applied an operation.  The gateway records the
exact signed response against the exact request fingerprint, atomically.  A
retry with identical bytes returns it; reuse of the request id for different
bytes is refused.  The downstream authority must also use ``request_id`` as its
idempotency key, which closes the small crash interval between applying the
authority transaction and committing this transport cache.
"""

from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import secrets
import socket
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from .errors import AiLinkError, ConflictError, UnavailableError, ForbiddenError
from .owner_protocol import REQUEST_ID_RE
from .util import HEX64_RE, canonical_json, sha256, require_storage_space


MAX_BLOB_BYTES = 32 * 1024 * 1024
MAX_BLOB_RANGE_BYTES = 4 * 1024 * 1024
MAX_RECEIPT_BYTES = MAX_BLOB_BYTES + 128 * 1024
MAX_BLOB_HEADER_BYTES = 16 * 1024
MAX_BLOB_ERROR_BYTES = 4096
RETENTION_EXPIRED = "результат удалён по сроку хранения"
BLOB_WIRE_VERSION = 1
ALLOWED_BLOB_KINDS = frozenset({"handoff", "result", "artifact"})
RECEIPT_SCHEMA_VERSION = 1
@contextmanager
def blob_root_lock(root: Path, *, exclusive: bool) -> Iterator[None]:
    """Keep a CAS operation and GC on the same stable directory inode."""
    root = Path(root)
    directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory = os.fstat(directory_fd)
        if not stat.S_ISDIR(directory.st_mode):
            raise AiLinkError("blob root is not a real directory")
        fcntl.flock(directory_fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            current, parent = os.fstat(directory_fd), root.lstat()
            identity = lambda value: (value.st_dev, value.st_ino, value.st_uid,
                                      value.st_gid, stat.S_IMODE(value.st_mode))
            if not stat.S_ISDIR(parent.st_mode) or identity(current) != identity(directory) or identity(parent) != identity(directory):
                raise AiLinkError("blob root changed while locking")
            yield
            current, parent = os.fstat(directory_fd), root.lstat()
            if identity(current) != identity(directory) or identity(parent) != identity(directory):
                raise AiLinkError("blob root changed while locked")
        finally:
            fcntl.flock(directory_fd, fcntl.LOCK_UN)
    finally:
        os.close(directory_fd)


@dataclass(frozen=True)
class BlobReceipt:
    sha256: str
    bytes: int
    duplicate: bool
    path: Path


@dataclass(frozen=True)
class RequestReceipt:
    request_id: str
    request_sha256: str
    response: bytes


@dataclass(frozen=True)
class BlobWireResponse:
    ok: bool
    code: int
    error: str | None
    sha256: str
    bytes: int
    body: bytes
    #: Size of the immutable stored blob. Distinct from response-body bytes:
    #: a successful put/stat deliberately returns no blob body.
    stored_bytes: int


class BlobStore:
    def __init__(self, root: Path | str) -> None:
        self.root = _private_directory(Path(root))
        self.blobs = _private_directory(self.root / "blobs")
        self.refs = _private_directory(self.root / "refs")

    def path(self, digest: str) -> Path:
        _digest(digest)
        return self.blobs / digest[:2] / digest

    def put(self, data: bytes, *, expected_sha256: str, maximum: int = MAX_BLOB_BYTES) -> BlobReceipt:
        _digest(expected_sha256)
        if not isinstance(data, bytes):
            raise AiLinkError("blob data must be bytes")
        if len(data) > maximum:
            raise AiLinkError(f"blob exceeds the {maximum} byte limit")
        target = self.path(expected_sha256)
        if target.exists() or target.is_symlink():
            if sha256(data) != expected_sha256:
                raise AiLinkError("blob bytes do not match the declared SHA-256")
            self._verify(target, expected_sha256, len(data))
            return BlobReceipt(expected_sha256, len(data), True, target)
        return self.put_stream(io.BytesIO(data), expected_sha256=expected_sha256, size=len(data))

    def put_stream(self, source: BinaryIO, *, expected_sha256: str, size: int) -> BlobReceipt:
        """Publish exact streamed bytes atomically; no whole-file RAM or size cap."""
        _digest(expected_sha256)
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise AiLinkError("blob stream size must be a nonnegative integer")
        target = self.path(expected_sha256)
        shard = _private_directory(target.parent)
        if target.exists() or target.is_symlink():
            hasher = hashlib.sha256()
            remaining = size
            while remaining:
                want = min(1024 * 1024, remaining)
                block = source.read(want)
                if not isinstance(block, bytes) or not 0 < len(block) <= want:
                    raise AiLinkError("blob stream ended early or exceeded requested range")
                hasher.update(block)
                remaining -= len(block)
            if source.read(1) != b"" or hasher.hexdigest() != expected_sha256:
                raise AiLinkError("blob bytes do not match the declared size or SHA-256")
            self._verify(target, expected_sha256, size)
            return BlobReceipt(expected_sha256, size, True, target)
        require_storage_space(shard, size)
        temporary = shard / f".{expected_sha256}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        try:
            try:
                hasher = hashlib.sha256()
                remaining = size
                while remaining:
                    want = min(1024 * 1024, remaining)
                    block = source.read(want)
                    if not isinstance(block, bytes) or not 0 < len(block) <= want:
                        raise AiLinkError("blob stream ended early or exceeded requested range")
                    hasher.update(block)
                    _write_all(descriptor, block)
                    remaining -= len(block)
                if source.read(1) != b"" or hasher.hexdigest() != expected_sha256:
                    raise AiLinkError("blob bytes do not match the declared size or SHA-256")
                os.fsync(descriptor)
                verified = os.fstat(descriptor)
            finally:
                os.close(descriptor)
            # link() is the portable no-replace publication primitive.  The
            # temporary name is removed immediately, leaving one immutable link.
            try:
                os.link(temporary, target, follow_symlinks=False)
                duplicate = False
            except FileExistsError:
                duplicate = True
            if duplicate:
                self._verify(target, expected_sha256, size)
            else:
                actual = target.lstat()
                if (actual.st_dev, actual.st_ino, actual.st_size, actual.st_mtime_ns) != (verified.st_dev, verified.st_ino, size, verified.st_mtime_ns):
                    raise ConflictError("published blob differs from verified stream")
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
            _fsync_directory(shard)
        return BlobReceipt(expected_sha256, size, duplicate, target)

    def stat(self, digest: str) -> BlobReceipt:
        target = self.path(digest)
        size = self._verify(target, digest, None)
        return BlobReceipt(digest, size, True, target)

    def get(self, digest: str, *, maximum: int = MAX_BLOB_BYTES) -> bytes:
        target = self.path(digest)
        info = target.lstat()
        _regular_single_owner_file(target, info)
        if info.st_size > maximum:
            raise AiLinkError("large blob requires ranged retrieval")
        size = self._verify(target, digest, None)
        if size > maximum:
            raise AiLinkError(f"blob exceeds the {maximum} byte read limit")
        descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            before = os.fstat(descriptor)
            _regular_single_owner_file(target, before)
            data = b""
            while len(data) < size:
                chunk = os.read(descriptor, min(1024 * 1024, size - len(data)))
                if not chunk:
                    break
                data += chunk
            after = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ConflictError("blob changed while it was being read")
        if len(data) != size or sha256(data) != digest:
            raise AiLinkError("blob bytes do not match their content-addressed name")
        return data

    def bind_kind(self, digest: str, kind: str) -> Path:
        """Publish an immutable typed reference after the CAS write succeeds."""
        _digest(digest)
        _blob_kind(kind)
        self.stat(digest)
        directory = _private_directory(self.refs / kind / digest[:2])
        target = directory / digest
        content = f"{digest}\n".encode("ascii")
        if target.exists() or target.is_symlink():
            if _read_safe_small(target) != content:
                raise ConflictError("blob kind reference changed after publication")
            return target
        try:
            _atomic_write(target, content)
        except ConflictError:
            if _read_safe_small(target) != content:
                raise
        return target

    def get_range(self, digest: str, offset: int, length: int) -> tuple[bytes, int]:
        """Read immutable CAS bytes; the receiver verifies the complete digest."""
        _check_blob_range(offset, length)
        target = self.path(digest)
        descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            before = os.fstat(descriptor)
            _regular_single_owner_file(target, before)
            if offset + length > before.st_size:
                raise AiLinkError("blob range exceeds stored file")
            os.lseek(descriptor, offset, os.SEEK_SET)
            blocks = []
            remaining = length
            while remaining:
                block = os.read(descriptor, remaining)
                if not block:
                    raise ConflictError("stored blob ended during range read")
                blocks.append(block)
                remaining -= len(block)
            after = os.fstat(descriptor)
            signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
            if signature(before) != signature(after):
                raise ConflictError("stored blob changed during range read")
            return b"".join(blocks), before.st_size
        finally:
            os.close(descriptor)

    def has_kind(self, digest: str, kind: str) -> bool:
        _digest(digest)
        _blob_kind(kind)
        target = self.refs / kind / digest[:2] / digest
        if not target.exists():
            expired = target.with_suffix(".expired")
            if expired.exists():
                if _read_safe_small(expired) != f"{digest}\n".encode("ascii"):
                    raise ConflictError("expired blob kind reference is malformed")
                raise AiLinkError(RETENTION_EXPIRED)
            return False
        if _read_safe_small(target) != f"{digest}\n".encode("ascii"):
            raise ConflictError("blob kind reference is malformed")
        return True

    @staticmethod
    def _verify(target: Path, digest: str, size: int | None) -> int:
        if target.is_symlink():
            raise AiLinkError(f"refusing symlink blob: {target}")
        try:
            info = target.stat()
        except FileNotFoundError as error:
            raise AiLinkError(f"blob is not present: {digest}") from error
        _regular_single_owner_file(target, info)
        if size is not None and info.st_size != size:
            raise AiLinkError("existing blob has the requested digest but a different size")
        descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            before = os.fstat(descriptor)
            _regular_single_owner_file(target, before)
            if (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino):
                raise ConflictError("blob changed before verification")
            hasher = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
                total += len(chunk)
            after = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        signature = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        if signature(before) != signature(after) or total != before.st_size:
            raise ConflictError("blob changed during verification")
        if hasher.hexdigest() != digest:
            raise AiLinkError("stored blob does not match its content-addressed name")
        return total


class RequestReceiptStore:
    """Atomic response cache keyed by the signed request id and fingerprint."""

    def __init__(self, root: Path | str) -> None:
        self.root = _private_directory(Path(root))
        self.receipts = _private_directory(self.root / "receipts")
        self.locks = _private_directory(self.root / "locks")

    def lookup(self, request_id: str, request_sha256: str) -> RequestReceipt | None:
        _request_id(request_id)
        _digest(request_sha256)
        target = self._path(request_id)
        if not target.exists():
            return None
        receipt = self._read(target)
        if receipt.request_sha256 != request_sha256:
            raise ConflictError(
                "the request id already belongs to different signed request bytes"
            )
        return receipt

    def get(self, request_id: str) -> RequestReceipt | None:
        """Owner-only diagnostic lookup when the original fingerprint is lost."""
        _request_id(request_id)
        target = self._path(request_id)
        if not target.exists():
            return None
        return self._read(target)

    def remember(
        self, request_id: str, request_sha256: str, response: bytes
    ) -> RequestReceipt:
        _request_id(request_id)
        _digest(request_sha256)
        if not isinstance(response, bytes) or len(response) > MAX_RECEIPT_BYTES:
            raise AiLinkError("receipt response is not bounded bytes")
        with self.lock(request_id):
            return self.remember_locked(request_id, request_sha256, response)

    def remember_locked(
        self, request_id: str, request_sha256: str, response: bytes
    ) -> RequestReceipt:
        """Commit while the caller holds ``lock(request_id)``.

        The gateway must serialize lookup, authority mutation and receipt
        publication under one request lock.  Re-locking from ``remember`` would
        make that critical section platform-dependent, so this explicit method
        keeps the ownership visible at the call site.
        """
        _request_id(request_id)
        _digest(request_sha256)
        if not isinstance(response, bytes) or len(response) > MAX_RECEIPT_BYTES:
            raise AiLinkError("receipt response is not bounded bytes")
        existing = self.lookup(request_id, request_sha256)
        if existing is not None:
            if not hmac_equal(existing.response, response):
                raise ConflictError(
                    "the authority returned a different response for an idempotent request"
                )
            return existing
        target = self._path(request_id)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        document = canonical_json(
            {
                "schema_version": RECEIPT_SCHEMA_VERSION,
                "request_id": request_id,
                "request_sha256": request_sha256,
                "response_sha256": sha256(response),
                "response_hex": response.hex(),
            }
        )
        _atomic_write(target, document)
        return RequestReceipt(request_id, request_sha256, response)

    @contextmanager
    def lock(self, request_id: str) -> Iterator[None]:
        _request_id(request_id)
        target = self.locks / f"{request_id}.lock"
        descriptor = os.open(
            target, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
        )
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            # Fence replacement of a lock path while we waited.
            info = os.fstat(descriptor)
            path_info = target.stat()
            if (info.st_dev, info.st_ino) != (path_info.st_dev, path_info.st_ino):
                raise ConflictError("request receipt lock was replaced while waiting")
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def _path(self, request_id: str) -> Path:
        return self.receipts / request_id[-2:] / f"{request_id}.json"

    @staticmethod
    def _read(target: Path) -> RequestReceipt:
        if target.is_symlink():
            raise AiLinkError(f"refusing symlink request receipt: {target}")
        info = target.stat()
        _regular_single_owner_file(target, info)
        if info.st_size > MAX_RECEIPT_BYTES * 2 + 4096:
            raise AiLinkError("request receipt exceeds its bound")
        try:
            value = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as error:
            raise AiLinkError(f"cannot read request receipt {target}: {error}") from error
        expected = {
            "schema_version",
            "request_id",
            "request_sha256",
            "response_sha256",
            "response_hex",
        }
        if not isinstance(value, dict) or set(value) != expected:
            raise AiLinkError("request receipt schema is malformed")
        if value["schema_version"] != RECEIPT_SCHEMA_VERSION:
            raise AiLinkError("request receipt schema version is unsupported")
        _request_id(value["request_id"])
        _digest(value["request_sha256"])
        _digest(value["response_sha256"])
        try:
            response = bytes.fromhex(value["response_hex"])
        except (TypeError, ValueError) as error:
            raise AiLinkError("request receipt response is not hexadecimal") from error
        if sha256(response) != value["response_sha256"]:
            raise AiLinkError("request receipt response hash does not match")
        return RequestReceipt(value["request_id"], value["request_sha256"], response)


class BlobClient:
    """Bounded client for the private AF_UNIX blob socket."""

    def __init__(self, socket_path: Path | str = "/run/ai-link/blob.sock", *, timeout: int = 30):
        self.socket_path = Path(socket_path)
        self.timeout = timeout

    def put(self, kind: str, data: bytes, *, expected_sha256: str) -> BlobWireResponse:
        _blob_kind(kind)
        _digest(expected_sha256)
        if not isinstance(data, bytes) or len(data) > MAX_BLOB_BYTES:
            raise AiLinkError("blob upload is not bounded bytes")
        if sha256(data) != expected_sha256:
            raise AiLinkError("blob upload does not match its declared SHA-256")
        return self._call(
            {
                "schema_version": BLOB_WIRE_VERSION,
                "op": "put",
                "kind": kind,
                "sha256": expected_sha256,
                "bytes": len(data),
            },
            data,
        )

    def put_file(self, path: Path, *, expected_sha256: str) -> BlobWireResponse:
        """Stream an artifact through the existing put frame and role checks."""
        _digest(expected_sha256)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except BaseException:
            os.close(descriptor)
            raise
        try:
            connection.settimeout(self.timeout)
            before = os.fstat(descriptor)
            _regular_single_owner_file(path, before)
            header = {"schema_version": BLOB_WIRE_VERSION, "op": "put", "kind": "artifact",
                      "sha256": expected_sha256, "bytes": before.st_size}
            connection.connect(str(self.socket_path))
            connection.sendall(canonical_json(header) + b"\n")
            remaining = before.st_size
            digest = hashlib.sha256()
            while remaining:
                block = os.read(descriptor, min(1024 * 1024, remaining))
                if not block:
                    raise AiLinkError("artifact file ended during upload")
                connection.sendall(block)
                digest.update(block)
                remaining -= len(block)
            after = os.fstat(descriptor)
            signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
            if signature(before) != signature(after) or digest.hexdigest() != expected_sha256:
                raise ConflictError("artifact file changed or differs from its expected digest")
            connection.shutdown(socket.SHUT_WR)
            # Publication includes durable sync and typed-reference validation.
            # Give a large file time proportional to its size, not a fixed ACK
            # deadline that would force the same upload to repeat indefinitely.
            connection.settimeout(self.timeout + before.st_size / (4 * 1024 * 1024))
            response = _receive_blob_response(connection)
            if response.ok and (response.sha256 != expected_sha256
                                or response.stored_bytes != before.st_size):
                raise ConflictError("blob upload acknowledgement differs from artifact")
            return response
        except OSError as error:
            return _blob_transport_failure(connection, error)
        finally:
            connection.close()
            os.close(descriptor)

    def stat(self, digest: str, kind: str) -> BlobWireResponse:
        _digest(digest)
        _blob_kind(kind)
        return self._call(
            {
                "schema_version": BLOB_WIRE_VERSION,
                "op": "stat",
                "kind": kind,
                "sha256": digest,
                "bytes": 0,
            },
            b"",
        )

    def get(self, digest: str, kind: str) -> BlobWireResponse:
        _digest(digest)
        _blob_kind(kind)
        return self._call(
            {
                "schema_version": BLOB_WIRE_VERSION,
                "op": "get",
                "kind": kind,
                "sha256": digest,
                "bytes": 0,
            },
            b"",
        )

    def get_range(self, digest: str, offset: int, length: int) -> BlobWireResponse:
        _digest(digest)
        _check_blob_range(offset, length)
        response = self._call({
            "schema_version": BLOB_WIRE_VERSION, "op": "get", "kind": "artifact",
            "sha256": digest, "bytes": 0, "offset": offset, "length": length,
        }, b"")
        if response.ok and (response.sha256 != digest or len(response.body) != length
                            or offset + length > response.stored_bytes):
            raise ConflictError("blob range response differs from requested artifact")
        return response

    def _call(self, header: dict[str, object], body: bytes) -> BlobWireResponse:
        frame = canonical_json(header) + b"\n" + body
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(self.timeout)
        try:
            connection.connect(str(self.socket_path))
            connection.sendall(frame)
            connection.shutdown(socket.SHUT_WR)
            return _receive_blob_response(connection)
        except (OSError, socket.timeout) as error:
            return _blob_transport_failure(connection, error)
        finally:
            connection.close()


def _blob_transport_failure(connection: socket.socket, error: OSError) -> BlobWireResponse:
    if isinstance(error, PermissionError):
        raise ForbiddenError("blob socket access denied") from error
    if isinstance(error, (BrokenPipeError, ConnectionResetError)):
        # The daemon may reject a header before consuming its body. Recover
        # that refusal instead of disguising it as a transient connection loss.
        try:
            response = _receive_blob_response(connection)
        except (AiLinkError, OSError):
            pass
        else:
            if response.ok:
                raise ConflictError("blob acknowledged an interrupted upload") from error
            return response
    raise UnavailableError("blob daemon connection is unavailable") from error


def _receive_blob_response(connection: socket.socket) -> BlobWireResponse:
    value = _parse_blob_response_header(_socket_readline(connection, MAX_BLOB_HEADER_BYTES))
    response_body = _socket_read_exact(connection, value["body"]["bytes"])
    try:
        trailing = connection.recv(1)
    except ConnectionResetError:
        if value["ok"]:
            raise
        # Linux may reset after a complete refusal when our upload body was
        # deliberately left unread. Preserve the already validated refusal.
        trailing = b""
    if trailing:
        raise AiLinkError("blob daemon response contains trailing bytes")
    if sha256(response_body) != value["body"]["sha256"]:
        raise AiLinkError("blob daemon response hash does not match its header")
    return BlobWireResponse(
            ok=value["ok"],
            code=value["code"],
            error=value["error"],
            sha256=value["blob_sha256"],
            bytes=value["body"]["bytes"],
            body=response_body,
            stored_bytes=value["stored_bytes"],
        )


def encode_blob_response(
    *, ok: bool, code: int, error: str | None, digest: str, body: bytes = b"",
    stored_bytes: int = 0,
) -> bytes:
    if not isinstance(ok, bool) or not isinstance(code, int) or isinstance(code, bool):
        raise AiLinkError("blob response status is malformed")
    if not 0 <= code <= 255:
        raise AiLinkError("blob response code is outside its bound")
    if ok and (code != 0 or error is not None):
        raise AiLinkError("successful blob response has an error")
    if not ok:
        if code == 0 or not isinstance(error, str) or not error:
            raise AiLinkError("failed blob response has no bounded error")
        if len(error.encode("utf-8")) > MAX_BLOB_ERROR_BYTES:
            raise AiLinkError("blob response error is too large")
    _digest(digest)
    if not isinstance(stored_bytes, int) or isinstance(stored_bytes, bool) or stored_bytes < 0:
        raise AiLinkError("stored blob byte count is outside its bound")
    if not isinstance(body, bytes) or len(body) > MAX_BLOB_BYTES:
        raise AiLinkError("blob response body is outside its bound")
    header = {
        "schema_version": BLOB_WIRE_VERSION,
        "ok": ok,
        "code": code,
        "error": error,
        "blob_sha256": digest,
        "stored_bytes": stored_bytes,
        "body": {"sha256": sha256(body), "bytes": len(body)},
    }
    return canonical_json(header) + b"\n" + body


def parse_blob_request(stream: object) -> tuple[dict[str, object], bytes]:
    """Read one canonical request from a socket-like binary stream."""
    value = parse_blob_header(stream)
    body = _stream_read_exact(stream, value["bytes"])
    if stream.read(1):
        raise AiLinkError("blob request contains trailing bytes")
    if value["op"] == "put" and sha256(body) != value["sha256"]:
        raise AiLinkError("blob request body hash does not match its header")
    return value, body


def parse_blob_header(stream: object, *, stream_artifact: bool = False) -> dict[str, object]:
    header_raw = stream.readline(MAX_BLOB_HEADER_BYTES + 2)  # type: ignore[attr-defined]
    if not header_raw.endswith(b"\n") or len(header_raw) > MAX_BLOB_HEADER_BYTES + 1:
        raise AiLinkError("blob request header is missing or oversized")
    try:
        value = json.loads(header_raw[:-1].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("blob request header is not UTF-8 JSON") from error
    expected = {"schema_version", "op", "kind", "sha256", "bytes"}
    if not isinstance(value, dict) or set(value) not in (expected, expected | {"offset", "length"}):
        raise AiLinkError("blob request header schema is malformed")
    if "offset" in value:
        if value["op"] != "get" or value["kind"] != "artifact":
            raise AiLinkError("blob ranges are only supported for artifact reads")
        _check_blob_range(value["offset"], value["length"])
    if canonical_json(value) != header_raw[:-1]:
        raise AiLinkError("blob request header is not canonical JSON")
    if value["schema_version"] != BLOB_WIRE_VERSION or value["op"] not in {"put", "stat", "get"}:
        raise AiLinkError("blob request operation or version is unsupported")
    _digest(value["sha256"])
    if not isinstance(value["bytes"], int) or isinstance(value["bytes"], bool):
        raise AiLinkError("blob request byte count is malformed")
    if value["bytes"] < 0 or (value["bytes"] > MAX_BLOB_BYTES
            and not (stream_artifact and value["op"] == "put" and value["kind"] == "artifact")):
        raise AiLinkError("blob request exceeds its byte limit")
    _blob_kind(value["kind"])
    if value["op"] != "put" and value["bytes"] != 0:
        raise AiLinkError("blob read request must not carry a body")
    return value


def _check_blob_range(offset: int, length: int) -> None:
    if (isinstance(offset, bool) or not isinstance(offset, int) or offset < 0
            or isinstance(length, bool) or not isinstance(length, int)
            or not 1 <= length <= MAX_BLOB_RANGE_BYTES):
        raise AiLinkError("blob range must have a nonnegative offset and bounded positive length")


def _parse_blob_response_header(raw: bytes) -> dict[str, object]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError("blob response header is not UTF-8 JSON") from error
    expected = {"schema_version", "ok", "code", "error", "blob_sha256", "stored_bytes", "body"}
    if not isinstance(value, dict) or set(value) != expected or canonical_json(value) != raw:
        raise AiLinkError("blob response header schema is malformed or non-canonical")
    if value["schema_version"] != BLOB_WIRE_VERSION or not isinstance(value["ok"], bool):
        raise AiLinkError("blob response version or status is malformed")
    if not isinstance(value["code"], int) or isinstance(value["code"], bool):
        raise AiLinkError("blob response code is malformed")
    if not 0 <= value["code"] <= 255:
        raise AiLinkError("blob response code is outside its bound")
    if value["ok"] and (value["code"] != 0 or value["error"] is not None):
        raise AiLinkError("successful blob response has an error")
    if not value["ok"]:
        if value["code"] == 0 or not isinstance(value["error"], str) or not value["error"]:
            raise AiLinkError("failed blob response is malformed")
        if len(value["error"].encode("utf-8")) > MAX_BLOB_ERROR_BYTES:
            raise AiLinkError("blob response error is too large")
    _digest(value["blob_sha256"])
    if not isinstance(value["stored_bytes"], int) or isinstance(value["stored_bytes"], bool):
        raise AiLinkError("blob response stored byte count is malformed")
    if value["stored_bytes"] < 0:
        raise AiLinkError("blob response stored byte count is outside its bound")
    if not isinstance(value["body"], dict) or set(value["body"]) != {"sha256", "bytes"}:
        raise AiLinkError("blob response body specification is malformed")
    _digest(value["body"]["sha256"])
    if not isinstance(value["body"]["bytes"], int) or isinstance(value["body"]["bytes"], bool):
        raise AiLinkError("blob response byte count is malformed")
    if not 0 <= value["body"]["bytes"] <= MAX_BLOB_BYTES:
        raise AiLinkError("blob response body is outside its bound")
    return value


def hmac_equal(left: bytes, right: bytes) -> bool:
    import hmac

    return hmac.compare_digest(left, right)


def _private_directory(path: Path) -> Path:
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode):
        raise AiLinkError(f"not a directory: {path}")
    if info.st_uid != os.getuid():
        raise AiLinkError(f"directory is not owned by the invoking uid: {path}")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AiLinkError(f"directory is writable by another user: {path}")
    os.chmod(path, 0o700)
    return path


def _regular_single_owner_file(path: Path, info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise AiLinkError(f"not a regular file: {path}")
    if info.st_uid != os.getuid():
        raise AiLinkError(f"file is not owned by the invoking uid: {path}")
    if info.st_nlink != 1:
        raise AiLinkError(f"file has more than one hard link: {path}")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AiLinkError(f"file is writable by another user: {path}")


def _read_safe_small(path: Path) -> bytes:
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink file: {path}")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        _regular_single_owner_file(path, info)
        if info.st_size > 256:
            raise AiLinkError(f"reference file exceeds its bound: {path}")
        data = os.read(descriptor, 257)
    finally:
        os.close(descriptor)
    if len(data) != info.st_size:
        raise ConflictError(f"reference file changed while reading: {path}")
    return data


def _atomic_write(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        _write_all(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        os.link(temporary, path, follow_symlinks=False)
    except FileExistsError:
        temporary.unlink()
        raise ConflictError(f"durable file already exists: {path}") from None
    temporary.unlink()
    _fsync_directory(path.parent)


def _write_all(descriptor: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = os.write(descriptor, data[offset:])
        if written <= 0:  # pragma: no cover
            raise AiLinkError("short write")
        offset += written


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _digest(value: str) -> None:
    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise AiLinkError("digest must be 64 lowercase hexadecimal characters")


def _request_id(value: str) -> None:
    if not isinstance(value, str) or not REQUEST_ID_RE.fullmatch(value):
        raise AiLinkError("request id is malformed")


def _blob_kind(value: object) -> None:
    if not isinstance(value, str) or value not in ALLOWED_BLOB_KINDS:
        raise AiLinkError("blob kind is unsupported")


def _stream_read_exact(stream: object, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = stream.read(remaining)  # type: ignore[attr-defined]
        if not chunk:
            raise AiLinkError("blob frame ended before its declared length")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _socket_readline(connection: socket.socket, maximum: int) -> bytes:
    data = bytearray()
    while len(data) <= maximum:
        chunk = connection.recv(1)
        if not chunk:
            raise AiLinkError("blob daemon response header ended early")
        if chunk == b"\n":
            return bytes(data)
        data.extend(chunk)
    raise AiLinkError("blob daemon response header exceeds its bound")


def _socket_read_exact(connection: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = connection.recv(min(1024 * 1024, remaining))
        if not chunk:
            raise AiLinkError("blob daemon response body ended early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)
