"""Framed, hash-bound transfer of a terminal endpoint result.

The control response is intentionally tiny.  Provider output (in particular a
large ``result.patch`` or stderr) is described by a manifest and then fetched
as independently checked chunks.  No caller needs to parse a multi-megabyte
JSON document just to discover that an endpoint finished.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, BinaryIO, Callable, Iterable

from .errors import AiLinkError
from .util import TASK_ID_RE, canonical_json, relative_path_entry, sha256


TRANSFER_SCHEMA_VERSION = 1
TERMINAL_TRANSFER_BUSY_EXIT = 75
TERMINAL_TRANSFER_BUSY_MESSAGE = (
    "terminal snapshot freeze is busy; retry transfer only"
)
MAX_MANIFEST_BYTES = 128 * 1024
MAX_PUSHED_RESULT_BYTES = 5 * 1024 * 1024 // 2
FROZEN_RESULT_FILES = {
    "meta": "meta.json", "final": "final.txt", "patch": "result.patch",
    "agent_result": "agent-result.json",
}
# Each range is a separately authorized remote invocation. Keep chunks large
# enough to limit authorization and connection overhead on large transfers.
MAX_CHUNK_BYTES = 4 * 1024 * 1024
MAX_TRANSFER_BYTES = 64 * 1024 * 1024
# A transfer is deliberately a small number of independently authenticated
# steps.  These bounds are protocol bounds, not merely convenient defaults:
# they prevent an untrusted endpoint reply from turning one scheduler tick into
# an unbounded sequence of remote calls.
MAX_CHUNKS_PER_FILE = (MAX_TRANSFER_BYTES + MAX_CHUNK_BYTES - 1) // MAX_CHUNK_BYTES
MAX_OFFSET_DIGITS = len(str(MAX_TRANSFER_BYTES))
# Provider stdout/stderr stay endpoint-local.
TRANSFER_FILES = frozenset(FROZEN_RESULT_FILES)
HEX64 = frozenset("0123456789abcdef")


MAX_TRANSPORT_CONTROL_STDOUT = 1024 * 1024
MAX_TRANSPORT_STDERR = 64 * 1024
IO_BLOCK = 64 * 1024
OUTPUT_LIMIT_EXIT = 74
IMPORT_REJECTION_GRACE_SECONDS = 2


class OutputLimitExceeded(Exception):
    pass


def _pump_transport(command, environment, timeout, blocks, source, output, errors,
                    stdout_limit, *, via_sudo):
    """Multiplex local input and both replies under one deadline."""
    limits = {"stdout": stdout_limit, "stderr": MAX_TRANSPORT_STDERR}
    remaining = limits.copy()
    destinations = {"stdout": output, "stderr": errors}
    pending = memoryview(b"")
    waiting_for_input = False
    broken_pipe = False
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        shell=False, env=environment, start_new_session=True, bufsize=0,
    ) as process:
        deadline = time.monotonic() + timeout
        try:
            os.set_blocking(process.stdin.fileno(), False)
            # poll supports regular-file stdin as well as pipes.
            with selectors.PollSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ, "stdout")
                selector.register(process.stderr, selectors.EVENT_READ, "stderr")
                while True:
                    if not pending and not waiting_for_input and not process.stdin.closed:
                        block = next(blocks, b"")
                        if block is None:
                            selector.register(source, selectors.EVENT_READ, "input")
                            waiting_for_input = True
                        elif block:
                            pending = memoryview(block)
                            selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
                        else:
                            process.stdin.close()

                    budget = deadline - time.monotonic()
                    if budget <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    registered = selector.get_map()
                    if waiting_for_input and len(registered) == 1:
                        # Both reply pipes closed while the sender was stalled.
                        # Check for helper exit without waiting on that sender.
                        code = process.poll()
                        broken_pipe = code is not None
                        budget = min(budget, 0.1)
                    else:
                        code = process.wait(timeout=budget) if not registered else None
                    if code is not None:
                        if broken_pipe and source is not None and code != OUTPUT_LIMIT_EXIT:
                            raise BrokenPipeError("transport closed its input during import")
                        return code

                    for key, _ in selector.select(budget):
                        channel = key.data
                        if channel == "input":
                            selector.unregister(source)
                            waiting_for_input = False
                        elif channel == "stdin":
                            try:
                                written = os.write(key.fd, pending[:IO_BLOCK])
                            except BlockingIOError:
                                continue
                            except BrokenPipeError:
                                broken_pipe = True
                                selector.unregister(key.fileobj)
                                process.stdin.close()
                                pending = memoryview(b"")
                                if source is not None:
                                    # Give the helper time to report a rejection, including exit 74.
                                    deadline = min(deadline, time.monotonic() + IMPORT_REJECTION_GRACE_SECONDS)
                            else:
                                pending = pending[written:]
                                if not pending:
                                    selector.unregister(key.fileobj)
                        else:
                            # Read only one byte beyond the remaining budget to detect overflow.
                            data = os.read(key.fd, min(IO_BLOCK, remaining[channel] + 1))
                            if not data:
                                selector.unregister(key.fileobj)
                            elif len(data) > remaining[channel]:
                                raise OutputLimitExceeded(f"{channel} exceeded {limits[channel]} bytes")
                            else:
                                remaining[channel] -= len(data)
                                destinations[channel].write(data)
        except BaseException:
            _stop_transport(process, via_sudo)
            raise


def _stop_transport(process, via_sudo):
    # Sudo can relay TERM to the privileged helper, which owns a separate SSH
    # group and handles TERM by cleaning it up. The runner cannot kill it directly.
    if via_sudo:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            for pipe in (process.stdin, process.stdout, process.stderr):
                pipe.close()
            process.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            pass
        except ProcessLookupError:
            return
    # A proxy can still belong to the group after its SSH leader has exited.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def relay_transport(command, verb, timeout, stdout_limit, blocks, *,
                    environment=None, source=None, via_sudo=False, reject_helper_overflow=False):
    """Publish both replies only after both streams pass their bounds."""
    spool = tempfile.TemporaryFile if verb in {"get", "export-base"} else io.BytesIO
    with spool() as output, io.BytesIO() as errors:
        code = _pump_transport(
            command, environment, timeout, blocks, source, output, errors,
            stdout_limit, via_sudo=via_sudo,
        )
        if reject_helper_overflow and code == OUTPUT_LIMIT_EXIT:
            # The inner transport can hit its limit before our own reader does,
            # including during an import when it closes the input pipe early.
            raise OutputLimitExceeded("transport exceeded its SSH output limit")
        output.seek(0)
        shutil.copyfileobj(output, sys.stdout.buffer, IO_BLOCK)
        sys.stderr.buffer.write(errors.getbuffer())
        return code


class InvalidPack(ValueError):
    pass


@contextmanager
def nonblocking_input(source):
    fd = source.fileno()
    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        yield source
    finally:
        os.set_blocking(fd, blocking)


def verified_pack_blocks(source, size: int, digest: str):
    """Yield one bounded block at a time, or None while the sender is stalled."""
    observed = hashlib.sha256()
    remaining = size
    while True:
        # Use the buffered reader so bytes read ahead with the frame header
        # are consumed before polling the underlying descriptor.
        block = source.read(min(IO_BLOCK, remaining) if remaining else 1)
        if block is None:
            yield None
        elif not remaining:
            if block:
                raise InvalidPack("streaming import exceeds its signed byte count")
            if observed.hexdigest() != digest:
                raise InvalidPack("streaming import digest differs from its capability")
            return
        elif not block:
            raise InvalidPack("streaming import ended before its signed byte count")
        else:
            observed.update(block)
            remaining -= len(block)
            yield block


def terminate_transport_on_signal(signum, _frame):
    # Unwind the reader when its caller cancels, reaping any separate group and
    # closing the unpublished spool.
    raise SystemExit(128 + signum)


def parse_terminal_json_frame(
    data: bytes,
    *,
    what: str,
    maximum: int = MAX_MANIFEST_BYTES,
) -> dict[str, Any]:
    """Parse one bounded endpoint control frame with useful failure classes.

    Terminal endpoint control output is a protocol frame, not provider output.
    A missing frame, a capture cut short, and a provider/banner mixed into
    stdout have different recovery actions, even though none is a result.
    """
    if not data or not data.strip():
        raise AiLinkError(f"{what} frame is missing")
    if len(data) > maximum:
        raise AiLinkError(f"{what} frame is truncated or exceeds its bound")
    try:
        value = json.loads(data.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise AiLinkError(f"{what} frame is invalid UTF-8 JSON") from error
    except ValueError as error:
        stripped = data.strip()
        first_object = stripped.find(b"{")
        last_object = stripped.rfind(b"}")
        if (
            first_object > 0
            or (last_object >= 0 and last_object < len(stripped) - 1)
            or stripped.count(b"{") > 1
        ):
            raise AiLinkError(f"{what} frame has mixed output") from error
        if not data.endswith(b"\n"):
            raise AiLinkError(f"{what} frame is truncated") from error
        raise AiLinkError(f"{what} frame is invalid JSON") from error
    if not isinstance(value, dict):
        raise AiLinkError(f"{what} frame is not a JSON object")
    return value


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or set(value) - HEX64:
        raise AiLinkError(f"{field} must be a lowercase sha256")
    return value


def _integer(value: object, field: str, maximum: int | None = MAX_TRANSFER_BYTES) -> int:
    if (isinstance(value, bool) or not isinstance(value, int) or value < 0
            or (maximum is not None and value > maximum)):
        raise AiLinkError(f"{field} is outside its bounded range")
    return value


@dataclass(frozen=True)
class TransferFile:
    """One immutable remote blob described without its contents."""

    name: str
    bytes: int
    sha256: str

    @classmethod
    def parse(cls, value: object) -> "TransferFile":
        if not isinstance(value, dict) or set(value) != {"name", "bytes", "sha256"}:
            raise AiLinkError("transfer file descriptor is malformed")
        name = value["name"]
        if name not in TRANSFER_FILES:
            raise AiLinkError("transfer manifest names an unsupported file")
        return cls(name, _integer(value["bytes"], f"files.{name}.bytes",
                                  None if name == "patch" else MAX_TRANSFER_BYTES),
                   _digest(value["sha256"], f"files.{name}.sha256"))

    def json(self) -> dict[str, object]:
        return {"name": self.name, "bytes": self.bytes, "sha256": self.sha256}


@dataclass(frozen=True)
class TerminalManifest:
    """Terminal proof that survives a later transfer interruption."""

    task_id: str
    attempt: int
    generation: int
    packet_sha256: str
    remote_state: str
    files: tuple[TransferFile, ...]

    def json(self) -> dict[str, object]:
        return {
            "schema_version": TRANSFER_SCHEMA_VERSION,
            "task_id": self.task_id,
            "attempt": self.attempt,
            "generation": self.generation,
            "packet_sha256": self.packet_sha256,
            "remote_state": self.remote_state,
            "files": [item.json() for item in self.files],
        }

    def bytes(self) -> bytes:
        return canonical_json(self.json()) + b"\n"

    @classmethod
    def parse(
        cls,
        data: bytes,
        *,
        task_id: str,
        attempt: int,
        generation: int,
        packet_sha256: str,
    ) -> "TerminalManifest":
        if not data or len(data) > MAX_MANIFEST_BYTES:
            raise AiLinkError("terminal manifest is absent or exceeds its bound")
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError("terminal manifest is not UTF-8 JSON") from error
        expected = {"schema_version", "task_id", "attempt", "generation", "packet_sha256", "remote_state", "files"}
        if not isinstance(value, dict) or set(value) != expected:
            raise AiLinkError("terminal manifest schema is malformed")
        if value["schema_version"] != TRANSFER_SCHEMA_VERSION:
            raise AiLinkError("terminal manifest schema version is unsupported")
        if value["task_id"] != task_id or not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError("terminal manifest belongs to a different task")
        if value["attempt"] != attempt or value["generation"] != generation:
            raise AiLinkError("terminal manifest belongs to a different attempt or generation")
        if value["packet_sha256"] != packet_sha256:
            raise AiLinkError("terminal manifest belongs to a different packet")
        if value["remote_state"] not in {"done", "needs_finalize", "quarantined"}:
            raise AiLinkError("terminal manifest has no terminal remote state")
        if not isinstance(value["files"], list) or not value["files"]:
            raise AiLinkError("terminal manifest has no files")
        files = tuple(TransferFile.parse(item) for item in value["files"])
        if len(files) > len(TRANSFER_FILES) or len({item.name for item in files}) != len(files):
            raise AiLinkError("terminal manifest repeats a file")
        if sum(item.bytes for item in files if item.name != "patch") > MAX_TRANSFER_BYTES:
            raise AiLinkError("terminal control files exceed their aggregate limit")
        if files[0].name != "meta":
            raise AiLinkError("terminal manifest must lead with meta")
        return cls(task_id, attempt, generation, packet_sha256, value["remote_state"], files)


class PushedResultError(AiLinkError):
    """A bounded diagnostic that does not include provider data."""


def parse_pushed_manifest(data: bytes, task_id: str, attempt: int) -> TerminalManifest:
    try:
        value = parse_terminal_json_frame(data, what="pushed manifest")
        packet = _digest(value.get("packet_sha256"), "packet_sha256")
        proof = TerminalManifest.parse(data, task_id=task_id, attempt=attempt,
                                       generation=1, packet_sha256=packet)
    except (AiLinkError, RecursionError, TypeError) as error:
        raise PushedResultError("invalid-manifest") from error
    names = [item.name for item in proof.files]
    # Match the normal endpoint's validated replay, including the ordering
    # and exact encoding of its frozen manifest.
    if (proof.remote_state != "done" or names[:2] != ["meta", "final"]
            or names != [name for name in FROZEN_RESULT_FILES if name in names]
            or proof.bytes() != data):
        raise PushedResultError("invalid-manifest")
    if len(data) + sum(item.bytes for item in proof.files) > MAX_PUSHED_RESULT_BYTES:
        raise PushedResultError("oversized-result")
    return proof


def check_pushed_file(descriptor: TransferFile, data: bytes | None) -> bytes:
    if data is None or len(data) != descriptor.bytes:
        raise PushedResultError("unreadable-file" if data is None else "wrong-size")
    if sha256(data) != descriptor.sha256:
        raise PushedResultError("wrong-digest")
    return data


def transfer_forensics(
    received: bytes,
    *,
    declared_bytes: int | None,
    exit_code: int,
    remote_state: str | None,
    truncated: bool,
) -> dict[str, object]:
    """Return safe evidence of a failed frame without retaining its contents."""
    prefix, suffix = received[:4096], received[-4096:]
    return {
        "received_bytes": len(received),
        "declared_bytes": declared_bytes,
        "truncated": bool(truncated),
        "exit_code": int(exit_code),
        "remote_state": remote_state,
        "prefix_sha256": sha256(prefix),
        "suffix_sha256": sha256(suffix),
        "received_sha256": sha256(received),
    }


def stream_file(
    descriptor: TransferFile,
    fetch: Callable[[str, int, int], bytes],
    destination: BinaryIO,
) -> int:
    """Copy a declared file with chunk-sized memory, without a total-size cap.

    The caller owns a private staging file and must not publish it until this
    returns successfully. Transport/write/digest errors leave partial staging
    bytes, never an acknowledgement. Authorization stays with ``fetch``.
    """
    if (descriptor.name not in TRANSFER_FILES or isinstance(descriptor.bytes, bool)
            or not isinstance(descriptor.bytes, int) or descriptor.bytes < 0):
        raise AiLinkError("invalid streaming result descriptor")
    _digest(descriptor.sha256, "stream.sha256")
    digest = hashlib.sha256()
    offset = 0
    while offset < descriptor.bytes:
        want = min(MAX_CHUNK_BYTES, descriptor.bytes - offset)
        block = fetch(descriptor.name, offset, want)
        if not isinstance(block, bytes) or len(block) != want:
            raise AiLinkError("result transfer chunk size differs from requested range")
        digest.update(block)
        view = memoryview(block)
        while view:
            written = destination.write(view)
            if (isinstance(written, bool) or not isinstance(written, int)
                    or not 0 < written <= len(view)):
                raise AiLinkError("result staging write made invalid progress")
            view = view[written:]
        offset += len(block)
    if digest.hexdigest() != descriptor.sha256:
        raise AiLinkError("result transfer file digest mismatch")
    return offset


def assemble_file(
    descriptor: TransferFile,
    fetch: Callable[[str, int, int], bytes],
) -> bytes:
    """Fetch exactly one declared blob, rejecting missing/extra/truncated data."""
    chunks: list[bytes] = []
    offset = 0
    calls = 0
    while offset < descriptor.bytes:
        if calls >= MAX_CHUNKS_PER_FILE or len(str(offset)) > MAX_OFFSET_DIGITS:
            raise AiLinkError("result transfer exceeds its bounded chunk schedule")
        want = min(MAX_CHUNK_BYTES, descriptor.bytes - offset)
        chunk = fetch(descriptor.name, offset, want)
        if not isinstance(chunk, bytes) or not chunk or len(chunk) > want:
            raise AiLinkError("result transfer chunk is missing, oversized or truncated")
        chunks.append(chunk)
        offset += len(chunk)
        calls += 1
    data = b"".join(chunks)
    if len(data) != descriptor.bytes or hashlib.sha256(data).hexdigest() != descriptor.sha256:
        raise AiLinkError("result transfer file size or digest mismatch")
    return data


def canonical_result_identity(
    result: dict[str, Any], *, raw_patch_sha256: str, artifacts: Iterable[dict[str, Any]] = ()
) -> str:
    """Stable identity for exactly one terminal generation.

    It deliberately excludes clocks, pids, temporary paths and transport logs;
    those are observations, not a second result.  Questions are canonical JSON
    bytes, so whitespace-equivalent replays cannot change the result identity.
    """
    required = {
        "schema_version", "task_id", "attempt", "generation", "packet_sha256", "status",
        "branch", "commit", "diff_sha256", "exit_code", "questions",
    }
    if not required.issubset(result):
        raise AiLinkError("result identity lacks immutable result fields")
    pairs: list[dict[str, str]] = []
    for item in artifacts:
        if not isinstance(item, dict):
            raise AiLinkError("result artifact identity is malformed")
        pairs.append({
            "path": relative_path_entry(item.get("path"), "artifact.path"),
            "sha256": _digest(item.get("sha256"), "artifact.sha256"),
        })
    if len({item["path"] for item in pairs}) != len(pairs):
        raise AiLinkError("result artifact identity repeats a path")
    questions = result["questions"]
    if not isinstance(questions, list):
        raise AiLinkError("result identity questions are malformed")
    return sha256(canonical_json({
        key: result[key] for key in sorted(required - {"questions"})
    } | {
        "questions": json.loads(canonical_json(questions)),
        "raw_patch_sha256": _digest(raw_patch_sha256, "raw_patch_sha256"),
        "artifacts": sorted(pairs, key=lambda item: item["path"]),
    }))


class GenerationIdentityBook:
    """First valid identity wins; replay is success, disagreement is bounded."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, int, int], str] = {}
        self._collisions: set[tuple[str, int, int]] = set()

    def record(self, task_id: str, attempt: int, generation: int, identity: str) -> str:
        key = (task_id, attempt, generation)
        prior = self._entries.get(key)
        if prior is None:
            self._entries[key] = identity
            return "accepted"
        if prior == identity:
            return "replay"
        if key in self._collisions:
            return "collision-recorded"
        self._collisions.add(key)
        return "RESULT_GENERATION_COLLISION"
