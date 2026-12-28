"""Plan, command and executor primitives."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from ..core_profile import MAC_TRANSPORT_HELPER, PROFILE
from ..errors import AiLinkError, NotEnabledError, UnavailableError
from ..execution_routes import transport_for
from ..topology import COORDINATOR_AGENT_TRANSPORT
from ..util import (
    MAX_ARGV_ITEMS,
    check_string_list,
    hash_object,
    sha256,
)


@dataclass(frozen=True)
class FileInput:
    """One immutable, already-spooled stdin document.

    The path is never enough: the authority supplies the exact byte count and
    digest, and the executor pins and verifies the inode before any child is
    started.  This lets very large documents cross a process boundary without
    ever becoming one Python ``bytes`` object.
    """

    path: Path
    bytes: int
    sha256: str
    owner_uid: int | None = None
    group_gid: int | None = None
    mode: int | None = None


@dataclass(frozen=True)
class FileOutput:
    """One bounded command stdout captured as an immutable private inode."""

    path: Path
    max_bytes: int
    mode: int = 0o600
    alternate_frame: tuple[int, int] | None = None  # (exit code, byte limit)


@dataclass(frozen=True)
class Command:
    """One exact argv vector with optional literal stdin.

    `authoritative=False` marks a step whose output may be shown to a human but
    must never be parsed as the source of truth — terminal captures above all.
    """

    purpose: str
    argv: tuple[str, ...]
    stdin: bytes | None = None
    stdin_file: FileInput | None = None
    stdout_file: FileOutput | None = None
    timeout: int = 120
    authoritative: bool = True
    allow_nonzero: bool = False

    def __post_init__(self) -> None:
        if self.stdin is not None and self.stdin_file is not None:
            raise AiLinkError("a command cannot have both byte and file stdin")

    def describe(self) -> dict[str, Any]:
        return {
            "purpose": self.purpose,
            "argv": list(self.argv),
            "stdin_sha256": sha256(self.stdin) if self.stdin is not None else None,
            "stdin_bytes": len(self.stdin) if self.stdin is not None else 0,
            "stdin_file": (
                {
                    "path": str(self.stdin_file.path),
                    "sha256": self.stdin_file.sha256,
                    "bytes": self.stdin_file.bytes,
                }
                if self.stdin_file is not None
                else None
            ),
            "stdout_file": (
                {"path": str(self.stdout_file.path), "max_bytes": self.stdout_file.max_bytes}
                if self.stdout_file is not None
                else None
            ),
            "timeout": self.timeout,
            "authoritative": self.authoritative,
        }


@dataclass
class Plan:
    adapter: str
    lane: str
    steps: list[Command] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    pending_extension: str | None = None

    def commands(self) -> list[Command]:
        return list(self.steps)

    def describe(self) -> dict[str, Any]:
        return {
            "adapter": self.adapter,
            "lane": self.lane,
            "steps": [step.describe() for step in self.steps],
            "notes": list(self.notes),
            "pending_extension": self.pending_extension,
        }

    def sha256(self) -> str:
        return hash_object(self.describe())


@dataclass
class CommandOutcome:
    exit_code: int
    stdout: bytes = b""
    stderr: bytes = b""
    stdout_file: FileInput | None = None
    transport_wait: bool = False  # Local executor decision, never endpoint output.
    process_started: bool = True  # False only for a local failure before Popen succeeds.

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def text(self) -> str:
        return self.stdout.decode("utf-8", "replace")


def transport_outage(exit_code: int, diagnostic: str) -> bool:
    """Only connection failures, not endpoint policy/authentication refusals."""
    diagnostic = diagnostic.lower()
    if any(cause in diagnostic for cause in (
        "permission denied", "host key verification failed", "capability refused",
        "worker ssh command is not allowed", "differs from authoritative state",
    )):
        return False
    # Installed remote wrappers emit this exact diagnostic line.
    if exit_code == 69 and (
        f"{MAC_TRANSPORT_HELPER}: remote admission authority is unavailable: timed out"
        in diagnostic.splitlines()
    ):
        return True
    return exit_code in {69, 124, 255} and any(cause in diagnostic for cause in (
        "connection timed out", "connection refused", "connection reset",
        "connection closed", "no route to host", "network is unreachable",
        "broken pipe", "control request timed out", "shared host transport cooldown",
        "[ai-link] codex-target-preflight exceeded",
    ))


class Executor:
    """Runs the commands an adapter produced. Argv only, never a shell."""

    name = "executor"

    def run(self, command: Command) -> CommandOutcome:  # pragma: no cover - interface
        raise NotImplementedError


class PlanExecutor(Executor):
    """Produces plans and refuses to run them.

    This is the default so an accidental `run` can never start a live agent
    session in a build whose live path is deliberately absent.
    """

    name = "plan"

    def run(self, command: Command) -> CommandOutcome:
        raise NotEnabledError(
            f"plan-only executor refuses to run: {command.purpose} "
            f"({' '.join(command.argv[:3])} ...)"
        )


class LiveExecutor(Executor):
    """Runs adapter commands as real processes.

    Everything hostile about task data is already neutralised upstream: this
    executor takes an argv vector and optional literal stdin, and there is no
    shell anywhere in the path. What it adds is the operational discipline a
    long-running scheduler needs:

    * `argv[0]` must be one of the named binaries the adapters use, resolved to
      an absolute path once, so a `PATH` change cannot redirect a command;
    * the environment is rebuilt from scratch rather than inherited;
    * the child gets its own session, so a timeout kills the whole process
      group instead of leaking a detached tree;
    * output is captured through spooled temporary files and truncated at a
      hard ceiling, so a runaway command cannot exhaust memory.

    It is not the default anywhere. `ai-link run`/`runner` default to the
    plan-only executor, and choosing this one is an explicit act.
    """

    name = "live"

    #: Only the binaries the adapters actually name. The scheduler reaches
    #: managed Claude through the coordinator's agent boundary.
    BINARIES = ("heavy", "git", "ai-link-remote", "grok")
    if COORDINATOR_AGENT_TRANSPORT is not None:
        BINARIES = (Path(COORDINATOR_AGENT_TRANSPORT.wrapper).name, *BINARIES)
    MAX_CAPTURE_BYTES = 4 * 1024 * 1024
    TERMINATE_GRACE_SECONDS = 5.0
    # Shared across lane executors, keyed by physical host, never by task.
    _transport_lock = threading.Lock()
    _transport_failures: dict[str, tuple[int, float]] = {}
    _transport_probes: set[str] = set()
    _transport_success: dict[str, float] = {}
    # An overloaded Pro answered status polls but timed out every
    # admission call. A poll's success cleared the 30 s cooldown, so nine
    # waiting tasks preflighted again and again and loaded Pro further.
    # Admission calls now back off on their own, and only an admission success
    # ends it. One minute is the limit: a single probe goes first, so waiting
    # longer spares the host nothing. With five minutes a wave stood still for
    # eight while the host had been idle for seven.
    ADMISSION_VERBS = frozenset({"prepare", "preflight", "start"})
    # Keyed by (host, class): a slow preparation must not close cheap starts
    # of ready tasks, and a failed start must not stop preparations.
    _admission_backoff: dict[tuple[str, str], tuple[int, float]] = {}
    # After a backoff ends, one admission call probes the host; the others wait
    # for its answer instead of arriving together and timing out together.
    _admission_probes: set[tuple[str, str]] = set()

    @staticmethod
    def _admission_delay(failures: int) -> float:
        return 30.0 if failures <= 1 else 60.0

    @classmethod
    def _admission_class(cls, command: "Command") -> str | None:
        if len(command.argv) > 3 and command.argv[3] in cls.ADMISSION_VERBS:
            return "start" if command.argv[3] == "start" else "prepare"
        return None

    @classmethod
    def transport_waiting(cls, host: str, admission: str | None = None) -> bool:
        """Whether another call to this host would be refused locally."""
        with cls._transport_lock:
            now = time.monotonic()
            cooling = cls._transport_failures.get(host)
            classes = (admission,) if admission else ("prepare", "start")
            backoff = any(
                (host, kind) in cls._admission_probes
                or (cls._admission_backoff.get((host, kind), (0, 0))[1] > now)
                for kind in classes
            )
            return host in cls._transport_probes or (
                cooling is not None and cooling[1] > now
            ) or backoff

    @classmethod
    def transport_cooldowns(cls) -> dict[str, dict[str, Any]]:
        now = time.monotonic()
        with cls._transport_lock:
            report = {
                host: {"failures": failures, "retry_after_seconds": round(until - now, 1)}
                for host, (failures, until) in cls._transport_failures.items()
                if until > now
            }
            for (host, _kind), (failures, until) in cls._admission_backoff.items():
                if until > now and until - now > report.get(host, {}).get("retry_after_seconds", -1):
                    report[host] = {"failures": failures, "retry_after_seconds": round(until - now, 1)}
            return report

    @staticmethod
    def _transport_host(command: Command) -> str | None:
        if len(command.argv) < 4 or command.argv[0] != "ai-link-remote":
            return None
        if command.argv[1] == "codex":
            return transport_for(command.argv[2]).host_token
        return command.argv[2] if command.argv[2] in PROFILE.roles.values() else None

    def __init__(
        self,
        binaries: dict[str, str] | None = None,
        *,
        env: dict[str, str] | None = None,
        max_capture_bytes: int | None = None,
    ) -> None:
        self.overrides = dict(binaries or {})
        self.env = env
        self.max_capture_bytes = max_capture_bytes or self.MAX_CAPTURE_BYTES
        self._resolved: dict[str, str] = {}

    def resolve(self, name: str) -> str:
        if name in self._resolved:
            return self._resolved[name]
        if name not in self.BINARIES:
            raise AiLinkError(
                f"refusing to execute {name!r}: only {', '.join(self.BINARIES)} are "
                "reachable from an ai-link adapter"
            )
        candidate = self.overrides.get(name) or os.environ.get(
            f"AI_LINK_{name.upper()}_BIN"
        ) or shutil.which(name)
        if not candidate:
            raise UnavailableError(f"{name} is not installed or not on PATH")
        path = Path(candidate)
        if not path.is_absolute():
            path = path.resolve()
        if not path.is_file() or not os.access(path, os.X_OK):
            raise UnavailableError(f"{name} is not an executable file: {path}")
        self._resolved[name] = str(path)
        return self._resolved[name]

    def environment(self) -> dict[str, str]:
        if self.env is not None:
            return dict(self.env)
        home = os.environ.get("HOME", str(Path.home()))
        return {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": home,
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
            "TERM": "dumb",
            "XDG_RUNTIME_DIR": os.environ.get("XDG_RUNTIME_DIR", ""),
            "DBUS_SESSION_BUS_ADDRESS": os.environ.get("DBUS_SESSION_BUS_ADDRESS", ""),
        }

    def run(self, command: Command) -> CommandOutcome:
        try:
            binary = self.resolve(command.argv[0])
        except (OSError, UnavailableError) as error:
            return CommandOutcome(69, stderr=str(error).encode(), process_started=False)
        host = self._transport_host(command)
        with self._transport_lock:
            started = time.monotonic()
            cooling = self._transport_failures.get(host)
            if host and (host in self._transport_probes or (cooling and cooling[1] > started)):
                return CommandOutcome(69, stderr=b"shared host transport cooldown", transport_wait=True, process_started=False)
            admission_class = self._admission_class(command) if host else None
            admission = (host, admission_class) if admission_class else None
            backoff = self._admission_backoff.get(admission) if admission else None
            if backoff and (backoff[1] > started or admission in self._admission_probes):
                return CommandOutcome(69, stderr=b"shared host transport cooldown", transport_wait=True, process_started=False)
            admission_probe = bool(backoff)
            if admission_probe:
                self._admission_probes.add(admission)
            probe = bool(host and cooling)
            if probe:
                self._transport_probes.add(host)
        argv = [binary, *command.argv[1:]]
        stream_fd = None
        try:
            try:
                stream_fd = self._open_file_input(command.stdin_file) if command.stdin_file else None
            except OSError as error:
                return CommandOutcome(69, stderr=str(error).encode(), process_started=False)
            outcome = self._run_pinned(command, argv, stream_fd)
            if host and outcome.process_started:
                with self._transport_lock:
                    if transport_outage(outcome.exit_code, outcome.stderr.decode("utf-8", "replace")):
                        if self._transport_success.get(host, -1) < started:
                            failures = self._transport_failures.get(host, (0, 0))[0] + 1
                            self._transport_failures[host] = (failures, time.monotonic() + 30)
                        if admission:
                            failures, until = self._admission_backoff.get(admission, (0, 0))
                            # Calls that were already in flight when the last
                            # failure was noted belong to the same episode.
                            if not failures or started >= until - self._admission_delay(failures):
                                failures += 1
                                self._admission_backoff[admission] = (
                                    failures, time.monotonic() + self._admission_delay(failures))
                    else:
                        self._transport_failures.pop(host, None)
                        self._transport_success[host] = time.monotonic()
                        if admission:
                            self._admission_backoff.pop(admission, None)
            return outcome
        finally:
            if probe or admission_probe:
                with self._transport_lock:
                    if probe:
                        self._transport_probes.discard(host)
                    if admission_probe:
                        self._admission_probes.discard(admission)
            if stream_fd is not None:
                os.close(stream_fd)

    def _run_pinned(
        self, command: Command, argv: list[str], stream_fd: int | None
    ) -> CommandOutcome:
        with ExitStack() as captures:
            output_fd: int | None = None
            temporary_output: Path | None = None
            try:
                captured = captures.enter_context(tempfile.TemporaryFile())
                err = captures.enter_context(tempfile.TemporaryFile())
                out: Any = captured
                if command.stdout_file is not None:
                    target = command.stdout_file.path
                    if (
                        not target.is_absolute()
                        or ".." in target.parts
                        or target.is_symlink()
                        or target.parent.is_symlink()
                    ):
                        raise AiLinkError("streaming stdout target is unsafe")
                    parent = target.parent.stat()
                    if (
                        not stat.S_ISDIR(parent.st_mode)
                        or parent.st_uid != os.geteuid()
                        or stat.S_IMODE(parent.st_mode) != 0o700
                    ):
                        raise AiLinkError("streaming stdout directory is not private")
                    temporary_output = target.with_name(
                        f".{target.name}.incoming-{os.getpid()}-{id(command)}"
                    )
                    output_fd = os.open(
                        temporary_output,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL
                        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                        command.stdout_file.mode,
                    )
                    captures.callback(temporary_output.unlink, missing_ok=True)
                    # Close before publication, including on launch or fsync failure.
                    writer = captures.enter_context(ExitStack())
                    writer.callback(os.close, output_fd)
                    out = output_fd
                process = subprocess.Popen(  # noqa: S603 - argv list, shell=False
                    argv,
                    stdin=(
                        stream_fd
                        if stream_fd is not None
                        else subprocess.PIPE if command.stdin is not None else subprocess.DEVNULL
                    ),
                    stdout=out,
                    stderr=err,
                    shell=False,
                    env=self.environment(),
                    start_new_session=True,
                    close_fds=True,
                )
            except OSError as error:
                return CommandOutcome(69, stderr=str(error).encode(), process_started=False)
            try:
                if command.stdin is not None:
                    assert process.stdin is not None
                    captures.callback(process.stdin.close)
                    # communicate shares a single timeout between pipe writes and wait.
                    process.communicate(input=command.stdin, timeout=command.timeout)
                    returncode = process.returncode
                else:
                    returncode = process.wait(timeout=command.timeout)
            except subprocess.TimeoutExpired:
                self._terminate(process)
                returncode = 124
                err.write(
                    f"\n[ai-link] {command.purpose} exceeded {command.timeout}s "
                    "and its process group was terminated\n".encode()
                )
            except BaseException:
                self._terminate(process)
                raise
            if output_fd is not None:
                os.fsync(output_fd)
                writer.close()
            err.seek(0)
            errors = err.read(self.max_capture_bytes)
            if command.stdout_file is None:
                captured.seek(0)
                return CommandOutcome(
                    returncode, captured.read(self.max_capture_bytes), errors
                )
            assert temporary_output is not None
            info = temporary_output.stat()
            limit = command.stdout_file.max_bytes if returncode == 0 else 0
            alternate = command.stdout_file.alternate_frame
            if alternate is not None and returncode == alternate[0]:
                limit = min(command.stdout_file.max_bytes, alternate[1])
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or not 0 < info.st_size <= limit
            ):
                if returncode == 0:
                    raise AiLinkError("streaming stdout is empty or oversized")
                return CommandOutcome(returncode, b"", errors)
            digest = hashlib.sha256()
            with temporary_output.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            os.chmod(temporary_output, command.stdout_file.mode)
            target = command.stdout_file.path
            if target.exists():
                existing = FileInput(
                    target, target.stat().st_size, digest.hexdigest(),
                    owner_uid=os.geteuid(), mode=command.stdout_file.mode,
                )
                existing_fd = self._open_file_input(existing)
                os.close(existing_fd)
            else:
                os.replace(temporary_output, target)
            published = FileInput(
                target, info.st_size, digest.hexdigest(),
                owner_uid=os.geteuid(), mode=command.stdout_file.mode,
            )
            return CommandOutcome(returncode, b"", errors, published)

    @staticmethod
    def _open_file_input(source: FileInput) -> int:
        if source.bytes <= 0 or source.bytes > 2**63 - 1:
            raise AiLinkError("streaming stdin has an invalid byte count")
        if len(source.sha256) != 64 or any(
            character not in "0123456789abcdef" for character in source.sha256
        ):
            raise AiLinkError("streaming stdin has an invalid sha256")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(source.path, flags)
        except OSError as error:
            raise AiLinkError(f"cannot pin streaming stdin: {error}") from error
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise AiLinkError("streaming stdin is not one singly-linked regular inode")
            if before.st_size != source.bytes:
                raise AiLinkError("streaming stdin size differs from its receipt")
            if source.owner_uid is not None and before.st_uid != source.owner_uid:
                raise AiLinkError("streaming stdin owner differs from its receipt")
            if source.group_gid is not None and before.st_gid != source.group_gid:
                raise AiLinkError("streaming stdin group differs from its receipt")
            if source.mode is not None and stat.S_IMODE(before.st_mode) != source.mode:
                raise AiLinkError("streaming stdin mode differs from its receipt")
            # This pass is intentionally retained although every downstream
            # transport verifies the signed digest again: only the runner can
            # prove the root-spooled inode still matches its receipt *before*
            # that inode is handed to a privileged child. Dropping it would
            # turn a local spool substitution into endpoint-only detection.
            digest = hashlib.sha256()
            total = 0
            while total < source.bytes:
                chunk = os.read(descriptor, min(1024 * 1024, source.bytes - total))
                if not chunk:
                    raise AiLinkError("streaming stdin was truncated while hashing")
                digest.update(chunk)
                total += len(chunk)
            if os.read(descriptor, 1):
                raise AiLinkError("streaming stdin grew beyond its receipt")
            after = os.fstat(descriptor)
            identity = lambda value: (
                value.st_dev,
                value.st_ino,
                value.st_nlink,
                value.st_size,
                value.st_uid,
                value.st_gid,
                stat.S_IMODE(value.st_mode),
                value.st_mtime_ns,
                value.st_ctime_ns,
            )
            if identity(before) != identity(after):
                raise AiLinkError("streaming stdin changed while it was being pinned")
            if digest.hexdigest() != source.sha256:
                raise AiLinkError("streaming stdin digest differs from its receipt")
            os.lseek(descriptor, 0, os.SEEK_SET)
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    @classmethod
    def _terminate(cls, process: "subprocess.Popen[bytes]") -> None:
        """Give the whole session leader's process group time to stop."""
        # start_new_session=True makes the original pid the pgid. Looking it
        # up again would fail once the leader exits, even with live children.
        pgid = process.pid
        try:
            os.killpg(pgid, signal.SIGTERM)
            deadline = time.monotonic() + cls.TERMINATE_GRACE_SECONDS
            try:
                process.wait(timeout=cls.TERMINATE_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                pass
            else:
                # Even after wait reaps the leader, a child may ignore TERM.
                while (remaining := deadline - time.monotonic()) > 0:
                    try:
                        os.killpg(pgid, 0)
                    except PermissionError:
                        # Darwin can report EPERM while a group is exiting.
                        pass
                    time.sleep(min(0.05, remaining))
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


# A wire and journal field. Its spelling is independent of the installed profile.
SESSION_TITLE_FIELD = "kzc_title"


@dataclass
class FakeExecutor(Executor):
    """Scripted executor for tests and fake end-to-end flows.

    Keyed by step purpose so a test states what each boundary returns without
    depending on argv ordering. Records every invocation for assertions.
    """

    name: str = "fake"
    responses: dict[str, CommandOutcome] = field(default_factory=dict)
    default: CommandOutcome = field(default_factory=lambda: CommandOutcome(0, b"", b""))
    calls: list[Command] = field(default_factory=list)
    on_run: Callable[[Command], None] | None = None
    #: For boundaries whose answer depends on the world rather than on the step:
    #: reading a result file the task may or may not have written yet. Returning
    #: None falls through to `responses`.
    handler: Callable[[Command], "CommandOutcome | None"] | None = None

    def run(self, command: Command) -> CommandOutcome:
        self.calls.append(command)
        if self.on_run is not None:
            self.on_run(command)
        if self.handler is not None:
            answer = self.handler(command)
            if answer is not None:
                return answer
        if command.purpose == "terminal-cleanup" and command.purpose not in self.responses:
            task_id, attempt, session_id, worktree, terminal_status = command.argv[-5:]
            title = f"ai-link-{task_id.removeprefix('task-')}-{'a' * 16}"
            # The cleanup receipt includes the legacy title field in its hash.
            exact = {
                "task_id": task_id,
                "attempt": int(attempt),
                "session_id": session_id,
                SESSION_TITLE_FIELD: title,
                "worktree": worktree,
                "terminal_status": terminal_status,
            }
            return CommandOutcome(
                0,
                json.dumps(
                    {
                        "attempt": int(attempt),
                        SESSION_TITLE_FIELD: title,
                        "receipt_id": hash_object(exact),
                        "session_id": session_id,
                        "state": "cleaned",
                        "terminal_status": terminal_status,
                        "worktree": worktree,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode(),
            )
        if command.purpose == "base-spool-cleanup" and command.purpose not in self.responses:
            _repo, task_id, attempt, _packet, _base, _identity = command.argv[-6:]
            return CommandOutcome(
                0,
                json.dumps(
                    {"attempt": int(attempt), "state": "absent", "task_id": task_id},
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode(),
            )
        return self.responses.get(command.purpose, self.default)


def build_command(
    purpose: str,
    argv: Sequence[str],
    *,
    verb: str,
    allowlist: frozenset[str],
    forbidden: frozenset[str],
    stdin: bytes | None = None,
    stdin_file: FileInput | None = None,
    stdout_file: FileOutput | None = None,
    timeout: int = 120,
    authoritative: bool = True,
    allow_nonzero: bool = False,
) -> Command:
    """Validate one command against its adapter's allowlist before it exists.

    The subcommand is *declared* by the adapter rather than parsed out of argv:
    inferring it would mean guessing which tokens are options, which values
    belong to them, and what follows `--`. A declared verb must appear in argv,
    must be allowed, and no forbidden token may appear anywhere — so reaching a
    dangerous verb takes a deliberate edit to an allowlist, never an accident of
    argument order.
    """
    items = check_string_list(list(argv), f"{purpose}.argv", max_items=MAX_ARGV_ITEMS)
    if not items:
        raise AiLinkError(f"{purpose}: empty command")
    if verb not in items:
        raise AiLinkError(f"{purpose}: declared subcommand {verb!r} is not in the command")
    forbidden_present = sorted(forbidden.intersection(items))
    if forbidden_present:
        raise AiLinkError(
            f"{purpose}: refusing forbidden token(s) {', '.join(forbidden_present)}; "
            "ai-link never stops, interrupts or kills an owner session"
        )
    if verb not in allowlist:
        raise AiLinkError(
            f"{purpose}: subcommand {verb!r} is not in the adapter allowlist "
            f"({', '.join(sorted(allowlist))})"
        )
    if stdin is not None and stdin_file is not None:
        raise AiLinkError(f"{purpose}: byte and file stdin are mutually exclusive")
    return Command(
        purpose=purpose,
        argv=tuple(items),
        stdin=stdin,
        stdin_file=stdin_file,
        stdout_file=stdout_file,
        timeout=timeout,
        authoritative=authoritative,
        allow_nonzero=allow_nonzero,
    )
