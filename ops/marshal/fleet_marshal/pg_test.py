"""Disposable SQL-only PostgreSQL process, owned by the macOS endpoint relay.

Run after dropping privileges, never as root. The relay owns stdin: its death
closes the pipe and stops the database. No command, SQL, path or environment
from a model is accepted by this process.
"""
from __future__ import annotations

import json
import fcntl
import ctypes
import os
import pwd
import re
import stat
from pathlib import Path
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import syslog
import tempfile
import threading
import time

BINARY = Path('/usr/local/libexec/ai-link/pg15/bin')
_package_name = Path(__file__).parent.name
if _package_name not in ("ai_link", "fleet_marshal"):
    raise RuntimeError("unsupported database helper package name")
HELPER = Path("/usr/local/lib/ai-link") / _package_name / "pg_test.py"
ENDPOINT_PROFILE = Path('/usr/local/libexec/ai-link/ai-link-codex-task.json')
PROFILE = BINARY.parent / 'worker.sb'
PYTHON = Path('/Library/Developer/CommandLineTools/usr/bin/python3')
CLUSTER_LIMIT = 4 << 30
FREE_FLOOR = 10 << 30
SETTINGS = (
    "dynamic_shared_memory_type = 'mmap'\n"
    "temp_file_limit = '1GB'\n"
    "max_wal_size = '256MB'\n"
    "restart_after_crash = off\n"
    "log_min_messages = 'fatal'\n"
    "log_min_error_statement = 'panic'\n"
)
VERIFY_ROLES = (
    "SELECT concat(rolsuper::int, rolcreaterole::int, rolcreatedb::int, rolreplication::int,"
    " rolbypassrls::int, ':', (SELECT string_agg(b.rolname || m.admin_option::int, ','"
    " ORDER BY b.rolname) FROM pg_auth_members m JOIN pg_roles b ON b.oid = m.roleid"
    " WHERE m.member = r.oid)) FROM pg_roles r WHERE r.rolname = current_user"
)
VERIFIED_ROLES = b'00100:anon0,authenticated0,service_role0'
CLUSTER_NAME = re.compile(r'task-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}-attempt-[1-9][0-9]*\Z')


def _configured_database_root() -> Path:
    """Use the same installed state directory from the relay and the UID-dropped helper."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open('/', flags)
    try:
        for part in ENDPOINT_PROFILE.parts[1:-1]:
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError('endpoint profile directory is not root-protected')
        descriptor = os.open(
            ENDPOINT_PROFILE.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or info.st_mode & 0o022 or info.st_size > 16384):
                raise RuntimeError('endpoint profile is not a bounded root-owned file')
            data = stream.read(16385)
    finally:
        os.close(directory)
    if len(data) > 16384:
        raise RuntimeError('endpoint profile exceeds 16 KiB')
    value = json.loads(data)
    if not isinstance(value, dict):
        raise RuntimeError('endpoint profile must be an object')
    state = value.get('state_dir') if value.get('schema_version') == 1 else value.get('state_root')
    if not isinstance(state, str) or not state.isprintable():
        raise RuntimeError('endpoint profile is missing an absolute state directory')
    path = Path(state)
    if not path.is_absolute() or not path.name or '..' in path.parts or str(path) != state:
        raise RuntimeError('endpoint profile state directory must be an absolute canonical path')
    return path / 'postgres'


# The standalone helper and relay use the endpoint's installed authority. A
# source checkout can import this module without reading that system profile.
ROOT = (
    _configured_database_root()
    if sys.platform == 'darwin' and Path(__file__).resolve() == HELPER
    else Path.home() / '.local/share/ai-link-codex/postgres'
)


def validate_name(name):
    if not isinstance(name, str) or not CLUSTER_NAME.fullmatch(name):
        raise ValueError('invalid bound test database name')
    return name


def trusted_profile():
    fd = os.open(PROFILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'r') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or info.st_size > 65536):
            raise RuntimeError('test database sandbox profile is not root-owned and protected')
        return source.read(65537)


def lock_bounded(fd, seconds=10):
    deadline = time.monotonic() + seconds
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise RuntimeError('test database directory is busy; lock timed out')
            time.sleep(0.05)


def trusted_python():
    # Avoid /usr/bin/python3's xcrun selection/cache under the endpoint UID.
    resolved = PYTHON.resolve(strict=True)
    for path in (resolved, *resolved.parents):
        info = path.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('test database interpreter path is not root-protected')
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise RuntimeError('test database interpreter is not executable')
    return str(resolved)


def cleanup_named(name):
    """Non-root recovery for one relay-bound task, never a global PG sweep."""
    if os.geteuid() == 0:
        raise RuntimeError('database cleanup must not run as root')
    name = validate_name(name)
    if not ROOT.exists():
        return
    parent_fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        lock_bounded(parent_fd)
        _cleanup_directory(ROOT / name)
    finally:
        os.close(parent_fd)


def _cleanup_directory(directory):
    if not directory.exists():
        return
    if ROOT.is_symlink() or directory.is_symlink():
        raise RuntimeError('database cleanup path is symlinked')
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        identity = os.fstat(fd)
        if identity.st_uid != os.geteuid():
            raise RuntimeError('database cleanup owner differs')
        pidfile = directory / 'data' / 'postmaster.pid'
        if (directory / 'data').is_symlink():
            raise RuntimeError('database data path is symlinked')
        stop_directory_holders(directory, fd)
        lines = None
        try:
            pidfd = os.open(pidfile, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            pass
        else:
            try:
                info = os.fstat(pidfd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > 8192 or info.st_uid != os.geteuid():
                    raise RuntimeError('database pidfile is not a bounded owned file')
                lines = os.read(pidfd, 8193).decode('ascii').splitlines()
            finally:
                os.close(pidfd)
        if lines is not None:
            if len(lines) < 7 or not lines[0].isdigit() or len(lines[6].split()) != 2:
                raise RuntimeError('database pidfile is incomplete; retained')
            key, identifier = lines[6].split()
            if not key.isdigit() or not identifier.isdigit():
                raise RuntimeError('database IPC identity is malformed; retained')
            output = subprocess.check_output(['/usr/bin/ipcs', '-m', '-a'], text=True,
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, stdin=subprocess.DEVNULL, timeout=5)
            owner = pwd.getpwuid(os.geteuid()).pw_name
            for fields in map(str.split, output.splitlines()):
                if not fields or fields[0] != 'm':
                    continue
                if len(fields) != 15:
                    raise RuntimeError('unrecognized IPC inventory; database retained')
                same_key = int(fields[2], 16) == int(key)
                if fields[1] != identifier and not same_key:
                    continue
                if not (fields[1] == identifier and same_key
                        and fields[4] == fields[6] == owner
                        and fields[8:11] == ['0', '56', lines[0]]):
                    raise RuntimeError('database IPC identity differs or remains attached; retained')
                subprocess.run(['/usr/bin/ipcrm', '-m', identifier], check=True,
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        current = os.stat(directory, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino):
            raise RuntimeError('database directory changed before cleanup')
        shutil.rmtree(directory)
    finally:
        os.close(fd)


class ProcessInfo(ctypes.Structure):
    # Same Darwin PROC_PIDTBSDINFO layout used by the endpoint relay.
    _fields_ = [(name, ctypes.c_uint32) for name in (
        'flags', 'status', 'xstatus', 'pid', 'ppid', 'uid', 'gid', 'ruid',
        'rgid', 'svuid', 'svgid', 'reserved')]
    _fields_ += [('comm', ctypes.c_char * 16), ('name', ctypes.c_char * 32)]
    _fields_ += [(name, ctypes.c_uint32) for name in ('nfiles', 'pgid', 'jobc', 'tdev', 'tpgid')]
    _fields_ += [('nice', ctypes.c_int32), ('seconds', ctypes.c_uint64), ('microseconds', ctypes.c_uint64)]


def pg_identity(pid):
    if sys.platform != 'darwin' or pid <= 0 or pid == os.getpid():
        return None
    lib = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    info = ProcessInfo()
    size = ctypes.sizeof(info)
    if size != 136 or lib.proc_pidinfo(pid, 3, 0, ctypes.byref(info), size) != size:
        return None
    if info.pid != pid or not info.seconds or any(
            uid != os.geteuid() for uid in (info.uid, info.ruid, info.svuid)):
        return None
    path = ctypes.create_string_buffer(4096)
    if lib.proc_pidpath(pid, path, len(path)) <= 0 or path.value != os.fsencode(BINARY / 'postgres'):
        return None
    return info.seconds, info.microseconds


def pg_holders(directory, directory_fd, _retries=2):
    """Birth identity before AND after lsof, never trust a stale PID snapshot."""
    target = os.fstat(directory_fd)
    before = {}
    pids = subprocess.check_output(['/bin/ps', '-axo', 'pid='], text=True,
        stdin=subprocess.DEVNULL, timeout=5)
    for value in pids.split():
        if value.isdigit() and (identity := pg_identity(int(value))) is not None:
            before[int(value)] = identity
    current = os.stat(directory, follow_symlinks=False)
    if (current.st_dev, current.st_ino) != (target.st_dev, target.st_ino):
        raise RuntimeError('database directory identity changed; retained')
    result = subprocess.run(['/usr/sbin/lsof', '-nP', '-Fpf', '--', str(directory)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
    if result.returncode not in (0, 1) or result.stderr:
        raise RuntimeError('database holder inspection failed; retained')
    found, pid = {}, None
    for line in result.stdout.splitlines():
        if line.startswith('p') and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith('f') and line[1:].isdigit() and pid != os.getpid():
            if pid not in before:
                if _retries and pid is not None and pg_identity(pid) is not None:
                    # A backend forked between ps and lsof. Take a fresh bounded
                    # snapshot; never attribute it from the later lookup alone.
                    return pg_holders(directory, directory_fd, _retries - 1)
                # A live helper may belong to a replacement relay binding.
                # Never kill its database to try to acquire that helper's lock.
                raise RuntimeError('database directory held by a helper or unknown process; retained')
            if pg_identity(pid) == before[pid]:
                found[pid] = before[pid]
    current = os.stat(directory, follow_symlinks=False)
    if (current.st_dev, current.st_ino) != (target.st_dev, target.st_ino):
        raise RuntimeError('database directory identity changed; retained')
    return found


def stop_directory_holders(directory, directory_fd):
    for sig in (signal.SIGQUIT, signal.SIGKILL):
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            pass
        candidates = pg_holders(directory, directory_fd)
        if not candidates:
            try:
                fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return  # Holders may have exited while lsof was inspecting.
            except BlockingIOError:
                pass
            raise RuntimeError('database descendants still hold directory; no attributable process, retained')
        for pid, identity in candidates.items():
            # Attribution above is to an inherited directory descriptor.
            # Recheck kernel identity before signalling, not all host FDs for
            # every backend (that can exceed the cleanup deadline).
            if pg_identity(pid) == identity:
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                time.sleep(0.05)
    raise RuntimeError('database descendants still hold directory; retained')


def disk_usage(directory: Path) -> int:
    total = 0
    pending = [directory]
    while pending:
        try:
            entries = os.scandir(pending.pop())
        except (FileNotFoundError, NotADirectoryError):
            continue  # DROP DATABASE and temporary filesets race this scan.
        with entries:
            for entry in entries:
                try:
                    total += entry.stat(follow_symlinks=False).st_blocks * 512
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(entry.path)
                except FileNotFoundError:
                    continue
    return total


class DatabaseBridge:
    """Relay-local, per-binding controller; database code never runs as root."""
    def __init__(self, uid: int, task_id: str, attempt: int):
        self.uid = uid
        self.name = validate_name(f'{task_id}-attempt-{attempt}')
        self.child = None
        self.cleanup_required = False
        self.closed = False
        self.lock = threading.RLock()
        self.cleanup_thread = None
        self.cleanup_retry_at = 0
        self.cleanup_failures = 0

    def _spawn(self, mode, **pipes):
        account = pwd.getpwuid(self.uid)
        return subprocess.Popen(
            [trusted_python(), '-I', str(HELPER), mode, self.name],
            user=self.uid, group=account.pw_gid, extra_groups=[], cwd='/',
            env={'PATH': '/usr/bin:/bin', 'HOME': account.pw_dir, 'LC_ALL': 'C'},
            stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True, **pipes)

    def call(self, action: str) -> dict:
        if action not in {'start', 'stop', 'status'}:
            raise ValueError('unknown test database action')
        if not self.lock.acquire(timeout=1):
            raise RuntimeError('test database is busy; retry shortly')
        try:
            if self.closed:
                raise RuntimeError('test database binding is closed')
            if self.cleanup_required:
                self._discard()
            if self.child is None:
                if action != 'start':
                    return {'ok': True, 'state': 'stopped'}
                self.child = self._spawn('--serve', stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            try:
                result = self._exchange(action)
            except Exception:
                self._discard()
                raise
            if not result['ok']:
                self._discard()
            return result
        finally:
            self.lock.release()

    def _exchange(self, action):
        self.child.stdin.write(json.dumps({'op': action}).encode() + b'\n')
        self.child.stdin.flush()
        data = b''
        deadline = time.monotonic() + 150
        while b'\n' not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.child.stdout], [], [], remaining)[0]:
                raise RuntimeError('test database helper timed out')
            chunk = os.read(self.child.stdout.fileno(), 8192)
            if not chunk:
                raise RuntimeError('test database helper exited')
            data += chunk
            if len(data) > 8192:
                raise RuntimeError('test database helper response is oversized')
        result = json.loads(data)
        if not isinstance(result, dict) or not isinstance(result.get('ok'), bool):
            raise RuntimeError('test database helper response is malformed')
        if result['ok']:
            valid = (isinstance(result.get('connection'), dict) if action == 'start'
                     else result.get('state') in {'running', 'stopped'})
            if not valid:
                raise RuntimeError('test database helper response differs from operation')
        return result

    def _discard(self):
        child = self.child
        if child is None and not self.cleanup_required:
            return
        if child is not None:
            try:
                child.stdin.close()
            except (OSError, ValueError):
                pass
            # Never poll/wait before killpg: our unreaped child pins this group ID.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)
            child.stdout.close()
            self.child = None
            self.cleanup_required = True
        cleaner = self._spawn('--cleanup', stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            if cleaner.wait(timeout=60):
                raise RuntimeError('test database cleanup failed; retained for recovery')
        except subprocess.TimeoutExpired:
            cleaner.kill()
            cleaner.wait(timeout=5)
            raise RuntimeError('test database cleanup timed out; retained for recovery')
        self.cleanup_required = False
        self.cleanup_failures = 0

    def check(self):
        if not self.lock.acquire(blocking=False):
            return
        try:
            if ((self.cleanup_thread is not None and self.cleanup_thread.is_alive())
                    or time.monotonic() < self.cleanup_retry_at):
                return
            if self.cleanup_required or (self.child is not None
                    and select.select([self.child.stdout], [], [], 0)[0]):
                # Do not hold the relay accept loop while inspecting/stopping PG.
                self.cleanup_thread = threading.Thread(target=self._background_cleanup,
                    args=(self.child,), daemon=True)
                self.cleanup_thread.start()
        finally:
            self.lock.release()

    def _background_cleanup(self, expected_child):
        with self.lock:
            if self.child is not expected_child and not (self.child is None and self.cleanup_required):
                return  # A foreground request already recovered/replaced it.
            try:
                self._discard()
            except Exception as error:
                self.cleanup_failures = min(self.cleanup_failures + 1, 5)
                self.cleanup_retry_at = time.monotonic() + min(60, 5 * 2 ** (self.cleanup_failures - 1))
                syslog.syslog(syslog.LOG_WARNING,
                    'ai-link test database retained: ' + self.name + ': ' + type(error).__name__)

    def close(self) -> None:
        with self.lock:
            self.closed = True
            if self.cleanup_required:
                self._discard()
            if self.child is not None:
                try:
                    self.child.stdin.close()
                    deadline = time.monotonic() + 40
                    while (remaining := deadline - time.monotonic()) > 0:
                        if (select.select([self.child.stdout], [], [], remaining)[0]
                                and not os.read(self.child.stdout.fileno(), 8192)):
                            try:
                                rc = self.child.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                break  # Still unreaped: _discard can safely killpg.
                            self.child.stdout.close()
                            self.child = None
                            # Exit zero means the helper's finally stopped and
                            # removed its cluster. Do not clean a reused name.
                            self.cleanup_required = rc != 0
                            break
                finally:
                    self._discard()


def owned_segments(output: str, pid: int, owner: str) -> dict[str, tuple[str, ...]]:
    """Darwin ipcs identities; never select a segment merely because it is idle."""
    found = {}
    for line in output.splitlines():
        fields = line.split()
        if (len(fields) == 15 and fields[0] == 'm' and fields[1].isdigit()
                and fields[4] == fields[6] == owner and fields[10] == str(pid)
                and fields[9] == '56'):
            found[fields[1]] = tuple(fields[i] for i in (1, 2, 4, 6, 9, 10, 14))
    return found


def bootstrap_sql(password: str) -> str:
    if len(password) != 64 or any(c not in '0123456789abcdef' for c in password):
        raise ValueError('invalid generated password')
    # In PG15 CREATEROLE can grant pg_execute_server_program. Never grant it.
    return (
        "SET password_encryption = 'scram-sha-256';\n"
        "CREATE ROLE test LOGIN NOSUPERUSER CREATEDB NOCREATEROLE "
        "NOREPLICATION NOBYPASSRLS PASSWORD '" + password + "';\n"
        "CREATE ROLE anon NOLOGIN;\n"
        "CREATE ROLE authenticated NOLOGIN;\n"
        "CREATE ROLE service_role NOLOGIN BYPASSRLS;\n"
        "GRANT anon, authenticated, service_role TO test;\n"
        "CREATE DATABASE test OWNER test;\n"
    ).replace(';\n', ';\n\n')


class Cluster:
    def __init__(self, name=None):
        if os.geteuid() == 0:
            raise RuntimeError('PostgreSQL helper must not run as root')
        self.directory: Path | None = None
        self.name = validate_name(name) if name is not None else None
        self.owns_group = os.getsid(0) == os.getpid()
        self.process: subprocess.Popen | None = None
        self.log = None
        self.connection: dict | None = None
        self.segments: dict[str, tuple[str, ...]] = {}
        self.directory_fd = None
        self.directory_identity = None
        self.env = {'PATH': str(BINARY) + ':/usr/bin:/bin', 'LC_ALL': 'C'}

    def ipc_status(self) -> str:
        return subprocess.check_output(['/usr/bin/ipcs', '-m', '-a'],
            env=self.env, text=True, timeout=5)

    def capture_segments(self) -> None:
        self.segments.update(owned_segments(self.ipc_status(), self.process.pid,
                                           pwd.getpwuid(os.geteuid()).pw_name))

    def remove_own_orphans(self) -> None:
        if not self.segments:
            return
        try:
            os.kill(self.process.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise RuntimeError('database PID is live or reused; IPC retained')
        output = self.ipc_status()
        current = owned_segments(output, self.process.pid, pwd.getpwuid(os.geteuid()).pw_name)
        for identifier, identity in self.segments.items():
            if current.get(identifier) != identity:
                continue
            fields = next(line.split() for line in output.splitlines()
                          if line.split()[:2] == ['m', identifier])
            if fields[8] != '0':
                raise RuntimeError('database IPC still attached; retained')
            subprocess.run(['/usr/bin/ipcrm', '-m', identifier], env=self.env,
                           check=True, capture_output=True, timeout=5)

    def command(self, executable: str, *args: str) -> list[str]:
        profile = trusted_profile() + (
            '\n(allow file-read-metadata '
            f'(literal {json.dumps(str(ROOT.parent), ensure_ascii=False)}) '
            f'(literal {json.dumps(str(ROOT), ensure_ascii=False)}))\n'
            '(allow file-write-data (literal "/dev/null"))\n')
        return ['/usr/bin/sandbox-exec', '-D', 'WORKDIR=' + str(self.directory),
                '-p', profile, str(BINARY / executable), *args]

    def start(self) -> dict:
        try:
            return self._start()
        except Exception:
            self.stop()
            raise

    def ready_pidfile(self, port):
        # Do not send credentials until our own postmaster reports readiness.
        # In particular, a competing listener may have taken the reserved port.
        try:
            lines = (self.directory / 'data/postmaster.pid').read_text().splitlines()
        except FileNotFoundError:
            return False
        return (len(lines) >= 8 and lines[0] == str(self.process.pid)
                and lines[1] == str(self.directory / 'data')
                and lines[3] == str(port) and lines[7].strip() == 'ready')

    def _start(self) -> dict:
        if self.process is not None:
            if self.process.poll() is not None:
                raise RuntimeError('test database exited; stop it before starting again')
            return dict(self.connection)
        if self.directory is not None:
            self.stop()  # A failed initialization must not leak on retry.
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        if ROOT.is_symlink():
            raise RuntimeError('database parent is symlinked')
        if shutil.disk_usage(ROOT).free < FREE_FLOOR + CLUSTER_LIMIT:
            raise RuntimeError('insufficient free disk for disposable database')
        parent_fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            lock_bounded(parent_fd)
            if self.name is None:
                self.directory = Path(tempfile.mkdtemp(prefix='task-', dir=ROOT))
            else:
                target = ROOT / self.name
                target.mkdir(mode=0o700)  # Never adopt or stop an existing owner.
                self.directory = target
            self.directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(self.directory_fd)
            self.directory_identity = (info.st_dev, info.st_ino)
            lock_bounded(self.directory_fd)
        finally:
            os.close(parent_fd)
        self.env.update(HOME=str(self.directory), TMPDIR=str(self.directory))
        data = self.directory / 'data'
        self.log = (self.directory / 'server.log').open('wb')
        for executable, args, sql in (
            ('initdb', ['-D', str(data), '-U', 'bootstrap_admin', '-A', 'reject',
                        '--no-locale', '--encoding=UTF8', '-N'], None),
            ('postgres', ['--single', '-D', str(data), '-j', 'postgres'],
             bootstrap_sql(password := secrets.token_hex(32)) + '\n'),
        ):
            completed = subprocess.run(self.command(executable, *args), input=sql,
                text=True, env=self.env, stdout=subprocess.DEVNULL if sql else self.log,
                stderr=subprocess.DEVNULL if sql else self.log,
                timeout=60, close_fds=True, pass_fds=(self.directory_fd,))
            if completed.returncode:
                raise RuntimeError(executable + ' failed during test database preparation')
            if executable == 'initdb':
                with (data / 'postgresql.conf').open('a') as config:
                    config.write('\n' + SETTINGS)
        # No admin network login, even with a password; no peer/trust auth.
        (data / 'pg_hba.conf').write_text(
            'host all test 127.0.0.1/32 scram-sha-256\n'
            'host all all 0.0.0.0/0 reject\n'
            'host all all ::0/0 reject\nlocal all all reject\n')
        with socket.socket() as candidate:
            candidate.bind(('127.0.0.1', 0))
            port = candidate.getsockname()[1]
        # A port race fails startup; it never attaches to an unknown server.
        self.process = subprocess.Popen(self.command('postgres', '-D', str(data),
            '-h', '127.0.0.1', '-p', str(port), '-k', '',
            '-c', 'shared_buffers=16MB', '-c', 'max_connections=15',
            '-c', 'max_worker_processes=4', '-c', 'password_encryption=scram-sha-256'),
            env=self.env, stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log,
            close_fds=True, start_new_session=not self.owns_group, pass_fds=(self.directory_fd,))
        self.connection = dict(PGHOST='127.0.0.1', PGPORT=str(port), PGUSER='test',
                               PGPASSWORD=password, PGDATABASE='test')
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError('test database exited during startup')
            if not self.ready_pidfile(port):
                time.sleep(0.1)
                continue
            checked = subprocess.run([str(BINARY / 'psql'), '-X', '-At', '-c', VERIFY_ROLES],
                env=dict(self.env, **self.connection, PGCONNECT_TIMEOUT='1'),
                stdin=subprocess.DEVNULL, capture_output=True, timeout=3, close_fds=True)
            if checked.returncode == 0 and checked.stdout.strip() == VERIFIED_ROLES:
                # Ensure the process we launched still owns the healthy server.
                if self.process.poll() is not None:
                    raise RuntimeError('test database exited during readiness check')
                self.capture_segments()
                return dict(self.connection)
            time.sleep(0.1)
        raise RuntimeError('test database startup timed out')

    def enforce_disk(self) -> None:
        if self.directory is not None and (
                shutil.disk_usage(ROOT).free < FREE_FLOOR
                or disk_usage(self.directory) > CLUSTER_LIMIT):
            self.stop()
            raise RuntimeError('test database stopped: disk limit reached')

    def stop(self) -> None:
        capture_error = None
        if self.process is not None:
            if self.process.poll() is None:
                try:
                    self.capture_segments()
                except Exception as error:
                    # Diagnostic failure must never prevent stopping our child.
                    capture_error = error
            # Popen owns this child; never read a PID from database-owned files.
            for sig, timeout in ((signal.SIGINT, 10), (signal.SIGQUIT, 5), (signal.SIGKILL, 5)):
                if self.process.poll() is not None:
                    break
                if sig == signal.SIGKILL:
                    # Parent is still our unreaped child, so this process-group
                    # identity cannot have been reused by an unrelated job.
                    if self.owns_group:
                        self.process.kill()
                    else:
                        os.killpg(self.process.pid, sig)
                else:
                    self.process.send_signal(sig)
                try:
                    self.process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    continue
            if self.process.poll() is None:
                raise RuntimeError('database shutdown unconfirmed; directory retained')
            deadline = time.monotonic() + 5
            while True:
                try:
                    os.killpg(self.process.pid, 0)
                except ProcessLookupError:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError('database children still exist; directory retained')
                time.sleep(0.05)
        if self.log is not None:
            self.log.close()
        if self.directory is not None:
            # PostgreSQL backends inherit this lock even when they setsid().
            # A dead postmaster alone therefore cannot authorize deletion.
            probe = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(probe)
                identity = (info.st_dev, info.st_ino)
                if self.directory_identity is not None and identity != self.directory_identity:
                    raise RuntimeError('database directory was replaced; retained')
                self.directory_identity = identity
                if self.directory_fd is not None:
                    os.close(self.directory_fd)
                    self.directory_fd = None
                stop_directory_holders(self.directory, probe)
                if self.process is not None:
                    self.remove_own_orphans()
                if capture_error is not None:
                    raise RuntimeError('database stopped; IPC inspection failed, directory retained') from capture_error
                current = os.stat(self.directory, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != identity:
                    raise RuntimeError('database directory changed before removal; retained')
                shutil.rmtree(self.directory)
            finally:
                os.close(probe)
        elif capture_error is not None:
            raise RuntimeError('database stopped; IPC inspection failed, directory retained') from capture_error
        self.directory = self.process = self.log = self.connection = None
        self.directory_identity = None
        self.segments = {}


def operations(cluster):
    pending = b''
    while True:
        if cluster.process is not None and cluster.process.poll() is not None:
            cluster.stop()
        cluster.enforce_disk()
        if not select.select([0], [], [], 1)[0]:
            continue
        chunk = os.read(0, 129)
        if not chunk:
            return
        pending += chunk
        if len(pending) > 128:
            raise ValueError('oversized database operation')
        while b'\n' in pending:
            line, pending = pending.split(b'\n', 1)
            yield line


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == '--cleanup':
        cleanup_named(sys.argv[2])
        return 0
    if len(sys.argv) != 3 or sys.argv[1] != '--serve' or os.getsid(0) != os.getpid():
        raise RuntimeError('database helper requires a bound name and its own session')
    cluster = Cluster(sys.argv[2])
    try:
        for line in operations(cluster):
            try:
                if len(line) > 128:
                    raise ValueError('oversized database operation')
                operation = json.loads(line)
                if operation == {'op': 'start'}:
                    result = {'ok': True, 'connection': cluster.start()}
                elif operation == {'op': 'stop'}:
                    cluster.stop()
                    result = {'ok': True, 'state': 'stopped'}
                elif operation == {'op': 'status'}:
                    result = {'ok': True, 'state': 'running' if cluster.process is not None
                              and cluster.process.poll() is None else 'stopped'}
                else:
                    raise ValueError('unknown database operation')
            except Exception as error:
                result = {'ok': False, 'error': str(error) if isinstance(error, RuntimeError)
                          else type(error).__name__}
            print(json.dumps(result), flush=True)
    finally:
        cluster.stop()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
