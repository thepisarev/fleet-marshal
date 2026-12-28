"""Read deployment profiles from an administrator-controlled namespace."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


PACKAGE_NAMES = ("ai_link", "fleet_marshal")
# Public modules required by a complete release. Private extension inventories
# can add their own modules without making them a public installer dependency.
PUBLIC_PACKAGE_FILES = frozenset("""
__init__.py adapters/__init__.py adapters/base.py adapters/codex_pro.py adapters/grok.py
adapters/heavy_worker.py adapters/kzc_claude.py adapters/read_agent.py agent_capability.py
agent_client.py agent_protocol.py app_server.py authority.py base_import.py blobstore.py broker.py
agent_node_grants.py cli.py claude_node_auth.py claude_onboarding.py claude_pair_transaction.py closed_node_agent.py codex_onboarding.py codex_records.py compact_task.py compaction.py control_compaction.py config.py core_profile.py delegation.py dot.py dot_worker.py engine.py errors.py events.py
evidence.py execution_routes.py gates.py gitpreflight.py group_refresh.py handoff.py question_marks.py question_notice.py host_git.py host_lanes.py
identity_floor.py implement_brief.py ingress.py install_trust.py inventory.py inventory_source.py
investigator.py kz_capability.py lanes.py ledger.py linux_node_catalog.py linux_node_sweep.py live_supervisor.py
marshal_output.py memory.py memory_index.py naming.py node_add.py node_add_protocol.py repo_add.py
node_add_release.py node_contract.py node_execution_profiles.py nodes.py owner_backend.py owner_client.py owner_protocol.py pg_test.py
placement.py pro_codex_capacity.py pro_retention.py pro_salvage.py node_books.py pushed_results.py shadow_reports.py node_reports.py profiles/__init__.py profiles/public.py
prompts.py provider_watchdog.py providers.py provision.py receipts.py registry.py
remote_capability.py result_transfer.py resultfile.py results.py retention.py roles.py
scan_values.py scheduler.py state.py task_inputs.py topology.py util.py verify.py
""".split())


def single_directory(root, names):
    candidates = [root / name for name in names if os.path.lexists(root / name)]
    if len(candidates) != 1 or candidates[0].is_symlink() or not candidates[0].is_dir():
        raise ValueError(f"expected exactly one regular {' or '.join(names)} directory in {root}")
    return candidates[0]


def source_package(root):
    return single_directory(root, PACKAGE_NAMES)


def source_release(repo):
    return single_directory(repo / "ops", ("ai-link", "marshal"))


def package_files(package):
    files = {}
    for path in package.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"symlink in package: {path}")
        if "__pycache__" in path.relative_to(package).parts or path.is_dir():
            continue
        if path.suffix != ".py" or not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_nlink != 1:
            raise ValueError(f"unexpected package member: {path}")
        files[path.relative_to(package).as_posix()] = path
    missing = PUBLIC_PACKAGE_FILES - files.keys()
    if missing:
        raise ValueError(f"incomplete candidate package, missing {sorted(missing)}")
    return files


def verify_retained_package(path, receipt, logical):
    """Only the previous receipt can establish ownership of a retained tree."""
    expected = {name[len(logical) + 1:]: sha for name, sha in receipt.get("files", {}).items()
                if name.startswith(logical + "/")}
    if not os.path.lexists(path) and not expected and logical not in receipt.get("trees", []):
        return False
    if path.is_symlink() or not path.is_dir() or logical not in receipt.get("trees", []):
        raise ValueError(f"missing or unreceipted retained package: {path}")
    observed = {}
    allowed_dirs = {parent for name in expected for parent in Path(name).parents}
    for member in path.rglob("*"):
        if member.is_symlink():
            raise ValueError(f"symlink in retained package: {member}")
        relative = member.relative_to(path)
        if "__pycache__" in relative.parts:
            continue
        if member.is_dir():
            if relative not in allowed_dirs:
                raise ValueError(f"unexpected retained package directory: {member}")
            continue
        if not stat.S_ISREG(member.lstat().st_mode) or member.stat().st_nlink != 1:
            raise ValueError(f"unexpected retained package member: {member}")
        observed[relative.as_posix()] = hashlib.sha256(member.read_bytes()).hexdigest()
    if not expected or observed != expected:
        raise ValueError(f"retained package differs from previous receipt: {path}")
    return True


def retirement_tree_reason(path):
    """After receipt verification, validate the filesystem boundaries and unreceipted caches."""
    path = Path(path)

    def raise_walk_error(error):
        raise error

    try:
        device = path.parent.stat().st_dev
        if sys.platform == "linux":
            # st_dev alone cannot distinguish a bind mount on the same device.
            for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
                mount = line.split()[4]
                for escaped, raw in ((b"\\040", b" "), (b"\\011", b"\t"),
                                     (b"\\012", b"\n"), (b"\\134", b"\\")):
                    mount = mount.replace(escaped, raw)
                if Path(os.fsdecode(mount)).is_relative_to(path):
                    return f"package contains mount at {os.fsdecode(mount)}"
        for base, directories, files in os.walk(path, onerror=raise_walk_error):
            for member in [Path(base), *(Path(base) / name for name in files)]:
                info = member.lstat()
                if (info.st_dev != device or info.st_uid != os.geteuid() or info.st_mode & 0o022
                        or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                        or stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
                    return f"unsafe package member {member}"
                if "__pycache__" in member.relative_to(path).parts:
                    if member.name == "__pycache__" and stat.S_ISDIR(info.st_mode):
                        continue
                    source = member.parent.parent / (member.name.split(".")[0] + ".py")
                    if not (member.parent.name == "__pycache__" and member.suffix == ".pyc"
                            and stat.S_ISREG(info.st_mode) and source.is_file()):
                        return f"unrecognized bytecode cache member {member}"
            for name in directories:
                if (Path(base) / name).is_symlink():
                    return f"unsafe package symlink {Path(base) / name}"
    except (OSError, ValueError, IndexError) as exc:
        return f"cannot inspect package members: {exc}"
    return None


def _package_command(arguments):
    return any(arg.startswith(("/usr/local/lib/ai-link/", "/usr/local/bin/ai-link-"))
               or arg.rsplit("/", 1)[-1] in PACKAGE_ENTRY_POINTS for arg in arguments)


def _linux_stat(process):
    # comm is parenthesized and can itself contain spaces and parentheses.
    raw = (process / "stat").read_bytes()
    fields = raw[raw.rindex(b")") + 1:].split()
    return fields[0], int(fields[19])  # state and starttime (fields 3 and 22)


def _linux_package_use_reason(path, proc, activation_us=None):
    prefix = os.fsencode(path)
    # A holder in another mount namespace can report a different pathname.
    members = {}
    for member in (path, *path.rglob("*")):
        info = member.lstat()
        members[info.st_dev, info.st_ino] = member

    def inside(target):
        target = target.removesuffix(b" (deleted)")
        return target == prefix or target.startswith(prefix + b"/")

    if activation_us is not None:
        boot = [int(line.split()[1]) for line in (proc / "stat").read_bytes().splitlines()
                if line.startswith(b"btime ")]
        if len(boot) != 1:
            return "cannot establish boot time from /proc/stat"
        ticks = os.sysconf("SC_CLK_TCK")
    incomplete = None
    for process in proc.iterdir():
        if not process.name.isdecimal():
            continue
        try:
            state, start = _linux_stat(process)
            if state in (b"Z", b"X"):
                continue
            if (activation_us is not None and
                    boot[0] * 1_000_000 + start * 1_000_000 // ticks <= activation_us):
                argv = (process / "cmdline").read_bytes().split(b"\0")
                if _package_command(map(os.fsdecode, argv)):
                    return f"PID {process.name} uses a package entry point and predates activation"
            with (process / "maps").open("rb") as stream:
                for line in stream:
                    fields = line.rstrip(b"\n").split(None, 5)
                    if len(fields) < 5:
                        return f"cannot read mapping for PID {process.name}"
                    major, minor = (int(part, 16) for part in fields[3].split(b":"))
                    mapped = members.get((os.makedev(major, minor), int(fields[4])))
                    if mapped or (len(fields) == 6 and inside(fields[5])):
                        return f"PID {process.name} maps {mapped or os.fsdecode(fields[5])}"
            for link in [process / "cwd", *(process / "fd").iterdir()]:
                try:
                    target = os.readlink(os.fsencode(link))
                    if target.startswith(b"/") and not inside(target):
                        info = link.stat()
                        if (info.st_dev, info.st_ino) in members:
                            return f"PID {process.name} holds {members[info.st_dev, info.st_ino]}"
                except FileNotFoundError:
                    # Closed descriptor, exited process, zombie or kernel thread.
                    continue
                if inside(target):
                    return f"PID {process.name} holds {link.parent.name}/{link.name} in {path}"
        except (OSError, IndexError, ValueError) as exc:
            # A PID can exit or become a zombie between any two observations.
            try:
                if _linux_stat(process)[0] in (b"Z", b"X"):
                    continue
            except (FileNotFoundError, ProcessLookupError):
                continue
            except (OSError, IndexError, ValueError):
                pass
            incomplete = f"cannot inspect PID {process.name}: {exc}"
    return incomplete


def lsof_diagnostic(stderr):
    # lsof warns about unstatable mounted filesystems even with a successful +D.
    warning = b"lsof: WARNING: can't stat() "
    lines = stderr.splitlines()
    unexpected = []
    for index, line in enumerate(lines):
        if line.startswith(warning):
            continue
        if (line.strip() == b"Output information may be incomplete." and index
                and lines[index - 1].startswith(warning)):
            continue
        unexpected.append(line)
    return os.fsdecode(b"\n".join(unexpected)).strip()[:500]


def _darwin_package_use_reason(path, activation_us=None):
    if activation_us is not None:
        result = subprocess.run(
            ["/bin/ps", "-axww", "-o", "pid=,state=,lstart=,command="],
            capture_output=True, timeout=30, check=False,
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"},
        )
        if result.returncode or result.stderr or not result.stdout.strip():
            return f"incomplete ps scan (exit {result.returncode}): {os.fsdecode(result.stderr)[:500]}"
        for line in os.fsdecode(result.stdout).splitlines():
            fields = line.split(None, 7)
            if len(fields) != 8 or not fields[0].isdecimal():
                return "incomplete ps process record"
            if fields[1].startswith("Z") or not _package_command(fields[7].split()):
                continue
            # lstart has one-second resolution. Include the activation second.
            months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
            hour, minute, second = map(int, fields[5].split(":"))
            started = datetime.datetime(int(fields[6]), months.index(fields[3]) + 1,
                                        int(fields[4]), hour, minute, second,
                                        tzinfo=datetime.timezone.utc)
            if int(started.timestamp()) * 1_000_000 <= activation_us:
                return f"PID {fields[0]} uses a package entry point and predates activation"

    # Select this directory and its descendants. Hold one known directory fd
    # so even an empty tree needs an affirmative, correctly parsed lsof result.
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        result = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-F0pfn", "+D", str(path)],
            capture_output=True, timeout=30, check=False,
        )
        pid = descriptor = None
        witnessed = False
        for field in result.stdout.split(b"\0"):
            field = field.lstrip(b"\n")
            if field.startswith(b"p"):
                pid = field[1:].decode("ascii")
                descriptor = None
            elif field.startswith(b"f"):
                descriptor = field[1:].decode("ascii")
            elif field.startswith(b"n"):
                if not pid or not descriptor:
                    return "incomplete lsof process record"
                if (pid, descriptor, field[1:]) == (str(os.getpid()), str(fd), os.fsencode(path)):
                    witnessed = True
                else:
                    return f"PID {pid} holds {descriptor} at {os.fsdecode(field[1:])}"
        diagnostic = lsof_diagnostic(result.stderr)
        if diagnostic or result.returncode or not witnessed:
            return f"incomplete lsof scan (exit {result.returncode}): {diagnostic}"
    finally:
        os.close(fd)
    return None


def package_use_reason(path, activation_us=None):
    """Return a holder or an inspection failure; None requires a complete scan."""
    try:
        path = Path(path).resolve(strict=True)
        if sys.platform == "linux":
            proc = Path("/proc")
            mounts = (proc / "self/mountinfo").read_bytes().splitlines()
            proc_mounts = [line.split() for line in mounts if line.split()[4:5] == [b"/proc"]]
            if (not proc_mounts or proc_mounts[-1][-3] != b"proc"
                    or any(opt.startswith(b"hidepid=") and opt not in (b"hidepid=0", b"hidepid=off")
                           for opt in proc_mounts[-1][-1].split(b","))):
                return "cannot confirm full /proc process visibility"
            if not (proc / str(os.getpid()) / "maps").is_file():
                return "cannot verify process visibility in /proc"
            reason = _linux_package_use_reason(path, proc, activation_us)
        elif sys.platform == "darwin":
            reason = _darwin_package_use_reason(path, activation_us)
        else:
            return f"process inspection unavailable on {sys.platform}"
        if reason:
            return reason
        if os.geteuid() != 0:
            return "root privileges required to inspect all processes"
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return f"cannot inspect processes for {path}: {exc}"
    return None


PYTHON_WRAPPERS = (
    "ai-link", "bin/alink", "bin/marshal", "bin/ai-link-family-mcp", "bin/ai-link-remote",
    "bin/ai-link-node-transport", "bin/ai-link-linux-node-ssh", "bin/ai-link-pro-transport",
    "install/backup-export.py", "install/control-backup.py", "install/dr-receive.py",
    "install/dr-sync.py", "install/dr-archive.py",
    "bin/ai-link-agent-gateway", "bin/ai-link-owner-ingress", "bin/ai-link-owner-keygen",
    "bin/ai-link-owner-gateway", "install/marshal_node_add.py",
    "bin/ai-link-session", "bin/marshal-local-session", "bin/ai-link-agent-relay", "install/pro-agent-relayd.py",
)

PACKAGE_ENTRY_POINTS = {Path(wrapper).name for wrapper in PYTHON_WRAPPERS} | {"ai-link-telegram-owner"}


def stamp_python_package(data, name):
    if name not in PACKAGE_NAMES:
        raise ValueError(f"unsupported Python package: {name}")
    bindings = [line for line in data.splitlines(True) if line.startswith(b"PACKAGE_NAME = ")]
    if not bindings and name == "ai_link":
        return data  # Historical CLI or relay with literal package imports.
    if len(bindings) != 1 or bindings[0] not in [f'PACKAGE_NAME = "{n}"\n'.encode() for n in PACKAGE_NAMES]:
        raise ValueError("Python package binding is missing or ambiguous")
    return data.replace(bindings[0], f'PACKAGE_NAME = "{name}"\n'.encode())


def stamp_worker_package(data, name):
    if name not in PACKAGE_NAMES:
        raise ValueError(f"unsupported worker package: {name}")
    bindings = [line for line in data.splitlines(True) if line.startswith(b"ai_link_package_name=")]
    if not bindings and name == "ai_link":
        return data  # Historical wrapper with the original literal paths.
    if len(bindings) != 1 or bindings[0] not in [f"ai_link_package_name={n}\n".encode() for n in PACKAGE_NAMES]:
        raise ValueError("worker package binding is missing or ambiguous")
    return data.replace(bindings[0], f"ai_link_package_name={name}\n".encode())


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate installation profile field: {key}")
        value[key] = item
    return value


def read_protected(path, *, test_mode=False):
    """Open each component without following links and validate the opened file."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or len(path.parts) < 2:
        raise ValueError("installation profile must have an absolute canonical path")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open("/", directory_flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
            info = os.fstat(parent)
            if not test_mode and (info.st_uid != 0 or info.st_mode & 0o022):
                raise ValueError("installation profile parent must be root-owned and protected")
        descriptor = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
        )
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            expected_uid = os.getuid() if test_mode else 0
            if (
                not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != expected_uid
                or stat.S_IMODE(info.st_mode) not in (0o600, 0o640, 0o644)
                or info.st_size > 128 * 1024
            ):
                raise ValueError("unsafe installation profile owner, mode, type or size")
            data = stream.read(128 * 1024 + 1)
        if len(data) > 128 * 1024:
            raise ValueError("installation profile exceeds 128 KiB")
    finally:
        os.close(parent)
    return data


def _parse_profile(data, role):
    value = json.loads(data, object_pairs_hook=_object)
    if (
        not isinstance(value, dict) or type(value.get("schema_version")) is not int
        or value["schema_version"] != 1 or value.get("role") != role
    ):
        raise ValueError(f"invalid installation profile for role {role}")
    return value


def load_profile(path, role, *, test_mode=False):
    return _parse_profile(read_protected(path, test_mode=test_mode), role)


def checkout_profile(role):
    """Read optional defaults shipped in the same checkout as the installer."""
    path = Path(__file__).resolve().parent / "private" / f"{role}.json"
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return {}
    return _parse_profile(data, role)


def mac_client_profile_dir(profile):
    directory = profile.get("client_profile_dir")
    if directory is None and profile.get("legacy_runtime") is True:
        directory = checkout_profile("mac-node").get("client_profile_dir")
        if directory is None:
            raise ValueError("legacy mac-node profile requires client_profile_dir")
    if directory is not None and (
        not isinstance(directory, str) or directory.startswith("/")
        or any(part in ("", ".", "..") for part in directory.split("/"))
    ):
        raise ValueError("client_profile_dir must be a checkout-relative directory")
    return directory
