"""Daily attempt retention for a dedicated Linux executor."""

from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

UNIT_DIR = Path("/etc/systemd/system")
LEASE_SLOTS = tuple(f"sweep-{slot:02x}" for slot in range(256))
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
ATTEMPT = re.compile(r"(attempt-[1-5])(?:\.(?:owner|isolated|deleting))?")
RETENTION_SECONDS = 3 * 24 * 60 * 60


def unit_name(agent):
    return f"ai-link-{agent}-sweep"


def install_timer(agent, publish):
    name = unit_name(agent)
    publish(UNIT_DIR / f"{name}.service", f"""[Unit]
Description=Sweep expired Fleet Marshal {agent} attempts

[Service]
Type=oneshot
User=ai-link-{agent}
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=-/var/lib/ai-link-{agent}/.local/share/ai-link-{agent}
LogsDirectory={name}
LogsDirectoryMode=0700
ExecStart=/usr/local/libexec/ai-link/ai-link-{agent}-linux-task sweep-attempts
""".encode(), 0o644)
    publish(UNIT_DIR / f"{name}.timer", f"""[Unit]
Description=Daily Fleet Marshal {agent} attempt sweep

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
""".encode(), 0o644)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", f"{name}.timer"], check=True)


def disable_timer(agent):
    name = unit_name(agent)
    if (UNIT_DIR / f"{name}.timer").exists():
        subprocess.run(["systemctl", "disable", "--now", f"{name}.timer"], check=True)
    if (UNIT_DIR / f"{name}.service").exists():
        subprocess.run(["systemctl", "stop", f"{name}.service"], check=True)


def uninstall_timer(agent):
    name = unit_name(agent)
    units = [UNIT_DIR / f"{name}.{suffix}" for suffix in ("timer", "service")]
    if any(unit.exists() for unit in units):
        disable_timer(agent)
        for unit in units:
            unit.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=True)


def report_path(agent):
    return Path("/var/log") / unit_name(agent) / "last.json"


def last_sweep(agent):
    try:
        fd = os.open(report_path(agent), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as report:
            if not stat.S_ISREG(os.fstat(report.fileno()).st_mode):
                return None
            return json.loads(report.read(4096))
    except (OSError, ValueError):
        return None


def local_directory(path):
    return not path.is_symlink() and path.is_dir() and path.stat().st_uid == os.getuid()


def remove(path):
    info = path.lstat()
    size = info.st_size
    if stat.S_ISDIR(info.st_mode):
        # The endpoint seals published result directories read-only.
        # Walk by descriptor without following symlinks before removing them.
        for _, directories, files, fd in os.fwalk(path, follow_symlinks=False):
            os.fchmod(fd, os.fstat(fd).st_mode | stat.S_IWUSR)
            size += sum(os.stat(name, dir_fd=fd, follow_symlinks=False).st_size
                        for name in directories + files)
        shutil.rmtree(path)
    else:
        path.unlink()
    return size


def sweep_task(root, task, cutoff, mounts, report):
    locks = root / "run/task-locks"
    slot = locks / f"sweep-{task[:2]}"
    slot.mkdir(mode=0o700, exist_ok=True)
    paths = (root / "tasks" / f"task-{task}", root / "worktrees" / task)
    with ExitStack() as stack:
        fd = os.open(slot, os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if local_directory(paths[0]):
                # Import and terminal cleanup already lock the task directory.
                task_fd = os.open(paths[0], os.O_DIRECTORY | os.O_NOFOLLOW)
                stack.callback(os.close, task_fd)
                fcntl.flock(task_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            report["busy"] += 1
            return
        attempts = {}
        for parent in paths:
            if local_directory(parent):
                for path in parent.iterdir():
                    match = ATTEMPT.fullmatch(path.name)
                    if match:
                        attempts.setdefault(match[1], []).append(path)
        for attempt, members in sorted(attempts.items()):
            directory = paths[0] / attempt
            # Preserve even a stale or malformed lock entry. The endpoint
            # owns lock recovery.
            if (os.path.lexists(locks / f"{task}.{attempt}.lock")
                    or os.path.lexists(directory / ".restore.lock")):
                report["busy"] += 1
                continue
            # An attempt waiting for a repeated finalisation keeps its work
            # without a lock; only a terminal meta.json makes it disposable.
            if (os.path.lexists(directory / "needs-finalize.json")
                    and not os.path.lexists(directory / "meta.json")):
                report["kept"] = report.get("kept", 0) + 1
                continue
            if any(member.lstat().st_mtime >= cutoff for member in members):
                continue
            if any(any(mount == member or member in mount.parents for mount in mounts) for member in members):
                raise OSError(f"attempt {attempt} contains a mount")
            for member in members:
                size = remove(member)
                print(f"removed {member.relative_to(root)} ({size} bytes)", flush=True)
                report["removed"] += 1
                report["bytes"] += size
        for parent in paths:
            if local_directory(parent) and not any(parent.iterdir()):
                parent.rmdir()


def mountpoints():
    table = Path("/proc/self/mountinfo")
    return [Path(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), line.split()[4]))
            for line in table.read_text().splitlines()]


def sweep(root, *, now=None, mounts=None):
    now = int(time.time()) if now is None else now
    report = {"timestamp": now, "removed": 0, "bytes": 0, "busy": 0, "errors": 0}
    if root.resolve() != root:
        raise OSError("unsafe executor state root")
    directories = (root, root / "run", root / "run/task-locks", root / "tasks", root / "worktrees")
    if any(os.path.lexists(path) and not local_directory(path) for path in directories):
        raise OSError("unsafe executor state directories")
    if not all(path.exists() for path in directories):
        return report  # An executor that has not started yet has nothing to sweep.
    candidates = {p.name.removeprefix("task-") for p in (root / "tasks").iterdir()}
    candidates.update(p.name for p in (root / "worktrees").iterdir())
    mounts = mountpoints() if mounts is None else mounts
    for task in sorted(candidates):
        if UUID.fullmatch(task):
            try:
                sweep_task(root, task, now - RETENTION_SECONDS, mounts, report)
            except OSError as error:
                print(f"could not sweep task-{task}: {error}", flush=True)
                report["errors"] += 1
    return report


def run_sweep(root, agent):
    try:
        report = sweep(root)
    except OSError as error:
        print(f"could not sweep attempts: {error}", flush=True)
        report = {"timestamp": int(time.time()), "errors": 1}
    path = report_path(agent)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(json.dumps(report).encode())
            stream.flush()
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)
    print(json.dumps(report), flush=True)
    return int(report["errors"] != 0)
