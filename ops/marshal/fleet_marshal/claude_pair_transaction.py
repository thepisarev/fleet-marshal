"""Installation receipt and exact inverse for the dedicated Linux Claude pair."""

from contextlib import ExitStack, contextmanager
import errno
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile

from .node_add_protocol import InstallError

ACCOUNT = "ai-link-claude"
HOME = Path("/var/lib/ai-link-claude")
COMMAND = Path("/usr/local/libexec/ai-link/ai-link-claude-linux-task")
RECEIPT = Path("/etc/ai-link/claude-pair-install.json")
TOKEN = Path("/etc/ai-link/claude-credentials")
DECLARATIONS = Path("/etc/ai-link/node-execution-capabilities")


def token_access(gid=None):
    """Restrict a retained secret before GID release, or grant its new executor access."""
    check_parent(TOKEN)
    try:
        fd = os.open(TOKEN, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0:
            raise InstallError(f"Unsafe Claude credential file {TOKEN}.")
        if gid is not None and info.st_mode & 0o037:
            raise InstallError(f"Unexpected permissions on Claude credential file {TOKEN}.")
        os.fchmod(fd, 0o600)
        os.fchown(fd, 0, 0 if gid is None else gid)
        if gid is not None:
            os.fchmod(fd, 0o640)
    finally:
        os.close(fd)


def clean_private_logins(helper):
    with helper.open("rb") as script:
        subprocess.run(["runuser", "-u", ACCOUNT, "--", sys.executable, "-IB", "-", "_cleanup-logins"],
                       stdin=script, cwd="/", check=True)


CACHE_FILE = object()


def empty_runtime_dirs(path, *, remove=False):
    """Only the endpoint's empty startup directories and its health cache may be removed."""
    from .linux_node_sweep import LEASE_SLOTS

    slots = {name: {} for name in LEASE_SLOTS}
    # The endpoint rewrites its version cache on every health probe; it holds no task data.
    run = {"task-locks": slots, "health-versions.json": CACHE_FILE}
    layout = {"share": {ACCOUNT: {"worktrees": {}, "run": run, "tasks": {}}}}

    def visit(parent, name, allowed):
        if allowed is CACHE_FILE:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise InstallError(f"Claude executor home contains acquired data at {path}.")
            if remove:
                os.unlink(name, dir_fd=parent)
            return
        try:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        except FileNotFoundError:
            return
        except OSError as error:
            if error.errno not in (errno.ENOTDIR, errno.ELOOP):
                raise
            raise InstallError(f"Claude executor home contains acquired data at {path}.") from error
        try:
            children = set(os.listdir(fd))
            if children - allowed.keys():
                raise InstallError(f"Claude executor home contains acquired data at {path}.")
            for child in sorted(children):
                visit(fd, child, allowed[child])
        finally:
            os.close(fd)
        if remove and parent is not None:
            os.rmdir(name, dir_fd=parent)

    visit(None, path, layout)


def revoke_shared_access(service_uid, login_uid):
    """Remove the grants installed by grant_attempt_access from retained state."""
    def revoke(fd, *, traverse=False):
        info = os.fstat(fd)
        if info.st_uid not in (service_uid, login_uid):
            return
        target = f"/proc/self/fd/{fd}"
        if not any(name.startswith("system.posix_acl_") for name in os.listxattr(target)):
            return
        # Inspect the actual entries: setfacl cannot delete a missing entry
        # on every filesystem. Keep unrelated ACLs and their effective mask.
        entries = subprocess.check_output(["/usr/bin/getfacl", "-cnp", target], pass_fds=(fd,), text=True)
        rules = [f"user:{login_uid}"]
        if not traverse:
            rules += [f"user:{service_uid}", f"default:user:{login_uid}", f"default:user:{service_uid}"]
        present = [rule for rule in rules if any(line.startswith(rule + ":") for line in entries.splitlines())]
        if present:
            if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
                raise InstallError("Hard-linked file with shared ACL in Claude attempt.")
            subprocess.run(["/usr/bin/setfacl", "-n", "-x", ",".join(present), target],
                           pass_fds=(fd,), check=True)

    def failed(error):
        raise error

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as parents:
        def directory(name, parent):
            fd = os.open(name, flags, dir_fd=parent)
            parents.callback(os.close, fd)
            return fd

        parent = directory(HOME, None)
        for name in (".local", "share", ACCOUNT, "worktrees"):
            try:
                parent = directory(name, parent)
            except FileNotFoundError:
                return
            revoke(parent, traverse=True)
        for task in os.listdir(parent):
            if not re.fullmatch(r"[0-9a-f-]{36}", task):
                continue
            task_fd = os.open(task, flags, dir_fd=parent)
            try:
                revoke(task_fd, traverse=True)
                for attempt in os.listdir(task_fd):
                    if not re.fullmatch(r"attempt-[0-9]+", attempt):
                        continue
                    for _, _, files, fd in os.fwalk(attempt, dir_fd=task_fd, onerror=failed):
                        revoke(fd)
                        for name in files:
                            item = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
                            try:
                                if stat.S_ISREG(os.fstat(item).st_mode):
                                    revoke(item)
                            finally:
                                os.close(item)
            finally:
                os.close(task_fd)


@contextmanager
def pair_lock():
    fd = os.open("/var/lib", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def tree_digest(root):
    """Executed as the executor. Include ignored files, symlinks and Git metadata."""
    digest = hashlib.sha256()
    device = os.stat(root, follow_symlinks=False).st_dev

    def visit(path):
        info = path.lstat()
        if info.st_dev != device:
            raise ValueError("nested filesystem in enrolled checkout")
        digest.update(os.fsencode(path.relative_to(root)) + b"\0")
        digest.update(str(info.st_mode).encode() + b"\0")
        if stat.S_ISLNK(info.st_mode):
            digest.update(os.fsencode(os.readlink(path)) + b"\0")
        elif stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir()):
                visit(child)
        elif stat.S_ISREG(info.st_mode):
            content = hashlib.sha256()
            with path.open("rb") as stream:
                while block := stream.read(1024 * 1024):
                    content.update(block)
            digest.update(content.digest())
        else:
            raise ValueError("special file in enrolled checkout")
    visit(root)
    return digest.hexdigest()


def checkout_digest(path):
    program = ("import hashlib, os, stat, sys\nfrom pathlib import Path\n"
               + inspect.getsource(tree_digest) + "\nprint(tree_digest(Path(sys.argv[1])))")
    return subprocess.check_output(["runuser", "-u", ACCOUNT, "--", sys.executable,
                                    "-IB", "-c", program, str(path)], cwd="/", text=True).strip()


def check_mounts():
    with Path("/proc/self/mountinfo").open() as mounts:
        for line in mounts:
            target = Path(line.split()[4])
            if target == HOME or HOME in target.parents:
                raise InstallError(f"Mounted filesystem in Claude executor home at {target}.")


def check_parent(path):
    for ancestor in reversed(path.parents):
        try:
            info = ancestor.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise InstallError(f"Unsafe installed parent {ancestor}.")


def digest(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
        raise InstallError(f"Unsafe installed file {path}.")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_idle(uid):
    manager = subprocess.check_output(
        ["systemctl", "show", f"user@{uid}.service", "-p", "MainPID", "--value"], text=True).strip()
    rows = subprocess.check_output(["ps", "-e", "-o", "ruid=,euid=,pid=,ppid=,comm="], text=True)
    for row in rows.splitlines():
        real, effective, pid, parent, name = row.split(None, 4)
        if str(uid) in (real, effective) and pid != manager and (parent, name) != (manager, "(sd-pam)"):
            raise InstallError("Claude executor active. Drain the pair before removing it.", 75)


class PairReceipt:
    def __init__(self, data):
        self.data = data

    @classmethod
    def load(cls):
        info = RECEIPT.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise InstallError("Unsafe Claude installation receipt.")
        return cls(json.loads(RECEIPT.read_bytes()))

    def save(self):
        with tempfile.NamedTemporaryFile(dir=RECEIPT.parent, delete=False) as stream:
            staged = Path(stream.name)
            try:
                stream.write(json.dumps(self.data).encode())
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(staged, RECEIPT)
            finally:
                staged.unlink(missing_ok=True)

    def directory(self, path):
        info = path.lstat()
        self.data["directories"][str(path)] = [info.st_dev, info.st_ino]
        self.save()

    def file(self, path, content):
        self.data["files"][str(path)] = hashlib.sha256(content).hexdigest()
        self.save()

    def stage(self, account):
        path = Path(tempfile.mkdtemp(prefix=".marshal-clone-", dir=HOME))
        info = path.lstat()
        self.data["stage"] = [str(path), info.st_dev, info.st_ino]
        self.save()
        os.chown(path, account.pw_uid, account.pw_gid)
        return path

    def staged_directory(self):
        if "stage" not in self.data:
            return None
        name, device, inode = self.data["stage"]
        path = Path(name)
        if not os.path.lexists(path):
            return None
        info = path.lstat()
        if (path.parent != HOME or not path.name.startswith(".marshal-clone-")
                or not stat.S_ISDIR(info.st_mode)
                or (info.st_dev, info.st_ino) != (device, inode)):
            raise InstallError("Claude installation staging directory identity differs.")
        return path

    def remove_stage(self):
        path = self.staged_directory()
        if path is not None:
            check_mounts()
            check_parent(path)
            device, inode = self.data["stage"][1:]
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

            def empty(fd):
                # Seal the parent before inspecting its children. Even a process
                # with an open directory fd cannot rename a child out from under
                # privileged recursion once the parent belongs to root.
                os.fchown(fd, 0, 0)
                os.fchmod(fd, 0o700)
                for name in os.listdir(fd):
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if info.st_dev != device:
                        raise InstallError("Nested filesystem in Claude staging directory.")
                    if stat.S_ISDIR(info.st_mode):
                        child = os.open(name, flags, dir_fd=fd)
                        try:
                            empty(child)
                        finally:
                            os.close(child)
                        os.rmdir(name, dir_fd=fd)
                    else:
                        os.unlink(name, dir_fd=fd)

            fd = os.open(path, flags)
            try:
                info = os.fstat(fd)
                if (info.st_dev, info.st_ino) != (device, inode):
                    raise InstallError("Claude installation staging directory identity differs.")
                empty(fd)
            finally:
                os.close(fd)
            path.rmdir()
        self.data.pop("stage", None)
        self.save()

    @property
    def declaration(self):
        return DECLARATIONS / (self.data["node"] + ".claude.json")

    def check(self, *, home=True):
        check_mounts()
        files = self.data["files"]
        dirs = self.data["directories"]
        for name, identity in sorted(dirs.items(), key=lambda item: len(Path(item[0]).parts)):
            path = Path(name)
            check_parent(path)
            if not os.path.lexists(path):
                continue
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or [info.st_dev, info.st_ino] != identity:
                raise InstallError(f"Installed directory identity differs at {path}.")
        for name, expected in files.items():
            path = Path(name)
            check_parent(path)
            if home and path == self.declaration:
                continue  # Uninstall compares this owner-editable file immediately before removal.
            if os.path.lexists(path):
                observed = digest(path)
                if (path == COMMAND and self.data["phase"] == "removing" and self.data.get("restore_gate")
                        and path.read_bytes() == self.data["restore_gate"].encode()):
                    continue
                if path == COMMAND and self.data.get("gate_transition") == observed:
                    continue
                if path != self.declaration and observed != expected:
                    raise InstallError(f"Installed Claude pair file changed at {path}.")
            elif self.data["phase"] == "installed":
                raise InstallError(f"Missing installed Claude pair file at {path}.")
        checkout = self.data.get("checkout")
        if home and checkout and os.path.lexists(checkout):
            if checkout_digest(Path(checkout)) != self.data["checkout_digest"]:
                raise InstallError("Claude executor checkout contains acquired data.")
        if home:
            allowed = set(dirs) | set(files) | {checkout, str(self.staged_directory())}
            for name in dirs:
                path = Path(name)
                if (path == HOME or HOME in path.parents) and path.exists():
                    if path == HOME / ".local":
                        empty_runtime_dirs(path)
                        continue
                    if any(str(child) not in allowed for child in path.iterdir()):
                        raise InstallError(f"Claude executor home contains acquired data at {path}.")

    def uninstall(self, *, purge_token=False, require_inactive=False):
        data = self.data
        try:
            account = pwd.getpwnam(ACCOUNT)
        except KeyError:
            account = None
        if account and "uid" not in data:
            if data.get("created_account") and account.pw_dir == str(HOME) and account.pw_shell == str(COMMAND):
                data["uid"] = account.pw_uid
            elif data.get("created_account"):
                raise InstallError("Interrupted Claude account creation has an unexpected identity.")
            else:
                account = None  # Failure before the existing account was verified or changed.
        if account:
            if (account.pw_uid == 0 or account.pw_uid != data.get("uid") or account.pw_dir != str(HOME)
                    or account.pw_shell not in (str(COMMAND), "/usr/sbin/nologin")):
                raise InstallError("Claude account identity changed.")
            if require_inactive:
                require_idle(account.pw_uid)
        from .linux_node_sweep import UNIT_DIR, disable_timer, unit_name

        timer = UNIT_DIR / (unit_name("claude") + ".timer")
        if str(timer) in data["files"]:
            disable_timer("claude")
        # Revoke before acquired-data checks: the operator may need to move a
        # retained attempt out of HOME to finish uninstall. Use the UID pinned
        # at enrollment even if the human account has already been renamed.
        if data.get("share_login"):
            self.check(home=False)
            config = RECEIPT.with_name("claude-share-login.json")
            if str(config) in data["files"] and config.exists():
                require_idle(data["uid"])
                revoke_shared_access(data["uid"], json.loads(config.read_bytes())["uid"])
        self.check()
        data["phase"] = "removing"
        self.save()
        if account:
            if data.get("created_account") or data.get("restore_gate"):
                subprocess.run(["usermod", "--shell", "/usr/sbin/nologin", ACCOUNT], check=True)
            if data.get("remove_linger"):
                subprocess.run(["loginctl", "disable-linger", ACCOUNT], check=True)
            if data.get("stop_manager"):
                subprocess.run(["systemctl", "stop", f"user@{account.pw_uid}.service"], check=True)
            require_idle(account.pw_uid)
            helper = COMMAND.with_name("ai-link-claude-boundary")
            if str(helper) in data["files"] and helper.exists():
                clean_private_logins(helper)
        self.check()
        if str(HOME / ".local") in data["directories"]:
            empty_runtime_dirs(HOME / ".local", remove=True)
        checkout = data.get("checkout")
        if checkout and os.path.lexists(checkout):
            stage = self.staged_directory() or self.stage(account)
            os.rename(checkout, stage / "retired-checkout")
        self.remove_stage()
        for name in data["files"]:
            path = Path(name)
            if path == self.declaration and os.path.lexists(path):
                try:
                    unchanged = digest(path) == data["files"][name]
                except InstallError:
                    unchanged = False
                if not unchanged:
                    print(f"Keeping owner-modified Claude node declaration at {path}.", file=sys.stderr)
                    continue
            if path == COMMAND and data.get("restore_gate"):
                from .closed_node_agent import install_exact
                if path.exists() and path.read_bytes() != data["restore_gate"].encode():
                    path.unlink()
                install_exact(path, data["restore_gate"].encode(), 0o755)
            else:
                path.unlink(missing_ok=True)
        if str(timer) in data["files"]:
            subprocess.run(["systemctl", "daemon-reload"], check=True)
        for name in sorted(data["directories"], key=lambda name: len(Path(name).parts), reverse=True):
            path = Path(name)
            if path.exists():
                try:
                    path.rmdir()
                except OSError as error:
                    # Shared installation parents may now contain a second endpoint.
                    if error.errno not in (errno.ENOTEMPTY, errno.EEXIST) or path == HOME or HOME in path.parents:
                        raise
        if purge_token:
            TOKEN.unlink(missing_ok=True)
        elif account or "uid" in data:
            token_access()
        if account and data.get("created_account"):
            subprocess.run(["userdel", ACCOUNT], check=True)
        elif account and data.get("restore_gate"):
            subprocess.run(["usermod", "--shell", str(COMMAND), ACCOUNT], check=True)
        RECEIPT.unlink()


def enrollment_binding(transfer):
    return hashlib.sha256(transfer.signers + transfer.transport).hexdigest()


def uninstall(purge_token=False, *, enrollment=None):
    if os.geteuid() != 0:
        raise InstallError("Removing a Claude node pair requires root.")
    from .closed_node_agent import trusted_directory
    with pair_lock():
        trusted_directory(RECEIPT.parent)
        try:
            receipt = PairReceipt.load()
        except FileNotFoundError:
            if enrollment is not None:
                return "absent"
            raise
        if enrollment is not None and (
                receipt.data["node"] != enrollment.node_name or
                receipt.data["binding"] != enrollment_binding(enrollment)):
            return "different-enrollment"
        receipt.uninstall(purge_token=purge_token, require_inactive=enrollment is not None)
        return "removed"
