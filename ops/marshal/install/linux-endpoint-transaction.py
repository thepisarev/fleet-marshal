#!/usr/bin/env python3
"""Atomic byte transaction for the dedicated Linux node Codex endpoint."""
from __future__ import annotations

import argparse, base64, fcntl, hashlib, io, json, os, re, stat, subprocess, sys, tarfile, time, uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

sys.dont_write_bytecode = True
from install_profile import package_files, package_use_reason, retirement_tree_reason, source_package, stamp_worker_package
from linux_install_profile import (
    CAPABILITY, CAPACITY, CATALOG, COMMAND_PROFILE, DEFAULT_PROFILE, DIRECTORY_FLAGS, ENDPOINT,
    LIBEXEC, LOGIN_SHELL, MAX_AUTHORIZED_KEYS, PACKAGE_ROOTS, PROFILE_READER_MARKER, RESTORE, SLICE,
    SLICE_PATH, VERIFIER_PROFILE, Refusal, canonical_path, command_profile, directory_fd, extension_for, file_version,
    find_block, forced_options, identity, key_markers, mount_identity, read_authorized,
    require_test_root, settings, verify_package_inventory, sync_directory, trusted_directory,
)

MAX_BUNDLE, MAX_INPUT = 16 * 1024 * 1024, 1024 * 1024
HERE = Path(__file__).resolve().parent
UNCHECKED = object()


def sha(data: bytes) -> str: return hashlib.sha256(data).hexdigest()


def package_tree_hash(hashes: dict[str, str]) -> str:
    value = hashlib.sha256()
    for name, digest in sorted(hashes.items()):
        if name.startswith(PACKAGE_ROOTS):
            value.update(name.encode() + b"\0" + digest.encode() + b"\n")
    return value.hexdigest()


def logical(root: Path, name: str) -> Path:
    path = Path(name)
    if not path.is_absolute() or ".." in path.parts: raise Refusal(f"unsafe target: {name}")
    return root.joinpath(*path.parts[1:])


def full_write(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        count = os.write(fd, view)
        if count <= 0: raise OSError("short write")
        view = view[count:]


def read_bound(path: Path, uid: int, expected: str, maximum: int) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{64}", expected): raise Refusal(f"missing SHA-256 for {path}")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != uid or
                before.st_mode & 0o022 or before.st_size <= 0 or before.st_size > maximum):
            raise Refusal(f"unsafe staged input ownership/mode/link/size: {path}")
        chunks, left = [], maximum + 1
        while left:
            chunk = os.read(fd, min(65536, left))
            if not chunk: break
            chunks.append(chunk); left -= len(chunk)
        after = os.fstat(fd)
        ident = lambda x: (x.st_dev, x.st_ino, x.st_uid, x.st_gid, x.st_mode, x.st_nlink, x.st_size, x.st_mtime_ns)
        data = b"".join(chunks)
        if ident(before) != ident(after) or len(data) != before.st_size or sha(data) != expected:
            raise Refusal(f"staged input changed or digest differs: {path}")
        return data
    finally: os.close(fd)


def validate_key(data: bytes) -> tuple[str, str, str]:
    try: fields = data.decode("ascii").strip().split()
    except UnicodeDecodeError as error: raise Refusal("transport key is not ASCII") from error
    if len(fields) not in (2, 3) or fields[0] != "ssh-ed25519": raise Refusal("transport key is not one Ed25519 key")
    try: blob = base64.b64decode(fields[1], validate=True)
    except ValueError as error: raise Refusal("transport key blob is malformed") from error
    if len(blob) != 51 or blob[4:15] != b"ssh-ed25519": raise Refusal("transport key is not Ed25519")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return fields[0], fields[1], fingerprint


def validate_signers(data: bytes, principal: str) -> None:
    try: lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as error: raise Refusal("allowed_signers is not ASCII") from error
    if len(lines) != 1: raise Refusal("allowed_signers must have one identity")
    fields = lines[0].split()
    if len(fields) != 3 or fields[:2] != [principal, "ssh-ed25519"]:
        raise Refusal("signer is not endpoint-specific")
    validate_key((fields[1] + " " + fields[2]).encode())


def parse_bundle(data: bytes, config: dict, extension) -> tuple[list[dict], dict[str, bytes], str]:
    try: archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except tarfile.TarError as error: raise Refusal(f"invalid bundle: {error}") from error
    values: dict[str, bytes] = {}
    for member in archive.getmembers():
        if (not member.isfile() or member.name.startswith("/") or ".." in Path(member.name).parts or
                member.issym() or member.islnk() or member.size <= 0 or member.size > MAX_INPUT or member.name in values):
            raise Refusal(f"unsafe bundle member: {member.name}")
        stream = archive.extractfile(member)
        if stream is None: raise Refusal(f"unreadable bundle member: {member.name}")
        values[member.name] = stream.read()
    try:
        manifest_data = values.pop("manifest.json"); manifest = json.loads(manifest_data)
    except (KeyError, ValueError) as error: raise Refusal(f"bundle manifest unavailable: {error}") from error
    if manifest.get("schema_version") != 1 or manifest.get("endpoint") != config["endpoint_id"]: raise Refusal("wrong bundle schema/endpoint")
    rows = manifest.get("members")
    if not isinstance(rows, list) or not rows: raise Refusal("empty bundle manifest")
    fixed_targets = {
        ENDPOINT: ("endpoint", 0o755),
        LOGIN_SHELL: ("shell", 0o755),
        SLICE_PATH: ("file", 0o644),
        f"{LIBEXEC}/install_profile.py": ("file", 0o644),
        f"{LIBEXEC}/linux_install_profile.py": ("file", 0o644),
        **{name: ("file", 0o755) for name in (
            CAPABILITY, CATALOG, RESTORE, CAPACITY, config["verify_command"]
        )},
    }
    sources, targets = set(), set()
    for row in rows:
        if not isinstance(row, dict): raise Refusal("bundle row is not an object")
        source, target, mode, digest, kind = (row.get(k) for k in ("source", "target", "mode", "sha256", "kind"))
        if (not isinstance(source, str) or source not in values or source in sources or not isinstance(target, str) or
                target in targets or mode not in (0o644, 0o755) or not isinstance(digest, str) or
                sha(values[source]) != digest or kind not in {"endpoint", "file", "shell", "package"}):
            raise Refusal(f"invalid/hash-mismatched bundle row: {target}")
        if not canonical_path(target):
            raise Refusal(f"unsafe bundle target: {target}")
        if extension is None:
            if target.startswith(PACKAGE_ROOTS):
                expected = ("package", 0o644) if target.endswith(".py") else None
            else:
                expected = fixed_targets.get(target)
            if expected != (kind, mode):
                raise Refusal(f"unexpected bundle target or mode: {target}")
        sources.add(source)
        targets.add(target)
    if sources != set(values) or not fixed_targets.keys() <= targets:
        raise Refusal("bundle has extra bytes or misses mandatory targets")
    if extension is not None:
        extension.check_bundle(rows, values, config)
    roots = [prefix for prefix in PACKAGE_ROOTS if any(target.startswith(prefix) for target in targets)]
    if len(roots) != 1:
        raise Refusal("bundle must supply exactly one ai_link or fleet_marshal package")
    prefix = roots[0]
    package_targets = {target[len(prefix):] for target in targets if target.startswith(prefix)}
    expected = set(package_files(source_package(HERE.parent)))
    if package_targets != expected:
        raise Refusal("bundle differs from the candidate Python package inventory")
    for row in rows:
        if row["kind"] == "package":
            if not row["target"].startswith(prefix) or row["source"] != "package/" + row["target"][len(prefix):]:
                raise Refusal("invalid package member binding")
            try:
                compile(values[row["source"]], row["target"], "exec")
            except SyntaxError as error:
                raise Refusal(f"invalid Python package member: {row['target']}") from error
        elif row["kind"] == "endpoint":
            endpoint = values[row["source"]]
            if stamp_worker_package(endpoint, Path(prefix).name) != endpoint:
                raise Refusal("endpoint package differs from bundle")
    return rows, values, sha(manifest_data)


def stat_at(path, *, dir_fd=None) -> os.stat_result | None:
    try:
        return os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def remove_state_directory(parent: int, name: str, fd: int, mount: tuple[str, int]):
    if mount_identity(fd) != mount:
        raise Refusal(f"state purge refuses mount transition at {name}")
    opened = identity(os.fstat(fd))
    for child in os.listdir(fd):
        info = stat_at(child, dir_fd=fd)
        if info is None:
            continue
        if stat.S_ISDIR(info.st_mode):
            child_fd = os.open(child, DIRECTORY_FLAGS, dir_fd=fd)
            try:
                if identity(os.fstat(child_fd)) != identity(info):
                    raise Refusal(f"state purge directory identity differs: {child}")
                remove_state_directory(fd, child, child_fd, mount)
            finally:
                os.close(child_fd)
        else:
            os.unlink(child, dir_fd=fd)
    info = stat_at(name, dir_fd=parent)
    if info is None or identity(info) != opened:
        raise Refusal(f"state purge directory identity differs: {name}")
    os.rmdir(name, dir_fd=parent)
    sync_directory(parent)


def dispose_retired_package(parent, name, expected):
    fd = os.open(name, DIRECTORY_FLAGS, dir_fd=parent)
    try:
        if identity(os.fstat(fd)) != expected:
            raise Refusal(f"retired package identity changed: {name}")
        remove_state_directory(parent, name, fd, mount_identity(parent))
    finally:
        os.close(fd)


def purge_state(args, doc: dict, *, check_only=False):
    path = logical(args.root, args.config["state_dir"])
    recorded = doc.get("state_directory_identity", {})
    expected = recorded.get("device"), recorded.get("inode")
    if any(type(value) is not int for value in expected):
        raise Refusal("state purge refused: installation marker lacks state directory identity")
    with ExitStack() as stack:
        try:
            parent = stack.enter_context(directory_fd(
                args.root, path.parent, "unsafe state purge parent", allow_missing=True,
                mount_boundary=logical(args.root, args.config["home"])))
        except FileNotFoundError:
            return
        info = stat_at(path.name, dir_fd=parent)
        if info is None:
            return
        if stat.S_ISLNK(info.st_mode):
            raise Refusal("symlink state purge")
        fd = os.open(path.name, DIRECTORY_FLAGS, dir_fd=parent)
        stack.callback(os.close, fd)
        if identity(info) != expected or identity(os.fstat(fd)) != expected:
            raise Refusal(f"state purge directory identity differs: {path}")
        mount = mount_identity(parent)
        if mount_identity(fd) != mount:
            raise Refusal(f"state purge refuses mount transition at {path}")
        if not check_only:
            remove_state_directory(parent, path.name, fd, mount)


def metadata(path: Path, *, directory: bool = False, dir_fd=None) -> dict:
    info = stat_at(path if dir_fd is None else path.name, dir_fd=dir_fd)
    if info is None: return {"exists": False}
    if stat.S_ISLNK(info.st_mode): raise Refusal(f"symlink metadata target: {path}")
    before = {"exists": True, "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
              "size": info.st_size, "mtime_ns": info.st_mtime_ns, "inode": info.st_ino}
    if directory:
        if not stat.S_ISDIR(info.st_mode): raise Refusal(f"not a managed directory: {path}")
        before["device"] = info.st_dev
    return before


@contextmanager
def verified_restore_directory(root: Path, path: Path, before: dict):
    refusal = f"directory metadata restore refused for {path}"
    device, inode = before.get("device"), before.get("inode")
    # Older markers record only the inode. The no-follow walk still applies.
    if type(inode) is not int or (device is not None and type(device) is not int):
        raise Refusal(f"{refusal}: missing directory identity")
    with directory_fd(root, path, refusal) as fd:
        info = os.fstat(fd)
        if info.st_ino != inode or (device is not None and info.st_dev != device):
            raise Refusal(f"{refusal}: directory identity differs")
        yield fd


def restore_directory_metadata(fd: int, before: dict) -> None:
    mode = int(before["mode"])
    if os.geteuid() == 0:
        os.fchown(fd, int(before["uid"]), int(before["gid"]))
    os.fchmod(fd, mode)
    sync_directory(fd)


@contextmanager
def private_stage(parent: int, target: Path):
    name = f".ai-link-stage.{uuid.uuid4().hex}"
    os.mkdir(name, 0o700, dir_fd=parent)
    fd = os.open(name, DIRECTORY_FLAGS, dir_fd=parent)
    try:
        info = os.fstat(fd)
        # A writable parent can replace the name between mkdir and open.
        mode = stat.S_IMODE(info.st_mode) & ~stat.S_ISGID  # May inherit setgid from the parent.
        if info.st_uid != os.geteuid() or mode != 0o700:
            raise Refusal(f"unsafe staging directory: {target.parent / name}")
        try:
            yield fd
        finally:
            current = stat_at(name, dir_fd=parent)
            if current is not None and identity(current) == identity(info):
                os.rmdir(name, dir_fd=parent)
                sync_directory(parent)
    finally:
        os.close(fd)


class FileChange:
    def __init__(self, target: Path, parent: int, backup_dir: int):
        self.target, self.parent, self.backup_dir = target, parent, backup_dir
        self.backup: str | None = None
        self.published: tuple[int, int] | None = None


class Transaction:
    def __init__(self, root: Path, uid: int, gid: int, fail_after: int = 0, home: str | None = None):
        self.root, self.uid, self.gid, self.fail_after = root, uid, gid, fail_after
        self.home = logical(root, home) if home is not None else None
        self.handles = ExitStack()
        self.directory_handles = ExitStack()
        self.restore_fds: dict[Path, int] = {}
        self.backups: list[FileChange] = []
        self.directories: list[tuple[Path, dict]] = []
        self.directory_ids: dict[Path, tuple[int, int]] = {}
        self.file_parents: dict[Path, tuple[int, int]] = {}
        self.seen: set[Path] = set()
        self.retired_package = None
        self.count = 0

    def checkpoint(self):
        self.count += 1
        if self.fail_after == self.count: raise Refusal(f"injected failure at checkpoint {self.count}")

    def in_home(self, path: Path) -> bool:
        return self.home is not None and path.is_relative_to(self.home)

    def make_directory(self, parent: int, path: Path) -> int:
        fd = None
        try:
            with private_stage(parent, path) as stage:
                os.mkdir("directory", 0o700, dir_fd=stage)
                try:
                    fd = os.open("directory", DIRECTORY_FLAGS, dir_fd=stage)
                    if stat_at(path.name, dir_fd=parent) is not None:
                        raise Refusal(f"install directory identity differs: {path}")
                    created = identity(os.fstat(fd))
                    os.rename("directory", path.name, src_dir_fd=stage, dst_dir_fd=parent)
                    self.directories.append((path, {"exists": False}))
                    self.directory_ids[path] = created
                except BaseException:
                    try:
                        os.rmdir("directory", dir_fd=stage)
                    except FileNotFoundError:
                        pass
                    raise
            return fd
        except BaseException:
            if fd is not None:
                os.close(fd)
            raise

    def directory(self, name: str, mode: int, owner: bool = False):
        target = logical(self.root, name)
        if not owner and not self.in_home(target):
            # System directories: hold each trusted parent while descending.
            def created(path):
                self.directories.append((path, {"exists": False}))
            with trusted_directory(self.root, name, os.geteuid(), created):
                pass
            return

        current = self.root
        parent = os.open(self.root, DIRECTORY_FLAGS)
        try:
            for part in target.relative_to(self.root).parts:
                current /= part
                before = metadata(current, directory=True, dir_fd=parent)
                expected = self.directory_ids.get(current)
                if before["exists"]:
                    sampled = before["device"], before["inode"]
                    if expected is not None and sampled != expected:
                        raise Refusal(f"install directory identity differs: {current}")
                    fd = os.open(part, DIRECTORY_FLAGS, dir_fd=parent)
                else:
                    if expected is not None:
                        raise Refusal(f"install directory identity differs: {current}")
                    fd = self.make_directory(parent, current)
                    sampled = self.directory_ids[current]
                try:
                    if identity(os.fstat(fd)) != sampled:
                        raise Refusal(f"install directory identity differs: {current}")
                    self.directory_ids[current] = sampled
                    if current in self.seen:
                        continue
                    final = current == target
                    if final or not before["exists"]:
                        if before["exists"]:
                            restore_fd = os.dup(fd)
                            self.directory_handles.callback(os.close, restore_fd)
                            self.restore_fds[current] = restore_fd
                            self.directories.append((current, before))
                        if os.geteuid() == 0:
                            os.fchown(fd, self.uid if owner and final else 0,
                                      self.gid if owner and final else 0)
                        os.fchmod(fd, mode if final else 0o755)
                    sync_directory(fd)
                    self.checkpoint()
                    self.seen.add(current)
                finally:
                    os.close(parent)
                    parent = fd
        finally:
            os.close(parent)

    @contextmanager
    def open_parent(self, target: Path):
        if self.in_home(target):
            with directory_fd(self.root, target.parent, f"unsafe install parent for {target}",
                              allow_missing=True) as fd:
                current = identity(os.fstat(fd))
                if current != self.directory_ids.setdefault(target.parent, current):
                    raise Refusal(f"install directory identity differs: {target.parent}")
                yield fd
        else:
            name = "/" + target.parent.relative_to(self.root).as_posix()
            with trusted_directory(self.root, name, os.geteuid()) as fd:
                yield fd

    def file_parent(self, target: Path) -> tuple[int, int]:
        if target.parent not in self.file_parents:
            parent = self.handles.enter_context(self.open_parent(target))
            backup_dir = parent
            if self.in_home(target):
                backup_dir = self.handles.enter_context(private_stage(parent, target))
            self.file_parents[target.parent] = parent, backup_dir
        return self.file_parents[target.parent]

    def file_preimage(self, target: Path, parent: int, expected, *, removing=False):
        before = stat_at(target.name, dir_fd=parent)
        name = "/" + target.relative_to(self.root).as_posix()
        if before is not None and (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1):
            if removing:
                raise Refusal(f"installed target absent/unsafe: {name}")
            raise Refusal(f"install target is not one regular file: {name}")
        if removing and before is None:
            raise Refusal(f"installed target absent/unsafe: {name}")
        if expected is not UNCHECKED and file_version(before) != expected:
            raise Refusal(f"install target changed: {target}")
        return before

    def save_preimage(self, change: FileChange, before: os.stat_result):
        target, parent, backup_dir = change.target, change.parent, change.backup_dir
        backup = f".{target.name}.rollback.{os.getpid()}"
        if stat_at(backup, dir_fd=backup_dir) is not None:
            raise Refusal(f"stale rollback object: {target.with_name(backup)}")
        os.replace(target.name, backup, src_dir_fd=parent, dst_dir_fd=backup_dir)
        change.backup = backup
        saved = stat_at(backup, dir_fd=backup_dir)
        # Renaming changes ctime, so compare the other fields of the preimage.
        if saved is None or file_version(saved)[:-1] != file_version(before)[:-1]:
            raise Refusal(f"install target changed: {target}")

    def replace(self, name: str, data: bytes, mode: int, owner: bool = False, *, expected=UNCHECKED):
        target = logical(self.root, name)
        if not self.in_home(target):
            self.directory("/" + target.parent.relative_to(self.root).as_posix(), 0o755)
        parent, stage_dir = self.file_parent(target)
        before = self.file_preimage(target, parent, expected)
        stage = f".{target.name}.stage.{uuid.uuid4().hex}"
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=stage_dir)
        try:
            full_write(fd, data)
            if os.geteuid() == 0:
                os.fchown(fd, self.uid if owner else 0, self.gid if owner else 0)
            os.fchmod(fd, mode)
            os.fsync(fd)
            if self.in_home(target):
                # Refuse a parent replaced while the private file was being written.
                with self.open_parent(target):
                    pass
            if file_version(self.file_preimage(target, parent, expected)) != file_version(before):
                raise Refusal(f"install target changed: {target}")
            change = FileChange(target, parent, stage_dir)
            self.backups.append(change)
            if before is not None:
                self.save_preimage(change, before)
            published = identity(os.fstat(fd))
            # Publish without clobbering an entry created after the preimage check.
            os.link(stage, target.name, src_dir_fd=stage_dir, dst_dir_fd=parent,
                    follow_symlinks=False)
            change.published = published
        finally:
            os.close(fd)
            os.unlink(stage, dir_fd=stage_dir)
        if stage_dir != parent:
            sync_directory(stage_dir)
        sync_directory(parent)
        self.checkpoint()

    def remove(self, name: str, *, expected=UNCHECKED):
        target = logical(self.root, name)
        parent, backup_dir = self.file_parent(target)
        before = self.file_preimage(target, parent, expected, removing=True)
        change = FileChange(target, parent, backup_dir)
        self.backups.append(change)
        self.save_preimage(change, before)
        if backup_dir != parent:
            sync_directory(backup_dir)
        sync_directory(parent)
        self.checkpoint()

    def retire_package(self, package: Path, backup: Path, activation_us: int):
        parent, _ = self.file_parent(package)
        with directory_fd(self.root, package, "cannot retire package",
                          mount_boundary=package.parent) as fd:
            package_id = identity(os.fstat(fd))
        if stat_at(backup.name, dir_fd=parent) is not None:
            raise Refusal(f"stale package backup: {backup}")
        os.rename(package.name, backup.name, src_dir_fd=parent, dst_dir_fd=parent)
        self.retired_package = (parent, package.name, backup.name, package_id)
        sync_directory(parent)
        self.checkpoint()
        # A file could have been opened just before rename. Open descriptors,
        # cwd and mappings now point inside the backup.
        reason = package_use_reason(backup, activation_us)
        if reason:
            self.restore_package()
        return reason

    def restore_package(self):
        parent, name, backup, _ = self.retired_package
        os.rename(backup, name, src_dir_fd=parent, dst_dir_fd=parent)
        sync_directory(parent)
        self.retired_package = None

    def rollback(self):
        with self.directory_handles, ExitStack() as undo:
            for path, before in self.directories:
                if before["exists"]:
                    undo.callback(restore_directory_metadata, self.restore_fds[path], before)
                else:
                    undo.callback(remove_created_directory, self.root, path, self.directory_ids.get(path))
            with self.handles:
                if self.retired_package:
                    self.restore_package()
                for change in reversed(self.backups):
                    current = stat_at(change.target.name, dir_fd=change.parent)
                    if current is not None and identity(current) == change.published:
                        os.unlink(change.target.name, dir_fd=change.parent)
                    if change.backup is not None:
                        os.replace(change.backup, change.target.name,
                                   src_dir_fd=change.backup_dir, dst_dir_fd=change.parent)
                    if change.backup_dir != change.parent:
                        sync_directory(change.backup_dir)
                    sync_directory(change.parent)

    def commit(self):
        with self.directory_handles, self.handles:
            for change in self.backups:
                if change.backup is not None:
                    os.unlink(change.backup, dir_fd=change.backup_dir)
                    sync_directory(change.backup_dir)
            if self.retired_package:
                parent, _, backup, package_id = self.retired_package
                dispose_retired_package(parent, backup, package_id)


def remove_created_directory(root: Path, path: Path, expected: tuple | None = None):
    try:
        with directory_fd(root, path.parent, f"unsafe directory removal for {path}") as parent:
            info = stat_at(path.name, dir_fd=parent)
            if (info is not None and stat.S_ISDIR(info.st_mode)
                    and (expected is None or identity(info) == expected)):
                os.rmdir(path.name, dir_fd=parent)
                sync_directory(parent)
    except (OSError, Refusal):
        pass


def block(config: dict, key_type: str, blob: str) -> bytes:
    begin, end = key_markers(config)
    tag = config["authorized_key_tag"]
    return f"{begin}\n{forced_options()} {key_type} {blob} {tag}\n{end}\n".encode()


def system_metadata(path: Path, uid: int, config: dict) -> dict:
    # Stage metadata is sampled then bound to the same owner and digest.
    data = read_bound(path, uid, sha(path.read_bytes()), 65536)
    try: value = json.loads(data)
    except ValueError as error: raise Refusal(f"invalid system metadata: {error}") from error
    account = value.get("account")
    if (not isinstance(account, dict) or account.get("name") != config["executor_user"]
            or account.get("home") != config["home"]
            or account.get("installed_shell") != LOGIN_SHELL or not isinstance(account.get("groups"), list)):
        raise Refusal("system metadata has wrong account boundary")
    if any(not isinstance(account.get(k), int) or account[k] <= 0 for k in ("uid", "gid")):
        raise Refusal("executor uid/gid invalid")
    return value


def marker(root: Path, config: dict, owner: int) -> dict:
    path = logical(root, config["install_marker"])
    metadata = path.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
            or metadata.st_uid != owner or stat.S_IMODE(metadata.st_mode) != 0o600):
        raise Refusal("unsafe Linux node installation marker")
    value = json.loads(read_bound(path, owner, sha(path.read_bytes()), MAX_INPUT))
    if value.get("schema_version") != 2 or value.get("endpoint") != config["endpoint_id"]:
        raise Refusal("wrong Linux node installation marker")
    if type(value.get("uninstall_purge_state", False)) is not bool:
        raise Refusal("invalid Linux node uninstall purge intent")
    account = value["system"]["account"]
    if (account.get("name"), account.get("home"), account.get("installed_shell")) != (
        config["executor_user"], config["home"], LOGIN_SHELL
    ):
        raise Refusal("installation marker account boundary differs from profile")
    if ("installation" in value
            and value["installation"] != installation_identity(config)):
        raise Refusal("installation profile differs from the previously installed boundary")
    return value


def marker_bytes(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def installation_identity(config: dict) -> dict:
    return {**json.loads(command_profile(config)),
            **{key: config[key] for key in ("authorized_key_tag", "install_marker", "verify_command")}}


def check_installed_sources(root: Path, doc: dict, owner: int, *, candidate_root=None) -> dict:
    hashes, modes = doc["source_hashes"], doc["source_modes"]
    if not isinstance(hashes, dict) or set(hashes) != set(modes):
        raise Refusal("marker source manifest incomplete")
    for prefix in PACKAGE_ROOTS:
        active = (Path(prefix).name == doc.get("active_package", "ai_link")
                  and candidate_root in (None, prefix))
        verify_package_inventory(root, prefix, hashes, owner, active=active)
    for name, expected in hashes.items():
        try:
            path = logical(root, name)
            read_bound(path, owner, expected, MAX_INPUT)
            if stat.S_IMODE(path.lstat().st_mode) != modes[name]:
                raise Refusal("source mode differs")
        except (OSError, Refusal) as error:
            raise Refusal(f"installed source differs: {name}") from error
    return hashes


def staged_inputs(args, owner):
    config = args.config
    if args.test_source_owner_uid is not None:
        if not args.test_mode:
            raise Refusal("owner override is test-only")
        owner = args.test_source_owner_uid
    bundle_data = read_bound(args.bundle, owner, args.bundle_sha256, MAX_BUNDLE)
    rows, payloads, manifest_sha = parse_bundle(bundle_data, config, args.extension)
    endpoint = next(payloads[row["source"]] for row in rows if row["target"] == ENDPOINT)
    if (args.extension is None
            and endpoint.splitlines().count(PROFILE_READER_MARKER) != 1):
        raise Refusal("Linux endpoint runtime with executor command profile schema 1 is unavailable")
    signer = read_bound(args.allowed_signers, owner, args.allowed_signers_sha256, 16384)
    validate_signers(signer, config["signer_principal"])
    key = read_bound(args.transport_public_key, owner, args.transport_public_key_sha256, 16384)
    return rows, payloads, manifest_sha, signer, validate_key(key), owner


LEGACY_PREFIX = "/usr/local/lib/ai-link/ai_link/"


def recover_retirement(root, previous, owner):
    legacy = logical(root, LEGACY_PREFIX)
    prior_sha = sha(marker_bytes(previous))
    backup = legacy.with_name(".ai_link.rollback." + prior_sha)
    retained = any(name.startswith(LEGACY_PREFIX) for name in previous["source_hashes"])
    disposal = previous.get("retired_package_backup")
    if not retained and disposal is None:
        return legacy, backup
    with trusted_directory(root, str(Path(LEGACY_PREFIX).parent), owner) as parent:
        if disposal is not None:
            # The new marker was published: finish disposal even if a previous
            # cleanup already removed some files. Never restore a partial backup.
            if (retained or not isinstance(disposal, dict)
                    or not re.fullmatch(r"[0-9a-f]{64}", str(disposal.get("previous_marker_sha256")))
                    or any(type(disposal.get(field)) is not int for field in ("device", "inode"))):
                raise Refusal("invalid retired package identity in the Linux installation marker")
            name = ".ai_link.rollback." + disposal["previous_marker_sha256"]
            if stat_at(name, dir_fd=parent) is not None:
                dispose_retired_package(parent, name, (disposal["device"], disposal["inode"]))
        elif stat_at(backup.name, dir_fd=parent) is not None and stat_at(legacy.name, dir_fd=parent) is None:
            # The old marker still attests this generation. Return the preimage
            # to its original path for the ordinary full receipt verification.
            os.rename(backup.name, legacy.name, src_dir_fd=parent, dst_dir_fd=parent)
            sync_directory(parent)
    return legacy, backup


def finished_attempt(fd: int) -> bool:
    result = stat_at("meta.json", dir_fd=fd)
    if result is not None:
        return stat.S_ISREG(result.st_mode)
    if stat_at("acceptance.json", dir_fd=fd) is not None:
        return False
    try:
        failed = os.open("start.failed", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return False
    with os.fdopen(failed, "rb") as stream:
        info = os.fstat(failed)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 16384:
            return False
        try:
            failure = json.loads(stream.read(16385))
        except (ValueError, RecursionError):
            return False
        return (isinstance(failure, dict) and failure.get("state") == "start-failed"
                and failure.get("retryable") is False)


def pending_attempt_reason(root: Path, state: str):
    tasks = logical(root, state) / "tasks"
    try:
        with ExitStack() as stack:
            try:
                tasks_fd = stack.enter_context(directory_fd(
                    root, tasks, "cannot inspect Linux attempts", allow_missing=True))
            except FileNotFoundError:
                return None  # A node that has never accepted work has no tasks directory yet.
            for task in os.listdir(tasks_fd):
                if not task.startswith("task-"):
                    continue
                with directory_fd(root, tasks / task, "cannot inspect Linux task") as task_fd:
                    for name in os.listdir(task_fd):
                        if not name.startswith("attempt-"):
                            continue
                        with directory_fd(root, tasks / task / name, "cannot inspect Linux attempt") as fd:
                            if not finished_attempt(fd):
                                return f"unfinished attempt {task}/{name}"
    except (OSError, Refusal) as error:
        return str(error)
    return None


def install(args):
    config = args.config
    rows, payloads, manifest_sha, signer, key, owner = staged_inputs(args, args.owner)
    profiles = (COMMAND_PROFILE, VERIFIER_PROFILE) if args.extension is None else (COMMAND_PROFILE,)
    key_type, blob, fingerprint = key
    system = system_metadata(args.system_metadata, owner, config)
    account = system["account"]
    tx = Transaction(args.root, int(account["uid"]), int(account["gid"]), args.test_fail_after, config["home"])
    home, state, projects = (config[key] for key in ("home", "state_dir", "projects_dir"))
    dirs = {home: 0o700, f"{home}/.ssh": 0o700}
    for path in (Path(state), Path(projects)):
        while str(path) != home:
            dirs[str(path)] = 0o700
            path = path.parent
    authorized = logical(args.root, config["authorized_keys"])
    marker_path = logical(args.root, config["install_marker"])
    upgrading = marker_path.exists() or marker_path.is_symlink()
    auth_uid = args.owner if args.test_mode else account["uid"]
    try:
        with tx.open_parent(authorized) as parent:
            before_keys, auth_version = read_authorized(
                parent, authorized.name, expected_uid=auth_uid if upgrading else None)
    except FileNotFoundError:
        if upgrading:
            raise
        auth_exists, before_keys, auth_version = False, b"", None
    else:
        auth_exists = True
    managed = block(config, key_type, blob)
    signer = signer if signer.endswith(b"\n") else signer + b"\n"
    previous = None
    active_root = next(prefix for prefix in PACKAGE_ROOTS
                       if any(row["target"].startswith(prefix) for row in rows))
    retained = {}
    if upgrading:
        previous = marker(args.root, config, owner)
        if previous.get("uninstall_phase") is not None or previous.get("uninstall_purge_state"):
            raise Refusal("Linux node uninstall is in progress")
        legacy, backup = recover_retirement(args.root, previous, owner)
        prior_sources = check_installed_sources(args.root, previous, owner, candidate_root=active_root)
        retained = {name: value for name, value in prior_sources.items()
                    if name.startswith(PACKAGE_ROOTS) and not name.startswith(active_root)}
        if not prior_sources.keys() <= {row["target"] for row in rows} | set(profiles) | retained.keys():
            raise Refusal("upgrade would change installed path set")
        if (previous["system"]["account"]["uid"], previous["system"]["account"]["gid"]) != (account["uid"], account["gid"]):
            raise Refusal("upgrade executor UID or GID differs")
        installed_signer = logical(args.root, config["allowed_signers"])
        if (read_bound(installed_signer, owner, previous["signer_sha256"], 16384) != signer
                or sha(managed) != previous["authorized_block_sha256"]):
            raise Refusal("upgrade would change the installed signer or forced key")
        start, end = find_block(config, before_keys)
        if before_keys[start:end] != managed:
            raise Refusal("installed forced key/options differ")
        merged = before_keys
        system = previous["system"]
    else:
        for prefix in PACKAGE_ROOTS:
            verify_package_inventory(args.root, prefix, {}, owner, active=prefix == active_root)
        if any(token.encode() in before_keys for token in (*key_markers(config), " " + config["authorized_key_tag"])):
            raise Refusal("authorized_keys managed-tag collision")
        added_separator = bool(before_keys and not before_keys.endswith(b"\n"))
        merged = before_keys + (b"\n" if added_separator else b"") + managed
        if len(merged) > MAX_AUTHORIZED_KEYS:
            raise Refusal("managed block would exceed authorized_keys size limit")
    auth_meta = metadata(logical(args.root, f"{home}/.codex/auth.json"))
    activation_us = None
    if previous and previous.get("active_package") == Path(active_root).name:
        prior = previous.get("package_activation_us")
        if type(prior) is int and 0 < prior <= time.time_ns() // 1000:
            activation_us = prior
    try:
        if previous and retained and previous.get("active_package") == Path(active_root).name == "fleet_marshal":
            reason = (retirement_tree_reason(legacy) or pending_attempt_reason(args.root, state)
                      or ("previous receipt lacks package activation time" if activation_us is None
                          else package_use_reason(legacy, activation_us)))
            if not reason:
                reason = tx.retire_package(legacy, backup, activation_us)
            if reason:
                print(f"Retaining {legacy}: {reason}", file=sys.stderr)
            else:
                retained.clear()
        for name in sorted(dirs, key=lambda value: (value.count("/"), value)):
            tx.directory(name, dirs[name], owner=True)
        hashes = dict(retained)
        modes = {name: previous["source_modes"][name] for name in retained}
        for row in sorted(rows, key=lambda row: row["kind"] != "package"):
            tx.replace(row["target"], payloads[row["source"]], row["mode"])
            hashes[row["target"]], modes[row["target"]] = row["sha256"], row["mode"]
        profile = command_profile(config)
        for name in profiles:
            if name not in hashes:
                tx.replace(name, profile, 0o644)
                hashes[name], modes[name] = sha(profile), 0o644
        if not upgrading:
            tx.replace(config["allowed_signers"], signer, 0o644)
            tx.replace(config["authorized_keys"], merged, 0o600, owner=True, expected=auth_version)
        else:
            with tx.open_parent(authorized) as parent:
                tx.file_preimage(authorized, parent, auth_version)
        tx.directory(str(Path(config["install_marker"]).parent), 0o755)
        preimages = {"/" + path.relative_to(args.root).as_posix(): before for path, before in tx.directories}
        state_device, state_inode = tx.directory_ids[logical(args.root, state)]
        state_identity = {"device": state_device, "inode": state_inode}
        if previous is None:
            preimage = {"exists": auth_exists, "sha256": sha(before_keys), "size": len(before_keys),
                        "added_separator": added_separator}
        else:
            if previous.get("state_directory_identity", state_identity) != state_identity:
                raise Refusal("upgrade state directory identity differs")
            preimages.update(previous["transaction_directory_preimages"])
            preimage = previous["authorized_preimage"]
            if tx.retired_package:
                preimages = {name: value for name, value in preimages.items()
                             if not Path(name).is_relative_to(LEGACY_PREFIX)}
        document = {
            "schema_version": 2, "endpoint": config["endpoint_id"], "profile": "codex-linux",
            "installation": installation_identity(config), "catalog": "codex-linux-v1",
            "capacity": 1, "cgroup_slice": SLICE, "bundle_sha256": args.bundle_sha256,
            "active_package": Path(active_root).name,
            "package_activation_us": activation_us or time.time_ns() // 1000,
            "bundle_manifest_sha256": manifest_sha, "source_hashes": hashes, "source_modes": modes,
            "signer_sha256": sha(signer), "package_tree_sha256": package_tree_hash(hashes),
            "transport_key_fingerprint": fingerprint, "authorized_block_sha256": sha(managed),
            "authorized_preimage": preimage, "authorized_installed_sha256": sha(merged),
            "auth_preservation": auth_meta, "transaction_directory_preimages": preimages,
            "state_directory_identity": state_identity,
            "system": system, "install_checkpoint_count": tx.count + 1,
        }
        if tx.retired_package:
            device, inode = tx.retired_package[-1]
            document["retired_package_backup"] = {"previous_marker_sha256": sha(marker_bytes(previous)),
                                                  "device": device, "inode": inode}
        tx.replace(config["install_marker"], marker_bytes(document), 0o600)
        if args.verify_upgrade and upgrading:
            check = [sys.executable, "-B", str(logical(args.root, config["verify_command"])),
                     "--root", str(args.root), "--profile", str(args.profile),
                     "--transaction-pid", str(os.getpid())]
            if args.test_mode:
                check.append("--test-mode")
            subprocess.run(check, check=True)
    except BaseException:
        tx.rollback()
        raise
    tx.commit()


def persist_purge_intent(args, doc: dict):
    doc["uninstall_purge_state"] = True
    marker_path = Path(args.config["install_marker"])
    with trusted_directory(args.root, str(marker_path.parent), args.owner) as parent:
        stage = f".{marker_path.name}.stage.{uuid.uuid4().hex}"
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        try:
            full_write(fd, marker_bytes(doc))
            os.fchmod(fd, 0o600)
            os.fsync(fd)
            os.replace(stage, marker_path.name, src_dir_fd=parent, dst_dir_fd=parent)
            sync_directory(parent)
        finally:
            os.close(fd)
            try:
                os.unlink(stage, dir_fd=parent)
            except FileNotFoundError:
                pass


def uninstall_files(args, doc: dict, skeleton=()):
    config = args.config
    hashes = check_installed_sources(args.root, doc, args.owner)
    signer = logical(args.root, config["allowed_signers"])
    read_bound(signer, args.owner, doc["signer_sha256"], 16384)
    authorized = logical(args.root, config["authorized_keys"])
    auth_uid = args.owner if args.test_mode else doc["system"]["account"]["uid"]
    system = doc["system"]["account"]
    tx = Transaction(args.root, int(system["uid"]), int(system["gid"]), args.test_fail_after, config["home"])
    with tx.open_parent(authorized) as parent:
        current, auth_version = read_authorized(parent, authorized.name, expected_uid=auth_uid)
    start, finish = find_block(config, current)
    if sha(current[start:finish]) != doc.get("authorized_block_sha256"): raise Refusal("managed key/options changed")
    prefix, suffix = current[:start], current[finish:]
    preimage = doc.get("authorized_preimage", {})
    # If another key was appended after the block, it still needs a separator.
    if (preimage.get("added_separator") and prefix.endswith(b"\n")
            and sha(prefix[:-1]) == preimage.get("sha256")
            and (not suffix or suffix.startswith(b"\n"))):
        prefix = prefix[:-1]
    restored = prefix + suffix
    if args.defer_finalize and system["created"] and restored:
        raise Refusal("executor home contains an acquired authorization")
    preimages = doc.get("transaction_directory_preimages", {})
    with ExitStack() as stack:
        # Refuse changed directories before removing files and save the verified handles.
        directories = []
        for name in sorted(preimages, key=len, reverse=True):
            path, before = logical(args.root, name), preimages[name]
            fd = None
            if before.get("exists"):
                fd = stack.enter_context(verified_restore_directory(args.root, path, before))
            directories.append((path, before, fd))
        installed_metadata = ExitStack()
        try:
            for name, version in skeleton:
                tx.remove(name, expected=version)
            for name in hashes: tx.remove(name)
            tx.remove(config["allowed_signers"])
            if not preimage.get("exists") and not restored:
                tx.remove(config["authorized_keys"], expected=auth_version)
            else:
                tx.replace(config["authorized_keys"], restored, 0o600, owner=True, expected=auth_version)
            for path, before, fd in directories:
                if fd is not None:
                    info = os.fstat(fd)
                    installed_metadata.callback(restore_directory_metadata, fd, {
                        "uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
                    })
                    restore_directory_metadata(fd, before)
            doc["uninstall_phase"] = "files-removed"
            tx.replace(config["install_marker"], marker_bytes(doc), 0o600)
        except BaseException:
            try:
                installed_metadata.close()
            finally:
                tx.rollback()
            raise
        tx.commit()


def finish_uninstall_files(args, doc: dict):
    if doc.get("uninstall_phase") != "files-removed":
        raise Refusal("Linux node uninstall file phase is incomplete")
    if doc.get("uninstall_purge_state"):
        purge_state(args, doc)
    remove_uninstall_directories(args, doc, marker_parents=False)


def finalize_uninstall(args, doc: dict):
    finish_uninstall_files(args, doc)
    path = logical(args.root, args.config["install_marker"])
    with trusted_directory(args.root, str(Path(args.config["install_marker"]).parent), args.owner) as fd:
        sync_directory(fd)
        # Unlink is the final fallible step. Operations before it can be retried
        # if the marker survives an interrupted finalization.
        os.unlink(path.name, dir_fd=fd)
    remove_uninstall_directories(args, doc, marker_parents=True)


def remove_uninstall_directories(args, doc: dict, *, marker_parents: bool):
    marker_path = Path(args.config["install_marker"])
    preimages = doc.get("transaction_directory_preimages", {})
    for name in sorted(preimages, key=len, reverse=True):
        if preimages[name].get("exists") or (Path(name) in marker_path.parents) != marker_parents:
            continue
        expected = None
        if name == args.config["state_dir"]:
            recorded = doc.get("state_directory_identity", {})
            if recorded:
                expected = recorded.get("device"), recorded.get("inode")
        remove_created_directory(args.root, logical(args.root, name), expected)


def check_created_home(args, doc, *, allow_state):
    """Account removal is safe only for the directories and key installed here."""
    if not doc["system"]["account"]["created"]:
        return []
    home = logical(args.root, args.config["home"])
    known = {logical(args.root, name) for name in doc["transaction_directory_preimages"]}
    key = logical(args.root, args.config["authorized_keys"])
    state = logical(args.root, args.config["state_dir"])

    skeleton = []

    def walk(directory, fd):
        for name in os.listdir(fd):
            path = directory / name
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (directory == home and name in (".bashrc", ".profile", ".bash_logout")
                    and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_size <= MAX_INPUT and not doc.get("uninstall_phase")):
                source = logical(args.root, "/etc/skel") / name
                if source.is_file() and not source.is_symlink() and source.stat().st_size == info.st_size:
                    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                           dir_fd=fd), "rb") as stream:
                        if (file_version(os.fstat(stream.fileno())) == file_version(info)
                                and sha(stream.read(MAX_INPUT + 1)) == sha(source.read_bytes())):
                            skeleton.append(("/" + path.relative_to(args.root).as_posix(), file_version(info)))
                            continue
            if path == key and stat.S_ISREG(info.st_mode) and not doc.get("uninstall_phase"):
                continue  # uninstall_files validates the exact managed key block.
            if path not in known or not stat.S_ISDIR(info.st_mode):
                raise Refusal(f"executor home contains acquired data: {path}")
            if path == state and allow_state:
                continue  # purge_state checks the pinned directory identity and mount.
            child = os.open(name, DIRECTORY_FLAGS, dir_fd=fd)
            try:
                walk(path, child)
            finally:
                os.close(child)

    try:
        fd = os.open(home, DIRECTORY_FLAGS)
    except FileNotFoundError:
        return []
    try:
        walk(home, fd)
    finally:
        os.close(fd)
    return skeleton


def uninstall(args):
    doc = marker(args.root, args.config, args.owner)
    phase = doc.get("uninstall_phase")
    if phase not in (None, "files-removed"):
        raise Refusal("unknown Linux node uninstall phase")
    pending_purge = doc.get("uninstall_purge_state")
    if phase is None:
        recover_retirement(args.root, doc, args.owner)
    skeleton = []
    if args.defer_finalize:
        skeleton = check_created_home(args, doc, allow_state=args.purge_state or pending_purge)
    if args.purge_state or pending_purge:
        if phase is None or not pending_purge:
            purge_state(args, doc, check_only=True)
        if not pending_purge:
            # Preserve explicit consent across both phases and subsequent retries.
            persist_purge_intent(args, doc)
    if phase is None:
        uninstall_files(args, doc, skeleton)
    if args.defer_finalize:
        finish_uninstall_files(args, doc)
    else:
        finalize_uninstall(args, doc)


def main(argv: list[str]) -> int:
    if argv == ["uninstall-codex-sweep"]:
        import importlib
        package = source_package(HERE.parent)
        sys.path.insert(0, str(package.parent))
        importlib.import_module(package.name + ".linux_node_sweep").uninstall_timer("codex")
        return 0
    if argv in (["uninstall-claude", "0"], ["uninstall-claude", "1"]):
        import importlib
        package = source_package(HERE.parent)
        sys.path.insert(0, str(package.parent))
        try:
            pair = importlib.import_module(package.name + ".claude_pair_transaction")
            pair.uninstall(purge_token=argv[-1] == "1")
            return 0
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            print(f"Claude pair removal failed: {exc}", file=sys.stderr)
            return 70
    p = argparse.ArgumentParser(); p.add_argument("operation", choices=("preflight", "install", "uninstall", "marker", "finalize-uninstall"))
    p.add_argument("--root", type=Path, default=Path("/")); p.add_argument("--bundle", type=Path); p.add_argument("--bundle-sha256", default="")
    p.add_argument("--allowed-signers", type=Path); p.add_argument("--allowed-signers-sha256", default="")
    p.add_argument("--transport-public-key", type=Path); p.add_argument("--transport-public-key-sha256", default="")
    p.add_argument("--system-metadata", type=Path); p.add_argument("--test-mode", action="store_true"); p.add_argument("--purge-state", action="store_true")
    p.add_argument("--test-fail-after", type=int, default=0, help=argparse.SUPPRESS); p.add_argument("--test-source-owner-uid", type=int, help=argparse.SUPPRESS)
    p.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    p.add_argument("--verify-upgrade", action="store_true")
    p.add_argument("--defer-finalize", action="store_true")
    args = p.parse_args(argv)
    try:
        if args.test_fail_after and not args.test_mode: raise Refusal("fault injection is test-mode only")
        if not args.test_mode and (args.root != Path("/") or os.geteuid() != 0):
            raise Refusal("live Linux node transaction requires root at /")
        args.config = settings(args.profile, test_mode=args.test_mode)
        args.extension = extension_for(args.config, test_mode=args.test_mode)
        args.owner = os.geteuid() if args.test_mode else 0
        if args.test_mode:
            require_test_root(args.root, args.config)
        with ExitStack() as installation:
            # A retry may recover a renamed tree only after its previous installer
            # has released the lock (including process death).
            marker_parent = Path(args.config["install_marker"]).parent
            if logical(args.root, str(marker_parent)).exists():
                parent = installation.enter_context(trusted_directory(args.root, str(marker_parent), args.owner))
                fcntl.flock(parent, fcntl.LOCK_EX)
            if args.operation in {"preflight", "install"}:
                if None in (args.bundle, args.allowed_signers, args.transport_public_key):
                    raise Refusal("install inputs incomplete")
                if args.operation == "preflight":
                    staged_inputs(args, args.owner)
                else:
                    if args.system_metadata is None:
                        raise Refusal("system metadata missing")
                    install(args)
            elif args.operation == "uninstall": uninstall(args)
            else:
                doc = marker(args.root, args.config, args.owner)
                if args.operation == "finalize-uninstall":
                    finalize_uninstall(args, doc)
                else:
                    print(json.dumps({**doc["system"], "uninstall_phase": doc.get("uninstall_phase")}, sort_keys=True))
    except (OSError, KeyError, ValueError, Refusal, tarfile.TarError, subprocess.CalledProcessError) as error:
        print(f"linux-endpoint-transaction: {error}", file=sys.stderr); return 70
    return 0


if __name__ == "__main__": raise SystemExit(main(sys.argv[1:]))
