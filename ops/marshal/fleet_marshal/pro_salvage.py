"""Archive stopped Pro attempts under the endpoint's prepare locks."""
import contextlib
import datetime
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time

from . import host_git


logger = logging.getLogger(__name__)


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def walk(path, name, device):
    info = path.lstat()
    if info.st_dev != device:
        raise ValueError("mounted filesystem in task work")
    yield path, name
    if stat.S_ISDIR(info.st_mode):
        for child in sorted(path.iterdir()):
            yield from walk(child, name + "/" + child.name, device)
    elif not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
        raise ValueError("special file in task work")


def entries(tree, directory):
    """Keep every attempt entry. A linked review checkout is stored once as worktree."""
    if tree is not None:
        yield from walk(tree, "worktree", tree.lstat().st_dev)
    device = directory.lstat().st_dev
    for path in sorted(directory.iterdir()):
        if path == tree or path.name == "salvage-receipt.json":
            continue  # The receipt authenticates this archive and cannot contain itself.
        name = path.name
        # Preserve existing member names and escape collisions with supplemental artifacts.
        if name in {"attempt", "worktree", "work.bundle", "work.patch", "staged.patch"}:
            name = "attempt/" + name
        yield from walk(path, name, device)


def generated_control(path, name, binding):
    """Only normalize endpoint-created lock/cleanup records for post-cleanup comparison."""
    if name not in {".terminal.freeze.lock", "cleaned.json", "cleaned-isolated.json"}:
        return False
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
        return False
    if name == ".terminal.freeze.lock":
        return info.st_size == 0
    if info.st_size > 4096:
        return False
    try:
        data = json.loads(path.read_bytes())
    except (ValueError, UnicodeError):
        return False
    if not isinstance(data, dict):
        return False
    if name == "cleaned.json":
        if data == {"state": "cleaned"}:
            return True
        if set(data) == {"state", "cleaned_at"}:
            return data["state"] == "cleaned" and bool(re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", str(data["cleaned_at"])))
        if set(data) == {"state", "read_only"}:
            record = data["read_only"]
            return (data["state"] == "cleaning" and isinstance(record, dict)
                    and set(record) == {"base", "dev", "ino"}
                    and re.fullmatch("[0-9a-f]{40}", str(record["base"]))
                    and all(type(record[k]) is int for k in ("dev", "ino")))
        return False
    cleanup = data.get("cleanup")
    fields = {"base_sha", "branch", "cleanup"}
    identity_fields = {"task_id", "attempt", "payload_sha256"}
    known_identity = (set(data) == fields or
                      (set(data) in (fields | identity_fields, fields | identity_fields | {"schema_version"})
                       and data.get("schema_version", 1) == 1
                       and all(data[k] == binding[k] for k in identity_fields)))
    return (known_identity and data["branch"] == f"ai-link/{binding['task_id'][5:]}/attempt-{binding['attempt']}"
            and re.fullmatch("[0-9a-f]{40}", str(data["base_sha"]))
            and isinstance(cleanup, dict) and set(cleanup) == {"head", "dev", "ino"}
            and re.fullmatch("[0-9a-f]{40}", str(cleanup["head"]))
            and all(type(cleanup[k]) is int for k in ("dev", "ino")))


def fingerprint_line(name, mode, contents):
    return json.dumps([name, mode, contents], ensure_ascii=True).encode() + b"\n"


def fingerprints(tree, directory, binding, *, root_mode=None):
    full, cleanup, metadata = (hashlib.sha256() for _ in range(3))
    for path, name in entries(tree, directory):
        mode = path.lstat().st_mode
        if name == "worktree" and root_mode is not None:
            mode = root_mode
        contents = (digest(path) if stat.S_ISREG(mode) else
                    os.readlink(path) if stat.S_ISLNK(mode) else None)
        line = fingerprint_line(name, mode, contents)
        full.update(line)
        if generated_control(path, name, binding):
            continue
        if name.split("/", 1)[0] in {"review-repo", "review-repo.deleting"}:
            continue  # Pending read-only tree contents are verified against the tar.
        cleanup.update(line)
        if name != "worktree" and not name.startswith("worktree/"):
            metadata.update(line)
    return full.hexdigest(), cleanup.hexdigest(), metadata.hexdigest()


def archived_entries(path):
    """Read the actual tar payload once in member order, resolving stored hard links."""
    files = {}
    with tarfile.open(path, "r|gz") as tar:
        for member in tar:
            if member.name in {"work.bundle", "work.patch", "staged.patch", "salvage-receipt.json"}:
                continue
            contents = None
            if member.isfile():
                value = hashlib.sha256()
                with tar.extractfile(member) as source:
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        value.update(block)
                contents = files[member.name] = value.hexdigest()
                kind = stat.S_IFREG
            elif member.islnk():
                kind, contents = stat.S_IFREG, files[member.linkname]
            elif member.issym():
                kind, contents = stat.S_IFLNK, member.linkname
            elif member.isdir():
                kind = stat.S_IFDIR
            else:
                raise ValueError("unexpected archive member")
            yield member.name, kind | member.mode, contents


def archive_fingerprint(path):
    result = hashlib.sha256()
    for name, mode, contents in archived_entries(path):
        result.update(fingerprint_line(name, mode, contents))
    return result.hexdigest()


def verify_pending_tree(pending, identity, archive_path):
    """rmtree may have removed members and chmodded directories before interruption."""
    info = pending.lstat()
    if not identity or identity[:2] != [info.st_dev, info.st_ino] or not stat.S_ISDIR(info.st_mode):
        raise ValueError("interrupted salvage tree identity changed")
    remaining = {name: path for path, name in walk(pending, "worktree", info.st_dev)}
    for name, mode, contents in archived_entries(archive_path):
        path = remaining.pop(name, None)
        if path is None:
            continue
        current = path.lstat().st_mode
        if stat.S_ISDIR(mode) and current in (mode, stat.S_IFDIR | 0o700):
            continue
        if current == mode:
            if stat.S_ISLNK(mode) and contents == os.readlink(path):
                continue
            if stat.S_ISREG(mode) and contents == digest(path):
                continue
        raise ValueError("changed file in interrupted salvage tree")
    if remaining:
        raise ValueError("new file in interrupted salvage tree")


def save_receipt(path, data):
    # Stage beside the attempt on the same filesystem, outside its inventory.
    # A killed writer leaves a single known endpoint-owned file, overwritten
    # by the next receipt transition under the salvage store's exclusive lock.
    temporary = path.parent.parent / ("." + path.parent.name + ".salvage-receipt.tmp")
    if os.path.lexists(temporary):
        info = temporary.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise ValueError("unsafe staged salvage receipt")
        temporary.unlink()
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(data, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    sync(path.parent)
    sync(temporary.parent)


@contextlib.contextmanager
def store_lock(store, mode):
    fd = os.open(store, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, mode)
        yield
    finally:
        os.close(fd)


# Small volumes reserve 10%, larger Pro volumes reserve 15 GiB.
FREE_RESERVE_BYTES = 15 * 1024**3
FREE_RESERVE_PERCENT = 10
STORE_QUOTA_BYTES = 64 * 1024**3
STAGE_PREFIX = ".salvage-stage-"


def discard_stages(store):
    # The store's exclusive lock covers every active stage from creation to
    # publication. A directory with this prefix under the lock is abandoned.
    for stage in store.glob(STAGE_PREFIX + "*"):
        if not re.fullmatch(re.escape(STAGE_PREFIX) + r"[a-z0-9_]{8}", stage.name):
            continue
        info = stage.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_dev != store.stat().st_dev or info.st_mode & 0o077):
            continue
        # Scratch holds four flat, regular files. Leave unexpected contents
        # for inspection, including a directory that merely resembles a stage.
        children = list(stage.iterdir())
        if all(child.name in {"archive.tar", "work.bundle", "work.patch", "staged.patch"}
               and stat.S_ISREG(child.lstat().st_mode) for child in children):
            for child in children:
                child.unlink()
            stage.rmdir()


def preflight(store, tree, directory):
    source = objects = 0
    for path, member in entries(tree, directory):
        info = path.lstat()
        # Account for tar/PAX headers, path, symlink target and block padding.
        source += info.st_size + len(os.fsencode(member)) * 2 + 4096
        if tree and (tree / ".git/objects") in path.parents:
            objects += info.st_size + 128
    # Reserve scratch for the local pack and both patches, then space for the
    # final tar (no assumed compression gain), padding and transient copies.
    extras = (objects + 2 * source + 1024**2) * 5 // 4 if tree else 0
    archive_estimate = (source + extras) * 5 // 4 + 1024**2
    check_capacity(store, archive_estimate + extras)
    return extras


def check_capacity(store, peak):
    usage = shutil.disk_usage(store)
    reserve = min(FREE_RESERVE_BYTES, usage.total * FREE_RESERVE_PERCENT // 100)
    if usage.free - peak < reserve:
        raise ValueError(f"insufficient salvage space: {peak} bytes needed plus "
                         f"{reserve} bytes reserve, {usage.free} bytes available")
    used = sum(path.lstat().st_size for path, _ in walk(store, "salvage", store.stat().st_dev))
    if used + peak > STORE_QUOTA_BYTES:
        raise ValueError(f"salvage store quota exceeded: {used} bytes used, "
                         f"{peak} needed, quota {STORE_QUOTA_BYTES}")


def limit_git_output(limit):
    # A small checkout can delete a very large borrowed blob. Bound patch
    # generation even when its actual output exceeds the preflight estimate.
    _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    soft = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
    resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


def archive(root, project, task, attempt, payload, tree, directory, signed, project_path):
    store = root / "salvage"
    store.mkdir(mode=0o700, exist_ok=True)
    if store.is_symlink() or store.stat().st_mode & 0o077:
        raise ValueError("unsafe salvage storage")
    with store_lock(store, fcntl.LOCK_EX):
        discard_stages(store)
        return _archive(store, project, task, attempt, payload, tree, directory, signed, project_path)



def pin_salvage_base(project_path, base: bytes, task: str, attempt: int) -> bool:
    """Keep the bundle prerequisite reachable from a dedicated project ref."""
    if not project_path or not Path(project_path).is_dir():
        return False
    oid = base.decode("ascii")
    ref = f"refs/ai-link/salvage-base/{task}/attempt-{attempt}"
    cmd = ["git", "--git-dir", str(Path(project_path) / ".git")]
    try:
        subprocess.run([*cmd, "cat-file", "-e", f"{oid}^{{commit}}"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        subprocess.run([*cmd, "update-ref", ref, oid], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        pinned = subprocess.run([*cmd, "rev-parse", "--verify", ref], check=True,
                                capture_output=True, timeout=60).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False
    return pinned == base

def _archive(store, project, task, attempt, payload, tree, directory, signed, project_path):
    receipt_path = directory / "salvage-receipt.json"
    pending = tree.with_name(tree.name + ".deleting") if tree else None
    binding = dict(task_id=task, attempt=attempt, project=project, payload_sha256=payload)
    if tree is not None and tree.is_symlink():
        raise ValueError("symlinked attempt tree")
    if os.path.lexists(receipt_path) and not stat.S_ISREG(receipt_path.lstat().st_mode):
        raise ValueError("unsafe salvage receipt")
    previous_path = ""
    if receipt_path.exists():
        saved = json.loads(receipt_path.read_text())
        record = saved["receipt"]
        path = Path(record["archive_path"])
        previous_path = str(path)
        if saved["binding"] != binding or path.parent != store or path.is_symlink():
            raise ValueError("salvage archive identity changed")
        if signed is not True and record not in signed:
            raise ValueError("salvage archive differs from center receipt")
        archive_ok = (path.is_file() and path.stat().st_size == record["archive_size"]
                      and digest(path) == record["archive_sha256"])
        # A partial rmtree resumes only through the cleanup marker's inode
        # check. Before the rename, compare every file with the source that
        # was archived, even when the center has already recorded its receipt.
        current_tree = tree if tree is not None and tree.exists() else None
        source_removed = saved["tree_identity"] is not None and current_tree is None
        # macOS chmods a read-only task root immediately before rename. Only
        # normalize the saved mode for that same inode and exact transition.
        original_mode = None
        if current_tree:
            info = current_tree.lstat()
            old = saved["tree_identity"]
            if old and old[:2] == [info.st_dev, info.st_ino] and info.st_mode == stat.S_IFDIR | stat.S_IRWXU:
                original_mode = old[2]
        cleaned = directory / "cleaned.json"
        cleanup_started = cleaned.is_file() and not cleaned.is_symlink() and generated_control(
            cleaned, "cleaned.json", binding)
        full, cleanup, metadata = fingerprints(current_tree, directory, binding, root_mode=original_mode)
        if saved.get("cleanup_verified") and (source_removed or (current_tree is None and cleanup_started)):
            source_ok = metadata == saved["result_sha256"]
        elif saved.get("cleanup_verified") and current_tree and cleanup_started:
            source_ok = cleanup == saved["cleanup_sha256"]
        else:
            source_ok = full == saved["source_sha256"]
        source_ok = source_ok and saved.get("inventory_version") == 2
        # Old archives may have omitted alternate objects even without a
        # prerequisite. Rebuild before authorizing removal of an intact tree.
        if current_tree and saved.get("bundle_verified") is not True:
            if signed is not True:
                raise ValueError("unverified salvage bundle requires a fresh archive")
            source_ok = False
        expired = (not os.path.lexists(path) and saved.get("expired_archive") == record
                   and current_tree is None and cleanup_started)
        if source_ok and (archive_ok or (expired and signed is not True)):
            if pending and os.path.lexists(pending):
                if current_tree or not archive_ok:
                    raise ValueError("ambiguous interrupted salvage tree")
                verify_pending_tree(pending, saved["tree_identity"], path)
            if archive_ok and signed is not True:
                if not saved.get("cleanup_verified"):
                    saved["cleanup_verified"] = True
                    save_receipt(receipt_path, saved)
            return record
        # A later expiry may encounter new terminal generations after a
        # completed worktree cleanup and after its archive expired.
        # Only that completed cleanup authorizes a fresh result-only archive.
        cleaned = directory / "cleaned.json"
        prior_cleanup_complete = (source_removed and cleaned.is_file() and not cleaned.is_symlink()
                                  and json.loads(cleaned.read_text()).get("state") == "cleaned"
                                  and not (pending and os.path.lexists(pending)))
        if signed is not True or (source_removed and not prior_cleanup_complete):
            raise ValueError("work changed after salvage" if not source_ok else "salvage archive digest changed")
        # A fresh explicit archive-only request may capture newly changed work.
        # Earlier receipts still authorize only the bytes they named.
    if signed is not True:
        # TTL removes the local receipt and archive together. The expired
        # signature grants no authority over any source files still present.
        if signed_archive_gone(store, signed, task, attempt):
            return None
        raise ValueError("no local salvage receipt")
    if pending and os.path.lexists(pending):
        raise ValueError("cannot start salvage on partially removed tree")
    if tree is not None and tree.exists() and not tree.is_dir():
        raise ValueError("expected an attempt tree directory")
    if tree is not None and not tree.exists():
        tree = None
    info = tree.lstat() if tree is not None else None
    tree_identity = [info.st_dev, info.st_ino, info.st_mode] if info else None
    before, cleanup_sha256, results = fingerprints(tree, directory, binding)
    day = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    generation = hashlib.sha256((before + previous_path).encode()).hexdigest()[:16]
    name = f"{task}-{project}-attempt-{attempt}-{day}-{generation}.tar.gz"
    path = store / name
    remaining = preflight(store, tree, directory)
    with tempfile.TemporaryDirectory(prefix=STAGE_PREFIX, dir=store) as scratch:
        stage = Path(scratch)
        if tree:
            alternate = tree / ".git/objects/info/alternates"
            # A linked read-only checkout must use the original project's
            # common Git directory, including when its registry entry is gone.
            expected = project_path / ".git/objects" if (tree / ".git").is_file() or alternate.exists() else None
            def git(*args, **kwargs):
                return host_git.run_task_git(tree, *args, expected_alternates=expected, check=True, **kwargs)
            head = git("rev-parse", "--verify", "HEAD^{commit}", capture_output=True).stdout.strip()
            if not re.fullmatch(b"[0-9a-f]{40}", head):
                raise ValueError("invalid salvage HEAD")
            branch = f"refs/heads/ai-link/{task[5:]}/attempt-{attempt}".encode()
            refs = {b"HEAD": head}
            # Only the isolated repository's refs belong to this attempt.
            # Linked review checkouts share the registered project's refs.
            if (tree / ".git").is_dir():
                for line in git("for-each-ref", "--format=%(objectname) %(refname)", capture_output=True).stdout.splitlines():
                    oid, name_bytes = line.split(b" ", 1)
                    refs[name_bytes] = oid
            refs.setdefault(branch, head)
            linked = (tree / ".git").is_file()
            base = head if linked else None
            marker = tree.with_suffix(".isolated")
            if alternate.exists() and marker.is_file() and not marker.is_symlink():
                prepared = json.loads(marker.read_text()).get("base_sha")
                if isinstance(prepared, str) and re.fullmatch("[0-9a-f]{40}", prepared):
                    base = prepared.encode("ascii")
            # The bundle borrows `base` from the registered project. Pin it there
            # so a later history rewrite and gc cannot orphan the archive; if it
            # cannot be pinned, carry the full history instead.
            if base and not pin_salvage_base(project_path, base, task, attempt):
                base = None
            revisions = sorted(set(refs.values()))
            if base:
                revisions.append(b"^" + base)
            # Cap each auxiliary file against the remaining estimated archive
            # capacity. The tar retains one copy after the file is added.
            with (stage / "work.bundle").open("wb") as output:
                output.write(b"# v2 git bundle\n")
                if base:
                    output.write(b"-" + base + b" registered project commit\n")
                for ref, oid in sorted(refs.items()):
                    output.write(oid + b" " + ref + b"\n")
                output.write(b"\n")
                output.flush()
                # Only a pinned bundle may rely on the registered object
                # database. Otherwise include every reachable alternate.
                local_only = ["--local"] if base else []
                try:
                    git("pack-objects", *local_only, "--stdout", "--revs",
                        input=b"\n".join(revisions) + b"\n", stdout=output,
                        preexec_fn=lambda: limit_git_output(remaining))
                except subprocess.CalledProcessError as error:
                    kind = "incremental" if base else "self-contained"
                    raise ValueError(f"could not pack {kind} salvage bundle within {remaining} bytes") from error
                remaining -= output.tell()
            try:
                if base:
                    # Newer Git requires a prerequisite to be reachable from a
                    # ref of the verifying repository. The pinned ref lives in
                    # the registered project, which is also where restore runs.
                    subprocess.run(["git", "--git-dir", str(Path(project_path) / ".git"), "bundle", "verify",
                                    str(stage / "work.bundle")], check=True, capture_output=True, timeout=300)
                else:
                    git("bundle", "verify", stage / "work.bundle", capture_output=True)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                detail = (error.stderr or b"").decode("utf-8", "replace").strip().splitlines()[-1:]
                reason = detail[0][:300] if detail else f"rc={getattr(error, 'returncode', 'timeout')}"
                raise ValueError("salvage bundle verification failed: " + reason) from error
            with (stage / "work.patch").open("wb") as output:
                git("diff", "--binary", "HEAD", "--", stdout=output,
                    preexec_fn=lambda: limit_git_output(remaining))
                remaining -= output.tell()
            with (stage / "staged.patch").open("wb") as output:
                git("diff", "--cached", "--binary", "HEAD", "--", stdout=output,
                    preexec_fn=lambda: limit_git_output(remaining))
        tmp = stage / "archive.tar"
        with tarfile.open(tmp, "w:gz", compresslevel=1, dereference=False) as tar:
            for item, member in entries(tree, directory):
                tar.add(item, member, recursive=False)
            if previous_path:
                tar.add(receipt_path, "salvage-receipt.json", recursive=False)
            for member in ("work.bundle", "work.patch", "staged.patch"):
                if (stage / member).exists():
                    tar.add(stage / member, member)
                    (stage / member).unlink()
        if before != archive_fingerprint(tmp) or before != fingerprints(tree, directory, binding)[0]:
            raise ValueError("work changed while archiving")
        with tmp.open("rb") as source:
            os.fsync(source.fileno())
        # Other processes on the volume can consume space while Git is packing.
        check_capacity(store, 0)
        checksum = digest(tmp)
        size = tmp.stat().st_size
        os.replace(tmp, path)
        sync(store)
        if size <= 0 or path.stat().st_size != size or digest(path) != checksum:
            raise ValueError("published salvage archive verification failed")
        record = dict(attempt=attempt, archive_path=str(path), archive_size=size, archive_sha256=checksum)
        save_receipt(receipt_path, dict(inventory_version=2, binding=binding, tree_identity=tree_identity,
                                        bundle_verified=tree is not None,
                                        source_sha256=before, cleanup_sha256=cleanup_sha256, result_sha256=results, receipt=record))
    return record


ARCHIVE_TTL_SECONDS = 86400
ARCHIVE_NAME = re.compile(
    r"(task-[0-9a-f-]{36})-[A-Za-z0-9_.-]+-attempt-([1-5])-\d{4}-\d{2}-\d{2}-[0-9a-f]{16}\.tar\.gz"
)
EXPIRING_ARCHIVE = ".expiring-"


def signed_archive_gone(store, signed, task, attempt):
    for record in signed:
        path = Path(record["archive_path"])
        match = ARCHIVE_NAME.fullmatch(path.name)
        if (path.parent == store and match and match.groups() == (task, str(attempt))
                and record["attempt"] == attempt and not os.path.lexists(path)):
            return True
    return False


def expire(root, *, lock_required=False):
    store = root / "salvage"
    uid = os.geteuid()
    for directory in (root, store):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"unsafe salvage storage: {directory}")
        if info.st_uid != uid:
            raise PermissionError(f"salvage expiry requires owner uid {info.st_uid}, running as uid {uid}: {directory}")
    try:
        with store_lock(store, fcntl.LOCK_EX | fcntl.LOCK_NB):
            _expire(root, store)
    except BlockingIOError:
        if lock_required:
            raise
        return  # A cleanup is verifying a signed receipt. Try on the next tick.


def _expiry_receipt(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise ValueError("unsafe salvage receipt")
            saved = json.load(stream)
        record = saved.get("receipt") if isinstance(saved, dict) else None
        if not isinstance(record, dict) or not isinstance(record.get("archive_path"), str):
            raise ValueError("invalid salvage receipt")
        return saved
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as error:
        logger.warning("Skipping salvage receipt %s: %s", path, error)
        return None


def _expire(root, store):
    discard_stages(store)
    cutoff = time.time() - ARCHIVE_TTL_SECONDS
    for entry in store.iterdir():
        name = entry.name.removeprefix(EXPIRING_ARCHIVE)
        match = ARCHIVE_NAME.fullmatch(name)
        if not match:
            continue
        try:
            info = entry.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                continue
            if entry.name == name:
                if info.st_mtime >= cutoff:
                    continue
                pending = store / (EXPIRING_ARCHIVE + name)
                if os.path.lexists(pending):
                    continue
                entry.rename(pending)
                entry = pending
                sync(store)
            task, index = match.groups()
            directory = root / "tasks" / task / ("attempt-" + index)
            receipt = directory / "salvage-receipt.json"
            if not any(p.is_symlink() for p in (root / "tasks", directory.parent, directory)):
                saved = _expiry_receipt(receipt)
                if saved is not None and saved["receipt"]["archive_path"] == str(store / name):
                    receipt.unlink()
                    sync(directory)
            entry.unlink()
        except OSError as error:
            logger.warning("Skipping salvage archive %s: %s", entry, error)
    # Older sweeps stored the expired archive record in the attempt directory.
    # Remove those receipts too, including when there is no tarball left to scan.
    tasks = root / "tasks"
    if not tasks.is_symlink():
        for task in tasks.glob("task-*"):
            if task.is_symlink():
                continue
            for directory in task.glob("attempt-[1-5]"):
                receipt = directory / "salvage-receipt.json"
                if directory.is_symlink():
                    continue
                try:
                    saved = _expiry_receipt(receipt)
                    if saved is None:
                        continue
                    record = saved["receipt"]
                    if (saved.get("expired_archive") == record and record.get("attempt") == int(directory.name[-1])
                            and signed_archive_gone(store, [record], task.name, int(directory.name[-1]))):
                        receipt.unlink()
                        sync(directory)
                except OSError as error:
                    logger.warning("Skipping salvage receipt %s: %s", receipt, error)
    sync(store)


def expire_archived_attempts(tasks, task, attempt, signed, generations=None):
    """Fence a concurrent manifest freeze across the final verification and rename."""
    from .pro_retention import check_transfers, expire_attempts
    parent = tasks / task
    store = tasks.parent / "salvage"
    with contextlib.ExitStack() as locks:
        if parent.exists():
            locks.enter_context(store_lock(store, fcntl.LOCK_SH))
            for entry in sorted(parent.glob("attempt-*")):
                if (not re.fullmatch("attempt-[1-5]", entry.name) or entry.is_symlink()
                        or int(entry.name[-1]) > attempt):
                    raise ValueError("attempt list changed before archived expiry")
                if any(os.path.lexists(entry / name) for name in ("review-repo", "review-repo.deleting")):
                    raise ValueError("review worktree remains before archived expiry")
                flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
                fd = os.open(entry / ".terminal.freeze.lock", flags, 0o600)
                locks.callback(os.close, fd)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                    raise ValueError("unsafe snapshot lock")
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                receipt = entry / "salvage-receipt.json"
                if (not os.path.lexists(receipt) and generations is not None
                        and signed_archive_gone(store, signed, task, int(entry.name[-1]))):
                    check_transfers(parent, attempt, generations, only=entry)
                    continue
                if not stat.S_ISREG(receipt.lstat().st_mode):
                    raise ValueError("unsafe archived expiry receipt")
                saved = json.loads(receipt.read_text())
                record = saved["receipt"]
                if (record not in signed or record["attempt"] != int(entry.name[-1])
                        or saved["binding"]["task_id"] != task
                        or saved.get("inventory_version") != 2
                        or fingerprints(None, entry, saved["binding"])[2] != saved["result_sha256"]):
                    raise ValueError("unarchived result generation; repeat owner salvage")
                path = Path(record["archive_path"])
                if path.parent == store and not os.path.lexists(path) and saved.get("expired_archive") == record:
                    continue
                if (path.parent != store or not path.is_file() or not stat.S_ISREG(path.lstat().st_mode)
                        or path.stat().st_size != record["archive_size"] or digest(path) != record["archive_sha256"]):
                    raise ValueError("salvage archive changed before expiry")
        expire_attempts(tasks, task, attempt)
