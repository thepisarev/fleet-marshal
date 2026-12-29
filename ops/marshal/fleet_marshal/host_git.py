"""Run host Git on trusted checkouts or through a private view of a task tree.

Only repository data (objects, refs, index, ignore/attribute and sparse rules)
is shared. Git never opens the task's config as repository configuration. A
standalone parser reads a bounded snapshot with includes disabled. Retaining
the same snapshot after validation avoids racing a second open of task config.
Tracked and per-repository attributes keep their normal data semantics. Named
filters and diff drivers cannot resolve to commands in the isolated config.
Create worktrees and publish refs in the registered repository: this view
deliberately has a private HEAD and a separate configuration.
"""

from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import grp
import pwd
import re
import select
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import zlib


class UnsafeRepository(ValueError):
    pass


_GIT_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_ATTR_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "",
    "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0",
}


def _read(path, limit=1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafeRepository("nonregular Git metadata")
        data = stream.read(limit + 1)
        if len(data) > limit or b"\0" in data:
            raise UnsafeRepository("malformed Git metadata")
        return data


def _layout(cwd, discover, modules):
    candidates = (cwd, *cwd.parents) if discover else (cwd,)
    root = next((p for p in candidates if os.path.lexists(p / ".git")), None)
    if root is None:
        raise UnsafeRepository("no Git repository found")
    entry = root / ".git"
    if entry.is_symlink():
        raise UnsafeRepository("symlink .git")
    if entry.is_dir():
        if os.path.lexists(entry / "commondir"):
            raise UnsafeRepository("redirected common directory")
        return root, entry, entry
    pointer = _read(entry, 8192).rstrip(b"\r\n")
    if not pointer.startswith(b"gitdir: "):
        raise UnsafeRepository("invalid worktree gitfile")
    admin = (root / os.fsdecode(pointer[8:])).resolve(strict=True)
    if modules is not None and modules.resolve() in admin.parents:
        if os.path.lexists(admin / "commondir"):
            raise UnsafeRepository("redirected submodule common directory")
        return root, admin, admin
    common = admin.parent.parent
    if (admin.parent.name != "worktrees"
            or (admin / os.fsdecode(_read(admin / "commondir", 8192).rstrip(b"\r\n"))).resolve() != common
            or not (admin / os.fsdecode(_read(admin / "gitdir", 8192).rstrip(b"\r\n"))).samefile(entry)):
        raise UnsafeRepository("invalid linked worktree binding")
    return root, admin, common


def _writable_by_others(info, uid):
    """True when someone other than uid can write: world, or a shared group.

    A user-private group (the owner's primary group, no other members, no
    other account using it as primary) counts as the owner: umask 002 hosts
    create group-writable Git metadata that only the owner can write.
    """
    if info.st_mode & 0o002:
        return True
    if not info.st_mode & 0o020:
        return False
    try:
        owner = pwd.getpwuid(uid)
        group = grp.getgrgid(info.st_gid)
    except KeyError:
        return True
    if info.st_gid != owner.pw_gid or set(group.gr_mem) - {owner.pw_name}:
        return True
    return any(entry.pw_gid == info.st_gid and entry.pw_uid != uid for entry in pwd.getpwall())


def _owned_layout_under(tree, workspace, uid):
    """Recognize a registered main checkout or its reciprocal worktree binding."""
    try:
        root, admin, common = _layout(Path(tree).resolve(strict=True), False, None)
        workspace = Path(workspace).resolve(strict=True)
        entry = (root / ".git").lstat()
        common_info = common.lstat()
        if (common.name != ".git" or common.parent.parent != workspace
                or common.parent.stat().st_uid != uid or root.stat().st_uid != uid
                or entry.st_uid != uid or common_info.st_uid != uid
                or not stat.S_ISDIR(common_info.st_mode)
                or os.path.lexists(common / "commondir")):
            return None
        if admin != common:
            # _layout verified the regular gitfile, commondir and backlink.
            registration = admin.lstat()
            if (not stat.S_ISREG(entry.st_mode) or not stat.S_ISDIR(registration.st_mode)
                    or registration.st_uid != uid
                    or _writable_by_others(registration, uid)):
                return None
            config = admin / "config.worktree"
            if os.path.lexists(config):
                info = config.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                        or _writable_by_others(info, uid)):
                    return None
        return root, admin, common
    except (OSError, RuntimeError, UnsafeRepository):
        return None


# All values in these sections are data for the supported Git commands.
_SAFE_KEY = re.compile(
    rb"core\.(repositoryformatversion|bare|filemode|ignorecase|logallrefupdates|"
    rb"precomposeunicode|sparsecheckout|sparsecheckoutcone|autocrlf|eol|symlinks)|"
    rb"extensions\.worktreeconfig|index\.sparse|user\.(name|email)|commit\.gpgsign|"
    rb"diff\.ignoresubmodules|submodule\.active|submodule\.[\w./-]+\.(active|url|ignore)|"
    rb"gc\.autodetach|remote\.[\w/-]+\.(url|fetch)|branch\.[\w./-]+\.(merge|remote)"
)


def _check_config(data, binary, env, credentials, module_worktree, *, registered_common=False):
    parsed = subprocess.run(
        [binary, "config", "--no-includes", "--file", "-", "-z", "--list"],
        cwd="/", input=data, capture_output=True, env=env, check=False, **credentials,
    )
    if parsed.returncode:
        raise UnsafeRepository("invalid Git configuration")
    retained = bytearray()
    for item in parsed.stdout.split(b"\0"):
        if not item:
            continue
        key, has_value, value = item.partition(b"\n")
        if key == b"core.worktree" and module_worktree:
            # Standard absorbed submodules have a relative backlink. The
            # native command always receives the explicit bound GIT_WORK_TREE.
            continue
        if key == b"core.hookspath" and value == b"/dev/null":
            continue
        if not _SAFE_KEY.fullmatch(key):
            if registered_common:
                continue
            raise UnsafeRepository("executable or redirected private Git config: " + ascii(key[:96]))

        if registered_common:
            # Recreate only data keys. The key grammar above excludes config
            # syntax in subsection names. Quote arbitrary values, preserving
            # both repeated entries and the distinction between flag and "".
            section, rest = key.split(b".", 1)
            subsection, dot, field = rest.rpartition(b".")
            header = section + (b' "' + subsection + b'"' if dot else b"")
            retained.extend(b"[" + header + b"]\n" + field)
            if has_value:
                quoted = value.replace(b"\\", b"\\\\").replace(b'"', b'\\"').replace(b"\n", b"\\n")
                retained.extend(b' = "' + quoted + b'"')
            retained.extend(b"\n")
    return bytes(retained) if registered_common else data


@contextmanager
def _source_permissions(identity):
    # Used only in the privileged single-threaded CLI. No child process is
    # started here. Treat directory enumeration and metadata reads exactly as
    # the subsequent Git child does, even when scratch storage belongs to root.
    if identity is None:
        yield
        return
    groups = os.getgroups()
    gid = os.getegid()
    try:
        os.setgroups([])
        os.setegid(identity.pw_gid)
        os.seteuid(identity.pw_uid)
        yield
    finally:
        os.seteuid(0)
        os.setegid(gid)
        os.setgroups(groups)


def _regular_if_present(path):
    if os.path.lexists(path) and not stat.S_ISREG(path.lstat().st_mode):
        raise UnsafeRepository(f"nonregular Git metadata: {path.name}")


def _snapshot(admin, common, listing, root, inspect_attributes=True, expected_alternates=None):
    if (common / "info").is_symlink() or (admin / "info").is_symlink():
        raise UnsafeRepository("redirected Git info directory")
    _regular_if_present(admin / "index")
    _regular_if_present(common / "info/attributes")
    objects = common / "objects"
    if objects.is_symlink() or (objects / "info").is_symlink():
        raise UnsafeRepository("redirected Git object store")
    if expected_alternates is not None and admin != common:
        # Legacy linked attempts use the registered store directly. Only that
        # binding permits the alternate file to be absent.
        if objects.resolve() != Path(expected_alternates).resolve():
            raise UnsafeRepository("unexpected linked Git object store")
    alternate = objects / "info/alternates"
    alternate_bytes = None
    if os.path.lexists(alternate) or (expected_alternates is not None and admin == common):
        alternate_bytes = _read(alternate, 8192)
        if expected_alternates is None or alternate_bytes != os.fsencode(expected_alternates) + b"\n":
            raise UnsafeRepository("unexpected Git object alternates")
    # Git consults attributes in each directory it traverses, including
    # untracked directories. An open on a FIFO there can block indefinitely.
    if inspect_attributes:
        for directory, children, names in os.walk(root):
            if ".git" in children:
                children.remove(".git")
            if ".gitattributes" in names or ".gitattributes" in children:
                _regular_if_present(Path(directory) / ".gitattributes")

    files = {"config": _read(common / "config"), "HEAD": _read(admin / "HEAD", 8192)}
    if os.path.lexists(admin / "config.worktree"):
        files["config.worktree"] = _read(admin / "config.worktree")
    links = {}
    # Git must consume the alternate we checked, even if the source file
    # changes before exec. Share packs and loose objects, but keep the info
    # directory (including the absence of an alternate) in the private view.
    links["objects/pack"] = objects / "pack"
    for bucket in objects.iterdir():
        if re.fullmatch(r"[0-9a-f]{2}", bucket.name):
            links["objects/" + bucket.name] = bucket
    if alternate_bytes is not None:
        files["objects/info/alternates"] = alternate_bytes
    for name in ("refs", "packed-refs", "shallow", "info/exclude",
                 "info/attributes", "logs/refs"):
        if os.path.lexists(common / name):
            links[name] = common / name
    for name in ("info/sparse-checkout", "logs/HEAD", "ORIG_HEAD", "FETCH_HEAD",
                 "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD"):
        if os.path.lexists(admin / name):
            links[name] = admin / name
    if listing:
        # worktree list needs the main HEAD and each linked checkout's identity.
        files["HEAD"] = _read(common / "HEAD", 8192)
        registry = common / "worktrees"
        if registry.is_dir():
            for registered in registry.iterdir():
                if registered.is_symlink() or not registered.is_dir():
                    raise UnsafeRepository("invalid worktree registration")
                dest = f"worktrees/{registered.name}/"
                for name in ("HEAD", "gitdir", "locked"):
                    if os.path.lexists(registered / name):
                        files[dest + name] = _read(registered / name, 8192)
                files[dest + "commondir"] = b"../..\n"
    return files, links


def _write_view(scratch, files, links, identity):
    view = scratch / ".git"
    view.mkdir()
    for name, data in files.items():
        path = view / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for name, target in links.items():
        path = view / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target)
    if identity is not None:
        # A provider sharing the Git child's UID must not be able to replace
        # validated configuration. Open traversal only after setup is complete.
        for directory, _, names in os.walk(view, followlinks=False):
            os.chmod(directory, 0o755)
            for name in names:
                path = Path(directory) / name
                if not path.is_symlink():
                    path.chmod(0o644)
        os.chown(scratch, 0, identity.pw_gid)
        scratch.chmod(0o710)
    return view


def _scratch_parent(env):
    # The model sandbox grants writes in system temp under the same UID as
    # a normal endpoint. The host account's home is outside those grants.
    if os.geteuid() == 0:
        parent = Path("/tmp")
        info = parent.stat()
        if info.st_uid != 0 or not info.st_mode & stat.S_ISVTX:
            raise UnsafeRepository("expected a root-owned sticky temporary directory")
        return parent.resolve()
    parent = Path(env.get("HOME") or pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    info = parent.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise UnsafeRepository("unsafe home directory for private Git metadata")
    return parent


def _gitlinks(prefix, env, credentials, options):
    # Git 2.34 has no pathspec attribute for the gitlink mode. Spool the index
    # listing instead of keeping a copy proportional to repository size in RAM.
    links = set()
    with tempfile.TemporaryFile() as listing:
        result = subprocess.run([*prefix, "ls-files", "--stage", "--full-name", "-z"],
                                env=env, stdout=listing, stderr=subprocess.PIPE,
                                timeout=options.get("timeout"), pass_fds=options.get("pass_fds", ()),
                                **credentials)
        if result.returncode:
            raise UnsafeRepository("cannot verify submodule entries in the Git index")
        listing.seek(0)
        tail = b""
        for block in iter(lambda: listing.read(65536), b""):
            *records, tail = (tail + block).split(b"\0")
            for record in records:
                if record.startswith(b"160000 "):
                    name = Path(os.fsdecode(record.split(b"\t", 1)[1]))
                    if not name.parts or name.is_absolute() or ".." in name.parts:
                        raise UnsafeRepository("invalid submodule path")
                    links.add(name)
    return links


# Git runs another "git status" with the submodule as cwd to distinguish
# tracked and untracked dirt. Give that subprocess its own validated view.
# Both Git's exec path and PATH point exclusively at this dispatcher.
_SUBMODULE_STATUS = """
import json
import os
import sys

if sys.argv[1:] not in (["status", "--porcelain=2"], ["status", "--porcelain=2", "-uno"]):
    sys.exit("refusing unexpected Git subprocess")
directory = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(directory, "views.json"), encoding="ascii") as stream:
    command, git_environment, views = json.load(stream)
root = os.getcwd()
view = views.get(root)
if not isinstance(view, list):
    sys.exit("refusing submodule status: " + (view or "unregistered worktree"))
for key in list(os.environ):
    if key.startswith("GIT_"):
        del os.environ[key]
os.environ.update(git_environment)
os.environ.update(GIT_DIR=view[0], GIT_INDEX_FILE=view[1], GIT_WORK_TREE=root,
                  GIT_EXEC_PATH=directory, PATH=directory)
os.execv(command[0], [*command, "-c", "safe.directory=" + root, *sys.argv[1:]])
"""


def _submodule_dispatch(scratch, root, common, prefix, env, credentials, options, identity, inspect_index):
    directory = scratch / "bin"
    directory.mkdir()
    views = {}
    pending = [(root, common, env)] if inspect_index else []
    while pending:
        parent, parent_common, parent_env = pending.pop()
        listing = [*prefix, "-c", "safe.directory=" + str(parent), "-C", str(parent)]
        try:
            children = _gitlinks(listing, parent_env, credentials, options)
        except (OSError, RuntimeError, UnsafeRepository, subprocess.TimeoutExpired) as error:
            if parent == root:
                raise
            views[str(parent)] = str(error)
            continue
        for name in children:
            child = parent / name
            try:
                with _source_permissions(identity):
                    if not os.path.lexists(child / ".git"):
                        continue
                    if child.resolve() != child:
                        raise UnsafeRepository("redirected submodule worktree")
                    _, admin, module_common = _layout(child, False, parent_common / "modules")
                    files, links = _snapshot(admin, module_common, False, child)
                for key in ("config", "config.worktree"):
                    if key in files:
                        _check_config(files[key], prefix[0], env, credentials, True)
                slot = Path(tempfile.mkdtemp(prefix="module-", dir=scratch))
                view = _write_view(slot, files, links, identity)
                index = str(admin / "index")
                views[str(child)] = [str(view), index]
                child_env = {**env, "GIT_DIR": str(view), "GIT_INDEX_FILE": index,
                             "GIT_WORK_TREE": str(child)}
                pending.append((child, module_common, child_env))
            except (OSError, RuntimeError, UnsafeRepository, subprocess.TimeoutExpired) as error:
                # Git alone decides whether pathspecs and ignore settings
                # require this child's status. Keep the diagnostic until then.
                views[str(child)] = str(error)
    manifest = directory / "views.json"
    manifest.write_text(json.dumps([prefix, _GIT_ENV, views]), encoding="ascii")
    dispatcher = directory / "git"
    dispatcher.write_text(f"#!{sys.executable} -IB\n" + _SUBMODULE_STATUS)
    manifest.chmod(0o444)
    dispatcher.chmod(0o555)
    directory.chmod(0o755)
    return str(directory)


def trusted_git_env(provided=None):
    """Construct the host Git environment, excluding ambient Git overrides."""
    source = os.environ if provided is None else provided
    env = {k: v for k, v in source.items() if not k.startswith("GIT_")}
    env.update(_GIT_ENV)
    if provided is not None:
        # The reverse import broker explicitly binds its object quarantine.
        for key in ("GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
            if key in provided:
                env[key] = provided[key]
    return env


class BasePackLimit(ValueError):
    pass


MAX_PACK_OBJECTS = 250_000
# All versions of all files of a project, unpacked. Nothing writes them out: this bounds the
# work an archive bomb can cause. Real projects pass 1 GiB; the disk is guarded by the
# checkout bound below and by the size of the pack itself.
MAX_INFLATED_PACK_BYTES = 4 * 1024 * 1024 * 1024
MAX_PACK_OBJECT_BYTES = 128 * 1024 * 1024
MAX_CHECKOUT_ENTRIES = 100_000
MAX_CHECKOUT_BYTES = 1024 * 1024 * 1024
# The Pro endpoint has historically allowed a full hour for input, including
# EOF. Verification has a separate budget after the complete stream arrives.
PRO_IMPORT_RECEIVE_TIMEOUT = 3600
NAMED_LINUX_IMPORT_RECEIVE_TIMEOUT = 1800
IMPORT_VERIFY_TIMEOUT = 1800
PRO_IMPORT_TIMEOUT = PRO_IMPORT_RECEIVE_TIMEOUT + IMPORT_VERIFY_TIMEOUT


def check_pack_limits(stream, oid_bytes):
    """Bound Git's input before index-pack inflates objects or applies deltas."""
    block = b""
    position = 0

    def read(size):
        nonlocal block, position
        if len(block) - position < size:
            block = block[position:] + stream.read(65536)
            position = 0
        if len(block) - position < size:
            raise BasePackLimit("truncated pack")
        data = block[position:position + size]
        position += size
        return data

    def delta_size(prefix):
        # A delta begins with two little-endian base-128 integers. Git checks
        # the source size and enforces the result size while applying it.
        value = shift = fields = 0
        for byte in prefix:
            value |= (byte & 127) << shift
            if byte < 128:
                fields += 1
                if fields == 2:
                    return value
                value = shift = 0
            else:
                shift += 7
                if shift >= 63:
                    break
        raise BasePackLimit("invalid pack delta size")

    signature, version, count = struct.unpack(">4sII", read(12))
    if signature != b"PACK" or version not in (2, 3):
        raise BasePackLimit("invalid pack header")
    if count > MAX_PACK_OBJECTS:
        raise BasePackLimit("pack exceeds its object count bound")
    inflated = resolved = 0
    for _ in range(count):
        byte = read(1)[0]
        kind, size, shift = (byte >> 4) & 7, byte & 15, 4
        while byte & 128:
            byte = read(1)[0]
            size |= (byte & 127) << shift
            shift += 7
            if shift > 63:
                raise BasePackLimit("invalid pack entry size")
        inflated += size
        if size > MAX_PACK_OBJECT_BYTES or inflated > MAX_INFLATED_PACK_BYTES:
            raise BasePackLimit("pack exceeds its inflated byte bound")
        if kind == 6:
            for _ in range(10):
                if read(1)[0] < 128:
                    break
            else:
                raise BasePackLimit("invalid pack delta offset")
        elif kind == 7:
            read(oid_bytes)
        elif kind not in (1, 2, 3, 4):
            raise BasePackLimit("invalid pack object type")

        decoder = zlib.decompressobj()
        remaining, prefix = size, bytearray()
        while not decoder.eof:
            if position == len(block):
                block = stream.read(65536)
                position = 0
            data = block[position:]
            if not data:
                raise BasePackLimit("truncated compressed pack entry")
            try:
                chunk = decoder.decompress(data, min(remaining + 1, 65536))
            except zlib.error as error:
                raise BasePackLimit("invalid compressed pack entry") from error
            tail = decoder.unused_data if decoder.eof else decoder.unconsumed_tail
            position += len(data) - len(tail)
            remaining -= len(chunk)
            if remaining < 0:
                raise BasePackLimit("pack entry exceeds its declared size")
            if kind in (6, 7) and len(prefix) < 20:
                prefix.extend(chunk[:20 - len(prefix)])
        if remaining:
            raise BasePackLimit("pack entry is smaller than declared")
        result = delta_size(prefix) if kind in (6, 7) else size
        resolved += result
        if result > MAX_PACK_OBJECT_BYTES or resolved > MAX_INFLATED_PACK_BYTES:
            raise BasePackLimit("pack exceeds its resolved byte bound")
    read(oid_bytes)
    if position != len(block) or stream.read(1):
        raise BasePackLimit("trailing bytes after pack")
    stream.seek(0)


def _git_output(git, *, env, timeout, stdin=None):
    deadline = time.monotonic() + timeout
    with subprocess.Popen(
        git, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
    ) as process:
        try:
            while True:
                wait = deadline - time.monotonic()
                if wait <= 0 or not select.select([process.stdout], [], [], wait)[0]:
                    raise BasePackLimit("Git size check timed out")
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    break
                yield chunk
            if process.wait(timeout=max(0, deadline - time.monotonic())):
                raise BasePackLimit("Git could not read the complete base for size verification")
        except subprocess.TimeoutExpired as error:
            raise BasePackLimit("Git size check timed out") from error
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def check_checkout_limits(git, base, *, env, timeout):
    """Count each materialized path, including repeated blobs and subtrees."""
    count = size = 0
    pending = b""
    command = [*git, "ls-tree", "-rltz", "--full-tree", base]
    with closing(_git_output(command, env=env, timeout=timeout)) as chunks:
        for chunk in chunks:
            *records, pending = (pending + chunk).split(b"\0")
            if len(pending) > 8192:
                raise BasePackLimit("checkout path exceeds its length bound")
            for record in records:
                fields = record.split(b"\t", 1)[0].split()
                if len(record) > 8192 or len(fields) != 4:
                    raise BasePackLimit("invalid checkout tree entry")
                count += 1
                size += 4096
                if fields[1] == b"blob":
                    if not fields[3].isdigit() or len(fields[3]) > 20:
                        raise BasePackLimit("cannot determine checkout blob size")
                    size += int(fields[3])
                if count > MAX_CHECKOUT_ENTRIES or size > MAX_CHECKOUT_BYTES:
                    raise BasePackLimit("checkout exceeds its path or byte bound")
        if pending:
            raise BasePackLimit("invalid checkout tree output")


def check_registered_checkout_limits(tree, base, *, timeout, binary="/usr/bin/git"):
    """Apply the checkout bound to the exact base in an existing repository."""
    check_checkout_limits([binary, "-C", str(tree)], base, env=trusted_git_env(), timeout=timeout)


def check_materialized_checkout_limits(tree):
    """Measure the fresh Git checkout after worktree conversions."""
    root = Path(tree)
    directories = [root]
    count = size = 0
    while directories:
        directory = directories.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                if directory == root and entry.name == ".git":
                    continue
                info = entry.stat(follow_symlinks=False)
                count += 1
                size += 4096
                if stat.S_ISDIR(info.st_mode):
                    directories.append(Path(entry.path))
                else:
                    size += info.st_size
                if size > MAX_CHECKOUT_BYTES:
                    raise BasePackLimit(
                        f"materialized checkout exceeds its byte limit ({MAX_CHECKOUT_BYTES:,} bytes)"
                    )
                if count > MAX_CHECKOUT_ENTRIES:
                    raise BasePackLimit(
                        f"materialized checkout exceeds its path limit ({MAX_CHECKOUT_ENTRIES:,} entries)"
                    )


def write_bounded_object_ids(git, commit, output, *, env, timeout):
    """Write a complete object manifest with bounded disk use."""
    remaining = MAX_PACK_OBJECTS * (len(commit) + 1)
    command = [*git, "rev-list", "--objects", "--no-object-names", "--missing=error", commit]
    with closing(_git_output(command, env=env, timeout=timeout)) as chunks:
        for data in chunks:
            remaining -= len(data)
            if remaining < 0:
                raise BasePackLimit("Git closure exceeds its object count bound")
            output.write(data)


def check_closure_sizes(git, manifest, *, env, timeout):
    """Bound the whole base, including objects reused by incremental imports."""
    total = 0
    pending = b""
    command = [*git, "cat-file", "--batch-check=%(objectsize)"]
    with closing(_git_output(command, env=env, timeout=timeout, stdin=manifest)) as chunks:
        for chunk in chunks:
            *sizes, pending = (pending + chunk).split(b"\n")
            for size in sizes:
                if not size.isdigit() or len(size) > 12 or int(size) > MAX_PACK_OBJECT_BYTES:
                    raise BasePackLimit("Git closure contains a missing or oversized object")
                total += int(size)
            if len(pending) > 64 or total > MAX_INFLATED_PACK_BYTES:
                raise BasePackLimit("Git closure exceeds its expanded byte bound")
        if pending:
            raise BasePackLimit("invalid Git closure size output")



@contextmanager
def source_history(tree, *, binary="/usr/bin/git", identity=None, env=None, timeout=30,
                   pass_fds=(), read_only=False):
    """Snapshot export refs and native object files in an alternate-free Git dir."""
    env = trusted_git_env(env)
    env.pop("GIT_OBJECT_DIRECTORY", None)
    env.pop("GIT_ALTERNATE_OBJECT_DIRECTORIES", None)
    with _source_permissions(identity):
        root, _, common = _layout(Path(tree).absolute(), False, None)
        objects = common / "objects"
        if not stat.S_ISDIR(objects.lstat().st_mode) or os.path.lexists(common / "shallow"):
            raise UnsafeRepository("source history needs a complete native Git object store")
        source = run_trusted_git(
            root, "for-each-ref", "--count=10001",
            "--format=%(objectname) %(refname) %(symref)",
            "refs/heads", "refs/tags", "refs/remotes/origin",
            binary=binary, env=env, capture_output=True, timeout=timeout, pass_fds=pass_fds,
        )
        if source.returncode:
            raise UnsafeRepository("cannot read registered source refs")
        refs = source.stdout.splitlines()
        if len(refs) > 10000:
            raise UnsafeRepository("registered source has too many refs")
        oid_width = len(refs[0].partition(b" ")[0]) if refs else 40
        if oid_width not in (40, 64):
            raise UnsafeRepository("registered source has an unsupported object format")
        scratch = tempfile.TemporaryDirectory(
            prefix="ai-link-history-", dir="/tmp" if read_only else common,
        )
    try:
        with _source_permissions(identity):
            view = Path(scratch.name)
            (view / "objects").mkdir()
            (view / "refs").mkdir()
            (view / "HEAD").write_bytes(b"ref: refs/heads/unused\n")
            if oid_width == 64:
                (view / "config").write_bytes(
                    b"[core]\nrepositoryformatversion = 1\n[extensions]\nobjectFormat = sha256\n"
                )
            oid_pattern = rb"[0-9a-f]{%d}" % oid_width
            selected = []
            for line in refs:
                oid, ref, symbolic = line.split(b" ", 2)
                if not symbolic and re.fullmatch(oid_pattern, oid):
                    selected.append(oid + b" " + ref + b"\n")
            (view / "packed-refs").write_bytes(b"".join(selected))
            for directory in objects.iterdir():
                if not re.fullmatch(r"pack|[0-9a-f]{2}", directory.name):
                    continue
                if not stat.S_ISDIR(directory.lstat().st_mode):
                    continue
                target = view / "objects" / directory.name
                target.mkdir()
                pattern = (rb"pack-" + oid_pattern + rb"\.(pack|idx)" if directory.name == "pack"
                           else rb"[0-9a-f]{%d}" % (oid_width - 2))
                for obj in directory.iterdir():
                    if re.fullmatch(pattern, os.fsencode(obj.name)) and stat.S_ISREG(obj.lstat().st_mode):
                        destination = target / obj.name
                        if read_only:
                            # Link only native object files. Exposing the store
                            # itself would also expose its alternates and graph.
                            destination.symlink_to(obj)
                        else:
                            os.link(obj, destination, follow_symlinks=False)
                            if not stat.S_ISREG(destination.lstat().st_mode):
                                destination.unlink()
        yield [binary, "--git-dir=" + str(view)], env
    finally:
        with _source_permissions(identity):
            scratch.cleanup()


def prove_source_ancestry(git, env, base, *, timeout, **credentials):
    def query(*args):
        result = subprocess.run(
            [*git, *args], env=env, capture_output=True, timeout=timeout, **credentials,
        )
        if result.returncode:
            raise UnsafeRepository("cannot prove base ancestry from registered source refs")
        return result.stdout.strip()

    if query("rev-parse", "--verify", f"{base}^{{commit}}") != base.encode():
        raise UnsafeRepository("source base is not an exact commit")
    if not query("for-each-ref", "--count=1", "--format=%(refname)", "--contains=" + base):
        raise UnsafeRepository("base is not reachable from registered source refs")


def _prefix(binary, root, *, trusted=False):
    return [binary, "--no-pager", "-c", "core.hooksPath=/dev/null",
            "-c", "core.fsmonitor=", "-c", "core.attributesFile=/dev/null",
            *([] if trusted else ["-c", "core.excludesFile=/dev/null"]),
            "-c", "log.showSignature=false", "-c", "gpg.program=/dev/null",
            "-c", "gpg.openpgp.program=/dev/null", "-c", "gpg.ssh.program=/dev/null",
            "-c", "gpg.x509.program=/dev/null", "-c", "submodule.recurse=false",
            "-c", "protocol.allow=never", "-c", "gc.auto=0",
            "-c", "safe.directory=" + str(root)]


def _argv(args):
    # All argv, including global options and their operands, are host supplied.
    argv = list(args)
    index = 0
    while index < len(argv) and argv[index].startswith("-"):
        index += 2 if argv[index] in ("-c", "-C") else 1
    verb = argv[index] if index < len(argv) else None
    if verb in ("diff", "diff-tree", "diff-index", "diff-files", "log", "show"):
        argv[index + 1:index + 1] = ["--no-ext-diff", "--no-textconv"]
    return verb, argv


def trusted_git_argv(binary, root, *args, execution_uid=None, _bound_layout=None):
    """Build native argv only for the UID that owns the checkout and its admin data."""
    uid = os.geteuid() if execution_uid is None else execution_uid
    root = Path(root)
    verb, argv = _argv(args)
    owner = root.stat()
    if owner.st_uid != uid or (uid == 0 and owner.st_mode & 0o022):
        raise UnsafeRepository("Git account does not exclusively control the checkout")
    entry = root / ".git"
    if verb == "init" and not os.path.lexists(entry):
        # The endpoint initializes a fresh checkout. Bind its destination
        # explicitly even when the new directory is nested inside another repo.
        argv = ["--git-dir=" + str(entry.absolute()), *argv]
    else:
        _, admin, common = _bound_layout or _layout(root, False, None)
        # A detached review tree may belong to root while its shared config
        # still belongs to the provider. Checking only the tree would trust it.
        paths = {entry, admin, common, common / "config"}
        if admin != common:
            paths.update((admin.parent, admin / "commondir", admin / "gitdir", common.parent))
        if os.path.lexists(admin / "config.worktree"):
            paths.add(admin / "config.worktree")
        for path in paths:
            info = path.lstat()
            if (info.st_uid != uid or stat.S_ISLNK(info.st_mode)
                    or (uid == 0 and info.st_mode & 0o022)):
                raise UnsafeRepository("Git account does not control the checkout metadata")
        if _bound_layout is not None and admin != common:
            # Only native Git gets the verified registration. The private view
            # must keep its own GIT_DIR even when the ownership check fails.
            argv = ["--git-dir=" + str(admin), "--work-tree=" + str(_bound_layout[0]), *argv]
    return [*_prefix(binary, root.resolve(), trusted=True), *argv]


def run_trusted_git(tree, *args, binary="/usr/bin/git", discover=False, _identity=None,
                    _bound_layout=None, **options):
    """Only run native Git as the checkout owner. Other UIDs get the private view."""
    cwd = Path(tree)
    root = cwd
    if discover:
        cwd = cwd.resolve()
        root = next((p for p in (cwd, *cwd.parents) if os.path.lexists(p / ".git")), cwd)
    uid = _identity.pw_uid if _identity is not None else os.geteuid()
    try:
        cmd = trusted_git_argv(binary, root, "-C", str(cwd), *args, execution_uid=uid,
                               _bound_layout=_bound_layout)
    except (OSError, UnsafeRepository) as error:
        # Writes requiring native administrative state must fail closed:
        # reporting success after writing only the transient view loses data.
        view_commands = ("status", "rev-parse", "rev-list", "merge-base", "for-each-ref",
                         "show-ref", "ls-files", "ls-tree", "cat-file", "log", "show", "diff",
                         "read-tree")
        config_query = args[:1] == ("config",) and any(
            os.fsdecode(arg).startswith("--get") for arg in args[1:])
        if ((args and args[0] in view_commands) or config_query
                or args == ("worktree", "list", "--porcelain")):
            return run_task_git(tree, *args, binary=binary, discover=discover,
                                _identity=_identity, **options)
        return _refused([binary, *args], error, options)
    env = trusted_git_env(options.pop("env", None))
    credentials = {}
    if _identity is not None:
        credentials = dict(user=uid, group=_identity.pw_gid, extra_groups=[])
        env["HOME"] = _identity.pw_dir
        env.pop("XDG_CONFIG_HOME", None)
    return subprocess.run(cmd, env=env, **credentials, **options)


_OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def remote_identity(value):
    """github.com/owner/name of a remote address, or an empty string."""
    if "://" in value:
        parsed = urlsplit(value)
        host, path = (parsed.hostname or "").lower(), parsed.path
    else:
        match = re.fullmatch(r"(?:[^@/:\s]+@)?([^/:\s]+):(.+)", value)
        host, path = ((match.group(1).lower(), match.group(2)) if match else ("", ""))
    path = "/" + path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return host + path.lower() if host == "github.com" and path.count("/") == 2 else ""


def base_facts(project, base, branch, *, cached_ref="", preparing=False):
    """What an endpoint has to know about a base before it takes a task.

    One interpreter answers for all of them: on macOS every separate launch
    costs half a second, several times more than the Git command inside it.
    """
    def ask(*args):
        result = run_trusted_git(project, *args, capture_output=True)
        return os.fsdecode(result.stdout).rstrip("\n") if result.returncode == 0 else None

    def complete(commit):
        result = run_trusted_git(
            project, "rev-list", "--objects", "--no-object-names", "--missing=error", commit,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return result.returncode == 0

    present = ask("cat-file", "-e", base + "^{commit}") is not None and complete(base)
    facts = {"base_present": present, "checkout_within_limits": True, "incremental_have": ""}
    if present and not preparing:
        try:
            check_registered_checkout_limits(project, base, timeout=30)
        except (BasePackLimit, OSError):
            facts["checkout_within_limits"] = False
    if not present and not preparing:
        for query in (("rev-parse", "--verify", cached_ref) if cached_ref else None,
                      ("for-each-ref", "--sort=-committerdate", "--count=1",
                       "--format=%(objectname)", "refs/ai-link/import"),
                      ("rev-parse", "--verify", "HEAD")):
            tip = ask(*query) if query else None
            commit = ask("rev-parse", "--verify", tip + "^{commit}") if tip and _OID.fullmatch(tip) else None
            if commit and _OID.fullmatch(commit) and complete(commit):
                facts["incremental_have"] = commit
                break
    facts["branch_available"] = ask("show-ref", "--verify", "--quiet", "refs/heads/" + branch) is None
    facts["origin"] = ask("config", "--get", "remote.origin.url") or ""
    facts["remote_identity"] = remote_identity(facts["origin"])
    facts["precompose_unicode"] = ask("config", "--bool", "--get", "core.precomposeunicode") or ""
    facts["source_dirty"] = not preparing and bool(ask("status", "--porcelain=v1", "--untracked-files=all"))
    return facts


def _refused(cmd, reason, options):
    message = "refusing unsafe task Git repository: " + str(reason) + "\n"
    as_text = options.get("text") or options.get("encoding") or options.get("universal_newlines")
    stderr = message if as_text else os.fsencode(message)
    if not options.get("capture_output") and options.get("stderr") is None:
        sys.stderr.write(message)
    result = subprocess.CompletedProcess(cmd, 65, "" if as_text else b"", stderr)
    if options.get("check"):
        result.check_returncode()
    return result


def run_task_git(tree, *args, binary="/usr/bin/git", discover=False, expected_alternates=None,
                 _identity=None, **options):
    """subprocess.run for host-controlled argv; tree and its contents are untrusted."""
    args = tuple(os.fsdecode(arg) for arg in args)
    cmd = [binary, *args]
    provided = options.pop("env", None)
    env = trusted_git_env(provided)
    check = options.pop("check", False)
    verb, argv = _argv(args)
    flags = args[:args.index("--")] if "--" in args else args
    listing = args == ("worktree", "list", "--porcelain")
    anchor = None
    try:
        resolved = shutil.which(binary, path=env.get("PATH", os.defpath))
        if resolved is None or not os.path.isabs(resolved):
            raise UnsafeRepository("expected a trusted absolute Git executable")
        binary = os.path.realpath(resolved)
        parent = _scratch_parent(env)
        credentials = {}
        if _identity is not None:
            credentials = dict(user=_identity.pw_uid, group=_identity.pw_gid, extra_groups=[])
        with _source_permissions(_identity):
            # The Linux broker enters a pre-opened directory (or supplies its
            # descriptor path). Preserve that binding across the native exec.
            pinned = os.fspath(tree) == "." or re.fullmatch(r"/proc/self/fd/[0-9]+", os.fspath(tree))
            if sys.platform.startswith("linux") and pinned and not discover:
                anchor = os.open(tree, os.O_RDONLY | os.O_DIRECTORY)
                cwd = Path(f"/proc/self/fd/{anchor}")
                options["pass_fds"] = (*options.get("pass_fds", ()), anchor)
            else:
                cwd = Path(tree).resolve(strict=True)
            root, admin, common = _layout(cwd, discover, None)
            display_root = root.resolve()
            display_admin = admin.resolve()
            display_common = common.resolve()
            if parent == display_root or display_root in parent.parents:
                raise UnsafeRepository("scratch directory is inside the task checkout")
            inspect_attributes = verb not in ("rev-parse", "rev-list", "merge-base", "symbolic-ref",
                                              "for-each-ref", "show-ref", "config", "worktree")
            files, links = _snapshot(admin, common, listing, root, inspect_attributes,
                                     expected_alternates)
        for name in ("config", "config.worktree"):
            if name in files:
                # _snapshot verified the registered object-store binding. A
                # write attempt can still modify its private config.worktree.
                registered_common = name == "config" and admin != common and expected_alternates is not None
                files[name] = _check_config(files[name], binary, env, credentials, False,
                                            registered_common=registered_common)
        with tempfile.TemporaryDirectory(prefix=".host-git-", dir=parent) as temporary:
            scratch = Path(temporary).resolve()
            view = _write_view(scratch, files, links, _identity)
            env.update(GIT_DIR=str(view), GIT_WORK_TREE=str(root),
                       GIT_INDEX_FILE=str(admin / "index"))
            prefix = _prefix(binary, display_root)
            cmd = [*prefix, "-C", str(cwd), *argv]
            # Even non-diff commands can start a nested Git. Install a
            # rejecting dispatcher when the requested operation needs no
            # submodule inspection (including exact two-commit patch export).
            tree_diff = verb == "diff" and any(
                re.fullmatch(r"[0-9a-f]{40}\.\.[0-9a-f]{40}", arg) for arg in flags)
            inspect_index = verb in ("status", "diff", "diff-files", "diff-index") and (
                "--no-index" not in flags and not tree_diff)
            dispatch = _submodule_dispatch(scratch, display_root, display_common, prefix,
                                           env, credentials, options, _identity, inspect_index)
            env.update(GIT_EXEC_PATH=dispatch, PATH=dispatch)

            # Topology queries need the original path. Capture before redirecting
            # stdout so CLI users and in-process callers receive the same bytes.
            output = None
            topology = listing or args in (("rev-parse", "--git-common-dir"),
                                           ("rev-parse", "--git-dir"),
                                           ("rev-parse", "--absolute-git-dir")) or args[:2] == ("rev-parse", "--git-path")
            if topology and not options.get("capture_output"):
                output = options.get("stdout")
                options["stdout"] = subprocess.PIPE
            result = subprocess.run(cmd, env=env, **credentials, **options)
            if topology and result.returncode == 0:
                raw = result.stdout
                replacement = display_common.parent if listing else display_admin
                if args == ("rev-parse", "--git-common-dir"):
                    replacement = display_common
                if listing:
                    orig, new = b"worktree " + os.fsencode(scratch), b"worktree " + os.fsencode(replacement)
                else:
                    orig, new = os.fsencode(view), os.fsencode(replacement)
                if isinstance(raw, str):
                    orig, new = os.fsdecode(orig), os.fsdecode(new)
                if raw.startswith(orig):
                    result.stdout = new + raw[len(orig):]
            if topology and output != subprocess.PIPE and not options.get("capture_output"):
                if output != subprocess.DEVNULL:
                    stream = output if output is not None else (
                        sys.stdout if isinstance(result.stdout, str) else sys.stdout.buffer)
                    stream.write(result.stdout)
                result.stdout = None
    except (OSError, UnsafeRepository) as error:
        result = _refused(cmd, error, options)
    finally:
        if anchor is not None:
            os.close(anchor)
    if check:
        result.check_returncode()
    return result


def review_source_snapshot(project):
    """Keep the digest format of snapshots already stored by the endpoint."""
    head = run_trusted_git(project, "rev-parse", "--verify", "HEAD", capture_output=True)
    if head.returncode and Path(project).name.startswith("p-"):
        # A project registered on demand holds only imported commits: its own branch stays
        # unborn, as import-base already allows. The branch name then stands for the head.
        branch = run_trusted_git(project, "symbolic-ref", "HEAD", capture_output=True)
        if branch.stdout.startswith(b"refs/heads/"):
            head = branch
    head.check_returncode()
    status = run_trusted_git(project, "status", "--porcelain=v1", "-z",
                             "--untracked-files=all", capture_output=True)
    status.check_returncode()
    index = Path(project) / ".git" / "index"
    index_identity = b"absent-index"
    if index.is_file() and not index.is_symlink():
        checksum = hashlib.sha256()
        with index.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                checksum.update(block)
        index_identity = checksum.hexdigest().encode("ascii")
    return hashlib.sha256(head.stdout + status.stdout + index_identity + b"\n").hexdigest()


def review_context_matches(tree, base):
    head = run_trusted_git(tree, "rev-parse", "--verify", "HEAD", capture_output=True)
    if head.returncode or head.stdout.rstrip(b"\n") != base.encode("ascii"):
        return False
    status = run_trusted_git(tree, "status", "--porcelain=v1", "--untracked-files=all",
                             capture_output=True)
    return status.returncode == 0 and not status.stdout


if __name__ == "__main__":
    arguments = sys.argv[1:]
    identity = None
    if arguments[:1] == ["--as-user"]:
        if os.geteuid() != 0:
            raise SystemExit("only the privileged session helper may select the Git account")
        identity = pwd.getpwnam(arguments[1])
        arguments = arguments[2:]
    runner = run_task_git
    options = {}
    if arguments[:1] == ["--review-source-snapshot"]:
        project, = arguments[1:]
        try:
            print(review_source_snapshot(project))
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1)
        raise SystemExit(0)
    if arguments[:1] == ["--check-review-context"]:
        tree, base = arguments[1:]
        raise SystemExit(not review_context_matches(tree, base))
    if arguments[:1] == ["--check-checkout"]:
        tree, base, timeout = arguments[1:]
        try:
            check_registered_checkout_limits(tree, base, timeout=int(timeout))
        except (BasePackLimit, OSError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(65)
        raise SystemExit(0)
    if arguments[:1] == ["--check-materialized-checkout"]:
        tree, = arguments[1:]
        try:
            check_materialized_checkout_limits(tree)
        except (BasePackLimit, OSError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(65)
        raise SystemExit(0)
    if arguments[:1] == ["--remote-identity"]:
        project, = arguments[1:]
        answer = run_trusted_git(project, "config", "--get", "remote.origin.url", capture_output=True)
        print(remote_identity(os.fsdecode(answer.stdout).rstrip("\n")))
        raise SystemExit(0)
    if arguments[:1] in (["--preflight-facts"], ["--prepare-facts"]):
        project, base, branch, cached = arguments[1:]
        facts = base_facts(project, base, branch, cached_ref=cached,
                           preparing=arguments[0] == "--prepare-facts")
        lines = [f"{name}={str(value).lower() if isinstance(value, bool) else value}"
                 for name, value in facts.items()]
        if any("\n" in line for line in lines):
            raise SystemExit("invalid registered Git configuration")
        sys.stdout.buffer.write(os.fsencode("\n".join(lines) + "\n"))
        raise SystemExit(0)
    if arguments[:1] == ["--trusted-each"]:
        # TREE, then commands separated by a lone ";": the first failure ends it.
        tree, command = arguments[1], []
        for word in [*arguments[2:], ";"]:
            if word != ";":
                command.append(word)
                continue
            code = run_trusted_git(tree, *command).returncode
            if code:
                raise SystemExit(code)
            command = []
        raise SystemExit(0)
    if arguments[:1] == ["--trusted"]:
        runner = run_trusted_git
        arguments = arguments[1:]
    elif arguments[:1] == ["--trusted-if-owned-under"]:
        workspace, tree = arguments[1:3]
        arguments = arguments[2:]
        with _source_permissions(identity):
            layout = _owned_layout_under(tree, workspace, os.geteuid())
        if layout is not None:
            runner = run_trusted_git
            options["_bound_layout"] = layout
    elif arguments[:1] == ["--expected-alternates"]:
        options["expected_alternates"] = arguments[1]
        arguments = arguments[2:]
    raise SystemExit(runner(arguments[0], *arguments[1:], _identity=identity, **options).returncode)
