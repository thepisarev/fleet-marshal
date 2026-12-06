"""Validated install settings for the Linux Codex endpoint."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import errno
from itertools import combinations
import json
import os
import re
import stat
import sys
from pathlib import Path
from types import ModuleType

from install_profile import PACKAGE_NAMES, load_profile, read_protected


ROLE = "linux-node"
HERE = Path(__file__).resolve().parent
# The source bundle may bind the installed verifier to its reviewed extension.
INSTALLED_EXTENSION = None
SOURCE_EXTENSION = "linux_node_extension.py"
DEFAULT_PROFILE = Path("/etc/ai-link/linux-node-install.json")
LIBEXEC = "/usr/local/libexec/ai-link"
ENDPOINT = f"{LIBEXEC}/ai-link-codex-linux-task"
COMMAND_PROFILE = ENDPOINT + ".json"
PROFILE_READER_MARKER = b"# Fleet Marshal executor-profile-schema: 1"
LOGIN_SHELL = f"{LIBEXEC}/ai-link-codex-login-shell"
CAPACITY = f"{LIBEXEC}/codex-provider-capacity"
CATALOG = f"{LIBEXEC}/ai-link-codex-catalog"
CAPABILITY = f"{LIBEXEC}/ai-link-verify-capability"
VERIFIER_PROFILE = CAPABILITY + ".json"
RESTORE = f"{LIBEXEC}/ai-link-restore-bundle"
PACKAGE_ROOTS = tuple(f"/usr/local/lib/ai-link/{name}/" for name in PACKAGE_NAMES)
SLICE = "ai-link-codex.slice"
SLICE_PATH = f"/etc/systemd/user/{SLICE}"
CODEX = "/usr/local/bin/codex"
TEST_MARKER = ".ai-link-linux-install-test-root"
TEST_MARKER_TEXT = "AI-LINK-LINUX-INSTALL-TEST-ROOT"
TEST_STATE = ".ai-link-linux-system-state.json"
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
MAX_AUTHORIZED_KEYS = 1024 * 1024

COMMAND_KEYS = (
    "host_id", "endpoint_id", "executor_user", "state_dir",
    "projects_dir", "allowed_signers", "signer_principal",
)
PATH_KEYS = ("home", "state_dir", "projects_dir", "allowed_signers",
             "install_marker", "verify_command")
IDENTITY_KEYS = ("host_id", "endpoint_id", "authorized_key_tag")


def verify_package_inventory(root, prefix, hashes, uid, *, active, rollback_pid=None):
    package = root / prefix.strip("/")
    expected = {name[len(prefix):] for name in hashes if name.startswith(prefix)}
    if not expected and not os.path.lexists(package):
        return
    if (not active and not expected) or package.is_symlink() or not package.is_dir():
        raise Refusal(f"unexpected or missing installed package: {package}")
    with trusted_directory(root, prefix.rstrip("/"), uid):
        pass
    allowed_dirs = {parent for name in expected for parent in Path(name).parents}
    observed = set()
    for path in package.rglob("*"):
        info = path.lstat()
        relative = path.relative_to(package)
        if path.is_symlink():
            raise Refusal(f"unsafe package member: {path}")
        if "__pycache__" in relative.parts:
            continue
        # The active tree is installed file by file. Its marker attests the
        # managed files only. A retained generation must match it exactly.
        if active and relative.as_posix() not in expected and relative not in allowed_dirs:
            continue
        if info.st_uid != uid or info.st_mode & 0o022:
            raise Refusal(f"unsafe package member: {path}")
        if path.is_dir() and relative in allowed_dirs:
            continue
        if rollback_pid and path.name.startswith(".") and path.name.endswith(f".rollback.{rollback_pid}"):
            original = path.name[1:].removesuffix(f".rollback.{rollback_pid}")
            if relative.with_name(original).as_posix() in expected:
                continue
        observed.add(relative.as_posix())
    if observed != expected:
        raise Refusal(f"installed package tree has missing/extra members: {package}")


def canonical_path(value: object) -> bool:
    return (isinstance(value, str)
            and re.fullmatch(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value) is not None
            and not set(value.split("/")) & {".", ".."})


def settings(path: Path, *, test_mode: bool = False) -> dict:
    value = load_profile(path, ROLE, test_mode=test_mode)
    if type(value.get("legacy_runtime", False)) is not bool:
        raise ValueError("Linux node legacy_runtime must be a boolean")
    if any(not canonical_path(value.get(key)) for key in PATH_KEYS):
        raise ValueError("Linux node profile contains a missing or unsafe path")
    if any(not isinstance(value.get(key), str)
           or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,127}", value[key])
           for key in IDENTITY_KEYS):
        raise ValueError("Linux node profile contains a missing or unsafe ID")
    if (not isinstance(value.get("executor_user"), str)
            or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value["executor_user"])
            or value["executor_user"] == "root"):
        raise ValueError("Linux node profile requires a dedicated non-root executor account")
    if (not isinstance(value.get("signer_principal"), str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}", value["signer_principal"])):
        raise ValueError("Linux node profile requires one exact signer principal")
    home = Path(value["home"])
    state = Path(value["state_dir"])
    projects = Path(value["projects_dir"])
    if any(path == home or not path.is_relative_to(home) for path in (state, projects)):
        raise ValueError("Linux node state and project directories must be below the executor home")
    for first, second in combinations((state, projects, home / ".ssh", home / ".codex"), 2):
        if first.is_relative_to(second) or second.is_relative_to(first):
            raise ValueError(f"Linux node directories must not overlap: {first} and {second}")
    if Path(value["verify_command"]).parent != Path(LIBEXEC):
        raise ValueError("Linux node verify command must be in the system helper directory")
    if Path(value["allowed_signers"]).parent not in {Path(LIBEXEC), Path("/etc/ai-link")}:
        raise ValueError("Linux node signer set must be in a system config or helper directory")
    if Path(value["install_marker"]).parent != Path("/etc/ai-link"):
        raise ValueError("Linux node marker must be in the system config directory")
    if any(Path(value[key]).is_relative_to(value["home"])
           for key in ("allowed_signers", "install_marker", "verify_command")):
        raise ValueError("Linux node system files cannot be inside the executor home")
    paths = {value[key] for key in PATH_KEYS}
    reserved = {ENDPOINT, COMMAND_PROFILE, VERIFIER_PROFILE, LOGIN_SHELL, CAPACITY, CATALOG, CAPABILITY, RESTORE,
                SLICE_PATH, f"{LIBEXEC}/install_profile.py", f"{LIBEXEC}/linux_install_profile.py"}
    if len(paths) != len(PATH_KEYS) or paths & reserved:
        raise ValueError("Linux node profile assigns conflicting installation paths")
    value["authorized_keys"] = value["home"] + "/.ssh/authorized_keys"
    value["test_marker"] = TEST_MARKER
    value["test_marker_text"] = TEST_MARKER_TEXT
    value["test_state"] = TEST_STATE
    if test_mode and "test_fixture" in value:
        fixture = value["test_fixture"]
        if (not isinstance(fixture, dict) or set(fixture) != {"test_marker", "test_marker_text", "test_state"}
                or any(not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", item)
                       or item in {".", ".."} for item in fixture.values())):
            raise ValueError("unsafe Linux node test fixture")
        value.update(fixture)
    return value


def extension_for(config, *, test_mode=False):
    if config.get("legacy_runtime") is not True:
        return None
    try:
        if INSTALLED_EXTENSION is None:
            path = HERE / "private" / SOURCE_EXTENSION
            # The checkout itself is trusted like the installer entry point.
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=directory)
                with os.fdopen(fd, "rb") as source:
                    info = os.fstat(fd)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or info.st_mode & 0o022 or info.st_uid not in (0, HERE.stat().st_uid)
                            or info.st_size > 128 * 1024):
                        raise ValueError("unsafe Linux node checkout extension")
                    data = source.read(128 * 1024 + 1)
                    if len(data) > 128 * 1024:
                        raise ValueError("Linux node checkout extension exceeds 128 KiB")
            finally:
                os.close(directory)
        else:
            path = HERE / INSTALLED_EXTENSION
            data = read_protected(path, test_mode=test_mode)
    except FileNotFoundError as error:
        raise ValueError("Linux node installation extension is unavailable") from error
    module = ModuleType(path.stem)
    module.__file__ = str(path)
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module


def sync_directory(fd):
    try:
        os.fsync(fd)
    except OSError as error:
        if error.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise


@contextmanager
def trusted_directory(root, name, uid, on_created=None):
    """Walk beneath the production or synthetic root, holding the parent fd."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    path = root
    try:
        for part in (None, *Path(name).parts[1:]):
            if part is not None:
                path = path / part
                try:
                    child = os.open(part, flags, dir_fd=fd)
                except FileNotFoundError:
                    if on_created is None:
                        raise
                    os.mkdir(part, 0o755, dir_fd=fd)
                    child = os.open(part, flags, dir_fd=fd)
                    try:
                        on_created(path)
                        sync_directory(fd)
                        os.fchmod(child, 0o755)
                        sync_directory(child)
                    except BaseException:
                        os.close(child)
                        raise
                os.close(fd)
                fd = child
            info = os.fstat(fd)
            if info.st_uid != uid or info.st_mode & 0o022:
                raise ValueError(f"unsafe system directory ownership/mode: {path}")
            if part is not None and not info.st_mode & 0o001:
                raise ValueError(f"system directory is not traversable by the executor: {path}")
        yield fd
    finally:
        os.close(fd)


def require_test_root(root: Path, config: dict) -> None:
    marker = root / config["test_marker"]
    if (not root.is_absolute() or root.resolve() == Path("/") or root.is_symlink()
            or marker.is_symlink() or not marker.is_file()
            or marker.read_text().strip() != config["test_marker_text"]):
        raise ValueError("unsafe Linux node test root")


class Refusal(RuntimeError):
    pass


def identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def mount_identity(fd: int) -> tuple[str, int]:
    # Linux mount IDs distinguish bind mounts that have the same st_dev.
    if sys.platform.startswith("linux"):
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
            for line in stream:
                field, _, value = line.partition(":")
                if field == "mnt_id":
                    return field, int(value)
        raise Refusal("state purge cannot prove the Linux mount boundary")
    return "st_dev", os.fstat(fd).st_dev


@contextmanager
def directory_fd(root: Path, path: Path, refusal: str, *, allow_missing=False,
                 mount_boundary: Path | None = None):
    if not root.is_absolute() or not path.is_relative_to(root) or ".." in path.parts:
        raise Refusal(f"{refusal}: unsafe path")
    component = root
    fd = os.open(root, DIRECTORY_FLAGS)
    mount = None
    try:
        for name in path.relative_to(root).parts:
            component /= name
            try:
                child = os.open(name, DIRECTORY_FLAGS, dir_fd=fd)
            except OSError as error:
                if allow_missing and isinstance(error, FileNotFoundError):
                    raise
                raise Refusal(f"{refusal}: cannot open {component}: {error.strerror}") from error
            os.close(fd)
            fd = child
            if component == mount_boundary:
                mount = mount_identity(fd)
            elif mount is not None and mount_identity(fd) != mount:
                raise Refusal(f"{refusal}: mount transition at {component}")
        yield fd
    finally:
        os.close(fd)


def file_version(info: os.stat_result | None) -> tuple | None:
    if info is None:
        return None
    return (*identity(info), info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def find_block(config: dict, keys: bytes) -> tuple[int, int]:
    begin, end = ((line + "\n").encode() for line in key_markers(config))
    if keys.count(begin) != 1 or keys.count(end) != 1:
        raise Refusal("managed authorized_keys block not exact")
    start, finish = keys.index(begin), keys.index(end)
    if (start and keys[start - 1:start] != b"\n") or finish <= start or keys[finish - 1:finish] != b"\n":
        raise Refusal("managed authorized_keys block not exact")
    return start, finish + len(end)


def read_authorized(parent: int, name: str, *, expected_uid: int | None = None) -> tuple[bytes, tuple]:
    """Read one stable authorized_keys file through an already-open parent."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Refusal("authorized_keys is not one regular file")
        if expected_uid is not None and (info.st_uid != expected_uid
                                         or stat.S_IMODE(info.st_mode) != 0o600):
            raise Refusal("installed authorized_keys metadata differs")
        if info.st_size > MAX_AUTHORIZED_KEYS:
            raise Refusal("authorized_keys unsafe/oversize")
        version = file_version(info)
        value = stream.read(MAX_AUTHORIZED_KEYS + 1)
        if file_version(os.fstat(fd)) != version or len(value) != info.st_size:
            raise Refusal("authorized_keys changed while reading")
    if len(value) > MAX_AUTHORIZED_KEYS or b"\0" in value:
        raise Refusal("authorized_keys unsafe/oversize")
    return value, version


def command_profile(config: dict) -> bytes:
    # These values are the exact installed identity and signer, including upgrades.
    value = {key: config[key] for key in COMMAND_KEYS}
    value["schema_version"] = 1
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def forced_options() -> str:
    return f'command="{ENDPOINT}",no-agent-forwarding,no-port-forwarding,no-pty,no-user-rc,restrict'


def key_markers(config: dict) -> tuple[str, str]:
    tag = config["authorized_key_tag"]
    return f"# {tag} begin", f"# {tag} end"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    parser.add_argument("--test-root", type=Path)
    args = parser.parse_args()
    try:
        test_mode = args.test_root is not None
        value = settings(args.profile, test_mode=test_mode)
        extension_for(value, test_mode=test_mode)
        if args.test_root is not None:
            require_test_root(args.test_root, value)
    except (OSError, ValueError) as error:
        parser.exit(78, f"Linux node profile: {error}\n")
    for key in ("executor_user", "home", "projects_dir", "state_dir", "verify_command",
                "test_state", "install_marker"):
        print(value[key])
    print(LOGIN_SHELL)
    print(SLICE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
