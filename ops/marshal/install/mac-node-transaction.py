"""Install the public, relay-free Mac without modifying a private installation."""

from __future__ import annotations

import argparse
import json
import os
from importlib.machinery import ModuleSpec
from pathlib import Path
import platform
import plistlib
import pwd
import re
import runpy
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
sys.path[:0] = [str(HERE), str(HERE.parent)]

from install_profile import PACKAGE_NAMES, PUBLIC_PACKAGE_FILES, package_use_reason, source_package, stamp_worker_package
__package__ = source_package(HERE.parent).name
__spec__ = ModuleSpec(f"{__package__}.{Path(__file__).stem}", globals().get("__loader__"))
from . import host_git
from .linux_node_catalog import MACOS_EXECUTOR as EXECUTOR, MACOS_EXECUTOR_HOME as HOME
from .node_add_protocol import InstallError, digest, json_bytes, parse_enrollment, receipt_bytes
from marshal_install import checked_transfer, parse_repo

shared = runpy.run_path(str(HERE / "pro-endpoint-transaction.py"))
Refusal = shared["Refusal"]
Transaction = shared["Transaction"]
read_file = shared["safe_existing_file"]
read_package = shared["safe_existing_package"]

PARENT = HOME.parent
RUNTIME = PARENT / "mac-runtime"
PACKAGE = RUNTIME / __package__
PACKAGES = {RUNTIME / name for name in PACKAGE_NAMES}
SIGNERS = RUNTIME / "remote-authority.allowed_signers"
WORKER = RUNTIME / "ai-link-codex-task"
VERIFIER = RUNTIME / "ai-link-verify-capability"
GATE = RUNTIME / "mac-node-gate"
MARKER = RUNTIME / "install.json"
JOURNAL = RUNTIME / ".endpoint-transaction.json"
LABEL = "com.ai-link.mac-node-recovery"
PLIST = Path("/Library/LaunchDaemons") / (LABEL + ".plist")
RECEIPT = Path("/private/var/lib/marshal-install/node-receipt.json")
TAG = "mac-node-owner"
SOURCE_WORKER = REPOSITORY / "ops/codex-worker/"
CAPACITY_SOURCE = REPOSITORY / "ops/codex-worker/codex-provider-capacity"
STATE = HOME / ".local/share/ai-link-codex"
PROJECTS = HOME / "projects"
CODEX = HOME / ".local/bin/codex"
BINARIES = (WORKER, VERIFIER, GATE, RUNTIME / "provider-capacity",
            RUNTIME / "ai-link-restore-bundle", RUNTIME / "ai-link-astra-admission")
FILES = (*BINARIES, SIGNERS, WORKER.with_suffix(".json"), VERIFIER.with_suffix(".json"), PLIST, RECEIPT)
DESTINATIONS = {*FILES, MARKER, *PACKAGES}


def replace_once(data, old, new):
    if data.count(old) != 1:
        raise Refusal("unsupported Codex worker generation for the relay-free macOS profile")
    return data.replace(old, new)


def worker_bytes(data, python):
    # Keep the shared worker state machine. Bind only the differences in this
    # installation: immutable helper paths, a raw signed packet and read-only
    # starts. Check every policy splice against the pinned worker generation.
    data = stamp_worker_package(data, PACKAGE.name)
    data = data.replace(b"/usr/local/libexec/ai-link", os.fsencode(RUNTIME))
    data = data.replace(b"/usr/local/lib/ai-link", os.fsencode(RUNTIME))
    data = data.replace(b"/usr/bin/python3", os.fsencode(python))
    data = replace_once(data, b'capacity_helper="$HOME/.local/libexec/ai-link-provider-capacity"',
                        b'capacity_helper="' + os.fsencode(RUNTIME / "provider-capacity") + b'"')
    data = replace_once(data, b'restore_bundle="$HOME/.local/bin/ai-link-restore-bundle"',
                        b'restore_bundle="' + os.fsencode(RUNTIME / "ai-link-restore-bundle") + b'"')
    data = replace_once(data, b'unset profile_data setting value', b'''unset profile_data setting value
export AI_LINK_PROVIDER_CAPACITY_LIMIT=1
export AI_LINK_PROVIDER_CAPACITY_CONFIG="/dev/null"
export AI_LINK_PROVIDER_CAPACITY_ROOT="$root/provider-capacity"''')
    data = replace_once(data, b'    mode="$7"; scope_sha="$8"; expected_identity="$9"',
                        b'''    mode="$7"; scope_sha="$8"; expected_identity="$9"
    [[ "$mode" == ask || "$mode" == review ]] || die "the named Mac accepts only ask and review" 65''')
    data = replace_once(data, b'    project_name="$2"; task="$3"; attempt="$4"; payload_sha="$5"; mode_flag="${6:-}"',
                        b'''    project_name="$2"; task="$3"; attempt="$4"; payload_sha="$5"; mode_flag="${6:-}"
    [[ "$mode_flag" != --write ]] || die "the named Mac accepts only read-only starts" 65''')
    start = b'      if [[ "$endpoint_platform" == linux ]]; then\n        # The Linux endpoint accepts only the signed raw packet.'
    data = replace_once(data, start, start.replace(b'[[ "$endpoint_platform" == linux ]]', b'true'))
    envelope = b'        if [[ "$endpoint_platform" == linux ]]; then\n          # An older coordinator may send a token-bearing managed envelope.'
    data = replace_once(data, envelope, envelope.replace(b'[[ "$endpoint_platform" == linux ]]', b'true'))
    return data


def interpreter(data, python):
    _, _, program = data.partition(b"\n")
    return b"#!" + os.fsencode(python) + b" -I\n" + program


def runtime_environment():
    return {"HOME": str(HOME), "USER": EXECUTOR, "LOGNAME": EXECUTOR,
            "CODEX_HOME": str(HOME / ".codex"), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "en_US.UTF-8"}


def as_executor(*args, input=None, capture_output=True, timeout=30):
    return subprocess.run(["/usr/bin/sudo", "-n", "-u", EXECUTOR, "--", "/usr/bin/env", "-i",
                           *(f"{key}={value}" for key, value in runtime_environment().items()), *args],
                          cwd="/", input=input, capture_output=capture_output, check=True, timeout=timeout,
                          stdin=subprocess.DEVNULL if input is None else None)


def executor():
    try:
        account = pwd.getpwnam(EXECUTOR)
    except KeyError:
        raise Refusal(f"provision the standard {EXECUTOR} executor with home {HOME} first") from None
    if (account.pw_uid < 501 or account.pw_gid != 20 or Path(account.pw_dir) != HOME
            or account.pw_shell not in {"/bin/bash", "/bin/zsh"}):
        raise Refusal("the executor must be a dedicated standard macOS account with the documented home and shell")
    groups = subprocess.check_output(["/usr/bin/id", "-Gn", EXECUTOR], text=True, timeout=10).split()
    if set(groups) & {"admin", "wheel"}:
        raise Refusal("the executor must have no admin or wheel membership")
    ensure_directory(HOME, account.pw_uid, account.pw_gid, create=False)
    return account


def ensure_directory(path, uid=0, gid=0, *, create=True):
    if path == Path("/"):
        return
    if path.parent != HOME and path != HOME:
        ensure_directory(path.parent, create=False)
    try:
        if create:
            mode = 0o755 if uid == 0 else 0o700
            path.mkdir(mode=mode)
            os.chown(path, uid, gid)
            path.chmod(mode)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise Refusal(f"unsafe directory {path}")


def prepare_inputs(repo):
    name, remote, commit = repo
    account = executor()
    # User repository and credentials are touched only as the executor.
    as_executor("/bin/mkdir", "-p", str(PROJECTS))
    check = str(PROJECTS / name)
    source = '''
import os, pathlib, stat, subprocess, sys, tempfile
checkout, remote, commit = sys.argv[1:]
checkout = pathlib.Path(checkout)
projects = checkout.parent.lstat()
if not stat.S_ISDIR(projects.st_mode) or projects.st_uid != os.getuid() or projects.st_mode & 0o022:
    sys.exit("expected an executor-owned projects directory without group or world write access")
git = ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]
if not os.path.lexists(checkout):
    with tempfile.TemporaryDirectory(prefix=".marshal-clone-", dir=checkout.parent) as stage:
        project = pathlib.Path(stage) / "project"
        subprocess.run([*git, "clone", "--no-checkout", "--", remote, project], check=True)
        subprocess.run([*git, "-C", project, "checkout", "--detach", commit], check=True)
        if not os.path.lexists(checkout):
            project.rename(checkout)
if checkout.is_symlink() or (checkout / ".git").is_symlink() or not (checkout / ".git").is_dir():
    sys.exit("expected a regular registered checkout")
'''
    helper = CODEX.with_name("codex-code-mode-host")
    if (CODEX.resolve().parent != helper.resolve().parent or not helper.is_file()):
        raise Refusal("install the matching Codex code-mode helper beside the executor's native Codex")
    architecture = platform.machine()
    as_executor("/usr/bin/lipo", str(CODEX), "-verify_arch", architecture)
    as_executor(str(CODEX), "--version")
    try:
        as_executor(str(CODEX), "login", "status")
    except subprocess.CalledProcessError:
        raise Refusal(f"authorize Codex headlessly under {EXECUTOR} with HOME={HOME}") from None
    as_executor(sys.executable, "-IB", "-c", source, check, remote, commit, timeout=300)
    # The enrollment source can live under a root-only directory. Pass the
    # reviewed helper bytes across the UID boundary, as for the clone check.
    program = Path(host_git.__file__).read_text(encoding="utf-8")
    for args, expected in (
        (["config", "--get", "remote.origin.url"], remote.encode() + b"\n"),
        (["rev-parse", "HEAD"], commit.encode() + b"\n"),
        (["status", "--porcelain", "--untracked-files=normal"], b""),
    ):
        if as_executor(sys.executable, "-IB", "-c", program, "--trusted", check, *args).stdout != expected:
            raise Refusal("project origin, base or cleanliness differs from enrollment")
    return account


def public_package(sources, uid):
    root = source_package(HERE.parent)
    # A sparse enrollment checkout omits private modules even though the
    # pinned Git tree still lists them. Use the same inventory from either
    # checkout so no private operator module reaches the public Mac.
    return {path.relative_to(root).as_posix(): sources.read(path, uid)
            for path in sources.blobs if root in path.parents and path.suffix == ".py"
            and path.relative_to(root).parts[0] != "private"}


def install_files(enrollment, receipt, repo, account):
    source_identity = shared["install_source_identity"](SimpleNamespace(
        repo_root=REPOSITORY, install_profile={"worker_source_dir": str(SOURCE_WORKER.relative_to(REPOSITORY))},
        test_mode=False,
    ))
    if source_identity["source_commit"] != enrollment.release_sha:
        raise Refusal("checkout does not match the enrolled release")
    sources = shared["ReleaseSources"](REPOSITORY, source_identity)
    uid = shared["invoking_uid"](SimpleNamespace(test_mode=False))
    package = public_package(sources, uid)
    if not PUBLIC_PACKAGE_FILES <= package.keys():
        raise Refusal("incomplete public Mac package in pinned release")
    for name, contents in package.items():
        compile(contents, name, "exec")
    python = Path(sys.executable).resolve(strict=True)
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(python)):
        raise Refusal("the installed Python executable path cannot contain spaces or shell punctuation")
    profile = json_bytes({
        "schema_version": 1, "host_id": enrollment.node_name,
        "endpoint_id": f"{enrollment.node_name}-ssh", "executor_user": EXECUTOR,
        "state_dir": str(STATE), "projects_dir": str(PROJECTS), "allowed_signers": str(SIGNERS),
        "signer_principal": f"ai-link-control:{enrollment.node_name}",
    })
    assets = {
        WORKER: worker_bytes(sources.read(SOURCE_WORKER / WORKER.name, uid), python),
        VERIFIER: interpreter(sources.read(SOURCE_WORKER / VERIFIER.name, uid)
                              .replace(b"/usr/local/libexec/ai-link", os.fsencode(RUNTIME)), python),
        GATE: b"#!" + os.fsencode(python) + b" -I\n" + sources.read(HERE / "mac-node-gate.py", uid),
        RUNTIME / "provider-capacity": interpreter(sources.read(CAPACITY_SOURCE, uid), python),
        RUNTIME / "ai-link-restore-bundle": interpreter(sources.read(SOURCE_WORKER / "ai-link-restore-bundle", uid), python),
        RUNTIME / "ai-link-astra-admission": sources.read(SOURCE_WORKER / "ai-link-astra-admission", uid)
        .replace(b"/usr/local/lib/ai-link", os.fsencode(RUNTIME))
        .replace(b"/usr/bin/python3", os.fsencode(python)),
        WORKER.with_suffix(".json"): profile,
        VERIFIER.with_suffix(".json"): profile,
        SIGNERS: enrollment.signers,
        PLIST: plistlib.dumps({
            "Label": LABEL, "UserName": EXECUTOR, "WorkingDirectory": str(HOME),
            "EnvironmentVariables": runtime_environment(),
            "ProgramArguments": [str(WORKER), "recover-attempts"], "RunAtLoad": True,
            "StartInterval": 60, "ProcessType": "Background",
        }),
        RECEIPT: receipt,
    }
    for path in (WORKER, RUNTIME / "ai-link-astra-admission"):
        subprocess.run(["/bin/bash", "-n"], input=assets[path], check=True, timeout=10)
    for path in set(BINARIES) - {WORKER, RUNTIME / "ai-link-astra-admission"}:
        compile(assets[path], str(path), "exec")

    key_type, blob = shared["parse_transport_key"](enrollment.transport)
    line = shared["forced_entry"](key_type, blob, TAG).replace(os.fsencode(shared["ENDPOINT"]), os.fsencode(GATE))
    binding = {"node": enrollment.node_name, "host": enrollment.host, "port": enrollment.port,
               "uid": account.pw_uid, "project": list(repo), "signer": digest(enrollment.signers),
               "authorized": line.decode("ascii")}
    marker = json_bytes({"schema_version": 1, "binding": binding,
                         "files": {str(path): digest(data) for path, data in assets.items()},
                         "package": {name: digest(data) for name, data in package.items()}})
    return binding, assets, package, marker


def key_update(operation, line):
    # Run the dedicated home mutation under its UID. The runtime marker is
    # root-owned, so the key and binaries remain independently verifiable.
    import inspect
    names = ("inspect_authorized", "add_authorized", "remove_authorized")
    source = """
import os, stat, sys, tempfile
from pathlib import Path
class Refusal(ValueError):
    pass
MAX_AUTHORIZED_KEYS = 1024 * 1024
ENDPOINT = Path(sys.argv[1])
"""
    source += "\n".join(inspect.getsource(shared[name]) for name in names)
    source += '''
operation, desired = sys.argv[2:]
desired = desired.encode("ascii")
blob = desired.split()[-2].decode("ascii")
home = Path.home()
keys = home / ".ssh"
target = keys / "authorized_keys"
if not os.path.lexists(keys) and operation == "remove":
    sys.exit(0)
keys.mkdir(mode=0o700, exist_ok=True)
info = keys.lstat()
if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
    sys.exit("unsafe executor .ssh directory")
try:
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except FileNotFoundError:
    old = b""
else:
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            sys.exit("unsafe executor authorized_keys")
        old = stream.read(MAX_AUTHORIZED_KEYS + 1)
if operation=="check":
    count, _ = inspect_authorized(old, desired, blob)
    print(count)
else:
    update = add_authorized if operation == "add" else remove_authorized
    new = update(old, desired, blob)
    if new != old:
        with tempfile.NamedTemporaryFile(dir=keys, prefix=".marshal-keys-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(new)
                stream.flush()
                os.fsync(stream.fileno())
                temporary.replace(target)
            finally:
                temporary.unlink(missing_ok=True)
'''
    return as_executor(sys.executable, "-IB", "-c", source, str(GATE), operation, line).stdout


def launch(action, *, check=True):
    args = {"bootstrap": ("system", str(PLIST)),
            "bootout": (f"system/{LABEL}",),
            "print": (f"system/{LABEL}",)}
    return subprocess.run(["/bin/launchctl", action, *args[action]],
                          capture_output=True, check=check, timeout=30).returncode == 0


def mode(path):
    return 0o755 if path in BINARIES else 0o644


def read_current():
    marker = read_file(MARKER, 0, 0, 0o644)
    files = {path: read_file(path, 0, 0, mode(path)) for path in FILES}
    packages = {path.name: data for path in PACKAGES
                if (data := read_package(path, 0, 0)) is not None}
    if marker is None:
        if any(data is not None for data in files.values()) or packages:
            raise Refusal("existing Mac runtime files lack the named installation receipt")
        return None, files, packages
    fields = json.loads(marker)
    active = fields.get("active_package", "ai_link")
    if active not in PACKAGE_NAMES:
        raise Refusal(f"unsupported package in Mac installation receipt: {active}")
    expected = {**fields.get("retained_packages", {}), active: fields.get("package")}
    observed = {name: {file: digest(data) for file, data in tree.items()} for name, tree in packages.items()}
    if (fields.get("schema_version") != 1 or fields.get("files") !=
            {str(path): digest(data) for path, data in files.items() if data is not None}
            or expected != observed
            or not isinstance(fields.get("binding"), dict)):
        raise Refusal("the installed Mac runtime differs from its receipt")
    return fields, files, packages


def check_idle():
    health = json.loads(as_executor(str(WORKER), "health").stdout)
    pending_attempts = """
import pathlib, sys
tasks = pathlib.Path(sys.argv[1])
for attempt in tasks.glob("*/attempt-*"):
    if ((attempt / "acceptance.json").is_file() and not (attempt / "meta.json").is_file()
            or (attempt / "start.ready").is_file() and not (attempt / "meta.json").is_file()
            and not (attempt / "start.failed").is_file()):
        sys.exit(f"pending attempt {attempt.parent.name}/{attempt.name}")
"""
    try:
        as_executor(sys.executable, "-IB", "-c", pending_attempts, str(STATE / "tasks"))
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or b"").decode(errors="replace").strip()
        raise Refusal(f"wait for the pending Mac task to finish before changing the installation: {detail}") from None
    if health.get("busy") is not False:
        raise Refusal("Mac worker health reports occupied capacity")


def install(arguments):
    repo = parse_repo(arguments.repo)
    enrollment_raw = checked_transfer(arguments.enrollment, arguments.enrollment_sha256)
    enrollment = parse_enrollment(enrollment_raw)
    if enrollment.node_name is None or enrollment.platform != "macos":
        raise Refusal("a named macOS enrollment is required")
    receipt = receipt_bytes(enrollment.host, enrollment.port, arguments.host_key.read_bytes(),
                            node_name=enrollment.node_name, release_sha=enrollment.release_sha,
                            enrollment_sha=digest(enrollment_raw), platform="macos")
    account = executor()
    binding, assets, package, marker = install_files(enrollment, receipt, repo, account)
    installed, old_files, old_packages = read_current()
    retained = {name: {file: digest(data) for file, data in tree.items()}
                for name, tree in old_packages.items() if name != PACKAGE.name}
    cleanup = (installed is not None and installed.get("active_package") == PACKAGE.name == "fleet_marshal"
               and "ai_link" in retained)
    if installed is not None and installed["binding"] != binding:
        raise Refusal("existing installation binds a different Mac node, executor, project or key")
    prepare_inputs(repo)
    line = binding["authorized"]
    already_authorized = key_update("check", line).strip() == b"1"
    loaded = launch("print", check=False)
    exact = (installed is not None and old_files == assets and old_packages.get(PACKAGE.name) == package
             and installed.get("active_package", "ai_link") == PACKAGE.name)
    ready = exact and loaded and already_authorized
    if ready and not cleanup:
        print("Named Mac is already installed.")
        return
    if loaded and installed is None:
        raise Refusal("a launchd service already uses the recovery label")
    transaction = Transaction(JOURNAL, DESTINATIONS, PACKAGES, transaction_tag=TAG)
    stopped = started = key_changed = False
    try:
        if already_authorized:
            key_update("remove", line)
            key_changed = True
        if ready:
            # Admission is closed. A busy worker postpones an optional cleanup.
            try:
                check_idle()
            except (OSError, ValueError, Refusal, subprocess.SubprocessError) as error:
                print(f"Retaining ai_link: {error}", file=sys.stderr)
                key_update("add", line)
                return
        elif installed is not None:
            check_idle()
        if loaded and not ready:
            launch("bootout")
            stopped = True
        activation_us = (installed.get("package_activation_us") if installed and
                         installed.get("active_package") == PACKAGE.name else None)
        if type(activation_us) is not int or not 0 < activation_us <= time.time_ns() // 1_000:
            activation_us = None
        if cleanup:
            old = RUNTIME / "ai_link"
            if activation_us is not None:
                reason = package_use_reason(old, activation_us)
            else:
                reason = "preceding receipt lacks a valid fleet_marshal activation time"
            if not reason:
                reason = transaction.retire_package(old, activation_us)
                if not reason:
                    del retained["ai_link"]
            if reason:
                print(f"Retaining {old}: {reason}", file=sys.stderr)
        if old_packages.get(PACKAGE.name) != package:
            transaction.activate(transaction.stage_package(PACKAGE, package, 0, 0), PACKAGE, kind="directory")
        for path, data in assets.items():
            if read_file(path, 0, 0, mode(path)) != data:
                transaction.activate(transaction.stage(path, data, 0, 0, mode(path)), path)
        fields = {**json.loads(marker), "active_package": PACKAGE.name, "retained_packages": retained}
        if PACKAGE.name == "fleet_marshal":
            fields["package_activation_us"] = activation_us or time.time_ns() // 1_000
        marker = json_bytes(fields)
        if read_file(MARKER, 0, 0, mode(MARKER)) != marker:
            transaction.activate(transaction.stage(MARKER, marker, 0, 0, mode(MARKER)), MARKER)
        if not ready:
            check_idle()
        if not loaded or stopped:
            launch("bootstrap")
            started = True
        if not launch("print", check=False):
            raise Refusal("launchd did not load the Mac recovery job")
        key_update("add", line)
        transaction.commit()
    except BaseException:
        key_update("remove", line)
        if started:
            launch("bootout", check=False)
        transaction.rollback()
        if stopped:
            launch("bootstrap")
        if key_changed:
            key_update("add", line)
        raise
    print("Named Mac installed with the one-task, read-only executor and launchd recovery.")


def uninstall():
    installed, files, packages = read_current()
    if installed is None:
        print("Named Mac is already uninstalled.")
        return
    if installed["binding"].get("uid") != executor().pw_uid:
        raise Refusal("the Mac executor UID changed since installation")
    line = installed["binding"]["authorized"]
    already_authorized = key_update("check", line).strip() == b"1"
    transaction = Transaction(JOURNAL, DESTINATIONS, PACKAGES, transaction_tag=TAG)
    stopped = False
    try:
        key_update("remove", line)
        check_idle()
        if launch("print", check=False):
            launch("bootout")
            stopped = True
        for path, data in files.items():
            if data is not None:
                transaction.remove(path)
        for name in packages:
            transaction.remove(RUNTIME / name, kind="directory")
        transaction.remove(MARKER)
        transaction.commit()
    except BaseException:
        transaction.rollback()
        if stopped:
            launch("bootstrap")
        if already_authorized:
            key_update("add", line)
        raise
    print("Named Mac endpoint removed. Executor, Codex auth, projects and task results preserved.")


def recover_installation():
    if not JOURNAL.exists():
        return
    previous = read_file(MARKER, 0, 0, 0o644)
    Transaction.recover(JOURNAL, DESTINATIONS, PACKAGES, TAG)
    installed, _, _ = read_current()
    if installed is not None:
        if not launch("print", check=False):
            launch("bootstrap")
        key_update("add", installed["binding"]["authorized"])
    elif previous is not None:
        # Initial install died after staging its marker or opening admission.
        if launch("print", check=False):
            launch("bootout")
        key_update("remove", json.loads(previous)["binding"]["authorized"])


def describe_failure(error):
    """Name the failed program, its verb and exit status without its environment."""
    command = [str(part) for part in (getattr(error, "cmd", None) or ())]
    if command[:1] == ["/usr/bin/sudo"] and "/usr/bin/env" in command:
        command = command[command.index("/usr/bin/env") + 1:]
        command = [part for part in command if part != "-i" and "=" not in part.split("/")[0]]
    name = " ".join(Path(part).name if index == 0 else part
                    for index, part in enumerate(command[:2]) if not part.startswith("--"))
    status = getattr(error, "returncode", None)
    stderr = getattr(error, "stderr", None) or b""
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", "replace")
    last = next((line.strip() for line in reversed(stderr.splitlines()) if line.strip()), "")
    detail = f"{name or 'helper'} failed" + (" (timeout)" if status is None else f" (exit {status})")
    return detail + (f": {last[:200]}" if last else "")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    install_command = commands.add_parser("install")
    install_command.add_argument("--enrollment", type=Path, required=True)
    install_command.add_argument("--enrollment-sha256", required=True)
    install_command.add_argument("--repo", required=True)
    install_command.add_argument("--yes", action="store_true", required=True)
    install_command.add_argument("--host-key", type=Path, default=Path("/etc/ssh/ssh_host_ed25519_key.pub"))
    commands.add_parser("uninstall")
    arguments = parser.parse_args()
    try:
        if os.geteuid() or platform.system() != "Darwin" or platform.machine() not in {"x86_64", "arm64"}:
            raise Refusal("installation requires root on native arm64 or x86_64 macOS")
        if arguments.operation == "uninstall" and not RUNTIME.exists():
            print("Named Mac is already uninstalled.")
            return 0
        ensure_directory(PARENT, create=False)
        ensure_directory(RUNTIME)
        ensure_directory(PLIST.parent, create=False)
        ensure_directory(RECEIPT.parent.parent)
        ensure_directory(RECEIPT.parent)
        with shared["transaction_lock"](RUNTIME):
            recover_installation()
            if arguments.operation == "install":
                install(arguments)
            else:
                uninstall()
    except (OSError, Refusal, InstallError, ValueError, subprocess.SubprocessError) as error:
        detail = describe_failure(error) if isinstance(error, subprocess.SubprocessError) else str(error)
        print(f"named Mac installer: {detail}", file=sys.stderr)
        return 78
    return 0


if __name__ == "__main__":
    sys.exit(main())
