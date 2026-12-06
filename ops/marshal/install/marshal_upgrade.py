"""Upgrade a public legacy installation or restore its saved generation."""

import argparse
from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

from install_profile import load_profile, verify_retained_package
from marshal_install import (
    ETC, HERE, NODE_ADD_RELEASE, RELEASE, RUNTIME, STATE_DIR, InstallError, Installer,
    Parser, atomic_file, checked_transfer, digest, exists, json_bytes, locked_state, protect_dir,
    put_file, read_file, run_command,
)
from linux_install_profile import CAPACITY, VERIFIER_PROFILE, settings as linux_settings
from marshal_node_add import locked as enrollment_lock
from fleet_marshal.linux_node_catalog import CATALOG_PATH, LEGACY_HOST, catalog_document, load_linux_nodes
from fleet_marshal.node_add_protocol import parse_enrollment
from fleet_marshal.node_add_release import build_release

LIB = NODE_ADD_RELEASE.parent
FLEET = LIB / "fleet_marshal"
JOURNAL = Path("/var/lib/ai-link/control.sqlite3")
RECEIPT = JOURNAL.with_name("install-receipt.json")
INVENTORY = RUNTIME / "inventory.json"
REGISTRY = RUNTIME / "registry.json"
LANES = RUNTIME / "served-lanes.json"
ENROLLMENT_STATE = STATE_DIR / "node-add"
NODE_ADD_CONFIG = ETC / "node-add.json"
SERVICE = "ai-link-control.service"
RUNNER = "ai-link-runner.service"
UNITS = (
    RUNNER, "ai-link-model-report.timer", "ai-link-owner.socket", "ai-link-blob.socket",
    "ai-link-owner.service", "ai-link-blob.service", SERVICE,
)
EXECUTABLE_ROOTS = tuple(map(Path, (
    "/usr/local/bin", "/usr/local/lib/ai-link", "/usr/local/libexec/ai-link",
    "/etc/systemd/system", "/usr/lib/tmpfiles.d", "/etc/sudoers.d",
)))


def control_artifacts(receipt):
    # Take the installed system footprint from the old receipt. Keys and
    # account-writable files are outside this transaction.
    files = {Path(name) for name in receipt["files"]}
    system = {path for path in files if any(parent in path.parents for parent in EXECUTABLE_ROOTS)
              and LIB / "ai_link" not in path.parents}
    return system | {
        FLEET, RECEIPT, REGISTRY, INVENTORY, LANES, CATALOG_PATH, NODE_ADD_CONFIG,
        NODE_ADD_RELEASE, LIB / "marshal_node_add.py",
        Path("/usr/local/libexec/ai-link/node_profile.py"),
        *(RUNTIME / name for name in ("deployment.json", "roles.json", "config.json", "runner.json")),
        *(RUNTIME / "transports" / name for name in
          ("ai-link-linux-node-transport.json", "ai-link-linux-node-ssh.json")),
    }


def node_artifacts(marker, document):
    sources = {Path(name) for name in document["source_hashes"]}
    # The old package is retained in place by the Linux installer.
    return {p for p in sources if LIB / "ai_link" not in p.parents and FLEET not in p.parents} | {
        marker, FLEET, Path(VERIFIER_PROFILE),
    }


def safe_artifact(path, root):
    if not path.is_absolute() or ".." in path.parts or root not in path.parents:
        raise InstallError(f"Invalid maintenance artifact: {path}", 78)
    for parent in reversed(path.parents):
        if parent != root and root not in parent.parents:
            continue
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022):
            raise InstallError(f"Unsafe maintenance artifact parent: {parent}", 78)
    if not exists(path):
        return False
    entries = [path, *path.rglob("*")] if path.is_dir() and not path.is_symlink() else [path]
    for entry in entries:
        info = entry.lstat()
        if (info.st_uid != os.geteuid() or info.st_mode & 0o022
                or not (stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1))):
            raise InstallError(f"Unsafe maintenance artifact: {entry}", 78)
    return True


# The first public release wrote these root:root although its own manifest
# names the ai-link group, and both releases' verifiers enforce it. Upgrade
# and rollback leave them in the manifest's group.
INVENTORY_GROUP_FILES = (RUNTIME / "inventory.json", RUNTIME / "node-identity-floor.json")


def adopt_inventory_group():
    import grp
    group = grp.getgrnam("ai-link").gr_gid
    for path in INVENTORY_GROUP_FILES:
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            continue
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0:
                raise InstallError(f"Unexpected installed inventory file: {path}", 78)
            if info.st_gid == group:
                continue
            if info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o644:
                raise InstallError(f"Unexpected owner or mode on {path}. Review it before upgrading.", 78)
            os.fchown(descriptor, 0, group)
        finally:
            os.close(descriptor)


class Snapshot:
    """A protected copy of installed files, including absent paths."""

    def __init__(self, directory, root=Path("/")):
        self.directory = directory
        self.root = root
        protect_dir(directory, 0o700, exact=True)
        self.entries = json.loads(read_file(directory / "files.json", 0o600))

    @classmethod
    def capture(cls, destination, paths, *, root=Path("/")):
        with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".marshal-") as temporary:
            staged = Path(temporary) / "snapshot"
            staged.mkdir(mode=0o700)
            entries = {}
            for index, path in enumerate(sorted(paths)):
                if path == RECEIPT:
                    # The broker owns the receipt's parent. Pin its directory
                    # and read only the root-owned single-link receipt.
                    entry = str(index)
                    put_file(staged / entry, control_receipt())
                else:
                    entry = str(index) if safe_artifact(path, root) else None
                    if entry is not None:
                        copy_artifact(path, staged / entry)
                entries[str(path)] = entry
            put_file(staged / "files.json", json_bytes(entries))
            os.rename(staged, destination)
        return cls(destination, root)

    def apply(self, *, skip=()):
        # Stage on the same filesystem as the destination and preserve
        # ownership, modes and bytes of each managed path.
        exchange = runpy.run_path(str(HERE / "atomic-install.py"))["_rename_exchange"]
        for name, entry in self.entries.items():
            destination = Path(name)
            if destination in skip:
                continue
            if destination == RECEIPT:
                control_receipt(read_file(self.directory / entry, 0o600))
                continue
            present = safe_artifact(destination, self.root)
            with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".marshal-") as temporary:
                staged = Path(temporary) / "artifact"
                if entry is not None:
                    source = self.directory / entry
                    if not safe_artifact(source, self.root):
                        raise InstallError(f"Missing snapshot artifact: {source}", 78)
                    copy_artifact(source, staged)
                    if present and (staged.is_dir() or destination.is_dir()):
                        exchange(staged, destination)
                    else:
                        os.replace(staged, destination)
                elif present:
                    os.rename(destination, staged)


def control_receipt(data=None):
    """Read or replace the install receipt using the broker directory FD."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(RECEIPT.parent, directory_flags)
    try:
        if data is None:
            with os.fdopen(os.open(RECEIPT.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                                   dir_fd=parent), "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644
                        or info.st_size > 16 * 1024 * 1024):
                    raise InstallError("Unsafe coordinator install receipt.", 78)
                return stream.read(16 * 1024 * 1024 + 1)
        staging = ".marshal-receipt-" + uuid.uuid4().hex
        os.mkdir(staging, 0o700, dir_fd=parent)
        try:
            directory = os.open(staging, directory_flags, dir_fd=parent)
            try:
                info = os.fstat(directory)
                if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
                    raise InstallError("Unsafe receipt staging directory.", 78)
                fd = os.open("receipt", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o644, dir_fd=directory)
                try:
                    with os.fdopen(fd, "wb") as stream:
                        os.fchown(stream.fileno(), 0, 0)
                        os.fchmod(stream.fileno(), 0o644)
                        stream.write(data)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace("receipt", RECEIPT.name, src_dir_fd=directory, dst_dir_fd=parent)
                    os.fsync(parent)
                finally:
                    try:
                        os.unlink("receipt", dir_fd=directory)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(directory)
        finally:
            os.rmdir(staging, dir_fd=parent)
    finally:
        os.close(parent)


def copy_artifact(source, destination):
    # GNU cp preserves owners as well as mode and bytes. Paths have already
    # been verified to contain only root-controlled directories and files.
    subprocess.run(["cp", "-a", "--", str(source), str(destination)], check=True)


class RecoveryError(RuntimeError):
    pass


@contextmanager
def reversible(before, *, quiesce=lambda: None):
    try:
        yield
    except BaseException:
        try:
            quiesce()
            before.apply()
        except (InstallError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            raise RecoveryError(f"Could not restore {before.directory}: {error}") from error
        shutil.rmtree(before.directory)
        raise


class Maintenance(Installer):
    def call(self, command, remedy, *, user=None, input=None, code=None):
        # The lower-level diagnostic includes the task ID on a busy refusal.
        def showing_errors(args, *, input):
            result = self.run(args, input=input)
            if result.returncode and result.stderr:
                print(os.fsdecode(result.stderr).rstrip(), file=sys.stderr)
            return result

        return Installer(showing_errors, self.directory).call(
            command, remedy, user=user, input=input, code=code,
        )

    def active(self, units):
        return tuple(unit for unit in units if
                     self.run(["systemctl", "is-active", "--quiet", unit], input=None).returncode == 0)

    def replay(self, scripts=HERE, *, idle=True):
        args = ["--require-idle"] if idle else []
        self.call([sys.executable, "-B", scripts / "verify-ai-link-control.py", "--journal", JOURNAL, *args],
                  "Check the task journal before retrying.")

    @contextmanager
    def frozen_control(self, *, recovering=False):
        self.replay()
        active = self.active(UNITS)
        if SERVICE not in active and not recovering:
            raise InstallError("Start the installed control service before maintenance.", 78)
        try:
            self.systemctl("stop", "ai-link-owner.socket", "ai-link-owner.service")
            self.replay()
            self.systemctl("stop", RUNNER)
            self.systemctl("stop", *UNITS[1:])
            # Catch any submission that arrived before the final writer stopped.
            self.replay()
            yield active
        except RecoveryError:
            raise
        except BaseException:
            self.systemctl("daemon-reload")
            if active:
                self.systemctl("start", *reversed(active))
            raise

    def resume(self, active, *, verify=None):
        self.systemctl("daemon-reload")
        self.systemctl("start", *(unit for unit in reversed(active) if unit != RUNNER))
        if verify:
            self.call(verify, "Check the restored installation before starting the runner.")
        if RUNNER in active:
            self.systemctl("start", RUNNER)

    def coordinator_upgrade(self, state, directory, source):
        profile = ETC / "coordinator-install.json"
        config = load_profile(profile, "coordinator")
        receipt = json.loads(control_receipt())
        if (not state.get("coordinator_installed") or not state.get("inventory_activated")
                or not state.get("node_connection") or config.get("private_module")
                or exists(CATALOG_PATH) or exists(FLEET)
                or receipt.get("source_commit") != state["coordinator"]["source"]):
            raise InstallError("Expected a completed public legacy coordinator installation.", 78)
        if exists(RUNTIME / "inventory-activation.json"):
            raise InstallError("Resolve the pending inventory activation before upgrading.", 78)
        nodes = load_linux_nodes()
        if set(nodes) != {LEGACY_HOST} or nodes[LEGACY_HOST].ssh != config.get("linux_node"):
            raise InstallError("The saved profile and installed legacy Linux route differ.", 78)
        if not verify_retained_package(LIB / "ai_link", receipt, str(LIB / "ai_link")):
            raise InstallError("The legacy coordinator package does not match its install receipt.", 78)
        # Existing keys must be present so the lower-level installer cannot
        # generate substitutes for this installation.
        for path in (self.directory / "mac-agent.pub", RUNTIME / "agent-capability.key",
                     RUNTIME / "remote-signing-keys/linux-node.ed25519",
                     RUNTIME / "remote-signing-keys/mac-node.ed25519",
                     Path(config["linux_node"]["identity"]), Path(config["linux_node"]["known_hosts"])):
            if not path.is_file() or path.is_symlink():
                raise InstallError(f"Missing installed key or pin: {path}", 78)
        self.replay()
        payload = build_release(RELEASE, source)
        # Preserve the running registry even if its reviewed install input has
        # since changed. The lower-level installer loads it before replacing it.
        config["registry_source"] = str(REGISTRY)
        with self.frozen_control() as active, tempfile.TemporaryDirectory(dir=directory) as temporary:
            prepared = Path(temporary) / profile.name
            put_file(prepared, json_bytes(config))
            old = Snapshot.capture(directory / "legacy", control_artifacts(receipt))
            with reversible(old, quiesce=lambda: self.systemctl("stop", *UNITS)):
                put_file(CATALOG_PATH, json_bytes(catalog_document(nodes)), 0o644)
                put_file(NODE_ADD_RELEASE, payload, 0o644)
                put_file(NODE_ADD_CONFIG, json_bytes({
                    "release": str(NODE_ADD_RELEASE), "release_sha": source,
                    "release_sha256": digest(payload), "repo": state["coordinator"]["repo"],
                }), 0o644)
                adopt_inventory_group()
                self.script("install-ai-link-coordinator", "--profile", prepared,
                            "--mac-agent-public-key", self.directory / "mac-agent.pub",
                            "--allow-divergent-source", remedy="Check the installer diagnostic above.")
                self.resume(active)

    def coordinator_rollback(self, state, directory, previous):
        old_source = previous / "ops/ai-link/install"
        git = ["git", "-C", previous]
        remedy = "Provide the original clean public release checkout with --from."
        if (self.call([*git, "rev-parse", "--show-toplevel"], remedy).strip() != os.fsencode(previous)
                or self.call([*git, "rev-parse", "HEAD"], remedy).decode().strip() != state["coordinator"]["source"]
                or self.call([*git, "status", "--porcelain", "--untracked-files=all", "--ignored=matching"], remedy)
                or not (old_source.parent / "ai_link").is_dir()):
            raise InstallError(remedy, 78)
        if exists(RUNTIME / "inventory-activation.json") or exists(ENROLLMENT_STATE / "pending-catalog.json"):
            raise InstallError("Finish the pending inventory or node enrollment transaction before rollback.", 78)
        old = Snapshot(directory / "legacy")
        with self.frozen_control(recovering=True) as active:
            self.replay(old_source, idle=False)
            current = self.current_snapshot(directory, old)
            with reversible(current, quiesce=lambda: self.systemctl("stop", *UNITS)):
                # Installed executor-home wrappers can still import the new
                # package. System entry points switch back to the old package.
                old.apply(skip={FLEET})
                # Restoring the preimage brings back the first release's
                # root group, which that release's own manifest refuses.
                adopt_inventory_group()
                backends = (SERVICE, "ai-link-owner.socket", "ai-link-blob.socket", "ai-link-model-report.timer")
                running = tuple(dict.fromkeys((*backends, *active)))
                self.resume(running, verify=[sys.executable, "-B", old_source / "verify-ai-link-control.py",
                                             "--profile", ETC / "coordinator-install.json"])

    @staticmethod
    def current_snapshot(directory, old):
        path = directory / "current"
        if exists(path):
            # An interrupted rollback can continue from the same preimage.
            return Snapshot(path)
        return Snapshot.capture(path, map(Path, old.entries))

    def node(self, action, state, directory, enrollment_path=None):
        profile = ETC / "linux-node-install.json"
        config = linux_settings(profile)
        marker = Path(config["install_marker"])
        installed = json.loads(read_file(marker, 0o600))
        if (not state.get("node_installed") or config["host_id"] != LEGACY_HOST
                or config.get("private_module") or installed.get("uninstall_phase")
                or installed.get("uninstall_purge_state")):
            raise InstallError("Expected a completed public legacy Linux installation.", 78)
        verify = [config["verify_command"], "--profile", profile]
        self.idle_node(config)
        if action == "rollback":
            old = Snapshot(directory / "legacy")
            current = self.current_snapshot(directory, old)
            with reversible(current):
                old.apply()
                # Codex can renew auth between releases. Bind the old
                # verifier to the current metadata without opening auth.json.
                meta = runpy.run_path(str(HERE / "verify-ai-link-linux-node.py"))["meta"]
                restored = json.loads(read_file(marker, 0o600))
                restored["auth_preservation"] = meta(Path(config["home"]) / ".codex/auth.json")
                atomic_file(marker, json_bytes(restored), 0o600, replace=True)
                self.call(verify, "The old endpoint failed verification.")
            return
        if installed.get("active_package", "ai_link") != "ai_link" or exists(FLEET):
            raise InstallError("Expected the original Linux endpoint package.", 78)
        raw = checked_transfer(enrollment_path, state["node"]["enrollment"])
        enrollment = parse_enrollment(raw)
        if enrollment.node_name is not None or enrollment.platform != "linux":
            raise InstallError("Expected the original legacy Linux enrollment.", 78)
        old = Snapshot.capture(directory / "legacy", node_artifacts(marker, installed))
        with reversible(old), tempfile.TemporaryDirectory(dir=directory) as temporary:
            temp = Path(temporary)
            worker = self.worker_source()
            bundle = temp / "bundle.tar"
            bundle_hash = self.script("build-linux-source-bundle.py", bundle, "--worker-source", worker,
                                      "--capacity-source", worker / "codex-provider-capacity",
                                      "--profile", profile, remedy="Check the release worker sources.").decode().strip()
            allowed, key = temp / "allowed_signers", temp / "transport.pub"
            put_file(allowed, enrollment.signers)
            put_file(key, enrollment.transport)
            self.idle_node(config)
            self.script("install-ai-link-linux-node", "--profile", profile, "--bundle", bundle,
                        "--bundle-sha256", bundle_hash, "--allowed-signers", allowed,
                        "--allowed-signers-sha256", digest(enrollment.signers), "--transport-public-key", key,
                        "--transport-public-key-sha256", digest(enrollment.transport),
                        remedy="Check the endpoint installer diagnostic above.")

    def idle_node(self, config):
        # The administrator pauses the only submitting runner on the
        # coordinator. Also refuse orphaned or still-draining provider tasks.
        from pwd import getpwnam
        uid = getpwnam(config["executor_user"]).pw_uid
        status = json.loads(self.call([
            "/usr/bin/env", f"AI_LINK_PROVIDER_CAPACITY_ROOT={config['state_dir']}/provider-capacity",
            "AI_LINK_PROVIDER_CAPACITY_LIMIT=1", CAPACITY, "status", "--json",
        ], "Check the Linux executor's task capacity.", user=config["executor_user"]))
        active = [lease["owner"] for lease in status["leases"]] + status["waiting"]
        tasks = set()
        for owner in active:
            match = re.search(r"task-[0-9a-f-]{36}", owner)
            tasks.add(match[0] if match else "unknown task ID")
        for process in Path("/proc").iterdir():
            if not process.name.isdecimal():
                continue
            try:
                if process.stat().st_uid == uid:
                    for argument in (process / "cmdline").read_bytes().split(b"\0"):
                        if re.fullmatch(rb"task-[0-9a-f-]{36}", argument):
                            tasks.add(argument.decode())
            except (ProcessLookupError, FileNotFoundError):
                continue
        if tasks:
            raise InstallError("Tasks must finish before changing the endpoint: " + ", ".join(sorted(tasks)), 78)


def main(argv=None):
    parser = Parser(prog="marshal")
    parser.add_argument("action", choices=("upgrade", "rollback"))
    parser.add_argument("role", choices=("coordinator", "node"))
    parser.add_argument("--from", dest="previous", type=Path)
    parser.add_argument("--enrollment", type=Path)
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if bool(args.previous) != (args.action == "rollback" and args.role == "coordinator"):
        parser.error("--from ORIGINAL_CHECKOUT is required only for coordinator rollback")
    if bool(args.enrollment) != ((args.action, args.role) == ("upgrade", "node")):
        parser.error("--enrollment ORIGINAL_ARCHIVE is required only for Linux node upgrade")
    print(f"Fleet Marshal {args.action}: {args.role}. Keep the installed task data and credentials.", flush=True)
    if args.dry_run:
        return 0
    try:
        if os.geteuid() != 0 or not args.yes or not Path("/run/systemd/system").is_dir():
            raise InstallError("Run as root on the installed Linux system with --yes.", 78)
        installer = Maintenance(run_command, STATE_DIR)
        source = installer.release_commit()
        with locked_state(STATE_DIR) as state:
            directory = STATE_DIR / "upgrade"
            protect_dir(directory, 0o700, exact=True)
            # Use the same lock as node add, including the first enrollment.
            if args.role == "coordinator":
                protect_dir(ENROLLMENT_STATE, 0o700, exact=True)
            with enrollment_lock(ENROLLMENT_STATE) if args.role == "coordinator" else nullcontext():
                perform(installer, args, state.data, directory, source)
        return 0
    except (InstallError, OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Fleet Marshal: {error}", file=sys.stderr)
        return error.code if isinstance(error, InstallError) else 78


def perform(installer, args, state, directory, source):
    if args.action == "upgrade":
        if exists(directory / "legacy"):
            raise InstallError(f"A saved maintenance generation already exists at {directory}.", 78)
        if args.role == "coordinator":
            installer.coordinator_upgrade(state, directory, source)
        else:
            installer.node(args.action, state, directory, args.enrollment.absolute())
    else:
        if not exists(directory / "legacy") or exists(directory / "rolled-back"):
            raise InstallError(f"Expected an upgrade with a saved legacy generation at {directory}.", 78)
        if args.role == "coordinator":
            installer.coordinator_rollback(state, directory, args.previous.resolve())
        else:
            installer.node(args.action, state, directory)
        put_file(directory / "rolled-back", b"complete\n")


if __name__ == "__main__":
    sys.exit(main())
