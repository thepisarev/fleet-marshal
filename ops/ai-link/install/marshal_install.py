"""Install the public Fleet Marshal coordinator, Linux node and owner CLI."""

import argparse
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
RELEASE = HERE.parents[2]
sys.path[:0] = [str(HERE), str(HERE.parent)]
from ai_link.errors import AiLinkError
from ai_link.identity_floor import SYSTEM_ACTIVATION_JOURNAL_PATH
from ai_link.inventory import SYSTEM_INVENTORY_PATH
from ai_link.registry import NAME_RE, canonical_remote, load_registry
from coordinator_profile import NAME, SSH_HOST, validate_settings as coordinator_settings
from install_profile import load_profile

STATE_DIR = Path("/var/lib/marshal-install")
ETC = Path("/etc/marshal")
RUNTIME = Path("/etc/ai-link")
OWNER_HOME = Path("/home/marshal-operator")
GATEWAY_HOME = Path("/var/lib/ai-link-owner")
HOST_KEY = Path("/etc/ssh/ssh_host_ed25519_key.pub")
COORDINATOR_MARKERS = (
    Path("/usr/local/lib/ai-link/controld.py"),
    Path("/etc/systemd/system/ai-link-control.service"),
)
TRANSFER_LIMIT = 128 * 1024
ENROLLMENT_FILES = ("manifest.json", "allowed_signers", "transport.pub")


class InstallError(ValueError):
    def __init__(self, message, code=65):
        super().__init__(message)
        self.code = code


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(64, f"{self.prog}: {message}\n")


def parse_repo(spec):
    name, eq, address = spec.partition("=")
    remote, at, commit = address.rpartition("@")
    if not eq or not at or not NAME_RE.fullmatch(name) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise InstallError("Use --repo NAME=REMOTE@SHA with a full lowercase commit SHA.", 64)
    if any(char.isspace() or not char.isprintable() for char in remote):
        raise InstallError("Use a GitHub remote without whitespace or credentials.", 64)
    if not remote.startswith("https://"):
        raise InstallError("Use the repository's https:// GitHub URL in --repo.", 64)
    try:
        canonical_remote(remote, "repository")
    except (AiLinkError, ValueError):
        raise InstallError("Use a credential-free GitHub repository URL in --repo.", 64) from None
    return name, remote, commit


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def sha256_value(value):
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError("expected a full lowercase SHA-256")
    return value


OVERVIEW = """\
Fleet Marshal installs in three steps on two hosts. Run each command as root
from the root of a clean release checkout; each prints its plan first.

  1. On the coordinator:
       ops/ai-link/bin/marshal install coordinator --node-host HOST --repo NAME=REMOTE@SHA
     Copy node-enrollment.tar to the node and check its SHA-256.
  2. On the Linux node:
       ops/ai-link/bin/marshal install node --enrollment FILE --enrollment-sha256 SHA \\
         --repo NAME=REMOTE@SHA
     Copy node-receipt.json back, check its SHA-256, then on the coordinator:
       ops/ai-link/bin/marshal install coordinator --node-receipt FILE --node-receipt-sha256 SHA
  3. On the coordinator, connect the owner CLI:
       ops/ai-link/bin/marshal install owner

Add --dry-run to any step to review its plan without changes.
See ops/ai-link/README.md#quick-start and marshal install ROLE --help.
"""


def parse_args(argv):
    parser = Parser(prog="marshal install", description=__doc__)
    roles = parser.add_subparsers(dest="role", required=True)
    coordinator = roles.add_parser("coordinator", help="install the coordinator or enroll the node")
    coordinator.add_argument("--node-host")
    coordinator.add_argument("--node-port", type=port_number)
    coordinator.add_argument("--profile", type=Path)
    coordinator.add_argument("--node-receipt", type=Path)
    coordinator.add_argument("--node-receipt-sha256", type=sha256_value)
    node = roles.add_parser("node", help="install the Linux Codex endpoint")
    node.add_argument("--enrollment", type=Path, required=True)
    node.add_argument("--enrollment-sha256", type=sha256_value, required=True)
    owner = roles.add_parser("owner", help="install the owner CLI on the coordinator")
    owner.add_argument("--user", default="marshal-operator")
    owner.add_argument("--ssh-port", type=port_number, default=22)
    for role in (coordinator, node, owner):
        role.add_argument("--repo", required=role is node, metavar="NAME=REMOTE@SHA")
        role.add_argument("--yes", action="store_true")
        role.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.role == "coordinator":
        receipt_options = (args.node_receipt is not None, args.node_receipt_sha256 is not None)
        if any(receipt_options):
            if not all(receipt_options) or any(
                item is not None for item in (args.node_host, args.node_port, args.repo, args.profile)
            ):
                parser.error("Use --node-receipt and --node-receipt-sha256 together as phase two.")
        elif not args.node_host or not SSH_HOST.fullmatch(args.node_host) or not args.repo:
            parser.error("Phase one requires --node-host HOST and --repo NAME=REMOTE@SHA.")
        args.node_port = args.node_port or 22
    if args.role == "owner" and (args.user == "root" or not NAME.fullmatch(args.user)):
        parser.error("--user must name a dedicated non-root account")
    args.repo = parse_repo(args.repo) if args.repo else None
    return args


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def ed25519(public_key):
    lines = public_key.splitlines()
    fields = lines[0].split() if len(lines) == 1 else ()
    if len(fields) < 2 or fields[0] != b"ssh-ed25519":
        raise InstallError("Expected one Ed25519 public key. Check the transferred key file.")
    try:
        wire = base64.b64decode(fields[1], validate=True)
    except ValueError:
        wire = b""
    prefix = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if not wire.startswith(prefix) or len(wire) != len(prefix) + 32:
        raise InstallError("Invalid Ed25519 public key. Check the key file.")
    return fields[0] + b" " + fields[1]


def endpoint(host, port):
    if (not isinstance(host, str) or not SSH_HOST.fullmatch(host)
            or type(port) is not int or not 1 <= port <= 65535):
        raise InstallError("Invalid SSH endpoint. Check the host and port in the transfer.")
    return host if port == 22 else f"[{host}]:{port}"


def transfer_document(data, fields):
    try:
        value = json.loads(data)
    except (ValueError, UnicodeError):
        value = None
    if (not isinstance(value, dict) or set(value) != {"schema_version", "host", "port", *fields}
            or type(value["schema_version"]) is not int or value["schema_version"] != 1):
        raise InstallError("Invalid transfer manifest. Regenerate it with marshal install.")
    endpoint(value["host"], value["port"])
    return value


def enrollment_bytes(host, port, signers, transport):
    endpoint(host, port)
    ed25519(transport)
    payload = {"allowed_signers": signers, "transport.pub": transport}
    manifest = json_bytes({"schema_version": 1, "host": host, "port": port,
                           "sha256": {name: digest(data) for name, data in payload.items()}})
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in {"manifest.json": manifest, **payload}.items():
            member = tarfile.TarInfo(name)
            member.mode = 0o600
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return result.getvalue()


def read_enrollment(raw):
    contents = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                if (member.name not in ENROLLMENT_FILES or member.name in contents
                        or not member.isfile() or not 0 < member.size <= TRANSFER_LIMIT):
                    raise InstallError("Unsafe enrollment archive. Copy a fresh coordinator export.")
                with archive.extractfile(member) as stream:
                    contents[member.name] = stream.read()
    except (tarfile.TarError, OSError, OverflowError) as error:
        raise InstallError("Unreadable enrollment archive. Copy a fresh coordinator export.") from error
    if set(contents) != set(ENROLLMENT_FILES):
        raise InstallError("Incomplete enrollment archive. Copy it again from the coordinator.")
    manifest = transfer_document(contents.pop("manifest.json"), {"sha256"})
    if manifest["sha256"] != {name: digest(data) for name, data in contents.items()}:
        raise InstallError("Enrollment member SHA-256 mismatch. Check and copy the archive again.")
    ed25519(contents["transport.pub"])
    return manifest["host"], manifest["port"], contents["allowed_signers"], contents["transport.pub"]


def host_pin(host, port, public_key):
    return endpoint(host, port).encode() + b" " + ed25519(public_key) + b"\n"


def receipt_bytes(host, port, host_key):
    return json_bytes({"schema_version": 1, "host": host, "port": port,
                       "known_hosts": host_pin(host, port, host_key).decode("ascii")})


def read_receipt(raw, host, port):
    receipt = transfer_document(raw, {"known_hosts"})
    if (receipt["host"], receipt["port"]) != (host, port):
        raise InstallError("Receipt is for a different node. Copy the receipt from the enrolled host.")
    pin = receipt["known_hosts"]
    if isinstance(pin, str) and pin.isascii():
        _, _, key = pin.encode().partition(b" ")
        if pin.encode() == host_pin(host, port, key):
            return pin.encode()
    raise InstallError("Invalid receipt host pin. Regenerate the receipt on the Linux node.")


def checked_transfer(path, expected):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise OSError("not a regular file")
            data = stream.read(TRANSFER_LIMIT + 1)
    except OSError:
        raise InstallError(f"Cannot read transfer {path}. Copy it as a regular file.") from None
    if len(data) > TRANSFER_LIMIT or digest(data) != expected:
        raise InstallError(f"SHA-256 mismatch for {path}. Verify the source digest and copy it again.")
    return data


def exists(path):
    return os.path.lexists(path)


def read_file(path, mode=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
            raise InstallError(f"Unsafe owner, mode or type for {path}. Inspect that file.", 78)
        return stream.read()


def protect_dir(path, mode, *, exact=False):
    if not exists(path):
        protect_dir(path.parent, 0o755)
        path.mkdir(mode)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022
            or (exact and stat.S_IMODE(info.st_mode) != mode)):
        raise InstallError(f"Unsafe directory {path}. Check its ownership and permissions.", 78)


def atomic_file(path, data, mode, *, replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".marshal-", delete=False) as stream:
        temp = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            if replace:
                os.replace(temp, path)
            else:
                os.link(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def put_file(path, data, mode=0o600, *, previous=None):
    if exists(path):
        current = read_file(path, mode)
        if current == data:
            return
        if previous is None or current != previous:
            raise InstallError(f"{path} already contains different data. Review it before retrying.", 78)
        atomic_file(path, data, mode, replace=True)
    else:
        if previous is not None:
            raise InstallError(f"Expected template at {path}. Check the coordinator installation.", 78)
        atomic_file(path, data, mode)


@contextmanager
def locked_state(directory):
    protect_dir(directory, 0o700, exact=True)
    fd = os.open(directory / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield State(directory)
    finally:
        os.close(fd)


class State:
    def __init__(self, directory):
        self.path = directory / "state.json"
        self.data = json.loads(read_file(self.path, 0o600)) if exists(self.path) else {}

    def save(self, **items):
        if all(self.data.get(key) == value for key, value in items.items()):
            return
        protect_dir(self.path.parent, 0o700, exact=True)
        document = {**self.data, **items}
        atomic_file(self.path, json_bytes(document), 0o600, replace=exists(self.path))
        self.data = document

    def bind(self, step, value):
        if step in self.data and self.data[step] != value:
            raise InstallError(f"Inputs differ from the recorded {step} request. Rerun with the original inputs.", 78)
        self.save(**{step: value})

    def identities(self):
        if "identities" not in self.data:
            self.save(identities={"node_id": "nd-" + uuid.uuid4().hex,
                                  "instance_id": "in-" + uuid.uuid4().hex})
        return self.data["identities"]


def run_command(command, *, input=None):
    environment = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root", "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1",
        # The project clone comes from the registered GitHub remote; a local
        # mirror works through the system's url.<base>.insteadOf rewrite.
        "GIT_ALLOW_PROTOCOL": "file:https", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_LFS_SKIP_SMUDGE": "1",
    }
    return subprocess.run(command, cwd=RELEASE, env=environment, input=input or b"",
                          capture_output=True, check=False)


class Installer:
    def __init__(self, run, state_dir):
        self.run = run
        self.directory = state_dir

    def call(self, command, remedy, *, user=None, input=None, code=None):
        args = [str(arg) for arg in command]
        if user:
            import pwd

            # Account installers resolve their files from HOME, so pass the
            # account's own home instead of root's.
            home = pwd.getpwnam(user).pw_dir
            args = ["runuser", "-u", user, "--", "env", f"HOME={home}", *args]
        result = self.run(args, input=input)
        if result.returncode:
            status = code or (result.returncode if result.returncode in (64, 65, 70, 78) else 70)
            raise InstallError(f"{Path(command[0]).name} exited {result.returncode}. {remedy}", status)
        return result.stdout

    def script(self, name, *args, remedy, user=None):
        path = HERE / name
        command = [sys.executable, "-B", path] if name.endswith(".py") else [path]
        return self.call([*command, *args], remedy, user=user)

    def systemctl(self, *args):
        return self.call(["systemctl", *args], "Check the named services with systemctl and journalctl.")

    def release_commit(self):
        git = ["git", "-C", RELEASE]
        remedy = "Use an exact clean Git checkout of the reviewed release."
        top = self.call([*git, "rev-parse", "--show-toplevel"], remedy, code=78)
        if Path(os.fsdecode(top.rstrip())) != RELEASE or self.call(
            [*git, "status", "--porcelain", "--untracked-files=normal"], remedy, code=78
        ):
            raise InstallError(remedy, 78)
        return self.call([*git, "rev-parse", "HEAD"], remedy, code=78).decode().strip()

    def account(self, name, home, shell, *, system=False, accepted_shell=None):
        import grp
        import pwd

        try:
            account = pwd.getpwnam(name)
        except KeyError:
            if exists(home):
                raise InstallError(f"{home} exists without account {name}. Inspect it before retrying.", 78)
            command = ["useradd", "--create-home", "--user-group", "--home-dir", home, "--shell", shell]
            if system:
                command.append("--system")
            self.call([*command, name], f"Check the dedicated {name} account and primary group.")
            account = pwd.getpwnam(name)
        if (account.pw_uid == 0 or account.pw_dir != str(home)
                or grp.getgrgid(account.pw_gid).gr_name != name
                or account.pw_shell not in (shell, accepted_shell)
                or home.is_symlink() or not home.is_dir() or home.stat().st_uid != account.pw_uid):
            raise InstallError(f"Existing {name} account differs in home, shell or primary group. Inspect it.", 78)

    def user_files(self, user, operation, path, *, data=None, mode=0o600, previous=None):
        # Manage account-writable paths under that UID. A symlink or rename
        # there cannot turn key provisioning into a root filesystem write.
        payload = json_bytes({"data": None if data is None else base64.b64encode(data).decode(),
                              "previous": None if previous is None else base64.b64encode(previous).decode()})
        command = [sys.executable, "-B", "-c", (
            "import sys; sys.path.insert(0, sys.argv.pop(1)); "
            "from marshal_install import account_file; account_file(*sys.argv[1:])"
        ), HERE, operation, path, f"{mode:o}"]
        return self.call(command, f"Check ownership and contents at {path} for {user}.",
                         user=user, input=payload)

    def clone(self, user, home, repo):
        name, remote, commit = repo
        projects = home / "projects"
        checkout = projects / name
        fix = f"Check access to {remote} and provide a clean clone of {name} at {checkout} on {commit}."
        self.user_files(user, "directory", projects, mode=0o755)
        git = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]
        if not exists(checkout):
            # Stage the clone alongside its destination so a failed checkout
            # can be retried without modifying an existing project.
            temporary = Path(os.fsdecode(self.call(
                ["mktemp", "-d", str(projects / ".marshal-clone.XXXXXXXX")], fix, user=user
            ).rstrip()))
            try:
                self.call([*git, "clone", "--no-checkout", "--no-local", "--", remote, temporary], fix, user=user)
                self.call([*git, "-C", temporary, "checkout", "--detach", commit], fix, user=user)
                self.call(["mv", "-T", "--no-clobber", "--", temporary, checkout], fix, user=user)
            finally:
                self.call(["rm", "-rf", "--", temporary], fix, user=user)
        if checkout.is_symlink() or not (checkout / ".git").exists():
            raise InstallError(fix, 78)
        git = [*git, "-C", checkout]
        for command, expected in (
            (["config", "--get", "remote.origin.url"], remote.encode() + b"\n"),
            (["rev-parse", "HEAD"], commit.encode() + b"\n"),
            (["status", "--porcelain", "--untracked-files=normal"], b""),
        ):
            if self.call([*git, *command], fix, user=user, code=78) != expected:
                raise InstallError(fix, 78)

    def keypair(self, path, *, user=None, required=False):
        remedy = f"Check the dedicated keypair {path} and its permissions."
        pub = path.with_suffix(".pub")
        if not exists(path):
            if required:
                raise InstallError(f"Installed key {path} is missing. Restore the original key.", 78)
            if exists(pub):
                raise InstallError(f"{pub} exists without its private key. Inspect the keypair.", 78)
            self.call(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], remedy, user=user)
        if user:
            self.user_files(user, "check", path)
        else:
            read_file(path, 0o600)
        derived = ed25519(self.call(["ssh-keygen", "-y", "-P", "", "-f", path], remedy, user=user))
        if user:
            self.user_files(user, "public-key", pub, data=derived + b"\n", mode=0o644)
        elif exists(pub):
            if ed25519(read_file(pub)) != derived:
                raise InstallError(remedy, 78)
        else:
            put_file(pub, derived + b"\n", 0o644)
        return derived + b"\n"

    def prerequisites(self, role):
        if not Path("/run/systemd/system").is_dir():
            raise InstallError("Boot this host with systemd before installing Fleet Marshal.", 78)
        result = self.run(["systemctl", "is-active", "--quiet", "ssh.service"], input=None)
        if result.returncode:
            self.call(["systemctl", "is-active", "--quiet", "sshd.service"],
                      "Install OpenSSH server and start ssh.service or sshd.service.", code=78)
        if role == "coordinator":
            self.call([sys.executable, "-B", "-c", "import sqlite3"],
                      "Install Python 3 with SQLite support.", code=78)
            ssh_usage = self.run(["ssh-keygen", "-?"], input=None)
            if b"-Y sign" not in ssh_usage.stderr and b"-Y sign" not in ssh_usage.stdout:
                raise InstallError("Install OpenSSH with ssh-keygen -Y signing support.", 78)
        if role == "node":
            if platform.machine() != "x86_64" or not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
                raise InstallError("Use a Linux x86_64 host with cgroup v2.", 78)
            self.call(["systemctl", "is-active", "--quiet", "systemd-logind"],
                      "Start systemd-logind and install dbus-user-session.", code=78)
            if self.call(["dpkg-query", "-W", "-f=${db:Status-Status}", "dbus-user-session"],
                         "Install dbus-user-session.", code=78) != b"installed":
                raise InstallError("Install dbus-user-session and make logind available.", 78)
            if not os.access("/usr/local/bin/codex", os.X_OK):
                raise InstallError("Install a supported Codex CLI at /usr/local/bin/codex, then authorize "
                                   "it under ai-link-codex (codex login).", 78)

    def coordinator(self, args, state):
        profile_path = ETC / "coordinator-install.json"
        registry_path = ETC / "registry-source.json"
        profile = (load_profile(args.profile.absolute(), "coordinator") if args.profile else
                   json.loads((HERE / "coordinator-install.example.json").read_bytes()))
        if profile.get("private_module") or not isinstance(profile.get("linux_node"), dict):
            raise InstallError("Use a public coordinator profile with a linux_node section.", 78)
        profile["linux_node"].update(host=args.node_host, port=args.node_port)
        if profile["linux_node"].get("user") != "ai-link-codex":
            raise InstallError("The Linux node SSH account must be ai-link-codex.", 78)
        profile["registry_source"] = str(registry_path)
        settings = coordinator_settings(profile)
        if settings["owner_user"] != "ai-link-owner" or settings["runner_user"] != "ai-link-runner":
            raise InstallError("Use the public ai-link-owner and ai-link-runner service accounts in the profile.", 78)
        commit = self.release_commit()
        request = {"repo": list(args.repo), "source": commit, "profile": digest(json_bytes(profile))}
        if "coordinator" not in state.data and any(map(exists, COORDINATOR_MARKERS)):
            raise InstallError("A coordinator already exists outside this install. Use its manual procedure.", 78)
        state.bind("coordinator", request)
        protect_dir(ETC, 0o755)
        put_file(profile_path, json_bytes(profile), 0o644)
        name, remote, _ = args.repo
        registry = json.loads((HERE.parent / "registry.example.json").read_bytes())
        locations = registry["repositories"]["demo"]["hosts"]
        for location in locations.values():
            location["remote"] = remote
            location["path"] = str(Path(location["path"]).with_name(name))
        registry["repositories"] = {name: {"hosts": locations}}
        registry["aliases"] = {} if name == "example" else {"example": name}
        put_file(registry_path, json_bytes(registry), 0o644)
        self.account(settings["executor_user"], Path(settings["executor_home_logical"]),
                     "/bin/bash", accepted_shell="/bin/sh")
        mac_key = self.directory / "mac-agent"
        installed = state.data.get("coordinator_installed", False)
        self.keypair(mac_key, required=installed)
        transport = self.keypair(self.directory / "linux-transport", required=installed)
        if not installed:
            self.script("install-ai-link-coordinator", "--profile", profile_path,
                        "--mac-agent-public-key", mac_key.with_suffix(".pub"),
                        remedy="Check the coordinator profile and journal, then retry this command.")
            state.save(coordinator_installed=True)
        signers = read_file(RUNTIME / "remote-authority-public/linux-node.allowed_signers")
        archive = self.directory / "node-enrollment.tar"
        data = enrollment_bytes(args.node_host, args.node_port, signers, transport)
        put_file(archive, data)
        print("Coordinator installed. The dedicated Mac gateway key is unused by the Linux route.")
        self.handoff(archive, data, "node", "--enrollment", "--enrollment-sha256",
                     "--repo", repo_argument(args.repo))

    def node(self, args, state, raw):
        from linux_install_profile import LOGIN_SHELL

        host, port, signers, transport = read_enrollment(raw)
        profile_path = ETC / "linux-node-install.json"
        profile = json.loads((HERE / "linux-node-install.example.json").read_bytes())
        user = profile["executor_user"]
        home = Path(profile["home"])
        receipt = receipt_bytes(host, port, read_file(HOST_KEY))
        if "node" not in state.data and exists(Path(profile["install_marker"])):
            raise InstallError("A Linux endpoint already exists outside this install. Use its manual procedure.", 78)
        state.bind("node", {"repo": list(args.repo), "enrollment": digest(raw),
                            "receipt": digest(receipt), "source": self.release_commit()})
        self.account(user, home, "/usr/sbin/nologin", system=True, accepted_shell=LOGIN_SHELL)
        self.call(["/usr/local/bin/codex", "--version"],
                  "Install a supported Codex CLI at /usr/local/bin/codex and authorize it "
                  "under ai-link-codex (codex login).", user=user, code=78)
        self.clone(user, home, args.repo)
        protect_dir(ETC, 0o755)
        put_file(profile_path, json_bytes(profile), 0o644)
        if not state.data.get("node_installed"):
            workers = sorted(path for path in (RELEASE / "ops").iterdir()
                             if (path / "ai-link-codex-task").is_file()
                             and (path / "codex-provider-capacity").is_file())
            if len(workers) != 1:
                raise InstallError("Use a release checkout containing one Linux worker source directory.", 78)
            worker = workers[0]
            with tempfile.TemporaryDirectory(dir=self.directory) as temp:
                temp = Path(temp)
                bundle = temp / "linux-node.tar"
                bundle_sha = self.script("build-linux-source-bundle.py", bundle,
                                         "--worker-source", worker, "--capacity-source",
                                         worker / "codex-provider-capacity", "--profile", profile_path,
                                         remedy="Check that the release contains the Linux worker sources.").decode().strip()
                allowed, public = temp / "allowed_signers", temp / "transport.pub"
                put_file(allowed, signers)
                put_file(public, transport)
                inputs = (("--bundle", bundle, bundle_sha), ("--allowed-signers", allowed, digest(signers)),
                          ("--transport-public-key", public, digest(transport)))
                command = ["--profile", profile_path]
                for flag, path, expected in inputs:
                    if digest(read_file(path)) != expected:
                        raise InstallError(f"SHA-256 mismatch for {flag}. Rebuild or transfer the input again.")
                    command.extend((flag, path, flag + "-sha256", expected))
                self.script("install-ai-link-linux-node", *command,
                            remedy="Check the Linux node prerequisites and enrollment, then retry.")
            state.save(node_installed=True)
        self.call(["/usr/local/libexec/ai-link/verify-ai-link-linux-node", "--profile", profile_path],
                  "Check the executor's Codex CLI, logind and cgroup configuration.")
        destination = self.directory / "node-receipt.json"
        put_file(destination, receipt)
        print("Linux Codex node installed and verified.")
        self.handoff(destination, receipt, "coordinator", "--node-receipt", "--node-receipt-sha256")

    @staticmethod
    def handoff(path, data, role, file_flag, sha_flag, *rest):
        sha = digest(data)
        print(f"Transfer {path} to the {role} host. Verify SHA-256 against this value:")
        print(f"{sha}  {path}")
        print(shlex.join(["ops/ai-link/bin/marshal", "install", role,
                          file_flag, f"/path/to/{path.name}", sha_flag, sha, *rest]))

    def connect_node(self, state, raw):
        if not state.data.get("coordinator_installed"):
            raise InstallError("Run marshal install coordinator phase one on this host first.", 78)
        profile = json.loads(read_file(ETC / "coordinator-install.json", 0o644))
        if digest(json_bytes(profile)) != state.data["coordinator"]["profile"]:
            raise InstallError("The coordinator profile changed. Check it before enrolling the node.", 78)
        gate = json.loads(read_file(RUNTIME / "transports/ai-link-linux-node-ssh.json", 0o600))
        if gate != profile["linux_node"]:
            raise InstallError("The installed Linux SSH gate differs from the profile. Inspect it.", 78)
        pin = read_receipt(raw, gate["host"], gate["port"])
        state.bind("node_connection", digest(raw))
        identity, known_hosts = Path(gate["identity"]), Path(gate["known_hosts"])
        for path, data in ((identity, read_file(self.directory / "linux-transport", 0o600)),
                           (known_hosts, pin)):
            # Reuse the protected-profile reader's parent ownership model.
            for directory in reversed(path.parents):
                protect_dir(directory, 0o755)
            put_file(path, data)
        self.call(["/usr/local/bin/ai-link-remote", "codex", "linux-node-ssh", "health"],
                  "Check the node address, its SSH host pin and the installed Linux endpoint.",
                  user="ai-link-runner")
        if not state.data.get("inventory_activated"):
            source = ETC / "inventory-source.json"
            inventory = json.loads((HERE / "inventory-examples/coordinator-linux.json").read_bytes())
            inventory["nodes"]["linux-node"]["agents"]["codex"].update(state="active", **state.identities())
            put_file(source, json_bytes(inventory), 0o644)
            remedy = "Check the installed coordinator lanes and Linux inventory before retrying."
            staged = json.loads(self.script("stage-inventory.py", "stage", source, remedy=remedy))["staged"]
            self.script("stage-inventory.py", "validate", staged, remedy=remedy)
            self.activate_inventory(Path(staged), remedy)
            state.save(inventory_activated=True)
        if not state.data.get("runner_started"):
            self.systemctl("enable", "--now", "ai-link-runner.service")
            self.systemctl("is-active", "--quiet", "ai-link-runner.service")
            state.save(runner_started=True)
        print("Linux node enrolled and runner started. Next: ops/ai-link/bin/marshal install owner")

    def activate_inventory(self, candidate, remedy):
        live = exists(SYSTEM_INVENTORY_PATH)
        if live and read_file(SYSTEM_INVENTORY_PATH) != read_file(candidate):
            raise InstallError("A different inventory is already active. Review it with stage-inventory.py.", 78)
        control = ("ai-link-control.service", "ai-link-owner.socket")
        if live and not exists(SYSTEM_ACTIVATION_JOURNAL_PATH):
            # Activation committed before the previous invocation recorded it.
            self.systemctl("start", *control)
            return
        try:
            self.systemctl("stop", "ai-link-runner.service", "ai-link-owner.socket",
                           "ai-link-owner.service", "ai-link-control.service")
            if any(exists(Path("/run/ai-link") / socket) for socket in ("control.sock", "owner.sock")):
                raise InstallError("Stop control and owner sockets before activating inventory.", 78)
            self.script("stage-inventory.py", "activate", candidate, remedy=remedy)
        finally:
            self.systemctl("start", *control)

    def owner(self, args, state):
        if not all(map(exists, COORDINATOR_MARKERS)):
            raise InstallError("Install the coordinator on this host before connecting the owner.", 78)
        if state.data.get("coordinator_installed"):
            repo = tuple(state.data["coordinator"]["repo"])
            if args.repo and args.repo != repo:
                raise InstallError("Use the same --repo as on the coordinator, or omit it.", 78)
        elif args.repo:
            repo = args.repo
        else:
            raise InstallError("Pass --repo NAME=REMOTE@SHA for a manually installed coordinator.", 64)
        user = args.user
        name, remote, _ = repo
        location = load_registry(RUNTIME / "registry.json").host(name, "operator-src")
        if location["path"] != str(OWNER_HOME / "projects" / name) or location["remote"] != remote:
            raise InstallError("The installed registry differs from the owner clone settings. Check the registry.", 78)
        profile_path = RUNTIME / "owner-workstation.json"
        profile = json.loads((HERE / "owner-workstation.example.json").read_bytes())
        profile.update(account=user, target="ai-link-owner@127.0.0.1", ssh_port=args.ssh_port)
        installed = state.data.get("owner_installed", False)
        if not installed:
            for path in (Path(profile["runtime_dir"]), Path(profile["config_dir"]) / "config.json"):
                if exists(path):
                    raise InstallError(f"Existing owner workstation data at {path}. Review it before installing.", 78)
        pin = host_pin("127.0.0.1", args.ssh_port, read_file(HOST_KEY))
        state.bind("owner", {"account": user, "port": args.ssh_port, "host_pin": digest(pin),
                             "repo": list(repo)})
        self.account(user, OWNER_HOME, "/bin/bash")
        self.clone(user, OWNER_HOME, repo)
        put_file(profile_path, json_bytes(profile), 0o644)
        identity = Path(profile["identity"])
        self.user_files(user, "directory", identity.parent, mode=0o700)
        self.user_files(user, "directory", Path(profile["config_dir"]), mode=0o700)
        operator_key = self.keypair(identity, user=user, required=installed)
        self.user_files(user, "write", Path(profile["known_hosts"]), data=pin)
        template = (HERE / "ai-link-owner.authorized_keys.gateway").read_bytes()
        placeholder = b"REPLACE_WITH_OWNER_PUBLIC_KEY"
        if template.count(placeholder) != 1:
            raise InstallError("Invalid owner authorized_keys template in the release.", 78)
        authorized = template.replace(placeholder, ed25519(operator_key).split()[1])
        self.user_files("ai-link-owner", "write", GATEWAY_HOME / ".ssh/authorized_keys",
                        data=authorized, previous=template)
        gateway_key = GATEWAY_HOME / "ingress.key"
        if not exists(gateway_key):
            if installed:
                raise InstallError(f"Installed HMAC {gateway_key} is missing. Restore the original key.", 78)
            self.call(["/usr/local/libexec/ai-link/ai-link-owner-keygen"],
                      "Check the ai-link-owner account and ingress key directory.", user="ai-link-owner")
        hmac_key = self.user_files("ai-link-owner", "read", gateway_key, mode=0o400)
        self.user_files(user, "write", Path(profile["owner_key"]), data=hmac_key)
        if not installed:
            self.script("install-ai-link-owner-workstation", user=user,
                        remedy="Check loopback sshd, the pinned host key and the owner socket, then retry.")
            state.save(owner_installed=True)
        print(f"Owner CLI installed for {user}. In that account, add ~/.local/bin to PATH and run:")
        print("  marshal doctor\n  marshal lanes")


def account_file(operation, path, mode):
    """Perform account-owned file operations after runuser drops privileges."""
    path, mode = Path(path), int(mode, 8)
    value = json.load(sys.stdin)
    try:
        if operation == "directory":
            # A new ~/.config may sit below a root-owned /home, which is fine
            # because all operations in this process run under the account.
            path.mkdir(mode=mode, parents=True, exist_ok=True)
            protect_dir(path, mode, exact=mode == 0o700)
            return
        protect_dir(path.parent, 0o700)
        if operation == "read":
            sys.stdout.buffer.write(read_file(path, mode))
        elif operation == "check":
            read_file(path, mode)
        else:
            data = base64.b64decode(value["data"])
            if operation == "public-key" and exists(path):
                if ed25519(read_file(path)) != ed25519(data):
                    raise InstallError("Public key does not match the private key.", 78)
                return
            previous = base64.b64decode(value["previous"]) if value["previous"] is not None else None
            put_file(path, data, mode, previous=previous)
    except (OSError, InstallError):
        raise SystemExit(78) from None


def repo_argument(repo):
    name, remote, sha = repo
    return f"{name}={remote}@{sha}"


def print_plan(args, state_dir):
    print(f"Plan: Fleet Marshal {args.role} installation")
    if args.role == "coordinator" and args.node_receipt:
        print(f"  Verify SHA-256 for {args.node_receipt} and install the Linux gate credentials as root (0600).")
        print("  Check SSH health as ai-link-runner and stage and validate inventory with stage-inventory.py.")
        print("  Stop control, owner and runner services, activate inventory, restore control and owner, start runner.")
    elif args.role == "coordinator":
        print(f"  Prepare the profile's executor account and coordinator profile for {args.node_host}:{args.node_port}.")
        if args.profile:
            print(f"  Read the coordinator settings from {args.profile}.")
        print("  Write /etc/marshal/coordinator-install.json and /etc/marshal/registry-source.json.")
        print("  Generate dedicated Mac gateway and Linux transport keys and run install-ai-link-coordinator.")
        print("  Provision control, runner, owner and gateway accounts, control service, ingress sockets and model timer.")
        print(f"  Write {state_dir / 'node-enrollment.tar'} with public enrollment data.")
    elif args.role == "node":
        print(f"  Verify SHA-256 for {args.enrollment} and check logind and Codex.")
        print("  Prepare ai-link-codex and its project clone.")
        print("  Write /etc/marshal/linux-node-install.json and run build-linux-source-bundle.py.")
        print("  Run install-ai-link-linux-node and verify-ai-link-linux-node; provision the forced SSH key and user slice.")
        print(f"  Write {state_dir / 'node-receipt.json'} with the Linux node host pin.")
    else:
        print(f"  Prepare account {args.user}, its project clone and /etc/ai-link/owner-workstation.json.")
        print(f"  Pin the coordinator host key for loopback SSH port {args.ssh_port}.")
        print("  Provision the owner's restricted authorized_keys entry.")
        print("  Use ai-link-owner-keygen for the HMAC and copy it to the owner with mode 0600.")
        print("  Run install-ai-link-owner-workstation under the owner account, including a signed ping.")
    print(f"  Record completed steps in {state_dir / 'state.json'}.", flush=True)


def main(argv=None, *, run=None, state_dir=STATE_DIR):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(OVERVIEW, end="")
        return 0
    try:
        args = parse_args(argv)
        print_plan(args, state_dir)
        if args.dry_run:
            return 0
        if not args.yes:
            if not sys.stdin.isatty():
                raise InstallError("No interactive terminal. Review --dry-run and pass --yes to proceed.", 64)
            if input("Apply this installation plan? [y/N] ").strip().lower() not in ("y", "yes"):
                raise InstallError("Installation declined. Rerun when ready to apply the plan.", 64)
        raw = None
        if args.role == "node":
            raw = checked_transfer(args.enrollment, args.enrollment_sha256)
            read_enrollment(raw)
        elif args.role == "coordinator" and args.node_receipt:
            raw = checked_transfer(args.node_receipt, args.node_receipt_sha256)
            transfer_document(raw, {"known_hosts"})
        if os.geteuid() != 0:
            raise InstallError("Run marshal install as root, or use --dry-run.", 78)
        if args.role == "node" and any(map(exists, COORDINATOR_MARKERS)):
            raise InstallError("Coordinator detected. Install the Linux node on a separate host.", 78)
        installer = Installer(run or run_command, state_dir)
        installer.prerequisites(args.role)
        with locked_state(state_dir) as state:
            if args.role == "node":
                installer.node(args, state, raw)
            elif args.role == "owner":
                installer.owner(args, state)
            elif args.node_receipt:
                installer.connect_node(state, raw)
            else:
                installer.coordinator(args, state)
        return 0
    except InstallError as error:
        print(f"Fleet Marshal: {error}", file=sys.stderr)
        return error.code
    except (AiLinkError, KeyError, TypeError, ValueError) as error:
        # Profile validation messages describe fields without echoing their contents.
        print(f"Fleet Marshal: invalid installation data ({type(error).__name__}). "
              "Check the release profiles and installation state before retrying.", file=sys.stderr)
        return 65
    except OSError as error:
        print(f"Fleet Marshal: {error.strerror or type(error).__name__}. "
              "Check the required programs, files and permissions before retrying.", file=sys.stderr)
        return 70
    except (KeyboardInterrupt, EOFError):
        print("Fleet Marshal: installation interrupted. Check the last step before retrying.", file=sys.stderr)
        return 70


if __name__ == "__main__":
    sys.exit(main())
