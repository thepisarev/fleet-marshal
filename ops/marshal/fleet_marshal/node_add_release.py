"""Build and transport a portable, exact Fleet Marshal release checkout."""

import hashlib
import importlib
import inspect
import io
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

from .node_add_protocol import TRANSFER_LIMIT, InstallError

RELEASE_LIMIT = 96 * 1024 * 1024
RELEASE_CONFIG = b"""[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	sparseCheckout = true
	sparseCheckoutCone = false
"""
GIT_FILES = {".git/HEAD", ".git/config", ".git/index", ".git/shallow", ".git/info/sparse-checkout"}
COMMAND_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root", "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1",
    "GIT_NO_LAZY_FETCH": "1",
}
LINUX_BOOTSTRAP = """\
if [ ! -x /usr/bin/python3 ] || [ ! -x /usr/bin/git ]; then
    if [ ! -r /etc/debian_version ] || [ ! -x /usr/bin/apt-get ]; then
        echo 'Fleet Marshal: install git and python3 before enrolling this Linux node.' >&2
        exit 78
    fi
    export DEBIAN_FRONTEND=noninteractive
    if ! /usr/bin/apt-get update </dev/null >&2 ||
       ! /usr/bin/apt-get install -y --no-install-recommends git python3 </dev/null >&2; then
        echo 'Fleet Marshal: could not install git and python3. Check Debian or Ubuntu package sources.' >&2
        exit 78
    fi
fi
exec /usr/bin/python3 "$@"
"""
LINUX_ABANDON = """\
if { [ ! -x /usr/bin/python3 ] || [ ! -x /usr/bin/git ]; } &&
   [ ! -e /etc/ai-link/claude-pair-install.json ] && [ ! -L /etc/ai-link/claude-pair-install.json ]; then
    echo absent
    exit 0
fi
exec /usr/bin/python3 "$@"
"""


def _git(directory, *arguments, input=None):
    # Release verification and project enrollment use separate Git checkouts.
    env = {**COMMAND_ENV, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_ALLOW_PROTOCOL": "file", "GIT_OPTIONAL_LOCKS": "0"}
    result = subprocess.run(
        ["git", "-c", f"safe.directory={directory}", "-c", "core.hooksPath=/dev/null",
         "-c", "core.fsmonitor=false", "-C", str(directory), *map(str, arguments)],
        env=env, capture_output=True, input=input, check=False,
    )
    if result.returncode:
        raise ValueError(f"Git {arguments[0]} failed. Check the exact Fleet Marshal release checkout.")
    return result.stdout


def _verify_checkout(directory, commit):
    if (_git(directory, "rev-parse", "--show-toplevel").rstrip() != os.fsencode(directory)
            or _git(directory, "rev-parse", "HEAD").rstrip() != commit.encode()
            or _git(directory, "status", "--porcelain", "--untracked-files=all", "--ignored=matching")):
        raise ValueError("Expected a clean Git checkout rooted at the exact release commit.")


def _release_directory(root, names):
    present = [root / name for name in names if os.path.lexists(root / name)]
    if len(present) != 1 or present[0].is_symlink() or not present[0].is_dir():
        raise ValueError(f"Expected exactly one release directory under {root}: {', '.join(names)}.")
    return present[0]


def _pack_checkout(source, checkout, commit):
    ops = source / "ops"
    rows = _git(source, "ls-tree", "-z", commit + ":ops", "--", "ai-link", "marshal").split(b"\0")
    entries = [row.split(b"\t", 1) for row in rows if row]
    if len(entries) != 1 or not entries[0][0].startswith(b"040000 tree "):
        raise ValueError("Release commit must contain exactly one directory ops/ai-link or ops/marshal.")
    release = entries[0][1].decode("ascii")
    workers = [path.name for path in ops.iterdir()
               if path.name != "private" and not path.is_symlink() and path.is_dir()
               and (path / "ai-link-codex-task").is_file()
               and (path / "codex-provider-capacity").is_file()]
    if len(workers) != 1:
        raise ValueError("Use a release checkout containing one Linux worker source directory.")
    objects = _git(source, "rev-parse", "--path-format=absolute", "--git-path", "objects")
    _git(checkout, "init", "-q", "--template=")
    alternates = checkout / ".git/objects/info/alternates"
    alternates.write_bytes(objects)
    _git(checkout, "sparse-checkout", "set", "--no-cone", f"/ops/{release}/", f"/ops/{workers[0]}/",
         "!**/private/", f"!/ops/{release}/registry.json", f"!/ops/{release}/export-ailink*",
         f"!/ops/{release}/export-marshal*", f"!/ops/{release}/SPEC-MARSHAL-RENAME-STAGE2.md",
         f"!/ops/{release}/SPEC-MARSHAL-SURFACES.md",
         f"!/ops/{release}/runbooks/", f"!/ops/{release}/reviews/", f"!/ops/{release}/E2E-CHECKLIST.md",
         f"!/ops/{release}/media/")
    _git(checkout, "checkout", "--detach", commit)
    trees = _git(checkout, "ls-tree", "-r", "-t", "-z", "HEAD").split(b"\0")
    blobs = _git(checkout, "ls-files", "-t", "--stage", "-z").split(b"\0")
    objects = {commit.encode(), _git(checkout, "rev-parse", "HEAD^{tree}").strip(),
               *(row.split(None, 3)[2] for row in trees if row and row.split(None, 3)[1] == b"tree"),
               *(row.split(None, 4)[2] for row in blobs if row.startswith(b"H "))}
    _git(checkout, "pack-objects", checkout / ".git/objects/pack/pack",
         input=b"".join(oid + b"\n" for oid in sorted(objects)))
    (checkout / ".git/shallow").write_text(commit + "\n", encoding="ascii")
    alternates.unlink()
    _verify_checkout(checkout, commit)


def build_release(source, commit):
    """Return an uncompressed tar with an exact sparse checkout and its own Git objects."""
    try:
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ValueError("Expected the full release commit.")
        source = Path(source).resolve(strict=True)
        if (_git(source, "rev-parse", "--show-toplevel").rstrip() != os.fsencode(source)
                or _git(source, "rev-parse", "HEAD").rstrip() != commit.encode()):
            raise ValueError("Use a Git checkout at the reviewed release commit.")
        with tempfile.TemporaryDirectory(prefix="marshal-release-") as directory:
            checkout = Path(directory).resolve()
            _pack_checkout(source, checkout, commit)
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode="w") as archive:
                paths = [checkout / name for name in GIT_FILES]
                paths.extend(path for path in (checkout / ".git/objects/pack").iterdir()
                             if path.suffix in (".pack", ".idx"))
                paths.extend((checkout / "ops").rglob("*"))
                for path in sorted(paths):
                    if path.is_symlink() or (not path.is_file() and not path.is_dir()):
                        raise ValueError("Release inputs must contain only regular files and directories.")
                    if path.is_dir():
                        continue
                    info = path.stat()
                    if info.st_nlink != 1 or info.st_size > RELEASE_LIMIT:
                        raise ValueError("Unsafe file size or link count in release checkout.")
                    member = tarfile.TarInfo(path.relative_to(checkout).as_posix())
                    member.mode = 0o755 if info.st_mode & 0o111 else 0o644
                    if member.name == ".git/config":
                        member.size = len(RELEASE_CONFIG)
                        archive.addfile(member, io.BytesIO(RELEASE_CONFIG))
                    else:
                        member.size = info.st_size
                        with path.open("rb") as stream:
                            archive.addfile(member, stream)
                    if output.tell() > RELEASE_LIMIT:
                        raise ValueError("Fleet Marshal release exceeds the transfer limit.")
            if output.tell() > RELEASE_LIMIT:
                raise ValueError("Fleet Marshal release exceeds the transfer limit.")
            return output.getvalue()
    except (OSError, ValueError) as error:
        raise InstallError(f"Cannot package the Fleet Marshal release. {error}", 78) from error


def restore_checkout(raw, checkout, commit):
    """Extract verified bytes into a fresh, administrator-only staging directory."""
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            permitted = (
                str(path) in GIT_FILES
                or re.fullmatch(r"\.git/objects/pack/pack-[0-9a-f]{40}\.(?:pack|idx)", str(path))
                or (path.parts and path.parts[0] == "ops" and ".git" not in path.parts
                    and "private" not in path.parts)
            )
            if (not permitted or path.is_absolute() or str(path) != member.name or ".." in path.parts
                    or member.name in seen or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or member.mode not in (0o644, 0o755) or not 0 <= member.size <= len(raw)):
                raise ValueError("Unsafe path, mode or type in the Fleet Marshal release archive.")
            seen.add(member.name)
            target = checkout.joinpath(*path.parts)
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with target.open("xb") as output, archive.extractfile(member) as stream:
                shutil.copyfileobj(stream, output)
            target.chmod(member.mode)
    if not GIT_FILES <= seen or (checkout / ".git/config").read_bytes() != RELEASE_CONFIG:
        raise ValueError("Release archive lacks the expected Git checkout metadata.")
    for path in [".git/refs", ".git/objects/info"]:
        (checkout / path).mkdir(mode=0o755, parents=True, exist_ok=True)
    _verify_checkout(checkout, commit)


def request_payload(release, enrollment):
    if not 0 < len(release) <= RELEASE_LIMIT or not 0 < len(enrollment) <= TRANSFER_LIMIT:
        raise InstallError("Release or enrollment exceeds the Fleet Marshal transfer limit.")
    return struct.pack("!QQ", len(release), len(enrollment)) + release + enrollment


def _bootstrap(argv):
    """Runs under noninteractive sudo on the enrolled host."""
    name, host, port_arg, commit, release_hash, enrollment_hash, pin, repo, *options = argv
    platform = options[0] if options else "linux"
    agent = options[1] if len(options) > 1 else "codex"
    port = int(port_arg)
    if os.geteuid() != 0:
        raise ValueError("Fleet Marshal node enrollment requires noninteractive sudo on the remote host.")
    os.umask(0o077)
    stream = sys.stdin.buffer
    header = stream.read(16)
    if len(header) != 16:
        raise ValueError("Incomplete Fleet Marshal release header.")
    release_length, enrollment_length = struct.unpack("!QQ", header)
    if not 0 < release_length <= RELEASE_LIMIT or not 0 < enrollment_length <= TRANSFER_LIMIT:
        raise ValueError("Release or enrollment exceeds the Fleet Marshal transfer limit.")
    release, enrollment = stream.read(release_length), stream.read(enrollment_length)
    source_options = options[2:]
    abandon = platform == "linux" and agent == "claude" and source_options == ["abandon"]
    if (len(release) != release_length or len(enrollment) != enrollment_length
            or hashlib.sha256(release).hexdigest() != release_hash
            or hashlib.sha256(enrollment).hexdigest() != enrollment_hash):
        raise ValueError("Fleet Marshal release or enrollment digest mismatch.")
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="marshal-node-") as directory, \
            tempfile.TemporaryFile() as project_pack:
        staging = Path(directory).resolve()
        checkout = staging / "release"
        checkout.mkdir(mode=0o700)
        restore_checkout(release, checkout, commit)
        source = _release_directory(checkout / "ops", ("ai-link", "marshal"))
        package = _release_directory(source, ("ai_link", "fleet_marshal"))
        if not (package / "__init__.py").is_file() or not (package / "node_add_protocol.py").is_file():
            raise ValueError("Enrollment protocol package is incomplete.")
        sys.path.insert(0, str(source))
        protocol = importlib.import_module(package.name + ".node_add_protocol")
        if Path(protocol.__file__).resolve() != package / "node_add_protocol.py":
            raise ValueError("Enrollment protocol did not load from the verified release.")

        transfer = protocol.parse_enrollment(enrollment)
        if ((transfer.node_name, transfer.host, transfer.port, transfer.platform, transfer.agent) !=
                (name, host, port, platform, agent) or (not abandon and transfer.release_sha != commit)):
            raise ValueError("Enrollment does not match the requested Fleet Marshal node and release.")
        key_path = Path("/etc/ssh/ssh_host_ed25519_key.pub")
        if protocol.host_pin(host, port, key_path.read_bytes()) != pin.encode():
            raise ValueError("The remote Ed25519 host key differs from the approved SSH pin.")
        if abandon:
            if stream.read(1):
                raise ValueError("Unexpected bytes after Fleet Marshal enrollment.")
            pair = importlib.import_module(package.name + ".claude_pair_transaction")
            print(pair.uninstall(enrollment=transfer))
            return 0
        github_fallback = False
        source_pack = None
        if source_options:
            if platform != "linux" or agent not in ("claude", "codex") or len(source_options) != 3:
                raise ValueError("Invalid Linux source pack options.")
            pack_size, pack_digest, fallback = source_options
            if fallback not in ("offline", "github") or not re.fullmatch(r"0|[1-9][0-9]{0,8}", pack_size):
                raise ValueError("Invalid Linux source pack operands.")
            github_fallback = fallback == "github"
            if pack_size != "0":
                imports = importlib.import_module(package.name + ".base_import")
                imports.receive_initial_pack(stream, project_pack, int(pack_size), pack_digest)
                source_pack = project_pack
        if source_pack is None and stream.read(1):
            raise ValueError("Unexpected bytes after Fleet Marshal enrollment.")
        if agent != "codex":
            installer = importlib.import_module(package.name + ".closed_node_agent")
            if agent == "claude":
                sys.path.insert(0, str(source / "install"))
                setup = importlib.import_module("marshal_install")
                provision = setup.Installer(setup.run_command, setup.STATE_DIR)
                provision.project_pack = source_pack
                provision.github_fallback = github_fallback
                installer.install_closed_pair(transfer, provision=provision, repo=setup.parse_repo(repo))
            else:
                installer.install_closed_pair(transfer)
            sys.stdout.buffer.write(protocol.receipt_bytes(
                host, port, key_path.read_bytes(), node_name=name, release_sha=commit,
                enrollment_sha=enrollment_hash, platform=platform, agent=agent,
            ))
            return 0
        transfer_path = staging / "enrollment.tar"
        transfer_path.write_bytes(enrollment)
        if platform == "macos":
            command = [str(source / "install/install-ai-link-mac-node"),
                       "--no-relay", "--python", sys.executable]
        elif platform == "linux":
            command = [str(source / "bin/marshal"), "install", "node"]
        else:
            raise ValueError("Unknown node platform.")
        command += ["--enrollment",
                   str(transfer_path), "--enrollment-sha256", enrollment_hash, "--repo", repo, "--yes"]
        if source_pack is not None:
            command.append("--source-pack-stdin")
        if github_fallback:
            command.append("--github-fallback")
        result = subprocess.run(command, cwd=checkout, env=COMMAND_ENV,
                                stdin=source_pack if source_pack is not None else subprocess.DEVNULL,
                                stdout=sys.stderr, check=False)
        if result.returncode:
            return result.returncode
        receipt = Path("/var/lib/marshal-install/node-receipt.json").read_bytes()
        protocol.read_receipt(receipt, host, port, node_name=name, release_sha=commit,
                     enrollment_sha=enrollment_hash, expected_pin=pin.encode(), platform=platform)
        sys.stdout.buffer.write(receipt)
        return 0


def bootstrap_command(name, host, port, release_sha, archive_sha, enrollment_sha, pin, repo, *,
                      platform="linux", agent="codex", source_pack=None, github_fallback=False, abandon=False):
    """Return one SSH remote command with a fixed bootstrap and quoted operands."""
    imports = (
        "import hashlib, importlib, io, os, re, shutil, struct, subprocess, sys, tarfile, tempfile\n"
        "from pathlib import Path, PurePosixPath\n"
    )
    constants = {
        "RELEASE_LIMIT": RELEASE_LIMIT, "TRANSFER_LIMIT": TRANSFER_LIMIT,
        "RELEASE_CONFIG": RELEASE_CONFIG, "GIT_FILES": GIT_FILES, "COMMAND_ENV": COMMAND_ENV,
    }
    definitions = "\n".join(inspect.getsource(function) for function in
                            (_git, _verify_checkout, _release_directory, restore_checkout, _bootstrap))
    guard = (
        "try:\n"
        "    code = _bootstrap(sys.argv[1:])\n"
        "except Exception as error:\n"
        "    reason = ' '.join(str(error).split()) or type(error).__name__\n"
        "    print(f'Fleet Marshal: {reason}', file=sys.stderr)\n"
        "    code = 78\n"
        "sys.exit(code)\n"
    )
    program = imports + "".join(f"{key} = {value!r}\n" for key, value in constants.items()) + definitions + guard
    repo_name, remote, project_commit = repo
    operands = ["-I", "-B", "-c", program, name, host, str(port), release_sha, archive_sha,
                enrollment_sha, pin.decode("ascii"), f"{repo_name}={remote}@{project_commit}"]
    if platform == "linux":
        if abandon:
            if agent != "claude" or source_pack is not None or github_fallback:
                raise ValueError("Abandon requires a Linux Claude enrollment.")
            operands.extend((platform, agent, "abandon"))
        elif source_pack is not None or github_fallback:
            size, digest = source_pack if source_pack is not None else (0, "-")
            operands.extend((platform, agent, str(size), digest, "github" if github_fallback else "offline"))
        elif agent != "codex":
            operands.extend((platform, agent))
        script = LINUX_ABANDON if abandon else LINUX_BOOTSTRAP
        return shlex.join(["/usr/bin/sudo", "-n", "--", "/bin/sh", "-c", script, "marshal-bootstrap", *operands])
    if platform != "macos":
        raise ValueError("Unknown node platform.")
    # Use a fixed, preinstalled interpreter. Neither SSH options nor
    # shell input can select an arbitrary privileged executable.
    check = shlex.quote("import sys; sys.exit(sys.version_info < (3, 11))")
    return (
        "for python in /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do "
        f'if [ -x "$python" ] && "$python" -IB -c {check} >/dev/null 2>&1; then '
        'exec /usr/bin/sudo -n -- "$python" ' + shlex.join([*operands, platform]) + "; fi; done; "
        "echo 'Fleet Marshal requires Python 3.11 or newer on the Mac.' >&2; exit 78"
    )
