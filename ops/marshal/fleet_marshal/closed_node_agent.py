"""Provision a Linux executor and its forced command for a verified enrollment."""

import hashlib
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile

from . import claude_pair_transaction as pair
from .node_contract import FAKE_API_KEY, MEM_AVAILABLE_KEY, NODE_AGENTS, node_resources_path
from .node_add_protocol import InstallError, ed25519, json_bytes, pair_name


def trusted_directory(path, mode=0o755, created=None):
    if path.parent != path:
        trusted_directory(path.parent, created=created)
    try:
        info = path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=mode)
        path.chmod(mode)
        info = path.lstat()
        if created:
            created(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise InstallError(f"Unsafe node installation directory {path}.")


def install_exact(path, contents, mode):
    """Publish only complete root-owned files. A retry may reuse identical files."""
    trusted_directory(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent) as staged:
        staged.write(contents)
        staged.flush()
        os.fchmod(staged.fileno(), mode)
        os.fsync(staged.fileno())
        try:
            os.link(staged.name, path)
            return
        except FileExistsError:
            pass
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != mode or info.st_size != len(contents)
            or path.read_bytes() != contents):
        raise InstallError(f"Existing {path} differs from this enrollment.")


def install_closed_pair(transfer, *, provision=None, repo=None):
    """Called by the exact-release bootstrap after checking enrollment and the host pin."""
    if transfer.agent != "claude" or provision is None:
        return _install(transfer, provision, repo, None)
    if os.geteuid() != 0 or transfer.platform != "linux":
        raise InstallError("Claude executor installation requires a Linux node and root.")
    with pair.pair_lock():
        trusted_directory(pair.RECEIPT.parent)
        binding = pair.enrollment_binding(transfer)
        if os.path.lexists(pair.RECEIPT):
            receipt = pair.PairReceipt.load()
            if (receipt.data["binding"] != binding or receipt.data["node"] != transfer.node_name
                    or receipt.data["repo"] != list(repo)
                    or receipt.data.get("share_login") != transfer.share_login):
                raise InstallError("Claude executor is already bound to another enrollment.")
            if receipt.data["phase"] == "installed":
                if receipt.data["release_sha"] != transfer.release_sha:
                    raise InstallError("Remove the installed Claude pair before changing its release.")
                receipt.check(home=False)
                if transfer.share_login:
                    shared = shared_identity(transfer.share_login, pwd.getpwnam(pair.ACCOUNT))
                    config = Path("/etc/ai-link/claude-share-login.json")
                    if config.read_bytes() != json_bytes(shared):
                        raise InstallError("Shared Claude account identity changed since enrollment.")
                ensure_claude_cli(transfer)
                return
            receipt.uninstall()
        pair.check_parent(pair.COMMAND)
        if pair.COMMAND.is_symlink():
            raise InstallError("Unsafe Claude executor login shell.")
        if pair.COMMAND.exists() and pair.COMMAND.read_bytes() != refusing_gate("claude"):
            raise InstallError("Active Claude pair lacks an installation receipt. Reconcile its installation first.")
        receipt = pair.PairReceipt({"binding": binding, "node": transfer.node_name, "repo": list(repo),
                                    "release_sha": transfer.release_sha,
                                    "share_login": transfer.share_login,
                                    "phase": "installing", "directories": {}, "files": {}})
        receipt.save()
        try:
            _install(transfer, provision, repo, receipt)
            receipt.data["phase"] = "installed"
            receipt.save()
        except BaseException as error:
            cause = " ".join(str(error).split())[:750] or type(error).__name__
            print(f"Fleet Marshal: {cause}", file=sys.stderr, flush=True)
            try:
                receipt.uninstall()
            except BaseException as rollback:
                detail = " ".join(str(rollback).split())[:750] or type(rollback).__name__
                raise InstallError(f"{cause}. Rollback failed: {detail}") from rollback
            raise


def ensure_claude_cli(transfer):
    from .claude_onboarding import ensure_cli
    ensure_cli(install=transfer.install_cli, account=transfer.share_login or pair.ACCOUNT)


def shared_identity(login, executor):
    try:
        human = pwd.getpwnam(login)
    except KeyError:
        raise InstallError(f"No existing Linux login {login} on this node.") from None
    if (human.pw_uid in (0, executor.pw_uid) or not Path(human.pw_dir).is_absolute()
            or human.pw_dir in ("/", executor.pw_dir)):
        raise InstallError("Shared login requires a separate unprivileged UID and home directory.")
    uid_min = 1000  # shadow's default when UID_MIN is omitted
    for line in Path("/etc/login.defs").read_text().splitlines():
        fields = line.partition("#")[0].split()
        if fields[:1] == ["UID_MIN"]:
            if len(fields) != 2 or not fields[1].isascii() or not fields[1].isdigit():
                raise InstallError("Invalid UID_MIN in /etc/login.defs.")
            uid_min = int(fields[1])
    shells = {line.partition("#")[0].strip() for line in Path("/etc/shells").read_text().splitlines()}
    if (human.pw_uid < uid_min or not human.pw_shell.startswith("/") or human.pw_shell not in shells
            or Path(human.pw_shell).name in ("nologin", "false")):
        raise InstallError("Shared login requires an ordinary login shell and a UID at or above UID_MIN.")
    return {"user": login, "uid": human.pw_uid, "home": human.pw_dir}


def install_shared_login(identity, publish, libexec):
    config = Path("/etc/ai-link/claude-share-login.json")
    sudoers = Path("/etc/sudoers.d/ai-link-claude-share-login")
    if os.path.lexists(config) or os.path.lexists(sudoers):
        raise InstallError("Shared Claude login configuration already exists outside this enrollment.")
    if identity is None:
        return
    uid = identity["uid"]
    publish(config, json_bytes(identity), 0o644)
    # Pin the numeric runas UID so passwd changes cannot redirect this grant.
    # Only the root-installed helper with its literal _shared operand is allowed.
    helper = libexec / "ai-link-claude-boundary"
    policy = (f"Defaults!{helper} !use_pty, !pam_session\n"
              f"{pair.ACCOUNT} ALL=(#{uid}) NOPASSWD:NOSETENV: {helper} _shared\n").encode()
    subprocess.run(["/usr/sbin/visudo", "-cf", "-"], input=policy, check=True, stdout=subprocess.DEVNULL)
    publish(sudoers, policy, 0o440)


def refusing_gate(agent):
    return (f"#!/bin/sh\necho '{agent} node driver unavailable. Admission is closed.' >&2\nexit 78\n").encode()


def _install(transfer, provision, repo, receipt):
    def publish(path, content, mode):
        if receipt:
            trusted_directory(path.parent, created=receipt.directory)
            if not os.path.lexists(path):
                receipt.file(path, content)
        install_exact(path, content, mode)

    agent = transfer.agent
    if agent == "codex" or agent not in NODE_AGENTS or transfer.platform != "linux" or os.geteuid() != 0:
        raise InstallError("Closed executor enrollment requires a Linux node and root.")
    if any(os.path.lexists(path) for path in (
            "/usr/local/lib/ai-link/controld.py", "/etc/systemd/system/ai-link-control.service")):
        raise InstallError("Coordinator detected. Install the Linux executor on a separate host.")
    account = f"ai-link-{agent}"
    home = Path("/var/lib") / account
    libexec = Path("/usr/local/libexec/ai-link")
    command = libexec / f"ai-link-{agent}-linux-task"
    binding = pair_name(transfer.node_name, agent)
    marker = Path("/etc/ai-link/node-agents") / agent / "enrollment"
    try:
        user = pwd.getpwnam(account)
    except KeyError:
        user = None
    if user and (not marker.exists() or user.pw_uid == 0 or user.pw_dir != str(home)
                 or user.pw_shell != str(command)):
        raise InstallError(f"Existing executor account {account} differs from this enrollment.")
    if not marker.exists() and os.path.lexists(home):
        raise InstallError(f"Executor home {home} already exists outside this enrollment.")
    if user and receipt:
        receipt.data["uid"] = user.pw_uid
        receipt.save()
    public = ed25519(transfer.transport)
    publish(marker, binding.encode() + b"\n" + transfer.signers + public + b"\n", 0o644)
    refusing_shell = refusing_gate(agent)
    activate = agent == "claude" and provision is not None
    if not activate or not command.exists():
        publish(command, refusing_shell, 0o755)
    allowed_signers = marker.with_name("allowed_signers")
    publish(allowed_signers, transfer.signers, 0o644)
    publish(command.with_suffix(".json"), json_bytes({
        "schema_version": 1, "provider": agent, "host_id": transfer.node_name,
        "endpoint_id": binding + "-ssh", "executor_user": account,
        "signer_principal": "ai-link-control:" + binding, "allowed_signers": str(allowed_signers),
        "state_dir": str(home / ".local/share" / account), "projects_dir": str(home / "projects"),
    }), 0o644)
    publish(home / ".ssh/authorized_keys",
                  f'restrict,command="{command}" '.encode() + public + b"\n", 0o644)
    if user is None:
        if receipt:
            receipt.data["created_account"] = True
            receipt.save()
        subprocess.run(["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home",
                        "--home-dir", str(home), "--shell", str(command), account], check=True)

    if not activate:
        return

    user = pwd.getpwnam(account)
    receipt.data["uid"] = user.pw_uid
    receipt.save()
    state = subprocess.check_output(["systemctl", "show", f"user@{user.pw_uid}.service",
                                     "-p", "ActiveState", "--value"], text=True).strip()
    if state not in ("active", "inactive", "failed"):
        raise InstallError("Claude executor user manager is transitioning.")
    receipt.data.update(remove_linger=not Path("/var/lib/systemd/linger", account).exists(),
                        stop_manager=state != "active")
    receipt.save()
    pair.require_idle(user.pw_uid)
    shared = shared_identity(transfer.share_login, user) if transfer.share_login else None
    if shared is None:
        pair.token_access(user.pw_gid)
    from .linux_node_sweep import install_timer
    from .node_contract import CLAUDE_MODELS
    from .node_execution_profiles import strict_settings
    from install_profile import package_files, stamp_worker_package

    worker = provision.worker_source()
    for name, mode in (("claude-node-driver.py", 0o644), ("ai-link-claude-boundary", 0o755),
                       ("ai-link-claude-session-view", 0o644), ("ai-link-claude-settings.json", 0o644),
                       ("claude-fake-api.py", 0o644)):
        publish(libexec / name, (worker / name).read_bytes(), mode)
    ensure_claude_cli(transfer)
    # The HOME and SSH gate stay under root control. Give the CLI writable
    # login, project and state directories without following an account link.
    for name in (".claude", ".local", "projects"):
        path = home / name
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
        else:
            receipt.directory(path)
        created = str(path) in receipt.data["directories"]
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if info.st_uid not in (0, user.pw_uid) or info.st_mode & 0o022:
                raise InstallError(f"Unsafe executor directory {path}.")
            if created:
                os.fchown(fd, user.pw_uid, user.pw_gid)
            elif (info.st_uid, info.st_gid) != (user.pw_uid, user.pw_gid):
                raise InstallError(f"Existing executor directory ownership differs at {path}.")
        finally:
            os.close(fd)
    checkout = home / "projects" / repo[0]
    if not os.path.lexists(checkout) or (
            checkout.is_dir() and not checkout.is_symlink() and next(checkout.iterdir(), None) is None):
        stage = receipt.stage(user)
        # Import or clone as the executor inside its receipt-owned stage.
        # Publish the verified tree only after validating its exact base.
        staged = stage / "checkout"
        provision.clone_checkout(account, staged, repo)
        provision.check_checkout(account, staged, repo, "Inspect the staged Claude checkout.")
        if not stat.S_ISDIR(staged.lstat().st_mode):
            raise InstallError("Expected staged Claude checkout directory.")
        receipt.data.update(checkout=str(checkout), checkout_digest=pair.checkout_digest(staged))
        receipt.save()
        os.rename(staged, checkout)
        receipt.remove_stage()
    else:
        provision.check_checkout(account, checkout, repo, "Inspect the existing Claude checkout.")
    install_shared_login(shared, publish, libexec)
    # Keep the running Codex endpoint on its own installed package/catalog.
    package = Path(__file__).resolve().parent
    library = Path("/usr/local/lib/ai-link-claude")
    for relative, source in package_files(package).items():
        publish(library / package.name / relative, source.read_bytes(), 0o644)
    publish(libexec / "uninstall-ai-link-claude", (
        "#!/usr/bin/python3 -IB\n"
        "import argparse, subprocess, sys\n"
        f"sys.path.insert(0, {str(library)!r})\n"
        f"from {package.name}.claude_pair_transaction import InstallError, uninstall\n"
        'parser = argparse.ArgumentParser(description="Remove the installed Claude executor pair.")\n'
        'parser.add_argument("--purge-token", action="store_true")\n'
        "try:\n"
        "    uninstall(purge_token=parser.parse_args().purge_token)\n"
        "except (InstallError, OSError, ValueError, subprocess.CalledProcessError) as error:\n"
        '    print(f"Fleet Marshal: {error}", file=sys.stderr)\n'
        '    sys.exit(getattr(error, "code", 70))\n'
    ).encode(), 0o755)
    for source, target in (("ai-link-codex-catalog", "ai-link-claude-catalog"),
                           ("ai-link-verify-capability", "ai-link-claude-verify-capability"),
                           ("ai-link-restore-bundle", "ai-link-claude-restore-bundle"),
                           ("codex-provider-capacity", "claude-provider-capacity")):
        publish(libexec / target, (worker / source).read_bytes(), 0o755)
    slice_data = (package.parent / "install/ai-link-codex.slice").read_bytes()
    publish(Path("/etc/systemd/user/ai-link-claude.slice"), slice_data, 0o644)
    declaration = receipt.declaration
    if not os.path.lexists(declaration):
        publish(declaration, json_bytes({
            "profiles": [strict_settings("claude")], "models": list(CLAUDE_MODELS.values()),
        }), 0o644)
    if transfer.min_mem_available_mib is not None:
        # This is site configuration and survives executor replacement.
        path = node_resources_path(transfer.node_name, agent)
        floor = {MEM_AVAILABLE_KEY: transfer.min_mem_available_mib}
        if transfer.fake_api and os.path.lexists(path):
            from marshal_install import put_file
            trusted_directory(path.parent)
            put_file(path, json_bytes({**floor, FAKE_API_KEY: True}), 0o644, previous=json_bytes(floor))
        else:
            install_exact(path, json_bytes({**floor, **({FAKE_API_KEY: True} if transfer.fake_api else {})}), 0o644)
    subprocess.run(["loginctl", "enable-linger", account], check=True)
    subprocess.run(["systemctl", "start", f"user@{user.pw_uid}.service"], check=True)
    subprocess.run(["runuser", "-u", account, "--", "env", f"XDG_RUNTIME_DIR=/run/user/{user.pw_uid}",
                    "systemctl", "--user", "daemon-reload"], check=True)
    endpoint = stamp_worker_package((worker / "ai-link-codex-task").read_bytes(), __package__)
    if command.read_bytes() == refusing_shell:
        publish(command, refusing_shell, 0o755)
        with tempfile.TemporaryDirectory(dir=libexec) as staging:
            staged = Path(staging) / command.name
            install_exact(staged, endpoint, 0o755)
            if str(command) not in receipt.data["files"]:
                receipt.data["restore_gate"] = refusing_shell.decode()
            receipt.data["gate_transition"] = hashlib.sha256(refusing_shell).hexdigest()
            receipt.file(command, endpoint)
            os.replace(staged, command)
            del receipt.data["gate_transition"]
    else:
        publish(command, endpoint, 0o755)
    install_timer("claude", publish)
