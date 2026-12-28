"""Administrator entry point for enrolling a named node executor."""

from __future__ import annotations

import argparse
import base64
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile

from .agent_node_grants import grant_reason
from .base_import import PACK_TIMEOUT, build_initial_pack
from .errors import AiLinkError, UsageError
from .linux_node_catalog import (
    LINUX_AGENTS, LOGIN_RE, MACOS_EXECUTOR, NodeAgentRoute, LinuxNode, _read_config, catalog_document, load_linux_nodes,
    parse_linux_nodes, valid_ssh_host,
)
from .marshal_output import public_text
from .node_add_protocol import diagnostic, ed25519, endpoint, fingerprint, host_pin, test_stand_options, validate_enrollment_options
from .node_contract import MIN_TEST_STAND_MEM_MIB
from .node_add_release import RELEASE_LIMIT, bootstrap_command, request_payload
from .registry import NAME_RE, canonical_remote

CONFIG = Path("/etc/marshal/node-add.json")
HELPER = "/usr/local/lib/ai-link/marshal_node_add.py"
RELEASE_ARCHIVE = "/usr/local/lib/ai-link/marshal-release.tar"


def parse_repo(spec):
    name, eq, address = spec.partition("=")
    remote, at, commit = address.rpartition("@")
    if (not eq or not at or not NAME_RE.fullmatch(name)
            or not re.fullmatch(r"[0-9a-f]{40}", commit)
            or not remote.startswith("https://")
            or any(char.isspace() or not char.isprintable() for char in remote)):
        raise UsageError("Use --repo NAME=REMOTE@SHA with an HTTPS GitHub URL and full commit SHA.")
    canonical_remote(remote, "repository")
    return [name, remote, commit]


def load_settings():
    try:
        settings = _read_config(Path("/"), CONFIG, owner=0, mode=0o644, limit=4096)
    except FileNotFoundError:
        raise UsageError("Run this command on a coordinator with Fleet Marshal node enrollment installed.") from None
    if (not isinstance(settings, dict)
            or set(settings) != {"release_sha", "repo", "release", "release_sha256"}
            or not isinstance(settings["release_sha"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", settings["release_sha"])
            or not isinstance(settings["release_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", settings["release_sha256"])
            or settings["release"] != RELEASE_ARCHIVE):
        raise AiLinkError("Invalid coordinator release settings. Check the coordinator installation.")
    repo = settings["repo"]
    if (not isinstance(repo, list) or len(repo) != 3 or any(not isinstance(v, str) for v in repo)
            or parse_repo(f"{repo[0]}={repo[1]}@{repo[2]}") != repo):
        raise AiLinkError("Invalid project in the coordinator release settings.")
    return settings


def archive_bytes(settings, *, expected_uid=0):
    descriptor = os.open(settings["release"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o644 or not 0 < info.st_size <= RELEASE_LIMIT):
            raise AiLinkError("Unsafe coordinator release archive. Check the coordinator installation.")
        data = stream.read(RELEASE_LIMIT + 1)
    if len(data) > RELEASE_LIMIT or hashlib.sha256(data).hexdigest() != settings["release_sha256"]:
        raise AiLinkError("Coordinator release archive SHA-256 mismatch. Check the coordinator installation.")
    return data


def run_command(args, *, input=None):
    if hasattr(input, "fileno"):
        return subprocess.run(args, stdin=input, timeout=2 * PACK_TIMEOUT, capture_output=True, check=False)
    stdin = {"stdin": subprocess.DEVNULL} if input is None else {"input": input}
    return subprocess.run(args, capture_output=True, check=False, **stdin)


def key_from_pin(pin, host, port):
    _, _, key = pin.partition(b" ")
    if pin != host_pin(host, port, key):
        raise AiLinkError("The recorded SSH pin does not match this address.")
    return ed25519(key)


def known_host_files(home):
    return (
        home / ".ssh/known_hosts", home / ".ssh/known_hosts2",
        Path("/etc/ssh/ssh_known_hosts"), Path("/etc/ssh/ssh_known_hosts2"),
    )


def local_pin(run, address, files):
    keys = {}
    seen = False
    for path in files:
        if not path.exists():
            continue
        result = run(["ssh-keygen", "-F", address, "-f", str(path)])
        if result.returncode not in (0, 1) or result.stderr:
            raise AiLinkError(f"Cannot read SSH host pins from {path}.")
        for line in result.stdout.splitlines():
            if not line or line.startswith(b"#"):
                continue
            seen = True
            fields = line.split()
            if fields[0] == b"@revoked":
                raise AiLinkError("SSH host key is revoked in known_hosts. Review the host through a trusted channel.")
            if len(fields) >= 3 and fields[1] == b"ssh-ed25519":
                key = ed25519(b" ".join(fields[1:3]))
                keys.setdefault(key, path)
    if len(keys) > 1:
        raise AiLinkError("Conflicting Ed25519 keys in known_hosts. Verify this host before retrying.")
    if keys:
        return next(iter(keys.items()))
    if seen:
        raise AiLinkError("This host is already known without an Ed25519 pin. Verify its Ed25519 key "
                          "independently and record it in known_hosts before retrying.")
    return None, None


def discovered_key(run, host, port, address):
    result = run(["ssh-keyscan", "-T", "5", "-p", str(port), "-t", "ed25519", host])
    keys = set()
    for line in result.stdout.splitlines():
        fields = line.split()
        if not fields or line.startswith(b"#"):
            continue
        if len(fields) != 3 or fields[0].lower() != address.lower().encode():
            raise AiLinkError("Unexpected SSH host key scan response.")
        keys.add(ed25519(b" ".join(fields[1:])))
    if result.returncode or len(keys) != 1:
        raise AiLinkError("Could not obtain one Ed25519 host key. Check SSH and verify the host address.")
    return keys.pop()


def ssh_command(host, port, login, identity, pin_path, remote):
    # The administrator's agent is inherited. Ignore SSH configuration that
    # could select a proxy, forward the agent, or bypass the explicit pin.
    quoted_path = '"' + str(pin_path).replace("\\", "\\\\").replace('"', '\\"') + '"'
    command = [
        "ssh", "-F", "/dev/null", "-T", "-p", str(port), "-l", login,
        "-o", "BatchMode=yes", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", f"UserKnownHostsFile={quoted_path}",
        "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2",
    ]
    if identity is not None:
        command.extend(("-o", "IdentitiesOnly=yes", "-i", str(identity)))
    return [*command, "--", host, remote]


def helper(run, action, **fields):
    result = run(["sudo", "-n", "--", HELPER],
                 input=json.dumps({"action": action, **fields}).encode())
    if result.returncode:
        detail = diagnostic(result.stderr).removeprefix("Fleet Marshal: ")
        if detail.startswith("sudo:") or not detail:
            raise AiLinkError(f"Coordinator helper refused. Check local sudo authorization "
                              f"and run sudo -v if needed. {detail}".rstrip())
        raise AiLinkError(detail)
    try:
        response = json.loads(result.stdout)
    except (UnicodeError, ValueError):
        response = None
    if not isinstance(response, dict):
        raise AiLinkError("Invalid coordinator helper response. Retry the same node add command.")
    return response


def confirm(prompt, ask):
    if ask(prompt).strip().lower() not in ("y", "yes"):
        raise UsageError("Enrollment declined.")


def edit_agent_grant(run, action, name, reason, *, write=False, profile=None):
    from .agent_node_grants import grant_reason

    reason = grant_reason(reason)
    options = {"write": write} if action == "allow-agents" else {}
    if profile is not None:
        options["profile"] = profile
    reply = helper(run, action, name=name, reason=reason, **options)
    expected = "allowed" if action == "allow-agents" else "denied"
    if reply.get("status") != expected:
        raise AiLinkError("Invalid agent node grant response. Retry the same command.")
    access = "read and scoped write" if write else "read only"
    if profile is not None:
        access += f", profile {profile}"
    detail = f" ({access})" if action == "allow-agents" else ""
    print(f"Domestic standing access to {name}: {expected}{detail}.")


def enrollment_agent_grant(args, run, tty, ask):
    if args.agent != "claude":
        return
    if args.allow_agents or args.allow_agents_write:
        flag = "--allow-agents-write" if args.allow_agents_write else "--allow-agents"
        write = args.allow_agents_write
        reason = f"Explicitly approved at Claude enrollment with {flag}."
    elif tty and not args.yes:
        selection = ask(f"Allow domestic standing sessions on {args.name}? [r]ead-only, [w]rite, [N]o: ")
        selection = selection.strip().lower()
        if selection not in ("r", "w"):
            return
        write = selection == "w"
        reason = ask("Reason for granting access: ")
    else:
        return
    edit_agent_grant(run, "allow-agents", args.name, reason, write=write)


def abandon(name, identity, *, run, settings):
    prepared = helper(run, "abandon-prepare", name=name)
    if prepared.get("status") == "absent":
        print(f"No unfinished Claude enrollment for {name}.")
        return
    if prepared.get("status") != "ready" or not isinstance(prepared.get("ticket"), str):
        raise AiLinkError("Invalid coordinator cancellation response. Retry the same command.")
    cleanup = "not-started"
    if prepared.get("enrollment") is not None:
        request = prepared["request"]
        if identity is None:
            identity = request.get("admin_identity")
        pin = request["known_hosts"].encode("ascii")
        raw = base64.b64decode(prepared["enrollment"], validate=True)
        if settings is None:
            settings = load_settings()
        archive = archive_bytes(settings)
        remote = bootstrap_command(
            name, request["host"], request["port"], settings["release_sha"], settings["release_sha256"],
            hashlib.sha256(raw).hexdigest(), pin, tuple(request["repo"]), agent="claude", abandon=True,
        )
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="marshal-host-") as temporary:
            pin_path = Path(temporary) / "known_hosts"
            pin_path.write_bytes(pin)
            command = ssh_command(request["host"], request["port"], request["login"], identity, pin_path, remote)
            try:
                result = run(command, input=request_payload(archive, raw))
            except subprocess.TimeoutExpired as error:
                raise AiLinkError(f"Node removal timed out. Retry marshal node abandon {name}.") from error
        retry = f"Retry marshal node abandon {name} --ssh-identity FILE."
        if result.returncode:
            detail = diagnostic(result.stderr).removeprefix("Fleet Marshal: ")
            raise AiLinkError(f"Node cleanup could not be verified (SSH exit {result.returncode}). {detail} {retry}")
        reply = result.stdout.strip()
        if reply == b"different-enrollment":
            raise AiLinkError(f"The node has a different Claude enrollment. Inspect that pair. {retry}")
        if reply not in (b"removed", b"absent"):
            raise AiLinkError(f"Invalid node removal response. {retry}")
        cleanup = reply.decode("ascii")
    finished = helper(run, "abandon-finish", name=name, ticket=prepared["ticket"], node_cleanup=cleanup)
    if finished.get("status") not in ("abandoned", "absent"):
        raise AiLinkError("Invalid coordinator cancellation response. Retry the same command.")
    print(f"Abandoned unfinished Claude enrollment for {name}.")


def enroll(args, *, run, settings, home, tty, ask):
    options = validate_enrollment_options(args.agent, args.share_login, args.install_cli, platform=args.platform)
    options.update(test_stand_options(args.platform, args.agent, args.test_stand_min_mem,
                                      args.test_stand_fake_api, share_login=args.share_login))
    existing = args.host is None
    if existing:
        node = load_linux_nodes().get(args.name)
        if node is None or node.platform != "linux" or args.platform != "linux":
            raise UsageError("For a new node or a macOS node specify --host.")
        ports = {route.ssh["port"] for route in node.routes.values() if route.ssh}
        if node.host is None:
            # The pre-catalog installation exposes only file metadata to this login.
            address_record = helper(run, "address", name=args.name)
            host, port = address_record.get("host"), address_record.get("port")
            endpoint(host, port)
        else:
            if len(ports) != 1:
                raise UsageError("The existing node has no unique SSH port. Specify --host and --port.")
            host, port = node.host, ports.pop()
        if args.port is not None and args.port != port:
            raise UsageError("--port differs from the existing node's pinned SSH port.")
    else:
        host, port = args.host.lower(), args.port or 22
    address = endpoint(host, port)
    # Check naming and static reservations before permitting changes.
    route = NodeAgentRoute(args.name, args.agent, {
        "host": host, "port": port, "user": args.login,
        "identity": "/unused/identity", "known_hosts": "/unused/known_hosts",
    })
    node = LinuxNode(args.name, host=host, platform=args.platform, routes={args.agent: route})
    parse_linux_nodes(catalog_document({node.host_id: node}))
    repo = parse_repo(args.repo) if args.repo else settings["repo"]
    source_history = getattr(args, "allow_source_history", False)
    source_checkout = getattr(args, "source_checkout", None)
    github_fallback = getattr(args, "github_fallback", False)
    if (source_history or github_fallback) and (args.platform != "linux" or args.agent not in {"claude", "codex"}):
        raise UsageError("Source packs and GitHub fallback require a Linux Claude or Codex executor.")
    if source_checkout is not None and not source_history:
        raise UsageError("--source-checkout requires --allow-source-history.")
    release = settings["release_sha"]
    identity = args.ssh_identity.expanduser().absolute() if args.ssh_identity else None
    if identity and (not identity.is_file() or not os.access(identity, os.R_OK)):
        raise UsageError("--ssh-identity must be a readable SSH identity file.")
    key, source = (None, None) if existing else local_pin(run, address, known_host_files(home))
    if existing:
        pin_source = "the installed node's pinned Ed25519 key"
    elif source:
        pin_source = str(source)
    elif args.accept_new_host_key:
        pin_source = "recorded enrollment pin, or a new Ed25519 key with separate fingerprint approval"
    else:
        pin_source = "recorded enrollment pin, or an Ed25519 key already pinned in known_hosts"
    print(f"Plan to enroll Fleet Marshal node {node.host_id}")
    print(f"  Platform {args.platform}, agent {args.agent}")
    if args.test_stand_fake_api:
        print("  Claude API uses the scripted loopback server.")
    print(f"  Admin SSH {args.login}@{address} using " + (str(identity) if identity else "your SSH agent and identities"))
    print(f"  Host pin from {pin_source}")
    if key:
        print(f"  Ed25519 {fingerprint(key)}")
    print(f"  Fleet Marshal release {release}")
    print(f"  Project {repo[0]} from {repo[1]} at {repo[2]}")
    print(f"  Endpoint {route.endpoint_id}, lane {route.lane_id}")
    if args.test_stand_min_mem is not None:
        print(f"WARNING: {node.host_id}/{args.agent} is a test stand. "
              f"Minimum available memory: {args.test_stand_min_mem} MiB.", flush=True)
    if source_history:
        print(f"  Allow transfer of {repo[0]} and its reachable Git history to {route.lane_id}.")
    if github_fallback:
        print("  Allow cloning from GitHub if installation has no source pack or existing checkout.")
    if args.agent == "claude":
        if args.share_login:
            print(f"  Shared Claude login: tasks run as user {args.share_login}.")
        if args.install_cli:
            print("  Install the pinned Claude Code CLI, bubblewrap, socat and ripgrep on the node.")
        print("  Test the forced command, pinned CLI, strict profile and API access before publishing.")
    elif args.agent != "codex":
        print("  Install the executor account and forced command. Admission stays closed.")
    else:
        if args.install_cli:
            print("  Install the pinned Codex CLI on the node.")
        print("  Use local sudo to prepare keys and publish catalog, registry and inventory.")
    print("  Use remote noninteractive sudo to verify the release and install the node.")
    if args.agent in ("codex", "claude"):
        print("  Allow running work to finish, then restart coordinator services and restore the runner's state.",
          flush=True)
    if args.allow_agents or args.allow_agents_write:
        access = "read and scoped write" if args.allow_agents_write else "read only"
        print(f"  Allow domestic standing sessions on {args.name} ({access}).")
    if args.dry_run:
        return
    if not args.yes and not tty:
        raise UsageError("No interactive terminal. Review --dry-run and pass --yes to proceed.")
    if os.geteuid() == 0:
        raise UsageError("Run marshal node add as the SSH administrator without sudo.")
    if not args.yes:
        confirm("Apply this enrollment plan? [y/N] ", ask)

    agent_option = {} if args.agent == "codex" else {"agent": args.agent}
    if key is None:
        reply = helper(run, "lookup", name=node.host_id, host=host, port=port, **agent_option)
        if reply.get("status") == "recorded" and isinstance(reply.get("known_hosts"), str):
            key = key_from_pin(reply["known_hosts"].encode("ascii"), host, port)
            print(f"  Ed25519 {fingerprint(key)} from the enrollment journal", flush=True)
        elif reply.get("status") != "unknown":
            raise AiLinkError("Invalid recorded SSH pin response.")
        elif existing:
            raise UsageError("The installed node pin is unavailable. Check its enrollment before retrying.")
        elif not args.accept_new_host_key:
            raise UsageError("No Ed25519 key is pinned. Verify and record it in known_hosts, "
                             "or use --accept-new-host-key from a terminal.")
        elif not tty:
            raise UsageError("A new SSH host key requires separate fingerprint approval in a terminal.")
        else:
            key = discovered_key(run, host, port, address)
            print(f"{address} Ed25519 {fingerprint(key)}", flush=True)
            confirm("Compare this fingerprint through an independent trusted channel. Approve it? [y/N] ", ask)

    pin = host_pin(host, port, key)
    if args.platform == "macos":
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="marshal-host-") as temporary:
            pin_path = Path(temporary) / "known_hosts"
            pin_path.write_bytes(pin)
            result = run(ssh_command(host, port, args.login, identity, pin_path,
                                     "/usr/bin/uname -s && /usr/bin/uname -m"))
        if result.returncode or result.stdout.splitlines() not in (
            [b"Darwin", b"arm64"], [b"Darwin", b"x86_64"],
        ):
            raise AiLinkError("The pinned macOS host must report Darwin on arm64 or x86_64. "
                              "Check the address, administrator login, SSH pin and architecture.")
    request = {
        **agent_option, **options, "name": node.host_id, "host": host, "port": port, "login": args.login,
        "known_hosts": pin.decode("ascii"), "release_sha": release, "repo": repo,
    }
    if args.platform == "macos":
        request["platform"] = args.platform
    if source_history:
        request["source_history"] = True
    admin = {"admin_identity": str(identity)} if args.agent == "claude" and identity else {}
    prepared = helper(run, "prepare", request=request, **admin)
    status = prepared.get("status")
    if status == "enrolled-closed":
        print(f"{route.lane_id} enrolled. Admission closed until its driver is installed.")
        return
    if status == "already-connected":
        print(f"{node.host_id} is already connected.")
        enrollment_agent_grant(args, run, tty, ask)
        return
    if status == "receipt-recorded":
        receipt = prepared.get("receipt")
        if not isinstance(receipt, str):
            raise AiLinkError("Invalid recorded receipt response.")
    elif status == "prepared":
        encoded = prepared.get("enrollment")
        enrollment_sha = prepared.get("enrollment_sha")
        try:
            enrollment = base64.b64decode(encoded, validate=True)
        except (TypeError, ValueError):
            raise AiLinkError("Invalid coordinator enrollment data.") from None
        if hashlib.sha256(enrollment).hexdigest() != enrollment_sha:
            raise AiLinkError("Coordinator enrollment SHA-256 mismatch.")
        archive = archive_bytes(settings)
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="marshal-host-") as temporary, \
                tempfile.TemporaryFile() as payload:
            pin_path = Path(temporary) / "known_hosts"
            pin_path.write_bytes(pin)
            body = request_payload(archive, enrollment)
            bootstrap_options = {}
            if github_fallback:
                bootstrap_options["github_fallback"] = True
            if source_history:
                payload.write(body)
                try:
                    size, digest = build_initial_pack(source_checkout or Path.cwd(), repo, payload)
                except (OSError, subprocess.SubprocessError) as error:
                    raise AiLinkError("Cannot package the enrollment commit. Check --source-checkout and its local history.") from error
                bootstrap_options["source_pack"] = (size, digest)
                payload.seek(0)
                body = payload
            remote = bootstrap_command(
                node.host_id, host, port, release, settings["release_sha256"], enrollment_sha, pin, tuple(repo),
                platform=args.platform, **agent_option, **bootstrap_options,
            )
            try:
                result = run(ssh_command(host, port, args.login, identity, pin_path, remote), input=body)
            except subprocess.TimeoutExpired as error:
                raise AiLinkError("Remote node setup timed out. Retry the same enrollment.") from error
        if result.returncode:
            detail = diagnostic(result.stderr)
            if detail.startswith("Fleet Marshal: "):
                reason = detail.removeprefix("Fleet Marshal: ")
                remedy = (f" Retry the same command or run marshal node abandon {node.host_id}."
                          if args.agent == "claude" else " Retry the same marshal node add command.")
                raise AiLinkError(f"Remote node setup failed (SSH exit {result.returncode}). {reason}{remedy}")
            raise AiLinkError(
                f"Remote node setup failed (SSH exit {result.returncode}). {detail} "
                "Check SSH access and the pinned key, and allow noninteractive remote sudo. "
                "Retry the same marshal node add command."
            )
        if not 0 < len(result.stdout) <= 16 * 1024:
            raise AiLinkError("No valid node receipt returned. Retry the same marshal node add command.")
        receipt = base64.b64encode(result.stdout).decode()
    else:
        raise AiLinkError("Invalid coordinator enrollment response.")
    published = helper(run, "publish", request=request, receipt=receipt)
    if published.get("status") == "enrolled-closed":
        print(f"{route.lane_id} enrolled. Admission closed until its driver is installed.")
        return
    elif published.get("status") == "connected":
        print(f"{node.host_id} connected as {route.lane_id}.")
        if args.platform == "linux":
            revoke_join_access(run, host, port, args.login, identity, pin)
    elif published.get("status") == "already-connected":
        print(f"{node.host_id} is already connected.")
    else:
        raise AiLinkError("Invalid coordinator publication response. Retry the same node add command.")
    enrollment_agent_grant(args, run, tty, ask)


JOIN_REVOKE = (
    "if sudo -n test -x /usr/local/sbin/marshal-node-join; then "
    "sudo -n systemd-run --quiet --on-active=20s /bin/sh /usr/local/sbin/marshal-node-join --remove "
    "&& echo scheduled; else echo absent; fi"
)


def revoke_join_access(run, host, port, login, identity, pin):
    """Ask a node prepared by marshal-node-join.sh to drop its temporary admin login.

    Best effort: the join script also expires on its own timer. The removal is
    scheduled a few seconds later so this SSH session can close first.
    """
    if not pin:
        return
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="marshal-host-") as temporary:
        pin_path = Path(temporary) / "known_hosts"
        pin_path.write_bytes(pin)
        result = run(ssh_command(host, port, login, identity, pin_path, JOIN_REVOKE))
    answer = result.stdout.decode("utf-8", "replace").strip() if result.returncode == 0 else ""
    if answer == "scheduled":
        print(f"Temporary admin access for {login} will be removed from the node in 20 seconds.")
    elif answer != "absent":
        print(f"Could not remove the temporary admin access automatically; on the node run: "
              f"sudo sh marshal-node-join.sh --remove")


def list_nodes(machine):
    from .inventory import SYSTEM_INVENTORY_PATH, load_inventory
    from .nodes import NodeLog, effective_nodes

    catalog = load_linux_nodes()
    entries = {}
    source = "inventory"
    if SYSTEM_INVENTORY_PATH.exists():
        inventory = load_inventory(SYSTEM_INVENTORY_PATH)
        log = NodeLog(Path("/var/lib/ai-link"))
        if log.path.is_file() and os.geteuid() == 0:
            profile = CONFIG.with_name("coordinator-install.json")
            accounts = {}
            if profile.is_file():
                accounts = _read_config(Path("/"), profile, owner=0, mode=0o644, limit=64 * 1024)["accounts"]
            uid = pwd.getpwnam(accounts.get("service_user", "ai-link-control")).pw_uid
            gid = grp.getgrnam(accounts.get("client_group", "ai-link-control-client")).gr_gid
            log = NodeLog(log.root, expected_owner_uid=uid, expected_group_gid=gid)
        if os.access(log.root, os.X_OK) and (not log.path.exists() or os.access(log.path, os.R_OK)):
            entries = {item.lane: item for item in effective_nodes(inventory, log.lifecycles()).values()}
            source = "lifecycle"
        else:
            entries = {node.lane: node for node in inventory.nodes.values()}
    rows = []
    for name, node in sorted(catalog.items()):
        for agent in sorted(node.agents):
            lane = node.route(agent).lane_id
            entry = entries.get(lane)
            rows.append({"name": name, "lane": lane,
                         "state": entry.state if entry else "unpublished",
                         "node_id": entry.node_id if entry else None})
    if machine:
        print(json.dumps({"nodes": rows, "state_source": source}, sort_keys=True))
    elif rows:
        for row in rows:
            identity = f"  {row['node_id']}" if row["node_id"] else ""
            print(f"{row['name']}  {row['lane']}  {row['state']}{identity}")
        if source == "inventory":
            print("Showing inventory states. The owner CLI can read lifecycle states.")
    else:
        print("No named nodes.")


def port_number(text):
    port = int(text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def main(argv, *, run=run_command, settings=None, home=None, tty=None, ask=input):
    try:
        tty = sys.stdin.isatty() if tty is None else tty
        if argv[0] == "list":
            list_nodes("--json" in argv[1:])
            return 0
        if argv[0] == "status":
            parser = argparse.ArgumentParser(prog="marshal node status")
            parser.add_argument("name")
            parser.add_argument("--json", action="store_true")
            args = parser.parse_args(argv[1:])
            print(json.dumps(helper(run, "sweep-status", name=args.name), sort_keys=True,
                             indent=2 if args.json else None))
            return 0
        if argv[0] == "abandon":
            parser = argparse.ArgumentParser(prog="marshal node abandon",
                                             description="Cancel an unfinished Claude enrollment.")
            parser.add_argument("name")
            parser.add_argument("--ssh-identity", type=Path)
            args = parser.parse_args(argv[1:])
            if os.geteuid() == 0:
                raise UsageError("Run marshal node abandon as the SSH administrator without sudo.")
            identity = args.ssh_identity.expanduser().absolute() if args.ssh_identity else None
            if identity and (not identity.is_file() or not os.access(identity, os.R_OK)):
                raise UsageError("--ssh-identity must be a readable SSH identity file.")
            abandon(args.name, identity, run=run, settings=settings)
            return 0
        if argv[0] in ("allow-agents", "deny-agents"):
            action = argv[0]
            parser = argparse.ArgumentParser(prog=f"marshal node {action}")
            parser.add_argument("name")
            parser.add_argument("--reason", help="owner's reason for this decision")
            if action == "allow-agents":
                parser.add_argument("--agent", choices=("claude",), default="claude")
                parser.add_argument("--write", action="store_true", help="also allow scoped repository writes")
                parser.add_argument("--profile", help="approved node execution profile for agent tasks "
                                    "(default strict)")
            args = parser.parse_args(argv[1:])
            if args.reason is None and not tty:
                raise UsageError("Pass --reason when running without a terminal.")
            reason = ask("Reason for this decision: ") if args.reason is None else args.reason
            edit_agent_grant(run, action, args.name, reason, write=getattr(args, "write", False),
                             profile=getattr(args, "profile", None))
            return 0
        parser = argparse.ArgumentParser(
            prog="marshal node add", description="Install and enroll a node executor from its coordinator.",
        )
        parser.add_argument("name")
        parser.add_argument("--host", help="SSH host (defaults to the installed node for additional agents)")
        parser.add_argument("--platform", choices=("linux", "macos"), default="linux")
        parser.add_argument("--agent", default="codex")
        parser.add_argument("--test-stand-min-mem", type=int, metavar="MIB",
                            help=f"declare a Linux test stand with a memory floor of at least {MIN_TEST_STAND_MEM_MIB} MiB")
        parser.add_argument("--test-stand-fake-api", action="store_true",
                            help="enable the scripted loopback API on a dedicated Linux Claude test stand")
        parser.add_argument("--port", type=port_number)
        parser.add_argument("--login")
        parser.add_argument("--share-login", metavar="USER", help="run Claude with the existing login and UID of USER")
        parser.add_argument("--install-cli", action="store_true", help="install the pinned Linux CLI (and sandbox tools for Claude)")
        parser.add_argument("--ssh-identity", type=Path)
        parser.add_argument("--accept-new-host-key", action="store_true")
        parser.add_argument("--repo", metavar="NAME=REMOTE@SHA")
        parser.add_argument("--allow-source-history", action="store_true",
                            help="allow this Linux executor to receive the selected repository and its Git history")
        parser.add_argument("--source-checkout", type=Path,
                            help="local complete checkout for the source pack (default: current directory)")
        parser.add_argument("--github-fallback", action="store_true",
                            help="allow cloning from GitHub during Linux installation without a source pack")
        parser.add_argument("--yes", action="store_true")
        parser.add_argument("--dry-run", action="store_true")
        grants = parser.add_mutually_exclusive_group()
        grants.add_argument("--allow-agents", action="store_true", help="allow domestic standing reads on this Claude node")
        grants.add_argument("--allow-agents-write", action="store_true", help="allow domestic standing reads and scoped writes")
        args = parser.parse_args(argv[1:])
        if args.agent not in LINUX_AGENTS or (args.agent != "codex" and args.platform != "linux"):
            raise UsageError("Choose codex on macOS, or codex, claude or antigravity on Linux.")
        if (args.allow_agents or args.allow_agents_write) and args.agent != "claude":
            raise UsageError("--allow-agents and --allow-agents-write require --agent claude.")
        if args.login is None:
            args.login = pwd.getpwuid(os.getuid()).pw_name
        if ((args.host is not None and not valid_ssh_host(args.host)) or not LOGIN_RE.fullmatch(args.login)
                or args.login == "root"):
            raise UsageError("Use a valid --host and non-root --login.")
        if args.platform == "macos" and args.login == MACOS_EXECUTOR:
            raise UsageError(f"Specify the macOS administrator with --login. {MACOS_EXECUTOR} is the executor.")
        enroll(args, run=run, settings=load_settings() if settings is None else settings,
               home=Path.home() if home is None else home,
               tty=tty, ask=ask)
        return 0
    except (AiLinkError, OSError, ValueError) as error:
        print(public_text(f"Fleet Marshal: {error}"), file=sys.stderr)
        return getattr(error, "exit_code", 65)
    except (KeyboardInterrupt, EOFError):
        print(f"Fleet Marshal: Enrollment interrupted. Retry the same marshal node {argv[0]} command.",
              file=sys.stderr)
        return 130
