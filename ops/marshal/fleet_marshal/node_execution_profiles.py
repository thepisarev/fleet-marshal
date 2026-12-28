"""Owner-managed isolation profiles for named Linux node routes.

Profiles are independent of the model/effort selected by execution_profile.
Each pair publishes a settings index. The center keeps its revision history
and one-packet grants private. The worker reads only its capability declaration.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import syslog
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .errors import AiLinkError, ForbiddenError
from .linux_node_catalog import NODE_NAME_RE, _read_config
from .node_contract import (
    CLAUDE_MODEL, NODE_AGENTS as AGENTS, PROFILE_DIGEST_RE, PROFILE_NAME_RE as NAME,
    MEM_AVAILABLE_KEY, claude_capabilities, node_resources_path, valid_mem_available_floor,
)
from .util import canonical_json, hash_object

ROOT = Path("/")
DIRECTORY = Path("/etc/ai-link/node-execution-profiles")
OWNER = 0
MAX_BYTES = 1024 * 1024
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
# Bounds of the Linux executor's runtime timer and ai-link-codex.slice.
LINUX_BUDGET = {"time_seconds": 2700, "memory_mib": 1536, "cpu_percent": 100, "tasks": 64}


def declared_mem_available_floor(node, agent):
    if not NODE_NAME_RE.fullmatch(node) or agent not in ("codex", "claude"):
        return None
    try:
        declaration = _read_config(ROOT, node_resources_path(node, agent), owner=OWNER, mode=0o644, limit=MAX_BYTES)
    except (OSError, ValueError, RecursionError):
        # Missing or untrusted declarations leave the standard resource floor in force.
        return None
    value = declaration.get(MEM_AVAILABLE_KEY) if isinstance(declaration, dict) else None
    return value if valid_mem_available_floor(value) else None


def default_name(agent):
    return "codex-legacy" if agent == "codex" else "strict"


def strict_settings(agent):
    return {
        "outer": "bwrap-strict", "read_only_binds": [], "read_write_binds": [],
        "inner": "strict", "inner_domains": [], "inner_writable_paths": [],
        "command_network": "none", "cli_network": "provider-api",
        "tools_allow": ["Read", "Edit", "Write", "Bash"] if agent == "claude" else [],
        "tools_deny": ["WebFetch", "WebSearch", "MCP", "subagents", "hooks", "plugins"],
        "credentials": "masked",
        "permission_mode": "acceptEdits" if agent == "claude" else "default",
        "limits": dict(LINUX_BUDGET),
    }


def _names(node, agent, name):
    if not isinstance(node, str) or not NODE_NAME_RE.fullmatch(node) or agent not in AGENTS:
        raise AiLinkError("unknown node or agent")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise AiLinkError("invalid node execution profile name")


def _strings(value, key, valid):
    if (not isinstance(value, list) or len(value) > 128
            or not all(isinstance(s, str) and 0 < len(s) <= 1024 and valid(s) for s in value)
            or len(set(value)) != len(value)):
        raise AiLinkError(f"invalid profile list: {key}")
    return sorted(value)


def _settings(agent, settings):
    defaults = strict_settings(agent)
    if not isinstance(settings, dict) or set(settings) - defaults.keys():
        raise AiLinkError("unknown node execution profile settings")
    result = {**defaults, **settings}
    choices = {"outer": ("bwrap-strict", "bwrap-relaxed", "none"),
               "inner": ("strict", "relaxed", "off"), "credentials": ("masked", "visible")}
    for key, allowed in choices.items():
        if result[key] not in allowed:
            raise AiLinkError(f"invalid profile setting: {key}")

    def absolute(s):
        return (s.startswith("/") and not s.startswith("//") and s == str(Path(s))
                and ".." not in Path(s).parts and all(ord(c) >= 32 for c in s))

    for key in ("read_only_binds", "read_write_binds", "inner_writable_paths"):
        result[key] = _strings(result[key], key, absolute)
    if (result["read_only_binds"] or result["read_write_binds"]) and result["outer"] != "bwrap-relaxed":
        raise AiLinkError("additional binds require bwrap-relaxed")
    if set(result["read_only_binds"]) & set(result["read_write_binds"]):
        raise AiLinkError("conflicting bind permissions")
    result["inner_domains"] = _strings(result["inner_domains"], "inner_domains", DOMAIN.fullmatch)
    if (result["inner_domains"] or result["inner_writable_paths"]) and result["inner"] != "relaxed":
        raise AiLinkError("additional command sandbox permissions require relaxed inner sandbox")
    for key, baseline in (("command_network", "none"), ("cli_network", "provider-api")):
        if result[key] not in (baseline, "full"):
            result[key] = _strings(result[key], key, DOMAIN.fullmatch)
    for key in ("tools_allow", "tools_deny"):
        result[key] = _strings(result[key], key, re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:*-]*").fullmatch)
    if set(result["tools_allow"]) & set(result["tools_deny"]):
        raise AiLinkError("a tool cannot be both allowed and denied")
    permission = result["permission_mode"]
    if not isinstance(permission, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", permission):
        raise AiLinkError("invalid permission mode")
    limits = result["limits"]
    if (not isinstance(limits, dict) or limits.keys() - LINUX_BUDGET.keys()
            or any(type(v) != int or not 0 < v <= LINUX_BUDGET[k] for k, v in limits.items())):
        raise AiLinkError("profile limits exceed the Linux node budget")
    result["limits"] = {**LINUX_BUDGET, **limits}
    return result


def _path(node, agent):
    # The dot cannot occur in either component.
    return DIRECTORY / f"{node}.{agent}.json"


def _journal(node, agent):
    try:
        journal = _read_config(ROOT, _path(node, agent), owner=OWNER, mode=0o600, limit=MAX_BYTES)
    except FileNotFoundError:
        return []
    except ValueError:
        # Step A wrote root-owned 0644 journals. Only an administrator can
        # migrate that exact format, and none of its task-ID grants survive.
        _admin()
        legacy = _read_config(ROOT, _path(node, agent), owner=OWNER, mode=0o644, limit=MAX_BYTES)
        if not isinstance(legacy, list) or not all(isinstance(row, dict) for row in legacy):
            raise AiLinkError("invalid legacy node execution profile journal")
        journal = [{key: value for key, value in row.items() if key != "approved_tasks"} for row in legacy]
    if not isinstance(journal, list):
        raise AiLinkError("invalid node execution profile journal")
    return journal


def _record(node, agent, name):
    _names(node, agent, name)
    if name == default_name(agent):
        settings = _settings(agent, {}) if agent != "codex" else {
            "contract": "codex-legacy-v1",
            "outer": "systemd-user-scope",
            "inner": {"implement": "workspace-write", "review": "read-only", "ask": "read-only"},
            "command_network": "codex-sandbox-default",
            "cli_network": "executor-network",
            "tools": {"web_search": "disabled", "others": "codex-exec-default"},
            "credentials": "executor-account", "permission_mode": "approval-never",
            "limits": dict(LINUX_BUDGET), "finalizer_seconds": 900,
        }
        return {"name": name, "settings": settings, "approval": "default"}
    item = _definitions(node, agent).get(name)
    if item is None:
        raise AiLinkError(f"unknown node execution profile: {name}")
    return item


def _definitions(node, agent):
    path = DIRECTORY / f"{node}.{agent}.definitions.json"
    try:
        return _read_config(ROOT, path, owner=OWNER, mode=0o644, limit=MAX_BYTES)
    except FileNotFoundError:
        return {}


def resolve_profile(node, agent, name=None, *, mode=None):
    name = default_name(agent) if name is None else name
    item = _record(node, agent, name)
    settings = item["settings"]
    if (agent == "antigravity" and mode == "implement"
            and (settings["outer"], settings["inner"]) != ("none", "off")):
        raise AiLinkError("Antigravity write requires an owner-approved outer=none, inner=off profile")
    return {"node_execution_profile": name, "node_execution_profile_sha256": hash_object(settings)}


def check_endpoint_profile(node, agent, claims, *, mode):
    if "node_execution_profile" not in claims and "node_execution_profile_sha256" not in claims:
        if agent != "codex":
            raise AiLinkError("a legacy capability is valid only for the Codex default profile")
        return {}
    name = claims.get("node_execution_profile")
    _names(node, agent, name)
    if agent == "codex" and name == default_name(agent):
        raise AiLinkError("the default Codex profile requires an unextended capability")
    # Node declarations list exact enforceable settings (including network
    # and resource bounds). Names and owner approvals belong to the center.
    declaration = Path("/etc/ai-link/node-execution-capabilities") / f"{node}.{agent}.json"
    try:
        capabilities = _read_config(ROOT, declaration, owner=OWNER, mode=0o644, limit=MAX_BYTES)
    except FileNotFoundError:
        capabilities = []
    if agent == "claude":
        capabilities, models = claude_capabilities(capabilities)
        model = claims.get("model", CLAUDE_MODEL)
        if mode == "health" and model not in models:
            model = next(iter(models), None)
        elif model not in models:
            raise AiLinkError(f"Claude model {model} is not allowed by the node capability declaration")
    if (not isinstance(capabilities, list)
            or any(not isinstance(policy, dict) or policy.keys() != strict_settings(agent).keys()
                   for policy in capabilities)):
        raise AiLinkError("invalid node capability declaration: expected complete settings")
    normalized = (_settings(agent, policy) for policy in capabilities)
    declared = {hash_object(settings): settings for settings in normalized}
    if claims.get("node_execution_profile_sha256") not in declared:
        raise AiLinkError(f"execution profile {name} exceeds the node capability declaration")
    if agent == "claude":
        settings = declared[claims["node_execution_profile_sha256"]]
        command = ["/usr/local/libexec/ai-link/ai-link-claude-boundary", "check",
                   "--profile", json.dumps(settings)]
        try:
            subprocess.run(command, check=True, timeout=10, stdout=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as error:
            raise AiLinkError(f"installed endpoint cannot enforce node execution profile {name}") from error
        return {"node_execution_profile": name, "node_execution_profile_sha256": hash_object(settings),
                "settings": settings, "model": model}
    # Step A only ships a legacy Codex launcher. A declaration cannot make an
    # absent driver enforce a sandbox, network policy or resource limit.
    raise AiLinkError(f"installed endpoint cannot enforce node execution profile {name}")


def _admin():
    if os.geteuid() != 0:
        raise ForbiddenError("changing profiles requires the root administrator")
    try:
        _read_config(ROOT, Path("/etc/ai-link/deployment.json"), owner=OWNER, mode=0o640,
                     limit=MAX_BYTES, metadata_only=True)
    except FileNotFoundError as error:
        raise ForbiddenError("node profile configuration is available only on the center") from error


@contextmanager
def _locked_directory():
    directory = ROOT
    for part in DIRECTORY.parts[1:]:
        directory = directory / part
        if part == DIRECTORY.name:
            directory.mkdir(mode=0o755, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o022:
            raise ForbiddenError("unsafe node execution profile directory")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield directory, fd
    finally:
        os.close(fd)


def _publish(directory, fd, filename, value, permissions):
    data = canonical_json(value)
    if len(data) > MAX_BYTES:
        raise AiLinkError("execution profile file size limit reached")
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), permissions)
            os.fsync(stream.fileno())
            os.replace(tmp, directory / filename)
            os.fsync(fd)
        finally:
            tmp.unlink(missing_ok=True)


def _change(reason):
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 512:
        raise AiLinkError("a reason (1–512 characters) is required")
    return {"actor": pwd.getpwuid(int(os.environ.get("SUDO_UID", os.getuid()))).pw_name, "reason": reason,
            "changed_at_ns": time.time_ns()}


def _audit(action, entry):
    syslog.openlog("marshal")
    syslog.syslog(syslog.LOG_NOTICE, json.dumps({"action": action, **entry}, sort_keys=True))


def set_profiles_enabled(enabled, reason):
    _admin()
    change = _change(reason)
    with _locked_directory() as (directory, fd):
        entry = {"enabled": enabled, **change}
        _publish(directory, fd, "enabled.json", entry, 0o644)
        _audit("node_profiles_enabled" if enabled else "node_profiles_disabled", entry)
        return entry


def enable_profiles(reason):
    return set_profiles_enabled(True, reason)


def require_enabled():
    try:
        flag = _read_config(ROOT, DIRECTORY / "enabled.json", owner=OWNER,
                            mode=0o644, limit=MAX_BYTES)
    except FileNotFoundError:
        flag = {}
    if flag.get("enabled") is not True:
        raise ForbiddenError("node execution profiles are disabled on the center")


def _grant_name(node, agent, item, packet_sha):
    return "grant-" + hash_object([node, agent, item["name"], item["revision"], packet_sha])


def set_profile(node, agent, name, settings, approval, packet_sha=None, *, reason):
    _admin()
    _names(node, agent, name)
    if name == default_name(agent):
        raise AiLinkError("the built-in default profile is immutable")
    if approval not in ("standing", "per-task") or (
        packet_sha is not None and (approval != "per-task" or not PROFILE_DIGEST_RE.fullmatch(packet_sha))
    ):
        raise AiLinkError("invalid node profile approval")
    settings = _settings(agent, settings)
    with _locked_directory() as (directory, fd):
        definitions = _definitions(node, agent)
        previous = definitions.get(name, {})
        change = _change(reason)
        same = previous.get("settings") == settings and previous.get("approval") == approval
        item = {"name": name, "settings": settings, "approval": approval,
                "revision": previous["revision"] if same else change["changed_at_ns"]}
        entry = {**item, **change, "settings_sha256": hash_object(settings), "node": node, "agent": agent}
        if packet_sha is not None:
            entry["packet_sha256"] = packet_sha
        journal = _journal(node, agent)
        _publish(directory, fd, _path(node, agent).name, [*journal, entry], 0o600)
        if packet_sha is not None:
            _publish(directory, fd, _grant_name(node, agent, item, packet_sha), entry, 0o600)
        _publish(directory, fd, f"{node}.{agent}.definitions.json", {**definitions, name: item}, 0o644)
        _audit("node_profile_set", {key: value for key, value in entry.items() if key != "settings"})
    return entry


def linux_profile_route(kind, agent, mode):
    return (kind.profiles == {f"{agent}-linux"} and bool(kind.transports())
            and all(route.target_agent == agent and mode in route.modes for route in kind.transports()))


def submission_binding(node, agent, name, mode):
    if agent == "codex" and name in (None, default_name(agent)):
        return {}
    require_enabled()
    return resolve_profile(node, agent, name, mode=mode)


def check_prepared_profile(packet):
    name = packet.get("node_execution_profile")
    if name is None:
        return
    binding = submission_binding(packet["target_host"], packet["target_agent"], name, packet["mode"])
    if not binding or any(packet.get(k) != v for k, v in binding.items()) or packet["fallback_lanes"]:
        raise ForbiddenError("submitted node execution profile differs from center policy")


def admission_grant(event, state):
    if (event not in ("task_queued", "task_preauthorized_queued", "task_requeued") or state is None
            or "node_execution_profile" not in state.packet):
        return None
    require_enabled()
    if not state.target_preflight or not state.target_preflight["ok"]:
        raise ForbiddenError("node execution profile requires successful target preflight before queueing")
    if event == "task_requeued" and state.enqueued_at is not None:
        return None  # Retry of a packet that has already consumed its admission.
    return queue_grant(state.packet, state.packet_sha256)


def queue_grant(packet, packet_sha):
    """Return the private grant to consume in the authority's queue transaction."""
    name = packet.get("node_execution_profile")
    if name is None:
        return None
    node, agent = packet["target_host"], packet["target_agent"]
    item = _record(node, agent, name)
    if hash_object(item["settings"]) != packet["node_execution_profile_sha256"]:
        raise ForbiddenError("node execution profile changed after preparation")
    if item["approval"] != "per-task":
        return None
    grant = _grant_name(node, agent, item, packet_sha)
    try:
        _read_config(ROOT, DIRECTORY / grant, owner=OWNER, mode=0o600, limit=MAX_BYTES, metadata_only=True)
    except FileNotFoundError as error:
        raise ForbiddenError(f"owner approval required for packet {packet_sha}") from error
    return grant


def main(argv):
    parser = argparse.ArgumentParser(prog="marshal node profile")
    subs = parser.add_subparsers(dest="command", required=True)
    for command in ("enable", "disable"):
        subs.add_parser(command).add_argument("--reason", required=True)
    for command in ("list", "show", "set"):
        sub = subs.add_parser(command)
        sub.add_argument("node")
        sub.add_argument("--agent", choices=AGENTS, default="codex")
        if command != "list":
            sub.add_argument("name")
        if command == "set":
            sub.add_argument("--approval", choices=("per-task", "standing"), default="per-task")
            sub.add_argument("--packet-sha256", help="approve the prepared packet for admission once")
            sub.add_argument("--reason", required=True)
            sub.description = "Read a settings JSON object from standard input."
    args = parser.parse_args(argv)
    try:
        if args.command in ("enable", "disable"):
            print(json.dumps(set_profiles_enabled(args.command == "enable", args.reason), sort_keys=True))
            return 0
        _names(args.node, args.agent, default_name(args.agent))
        if args.command == "list":
            output = sorted({default_name(args.agent)} | set(_definitions(args.node, args.agent)))
        elif args.command == "show":
            output = _record(args.node, args.agent, args.name)
        else:
            if os.geteuid() != 0:
                raise ForbiddenError("node profile set requires the root administrator")
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise AiLinkError("oversized profile settings")
            output = set_profile(args.node, args.agent, args.name, json.loads(raw), args.approval, args.packet_sha256, reason=args.reason)
    except (AiLinkError, OSError, ValueError) as error:
        print(f"marshal node profile: {error}", file=sys.stderr)
        return getattr(error, "exit_code", 65)
    print(json.dumps(output, sort_keys=True))
    return 0
