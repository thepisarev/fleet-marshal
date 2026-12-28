"""Coordinator deployment settings shared by install, removal and verification."""

from __future__ import annotations

import argparse
import json
import os
from importlib.machinery import ModuleSpec
from pathlib import Path
import re
import shlex
import sys

from install_profile import load_profile, source_package

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
__package__ = source_package(HERE.parent).name
__spec__ = ModuleSpec(f"{__package__}.{Path(__file__).stem}", globals().get("__loader__"))
from .errors import AiLinkError
from .host_lanes import (
    SCHEMA_VERSION as SERVED_LANES_SCHEMA, SYSTEM_SERVED_LANES_PATH, host_served_lanes, parse_served_lanes,
)
from .linux_node_catalog import (
    LEGACY_HOST, catalog_document, catalog_installed, load_linux_nodes, parse_linux_nodes, valid_ssh_host,
)
from .node_add import parse_repo

ROLE = "coordinator"
ACCOUNTS = {
    "service_user": "ai-link-control", "service_group": "ai-link-control",
    "runner_user": "ai-link-runner", "runner_group": "ai-link-runner",
    "owner_user": "ai-link-owner", "owner_group": "ai-link-owner",
    "agent_gateway_user": "ai-link-agent", "agent_gateway_group": "ai-link-agent",
    "client_group": "ai-link-control-client", "blob_group": "ai-link",
    "executor_user": "marshal-agent", "agent_group": "marshal-agent",
    "grok_user": "marshal-grok", "grok_group": "marshal-grok",
    "managed_claude_user": "marshal-claude", "managed_claude_group": "marshal-claude",
}
HOMES = {
    "executor_home_logical": "/home/marshal-agent",
    "grok_home_logical": "/home/marshal-grok",
    "managed_claude_home_logical": "/home/marshal-managed-claude",
}
HOSTS = {"coordinator_host": ROLE, "mac_host": "mac-node", "linux_host": "linux-node"}
DR_LABELS = {
    "dr_receiver_label": "DR receiver", "dr_archive_label": "external storage",
    "dr_alert_receiver_label": "удалённом узле", "dr_alert_archive_label": "внешнем хранилище",
}
NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
PATH = re.compile(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+")
LINUX_TRANSPORT = "/usr/local/libexec/ai-link/ai-link-linux-node-transport"


def filepath(value):
    if (
        not isinstance(value, str) or not PATH.fullmatch(value)
        or any(part in (".", "..") for part in value.split("/"))
    ):
        raise ValueError("installation paths must be absolute canonical paths")
    return value


def fixture_path():
    return HERE / "private" / "coordinator.json"


def settings(path=None, *, test_mode=False):
    if path:
        config = load_profile(Path(path), ROLE, test_mode=test_mode)
    else:
        config = {
            "schema_version": 1, "role": ROLE,
            "accounts": {}, "homes": {}, "hosts": {},
            "registry_source": str(HERE.parent / "registry.example.json"),
            "local_lanes": [],
        }
    return validate_settings(config, fixture=test_mode and path and Path(path) == fixture_path())


def validate_settings(config, *, fixture=False):
    allowed = {
        "schema_version", "role", "accounts", "homes", "hosts", "registry_source",
        "runner_lanes", "local_lanes", "private_module", "relay_key_comment", "runner_extra_write_path",
        "linux_node", "named_linux_nodes", "node_add_repo", *DR_LABELS,
    }
    if set(config) - allowed:
        raise ValueError("unknown coordinator installation profile field")
    result = {}
    for field, defaults, pattern in (
        ("accounts", ACCOUNTS, NAME), ("homes", HOMES, PATH), ("hosts", HOSTS, ID),
    ):
        overrides = config.get(field, {})
        if not isinstance(overrides, dict) or set(overrides) - set(defaults):
            raise ValueError(f"invalid coordinator {field}")
        for key, default in defaults.items():
            value = overrides.get(key, default)
            if not isinstance(value, str) or not pattern.fullmatch(value):
                raise ValueError(f"invalid coordinator {key}")
            result[key] = value
    homes = [filepath(result[key]) for key in HOMES]
    if any(
        not re.fullmatch(r"/(?:home|var/lib/marshal)/[a-z_][a-z0-9_-]*", home)
        for home in homes
    ):
        raise ValueError("account homes must be dedicated leaves under /home or /var/lib/marshal")
    if any(
        left == right or Path(left) in Path(right).parents
        for i, left in enumerate(homes) for j, right in enumerate(homes) if i != j
    ):
        raise ValueError("account homes must be separate")
    # These accounts must remain different kernel principals. Private primary
    # groups must match their login because useradd uses --user-group.
    users = [value for key, value in result.items() if key.endswith("_user")]
    if "root" in users or len(set(users)) != len(users):
        raise ValueError("coordinator accounts must be separate non-root users")
    for role in ("service", "runner", "owner", "agent_gateway", "grok", "managed_claude"):
        if result[f"{role}_group"] != result[f"{role}_user"]:
            raise ValueError(f"{role} requires its own matching primary group")
    if result["agent_group"] != result["executor_user"]:
        raise ValueError("the manual executor requires its own matching group")
    groups = {result["client_group"], result["blob_group"]}
    if len(groups) != 2 or groups.intersection([*users, result["agent_group"], "root"]):
        raise ValueError("control/CAS groups must be separate from primary groups")
    if len({result[key] for key in HOSTS}) != len(HOSTS):
        raise ValueError("coordinator and endpoint IDs must be separate")
    named_linux_nodes = config.get("named_linux_nodes", False)
    if type(named_linux_nodes) is not bool:
        raise ValueError("named_linux_nodes must be a boolean")
    if named_linux_nodes and "linux_node" in config:
        raise ValueError("named_linux_nodes and linux_node select different initial catalogs")
    if "node_add_repo" in config:
        spec = config["node_add_repo"]
        if not isinstance(spec, str):
            raise ValueError("node_add_repo must be NAME=HTTPS_URL@COMMIT")
        parse_repo(spec)
    result["named_linux_nodes"] = "1" if named_linux_nodes else ""
    if named_linux_nodes:
        result["linux_nodes_json"] = json.dumps({"schema_version": 1, "nodes": {}})
    if "linux_node" in config:
        ssh = config["linux_node"]
        if not isinstance(ssh, dict) or set(ssh) != {"host", "user", "port", "identity", "known_hosts"}:
            raise ValueError("invalid linux_node transport fields")
        if not valid_ssh_host(ssh["host"]):
            raise ValueError("invalid linux_node SSH host")
        if not isinstance(ssh["user"], str) or not NAME.fullmatch(ssh["user"]) or ssh["user"] == "root":
            raise ValueError("linux_node SSH user must be a non-root login")
        if type(ssh["port"]) is not int or not 1 <= ssh["port"] <= 65535:
            raise ValueError("invalid linux_node SSH port")
        if filepath(ssh["identity"]) == filepath(ssh["known_hosts"]):
            raise ValueError("linux_node identity and host pin must be separate files")
        if result["linux_host"] != LEGACY_HOST:
            raise ValueError("linux_node requires the public Linux host ID in hosts.linux_host")
        nodes = {"schema_version": 1, "nodes": {LEGACY_HOST: ssh}}
        parse_linux_nodes(nodes, reserved_hosts=(result["coordinator_host"], result["mac_host"]))
        result["linux_node_ssh_json"] = json.dumps(ssh, sort_keys=True)
        result["linux_nodes_json"] = json.dumps(nodes, sort_keys=True)
        result["linux_node_transport_json"] = json.dumps({
            "host": result["linux_host"], "default_endpoint": "linux-node-ssh",
            "endpoint": "ai-link-codex-linux-task",
            "gates": {"linux-node-ssh": "ai-link-linux-node-ssh"},
        }, sort_keys=True)
    local_lanes = config.get("local_lanes", [])
    if (
        not isinstance(local_lanes, list)
        or any(not isinstance(item, str) or not ID.fullmatch(item) for item in local_lanes)
        or len(set(local_lanes)) != len(local_lanes)
    ):
        raise ValueError("invalid local_lanes")
    result["local_lanes"] = ",".join(local_lanes)
    result["served_lanes_json"] = ""
    if "runner_lanes" in config:
        document = {"schema_version": SERVED_LANES_SCHEMA, "lanes": config["runner_lanes"]}
        try:
            lanes = parse_served_lanes(document, "runner_lanes")
        except AiLinkError as error:
            raise ValueError(str(error)) from error
        if any(not ID.fullmatch(lane) for lane in lanes):
            raise ValueError("invalid runner_lanes lane ID")
        result["served_lanes_json"] = json.dumps(document)
    registry = config["registry_source"]
    if fixture:
        registry = str(HERE.parent / "registry.json")
    result["registry_source"] = filepath(registry)
    result["relay_key_comment"] = config.get("relay_key_comment", "ai-link-mac-node-agent")
    if not isinstance(result["relay_key_comment"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", result["relay_key_comment"]):
        raise ValueError("invalid relay key comment")
    module = config.get("private_module", "")
    if not isinstance(module, str):
        raise ValueError("invalid private coordinator extension path")
    if fixture:
        module = str(HERE / "private" / "coordinator-extension.sh")
    result["private_module"] = filepath(module) if module else ""
    extra_path = config.get("runner_extra_write_path", "")
    if extra_path:
        extra_path = filepath(extra_path)
        if not module or not extra_path.startswith("/srv/ai-link-sources/"):
            raise ValueError("extra runner write path requires an extension checkout root")
    result["runner_extra_write_path"] = extra_path
    for key, default in DR_LABELS.items():
        label = config.get(key, default)
        if not isinstance(label, str) or not re.fullmatch(r"[\w -]{1,64}", label):
            raise ValueError(f"invalid {key}")
        result[key] = label
    return result


def project_path(path, values):
    for key, default in HOMES.items():
        if path == default or path.startswith(default + "/"):
            return values[key] + path[len(default):]
    for node in ("mac", "linux"):
        default = HOSTS[f"{node}_host"]
        name = Path(path).name
        if path.startswith("/etc/ai-link/remote-") and name.startswith(default + "."):
            return str(Path(path).with_name(values[f"{node}_host"] + name[len(default):]))
    return path


def account(name, values, *, group=False):
    for key, default in ACCOUNTS.items():
        is_group = key.endswith("_group")
        if name == default and group == is_group:
            return values[key]
    return name


def render(body, values):
    """Render trusted unit/sudoers/role templates using validated parameters."""
    account_names = {
        default: values[key] for key, default in ACCOUNTS.items()
        if default != values[key]
    }
    if account_names:
        pattern = r"(?<![\w/.-])(?:" + "|".join(map(re.escape, account_names)) + r")(?![\w/.-])"
        body = "".join(
            line if line.startswith(("StateDirectory=", "RuntimeDirectory="))
            else re.sub(pattern, lambda match: account_names[match[0]], line)
            for line in body.splitlines(keepends=True)
        )
    extra_path = values["runner_extra_write_path"]
    body = body.replace("@runner_extra_write_path@", f" -{extra_path}" if extra_path else "")
    for key in DR_LABELS:
        body = body.replace(f"@{key}@", values[key])
    if "@private_sudoers@" in body:
        module = values["private_module"]
        rules = Path(module).with_name("coordinator.sudoers").read_text() if module else ""
        if values.get("linux_nodes_json"):
            rules = "\n".join(filter(None, (
                rules.rstrip("\n"),
                f'{values["runner_user"]} ALL=(root) NOPASSWD: {LINUX_TRANSPORT} ""',
            )))
        body = body.replace("@private_sudoers@", rules)
    return body


def runtime(values):
    return {
        "schema_version": 1, **{key: values[key] for key in HOSTS},
        "standing_account": values["executor_user"],
        "managed_grok_account": values["grok_user"],
        "managed_claude_account": values["managed_claude_user"],
        "relay_account": values["agent_gateway_user"],
    }


def served_lanes_document(values, root, installed, *, expected_uid=0):
    document = json.loads(values["served_lanes_json"])
    if values.get("linux_nodes_json") and catalog_installed(root=root):
        lanes = {node.lane_id for node in load_linux_nodes(root=root, expected_uid=expected_uid).values()
                 if "codex" in node.routes}
        document["lanes"].extend(lane for lane in installed if lane in lanes and lane not in document["lanes"])
    parse_served_lanes(document, "coordinator served lanes")
    return document


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile")
    parser.add_argument("--test-mode", action="store_true")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--shell", action="store_true")
    group.add_argument("--runtime", action="store_true")
    group.add_argument("--render", type=Path)
    group.add_argument("--render-manifest", type=Path)
    group.add_argument("--render-served-lanes", type=Path, metavar="ROOT")
    group.add_argument("--render-named-catalog", type=Path, metavar="ROOT")
    args = parser.parse_args()
    try:
        values = settings(args.profile, test_mode=args.test_mode)
        if args.shell:
            for key, value in values.items():
                print(f"{key}={shlex.quote(value)}")
        elif args.runtime:
            print(json.dumps(runtime(values), indent=2))
        elif args.render_manifest:
            body = args.render_manifest.read_text(encoding="utf-8")
            body = manifest(body, values)
            print(body, end="")
        elif args.render_served_lanes:
            root = args.render_served_lanes
            installed = host_served_lanes(root / SYSTEM_SERVED_LANES_PATH.relative_to("/"))
            expected_uid = os.geteuid() if args.test_mode else 0
            print(json.dumps(served_lanes_document(values, root, installed, expected_uid=expected_uid)))
        elif args.render_named_catalog:
            expected_uid = os.geteuid() if args.test_mode else 0
            print(json.dumps(catalog_document(load_linux_nodes(
                root=args.render_named_catalog, expected_uid=expected_uid,
            ))))
        else:
            print(render(args.render.read_text(encoding="utf-8"), values), end="")
    except (AiLinkError, OSError, ValueError, KeyError) as error:
        parser.exit(65, f"coordinator profile: {error}\n")


def manifest(body, values):
    if values.get("linux_nodes_json"):
        body = re.sub(r"^# named_linux_nodes (?=file\t)", "", body, flags=re.MULTILINE)
    if values.get("linux_node_transport_json"):
        body = re.sub(r"^# linux_node (?=(?:file|dir)\t)", "", body, flags=re.MULTILINE)
    if values.get("named_linux_nodes"):
        body = re.sub(r"^file(?=\t/etc/ai-link/remote-(?:signing-keys/linux-node\.ed25519|"
                      r"authority-public/linux-node\.allowed_signers)\t)", "optional-file",
                      body, flags=re.MULTILINE)
    return body


if __name__ == "__main__":
    main()
