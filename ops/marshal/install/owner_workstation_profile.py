"""Validate the workstation's root-owned owner transport configuration."""

from __future__ import annotations

import argparse
from itertools import combinations
from pathlib import Path
import re
import shlex
import sys

from install_profile import checkout_profile, load_profile, source_release


PATH_FIELDS = {
    "home", "config_dir", "state_dir", "bin_dir", "runtime_dir", "skill_dir",
    "client_state_dir", "owner_key", "identity", "known_hosts", "control_dir",
}
OTHER_FIELDS = {"account", "target", "mux_socket_name", "authority", "registry_source"}
GATE_FIELDS = ("target", "identity", "known_hosts", "control_dir", "mux_socket_name", "ssh_port")
NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
SSH_TARGET = re.compile(r"[a-z_][a-z0-9_-]{0,31}@[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}")


def profile_path() -> Path:
    config = Path("/private/etc" if sys.platform == "darwin" else "/etc")
    return config / "ai-link" / "owner-workstation.json"


def absolute_path(value):
    return (isinstance(value, str) and value.startswith("/") and value != "/"
            and not any(part in ("", ".", "..") for part in value[1:].split("/"))
            and all(char.isprintable() for char in value))


def checkout_source(value):
    if absolute_path(value):
        return Path(value)
    if (not isinstance(value, str) or not value or not all(char.isprintable() for char in value)
            or any(part in ("", ".", "..") for part in value.split("/"))):
        raise ValueError("workstation source must be absolute or relative to the source checkout")
    repo = Path(__file__).resolve().parents[3]
    relative = Path(value)
    if relative.parts[:2] in (("ops", "ai-link"), ("ops", "marshal")):
        return source_release(repo).joinpath(*relative.parts[2:])
    return repo / relative


def settings(path: Path, *, test_mode=False, installing=False):
    config = load_profile(path, "owner-workstation", test_mode=test_mode)
    required = PATH_FIELDS | OTHER_FIELDS | {"schema_version", "role"}
    if not required <= set(config) or set(config) - required - {"grok", "client_profile_dir", "ssh_port"}:
        raise ValueError("owner workstation profile has missing or unknown fields")
    port = config.setdefault("ssh_port", 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid owner workstation field: ssh_port")
    if any(not absolute_path(config[key]) for key in PATH_FIELDS):
        raise ValueError("workstation paths must be absolute canonical paths")
    if any(not re.fullmatch(r"[/A-Za-z0-9_.-]+", config[key])
           for key in ("identity", "known_hosts", "control_dir")):
        raise ValueError("SSH profile paths must be literal OpenSSH paths")
    for field, pattern in (("account", NAME), ("target", SSH_TARGET),
                           ("mux_socket_name", TOKEN), ("authority", TOKEN)):
        if not isinstance(config[field], str) or not pattern.fullmatch(config[field]):
            raise ValueError(f"invalid owner workstation field: {field}")
    if config["account"] == "root":
        raise ValueError("the owner workstation installer requires a non-root account")
    home = Path(config["home"])
    user_paths = PATH_FIELDS - {"home"}
    if any(home not in Path(config[field]).parents for field in user_paths):
        raise ValueError("workstation state, secrets and installed programs must be in its configured home")
    if Path(config["config_dir"]) != home / ".config" / "ai-link":
        raise ValueError("owner command entry points require the standard per-user config directory")
    directories = ("config_dir", "state_dir", "client_state_dir", "bin_dir", "runtime_dir", "skill_dir")
    for left, right in combinations((Path(config[field]) for field in directories), 2):
        if left == right or left in right.parents or right in left.parents:
            raise ValueError("workstation install directories must be distinct and non-overlapping")
    runtime_dir = Path(config["runtime_dir"])
    for field in ("owner_key", "identity", "known_hosts", "control_dir"):
        artifact = Path(config[field])
        if artifact == runtime_dir or runtime_dir in artifact.parents:
            raise ValueError("runtime activation cannot replace keys or SSH state")
    if installing:
        config["registry_source"] = str(checkout_source(config["registry_source"]))
        if "client_profile_dir" not in config:
            # Older installed profiles inherit the checkout's client routing.
            defaults = checkout_profile("owner-workstation")
            if "client_profile_dir" in defaults:
                config["client_profile_dir"] = defaults["client_profile_dir"]
        if "client_profile_dir" in config:
            source = checkout_source(config["client_profile_dir"])
            for name in ("installation-marker", "client.json"):
                if (source / name).is_symlink() or not (source / name).is_file():
                    raise ValueError(f"client profile is missing {name}")
            config["client_profile_dir"] = str(source)
    if "grok" in config:
        grok = config["grok"]
        if (not isinstance(grok, dict) or set(grok) != {"source", "host", "command"}
                or any(not isinstance(grok[key], str) or not TOKEN.fullmatch(grok[key])
                       for key in ("host", "command"))
                or grok["command"] in {"ai-link", "alink", "marshal", "ai-link-grok-task"}):
            raise ValueError("invalid workstation Grok module configuration")
        if installing:
            source = checkout_source(grok["source"])
            if source.is_symlink() or not source.is_file():
                raise ValueError("requested workstation Grok module is missing")
            grok["source"] = str(source)
    return config


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("install", "gate"))
    args = parser.parse_args()
    try:
        value = settings(profile_path(), installing=args.operation == "install")
        if args.operation == "gate":
            for field in GATE_FIELDS:
                print(value[field])
        else:
            for field in sorted(PATH_FIELDS | OTHER_FIELDS):
                print(f"{field}={shlex.quote(value[field])}")
            for field in ("source", "host", "command"):
                print(f"grok_{field}={shlex.quote(value.get('grok', {}).get(field, ''))}")
            print(f"client_profile_dir={shlex.quote(value.get('client_profile_dir', ''))}")
    except (OSError, ValueError) as error:
        print(f"Fleet Marshal owner workstation profile: {error}", file=sys.stderr)
        return 77
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
