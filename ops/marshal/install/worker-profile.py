"""Read the private deployment profile shared by the Codex and Heavy entry points."""
import json
import os
import pwd
import stat
from pathlib import Path
import re

PATH_KEYS = {
    "projects_root", "state_root", "capacity_helper", "capacity_root", "capacity_config",
    "cache_helper", "repository_registry", "worker_root", "worker_profile", "capability_signers",
    "astra_root", "codex_sessions", "dispatch", "exec_helper", "review_helper", "runner",
}
SOURCE_KEYS = {"source_roots", "partner_only_roots"}
ID_KEYS = {"host", "coordinator_node"}
PROFILE_HOST = "pro"
PROFILE_FIELDS = PATH_KEYS | SOURCE_KEYS | ID_KEYS
EXECUTOR_IS_ROOT = False
ENDPOINT_NAME = "ai-link-codex-task"
ENDPOINT_HELPERS = ("ai-link-astra-admission", "ai-link-agent-relay")
ENDPOINT_FIELDS = ("capacity_helper", "cache_helper")


def absolute_path(value):
    if not isinstance(value, str):
        return False
    path = Path(value)
    return (path.root == "/" and path.name and str(path) == value and ".." not in path.parts
            and not any(ord(char) < 32 or ord(char) == 127 for char in value))


def validate_profile(values, role):
    if (role != PROFILE_HOST or not isinstance(values, dict)
            or set(values) != PROFILE_FIELDS or values["host"] != role):
        raise ValueError(f"incomplete or mismatched {role} endpoint profile")
    for key, value in values.items():
        if key in SOURCE_KEYS:
            valid = isinstance(value, list) and bool(value) and all(absolute_path(item) for item in value)
        elif key in ID_KEYS:
            valid = isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value)
        else:
            valid = key in PATH_KEYS and absolute_path(value)
        if not valid:
            raise ValueError(f"invalid endpoint profile field {key}")
    return values


def worker_environment(values):
    fields = {
        "worker_root": "AI_LINK_WORKER_ROOT", "worker_profile": "AI_LINK_WORKER_PROFILE",
        "exec_helper": "AI_LINK_WORKER_EXEC", "review_helper": "AI_LINK_WORKER_REVIEW_EXEC",
        "runner": "AI_LINK_WORKER_RUNNER", "capacity_helper": "AI_LINK_WORKER_CAPACITY",
        "cache_helper": "AI_LINK_WORKER_CACHE", "source_roots": "AI_LINK_WORKER_SOURCE_ROOTS",
        "partner_only_roots": "AI_LINK_WORKER_PARTNER_ONLY_ROOTS",
    }
    return {variable: json.dumps(values[key]) if key in SOURCE_KEYS else values[key]
            for key, variable in fields.items() if key in values}


# Only direct runtime dependencies belong here. In particular the shared Heavy
# installation continues to serve jobs after the private Codex role is removed.
HEAVY_FILES = {
    "gate": ("dispatch", "cache_helper", "worker_profile"),
    "dispatch": ("runner", "exec_helper", "review_helper", "capacity_helper", "cache_helper", "worker_profile"),
    "exec_helper": ("runner", "capacity_helper", "worker_profile"),
    "review_helper": ("runner", "capacity_helper", "worker_profile"),
    "runner": ("capacity_helper", "cache_helper"),
    # wrap-run loads the capacity helper and execs the runner and executor.
    "cache_helper": ("worker_profile", "runner", "capacity_helper", "exec_helper"),
    "capacity_helper": (),
}
ROOT_UID = 0
TRUST_ROOT = Path("/")


def check_artifact(path, owner, mode):
    path = Path(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(TRUST_ROOT, flags)
    try:
        for part in (*path.parent.relative_to(TRUST_ROOT).parts, None):
            info = os.fstat(parent)
            if info.st_uid not in {ROOT_UID, owner} or info.st_mode & 0o022:
                raise ValueError(f"unsafe directory for {path}")
            if part is not None:
                if part == "..":
                    raise ValueError("invalid artifact path")
                child = os.open(part, flags, dir_fd=parent)
                os.close(parent)
                parent = child
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (info.st_uid != owner or info.st_nlink != 1 or not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) != mode):
            raise ValueError(f"incorrect artifact owner, type or mode: {path}")
    finally:
        os.close(parent)


def executor_uid(values):
    # The private installer pins dispatch to the executor's ~/.local/bin.
    # Derive the UID from that account even during an operator's root probe.
    home = Path(values["dispatch"]).parents[2]
    info = home.lstat()
    if not stat.S_ISDIR(info.st_mode) or Path(pwd.getpwuid(info.st_uid).pw_dir) != home:
        raise ValueError("dispatch is outside its executor account home")
    return info.st_uid


def check_runtime_files(values, role, entry):
    executor = ROOT_UID if EXECUTOR_IS_ROOT else executor_uid(values)
    if role == "endpoint":
        check_artifact(entry, ROOT_UID, 0o755)
        check_artifact(entry.with_name("ai-link-verify-capability"), ROOT_UID, 0o755)
        check_artifact(values["capability_signers"], ROOT_UID, 0o644)
        for name in ENDPOINT_HELPERS:
            check_artifact(entry.with_name(name), ROOT_UID, 0o755)
        if "dispatch" in values:
            check_artifact(Path(values["dispatch"]).with_name("ai-link-restore-bundle"), executor, 0o755)
        fields = ENDPOINT_FIELDS
    else:
        check_artifact(entry, executor, 0o755)
        fields = HEAVY_FILES[role]
    for key in fields:
        check_artifact(values[key], executor, 0o644 if key == "worker_profile" else 0o755)


def settings_for(data, role, entry):
    entry = Path(entry).absolute()
    values = validate_profile(json.loads(data), PROFILE_HOST)
    if role == "gate":
        if entry.parent not in {Path(values[key]).parent for key in ("dispatch", "cache_helper")}:
            raise ValueError("gate location disagrees with installation profile")
    elif role == "endpoint":
        if entry.name != ENDPOINT_NAME:
            raise ValueError("endpoint basename disagrees with installation profile")
    elif str(entry) != values[role]:
        raise ValueError(f"{role} location disagrees with installation profile")
    check_runtime_files(values, role, entry)
    return values, worker_environment(values)
