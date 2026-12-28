#!/usr/bin/env python3
"""Read-only deployment gate for the ai-link remote endpoints.

`--source-only` validates the manifest against this checkout before anything is
copied. Without it, the installed files are hashed and compared. A missing
target, a wrong owner, a wrong mode or a one-byte difference fails.

This never installs, never fixes and never touches a remote host: it reports.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import re
import runpy
import stat
import subprocess
import sys
from importlib.machinery import ModuleSpec
from pathlib import Path


MANIFEST = Path(__file__).resolve().with_name("ai-link-endpoints.manifest.tsv")
sys.path.insert(0, str(MANIFEST.parent))
from coordinator_profile import account, project_path, settings
from install_profile import (
    PACKAGE_NAMES, PYTHON_WRAPPERS, checkout_profile, load_profile, mac_client_profile_dir, read_protected,
    source_package, source_release, stamp_python_package, stamp_worker_package,
)
from linux_install_profile import (
    COMMAND_PROFILE, ROLE as LINUX_ROLE, VERIFIER_PROFILE, command_profile, extension_for,
    settings as linux_settings,
)
__package__ = source_package(MANIFEST.parent.parent).name
__spec__ = ModuleSpec(f"{__package__}.{Path(__file__).stem}", globals().get("__loader__"))
from .adapters.codex_pro import expected_model
from .investigator import CODEX_PROFILES, PACKET_REVIEW, PROFILES
from .linux_node_catalog import LEGACY_HOST, NODE_NAME_RE, LinuxNode, load_linux_nodes

FIELDS = ("host", "source", "target", "owner", "mode", "notes")


def manifest_rows(path, body):
    for number, line in enumerate(body.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != len(FIELDS):
            raise ValueError(f"{path}:{number}: expected {len(FIELDS)} tab-separated fields")
        yield dict(zip(FIELDS, parts))


def rows(*, values=None, role_profile=None, test_mode=False, checkout_pro=False) -> list[dict[str, str]]:
    parsed = list(manifest_rows(MANIFEST, MANIFEST.read_text(encoding="utf-8")))
    if role_profile and role_profile.get("legacy_runtime") is True:
        parsed = [row for row in parsed if (row["host"], row["target"])
                  != (role_profile["role"], VERIFIER_PROFILE)]
    if values and values["private_module"]:
        extension = Path(values["private_module"]).with_name("coordinator-extension.endpoints.tsv")
        parsed.extend(manifest_rows(extension, read_protected(extension, test_mode=test_mode).decode()))
    if role_profile and role_profile["role"] == "mac-node":
        client_dir = mac_client_profile_dir(role_profile)
        extension = MANIFEST.parent / "private" / f"{role_profile['role']}.endpoints.tsv"
        if client_dir is not None and (role_profile.get("legacy_runtime") is True or extension.is_file()):
            for row in manifest_rows(extension, extension.read_text(encoding="utf-8")):
                row["source"] = str(Path(client_dir) / row["source"])
                parsed.append(row)
    for row in parsed:
        if values and row["host"] == "coordinator":
            row["target"] = project_path(row["target"], values)
            row["owner"] = account(row["owner"], values)
        if role_profile and row["host"] == role_profile["role"]:
            apply_node_profile(row, role_profile)
            if checkout_pro and row["target"] == "/Library/LaunchDaemons/com.ai-link.agent-relay.plist":
                # The checked-in private Pro plist is already in installed form.
                row["source"] = role_profile["relay_plist_source"]
    if role_profile and role_profile["role"] == "mac-node" and role_profile.get("legacy_runtime") is True:
        parsed.extend(private_runtime_rows(parsed, role_profile))
    extension = node_extension(role_profile, test_mode=test_mode)
    if extension is not None:
        parsed.extend(dict(zip(FIELDS, row)) for row in extension.endpoint_rows(parsed, role_profile))
    if role_profile and role_profile["role"] == "mac-node":
        for artifact in role_profile.get("optional_artifacts", []):
            parsed.append(dict(zip(FIELDS, (
                "mac-node", str(Path(role_profile["optional_source_dir"]) / artifact["source"]),
                artifact["destination"],
                role_profile["executor_user"], "0755", "private extension",
            ))))
    return parsed


def node_extension(profile, *, test_mode=False):
    if profile and profile["role"] == "linux-node":
        return extension_for(profile, test_mode=test_mode)
    return None


def private_runtime_rows(parsed, profile):
    role = profile["role"]
    target = "/usr/local/libexec/ai-link/ai-link-codex-task.json"
    for row in parsed:
        if row["host"] == role and row["target"] == target:
            row["source"] = "worker:private/" + Path(target).name
            row["notes"] = "private installation profile for the installed endpoint"
    extra = [
        (role, "ops/marshal/install/worker-profile.py", "/usr/local/libexec/ai-link/worker-profile.py",
         "root", "0644", "validated installation profile reader for the shared worker kit"),
        (role, str(Path(profile["worker_source_dir"]) / "pro-worker.sb"),
         profile["executor_home"] + "/.local/etc/claude-worker/worker.sb",
         profile["executor_user"], "0644", "shared Heavy sandbox profile"),
    ]
    return [dict(zip(FIELDS, item)) for item in extra]


def private_mac_stamp(row, role_profile):
    if (role_profile is not None and role_profile.get("legacy_runtime") is True
            and row["host"] == role_profile["role"] == "mac-node"):
        return {"worker:ai-link-codex-task": "stamp_endpoint",
                "worker:ai-link-verify-capability": "stamp_verifier"}.get(row["source"])
    return None


def apply_node_profile(row, profile):
    target = row["target"]
    if row["host"] == "mac-node":
        home = "/private/var/db/marshal/mac-node"
        if target.startswith(home + "/"):
            row["target"] = profile["executor_home"] + target[len(home):]
            row["owner"] = profile["executor_user"]
        elif target == "/usr/local/libexec/ai-link/agent-relayd.py":
            row["target"] = str(Path(target).with_name(profile["relay_daemon"]))
        if target == "/usr/local/lib/ai-link/registry.json":
            row["source"] = profile["registry_source"]
    else:
        locations = {
            "/usr/local/libexec/ai-link/linux-node.allowed_signers": "allowed_signers",
            "/usr/local/libexec/ai-link/verify-ai-link-linux-node": "verify_command",
            "/etc/ai-link/linux-node-endpoint.json": "install_marker",
        }
        if target in locations:
            row["target"] = profile[locations[target]]
        if target == "/var/lib/ai-link-codex/.ssh/authorized_keys":
            row["target"] = profile["home"] + "/.ssh/authorized_keys"
            row["owner"] = profile["executor_user"]


def select_linux_profile(path, host):
    config = linux_settings(path)
    name = config["host_id"]
    if host not in (LINUX_ROLE, name):
        raise ValueError("requested Linux node does not match the installation profile host")
    if name != LEGACY_HOST and config.get("legacy_runtime") is not True:
        if (not NODE_NAME_RE.fullmatch(name) or config["endpoint_id"] != LinuxNode(name).endpoint_id
                or config["signer_principal"] != f"ai-link-control:{name}"):
            raise ValueError("Linux node endpoint or signer does not match the installation profile host")
    return config


def verify_linux_binding(root, target, profile):
    if profile.get("legacy_runtime") is True:
        return []
    path = root / target.lstrip("/")
    try:
        if target in (COMMAND_PROFILE, VERIFIER_PROFILE):
            matches = path.read_bytes() == command_profile(profile)
        elif target == profile["allowed_signers"]:
            fields = path.read_text(encoding="ascii").split()
            matches = len(fields) == 3 and fields[:2] == [profile["signer_principal"], "ssh-ed25519"]
        elif target == profile["install_marker"]:
            marker = json.loads(path.read_bytes())
            signer = root / profile["allowed_signers"].lstrip("/")
            matches = (
                isinstance(marker, dict) and marker.get("endpoint") == profile["endpoint_id"]
                and not signer.is_symlink() and signer.is_file()
                and marker.get("signer_sha256") == sha256(signer)
            )
        else:
            return []
    except (OSError, ValueError):
        matches = False
    return [] if matches else [f"Linux node binding differs from the installation profile: {path}"]


def verify_coordinator_nodes(root, values):
    nodes = load_linux_nodes(root=root, reserved_hosts=(
        values["coordinator_host"], values["mac_host"],
        *([values["linux_host"]] if values["linux_host"] != LEGACY_HOST else []),
    ))
    if "linux_node_ssh_json" in values:
        legacy = nodes.get(LEGACY_HOST)
        if (legacy is None or not legacy.serves_linux_codex
                or legacy.ssh != json.loads(values["linux_node_ssh_json"])):
            raise ValueError("installed Linux node catalog differs from the coordinator profile")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_tree(path: Path) -> dict[str, str]:
    """Exact source-only Python package tree, excluding generated bytecode."""
    result: dict[str, str] = {}
    for candidate in sorted(path.rglob("*")):
        relative = candidate.relative_to(path)
        if "__pycache__" in relative.parts:
            continue
        if candidate.is_symlink():
            raise ValueError(f"source tree contains a symlink: {candidate}")
        if candidate.is_dir():
            continue
        if not candidate.is_file() or candidate.suffix != ".py":
            raise ValueError(f"source tree contains a non-Python artifact: {candidate}")
        result[relative.as_posix()] = sha256(candidate)
    if not result:
        raise ValueError(f"source package tree is empty: {path}")
    return result


def verify_codex_spark_contract(path: Path) -> list[str]:
    """Check both the historical pins and the catalog-backed profile contract."""
    if path.name != "ai-link-codex-task":
        return []
    try:
        body = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return [f"cannot read Codex endpoint contract {path}: {error}"]
    required = (
        'codex-investigate-v1|codex-apply-v1)',
        'snapshot["codex_models"]',
        'codex_catalog="$HOME/.codex/models_cache.json"',
        'select_profile_model "$execution_profile" "${@:11}"',
        'select_profile_model "$readonly_base" "${@:8}"',
        'select_profile_model "$profile_operand" "${@:9}"',
        '[[ "$readonly_base" == *-apply-v1 ]]',
        'catalog_has_model "$model"',
        'receipt["execution_profile"] = profile',
        'receipt["model"] = model',
        'record["execution_profile"] = acceptance["execution_profile"]',
        '"--sandbox", sandbox, "-C", workdir, "-m", model,',
    )
    failures = [
        f"Codex endpoint lacks model contract {needle!r}: {path}"
        for needle in required
        if needle not in body
    ]
    # Read literal mappings only. Never execute shell code under verification.
    header, _, rest = body.partition("select_profile_model() {")
    cases = rest.partition("\n}")[0]
    assignments = dict(re.findall(r'^(\w+)="([^"]+)"$', header, re.MULTILINE))
    if assignments.get("model") != expected_model(PACKET_REVIEW):
        failures.append(f"Codex endpoint default model differs from {expected_model(PACKET_REVIEW)}: {path}")
    if 'model="$2"' not in cases:
        failures.append(f"Codex endpoint must use the signed model operand: {path}")
    fixed = {}
    for patterns, value in re.findall(r'^ +([a-z0-9|-]+)\) model="([^"]+)" ;;$', cases, re.MULTILINE):
        for profile in patterns.split("|"):
            fixed[profile] = assignments.get(value[1:]) if value.startswith("$") else value
    for profile in sorted(set(PROFILES) - set(CODEX_PROFILES)):
        model = expected_model(profile)
        if fixed.get(profile) != model:
            failures.append(f"Codex endpoint must pin {profile} to {model}: {path}")
    # Both terminal-record writers (crash and finalizer) must carry the model
    # for every profile, otherwise one path would silently drop it. `.get`:
    # an acceptance from the previous endpoint has a profile but no model.
    for needle in ('record["model"] = acceptance.get("model", "")',):
        if body.count(needle) != 2:
            failures.append(
                f"Codex endpoint must write {needle!r} in exactly two terminal records: {path}"
            )
    return failures


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="verify-endpoints")
    parser.add_argument("--profile", type=Path, help="root-owned profile for the selected role")
    parser.add_argument("--worker-source-dir", type=Path, help="reviewed executor source directory")
    parser.add_argument("--capacity-helper", help="capacity helper basename within the worker source directory")
    parser.add_argument("--source-only", action="store_true")
    parser.add_argument("--host", help="check a deployment role or the Linux host in --profile")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[3]))
    parser.add_argument("--root", default="/", help="staging root for the installed side")
    args = parser.parse_args(argv)

    # The private checkout can still invoke the read-only verifier using
    # historical role selectors. These aliases never participate in admission.
    requested_host = args.host
    checkout_defaults = MANIFEST.parent / "private" / "endpoint-verifier.json"
    has_checkout_defaults = checkout_defaults.is_file()
    if has_checkout_defaults:
        with checkout_defaults.open(encoding="utf-8") as stream:
            defaults = json.load(stream)
        args.host = defaults["roles"].get(args.host, args.host)
        if not args.worker_source_dir and not args.profile:
            args.worker_source_dir = Path(defaults["worker_source_dir"])
        if not args.capacity_helper and not args.profile:
            args.capacity_helper = defaults["capacity_helper"]

    repo_root = Path(args.repo_root).resolve()
    root = Path(args.root).absolute()
    failures: list[str] = []
    checked = 0
    checkout_pro = has_checkout_defaults and not args.profile and requested_host in (None, "pro")
    try:
        release = source_release(repo_root)
        package = source_package(release)
        values, role_profile = None, None
        if args.profile:
            if args.host in (None, "coordinator"):
                values = settings(args.profile)
            elif args.host == "mac-node":
                role_profile = load_profile(args.profile, args.host)
            else:
                role_profile = select_linux_profile(args.profile, args.host)
                args.host = LINUX_ROLE
        elif checkout_pro:
            # The checkout profile supplies the private Pro kit to the legacy
            # deployment and release checks. Explicit profiles stay protected.
            role_profile = checkout_profile("mac-node")
            if role_profile.get("legacy_runtime") is not True:
                raise ValueError("invalid checkout profile for role mac-node")
        entries = rows(values=values, role_profile=role_profile, checkout_pro=checkout_pro)
        extension = node_extension(role_profile)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    executor_home = (values or settings())["executor_home_logical"]
    chosen = [row for row in entries if not args.host or row["host"] == args.host]
    if not chosen:
        parser.error("no endpoint manifest rows match the requested role")
    if not args.source_only and any(row["host"] == "coordinator" for row in chosen):
        try:
            verify_coordinator_nodes(root, values or settings())
        except (OSError, ValueError) as error:
            failures.append(f"installed Linux node catalog: {error}")
    worker_dir = args.worker_source_dir
    if worker_dir is None and role_profile and args.host == "mac-node":
        worker_dir = Path(role_profile["worker_source_dir"])
    if args.capacity_helper and Path(args.capacity_helper).name != args.capacity_helper:
        parser.error("--capacity-helper must be a basename")
    for row in chosen:
        source_name = row["source"]
        if source_name.startswith("worker:"):
            if worker_dir is None:
                parser.error("worker rows require --worker-source-dir or a node profile naming the source")
            basename = source_name.removeprefix("worker:")
            if basename == "@capacity-helper@":
                if not args.capacity_helper:
                    parser.error("Linux worker rows require --capacity-helper")
                basename = args.capacity_helper
            source = repo_root / worker_dir / basename
        elif Path(source_name).parts[:2] in (("ops", "ai-link"), ("ops", "marshal")):
            relative = Path(*Path(source_name).parts[2:])
            if relative.as_posix() in PACKAGE_NAMES:
                source = package
                row["target"] = str(Path(row["target"]).with_name(package.name))
            elif relative == Path("skills/marshal/SKILL.md"):
                source = release / "skills" / release.name / "SKILL.md"
            else:
                source = release / relative
        else:
            source = None if source_name == "-" else repo_root / source_name
        if source is not None:
            if source.is_symlink():
                failures.append(f"source is a symlink: {row['source']}")
                continue
            if not source.is_file() and not source.is_dir():
                failures.append(f"missing source: {row['source']}")
                continue
            if source.is_dir():
                try:
                    source_tree(source)
                except ValueError as error:
                    failures.append(str(error))
                    continue
        if (
            source is not None and source.is_file() and int(row["mode"], 8) & stat.S_IXUSR
            and not source.stat().st_mode & stat.S_IXUSR
        ):
            failures.append(f"source is not executable: {row['source']}")
        expected_hash = None
        if source is not None and source.is_file():
            private_stamp = private_mac_stamp(row, role_profile)
            try:
                data = source.read_bytes()
                if extension is not None and row["host"] == role_profile["role"]:
                    data = extension.source_data(row["target"], data, repo=repo_root)
                elif private_stamp is not None:
                    stamp = runpy.run_path(str(Path(__file__).with_name("private_endpoint.py")))[private_stamp]
                    data = stamp(data)
                if source.is_relative_to(release) and source.relative_to(release).as_posix() in PYTHON_WRAPPERS:
                    data = stamp_python_package(data, package.name)
                if row["source"] == "worker:ai-link-codex-task":
                    data = stamp_worker_package(data, package.name)
            except (OSError, ValueError) as error:
                failures.append(str(error))
                continue
            expected_hash = hashlib.sha256(data).hexdigest()
            failures.extend(verify_codex_spark_contract(source))
        checked += 1
        if args.source_only:
            continue

        target = root / row["target"].lstrip("/")
        # Coordinator executor home files are controlled by the executor. Even
        # the read-only manifest check must open these after dropping privileges.
        if (os.geteuid() == 0 and args.root == "/" and row["host"] == "coordinator"
                and row["target"].startswith(executor_home + "/")):
            check = subprocess.run(
                [sys.executable, "-IB", str(MANIFEST.with_name("install-home-file.py")),
                 "verify", row["owner"], row["owner"], executor_home, str(target),
                 "/dev/null", "--expected-mode", row["mode"]],
                capture_output=True, text=True,
            )
            if check.returncode:
                failures.append(f"cannot verify {target}: {check.stderr.strip()}")
            elif source is not None and check.stdout.strip() != expected_hash:
                failures.append(f"content differs from source: {target}")
            continue
        if target.is_symlink():
            failures.append(f"target is a symlink: {target}")
            continue
        if source is not None and source.is_dir():
            if not target.is_dir():
                failures.append(f"missing target package directory: {target}")
                continue
            expected = source_tree(source)
            actual: dict[str, str] = {}
            unsafe = False
            for candidate in sorted(target.rglob("*")):
                relative = candidate.relative_to(target)
                if "__pycache__" in relative.parts:
                    failures.append(f"generated bytecode in installed package: {candidate}")
                    unsafe = True
                    continue
                if candidate.is_symlink() or (not candidate.is_dir() and not candidate.is_file()):
                    failures.append(f"unsafe installed package entry: {candidate}")
                    unsafe = True
                    continue
                info = candidate.stat()
                if candidate.is_dir():
                    if stat.S_IMODE(info.st_mode) != 0o755:
                        failures.append(f"package directory mode differs: {candidate}")
                    continue
                actual[relative.as_posix()] = sha256(candidate)
                if stat.S_IMODE(info.st_mode) != 0o644:
                    failures.append(f"package file mode differs: {candidate}")
                try:
                    owner = pwd.getpwuid(info.st_uid).pw_name
                except KeyError:
                    owner = str(info.st_uid)
                if owner != row["owner"]:
                    failures.append(
                        f"owner {owner}, manifest says {row['owner']}: {candidate}"
                    )
            if not unsafe and actual != expected:
                failures.append(f"installed package tree differs from source: {target}")
            info = target.stat()
            mode = oct(stat.S_IMODE(info.st_mode))[2:].rjust(4, "0")
            if mode != row["mode"]:
                failures.append(f"mode {mode}, manifest says {row['mode']}: {target}")
            try:
                owner = pwd.getpwuid(info.st_uid).pw_name
            except KeyError:
                owner = str(info.st_uid)
            if owner != row["owner"]:
                failures.append(f"owner {owner}, manifest says {row['owner']}: {target}")
            continue
        if not target.is_file():
            failures.append(f"missing target: {target}")
            continue
        failures.extend(verify_codex_spark_contract(target))
        if expected_hash is not None and expected_hash != sha256(target):
            failures.append(f"content differs from source: {target}")
        info = target.stat()
        if info.st_nlink != 1:
            failures.append(f"target is hard-linked: {target}")
        mode = oct(stat.S_IMODE(info.st_mode))[2:].rjust(4, "0")
        if mode != row["mode"]:
            failures.append(f"mode {mode}, manifest says {row['mode']}: {target}")
        try:
            owner = pwd.getpwuid(info.st_uid).pw_name
        except KeyError:
            owner = str(info.st_uid)
        if owner != row["owner"]:
            failures.append(f"owner {owner}, manifest says {row['owner']}: {target}")
        if role_profile and row["host"] == LINUX_ROLE:
            failures.extend(verify_linux_binding(root, row["target"], role_profile))

    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    scope = "source" if args.source_only else "installed"
    print(f"{'OK' if not failures else 'FAILED'}: {checked} {scope} endpoint artifact(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
