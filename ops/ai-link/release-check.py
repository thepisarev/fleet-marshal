#!/usr/bin/env python3
"""Local release checks for AI-Link, its Telegram console and endpoint sources.

The historical ``test_ai_link.py`` intentionally discovers only the core
package. This check also runs the Telegram suite and validates the endpoint
manifest for every host. Run it from a full checkout with the manifest sources.
This command is read-only and works entirely on local files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import runpy
import signal
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "ops" / "ai-link"
TELEGRAM = PACKAGE / "telegram-owner"
ENDPOINT_VERIFIER = PACKAGE / "install" / "verify-endpoints.py"
# The public tree ships the executor worker next to the package under fixed
# names; a private checkout names its own in install/private/endpoint-verifier.json.
PUBLIC_WORKER_DIR = Path("ops/codex-worker")
PUBLIC_CAPACITY_HELPER = "codex-provider-capacity"
PRIVATE_VERIFIER_DEFAULTS = PACKAGE / "install" / "private" / "endpoint-verifier.json"
EXCLUDED_NAMES = frozenset({"__pycache__", ".DS_Store"})
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".swp", "~")


def public_worker_arguments() -> list[str]:
    """Worker coordinates for the verifier when no private checkout names them."""
    if PRIVATE_VERIFIER_DEFAULTS.is_file():
        return []
    return ["--worker-source-dir", str(PUBLIC_WORKER_DIR),
            "--capacity-helper", PUBLIC_CAPACITY_HELPER]


def source_files() -> list[Path]:
    """Every shipped/tested contour byte, in a platform-stable order."""
    if ENDPOINT_VERIFIER.resolve() != ENDPOINT_VERIFIER or not ENDPOINT_VERIFIER.is_file():
        raise SystemExit(f"release-check: unsafe endpoint verifier: {ENDPOINT_VERIFIER}")
    endpoints = runpy.run_path(str(ENDPOINT_VERIFIER))
    manifest = endpoints["MANIFEST"]
    if manifest.is_symlink() or not manifest.is_file():
        raise SystemExit(f"release-check: unsafe endpoint manifest: {manifest}")
    rows = endpoints["rows"]()
    # A private checkout names the executor source directory, the capacity
    # helper and the Mac node profile; the verifier resolves the same rows.
    worker_dir, capacity_helper = PUBLIC_WORKER_DIR, PUBLIC_CAPACITY_HELPER
    defaults_path = PRIVATE_VERIFIER_DEFAULTS
    if defaults_path.is_file() and not defaults_path.is_symlink():
        defaults = json.loads(defaults_path.read_text(encoding="utf-8"))
        worker_dir = Path(defaults["worker_source_dir"])
        capacity_helper = defaults["capacity_helper"]
        mac_profile = defaults_path.with_name("mac-node.json")
        role_profile = json.loads(mac_profile.read_text(encoding="utf-8"))
        if (not isinstance(role_profile, dict) or role_profile.get("role") != "mac-node"
                or role_profile.get("schema_version") != 1):
            raise SystemExit(f"release-check: invalid checkout profile: {mac_profile}")
        rows = rows + endpoints["rows"](role_profile=role_profile, checkout_pro=True)
    endpoint_sources = set()
    for row in rows:
        source = row["source"]
        if source == "-":
            continue
        if source.startswith("worker:"):
            basename = source.removeprefix("worker:")
            if basename == "@capacity-helper@":
                basename = capacity_helper
            endpoint_sources.add(ROOT / worker_dir / basename)
        else:
            endpoint_sources.add(ROOT / source)

    files: list[Path] = []
    for base in (PACKAGE, *endpoint_sources):
        if ROOT not in base.parents or base.resolve() != base:
            raise SystemExit(f"release-check: unsafe release source: {base}")
        if base.is_dir():
            paths = base.rglob("*")
        elif base.is_file():
            paths = (base,)
        else:
            raise SystemExit(f"release-check: missing release source: {base}")
        for path in paths:
            relative = path.relative_to(ROOT)
            if path.is_symlink():
                raise SystemExit(
                    f"release-check: refusing symlink inside release scope: {path}"
                )
            if not path.is_file():
                continue
            if any(part in EXCLUDED_NAMES for part in relative.parts):
                continue
            if path.name.endswith(EXCLUDED_SUFFIXES):
                continue
            files.append(relative)
    # This verifier is itself the release gate. Binding its bytes into the
    # printed digest prevents reviewing one policy and later running another.
    files.append(Path(__file__).resolve().relative_to(ROOT))
    return sorted(set(files), key=lambda item: item.as_posix().encode("utf-8"))


def tree_hash(files: list[Path]) -> str:
    digest = hashlib.sha256()
    for relative in files:
        data = (ROOT / relative).read_bytes()
        name = relative.as_posix().encode("utf-8")
        digest.update(len(name).to_bytes(8, "big"))
        digest.update(name)
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def shell_files(files: list[Path]) -> list[str]:
    result: list[str] = []
    for relative in files:
        first = (ROOT / relative).read_bytes().splitlines()[:1]
        interpreter = first[0].split()[-1] if first and first[0].startswith(b"#!") else b""
        if interpreter.endswith((b"/bash", b"/sh")) or interpreter in {b"bash", b"sh"}:
            result.append(str(ROOT / relative))
    return result


def validate_python_sources(files: list[Path]) -> None:
    for relative in files:
        path = ROOT / relative
        data = path.read_bytes()
        for marker in (b"<<<<<<< ", b"=======\n", b">>>>>>> "):
            if any(line.startswith(marker.rstrip(b"\n")) for line in data.splitlines()):
                raise SystemExit(f"release-check: conflict marker in {relative}")
        first = data.splitlines()[:1]
        python_script = bool(first and b"python" in first[0] and first[0].startswith(b"#!"))
        if path.suffix == ".py" or python_script:
            compile(data, str(path), "exec")


def run(
    label: str,
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = 600,
) -> None:
    print(f"\n== {label} ==", flush=True)
    process = subprocess.Popen(
        argv,
        cwd=ROOT,
        env=env,
        shell=False,
        start_new_session=True,
    )

    def stop_group(sig: int) -> None:
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass

    def reap_leftovers() -> None:
        # A green unittest parent is not proof that one of its subprocesses did
        # not outlive it, so every bounded suite owns and cleans its process
        # group before the next suite starts.
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return
        stop_group(signal.SIGTERM)
        for _ in range(20):
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.05)
        stop_group(signal.SIGKILL)

    try:
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        stop_group(signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            stop_group(signal.SIGKILL)
            process.wait()
        raise SystemExit(f"release-check: {label} timed out after {timeout}s")
    except BaseException:
        if process.poll() is None:
            stop_group(signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                stop_group(signal.SIGKILL)
                process.wait()
        raise
    reap_leftovers()
    if returncode:
        raise SystemExit(f"release-check: {label} failed with rc={returncode}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="release-check.py")
    parser.add_argument(
        "--hash-only",
        action="store_true",
        help="print the canonical scoped hash without running tests",
    )
    args = parser.parse_args(argv)

    before_files = source_files()
    before = tree_hash(before_files)
    if args.hash_only:
        print(f"{before}  {len(before_files)} files")
        return 0

    validate_python_sources(before_files)

    strict = dict(os.environ)
    strict["PYTHONPATH"] = os.pathsep.join(
        (str(PACKAGE), str(TELEGRAM))
    )
    strict["PYTHONDONTWRITEBYTECODE"] = "1"
    strict["PYTHONWARNINGS"] = "error::ResourceWarning"

    run(
        "AI-Link core + production black-box",
        [sys.executable, str(PACKAGE / "test_ai_link.py"), "-q"],
        env=strict,
        # Detached-start races and the large sparse streaming proof need more
        # than ten minutes on slower machines. The suite remains process-group
        # bounded.
        timeout=900,
    )
    run(
        "Telegram owner sidecar",
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(TELEGRAM / "tests"),
            "-q",
        ],
        env=strict,
    )
    run(
        "Endpoint source manifest (all hosts)",
        [sys.executable, str(ENDPOINT_VERIFIER), "--source-only", "--repo-root", str(ROOT),
         *public_worker_arguments()],
        env=strict,
    )
    # `bash -n` parses only its first operand; check every script on its own.
    for script in shell_files(before_files):
        run(f"shell syntax: {Path(script).name}", ["bash", "-n", script], env=strict)
    run(
        "shellcheck",
        ["shellcheck", "--norc", "-x", *shell_files(before_files)],
        env=strict,
    )

    after_files = source_files()
    after = tree_hash(after_files)
    if after_files != before_files or after != before:
        raise SystemExit(
            "release-check: source tree changed during verification; refusing a mixed snapshot"
        )
    print(f"\nRELEASE-CHECK OK: {after}  {len(after_files)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
