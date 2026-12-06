#!/usr/bin/env bash
# Release bootstrap. See --help for the download and verification template.
# The release's fleet-marshal-VERSION.tar.gz has ai-link, fleet_marshal/, bin/alink,
# bin/marshal and registry.example.json at its archive root.
set -euo pipefail
umask 077

fail() {
  printf 'get-marshal: %s\n' "$2" >&2
  exit "$1"
}

usage="usage: get-marshal.sh VERSION ARCHIVE_SHA256 HTTPS_RELEASE_BASE_URL"
if [[ $# == 1 && ( "$1" == --help || "$1" == -h ) ]]; then
  printf '%s\n' "$usage"
  cat <<'HELP'

Use the installer URL and both SHA-256 values published for the pinned release.
Download and verify the installer before running it:

(
  installer_dir=$(mktemp -d "${TMPDIR:-/tmp}/fleet-marshal-installer.XXXXXXXX") || exit
  trap 'rm -rf -- "$installer_dir"' EXIT
  cd "$installer_dir" || exit
  curl -q -fsSL --proto '=https' --proto-redir '=https' \
    --output get-marshal.sh -- 'IMMUTABLE_INSTALLER_URL' &&
    printf '%s  %s\n' 'INSTALLER_SHA256' get-marshal.sh | shasum -a 256 -c - &&
    bash ./get-marshal.sh 'VERSION' 'ARCHIVE_SHA256' 'HTTPS_RELEASE_BASE_URL'
)

On systems with sha256sum instead of shasum, use sha256sum -c -.
The installer verifies ARCHIVE_SHA256 before opening the release archive.
HELP
  exit 0
fi

for tool in uname python3 git ssh curl mktemp; do
  command -v "$tool" >/dev/null 2>&1 || fail 69 "missing dependency: $tool"
done
case "$(uname -s)" in
  Darwin) platform=darwin ;;
  Linux) platform=linux ;;
  *) fail 69 "Fleet Marshal supports macOS and Linux" ;;
esac
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
  || fail 69 "Python 3.10 or later is required"

[[ $# == 3 ]] || fail 64 "$usage"
version=$1
sha256=$2
release_base=${3%/}
[[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)*$ ]] \
  || fail 64 "expected a pinned release version"
[[ "$sha256" =~ ^[0-9a-f]{64}$ ]] || fail 64 "expected a lowercase SHA-256"
[[ "$release_base" == https://* && "$release_base" != *[?#]* ]] \
  || fail 64 "expected an HTTPS release base URL without a query or fragment"

download="$(mktemp -d "${TMPDIR:-/tmp}/fleet-marshal.XXXXXXXX")"
trap 'rm -rf -- "$download"' EXIT
archive="$download/release.tar.gz"
curl -q --fail --silent --show-error --location \
  --proto '=https' --proto-redir '=https' --output "$archive" -- \
  "$release_base/$version/fleet-marshal-$version.tar.gz"

python3 - "$archive" "$version" "$sha256" "$platform" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

archive, version, checksum, platform = sys.argv[1:]
executables = {"ai-link", "bin/alink", "bin/marshal"}
required = executables | {"registry.example.json", "fleet_marshal/__init__.py", "fleet_marshal/cli.py"}


def verify_installed(expected, installed):
    """Check entry names, types, modes and contents without following symlinks."""
    expected_mode = expected.lstat().st_mode
    try:
        installed_mode = installed.lstat().st_mode
    except FileNotFoundError:
        raise ValueError(f"installed release is missing: {installed}") from None
    if installed_mode != expected_mode:
        raise ValueError(f"installed release differs at {installed} (type or permissions)")
    if stat.S_ISDIR(expected_mode):
        children = {path.name: path for path in expected.iterdir()}
        unexpected = sorted({path.name for path in installed.iterdir()} - children.keys())
        if unexpected:
            raise ValueError(f"installed release contains unexpected entry: {installed / unexpected[0]}")
        for name, path in sorted(children.items()):
            verify_installed(path, installed / name)
    elif installed.read_bytes() != expected.read_bytes():
        raise ValueError(f"installed release differs at {installed} (contents)")


def install():
    digest = hashlib.sha256()
    with open(archive, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != checksum:
        raise ValueError("release SHA-256 mismatch")

    home = Path.home().resolve()
    releases = home / ".local/lib/fleet-marshal"
    bin_dir = home / ".local/bin"
    for directory in (releases, bin_dir):
        if not directory.resolve().is_relative_to(home):
            raise ValueError(f"install path escapes HOME: {directory}")
        directory.mkdir(parents=True, exist_ok=True)

    generation = releases / f"{version}-{checksum}"
    command = bin_dir / "marshal"
    target = generation / "bin/marshal"
    if os.path.lexists(command):
        if not command.is_symlink() or command.readlink() != target:
            raise ValueError(f"refusing to replace existing command: {command}")

    with tempfile.TemporaryDirectory(prefix=".install-", dir=releases) as temporary:
        stage = Path(temporary) / "release"
        stage.mkdir()
        seen = set()
        with tarfile.open(archive, "r:gz") as bundle:
            for member in bundle:
                name = member.name.removeprefix("./")
                if name not in required and not re.fullmatch(
                    r"fleet_marshal/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.py", name
                ):
                    continue
                if name in seen or not member.isfile():
                    raise ValueError(f"invalid release member: {name}")
                seen.add(name)
                path = stage / ("registry.json" if name == "registry.example.json" else name)
                path.parent.mkdir(parents=True, exist_ok=True)
                with bundle.extractfile(member) as source, path.open("xb") as destination:
                    shutil.copyfileobj(source, destination)
                path.chmod(0o755 if name in executables else 0o644)
        if missing := required - seen:
            raise ValueError("release is missing " + ", ".join(sorted(missing)))
        # Verify the full import closure without loading configuration or
        # leaving bytecode in the release tree.
        check = subprocess.run(
            [sys.executable, "-B", str(stage / "bin/marshal"), "--help"],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, text=True, check=False,
        )
        if check.returncode:
            raise ValueError("staged CLI failed its help check: " + check.stderr.strip())

        inventory = stage / "inventory.example.json"
        inventory.write_text('{"schema_version": 2, "generation": 1, "nodes": {}}\n')
        files = {
            str(path.relative_to(stage)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in stage.rglob("*")
            if path.is_file()
        }
        receipt = {"version": version, "archive_sha256": checksum, "files": files}
        (stage / "install-receipt.json").write_text(json.dumps(receipt, sort_keys=True) + "\n")

        if not os.path.lexists(generation):
            try:
                stage.rename(generation)
            except OSError:
                # A concurrent install may have published this generation.
                if not os.path.lexists(generation):
                    raise
        if stage.exists():
            verify_installed(stage, generation)

    try:
        command.symlink_to(target)
    except FileExistsError:
        if not command.is_symlink() or command.readlink() != target:
            raise

    print(f"Installed Fleet Marshal {version} at {command}")
    print(f'Add the command to PATH if needed: export PATH={shlex.quote(str(bin_dir))}:"$PATH"')
    print("Next, copy the example to a new inventory source and add a node:")
    print(f"  cp -n {shlex.quote(str(generation / inventory.name))} ./inventory.json")
    print(f"  marshal node add ./inventory.json local --platform {platform} --agent codex "
          "--transport local --endpoint local-codex --description 'Local Codex'")


try:
    install()
except (OSError, EOFError, ValueError, tarfile.TarError) as error:
    raise SystemExit(f"get-marshal: {error}") from error
PY
