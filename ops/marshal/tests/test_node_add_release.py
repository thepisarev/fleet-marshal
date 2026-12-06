"""Offline tests of named enrollment, release staging and node recovery."""

import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from fleet_marshal import node_add_release
from fleet_marshal.node_add_protocol import (
    InstallError, digest, enrollment_bytes, fingerprint, host_pin, parse_enrollment,
    read_receipt, receipt_bytes,
)
from fleet_marshal.node_add_release import bootstrap_command, build_release, request_payload, restore_checkout

NAME = "office"
HOST = "worker.example.invalid"
PORT = 2022
RELEASE = "a" * 40
REPO = ("demo", "https://github.com/example/demo.git", "b" * 40)
PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


def public_key(byte):
    return b"ssh-ed25519 " + base64.b64encode(PREFIX + byte * 32)


SIGNER = b"ai-link-control:office " + public_key(b"1") + b"\n"
TRANSPORT = public_key(b"2") + b"\n"
HOST_KEY = public_key(b"3") + b"\n"
PIN = host_pin(HOST, PORT, HOST_KEY)


def enrollment():
    return enrollment_bytes(HOST, PORT, SIGNER, TRANSPORT, node_name=NAME, release_sha=RELEASE)


def load_installer():
    source = Path(__file__).resolve().parents[1] / "install/marshal_install.py"
    spec = importlib.util.spec_from_file_location("marshal_install", source)
    installer = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", [str(source.parent), *sys.path]):
        spec.loader.exec_module(installer)
    return installer


class NamedProtocolTests(unittest.TestCase):
    def test_named_enrollment_and_receipt_are_bound_to_request_and_pin(self):
        raw = enrollment()
        transfer = parse_enrollment(raw)
        self.assertEqual((transfer.node_name, transfer.host, transfer.port, transfer.release_sha),
                         (NAME, HOST, PORT, RELEASE))
        self.assertEqual((transfer.signers, transfer.transport), (SIGNER, TRANSPORT))
        binding = dict(node_name=NAME, release_sha=RELEASE, enrollment_sha=digest(raw))
        receipt = receipt_bytes(HOST, PORT, HOST_KEY, **binding)
        self.assertEqual(read_receipt(receipt, HOST, PORT, **binding, expected_pin=PIN), PIN)
        invalid_fields = {
            "name": "other", "release_sha": "b" * 40, "enrollment_sha256": "f" * 64,
            "host": "other.example.invalid", "port": 22,
            "known_hosts": host_pin(HOST, PORT, public_key(b"4")).decode(),
        }
        for field, value in invalid_fields.items():
            with self.subTest(field=field), self.assertRaises(InstallError):
                changed = {**json.loads(receipt), field: value}
                read_receipt(json.dumps(changed).encode(), HOST, PORT, **binding, expected_pin=PIN)
        with self.assertRaises(InstallError):
            legacy = receipt_bytes(HOST, PORT, HOST_KEY)
            read_receipt(legacy, HOST, PORT, **binding, expected_pin=PIN)

    def test_named_enrollment_requires_exact_signer_principal(self):
        with self.assertRaises(InstallError):
            enrollment_bytes(HOST, PORT, SIGNER, TRANSPORT, node_name="other", release_sha=RELEASE)

    def test_bootstrap_separates_fixed_program_and_operands(self):
        raw = enrollment()
        archive = b"release fixture"
        enrollment_sha, archive_sha = digest(raw), digest(archive)
        args = shlex.split(bootstrap_command(NAME, HOST, PORT, RELEASE, archive_sha, enrollment_sha, PIN, REPO))
        self.assertEqual(args[:7], ["/usr/bin/sudo", "-n", "--", "/usr/bin/python3", "-I", "-B", "-c"])
        compile(args[7], "<bootstrap>", "exec")
        self.assertEqual(args[8:15], [NAME, HOST, str(PORT), RELEASE, archive_sha, enrollment_sha, PIN.decode()])
        self.assertEqual(args[-1], f"{REPO[0]}={REPO[1]}@{REPO[2]}")
        body = request_payload(archive, raw)
        self.assertEqual(struct.unpack("!QQ", body[:16]), (len(archive), len(raw)))
        self.assertEqual(body[16:], archive + raw)

    def test_bootstrap_installer_can_use_the_hosts_git_config_and_protocols(self):
        for tree, package in (("ai-link", "ai_link"), ("marshal", "fleet_marshal")):
            with self.subTest(tree=tree), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                source = root / "repo"
                worker = source / "ops/worker"
                worker.mkdir(parents=True)
                for filename in ("ai-link-codex-task", "codex-provider-capacity"):
                    (worker / filename).touch()
                library = source / "ops" / tree
                shutil.copytree(Path(node_add_release.__file__).parent, library / package,
                                ignore=shutil.ignore_patterns("__pycache__"))
                (library / "bin").mkdir()
                (library / "bin/marshal").touch()
                def git(*args):
                    return subprocess.check_output(
                        ["git", "-c", "user.name=test", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                         "-C", source, *args], text=True).strip()
                git("init", "-q")
                git("add", ".")
                git("commit", "-qm", "release")
                commit = git("rev-parse", "HEAD")
                archive = build_release(source, commit)
                raw = enrollment_bytes(HOST, PORT, SIGNER, TRANSPORT, node_name=NAME, release_sha=commit)
                expected = receipt_bytes(HOST, PORT, HOST_KEY, node_name=NAME,
                                         release_sha=commit, enrollment_sha=digest(raw))
                program = shlex.split(bootstrap_command(
                    NAME, HOST, PORT, commit, digest(archive), digest(raw), PIN, REPO))
                # Run the generated isolated reader with the old transaction's
                # sealed bytes. Substitute only the privileged node operations.
                receipt_path = root / "receipt"
                receipt_path.write_bytes(expected)
                host_path = root / "host.pub"
                host_path.write_bytes(HOST_KEY)
                commands = root / "commands"
                harness = """
import os, pathlib, subprocess, sys
real_run = subprocess.run
def run(command, **kwargs):
    if command[0] == "git":
        return real_run(command, **kwargs)
    assert command[0] == str(kwargs["cwd"] / ENTRY)
    assert "GIT_CONFIG_NOSYSTEM" not in kwargs["env"] and "GIT_ALLOW_PROTOCOL" not in kwargs["env"]
    assert pathlib.Path(command[0]).is_file()
    assert command[1:3] == ["install", "node"]
    COMMANDS.write_text(command[command.index("--enrollment-sha256") + 1])
    return subprocess.CompletedProcess(command, 0)
subprocess.run = run
os.geteuid = lambda: 0
"""
                program[7] = (f"from pathlib import Path\nCOMMANDS=Path({str(commands)!r})\n"
                              f"ENTRY='ops/{tree}/bin/marshal'\n" + harness + program[7]
                              .replace('dir="/var/tmp"', f'dir={str(root)!r}')
                              .replace('"/etc/ssh/ssh_host_ed25519_key.pub"', repr(str(host_path)))
                              .replace('"/var/lib/marshal-install/node-receipt.json"', repr(str(receipt_path))))
                result = subprocess.run([sys.executable, *program[4:]], input=request_payload(archive, raw),
                                        capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)
                self.assertEqual(commands.read_text(), digest(raw))

    def test_lost_receipt_recovers_from_matching_install_marker(self):
        module = load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_dir = root / "state"
            etc = root / "etc"
            etc.mkdir()
            source = root / "release"
            worker = source / "ops/worker"
            worker.mkdir(parents=True)
            for name in ("ai-link-codex-task", "codex-provider-capacity"):
                (worker / name).touch()
            here = root / "install"
            here.mkdir()
            marker = root / "node-marker.json"
            profile = json.loads((module.HERE / "linux-node-install.example.json").read_bytes())
            profile["install_marker"] = str(marker)
            (here / "linux-node-install.example.json").write_bytes(module.json_bytes(profile))
            host_key = root / "host.pub"
            host_key.write_bytes(HOST_KEY)
            raw = enrollment()
            expected = receipt_bytes(HOST, PORT, HOST_KEY, node_name=NAME, release_sha=RELEASE,
                                     enrollment_sha=digest(raw))
            state = module.State(state_dir)
            state.bind("node", {"repo": list(REPO), "enrollment": digest(raw), "receipt": digest(expected),
                                "source": RELEASE})
            marker_doc = {
                "schema_version": 2, "endpoint": f"{NAME}-ssh", "signer_sha256": digest(SIGNER),
                "transport_key_fingerprint": fingerprint(TRANSPORT),
            }
            module.put_file(marker, module.json_bytes(marker_doc))
            installer = module.Installer(Mock(), state_dir)
            with patch.object(sys, "path", [str(module.HERE), *sys.path]), \
                    patch.multiple(module, HERE=here, RELEASE=source, ETC=etc, HOST_KEY=host_key), \
                    patch.multiple(installer, release_commit=Mock(return_value=RELEASE), account=Mock(),
                                   clone=Mock(), script=Mock(), call=Mock(), handoff=Mock()):
                installer.node(SimpleNamespace(repo=REPO), state, raw)
                installer.script.assert_not_called()
                self.assertTrue(state.data["node_installed"])
                self.assertEqual((state_dir / "node-receipt.json").read_bytes(), expected)
                self.assertEqual(json.loads((etc / "linux-node-install.json").read_bytes())["host_id"], NAME)
                marker.write_bytes(module.json_bytes({**marker_doc, "endpoint": "other-ssh"}))
                with self.assertRaisesRegex(InstallError, "different enrollment"):
                    installer.node(SimpleNamespace(repo=REPO), state, raw)


class PortableReleaseTests(unittest.TestCase):
    def test_checkout_remains_exact_and_portable_without_source_objects(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            private_fixture = Path("ops", "marshal", "install", "private", "fixture.py")
            excluded = {Path("ops/marshal") / name: name.encode() for name in (
                "export-ailink", "export-marshal", "export-marshal.paths",
                "SPEC-MARSHAL-RENAME-STAGE2.md", "SPEC-MARSHAL-SURFACES.md",
            )}
            with tempfile.TemporaryDirectory(dir=root) as source_dir:
                source = Path(source_dir)
                files = {
                    **excluded,
                    "ops/marshal/bin/marshal": b"marshal\n",
                    private_fixture: b"omitted from archive\n",
                    "ops/worker/ai-link-codex-task": b"executor\n",
                    "ops/worker/codex-provider-capacity": b"capacity\n",
                    "misc/unrelated": b"omitted from archive\n",
                }
                for name, contents in files.items():
                    path = source / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(contents)
                (source / "ops/marshal/bin/marshal").chmod(0o755)

                def git(*args):
                    return subprocess.check_output(
                        ["git", "-C", source, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false",
                         "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
                        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
                    )

                git("init", "-q")
                git("add", ".")
                git("commit", "-qm", "release fixture")
                commit = git("rev-parse", "HEAD").decode().strip()
                omitted_blobs = {path: git("hash-object", path).strip() for path in excluded}
                raw = build_release(source, commit)
            checkout = root / "restored"
            checkout.mkdir()
            restore_checkout(raw, checkout, commit)
            self.assertFalse((checkout / ".git/objects/info/alternates").exists())
            packed = subprocess.check_output(
                ["git", "-C", checkout, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"]
            ).splitlines()
            for path, blob in omitted_blobs.items():
                with self.subTest(path=path):
                    self.assertFalse((checkout / path).exists())
                    self.assertNotIn(blob, packed)
            self.assertFalse((checkout / private_fixture.parent).exists())
            self.assertFalse((checkout / "misc").exists())
            self.assertEqual((checkout / "ops/marshal/bin/marshal").stat().st_mode & 0o777, 0o755)
            with self.assertRaisesRegex(ValueError, "exact release commit"):
                restore_checkout(raw, root / "different", RELEASE)

    def test_restore_rejects_unsafe_archive_paths_before_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            for name in ("ops/../../outside", "/ops/absolute", ".git/objects/info/alternates"):
                with self.subTest(name=name):
                    output = io.BytesIO()
                    with tarfile.open(fileobj=output, mode="w") as archive:
                        archive.addfile(tarfile.TarInfo(name))
                    with self.assertRaisesRegex(ValueError, "Unsafe path"):
                        restore_checkout(output.getvalue(), checkout, RELEASE)
            self.assertEqual(list(checkout.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
