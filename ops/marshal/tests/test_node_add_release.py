"""Offline tests of named enrollment, release staging and node recovery."""

import base64
import importlib.util
import io
import json
import os
import pwd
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

from fleet_marshal import base_import, closed_node_agent, node_add, node_add_release
from fleet_marshal.errors import AiLinkError
from fleet_marshal.node_add_protocol import (
    Enrollment, InstallError, digest, enrollment_bytes, fingerprint, host_pin, parse_enrollment,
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


def linux_python_args(*args, **kwargs):
    return shlex.split(bootstrap_command(*args, **kwargs))[7:]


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

    def test_linux_bootstrap_provisions_git_and_python_before_python_runs(self):
        command = shlex.split(bootstrap_command(NAME, HOST, PORT, RELEASE, "a"*64, "b"*64, PIN, REPO))
        self.assertEqual(command[:5], ["/usr/bin/sudo", "-n", "--", "/bin/sh", "-c"])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "debian_version").touch()
            apt = root / "apt-get"
            apt.write_text('#!/bin/sh\nread unexpected && exit 99\nprintf "%s\\n" "$*"\n'
                           'if [ "$1" = install ]; then touch "$FIXTURE/git"; '
                           'cp "$FIXTURE/fake-python" "$FIXTURE/python3"; fi\n')
            python = root / "fake-python"
            python.write_text('#!/bin/sh\nread payload\nprintf "python saw %s\\n" "$payload"\n')
            for program in (apt, python):
                program.chmod(0o755)
            script = command[5].replace("/usr/bin/", f"{root}/").replace("/etc/debian_version", str(root / "debian_version"))
            result = subprocess.run(["/bin/sh", "-c", script, *command[6:]], input=b"package bytes\n",
                                    env={**os.environ, "FIXTURE": str(root)}, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"python saw package bytes\n")
            self.assertIn(b"install -y --no-install-recommends git python3", result.stderr)

    def test_bootstrap_separates_fixed_program_and_operands(self):
        raw = enrollment()
        archive = b"release fixture"
        enrollment_sha, archive_sha = digest(raw), digest(archive)
        args = linux_python_args(NAME, HOST, PORT, RELEASE, archive_sha, enrollment_sha, PIN, REPO)
        self.assertEqual(args[:3], ["-I", "-B", "-c"])
        compile(args[3], "<bootstrap>", "exec")
        self.assertEqual(args[4:11], [NAME, HOST, str(PORT), RELEASE, archive_sha, enrollment_sha, PIN.decode()])
        self.assertEqual(args[-1], f"{REPO[0]}={REPO[1]}@{REPO[2]}")
        body = request_payload(archive, raw)
        self.assertEqual(struct.unpack("!QQ", body[:16]), (len(archive), len(raw)))
        self.assertEqual(body[16:], archive + raw)

    def test_initial_pack_creates_the_enrolled_checkout_offline(self):
        module = load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            subprocess.run(["git", "init", "-q", str(source)], check=True)

            def git(*args, path=source):
                return subprocess.check_output(
                    ["git", "-C", str(path), "-c", "user.name=test", "-c", "user.email=t@t",
                     "-c", "commit.gpgsign=false", *args], text=True,
                ).strip()

            git("remote", "add", "origin", REPO[1])
            path = source / "tracked.txt"
            path.write_text("exact base\n")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            repo = (*REPO[:2], base)
            path.write_text("dirty local source\n")

            def run(command, *, input=None):
                # Run the real Git commands locally, substituting only the
                # installed account switch and GNU timeout wrapper.
                if command[0] == "runuser":
                    command = command[8:]
                if command[0] == "timeout":
                    command = command[3:]
                io_options = {"stdin": input} if hasattr(input, "fileno") else {"input": input}
                return subprocess.run(command, **io_options, capture_output=True, check=False)

            installer = module.Installer(run, root)
            installer.github_fallback = False
            destination = root / "node"
            account = pwd.getpwuid(os.getuid()).pw_name
            with self.assertRaisesRegex(InstallError, "Empty node checkout"):
                installer.clone_checkout(account, destination, repo)
            with tempfile.TemporaryFile() as sent, tempfile.TemporaryFile() as incoming:
                sent.write(b"already-read enrollment")
                start = sent.tell()
                size, digest = base_import.build_initial_pack(source, repo, sent)
                sent.seek(start)
                base_import.receive_initial_pack(sent, incoming, size, digest)
                installer.project_pack = incoming
                installer.clone_checkout(account, destination, repo)
            self.assertEqual(git("rev-parse", "HEAD", path=destination), base)
            self.assertEqual(git("config", "--get", "remote.origin.url", path=destination), REPO[1])
            self.assertEqual((destination / "tracked.txt").read_text(), "exact base\n")
            self.assertEqual(path.read_text(), "dirty local source\n")

    def test_initial_pack_requires_reachability_without_alternates(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as output:
            root = Path(directory)
            source, other = root / "source", root / "other"
            for checkout in (source, other):
                subprocess.run(["git", "init", "-q", checkout], check=True)
                subprocess.run(
                    ["git", "-C", checkout, "-c", "user.name=test", "-c", "user.email=t@t",
                     "commit", "--allow-empty", "-qm", checkout.name], check=True,
                )
            subprocess.run(["git", "-C", source, "remote", "add", "origin", REPO[1]], check=True)
            base = subprocess.check_output(["git", "-C", other, "rev-parse", "HEAD"], text=True).strip()
            (source / ".git/objects/info/alternates").write_text(str(other / ".git/objects") + "\n")
            subprocess.run(["git", "-C", source, "update-ref", "refs/heads/alternate-only", base], check=True)
            with self.assertRaisesRegex(AiLinkError, "source history"):
                base_import.build_initial_pack(source, (*REPO[:2], base), output)
            self.assertEqual(output.tell(), 0)

    def test_a_long_history_of_ordinary_files_is_accepted(self):
        from fleet_marshal import host_git

        def closure(objects):  # as many 10 MiB objects, reported by a stand-in for Git
            script = f"i=0; while [ $i -lt {objects} ]; do echo 10485760; i=$((i+1)); done"
            with tempfile.TemporaryFile() as manifest:
                host_git.check_closure_sizes(["/bin/sh", "-c", script], manifest, env={"PATH": "/usr/bin:/bin"},
                                             timeout=30)

        closure(140)  # 1.4 GiB: a real project of two years
        with self.assertRaisesRegex(host_git.BasePackLimit, "expanded byte bound"):
            closure(410)

    def test_pack_limit_accounts_for_the_resolved_delta(self):
        from fleet_marshal import host_git
        import random

        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            subprocess.run(["git", "init", "-q", repo], check=True)
            original = random.Random(27).randbytes(65536)
            tracked = repo / "tracked"
            for index, data in enumerate((original, original[:-8] + b"updated!")):
                tracked.write_bytes(data)
                subprocess.run(["git", "-C", repo, "add", "tracked"], check=True)
                subprocess.run(["git", "-C", repo, "-c", "user.name=test", "-c", "user.email=t@t",
                                "commit", "-qm", f"version {index}"], check=True)
            pack = subprocess.check_output(
                ["git", "-C", repo, "pack-objects", "--stdout", "--revs", "--window=10", "--depth=5"],
                input=b"HEAD\n",
            )
            with patch.object(host_git, "MAX_INFLATED_PACK_BYTES", len(original) * 3 // 2):
                with self.assertRaisesRegex(host_git.BasePackLimit, "resolved byte bound"):
                    host_git.check_pack_limits(io.BytesIO(pack), 20)
            stream = io.BytesIO(pack)
            host_git.check_pack_limits(stream, 20)
            self.assertEqual(stream.tell(), 0)

    def test_initial_pack_rejects_bad_digest_and_oversize(self):
        with tempfile.TemporaryFile() as output:
            pack_digest = digest(b"PACK")
            for size, expected, data in (
                (4, pack_digest, b"FAIL"),
                (4, pack_digest, b"PACK!"),
                (base_import.MAX_IMPORT_BYTES + 1, pack_digest, b""),
            ):
                with self.subTest(size=size, data=data), self.assertRaises(AiLinkError):
                    base_import.receive_initial_pack(io.BytesIO(data), output, size, expected)

    def test_failed_pair_install_reports_cause_before_rollback_and_both_errors_over_ssh(self):
        transfer = Enrollment(HOST, PORT, SIGNER, TRANSPORT, NAME, RELEASE, agent="claude")
        stderr = io.StringIO()

        def failed_rollback():
            self.assertEqual(stderr.getvalue(), "Fleet Marshal: clone failed\n")
            raise subprocess.CalledProcessError(1, ["find", "stage"])

        with patch.object(closed_node_agent.pair, "pair_lock"), \
                patch.object(closed_node_agent, "trusted_directory"), \
                patch.object(closed_node_agent.pair, "check_parent"), \
                patch.object(closed_node_agent.pair, "PairReceipt") as receipt, \
                patch.object(closed_node_agent, "_install", side_effect=OSError("clone\nfailed")), \
                patch.object(os, "geteuid", return_value=0), patch.object(os.path, "lexists", return_value=False), \
                tempfile.TemporaryDirectory() as tmp, \
                patch.object(closed_node_agent.pair, "COMMAND", Path(tmp) / "command"), \
                patch.object(sys, "stderr", stderr):
            receipt.return_value.uninstall.side_effect = failed_rollback
            with self.assertRaises(InstallError) as caught:
                closed_node_agent.install_closed_pair(transfer, provision=object(), repo=REPO)

        self.assertIn("clone failed. Rollback failed: Command", str(caught.exception))
        # Exercise the generated bootstrap's actual exception handler.
        program = linux_python_args(NAME, HOST, PORT, RELEASE, "a"*64, "b"*64, PIN, REPO)[3]
        guard = program[program.rindex("\ntry:\n"):]
        with patch.object(sys, "stderr", stderr), self.assertRaises(SystemExit) as exit_code:
            exec(guard, {"sys": sys, "_bootstrap": Mock(side_effect=caught.exception)})
        self.assertEqual(exit_code.exception.code, 78)
        wire = stderr.getvalue() + "ssh warning\n" * 8
        self.assertEqual(node_add.diagnostic(wire.encode()), f"Fleet Marshal: {caught.exception}")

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
                payload = b"fixture project pack" if tree == "marshal" else b""
                options = {"source_pack": (len(payload), digest(payload))} if payload else {}
                program = linux_python_args(NAME, HOST, PORT, commit, digest(archive), digest(raw), PIN, REPO, **options)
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
    if PAYLOAD:
        assert command[-1] == "--source-pack-stdin"
        assert kwargs["stdin"].read() == PAYLOAD
    COMMANDS.write_text(command[command.index("--enrollment-sha256") + 1])
    return subprocess.CompletedProcess(command, 0)
subprocess.run = run
os.geteuid = lambda: 0
"""
                program[3] = (f"from pathlib import Path\nCOMMANDS=Path({str(commands)!r})\n"
                              f"ENTRY='ops/{tree}/bin/marshal'\nPAYLOAD={payload!r}\n" + harness + program[3]
                              .replace('dir="/var/tmp"', f'dir={str(root)!r}')
                              .replace('"/etc/ssh/ssh_host_ed25519_key.pub"', repr(str(host_path)))
                              .replace('"/var/lib/marshal-install/node-receipt.json"', repr(str(receipt_path))))
                result = subprocess.run([sys.executable, *program], input=request_payload(archive, raw) + payload,
                                        capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)
                self.assertEqual(commands.read_text(), digest(raw))
                if tree == "marshal":
                    claude_signer = SIGNER.replace(b"office ", b"office-claude ")
                    old_enrollment = enrollment_bytes(
                        HOST, PORT, claude_signer, TRANSPORT, node_name=NAME, release_sha=RELEASE, agent="claude")
                    remove = linux_python_args(
                        NAME, HOST, PORT, commit, digest(archive), digest(old_enrollment), PIN, REPO,
                        agent="claude", abandon=True)
                    remove[3] = """
import importlib, os, types
os.geteuid = lambda: 0
original_import = importlib.import_module
def remove_pair(*, enrollment):
    assert enrollment.node_name == 'office' and enrollment.release_sha == 'a' * 40
    return 'removed'
def load(name):
    if name.endswith('.claude_pair_transaction'):
        return types.SimpleNamespace(uninstall=remove_pair)
    return original_import(name)
importlib.import_module = load
""" + remove[3].replace('dir="/var/tmp"', f'dir={str(root)!r}').replace(
                        '"/etc/ssh/ssh_host_ed25519_key.pub"', repr(str(host_path)))
                    result = subprocess.run([sys.executable, *remove], input=request_payload(archive, old_enrollment),
                                            capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, b"removed\n")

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
                    patch("fleet_marshal.linux_node_sweep.install_timer"), \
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
