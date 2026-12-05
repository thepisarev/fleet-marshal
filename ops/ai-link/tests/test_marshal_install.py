"""Offline tests of Fleet Marshal's installation entry point and handoffs."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, call, patch


PACKAGE = Path(__file__).resolve().parents[1]
MARSHAL = PACKAGE / "bin/marshal"
SHA = "a" * 40
REMOTE = "https://github.com/example/demo.git"
REPO = f"demo={REMOTE}@{SHA}"
HOST = "node.example.invalid"
PORT = 2222


def load_installer():
    source = PACKAGE / "install/marshal_install.py"
    spec = importlib.util.spec_from_file_location("marshal_install", source)
    module = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", [str(source.parent), *sys.path]):
        spec.loader.exec_module(module)
    return module


def fixture_public_key():
    fields = (b"ssh-ed25519", bytes(range(32)))
    blob = b"".join(struct.pack(">I", len(field)) + field for field in fields)
    return b"ssh-ed25519 " + base64.b64encode(blob)


KEY = fixture_public_key()
SIGNERS = b'coordinator namespaces="ai-link-remote-authority" ' + KEY + b"\n"
TRANSPORT = KEY + b" fixture transport\n"


class InstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.install = load_installer()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state_dir = self.root / "state"

    def invoke(self, *args):
        def no_commands(*command, **kwargs):
            self.fail(f"unexpected installation command: {command}")

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("sys.stdin", io.StringIO()), redirect_stdout(stdout), redirect_stderr(stderr):
            status = self.install.main(list(args), run=no_commands, state_dir=self.state_dir)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_dispatches_install_help_and_rejects_bad_usage(self):
        invalid = [
            ("coordinator",),
            ("coordinator", "--node-host", HOST, "--node-port", "0", "--repo", REPO),
            ("coordinator", "--node-receipt", "receipt.json"),
            ("node", "--repo", REPO),
            ("owner", "--ssh-port", "65536"),
        ]
        cases = [((verb, "--help"), 0) for verb in ("coordinator", "node", "owner")]
        cases.extend((args, 64) for args in invalid)
        for args, expected in cases:
            with self.subTest(args=args):
                result = subprocess.run(
                    [sys.executable, "-B", str(MARSHAL), "install", *args],
                    cwd=self.root,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIn("marshal install", result.stdout + result.stderr)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_bare_install_prints_the_three_steps(self):
        result = subprocess.run(
            [sys.executable, "-B", str(MARSHAL), "install"], cwd=self.root,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("install coordinator --node-host", "install node --enrollment",
                        "--node-receipt", "install owner", "--dry-run"):
            self.assertIn(command, result.stdout)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_repo_syntax(self):
        self.assertEqual(self.install.parse_repo(f"demo={REMOTE}@{SHA}"), ("demo", REMOTE, SHA))
        for value in ("demo", f"../demo={REMOTE}@{SHA}", f"demo=@{SHA}",
                      f"demo=git@github.com:example/demo.git@{SHA}",
                      f"demo={REMOTE}@branch", f"demo=-upload-pack@{SHA}"):
            with self.subTest(value=value):
                with self.assertRaises(self.install.InstallError) as error:
                    self.install.parse_repo(value)
                self.assertEqual(error.exception.code, 64)

    def test_dry_run_plans_each_role_without_files_or_commands(self):
        cases = (
            (("coordinator", "--node-host", HOST, "--repo", REPO),
             ("install-ai-link-coordinator", "node-enrollment.tar", HOST)),
            (("coordinator", "--node-receipt", "receipt.json",
              "--node-receipt-sha256", "0" * 64),
             ("stage-inventory.py", "receipt.json")),
            (("node", "--enrollment", "enrollment.tar", "--enrollment-sha256", "0" * 64,
              "--repo", REPO),
             ("install-ai-link-linux-node", "node-receipt.json")),
            (("owner", "--user", "test-operator", "--repo", REPO),
             ("install-ai-link-owner-workstation", "test-operator")),
        )
        for args, items in cases:
            with self.subTest(args=args):
                status, stdout, stderr = self.invoke(*args, "--dry-run")
                self.assertEqual(status, 0, stderr)
                for item in items:
                    self.assertIn(item, stdout)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_noninteractive_apply_requires_yes_before_installing(self):
        status, stdout, stderr = self.invoke("owner")
        self.assertEqual(status, 64)
        self.assertIn("--yes", stdout + stderr)
        self.assertFalse(self.state_dir.exists())

    def test_mismatched_handoff_fails_before_any_command_or_state_change(self):
        artifact = self.root / "handoff"
        cases = (
            (("node", "--enrollment", str(artifact), "--enrollment-sha256", "0" * 64,
              "--repo", REPO),
             self.install.enrollment_bytes(HOST, PORT, SIGNERS, TRANSPORT)),
            (("coordinator", "--node-receipt", str(artifact),
              "--node-receipt-sha256", "0" * 64),
             self.install.receipt_bytes(HOST, PORT, KEY + b" fixture host\n")),
        )
        for args, raw in cases:
            with self.subTest(role=args[0]):
                artifact.write_bytes(raw)
                self.assertNotEqual(hashlib.sha256(raw).hexdigest(), "0" * 64)
                status, stdout, stderr = self.invoke(*args, "--yes")
                self.assertEqual(status, 65, stdout + stderr)
                self.assertIn("sha", stderr.lower())
                self.assertEqual(list(self.root.iterdir()), [artifact])
                self.assertEqual(artifact.read_bytes(), raw)

    def test_enrollment_contains_checksummed_public_files_and_round_trips(self):
        raw = self.install.enrollment_bytes(HOST, PORT, SIGNERS, TRANSPORT)
        self.assertEqual(self.install.read_enrollment(raw), (HOST, PORT, SIGNERS, TRANSPORT))
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as archive:
            members = archive.getmembers()
            self.assertEqual(len(members), 3)
            payloads = {}
            for member in members:
                self.assertTrue(member.isfile())
                with archive.extractfile(member) as stream:
                    payloads[member.name] = stream.read()

        manifest = json.loads(payloads.pop("manifest.json"))
        self.assertEqual(payloads, {"allowed_signers": SIGNERS, "transport.pub": TRANSPORT})
        self.assertEqual(manifest, {
            "schema_version": 1,
            "host": HOST,
            "port": PORT,
            "sha256": {name: hashlib.sha256(item).hexdigest() for name, item in payloads.items()},
        })

    def test_enrollment_rejects_tampering_and_unexpected_paths(self):
        raw = self.install.enrollment_bytes(HOST, PORT, SIGNERS, TRANSPORT)
        for tamper_path in (False, True):
            with self.subTest(tamper_path=tamper_path):
                changed = io.BytesIO()
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as source, \
                        tarfile.open(fileobj=changed, mode="w") as destination:
                    for member in source.getmembers():
                        with source.extractfile(member) as stream:
                            data = stream.read()
                        if member.name == "allowed_signers":
                            if tamper_path:
                                member.name = "../allowed_signers"
                            else:
                                data = b"altered " + data
                            member.size = len(data)
                        destination.addfile(member, io.BytesIO(data))
                with self.assertRaises(self.install.InstallError) as error:
                    self.install.read_enrollment(changed.getvalue())
                self.assertEqual(error.exception.code, 65)

    def test_receipt_round_trips_a_known_hosts_pin_for_default_and_custom_ports(self):
        for port, host_field in ((22, HOST), (PORT, f"[{HOST}]:{PORT}")):
            with self.subTest(port=port):
                raw = self.install.receipt_bytes(HOST, port, KEY + b" fixture host\n")
                expected = host_field.encode() + b" " + KEY + b"\n"
                self.assertEqual(json.loads(raw), {
                    "schema_version": 1,
                    "host": HOST,
                    "port": port,
                    "known_hosts": expected.decode(),
                })
                pin = self.install.read_receipt(raw, HOST, port)
                self.assertEqual(pin, expected)
                with self.assertRaises(self.install.InstallError) as error:
                    self.install.read_receipt(raw, "other.example.invalid", port)
                self.assertEqual(error.exception.code, 65)

    def test_state_preserves_generated_ids_and_existing_bytes(self):
        first = self.install.State(self.state_dir).identities()
        self.assertEqual(set(first), {"node_id", "instance_id"})
        self.assertRegex(first["node_id"], r"^nd-[0-9a-f]{32}$")
        self.assertRegex(first["instance_id"], r"^in-[0-9a-f]{32}$")

        state_file = self.state_dir / "state.json"
        contents = state_file.read_bytes()
        before = state_file.stat()
        self.assertEqual(stat.S_IMODE(before.st_mode), 0o600)

        again = self.install.State(self.state_dir).identities()
        self.assertEqual(again, first)
        self.assertEqual(state_file.read_bytes(), contents)
        self.assertEqual(state_file.stat().st_mtime_ns, before.st_mtime_ns)

    def test_inventory_cutover_restarts_services_on_failure_and_skips_committed_retry(self):
        candidate, live = self.root / "staged.json", self.root / "live.json"
        candidate.write_bytes(b"candidate inventory")
        operations = Mock()
        operations.script.side_effect = self.install.InstallError("fixture activation failed", 70)
        installer = self.install.Installer(Mock(), self.state_dir)
        remedy = "Check the staged inventory."
        restart = call.systemctl("start", "ai-link-control.service", "ai-link-owner.socket")

        with patch.multiple(
            self.install,
            SYSTEM_INVENTORY_PATH=live,
            SYSTEM_ACTIVATION_JOURNAL_PATH=self.root / "journal.json",
            exists=lambda path: self.root in path.parents and path.exists(),
        ), patch.multiple(installer, systemctl=operations.systemctl, script=operations.script):
            with self.assertRaisesRegex(self.install.InstallError, "fixture activation failed"):
                installer.activate_inventory(candidate, remedy)
            self.assertEqual(operations.mock_calls, [
                call.systemctl("stop", "ai-link-runner.service", "ai-link-owner.socket",
                               "ai-link-owner.service", "ai-link-control.service"),
                call.script("stage-inventory.py", "activate", candidate, remedy=remedy),
                restart,
            ])

            live.write_bytes(candidate.read_bytes())
            operations.reset_mock()
            installer.activate_inventory(candidate, remedy)
            self.assertEqual(operations.mock_calls, [restart])


if __name__ == "__main__":
    unittest.main()
