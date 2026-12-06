"""Offline tests for the administrator's named Linux enrollment command."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fleet_marshal import node_add
from fleet_marshal.linux_node_catalog import LinuxNode
from fleet_marshal.node_add_protocol import (
    InstallError, enrollment_bytes, fingerprint, host_pin, parse_enrollment, read_receipt,
    receipt_bytes,
)


def key(byte):
    wire = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + byte * 32
    return b"ssh-ed25519 " + base64.b64encode(wire)


NAME, HOST, PORT = "office-pc", "office.example", 2222
RELEASE = "a" * 40
REPO = ["sample", "https://github.com/example/sample", "b" * 40]
HOST_KEY = key(b"h")
PIN = host_pin(HOST, PORT, HOST_KEY)
RELEASE_BYTES = b"portable release archive fixture"
ENROLLMENT = enrollment_bytes(
    HOST, PORT, b"ai-link-control:office-pc " + key(b"s") + b"\n", key(b"t"),
    node_name=NAME, release_sha=RELEASE,
)
ENROLLMENT_SHA = hashlib.sha256(ENROLLMENT).hexdigest()


def receipt(host_key=HOST_KEY, **changes):
    args = {"node_name": NAME, "release_sha": RELEASE, "enrollment_sha": ENROLLMENT_SHA}
    return receipt_bytes(HOST, PORT, host_key, **(args | changes))


def validate(raw):
    return read_receipt(raw, HOST, PORT, node_name=NAME, release_sha=RELEASE,
                        enrollment_sha=ENROLLMENT_SHA, expected_pin=PIN)


class ProtocolTests(unittest.TestCase):
    def test_ipv6_transfer_preserves_raw_host_and_uses_bracketed_nondefault_port_pin(self):
        host = "2001:db8::5"
        pin = host_pin(host, PORT, HOST_KEY)
        self.assertEqual(pin, b"[2001:db8::5]:2222 " + HOST_KEY + b"\n")
        self.assertEqual(host_pin(host, 22, HOST_KEY), host.encode() + b" " + HOST_KEY + b"\n")
        self.assertEqual(read_receipt(receipt_bytes(host, PORT, HOST_KEY), host, PORT), pin)
        for invalid in ("[2001:db8::5]", "fe80::1%en0", "2001:::5", "host:2222"):
            with self.subTest(invalid=invalid), self.assertRaises(InstallError):
                host_pin(invalid, PORT, HOST_KEY)

    def test_v2_binding_rejects_wrong_name_release_enrollment_or_host_key(self):
        self.assertEqual(validate(receipt()), PIN)
        for raw in (
            receipt(node_name="another-pc"), receipt(release_sha="c" * 40),
            receipt(enrollment_sha="d" * 64), receipt(host_key=key(b"z")),
            receipt_bytes("another.example", PORT, HOST_KEY, node_name=NAME,
                          release_sha=RELEASE, enrollment_sha=ENROLLMENT_SHA),
            receipt_bytes(HOST, PORT, HOST_KEY),
        ):
            with self.subTest(raw=raw), self.assertRaises(InstallError):
                validate(raw)

    def test_mac_transfer_and_receipt_bind_the_platform(self):
        signers = f"ai-link-control:{NAME} ".encode() + key(b"s") + b"\n"
        named = {"node_name": NAME, "release_sha": RELEASE}
        raw = enrollment_bytes(HOST, PORT, signers, key(b"t"), **named, platform="macos")
        self.assertEqual(parse_enrollment(raw).platform, "macos")
        self.assertEqual(parse_enrollment(ENROLLMENT).platform, "linux")
        binding = {**named, "enrollment_sha": hashlib.sha256(raw).hexdigest()}
        mac = receipt_bytes(HOST, PORT, HOST_KEY, **binding, platform="macos")
        self.assertEqual(read_receipt(mac, HOST, PORT, **binding, expected_pin=PIN, platform="macos"), PIN)
        with self.assertRaises(InstallError):
            read_receipt(mac, HOST, PORT, **binding, expected_pin=PIN)
        with self.assertRaises(InstallError):
            read_receipt(receipt_bytes(HOST, PORT, HOST_KEY, **binding),
                         HOST, PORT, **binding, expected_pin=PIN, platform="macos")

    def test_manual_enrollment_and_receipt_still_read(self):
        signers = b"ai-link-control:linux-node " + key(b"s") + b"\n"
        raw = enrollment_bytes(HOST, PORT, signers, key(b"t"))
        self.assertIsNone(parse_enrollment(raw).node_name)
        self.assertEqual(read_receipt(receipt_bytes(HOST, PORT, HOST_KEY), HOST, PORT), PIN)


class NodeListTests(unittest.TestCase):
    def test_names_lanes_and_inventory_states(self):
        catalog = {NAME: LinuxNode(NAME), "spare": LinuxNode("spare")}
        node = SimpleNamespace(lane=NAME + "-codex", state="draining", node_id="nd-" + "a" * 32)
        inventory = SimpleNamespace(nodes={node.node_id: node})
        output = io.StringIO()
        with (patch.object(node_add, "load_linux_nodes", return_value=catalog),
              patch("fleet_marshal.inventory.SYSTEM_INVENTORY_PATH", Path(__file__)),
              patch("fleet_marshal.inventory.load_inventory", return_value=inventory),
              patch.object(node_add.os, "access", return_value=False),
              redirect_stdout(output)):
            self.assertEqual(node_add.main(["list", "--json"]), 0)
        self.assertEqual(json.loads(output.getvalue()), {
            "state_source": "inventory",
            "nodes": [
                {"name": NAME, "lane": NAME + "-codex", "state": "draining", "node_id": node.node_id},
                {"name": "spare", "lane": "spare-codex", "state": "unpublished", "node_id": None},
            ],
        })


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.ssh_dir = self.home / ".ssh"
        self.ssh_dir.mkdir()
        self.known_hosts = self.ssh_dir / "known_hosts"
        self.known_hosts.write_bytes(PIN)
        self.calls = []
        self.request = None
        self.remote_received = False
        self.uname = b"Darwin\narm64\n"
        self.drop_answer = False
        self.connected = False
        self.remote_receipt = receipt()
        self.prepare_error = None
        self.scanned = PIN
        self.settings = {
            "release_sha": RELEASE, "repo": REPO, "release": node_add.RELEASE_ARCHIVE,
            "release_sha256": hashlib.sha256(RELEASE_BYTES).hexdigest(),
        }

    def run_command(self, args, *, input=None):
        self.calls.append(args)
        program = args[0]

        def reply(value):
            return subprocess.CompletedProcess(args, 0, json.dumps(value).encode(), b"")

        if program == "ssh-keygen":
            return subprocess.CompletedProcess(args, 0, self.known_hosts.read_bytes(), b"")
        if program == "ssh-keyscan":
            return subprocess.CompletedProcess(args, 0, self.scanned, b"")
        if program == "sudo":
            assert args == ["sudo", "-n", "--", node_add.HELPER]
            message = json.loads(input)
            if message["action"] == "lookup":
                if self.request:
                    return reply({"status": "recorded", "known_hosts": self.request["known_hosts"]})
                return reply({"status": "unknown"})
            request = message["request"]
            if message["action"] == "prepare":
                if self.prepare_error or (self.request and self.request != request):
                    return subprocess.CompletedProcess(
                        args, 78, b"", b"Fleet Marshal: Inputs differ from the recorded request.\n",
                    )
                self.request = request
                if self.connected:
                    return reply({"status": "already-connected"})
                return reply({"status": "prepared", "enrollment_sha": ENROLLMENT_SHA,
                              "enrollment": base64.b64encode(ENROLLMENT).decode()})
            assert message["action"] == "publish"
            try:
                validate(base64.b64decode(message["receipt"]))
            except InstallError as error:
                return subprocess.CompletedProcess(
                    args, 65, b"", f"Fleet Marshal: {error}\n".encode(),
                )
            self.connected = True
            return reply({"status": "connected", "generation_id": "test"})
        assert program == "ssh"
        self.assertIn("-T", args)
        self.assertIn("BatchMode=yes", args)
        self.assertIn("ForwardAgent=no", args)
        self.assertIn("StrictHostKeyChecking=yes", args)
        self.assertIn("HostKeyAlgorithms=ssh-ed25519", args)
        self.assertEqual(args[-3:-1], ["--", HOST])
        pin_path = next(arg for arg in args if arg.startswith("UserKnownHostsFile=")).split("=", 1)[1]
        self.assertEqual(Path(json.loads(pin_path)).read_bytes(), PIN)
        if args[-1] == "/usr/bin/uname -s && /usr/bin/uname -m":
            self.assertIsNone(input)
            return subprocess.CompletedProcess(args, 0, self.uname, b"")
        self.assertTrue(input.endswith(ENROLLMENT))
        self.remote_received = True
        if self.drop_answer:
            self.drop_answer = False
            return subprocess.CompletedProcess(args, 255, b"", b"Connection lost\n")
        return subprocess.CompletedProcess(args, 0, self.remote_receipt, b"")

    def invoke(self, *opts, tty=False, ask=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = ["add", NAME, "--host", HOST, "--port", str(PORT), "--login", "admin", *opts]
        with (redirect_stdout(stdout), redirect_stderr(stderr),
              patch.object(node_add.os, "geteuid", return_value=1000),
              patch.object(node_add, "archive_bytes", return_value=RELEASE_BYTES) as archive,
              patch.object(node_add, "known_host_files", return_value=(self.known_hosts,))):
            code = node_add.main(argv, run=self.run_command, settings=self.settings,
                                 home=self.home, tty=tty, ask=ask)
        return code, stdout.getvalue(), stderr.getvalue(), archive.call_count

    def test_dry_run_reads_local_pin_only(self):
        code, stdout, stderr, archive_reads = self.invoke("--dry-run", "--accept-new-host-key")
        self.assertEqual(code, 0, stderr)
        self.assertEqual([args[0] for args in self.calls], ["ssh-keygen"])
        for text in (NAME, HOST, "admin", RELEASE, REPO[-1], NAME + "-ssh", NAME + "-codex",
                     fingerprint(HOST_KEY)):
            self.assertIn(text, stdout)
        self.assertFalse(archive_reads)
        self.assertEqual(self.known_hosts.read_bytes(), PIN)

    def test_unsupported_agent_fails_before_settings_or_commands(self):
        for options, message in (
            (("--agent", "claude"), "Only Codex enrollment is supported"),
        ):
            with self.subTest(options=options), patch.object(node_add, "load_settings") as load:
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    code = node_add.main(["add", NAME, "--host", HOST, *options], run=self.run_command)
                self.assertEqual(code, 64)
                self.assertIn(message, stderr.getvalue())
                load.assert_not_called()
                self.assertEqual(self.calls, [])

    def test_mac_bootstrap_is_preceded_by_a_pinned_platform_probe(self):
        code, stdout, stderr, archive_reads = self.invoke("--platform", "macos", "--yes")
        self.assertEqual(code, 0, stderr)
        self.assertEqual([args[0] for args in self.calls], ["ssh-keygen", "ssh", "sudo", "ssh", "sudo"])
        self.assertEqual(self.calls[1][-1], "/usr/bin/uname -s && /usr/bin/uname -m")
        self.assertIn("--no-relay", self.calls[3][-1])
        self.assertEqual(self.request["platform"], "macos")
        self.assertEqual(archive_reads, 1)
        self.assertIn(NAME + "-codex", stdout)

    def test_mac_probe_refuses_wrong_platform_or_architecture_before_changes(self):
        for result in (b"Linux\naarch64\n", b"Darwin\nunsupported\n"):
            with self.subTest(result=result):
                self.calls.clear()
                self.uname = result
                code, _, stderr, archive_reads = self.invoke("--platform", "macos", "--yes")
                self.assertEqual(code, 65)
                self.assertIn("must report Darwin on arm64 or x86_64", stderr)
                self.assertEqual([args[0] for args in self.calls], ["ssh-keygen", "ssh"])
                self.assertEqual(archive_reads, 0)

    def test_ipv6_dry_run_looks_up_the_bracketed_pin_and_uses_raw_ssh_host(self):
        host = "2001:db8::5"
        pin = host_pin(host, PORT, HOST_KEY)
        self.known_hosts.write_bytes(pin)
        code, stdout, stderr, _ = self.invoke("--host", host, "--platform", "linux", "--agent", "codex",
                                             "--dry-run")
        self.assertEqual(code, 0, stderr)
        self.assertIn("admin@[2001:db8::5]:2222", stdout)
        self.assertEqual(self.calls[0][:3], ["ssh-keygen", "-F", "[2001:db8::5]:2222"])
        command = node_add.ssh_command(host, PORT, "admin", None, self.known_hosts, "true")
        self.assertEqual(command[-3:], ["--", host, "true"])

    def test_noninteractive_without_yes_refuses_before_sudo_and_ssh(self):
        code, _, stderr, _ = self.invoke()
        self.assertEqual(code, 64)
        self.assertIn("--yes", stderr)
        self.assertEqual([args[0] for args in self.calls], ["ssh-keygen"])

    def test_new_pin_requires_independent_confirmation_even_with_yes(self):
        self.known_hosts.unlink()
        code, _, stderr, _ = self.invoke("--yes", "--accept-new-host-key")
        self.assertEqual(code, 64)
        self.assertIn("separate fingerprint approval", stderr)
        self.assertEqual([args[0] for args in self.calls], ["sudo"])

        confirmations = []
        code, stdout, stderr, _ = self.invoke(
            "--yes", "--accept-new-host-key", tty=True,
            ask=lambda prompt: confirmations.append(prompt) or "yes",
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn(fingerprint(HOST_KEY), stdout)
        self.assertEqual(len(confirmations), 1)
        self.assertFalse(self.known_hosts.exists())
        self.calls.clear()
        code, stdout, stderr, archive_reads = self.invoke("--yes", "--accept-new-host-key")
        self.assertEqual(code, 0, stderr)
        self.assertIn("already connected", stdout)
        self.assertEqual([args[0] for args in self.calls], ["sudo", "sudo"])
        self.assertFalse(archive_reads)

    def test_bad_pin_refuses_without_sudo(self):
        self.known_hosts.write_bytes(PIN + host_pin(HOST, PORT, key(b"x")))
        code, _, stderr, _ = self.invoke("--yes", "--accept-new-host-key")
        self.assertNotEqual(code, 0)
        self.assertIn("Conflicting Ed25519 keys", stderr)
        self.assertEqual([args[0] for args in self.calls], ["ssh-keygen"])

    def test_bad_receipt_cannot_connect(self):
        self.remote_receipt = receipt(host_key=key(b"x"))
        code, _, stderr, _ = self.invoke("--yes")
        self.assertNotEqual(code, 0)
        self.assertIn("differs from the approved SSH pin", stderr)
        self.assertFalse(self.connected)

    def test_retry_after_lost_remote_answer_and_refuse_changed_inputs(self):
        self.drop_answer = True
        code, _, stderr, _ = self.invoke("--yes")
        self.assertNotEqual(code, 0)
        self.assertIn("Retry the same marshal node add command", stderr)
        self.assertTrue(self.remote_received)
        self.assertFalse(self.connected)
        request = self.request.copy()
        self.known_hosts.write_bytes(host_pin(HOST, PORT, key(b"x")))
        code, _, stderr, _ = self.invoke("--yes")
        self.assertNotEqual(code, 0)
        self.assertIn("Inputs differ", stderr)
        self.known_hosts.write_bytes(PIN)
        code, stdout, stderr, _ = self.invoke("--yes")
        self.assertEqual(code, 0, stderr)
        self.assertIn("connected as", stdout)
        self.assertEqual(self.request, request)
