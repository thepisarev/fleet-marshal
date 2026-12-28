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

from fleet_marshal import closed_node_agent, node_add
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
    def test_install_cli_is_bound_to_linux_codex_or_claude_enrollment(self):
        def transfer(agent="claude", **opts):
            binding = NAME if agent == "codex" else f"{NAME}-{agent}"
            signer = f"ai-link-control:{binding} ".encode() + key(b"s") + b"\n"
            return enrollment_bytes(HOST, PORT, signer, key(b"t"), node_name=NAME,
                                    release_sha=RELEASE, agent=agent, **opts)
        raw = transfer(share_login="alice", install_cli=True)
        self.assertEqual((parse_enrollment(raw).share_login, parse_enrollment(raw).install_cli),
                         ("alice", True))
        self.assertNotEqual(transfer(share_login="bob", install_cli=True), raw)
        self.assertNotEqual(transfer(share_login="alice"), raw)
        for user in ("root", "ai-link-claude", "", "alice ALL=(root)", "-admin"):
            with self.assertRaises(InstallError):
                transfer(share_login=user)
        self.assertTrue(parse_enrollment(transfer(agent="codex", install_cli=True)).install_cli)
        with self.assertRaises(InstallError):
            transfer(agent="codex", platform="macos", install_cli=True)
        with self.assertRaises(InstallError):
            transfer(agent="codex", share_login="alice")
        with self.assertRaises(InstallError):
            transfer(agent="antigravity", install_cli=True)

    def test_provisioned_accounts_have_only_the_refusing_command(self):
        for agent in ("claude", "antigravity"):
            signers = f"ai-link-control:{NAME}-{agent} ".encode() + key(b"s") + b"\n"
            raw = enrollment_bytes(HOST, PORT, signers, key(b"t"), node_name=NAME,
                                   release_sha=RELEASE, agent=agent)
            writes = {}
            with (patch.object(closed_node_agent.os, "geteuid", return_value=0),
                  patch.object(closed_node_agent.os.path, "lexists", return_value=False),
                  patch.object(closed_node_agent.pwd, "getpwnam", side_effect=KeyError),
                  patch.object(closed_node_agent, "install_exact",
                               side_effect=lambda path, data, mode: writes.update({path: (data, mode)})),
                  patch.object(closed_node_agent.subprocess, "run") as commands):
                closed_node_agent.install_closed_pair(parse_enrollment(raw))
            command = Path(f"/usr/local/libexec/ai-link/ai-link-{agent}-linux-task")
            self.assertEqual(commands.call_args.args[0][-3:], ["--shell", str(command), f"ai-link-{agent}"])
            self.assertIn(b"exit 78", writes[command][0])
            endpoint_profile = json.loads(writes[command.with_suffix(".json")][0])
            self.assertEqual(endpoint_profile["provider"], agent)
            self.assertEqual(endpoint_profile["endpoint_id"], f"{NAME}-{agent}-ssh")
            self.assertEqual(writes[Path(endpoint_profile["allowed_signers"])], (signers, 0o644))
            authorized = Path(f"/var/lib/ai-link-{agent}/.ssh/authorized_keys")
            self.assertEqual(writes[authorized][0], f'restrict,command="{command}" '.encode() + key(b"t") + b"\n")

    def test_new_transfers_pin_agent_and_signer(self):
        for agent in ("claude", "antigravity"):
            signers = f"ai-link-control:{NAME}-{agent} ".encode() + key(b"s") + b"\n"
            settings = dict(node_name=NAME, release_sha=RELEASE, agent=agent)
            raw = enrollment_bytes(HOST, PORT, signers, key(b"t"), **settings)
            parsed = parse_enrollment(raw)
            self.assertEqual((parsed.agent, parsed.signers), (agent, signers))
            with self.assertRaisesRegex(InstallError, "principal"):
                enrollment_bytes(HOST, PORT, signers, key(b"t"), **{**settings, "agent": "codex"})
            settings["enrollment_sha"] = hashlib.sha256(raw).hexdigest()
            proof = receipt_bytes(HOST, PORT, HOST_KEY, **settings)
            read_receipt(proof, HOST, PORT, expected_pin=PIN, **settings)
            with self.assertRaises(InstallError):
                read_receipt(proof, HOST, PORT, expected_pin=PIN, **{**settings, "agent": "codex"})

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
        self.agent_grants = []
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
            if message["action"] in ("allow-agents", "deny-agents"):
                self.agent_grants.append(message)
                status = "allowed" if message["action"] == "allow-agents" else "denied"
                return reply({"status": status})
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
        if args[-1] == node_add.JOIN_REVOKE:
            self.assertIsNone(input)
            return subprocess.CompletedProcess(args, 0, b"absent\n", b"")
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

    def test_bound_node_reports_the_refusal_without_ssh_advice(self):
        run = self.run_command

        def bound(args, *, input=None):
            if args[0] == "ssh":
                return subprocess.CompletedProcess(
                    args, 78, b"", b"Fleet Marshal: Claude executor is already bound to another enrollment.\n")
            return run(args, input=input)

        self.run_command = bound
        code, _, stderr, _ = self.invoke("--agent", "claude", "--yes")
        self.assertNotEqual(code, 0)
        self.assertIn("Claude executor is already bound to another enrollment.", stderr)
        self.assertNotIn("Check SSH access", stderr)

    def test_abandon_uses_recorded_admin_pin_and_finishes_only_after_node_response(self):
        ticket = "cancellation-ticket"
        request = {"host": HOST, "port": PORT, "login": "admin", "known_hosts": PIN.decode(), "repo": REPO}
        request["admin_identity"] = "/tmp/marshal-admin-key"
        for ssh_exit, reply, finish, detail in (
            (0, b"removed\n", True, ""),
            (0, b"absent\n", True, ""),
            (0, b"different-enrollment\n", False, "different Claude enrollment"),
            (255, b"", False, "Permission denied"),
            (78, b"", False, "Claude executor home contains acquired data"),
        ):
            with self.subTest(ssh_exit=ssh_exit, reply=reply):
                messages = []
                identities = []

                def run(args, *, input=None):
                    if args[0] == "ssh":
                        identities.append(args[args.index("-i") + 1] if "-i" in args else None)
                        self.assertIn("StrictHostKeyChecking=yes", args)
                        self.assertEqual(args[args.index("-l") + 1], "admin")
                        self.assertEqual(args[args.index("-p") + 1], str(PORT))
                        path = next(option for option in args if option.startswith("UserKnownHostsFile="))
                        self.assertEqual(Path(json.loads(path.split("=", 1)[1])).read_bytes(), PIN)
                        self.assertIn("abandon", args[-1])
                        self.assertTrue(input.endswith(ENROLLMENT))
                        return subprocess.CompletedProcess(args, ssh_exit, reply, detail.encode())
                    self.assertEqual(args, ["sudo", "-n", "--", node_add.HELPER])
                    message = json.loads(input)
                    messages.append(message)
                    result = {"status": "abandoned"}
                    if message["action"] == "abandon-prepare":
                        result = {"status": "ready", "ticket": ticket, "request": request,
                                  "enrollment": base64.b64encode(ENROLLMENT).decode()}
                    return subprocess.CompletedProcess(args, 0, json.dumps(result).encode(), b"")

                stdout, stderr = io.StringIO(), io.StringIO()
                with (redirect_stdout(stdout), redirect_stderr(stderr),
                      patch.object(node_add.os, "geteuid", return_value=1000),
                      patch.object(node_add, "archive_bytes", return_value=RELEASE_BYTES)):
                    code = node_add.main(["abandon", NAME], run=run, settings=self.settings)
                expected = [{"action": "abandon-prepare", "name": NAME}]
                if finish:
                    expected.append({"action": "abandon-finish", "name": NAME, "ticket": ticket,
                                     "node_cleanup": reply.decode().strip()})
                self.assertEqual(messages, expected)
                self.assertEqual(identities, [request["admin_identity"]])
                self.assertEqual("Abandoned unfinished" in stdout.getvalue(), finish)
                self.assertEqual(code == 0, finish)
                self.assertIn(detail, stderr.getvalue())
                if ssh_exit == 255:
                    override = self.ssh_dir / "replacement"
                    override.touch()
                    messages.clear()
                    identities.clear()

                    def retry(args, *, input=None):
                        response = run(args, input=input)
                        if args[0] == "ssh":
                            return subprocess.CompletedProcess(args, 0, b"removed\n", b"")
                        return response

                    with (redirect_stdout(io.StringIO()), redirect_stderr(stderr),
                          patch.object(node_add.os, "geteuid", return_value=1000),
                          patch.object(node_add, "archive_bytes", return_value=RELEASE_BYTES)):
                        code = node_add.main(["abandon", NAME, "--ssh-identity", str(override)],
                                             run=retry, settings=self.settings)
                    self.assertEqual(code, 0, stderr.getvalue())
                    self.assertEqual(identities, [str(override)])
                    self.assertEqual(messages[-1], {"action": "abandon-finish", "name": NAME,
                                                    "ticket": ticket, "node_cleanup": "removed"})


    def test_dry_run_reads_local_pin_only(self):
        code, stdout, stderr, archive_reads = self.invoke("--dry-run", "--accept-new-host-key")
        self.assertEqual(code, 0, stderr)
        self.assertEqual([args[0] for args in self.calls], ["ssh-keygen"])
        for text in (NAME, HOST, "admin", RELEASE, REPO[-1], NAME + "-ssh", NAME + "-codex",
                     fingerprint(HOST_KEY)):
            self.assertIn(text, stdout)
        self.assertFalse(archive_reads)
        self.assertEqual(self.known_hosts.read_bytes(), PIN)

    def test_test_stand_warns_and_sends_explicit_floor_to_coordinator(self):
        code, stdout, stderr, _ = self.invoke("--test-stand-min-mem", "256", "--yes")
        self.assertEqual(code, 0, stderr)
        self.assertIn(f"WARNING: {NAME}/codex is a test stand.", stdout)
        self.assertIn("256 MiB", stdout)
        self.assertEqual(self.request["min_mem_available_mib"], 256)

    def test_test_stand_refuses_invalid_floor_or_platform_before_commands(self):
        for opts in (("--test-stand-min-mem", "255"),
                     ("--test-stand-min-mem", "256", "--platform", "macos"),
                     ("--test-stand-min-mem", "256", "--agent", "antigravity")):
            with self.subTest(opts=opts):
                code, _, stderr, _ = self.invoke(*opts, "--yes")
                self.assertNotEqual(code, 0)
                self.assertIn("--test-stand-min-mem", stderr)
                self.assertFalse(self.calls)

    def test_fake_api_switch_requires_a_dedicated_linux_claude_test_stand(self):
        for opts in (("--agent", "claude"), ("--test-stand-min-mem", "256"),
                     ("--agent", "claude", "--test-stand-min-mem", "256", "--share-login", "alice")):
            with self.subTest(opts=opts):
                code, _, stderr, _ = self.invoke(*opts, "--test-stand-fake-api", "--yes")
                self.assertNotEqual(code, 0)
                self.assertIn("--test-stand-fake-api", stderr)
                self.assertFalse(self.calls)
        code, stdout, stderr, _ = self.invoke("--agent", "claude", "--test-stand-min-mem", "256",
                                              "--test-stand-fake-api", "--yes")
        self.assertEqual(code, 0, stderr)
        self.assertIn("scripted loopback server", stdout)
        self.assertIs(self.request["fake_api"], True)

    def test_node_grant_commands_send_explicit_reason_and_effect(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(node_add.main(["allow-agents", NAME, "--reason", "Review requests"],
                                           run=self.run_command, tty=False), 0)
            self.assertEqual(node_add.main(["deny-agents", NAME], run=self.run_command, tty=True,
                                           ask=lambda prompt: "End review access"), 0)
        self.assertEqual(self.agent_grants, [
            {"action": "allow-agents", "name": NAME, "write": False, "reason": "Review requests"},
            {"action": "deny-agents", "name": NAME, "reason": "End review access"},
        ])

    def test_claude_enrollment_can_allow_agents_after_publication(self):
        code, _, stderr, _ = self.invoke("--yes", "--agent", "claude", "--allow-agents-write", "--dry-run")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.agent_grants, [])
        code, _, stderr, _ = self.invoke("--yes", "--agent", "claude", "--allow-agents-write")
        self.assertEqual(code, 0, stderr)
        self.assertTrue(self.connected)
        self.assertEqual(self.agent_grants, [{
            "action": "allow-agents", "name": NAME, "write": True,
            "reason": "Explicitly approved at Claude enrollment with --allow-agents-write.",
        }])

    def test_interactive_claude_enrollment_offers_read_only_access(self):
        replies = iter(("yes", "r", "Coordinate reviews"))
        code, _, stderr, _ = self.invoke("--agent", "claude", tty=True, ask=lambda prompt: next(replies))
        self.assertEqual(code, 0, stderr)
        self.assertTrue(self.connected)
        self.assertEqual(self.agent_grants, [{
            "action": "allow-agents", "name": NAME, "write": False, "reason": "Coordinate reviews",
        }])

    def test_unsupported_agent_fails_before_settings_or_commands(self):
        for options, message in (
            (("--agent", "unknown"), "Choose codex"),
            (("--agent", "claude", "--platform", "macos"), "Choose codex"),
        ):
            with self.subTest(options=options), patch.object(node_add, "load_settings") as load:
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    code = node_add.main(["add", NAME, "--host", HOST, *options], run=self.run_command)
                self.assertEqual(code, 64)
                self.assertIn(message, stderr.getvalue())
                load.assert_not_called()
                self.assertEqual(self.calls, [])

    def test_existing_node_uses_catalog_host_port_and_pin(self):
        ssh = dict(host=HOST, port=PORT, user="ai-link-codex", identity="/etc/key", known_hosts="/etc/pin")
        stdout = io.StringIO()
        with (patch.object(node_add, "load_linux_nodes", return_value={NAME: LinuxNode(NAME, ssh)}),
              patch.object(node_add, "local_pin", side_effect=AssertionError("use the installed pin")),
              redirect_stdout(stdout)):
            code = node_add.main(["add", NAME, "--agent", "claude", "--login", "admin", "--dry-run"],
                                 settings=self.settings, home=self.home, run=self.run_command)
        self.assertEqual(code, 0)
        self.assertIn(f"admin@[{HOST}]:{PORT}", stdout.getvalue())
        self.assertIn("installed node's pinned", stdout.getvalue())
        self.assertEqual(self.calls, [])

    def test_closed_pair_dry_run_identifies_new_endpoint(self):
        for agent in ("claude", "antigravity"):
            code, plan, stderr, _ = self.invoke("--dry-run", "--agent", agent)
            self.assertEqual(code, 0, stderr)
            self.assertIn(f"{NAME}-{agent}-ssh", plan)
            self.assertIn("strict profile and API" if agent == "claude" else "Admission stays closed", plan)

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


class JoinRevokeTests(unittest.TestCase):
    def call(self, returncode, stdout):
        seen = []

        def run(command, input=None):
            seen.append(command)
            return subprocess.CompletedProcess(command, returncode, stdout, b"")

        out = io.StringIO()
        with redirect_stdout(out):
            node_add.revoke_join_access(run, "192.0.2.5", 22, "marshal-admin", None,
                                        b"192.0.2.5 ssh-ed25519 AAAA\n")
        return seen, out.getvalue()

    def test_scheduled_removal_is_reported(self):
        seen, out = self.call(0, b"scheduled\n")
        self.assertEqual(len(seen), 1)
        self.assertIn("marshal-node-join --remove", seen[0][-1])
        self.assertIn("will be removed", out)

    def test_node_without_join_script_is_silent(self):
        _, out = self.call(0, b"absent\n")
        self.assertEqual(out, "")

    def test_failure_tells_the_manual_command(self):
        _, out = self.call(255, b"")
        self.assertIn("marshal-node-join.sh --remove", out)

    def test_no_pin_means_no_ssh(self):
        seen = []
        node_add.revoke_join_access(lambda *a, **k: seen.append(a), "h", 22, "u", None, b"")
        self.assertEqual(seen, [])
