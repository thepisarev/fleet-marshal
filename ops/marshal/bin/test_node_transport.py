import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

BIN = Path(__file__).resolve().parent
sys.path.insert(0, str(BIN))
import node_profile as cfg


def command(name):
    loader = importlib.machinery.SourceFileLoader(name, str(BIN / name))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


ssh = command("ai-link-node-ssh")
transport = command("ai-link-node-transport")
ENDPOINT = str(cfg.LIBEXEC / "ai-link-codex-task")


class PinnedRouteTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.pins = Path(temp.name) / "known_hosts"
        self.pins.write_text("[mac-node]:2222 ssh-ed25519 AAAA\n")
        self.row = dict(host="mac-node", user="service", port=2222, identity="/keys/id",
                        known_hosts=str(self.pins), endpoint="ai-link-codex-task")
        self.policy = dict(host="mac-node", default_endpoint="primary", gates={"primary": "ai-link-node-ssh"},
                           endpoint="ai-link-codex-task")

    def test_before_network_only_fixed_verb_and_safe_operands(self):
        for args in ([], ["/bin/sh", "health"], [ENDPOINT, "shell"], [ENDPOINT, "health", "."],
                     [ENDPOINT, "get"], [ENDPOINT, "start", "A" * 31], [ENDPOINT, "get", "!" * 64],
                     [ENDPOINT, "start", "A" * 8193], [ENDPOINT, "get", "A" * 32, "a;b"]):
            with self.subTest(argv=args[:2]), self.assertRaises(ValueError):
                ssh.remote_arguments(args, ENDPOINT)
        ssh.remote_arguments([ENDPOINT, "get", "X" * 32 + "._-", "a/b"], ENDPOINT)

    def test_exact_host_key_and_direct_options(self):
        with mock.patch.object(ssh, "trusted_file", side_effect=lambda p, **kw: p) as check:
            args = ssh.ssh_command(self.row, [ENDPOINT, "health"])
        self.assertEqual(check.call_args_list, [mock.call(Path("/keys/id"), mode=0o600),
                                               mock.call(self.pins, mode=0o600)])
        self.assertEqual(args[:7], ["/usr/bin/ssh", "-F", "/dev/null", "-p", "2222", "-i", "/keys/id"])
        self.assertEqual(args[-4:], ["--", "service@mac-node", ENDPOINT, "health"])
        for option in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null",
                       f"UserKnownHostsFile={self.pins}", "PermitLocalCommand=no",
                       "RequestTTY=no", "ForwardAgent=no", "ForwardX11=no", "UpdateHostKeys=no",
                       "ClearAllForwardings=yes", "BatchMode=yes", "IdentitiesOnly=yes",
                       "IdentityAgent=none", "PreferredAuthentications=publickey"):
            self.assertIn(option, args)
        self.assertFalse(any("Proxy" in arg for arg in args))

    def test_pin_rejects_wildcards_extra_entries_wrong_host_type_port_and_blob(self):
        for content in ("", "* ssh-ed25519 AAAA", "mac-node ssh-ed25519 AAAA",
                        "[mac-node]:2222 ssh-rsa AAAA", "[mac-node]:2222 ssh-ed25519 $",
                        "[mac-node]:2222 ssh-ed25519 AAAA extra", self.pins.read_text() * 2,
                        "#" * 16385):
            self.pins.write_text(content)
            with self.subTest(pin=content[:20]), mock.patch.object(
                ssh, "trusted_file", side_effect=lambda p, **kw: p
            ), self.assertRaises(ValueError):
                ssh.ssh_command(self.row, [ENDPOINT, "health"])

    def test_no_caller_or_config_shell_expansions(self):
        for overrides in (dict(port=0), dict(port=True), dict(port=65536), dict(user="root@node"),
                          dict(host="-F"), dict(identity="/keys/%h"), dict(known_hosts="/pins/%h"),
                          dict(endpoint="arbitrary")):
            with self.subTest(overrides=overrides), mock.patch.object(
                ssh, "trusted_file", side_effect=lambda p, **kw: p
            ), self.assertRaises(ValueError):
                ssh.ssh_command({**self.row, **overrides}, [ENDPOINT, "health"])

    def test_profile_must_be_bounded_complete_and_trusted(self):
        with mock.patch.object(cfg, "trusted_file", return_value=self.pins) as check:
            self.pins.write_text('{"host":"linux-node"}')
            self.assertEqual(cfg.profile("route-a", ["host"]), {"host": "linux-node"})
            check.assert_called_once_with(Path("/etc/ai-link/transports/route-a.json"))
            for value in ("[]", '{"host":1,"extra":2}', " " * 16385):
                self.pins.write_text(value)
                with self.assertRaises(ValueError):
                    cfg.profile("route-a", ["host"])
            with self.assertRaises(ValueError):
                cfg.profile("../route-b", [])

    def test_installed_identifiers_are_exact_and_gates_are_fixed(self):
        host, default, cmd, policy, gates = transport.transport_policy(self.policy)
        self.assertEqual((host, default, cmd, str(policy), gates), (
            "mac-node", "primary", ENDPOINT, "/etc/ai-link/remote-authority-public/mac-node.allowed_signers",
            {"primary": str(cfg.LIBEXEC / "ai-link-node-ssh")}))
        for overrides in (dict(host="../host"), dict(default_endpoint="PRIMARY"),
                          dict(gates={"primary": "/bin/sh"}), dict(gates={"primary": "ai-link-session"}),
                          dict(endpoint="shell")):
            with self.subTest(change=overrides), self.assertRaises(ValueError):
                transport.transport_policy({**self.policy, **overrides})

    def test_signed_operation_is_admitted_only_on_exact_configured_route(self):
        from fleet_marshal.remote_capability import mint
        from fleet_marshal.util import hash_object, sha256

        key = self.pins.parent / "authority"
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        self.pins.write_text("ai-link-control:mac-node " + key.with_suffix(".pub").read_text())
        digest = sha256(b"")
        operands = ["demo", "task-example", "1", digest]
        claims = dict(schema_version=1, provider="codex", host="mac-node", verb="get", endpoint="primary",
                      task_id=operands[1], attempt=1, packet_sha256=digest, payload_sha256=digest,
                      operands_sha256=hash_object(operands), lease_id="lease", lease_owner="runner")
        token = mint(claims, key)
        self.policy["gates"]["secondary"] = "ai-link-other-ssh"
        for route in ("primary", "secondary"):
            frame = dict(provider="codex", host="mac-node", verb="get", endpoint=route, capability=token,
                         operands=operands, payload_bytes=0, payload_sha256=digest)
            stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(frame).encode() + b"\n"))
            with (mock.patch.object(transport, "ROOT_UID", os.geteuid()),
                  mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "argv", ["gate"]),
                  mock.patch.object(transport, "profile", return_value=self.policy),
                  mock.patch.object(transport, "trusted_file"),
                  mock.patch.object(transport, "open_policy", return_value=os.open(self.pins, os.O_RDONLY)),
                  mock.patch.object(transport, "broker_admit") as admit,
                  mock.patch.object(transport, "run_control", return_value=0) as launch,
                  mock.patch.object(sys, "stderr", io.StringIO())):
                if route == "primary":
                    self.assertEqual(transport.main(), 0)
                    self.assertEqual(launch.call_args.args[0], [str(cfg.LIBEXEC / "ai-link-node-ssh"),
                                                               ENDPOINT, "get", token, *operands])
                    admit.assert_called_once()
                else:
                    with self.assertRaises(SystemExit) as rejection:
                        transport.main()
                    self.assertEqual(rejection.exception.code, 65)
                    admit.assert_not_called()
                    launch.assert_not_called()

    def test_missing_or_unsafe_gate_refuses_before_launch(self):
        with mock.patch.object(transport.os, "geteuid", return_value=0), mock.patch.object(
            sys, "argv", ["gate"]
        ), mock.patch.object(transport, "profile", return_value=self.policy), mock.patch.object(
            transport, "read_frame", return_value=({"verb": "health", "endpoint": "primary",
                                                   "capability": None, "operands": []}, b"")
        ), mock.patch.object(transport, "trusted_file", side_effect=FileNotFoundError), mock.patch.object(
            transport, "run_control"
        ) as run, mock.patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit) as refusal:
            transport.main()
        self.assertEqual(refusal.exception.code, 69)
        run.assert_not_called()

    def test_trust_requires_private_ancestry_and_single_regular_owned_file(self):
        path = Path("/etc/keys/identity")
        def info(mode, uid=0, links=1):
            return SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links)
        directory = info(stat.S_IFDIR | 0o755)
        file = info(stat.S_IFREG | 0o600)
        for bad in (info(stat.S_IFDIR | 0o775), info(stat.S_IFLNK | 0o755),
                    info(stat.S_IFDIR | 0o755, uid=1)):
            with mock.patch.object(Path, "lstat", side_effect=[directory, bad]), self.assertRaises(ValueError):
                cfg.trusted_file(path)
        for bad in (info(stat.S_IFLNK | 0o600), info(stat.S_IFREG | 0o600, uid=1),
                    info(stat.S_IFREG | 0o600, links=2), info(stat.S_IFREG | 0o620),
                    info(stat.S_IFREG | 0o644)):
            with mock.patch.object(Path, "lstat", side_effect=[directory] * 3 + [bad]), self.assertRaises(ValueError):
                cfg.trusted_file(path, mode=0o600)
        with mock.patch.object(Path, "lstat", side_effect=[directory] * 3 + [file]):
            self.assertEqual(cfg.trusted_file(path, mode=0o600), path)
        for invalid in (Path("../identity"), Path("/etc/../identity")):
            with self.assertRaises(ValueError):
                cfg.trusted_file(invalid)


if __name__ == "__main__":
    unittest.main()
