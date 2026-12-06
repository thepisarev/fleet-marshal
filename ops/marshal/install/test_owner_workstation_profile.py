"""The workstation profile pins the owner SSH route and its local artifacts."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from owner_workstation_profile import GATE_FIELDS, settings


HERE = Path(__file__).resolve().parent


class WorkstationProfileTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.profile = self.root / "owner-workstation.json"
        self.value = json.loads((HERE / "owner-workstation.example.json").read_text())
        self.value = {
            key: str(self.root) + value.removeprefix("/home/marshal-operator")
            if isinstance(value, str) and value.startswith("/home/marshal-operator") else value
            for key, value in self.value.items()
        }
        self.write_profile()

    def write_profile(self):
        self.profile.write_text(json.dumps(self.value), encoding="utf-8")
        self.profile.chmod(0o600)

    def test_profile_rejects_bad_mode_symlink_and_host_options(self):
        self.assertEqual(settings(self.profile, test_mode=True), self.value)
        self.profile.chmod(0o666)
        with self.assertRaises(ValueError):
            settings(self.profile, test_mode=True)
        self.profile.chmod(0o600)
        linked = self.root / "linked.json"
        linked.symlink_to(self.profile)
        with self.assertRaises(OSError):
            settings(linked, test_mode=True)
        self.value["target"] = "operator@coordinator.example -F unauthorized"
        self.write_profile()
        with self.assertRaises(ValueError):
            settings(self.profile, test_mode=True)

    def test_gate_keeps_exact_target_mux_and_signed_stream(self):
        self.value["ssh_port"] = 2222
        self.write_profile()
        value = settings(self.profile, test_mode=True)
        helper = self.root / "owner_workstation_profile.py"
        arguments = "\n".join(str(value[name]) for name in GATE_FIELDS)
        helper.write_text(f"print({arguments!r})\n")
        ssh = self.root / "ssh"
        ssh.write_text(f"#!{sys.executable}\nimport json, sys\n"
                       "print(json.dumps(sys.argv[1:]), file=sys.stderr)\n"
                       "sys.stdout.buffer.write(sys.stdin.buffer.read())\n"
                       "sys.exit(255)\n")
        ssh.chmod(0o700)
        gate = self.root / "gate"
        gate.write_text((HERE / "ai-link-owner-ssh").read_text().replace("/usr/bin/ssh", str(ssh)))
        control = Path(value["control_dir"])
        control.parent.mkdir()
        signed_frame = b"signed frame\0" * 1024
        command = ["bash", str(gate), value["target"]]
        result = subprocess.run(command, input=signed_frame, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 255, result.stderr)
        self.assertEqual(result.stdout, signed_frame)
        forwarded = json.loads(result.stderr)
        self.assertEqual(forwarded[-1], value["target"])
        self.assertEqual(forwarded[forwarded.index("-p") + 1], "2222")
        self.assertIn(f"ControlPath={control}/{value['mux_socket_name']}-%p", forwarded)
        self.assertIn(f"UserKnownHostsFile={value['known_hosts']}", forwarded)
        self.assertIn(value["identity"], forwarded)
        rejected = subprocess.run([*command[:-1], "other.example"], capture_output=True, timeout=10)
        self.assertEqual(rejected.returncode, 64)
        control.chmod(0o755)
        rejected = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(rejected.returncode, 77)

    def test_ssh_port_defaults_for_older_profiles_and_rejects_invalid_values(self):
        del self.value["ssh_port"]
        self.write_profile()
        self.assertEqual(settings(self.profile, test_mode=True)["ssh_port"], 22)
        for port in (0, 65536, True, "2222", "-F /tmp/ssh-config"):
            with self.subTest(port=port):
                self.value["ssh_port"] = port
                self.write_profile()
                with self.assertRaisesRegex(ValueError, "ssh_port"):
                    settings(self.profile, test_mode=True)

    def test_older_workstation_resolves_registry_in_current_checkout(self):
        self.value["registry_source"] = "ops/ai-link/registry.example.json"
        self.write_profile()
        with patch("owner_workstation_profile.checkout_profile", return_value={}):
            installed = settings(self.profile, test_mode=True, installing=True)
        self.assertEqual(Path(installed["registry_source"]), HERE.parent / "registry.example.json")

    def test_install_inherits_checkout_client_profile_for_an_older_workstation(self):
        source = self.root / "routing"
        source.mkdir()
        (source / "installation-marker").touch()
        (source / "client.json").write_text("{}\n")
        with patch("owner_workstation_profile.checkout_profile",
                   return_value={"client_profile_dir": str(source)}):
            installed = settings(self.profile, test_mode=True, installing=True)
        self.assertEqual(installed["client_profile_dir"], str(source))
        self.assertNotIn("client_profile_dir", settings(self.profile, test_mode=True))
        with patch("owner_workstation_profile.checkout_profile", return_value={}):
            public = settings(self.profile, test_mode=True, installing=True)
        self.assertNotIn("client_profile_dir", public)


if __name__ == "__main__":
    unittest.main()
