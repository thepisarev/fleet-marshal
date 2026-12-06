import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from . import test_control_plane
from .test_manifests import VERIFY_MODULE


PACKAGE = Path(__file__).resolve().parents[1]
INSTALL = PACKAGE / "install"
GATE = PACKAGE / "bin/ai-link-linux-node-ssh"
ENDPOINT = "/usr/local/libexec/ai-link/ai-link-codex-linux-task"
TRANSPORT = "ai-link-linux-node-transport"
EXAMPLE = INSTALL / "coordinator-install.example.json"


class LinuxNodeGateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.files = Path(temporary.name).resolve()
        self.key = self.files / "identity"
        self.known_hosts = self.files / "known_hosts"
        self.route = {
            "host": "linux-node.example.net", "user": "ai-link-codex", "port": 2222,
            "identity": str(self.key), "known_hosts": str(self.known_hosts),
        }
        self.known_hosts.write_text("[linux-node.example.net]:2222 ssh-ed25519 AAAA\n")
        self.ssh_command = runpy.run_path(str(GATE))["ssh_command"]
        trusted = mock.patch.dict(
            self.ssh_command.__globals__, {"trusted_file": mock.Mock(side_effect=lambda path, **_: path)}
        )
        trusted.start()
        self.addCleanup(trusted.stop)
        self.trusted_file = self.ssh_command.__globals__["trusted_file"]

    def test_passes_only_the_fixed_target_and_validated_endpoint_operands(self):
        argv = [ENDPOINT, "status", "A" * 32, "demo"]
        command = self.ssh_command(self.route, argv)
        self.assertEqual(command[:7], ["/usr/bin/ssh", "-F", "/dev/null", "-p", "2222", "-i", str(self.key)])
        self.assertEqual(command[-6:], ["--", "ai-link-codex@linux-node.example.net", *argv])
        for option in (
            "IdentitiesOnly=yes", "IdentityAgent=none", "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null", f"UserKnownHostsFile={self.known_hosts}",
            "ClearAllForwardings=yes", "ForwardAgent=no", "RequestTTY=no", "UpdateHostKeys=no",
        ):
            self.assertIn(option, command)
        self.assertEqual(self.trusted_file.call_args_list, [
            mock.call(self.key, mode=0o600), mock.call(self.known_hosts, mode=0o600),
        ])

    def test_refuses_invalid_argv_before_opening_credentials(self):
        for argv in ([], ["other", "health"], [ENDPOINT, "arbitrary"],
                     [ENDPOINT, "health", "extra"], [ENDPOINT, "start"],
                     [ENDPOINT, "status", "A" * 32, "demo;exit"]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                self.ssh_command(self.route, argv)
        self.trusted_file.assert_not_called()

    def test_refuses_wrong_and_nonliteral_host_pins(self):
        for pin in ("linux-node.example.net ssh-ed25519 AAAA\n",
                    "[linux-node.example.net]:2222 ssh-rsa AAAA\n",
                    "* ssh-ed25519 AAAA\n",
                    "[linux-node.example.net]:2222 ssh-ed25519 AAAA\n" * 2):
            with self.subTest(pin=pin):
                self.known_hosts.write_text(pin)
                with self.assertRaisesRegex(ValueError, "host pin"):
                    self.ssh_command(self.route, [ENDPOINT, "health"])

    def test_requires_root_protected_files(self):
        self.trusted_file.side_effect = ValueError("unsafe transport file")
        with self.assertRaisesRegex(ValueError, "unsafe"):
            self.ssh_command(self.route, [ENDPOINT, "health"])


class LinuxNodeInstallProfileTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.profile = self.root / "profile.json"
        self.config = json.loads((INSTALL / "linux-node-install.example.json").read_text())
        (self.root / ".ai-link-linux-install-test-root").write_text("AI-LINK-LINUX-INSTALL-TEST-ROOT\n")

    def read_profile(self, **directories):
        home = Path(self.config["home"])
        overrides = {key: str(home / path) for key, path in directories.items()}
        self.profile.write_text(json.dumps({**self.config, **overrides}))
        return subprocess.run(
            [sys.executable, "-B", str(INSTALL / "linux_install_profile.py"),
             "--profile", str(self.profile), "--test-root", str(self.root)],
            capture_output=True, text=True, timeout=10,
        )

    def test_refuses_equal_or_nested_state_and_projects(self):
        for state, projects in (("state", "state"), ("state", "state/projects"),
                                ("projects/state", "projects")):
            with self.subTest(state=state, projects=projects):
                result = self.read_profile(state_dir=state, projects_dir=projects)
                self.assertEqual(result.returncode, 78, result.stderr)
                self.assertIn("Linux node directories must not overlap", result.stderr)

    def test_refuses_state_or_projects_at_or_below_reserved_directories(self):
        for key in ("state_dir", "projects_dir"):
            for path in (".ssh", ".ssh/data", ".codex", ".codex/data"):
                with self.subTest(key=key, path=path):
                    result = self.read_profile(**{key: path})
                    self.assertEqual(result.returncode, 78, result.stderr)
                    self.assertIn("Linux node directories must not overlap", result.stderr)

    def test_accepts_disjoint_directories_with_common_prefix(self):
        result = self.read_profile(state_dir=".codex-state", projects_dir=".codex-state-projects")
        self.assertEqual(result.returncode, 0, result.stderr)


class LinuxNodeCoordinatorInstallTests(unittest.TestCase):
    def setUp(self):
        self.harness = test_control_plane.InstallerBoundaryTransactionTests()
        self.harness.setUp()
        self.addCleanup(self.harness.doCleanups)
        environment = mock.patch.dict(os.environ, {
            "PYTHONPYCACHEPREFIX": str(self.harness.base / "pycache"),
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.root = self.harness.root
        self.config = json.loads(EXAMPLE.read_text())
        self.profile = self.harness.base / "coordinator.json"
        self.config["registry_source"] = str(PACKAGE / "registry.example.json")
        self.executor = self.config["accounts"]["executor_user"]
        (self.harness.accounts / self.executor).touch()
        (self.harness.primary / self.executor).write_text(self.executor)

    def run_installer(self, *args, fail_at=""):
        self.profile.write_text(json.dumps(self.config))
        return self.harness.run_installer(
            fail_at, executor=self.executor, extra=("--profile", str(self.profile), *args)
        )

    def test_public_install_stages_only_pinned_linux_transport(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        libexec = self.root / "usr/local/libexec/ai-link"
        for name, source, mode in (
            (TRANSPORT, PACKAGE / "bin/ai-link-node-transport", 0o755),
            (GATE.name, GATE, 0o755),
            ("node_profile.py", PACKAGE / "bin/node_profile.py", 0o644),
        ):
            deployed = libexec / name
            self.assertEqual(deployed.read_bytes(), source.read_bytes())
            self.assertEqual(deployed.stat().st_mode & 0o777, mode)
        directory = self.root / "etc/ai-link/transports"
        for name, expected in (
            (f"{GATE.name}.json", self.config["linux_node"]),
            (f"{TRANSPORT}.json", {
                "host": "linux-node", "default_endpoint": "linux-node-ssh",
                "endpoint": "ai-link-codex-linux-task", "gates": {"linux-node-ssh": GATE.name},
            }),
        ):
            path = directory / name
            self.assertEqual(json.loads(path.read_text()), expected)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        catalog = self.root / "etc/ai-link/linux-nodes.json"
        self.assertEqual(json.loads(catalog.read_text()), {
            "schema_version": 1, "nodes": {"linux-node": self.config["linux_node"]},
        })
        self.assertEqual(catalog.stat().st_mode & 0o777, 0o644)
        sudoers = (self.root / "etc/sudoers.d/ai-link-runner").read_text()
        self.assertEqual([line for line in sudoers.splitlines() if "NOPASSWD" in line],
                         [f'ai-link-runner ALL=(root) NOPASSWD: /usr/local/libexec/ai-link/{TRANSPORT} ""'])
        manifest = VERIFY_MODULE.MANIFEST
        rendered = subprocess.check_output(
            [sys.executable, str(INSTALL / "coordinator_profile.py"), "--test-mode",
             "--profile", str(self.profile), "--render-manifest", str(manifest)], text=True,
        )
        rows = VERIFY_MODULE.rows(manifest, body=rendered)
        required = {row["target"] for row in rows if row["kind"] in {"file", "dir"}}
        self.assertTrue({
            f"/usr/local/libexec/ai-link/{TRANSPORT}", f"/usr/local/libexec/ai-link/{GATE.name}",
            "/usr/local/libexec/ai-link/node_profile.py", "/etc/ai-link/transports",
            f"/etc/ai-link/transports/{TRANSPORT}.json", f"/etc/ai-link/transports/{GATE.name}.json",
        }.issubset(required))

    def test_reinstall_preserves_named_nodes(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        catalog = self.root / "etc/ai-link/linux-nodes.json"
        nodes = json.loads(catalog.read_bytes())
        nodes["nodes"]["lab-node"] = {
            **self.config["linux_node"], "host": "lab-node.example.invalid",
            "identity": "/etc/marshal/lab-identity", "known_hosts": "/etc/marshal/lab-known-hosts",
        }
        data = json.dumps(nodes).encode()
        catalog.write_bytes(data)
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(catalog.read_bytes(), data)

    def test_public_install_without_opt_in_stages_no_linux_transport(self):
        del self.config["linux_node"]
        with mock.patch.dict(os.environ, {
            "linux_node_transport_json": "{}",
            "linux_node_ssh_json": "{}",
            "linux_nodes_json": "{}",
        }):
            result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "etc/ai-link/transports").exists())
        self.assertFalse((self.root / "etc/ai-link/linux-nodes.json").exists())
        self.assertFalse((self.root / "usr/local/libexec/ai-link" / GATE.name).exists())
        self.assertNotIn("NOPASSWD", (self.root / "etc/sudoers.d/ai-link-runner").read_text())

    def test_invalid_settings_stop_before_install_mutations(self):
        self.config["linux_node"]["identity"] = "/etc/ai-link/%h"
        result = self.run_installer()
        self.assertEqual(result.returncode, 65, result.stderr)
        self.assertIn("installation paths must be absolute canonical paths", result.stderr)
        self.assertFalse(self.harness.log.exists())

    @unittest.skipUnless((INSTALL / "private/coordinator.json").is_file(), "extension fixture is absent")
    def test_private_installer_keeps_prior_sudoers_and_transport_path(self):
        result = self.harness.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "etc/ai-link/transports").exists())
        self.assertFalse((self.root / "usr/local/libexec/ai-link" / GATE.name).exists())
        sudoers = (self.root / "etc/sudoers.d/ai-link-runner").read_bytes()
        pins = json.loads((INSTALL / "private/legacy-pins.json").read_text(encoding="utf-8"))
        self.assertEqual(hashlib.sha256(sudoers).hexdigest(), pins["coordinator_sudoers_sha256"])
        private_sudoers = INSTALL / "private/coordinator.sudoers"
        for rule in private_sudoers.read_text().splitlines():
            helper = rule.split()[-2]
            self.assertEqual((self.root / helper.lstrip("/")).stat().st_mode & 0o777, 0o755)


if __name__ == "__main__":
    unittest.main()
