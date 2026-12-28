"""Offline tests of Fleet Marshal's installation entry point and handoffs."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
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
            (("coordinator", "--repo", REPO),
             ("install-ai-link-coordinator", "empty inventory", "marshal node add")),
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

    def test_coordinator_only_uses_no_manual_node_and_seeds_empty_inventory(self):
        profile_dir = self.root / "etc"
        release = self.root / "lib" / "marshal-release.tar"
        install = self.install
        installer = install.Installer(Mock(), self.state_dir)
        args = install.parse_args(["coordinator", "--repo", REPO])
        state = install.State(self.state_dir)
        candidate = self.root / "generation.json"
        script = Mock(side_effect=[b"", json.dumps({"staged": str(candidate)}).encode(), b""])
        activate = Mock()
        archive = b"reviewed release archive"
        put_file = install.put_file

        def prepare_release(commit, install_state):
            self.assertEqual(commit, SHA)
            self.assertIs(install_state, state)
            put_file(self.state_dir / "marshal-release.tar", archive)
            return install.digest(archive)

        with patch.multiple(install, ETC=profile_dir, NODE_ADD_RELEASE=release, COORDINATOR_MARKERS=()), \
                patch.multiple(installer, account=Mock(), release_commit=Mock(return_value=SHA),
                               keypair=Mock(), script=script, systemctl=Mock(),
                               prepare_node_add_release=prepare_release, activate_inventory=activate), \
                redirect_stdout(io.StringIO()):
            installer.coordinator(args, state)
        profile = json.loads((profile_dir / "coordinator-install.json").read_bytes())
        self.assertTrue(profile["named_linux_nodes"])
        self.assertNotIn("linux_node", profile)
        self.assertEqual(profile["runner_lanes"], [])
        registry = json.loads((profile_dir / "registry-source.json").read_bytes())
        self.assertEqual(set(registry["repositories"]["demo"]["hosts"]), {"operator-src"})
        inventory = json.loads((self.state_dir / "coordinator-inventory.json").read_bytes())
        self.assertEqual(inventory, {"schema_version": 2, "generation": 1, "nodes": {}})
        activate.assert_called_once_with(candidate, "Check the empty coordinator inventory before retrying.")
        self.assertEqual(release.read_bytes(), archive)
        self.assertEqual(json.loads((profile_dir / "node-add.json").read_bytes()), {
            "release_sha": SHA, "release_sha256": install.digest(archive), "release": str(release),
            "repo": ["demo", REMOTE, SHA],
        })
        self.assertFalse((self.state_dir / "node-enrollment.tar").exists())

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

    def test_node_host_preflight_accepts_ssh_socket_and_checks_required_packages(self):
        install = self.install
        for package_status in (b"installed", b"config-files"):
            with self.subTest(libpam_systemd=package_status):
                def run(argv, *, input):
                    if argv[0] == "dpkg-query":
                        stdout = package_status if argv[-1] == "libpam-systemd" else b"installed"
                        return subprocess.CompletedProcess(argv, 0, stdout, b"")
                    if argv[-1] == "systemd-logind" or "ssh.socket" in argv:
                        return subprocess.CompletedProcess(argv, 0, b"", b"")
                    return subprocess.CompletedProcess(argv, 3, b"", b"")

                installer = install.Installer(Mock(side_effect=run), self.state_dir)
                with patch.object(install.platform, "system", return_value="Linux"), \
                        patch.object(install.platform, "machine", return_value="x86_64"), \
                        patch.object(Path, "is_dir", return_value=True), \
                        patch.object(Path, "is_file", return_value=True), \
                        patch.object(install.os, "access", return_value=True):
                    if package_status == b"installed":
                        installer.prerequisites("node")
                    else:
                        with self.assertRaisesRegex(install.InstallError, "Install libpam-systemd"):
                            installer.prerequisites("node")
                self.assertFalse(self.state_dir.exists())

    def test_a_new_directory_gets_its_mode_under_the_enrollment_umask(self):
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        target = self.root / "etc" / "capabilities"
        self.install.protect_dir(target, 0o755)
        self.assertEqual([stat.S_IMODE(path.stat().st_mode) for path in (target.parent, target)], [0o755, 0o755])
        private = self.root / "private"
        self.install.protect_dir(private, 0o700)
        self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o700)

    def test_named_node_preflight_checks_auth_and_repo_as_executor_before_install_writes(self):
        install = self.install
        artifact = self.root / "enrollment.tar"
        signer = b"ai-link-control:edge " + KEY + b"\n"
        raw = install.enrollment_bytes(HOST, PORT, signer, KEY + b"\n", node_name="edge", release_sha=SHA)
        artifact.write_bytes(raw)
        args = ("node", "--enrollment", str(artifact), "--enrollment-sha256", install.digest(raw),
                "--repo", REPO, "--yes")
        user = "ai-link-codex"
        home = self.root / user
        profile = {"executor_user": user, "home": str(home)}
        (self.root / "linux-node-install.example.json").write_bytes(install.json_bytes(profile))

        for failure, hint, expected in (
            ("auth", "Authorize Codex", ["version", "catalog", "auth"]),
            ("repo", "Empty node checkout", ["version", "catalog", "auth"]),
        ):
            with self.subTest(failure=failure):
                checks = []

                def run(argv, *, input):
                    under_executor = ["runuser", "-u", user, "--", "env", "-C", str(home), f"HOME={home}"]
                    if argv == [*under_executor, "/usr/local/bin/codex", "--version"]:
                        check, stdout = "version", b"codex-cli 0.149.0\n"
                    elif argv == [*under_executor, "/usr/local/bin/codex", "login", "status"]:
                        check, stdout = "auth", b"Logged in\n"
                    else:
                        self.assertEqual(argv[3:5], [str(self.root / "ai-link-codex-catalog"), "verify"])
                        check, stdout = "catalog", b""
                    checks.append(check)
                    return subprocess.CompletedProcess(argv, 1 if check == failure else 0, stdout, b"")

                stderr = io.StringIO()
                with patch.multiple(install, HERE=self.root, COORDINATOR_MARKERS=()), \
                        patch.multiple(install.Installer, prerequisites=Mock(), account=Mock(),
                                       worker_source=Mock(return_value=self.root)), \
                        patch.object(install.os, "geteuid", return_value=0), \
                        patch("pwd.getpwnam", return_value=SimpleNamespace(pw_dir=str(home))), \
                        patch.object(install, "locked_state") as lock, \
                        redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                    status = install.main(list(args), run=run, state_dir=self.state_dir)
                self.assertEqual(status, 78, stderr.getvalue())
                self.assertIn(hint, stderr.getvalue())
                self.assertEqual(checks, expected)
                lock.assert_not_called()
                self.assertFalse(self.state_dir.exists())

    def test_install_cli_prepares_executor_before_auth_and_can_retry(self):
        install = self.install
        profile = {"executor_user": "ai-link-codex", "home": str(self.root / "ai-link-codex")}
        (self.root / "linux-node-install.example.json").write_bytes(install.json_bytes(profile))
        installer = install.Installer(Mock(), self.state_dir)
        enrollment = SimpleNamespace(node_name="edge", install_cli=True)
        steps = []

        def call_cli(command, remedy, **kwargs):
            steps.append(command[-1])
            if command[-2:] == ["login", "status"] and steps.count("status") == 1:
                raise install.InstallError(remedy, 78)
            return b"codex-cli 0.153.0"

        with (patch.object(install, "HERE", self.root),
              patch.object(installer, "worker_source", return_value=self.root),
              patch.object(installer, "account", side_effect=lambda *a, **kw: steps.append("account")),
              patch.object(installer, "call", side_effect=call_cli),
              patch.object(installer, "require_checkout_source"),
              patch("fleet_marshal.codex_onboarding.ensure_cli", side_effect=lambda: steps.append("install"))):
            with self.assertRaisesRegex(install.InstallError, "marshal node codex-login edge"):
                installer.named_node_prerequisites(install.parse_repo(REPO), enrollment)
            installer.named_node_prerequisites(install.parse_repo(REPO), enrollment)
        self.assertEqual(steps, ["account", "install", "--version", "gpt-5.6-sol", "status"] * 2)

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

    def test_node_installer_writes_test_stand_declaration_with_readable_mode(self):
        install = self.install
        signer = b"ai-link-control:edge " + KEY + b"\n"
        raw = install.enrollment_bytes(HOST, PORT, signer, KEY + b"\n", node_name="edge", release_sha=SHA,
                                       min_mem_available_mib=256)
        self.state_dir.mkdir(mode=0o700)
        self.state_dir.chmod(0o700)  # independent of the runner umask
        etc = self.root / "etc"
        host_key = self.root / "host.pub"
        host_key.write_bytes(KEY + b"\n")
        declaration = etc / "node-execution-capabilities/edge.codex.resources.json"
        installer = install.Installer(Mock(), self.state_dir)
        args = SimpleNamespace(repo=install.parse_repo(REPO))
        with (patch("fleet_marshal.linux_node_sweep.install_timer") as install_timer,
              patch.multiple(install, ETC=etc, HOST_KEY=host_key, node_resources_path=Mock(return_value=declaration)),
              patch.multiple(installer, release_commit=Mock(return_value=SHA),
                             worker_source=Mock(return_value=self.root), check_named_node_marker=Mock(),
                             account=Mock(), clone=Mock(), call=Mock()), redirect_stdout(io.StringIO())):
            state = install.State(self.state_dir)
            state.save(node_installed=True)
            installer.node(args, state, raw)
            installer.node(args, state, raw)
        self.assertEqual([invocation.args[0] for invocation in install_timer.call_args_list], ["codex", "codex"])
        self.assertEqual(json.loads(declaration.read_bytes()), {"min_mem_available_mib": 256})
        self.assertEqual(stat.S_IMODE(declaration.stat().st_mode), 0o644)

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
