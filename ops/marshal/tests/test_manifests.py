"""Installed-artifact closure: nothing reaches the machine unlisted.

Source-only green says the files in this repository are consistent with each
other. It says nothing about what an install actually puts on a machine, which
is what an audit has to check. So every destination the installer writes has to
appear in a manifest, and every manifest row has to be checkable.
"""

from __future__ import annotations

import re
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from .harness import PACKAGE_ROOT


INSTALL = PACKAGE_ROOT / "install"
INSTALLER = INSTALL / "install-ai-link-control"
UNINSTALLER = INSTALL / "uninstall-ai-link-control"
CONTROL_MANIFEST = INSTALL / "ai-link-control.manifest.tsv"
ENDPOINT_MANIFEST = INSTALL / "ai-link-endpoints.manifest.tsv"
PRIVATE = INSTALL / "private"
VERIFIER = INSTALL / "verify-ai-link-control.py"
VERIFY_SPEC = importlib.util.spec_from_file_location("fleet_marshal_control_verifier", VERIFIER)
assert VERIFY_SPEC and VERIFY_SPEC.loader
VERIFY_MODULE = importlib.util.module_from_spec(VERIFY_SPEC)
VERIFY_SPEC.loader.exec_module(VERIFY_MODULE)
ENDPOINT_SPEC = importlib.util.spec_from_file_location(
    "fleet_marshal_endpoint_verifier", INSTALL / "verify-endpoints.py"
)
assert ENDPOINT_SPEC and ENDPOINT_SPEC.loader
ENDPOINT_MODULE = importlib.util.module_from_spec(ENDPOINT_SPEC)
ENDPOINT_SPEC.loader.exec_module(ENDPOINT_MODULE)


def variables(body: str) -> dict[str, str]:
    """The plain `name=value` assignments at the top of the installer."""
    found: dict[str, str] = {}
    for line in body.splitlines():
        match = re.fullmatch(r"([a-z_]+)=([^\s\"'$]+)", line.strip())
        if match:
            found[match.group(1)] = match.group(2)
    return found


def expand(token: str, values: dict[str, str]) -> str:
    def replace(match: re.Match) -> str:
        return values.get(match.group(1) or match.group(2), match.group(0))

    return re.sub(r"\$\{([a-z_]+)\}|\$([a-z_]+)", replace, token)


def destinations(body: str) -> set[str]:
    """Absolute paths the installer writes with `install`."""
    values = variables(body)
    # Line continuations first: half of these commands put the destination on
    # the following line, and a per-line reader would quietly miss them.
    body = body.replace("\\\n", " ")
    found: set[str] = set()
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith(("activate_file ", "activate_path ", "activate_profile_file ")):
            tokens = [token.strip('"') for token in stripped.split()]
            # source/staged is argv[1], destination is argv[2]. Function-body
            # calls still contain unresolved locals and are intentionally
            # ignored; concrete call sites must resolve to an absolute path.
            if len(tokens) >= 3:
                candidate = expand(tokens[2], values)
                if "$" not in candidate and candidate.startswith("/"):
                    found.add(candidate)
            continue
        if stripped.startswith("#") or " install " not in f" {stripped} ":
            continue
        if "-d " in stripped:
            continue  # directories are covered by their own rows below
        tokens = [token.strip('"') for token in stripped.split()]
        if not tokens or tokens[-1].endswith(".new"):
            continue
        candidate = expand(tokens[-1], values)
        if "$" in candidate:
            # A loop variable rather than a path. The units are the only such
            # case and they have their own coverage test below, which would
            # fail if one were added without a manifest row.
            continue
        if candidate.startswith("/"):
            found.add(candidate)
    return found


def manifest_targets(path: Path, column: int) -> set[str]:
    return {
        line.split("\t")[column]
        for line in path.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    }


class ClosureTests(unittest.TestCase):
    def test_named_linux_host_uses_the_linux_manifest_role(self):
        config = json.loads((INSTALL / "linux-node-install.example.json").read_bytes())
        config.update(host_id="lab-node", endpoint_id="lab-node-ssh",
                      signer_principal="ai-link-control:lab-node",
                      allowed_signers="/etc/ai-link/lab-node.allowed_signers")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            profile = root / "profile.json"
            profile.write_text(json.dumps(config))
            real_settings = ENDPOINT_MODULE.linux_settings
            with patch.object(ENDPOINT_MODULE, "linux_settings",
                              side_effect=lambda path: real_settings(path, test_mode=True)):
                selected = ENDPOINT_MODULE.select_linux_profile(profile, "lab-node")
                with self.assertRaisesRegex(ValueError, "does not match"):
                    ENDPOINT_MODULE.select_linux_profile(profile, "other-node")
                config["signer_principal"] = "ai-link-control:other-node"
                profile.write_text(json.dumps(config))
                with self.assertRaisesRegex(ValueError, "signer"):
                    ENDPOINT_MODULE.select_linux_profile(profile, "lab-node")

            rows = ENDPOINT_MODULE.rows(role_profile=selected)
            self.assertIn(("linux-node", selected["allowed_signers"]),
                          {(row["host"], row["target"]) for row in rows})
            target = ENDPOINT_MODULE.VERIFIER_PROFILE
            verifier = root / target.lstrip("/")
            verifier.parent.mkdir(parents=True)
            verifier.write_bytes(ENDPOINT_MODULE.command_profile(selected))
            self.assertEqual(ENDPOINT_MODULE.verify_linux_binding(root, target, selected), [])
            verifier.write_bytes(verifier.read_bytes().replace(b"lab-node-ssh", b"other-node-ssh"))
            self.assertTrue(ENDPOINT_MODULE.verify_linux_binding(root, target, selected))

            signer_target = selected["allowed_signers"]
            signer = root / signer_target.lstrip("/")
            signer.parent.mkdir(parents=True)
            signer.write_bytes(b"ai-link-control:lab-node ssh-ed25519 AAAA\n")
            marker_target = selected["install_marker"]
            marker = root / marker_target.lstrip("/")
            marker.write_text(json.dumps({
                "endpoint": selected["endpoint_id"], "signer_sha256": ENDPOINT_MODULE.sha256(signer),
            }))
            self.assertEqual(ENDPOINT_MODULE.verify_linux_binding(root, marker_target, selected), [])
            signer.write_bytes(signer.read_bytes().replace(b"AAAA", b"BBBB"))
            self.assertTrue(ENDPOINT_MODULE.verify_linux_binding(root, marker_target, selected))

    def test_macos_root_relay_generation_is_manifested_exactly(self):
        relay_source = "ops/marshal/install/pro-agent-relayd.py"
        common = {
            "/usr/local/libexec/ai-link/ai-link-agent-relay": (
                "ops/marshal/bin/ai-link-agent-relay", "root", "0755"
            ),
            "/Library/LaunchDaemons/com.ai-link.agent-relay.plist": ("-", "root", "0644"),
            "/usr/local/etc/ai-link/agent-relay.json": ("-", "root", "0600"),
            "/usr/local/etc/ai-link/agent-gateway.identity": (
                "-", "root", "0600"
            ),
            "/usr/local/etc/ai-link/agent-gateway.known_hosts": (
                "-", "root", "0600"
            ),
            "/usr/local/var/db/ai-link/agent-relay.sqlite3": ("-", "root", "0600"),
        }
        public_profile = ENDPOINT_MODULE.load_profile(
            (INSTALL / "mac-node.example.json").resolve(), "mac-node", test_mode=True
        )
        self.assertEqual(
            public_profile["relay_plist_source"], "ops/marshal/install/mac-node-agent-relay.plist"
        )
        self.assertTrue((PACKAGE_ROOT.parents[1] / public_profile["relay_plist_source"]).is_file())
        variants = [(None, "agent-relayd.py")]
        if PRIVATE.is_dir():
            private_profile = ENDPOINT_MODULE.load_profile(
                (PRIVATE / "mac-node.json").resolve(), "mac-node", test_mode=True
            )
            self.assertEqual(
                private_profile["relay_plist_source"], "ops/marshal/install/com.ai-link.agent-relay.plist"
            )
            self.assertTrue((PACKAGE_ROOT.parents[1] / private_profile["relay_plist_source"]).is_file())
            variants.append((private_profile, Path(relay_source).name))
        for profile, daemon in variants:
            expected = common | {
                f"/usr/local/libexec/ai-link/{daemon}": (
                    relay_source, "root", "0755"
                ),
            }
            rows = [row for row in ENDPOINT_MODULE.rows(role_profile=profile) if row["host"] == "mac-node"]
            for target, contract in expected.items():
                with self.subTest(daemon=daemon, target=target):
                    self.assertEqual(
                        [(row["source"], row["owner"], row["mode"]) for row in rows if row["target"] == target],
                        [contract],
                    )

    def test_every_installed_file_appears_in_a_manifest(self):
        public = INSTALLER.read_text(encoding="utf-8")
        # The static scan sees both guarded and unconditional destinations.
        public_manifest = subprocess.check_output(
            [sys.executable, str(INSTALL / "coordinator_profile.py"), "--test-mode",
             "--profile", str(INSTALL / "coordinator-install.example.json"),
             "--render-manifest", str(CONTROL_MANIFEST)], text=True,
        )
        linux_targets = {
            row["target"] for row in VERIFY_MODULE.rows(CONTROL_MANIFEST, body=public_manifest)
        } - manifest_targets(CONTROL_MANIFEST, 1)
        variants = [(public, None)]
        if PRIVATE.is_dir():
            extension = (PRIVATE / "coordinator-extension.sh").read_text(encoding="utf-8")
            variants.append((public + "\n" + extension, PRIVATE / "coordinator.json"))
        for source, profile in variants:
            with self.subTest(profile=profile):
                values = VERIFY_MODULE.settings(profile, test_mode=True)
                listed = {
                    row["target"] for row in VERIFY_MODULE.deployment_rows(
                        CONTROL_MANIFEST, values, test_mode=True
                    )
                } | {
                    row["target"] for row in ENDPOINT_MODULE.rows(values=values, test_mode=True)
                    if row["host"] == "coordinator"
                } | {
                    VERIFY_MODULE.project_path(path, values) for path in linux_targets
                }
                actual = {VERIFY_MODULE.project_path(path, values) for path in destinations(source)}
                self.assertEqual(sorted(actual - listed), [], "installed but not listed in any manifest")

    def test_the_installer_writes_something_worth_checking(self):
        """A closure test that finds nothing to close proves nothing."""
        self.assertGreaterEqual(len(destinations(INSTALLER.read_text(encoding="utf-8"))), 5)

    def test_every_unit_in_the_repository_is_installed_and_listed(self):
        units = {path.name for path in INSTALL.glob("*.service")} | {
            path.name for path in INSTALL.glob("*.timer")
        } | {
            path.name for path in INSTALL.glob("*.socket")
        }
        body = INSTALLER.read_text(encoding="utf-8")
        private_units = self.private_units()
        self.assertIn('managed_units+=("${private_units[@]}")', body)
        self.assertIn('${private_units[@]+"${private_units[@]}"}; do', body)
        listed = manifest_targets(CONTROL_MANIFEST, 1)
        private_listed = (
            manifest_targets(PRIVATE / "coordinator-extension.manifest.tsv", 1)
            if PRIVATE.is_dir() else set()
        )
        for unit in sorted(units):
            with self.subTest(unit=unit):
                target = f"/etc/systemd/system/{unit}"
                if unit in private_units:
                    self.assertIn(target, private_listed)
                    self.assertNotIn(target, listed)
                else:
                    self.assertIn(unit, body, f"{unit} is never installed")
                    self.assertIn(target, listed)

    def test_the_uninstaller_removes_every_unit_the_installer_adds(self):
        body = UNINSTALLER.read_text(encoding="utf-8")
        private_units = self.private_units()
        self.assertIn('${private_units[@]+"${private_units[@]}"}', body)
        self.assertIn('remove_path "/etc/systemd/system/$unit"', body)
        for unit in sorted(
            {path.name for path in INSTALL.glob("*.service")}
            | {path.name for path in INSTALL.glob("*.timer")}
            | {path.name for path in INSTALL.glob("*.socket")}
        ):
            self.assertTrue(unit in private_units or unit in body, f"{unit} would survive an uninstall")

    def private_units(self):
        if not PRIVATE.is_dir():
            return set()
        extension = (PRIVATE / "coordinator-extension.sh").read_text(encoding="utf-8")
        match = re.search(r"^private_units=\(([^)]*)\)", extension, re.MULTILINE)
        self.assertIsNotNone(match)
        return set(match[1].split())

    def test_the_manifest_the_header_promises_actually_exists(self):
        header = CONTROL_MANIFEST.read_text(encoding="utf-8")
        self.assertIn("verify-ai-link-control.py", header)
        self.assertTrue(VERIFIER.is_file(), "the manifest names a verifier that is absent")

    def test_entrypoint_refreshes_only_the_group_for_its_protocol(self):
        entrypoint = PACKAGE_ROOT / "ai-link"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ai-link").write_bytes(entrypoint.read_bytes())
            package = root / "fleet_marshal"
            package.mkdir()
            (package / "__init__.py").write_text("", encoding="ascii")
            (package / "group_refresh.py").write_text(
                "def refresh_assigned_group(name, script):\n    print(name)\n",
                encoding="ascii",
            )
            (package / "cli.py").write_text(
                "def run_cli():\n    return 0\n", encoding="ascii"
            )
            for command, expected in (
                ("agent-status", "ai-link-agent"),
                ("status", "ai-link-control-client"),
            ):
                result = subprocess.run(
                    [sys.executable, str(root / "ai-link"), command],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)


class VerifierTests(unittest.TestCase):
    def run_verifier(self, *args: str):
        return subprocess.run(
            [sys.executable, str(VERIFIER), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_the_manifest_validates_against_itself(self):
        result = self.run_verifier("--source-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("well formed", result.stdout)

    def test_coordinator_profile_distinguishes_omitted_and_empty_runner_lanes(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory).resolve() / "coordinator.json"
            config = {"schema_version": 1, "role": "coordinator",
                      "registry_source": "/etc/marshal/registry-source.json"}
            for lanes in (None, [], ["builder-codex", "hub-claude"]):
                with self.subTest(lanes=lanes):
                    document = config if lanes is None else dict(config, runner_lanes=lanes)
                    profile.write_text(json.dumps(document))
                    values = VERIFY_MODULE.settings(profile, test_mode=True)
                    rows = VERIFY_MODULE.deployment_rows(CONTROL_MANIFEST, values, test_mode=True)
                    row = next(row for row in rows if row["target"] == "/etc/ai-link/served-lanes.json")
                    if lanes is None:
                        self.assertEqual(values["served_lanes_json"], "")
                        self.assertEqual(row["kind"], "optional-file")
                    else:
                        self.assertEqual(json.loads(values["served_lanes_json"]),
                                         {"schema_version": 1, "lanes": lanes})
                        self.assertEqual(row["kind"], "file")
            for invalid in (["codex"], ["hub-claude"] * 2, ["builder-codex"] * 65):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "runner_lanes"):
                    profile.write_text(json.dumps(dict(config, runner_lanes=invalid)))
                    VERIFY_MODULE.settings(profile, test_mode=True)

    def test_a_malformed_manifest_is_refused(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "broken.tsv"
            broken.write_text("file\t/etc/thing\troot\troot\t0644\n", encoding="utf-8")
            result = self.run_verifier("--source-only", "--manifest", str(broken))
            self.assertEqual(result.returncode, 64)

    def test_a_row_without_a_reason_is_refused(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "broken.tsv"
            broken.write_text("file\t/etc/thing\troot\troot\t0644\t \n", encoding="utf-8")
            result = self.run_verifier("--source-only", "--manifest", str(broken))
            self.assertEqual(result.returncode, 64)
            self.assertIn("why it is what it is", result.stderr)

    def test_an_unapplied_install_fails_rather_than_passing_quietly(self):
        """Nothing is installed in this workspace, so every row must fail."""
        result = self.run_verifier()
        self.assertEqual(result.returncode, 1)
        self.assertIn("do not match this machine", result.stderr)

    def test_the_installer_runs_both_verifiers(self):
        body = INSTALLER.read_text(encoding="utf-8")
        self.assertIn("verify-endpoints.py", body)
        self.assertIn("verify-ai-link-control.py", body)

    def test_gateway_is_not_a_key_generation_surface(self):
        gateway = (PACKAGE_ROOT / "bin" / "ai-link-owner-gateway").read_text(
            encoding="utf-8"
        )
        installer = INSTALLER.read_text(encoding="utf-8")
        self.assertNotIn("--generate-key", gateway)
        self.assertIn("ai-link-owner-keygen", installer)
        self.assertNotIn("ai-link-owner-gateway --generate-key", installer)

    def test_file_check_refuses_symlink_hardlink_and_unreadable_sources(self):
        row = {
            "kind": "file", "target": "/state/nodes.jsonl", "owner": "-",
            "group": "-", "mode": "0640", "notes": "test",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "state/nodes.jsonl"
            target.parent.mkdir()
            target.write_text("", encoding="ascii")
            target.chmod(0o640)
            outside = root / "outside"
            os.link(target, outside)
            self.assertIn("hard links", VERIFY_MODULE.check(row, root=root))
            outside.unlink()
            target.unlink()
            target.symlink_to(root / "missing")
            self.assertIn("symlink", VERIFY_MODULE.check(row, root=root))
            target.unlink()
            target.write_text("secret", encoding="ascii")
            target.chmod(0o000)
            if os.geteuid() != 0:
                self.assertIn("cannot be read safely", VERIFY_MODULE.check(row, root=root))

    def test_live_contract_requires_exact_shared_configs_and_verifiable_log(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for logical in (
                "/etc/ai-link", "/etc/systemd/system", "/var/lib/ai-link",
                "/usr/local/lib/ai-link",
            ):
                root.joinpath(*Path(logical).parts[1:]).mkdir(parents=True, exist_ok=True)
            base = {
                "schema_version": 1,
                "node_state_dir": "/var/lib/ai-link",
                "control": {"backend": "broker", "socket": "/run/ai-link/control.sock"},
                "trust_environment": False,
            }
            control = {
                **base,
                "state_dir": "/home/agent/.local/share/ai-link-agent",
                "client_role": "claude",
                "control": {"backend": "agent-only"},
                "agent": {
                    "transport": "unix",
                    "socket": "/run/ai-link/agent.sock",
                    "server_bound": True,
                },
            }
            runner = {**base, "state_dir": "/var/lib/ai-link-runner/state", "client_role": "runner"}
            values = VERIFY_MODULE.settings()
            deployment = root / "etc/ai-link/deployment.json"
            deployment.write_text(json.dumps(VERIFY_MODULE.runtime(values)))
            (root / "etc/ai-link/config.json").write_text(json.dumps(control))
            (root / "etc/ai-link/runner.json").write_text(json.dumps(runner))
            (root / "etc/systemd/system/ai-link-control.service").write_text(
                "Group=ai-link-control\n"
                "ExecStart=controld --socket-group ai-link-control-client "
                "--node-state-dir /var/lib/ai-link\n"
            )
            (root / "etc/systemd/system/ai-link-owner.service").write_text(
                "ReadWritePaths=/var/lib/ai-link-owner\n"
            )
            (root / "etc/systemd/system/ai-link-runner.service").write_text(
                "ExecStart=/usr/local/bin/ai-link runner serve --executor live\n"
            )
            (root / "var/lib/ai-link/nodes.jsonl").write_text("", encoding="ascii")
            # Independent of the caller's umask (Debian user sessions use 002).
            (root / "var/lib/ai-link/nodes.jsonl").chmod(0o644)
            self.assertEqual(VERIFY_MODULE.shared_node_contract(root=root, values=values), [])
            deployment.write_text(json.dumps(VERIFY_MODULE.runtime(values) | {"mac_host": "other-node"}))
            self.assertIn(
                "deployed authority IDs or accounts differ from the installation profile",
                VERIFY_MODULE.shared_node_contract(root=root, values=values),
            )
            deployment.write_text(json.dumps(VERIFY_MODULE.runtime(values)))
            (root / "var/lib/ai-link/nodes.jsonl").write_text("{corrupt}\n")
            problems = VERIFY_MODULE.shared_node_contract(root=root)
            self.assertTrue(any("not JSON" in item for item in problems), problems)
            (root / "var/lib/ai-link/nodes.jsonl").write_text("", encoding="ascii")
            runner["node_state_dir"] = "/var/lib/ai-link-runner/state"
            (root / "etc/ai-link/runner.json").write_text(json.dumps(runner))
            problems = VERIFY_MODULE.shared_node_contract(root=root)
            self.assertTrue(any("runner config node_state_dir" in item for item in problems))
