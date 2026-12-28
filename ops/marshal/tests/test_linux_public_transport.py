"""Public Linux routing and the existing private remote command contract."""

import contextlib
import hashlib
import io
import json
import os
import pwd
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fleet_marshal.remote_capability import mint
from fleet_marshal.util import hash_object


PACKAGE = Path(__file__).resolve().parents[1]
REMOTE = PACKAGE / "bin" / "ai-link-remote"
FIXED_TRANSPORT = PACKAGE / "bin" / "ai-link-pro-transport"
WORKER = PACKAGE.parent / "codex-worker"


def check_public_route(package):
    """Run with only the public package on the isolated interpreter's path."""
    from fleet_marshal.core_profile import PROFILE
    from fleet_marshal.errors import AiLinkError
    from fleet_marshal.inventory import parse_inventory, render
    from fleet_marshal.remote_capability import validate_mint_request
    from fleet_marshal.state import TaskState
    from fleet_marshal.topology import build_topology, legacy_projection
    from fleet_marshal.util import hash_object

    test = unittest.TestCase()
    test.assertEqual(PROFILE.name, "public")
    endpoint, host, lane = "linux-node-ssh", "linux-node", "linux-node-codex"
    node_id = "nd-" + "1" * 32
    document = json.loads(render(legacy_projection(generation=2)))
    document["nodes"][node_id] = {
        "profile": "codex-linux", "lane": lane, "host": host,
        "capacity": 1, "state": "active", "authority_epoch": 2,
        "instance_id": "in-" + "2" * 32, "exclusive_write": True,
        "routes": {"primary": {"transport": "ssh", "endpoint": endpoint, "preference": 1}},
        "default_route": "primary", "fingerprints": [], "description": "Linux test node",
    }
    inventory = parse_inventory(document, source="public transport fixture")
    topology = Mock()
    topology.live.return_value = build_topology(inventory)
    packet = {"mode": "review", "repo": "demo", "lane": lane, "base_sha": "a" * 40,
              "scope": ["src/"], "repo_identity": "github.com/example/demo"}
    state = TaskState("task-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "prepared",
                      packet, hash_object(packet), "", "")
    registry = Mock()
    registry.host.return_value = {"path": "/srv/projects/demo"}

    remote = runpy.run_path(str(package / "bin" / REMOTE.name))
    test.assertEqual(set(remote["ENDPOINT_TRANSPORTS"]), {endpoint, "mac-node-direct"})
    test.assertEqual(remote["ENDPOINT_TRANSPORTS"]["mac-node-direct"], {
        "provider": "codex", "host": "mac-node",
        "gate": ("/usr/bin/sudo", "/usr/local/libexec/ai-link/ai-link-node-transport"),
    })

    transport = runpy.run_path(str(package / "bin" / FIXED_TRANSPORT.name))
    test.assertEqual(transport["HOST"], "mac-node")
    test.assertEqual(transport["LEGACY_ENDPOINT"], "mac-node-direct")
    test.assertEqual(transport["ENDPOINT_GATES"], {
        "mac-node-direct": "/usr/local/libexec/ai-link/ai-link-node-ssh",
    })
    test.assertEqual(transport["GATE_MASTERS"], {})

    def mint(provider, host_token, route, verb, operands, payload_sha256):
        request = {"provider": provider, "host": host_token, "endpoint": route,
                   "verb": verb, "task_id": state.task_id, "attempt": 1,
                   "operands": operands, "payload_sha256": payload_sha256}
        claims = validate_mint_request(request, state, registry, topology)
        test.assertEqual((claims["host"], claims["endpoint"], claims["lane"]), (host, endpoint, lane))
        test.assertEqual((claims["profile"], claims["node_id"], claims["node_authority_epoch"]),
                         ("codex-linux", node_id, 2))
        with test.assertRaises(AiLinkError):
            validate_mint_request({**request, "endpoint": "mac-node-direct"}, state, registry, topology)
        return "mock-signed-capability"

    operands = ["demo", state.task_id, "1", state.packet_sha256, packet["base_sha"],
                packet["mode"], hash_object(packet["scope"]), packet["repo_identity"]]
    main = remote["main"]
    execute = Mock(return_value=0)
    with (patch.dict(main.__globals__, remote_capability=mint, relay_transport=execute),
          patch.object(Path, "exists", return_value=True)):
        test.assertEqual(main(["codex", endpoint, "preflight", *operands]), 0)
    registry.host.assert_called_with("demo", host)
    test.assertEqual(execute.call_args.args[0], [
        "/usr/bin/sudo", "-n", "/usr/local/libexec/ai-link/ai-link-linux-node-transport",
    ])
    frame, body = b"".join(execute.call_args.args[4]).split(b"\n", 1)
    test.assertEqual(body, b"")
    test.assertEqual(json.loads(frame), {
        "provider": "codex", "host": host, "endpoint": endpoint, "verb": "preflight",
        "capability": "mock-signed-capability", "operands": operands, "payload_bytes": 0,
        "payload_sha256": hashlib.sha256(b"").hexdigest(),
    })


def check_public_inventory(package):
    from fleet_marshal.cli import runner_live_lanes
    from fleet_marshal.core_profile import PROFILE
    from fleet_marshal.topology import current_topology

    test = unittest.TestCase()
    test.assertEqual(PROFILE.name, "public")
    install = package / "install"
    sys.path.insert(0, str(install))
    from coordinator_profile import settings

    serve_config = package / "served-lanes.json"
    values = settings(install / "coordinator-install.example.json", test_mode=True)
    document = json.loads((install / "inventory-examples" / "coordinator-linux.json").read_text())
    document["nodes"]["linux-node"]["agents"]["codex"].update(
        node_id="nd-" + "1" * 32, instance_id="in-" + "2" * 32, state="active",
    )
    source = package / "inventory-source.json"
    source.write_text(json.dumps(document))

    stage = runpy.run_path(str(install / "stage-inventory.py"))["main"]
    live = package / "inventory.json"
    floor = package / "node-identity-floor.json"
    journal = package / "inventory-activation.json"
    state = package / "state"
    arguments = [
        "--inventory-dir", str(package / "inventory.d"), "--live", str(live),
        "--identity-floor", str(floor), "--activation-journal", str(journal),
        "--state-dir", str(state),
    ]

    def invoke(command, path, expected_code):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = stage([*arguments, command, str(path)])
        test.assertEqual(code, expected_code, output.getvalue())
        return json.loads(output.getvalue())

    with (patch("fleet_marshal.host_lanes.installation_visible", return_value=True),
          patch("fleet_marshal.host_lanes.SYSTEM_SERVED_LANES_PATH", serve_config)):
        report = invoke("stage", source, 65)
        test.assertFalse(report["compatible"])
        test.assertTrue(any("mac-node-codex is served live" in item for item in report["problems"]))

        with_mac = json.loads(values["served_lanes_json"])
        with_mac["lanes"].append("mac-node-codex")
        serve_config.write_text(json.dumps(with_mac))
        test.assertEqual(invoke("stage", source, 65)["problems"], [
            "lane mac-node-codex is served live and is missing from the generation",
        ])

        serve_config.write_text(values["served_lanes_json"])
        report = invoke("stage", source, 0)
        test.assertTrue(report["compatible"])
        staged = report["staged"]
        test.assertTrue(invoke("validate", staged, 0)["compatible"])
        test.assertEqual(invoke("activate", staged, 0)["activated"], report["generation_id"])

        topology = current_topology(
            inventory_path=live, identity_floor_path=floor, activation_journal_path=journal,
            identity_expected_uid=os.geteuid(), state_dir=state,
        )
        test.assertEqual(list(topology.lanes), ["linux-node-codex"])
        test.assertEqual(runner_live_lanes(SimpleNamespace(topology=topology)), ["linux-node-codex"])


class LinuxPublicTransportTests(unittest.TestCase):
    def run_public_check(self, check):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory).resolve()
            shutil.copytree(PACKAGE / "fleet_marshal", package / "fleet_marshal",
                            ignore=shutil.ignore_patterns("private", "__pycache__"))
            # The base profile loader probes a dotted module via find_spec().
            # An empty namespace makes that probe return None without private code.
            (package / "fleet_marshal" / "private").mkdir()
            (package / "bin").mkdir()
            shutil.copyfile(REMOTE, package / "bin" / REMOTE.name)
            shutil.copyfile(FIXED_TRANSPORT, package / "bin" / FIXED_TRANSPORT.name)
            install = package / "install"
            (install / "inventory-examples").mkdir(parents=True)
            for name in ("coordinator_profile.py", "install_profile.py", "stage-inventory.py",
                         "coordinator-install.example.json", "inventory-examples/coordinator-linux.json"):
                shutil.copyfile(PACKAGE / "install" / name, install / name)
            result = subprocess.run(
                [sys.executable, "-IB", "-c",
                 "import runpy, sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                 "runpy.run_path(sys.argv[2])[sys.argv[3]](Path(sys.argv[1]))",
                 str(package), __file__, check],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_public_route_and_capability_agree_on_linux_transport(self):
        self.run_public_check("check_public_route")

    def test_linux_only_inventory_stages_and_starts_with_example_runner_lanes(self):
        self.run_public_check("check_public_inventory")

    def test_linux_node_installer_refuses_coordinator_before_mutation(self):
        install = PACKAGE / "install"
        for coordinator_path in (
            "usr/local/lib/ai-link/controld.py",
            "etc/systemd/system/ai-link-control.service",
        ):
            with self.subTest(coordinator_path=coordinator_path), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                (root / ".ai-link-linux-install-test-root").write_text("AI-LINK-LINUX-INSTALL-TEST-ROOT\n")
                (root / ".ai-link-linux-system-state.json").write_text('{"account": null}\n')
                coordinator = root / coordinator_path
                coordinator.parent.mkdir(parents=True)
                coordinator.write_bytes(b"coordinator artifact\n")
                before = {path.relative_to(root): path.read_bytes() if path.is_file() else None
                          for path in root.rglob("*")}
                missing = str(root / "missing")
                digest = "a" * 64
                refused = subprocess.run([
                    str(install / "install-ai-link-linux-node"), "--test-root", str(root),
                    "--profile", str(install / "linux-node-install.example.json"),
                    "--bundle", missing, "--bundle-sha256", digest,
                    "--allowed-signers", missing, "--allowed-signers-sha256", digest,
                    "--transport-public-key", missing, "--transport-public-key-sha256", digest,
                ], capture_output=True, text=True, env={**os.environ, "TMPDIR": str(root)})
                self.assertEqual(refused.returncode, 78, refused.stderr)
                self.assertEqual(refused.stderr.strip(),
                                 "AI-Link coordinator installation detected. "
                                 "Install the Fleet Marshal Linux node on a separate host.")
                after = {path.relative_to(root): path.read_bytes() if path.is_file() else None
                         for path in root.rglob("*")}
                self.assertEqual(after, before)

    @unittest.skipUnless((REMOTE.parent / "private" / "remote-endpoints.json").is_file(),
                         "the private endpoint profile is absent")
    def test_private_endpoints_and_gate_argv_match_base(self):
        remote = runpy.run_path(str(REMOTE))
        rows = {}
        for endpoint, row in remote["ENDPOINT_TRANSPORTS"].items():
            execute = Mock(return_value=0)
            with (patch.object(Path, "exists", return_value=True), patch("builtins.print"),
                  patch.dict(remote["main"].__globals__, relay_transport=execute)):
                self.assertEqual(remote["main"]([row["provider"], endpoint, "health"]), 0)
            rows[endpoint] = {"row": row, "argv": execute.call_args.args[0] if execute.called else None}
        digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode())
        # Pinned by the private extension, covering every endpoint row.
        pins = json.loads((REMOTE.parents[1] / "install" / "private" / "legacy-pins.json").read_text(encoding="utf-8"))
        self.assertEqual(digest.hexdigest(), pins["private_endpoint_rows_sha256"])

    @unittest.skipUnless((REMOTE.parent / "private" / "remote-endpoints.json").is_file(),
                         "the private endpoint profile is absent")
    def test_private_basename_helper_keeps_legacy_signed_dispatch(self):
        helper = runpy.run_path(str(FIXED_TRANSPORT))["main"]
        policy = helper.__globals__
        host, endpoint, worker = policy["HOST"], policy["LEGACY_ENDPOINT"], policy["ENDPOINT"]
        gate = policy["ENDPOINT_GATES"][endpoint]
        with tempfile.TemporaryDirectory() as temporary:
            key = Path(temporary) / "signer"
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            signers = Path(temporary) / "allowed_signers"
            signers.write_text(f"ai-link-control:{host} " + key.with_suffix(".pub").read_text())
            empty = hashlib.sha256(b"").hexdigest()
            operands = ["demo", "task-example", "1", empty]
            token = mint(dict(schema_version=1, provider="codex", host=host, verb="get",
                              task_id=operands[1], attempt=1, packet_sha256=empty,
                              operands_sha256=hash_object(operands), payload_sha256=empty,
                              lease_id="lease", lease_owner="runner"), key)
            # Older bindings and frames omit the endpoint; the fixed basename
            # still selects exactly its original default gate and signer.
            frame = dict(provider="codex", host=host, verb="get", capability=token,
                         operands=operands, payload_bytes=0, payload_sha256=empty)
            stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(frame).encode() + b"\n"))
            admit, launch = Mock(), Mock(return_value=0)
            with (
                patch.dict(policy, ROOT_UID=os.geteuid(), broker_admit=admit, run_control=launch,
                           open_policy=lambda _: os.open(signers, os.O_RDONLY)),
                patch.object(sys, "argv", [FIXED_TRANSPORT.name]),
                patch.object(sys, "stdin", stdin),
                patch.object(Path, "exists", side_effect=lambda path: Path.is_dir(path) or path == Path(gate),
                             autospec=True),
            ):
                self.assertEqual(helper(), 0)
            admit.assert_called_once()
            self.assertEqual(admit.call_args.args[2]["endpoint"], endpoint)
            self.assertEqual(launch.call_args.args[0], [gate, worker, "get", token, *operands])


class ExecutorProfileTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.verifier = self.root / "ai-link-verify-capability"
        # Substitute only the synthetic installation's trust anchor and owner.
        self.verifier.write_text((WORKER / self.verifier.name).read_text()
                                 .replace('TRUST_ROOT = Path("/")', f"TRUST_ROOT = Path({str(self.root)!r})")
                                 .replace("info.st_uid != 0", f"info.st_uid != {os.getuid()}")
                                 .replace('Path("/usr/local/libexec/ai-link/authority-epoch")',
                                          f"Path({str(self.root / 'authority-epoch')!r})"))
        self.verifier.chmod(0o755)
        self.verifier_profile = self.verifier.with_suffix(".json")
        self.profile = {
            "schema_version": 1, "host_id": "builder-3", "endpoint_id": "worker-route-3",
            "executor_user": pwd.getpwuid(os.getuid()).pw_name,
            "state_dir": str(self.root / "task-state"), "projects_dir": str(self.root / "checkouts"),
            "allowed_signers": str(self.root / "worker-signers"), "signer_principal": "fleet:builder-3",
        }
        self.operands = ["demo", "task-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "1", "b" * 64]
        self.empty_sha = hashlib.sha256(b"").hexdigest()

    def write_profile(self, path, **changes):
        path.write_text(json.dumps({**self.profile, **changes}))
        path.chmod(0o644)

    def signers(self):
        signers = Path(self.profile["allowed_signers"])
        right_key, wrong_key = self.root / "right-key", self.root / "wrong-key"
        lines = []
        for key, principal in ((right_key, self.profile["signer_principal"]),
                               (wrong_key, f"ai-link-control:{self.profile['host_id']}")):
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            lines.append(f"{principal} {key.with_suffix('.pub').read_text()}")
        signers.write_text("".join(lines))
        return right_key, wrong_key

    def signed_status(self, key, **changes):
        return mint({
            "schema_version": 1, "provider": "codex", "host": self.profile["host_id"],
            "endpoint": self.profile["endpoint_id"], "verb": "status", "task_id": self.operands[1],
            "attempt": 1, "packet_sha256": self.operands[3], "operands_sha256": hash_object(self.operands),
            "payload_sha256": self.empty_sha, "lease_id": None, "lease_owner": None, **changes,
        }, key)

    def test_verifier_requires_the_profile_host_endpoint_and_signer(self):
        # The profile must describe an executor even when CI itself runs as root.
        self.profile["executor_user"] = "fleet-runner"
        right_key, wrong_key = self.signers()
        token = self.signed_status(right_key)

        def verify(token, *options, host=self.profile["host_id"]):
            return subprocess.run([sys.executable, "-I", str(self.verifier), *options,
                                   "codex", host, "status", token, "sha256:" + self.empty_sha,
                                   *self.operands], capture_output=True, text=True)

        missing = verify(token, "--allowed-signers", self.profile["allowed_signers"])
        self.assertEqual(missing.returncode, 65, missing.stderr)
        self.assertIn("executor profile is required", missing.stderr)
        self.write_profile(self.verifier_profile)
        valid = verify(token)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        for refused, reason in (
            (verify(self.signed_status(wrong_key)), "invalid remote capability signature"),
            (verify(self.signed_status(right_key, endpoint="other-route")), "bind exact endpoint"),
            (verify(self.signed_status(right_key, host="other-host")), "bind exact host"),
            (verify(token, host="other-host"), "bind exact provider and host"),
            (verify(token, "--allowed-signers", self.profile["allowed_signers"]), "does not allow a signer override"),
        ):
            self.assertEqual(refused.returncode, 65, refused.stderr)
            self.assertIn(reason, refused.stderr)

    def test_one_verifier_selects_the_signer_for_each_enrolled_pair(self):
        self.profile["executor_user"] = "fleet-runner"
        key, _ = self.signers()
        self.write_profile(self.verifier_profile)
        contract = self.root / "usr/local/lib/ai-link/fleet_marshal/node_contract.py"
        contract.parent.mkdir(parents=True)
        contract.write_bytes((WORKER.parent / "marshal/fleet_marshal/node_contract.py").read_bytes())
        contract.chmod(0o644)
        agent = "claude"
        endpoint = self.root / f"ai-link-{agent}-linux-task"
        claude_key = self.root / "claude-key"
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(claude_key)],
                       check=True)
        signers = self.root / "claude-signers"
        signers.write_text("fleet:claude " + claude_key.with_suffix(".pub").read_text())
        self.write_profile(endpoint.with_suffix(".json"), provider=agent, signer_principal="fleet:claude",
                           endpoint_id="builder-3-claude-ssh", allowed_signers=str(signers))
        command = [sys.executable, "-I", str(self.verifier)]
        read = subprocess.run([*command, "--read-executor-profile", str(endpoint)], capture_output=True, text=True)
        self.assertEqual(read.returncode, 0, read.stderr)
        self.assertIn("builder-3-claude-ssh", read.stdout)
        for signer, expected in ((claude_key, 0), (key, 65)):
            token = self.signed_status(signer, provider=agent, endpoint="builder-3-claude-ssh")
            result = subprocess.run([*command, agent, self.profile["host_id"], "status", token,
                                     "sha256:" + self.empty_sha, *self.operands], capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, result.stderr)

        # A retained package generation may have a different wire contract.
        # Profile operations remain fenced through an ambiguous transition.
        contract.parent.with_name("ai_link").mkdir()
        refused = subprocess.run([*command, "--read-executor-profile", str(endpoint)],
                                 capture_output=True, text=True)
        self.assertEqual(refused.returncode, 65)
        self.assertIn("one unambiguous installed node package", refused.stderr)

    def test_endpoint_refuses_missing_or_mismatched_profile_before_state_changes(self):
        source = (WORKER / "ai-link-codex-task").read_text()
        self.assertEqual(source.splitlines().count("# Fleet Marshal executor-profile-schema: 1"), 1)
        for name in ("ai-link-codex-task", "ai-link-codex-linux-task"):
            with self.subTest(name=name):
                endpoint = self.root / name
                endpoint.write_text(source.replace("/usr/local/libexec/ai-link/ai-link-verify-capability",
                                                   str(self.verifier)))
                self.write_profile(self.verifier_profile, executor_user="fleet-runner")
                mismatch = endpoint.with_suffix(".json")
                for state in ("missing", "mismatched"):
                    if state == "mismatched":
                        self.write_profile(mismatch, executor_user="fleet-runner", endpoint_id="other-route")
                    result = subprocess.run(["/bin/bash", str(endpoint), "health"], env={**os.environ, "HOME": str(self.root)},
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 69, result.stderr)
                    self.assertIn("installation profile refused", result.stderr)
                self.assertFalse(Path(self.profile["state_dir"]).exists())
                self.assertFalse((self.root / ".local").exists())

    @unittest.skipIf(os.geteuid() == 0, "public endpoint requires a non-root executor")
    def test_linux_endpoint_uses_configured_host_projects_and_state(self):
        endpoint = self.root / "ai-link-codex-linux-task"
        endpoint.write_text((WORKER / "ai-link-codex-task").read_text()
                            .replace("/usr/local/libexec/ai-link/ai-link-verify-capability", str(self.verifier)))
        self.write_profile(endpoint.with_suffix(".json"))
        self.write_profile(self.verifier_profile)
        (Path(self.profile["projects_dir"]) / "demo" / ".git").mkdir(parents=True)
        correct, _ = self.signers()
        result = subprocess.run(["/bin/bash", str(endpoint), "status", self.signed_status(correct), *self.operands],
                                env={**os.environ, "HOME": str(self.root)}, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"state": "absent"})
        self.assertTrue((Path(self.profile["state_dir"]) / "tasks").is_dir())
        self.assertFalse((self.root / ".local").exists())


if __name__ == "__main__":
    unittest.main()
