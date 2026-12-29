"""The remote endpoints and the single transport that reaches them.

System marker: classes with ``requires_system_processes = True`` exercise real
process identity. Outside the sandbox, on macOS, run one file at a time:
PRO_WORKER_HOST_TESTS=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=ops/marshal python3 -m unittest tests.test_endpoints


`ai-link-remote` is executed for real here (it is pure argument validation until
it decides to spawn the SSH gate, and the gate is absent in this environment), so
the refusals are the actual refusals, not a re-implementation of them.
"""

from __future__ import annotations

import ast
import base64
import fcntl
import io
import os
import hashlib
import json
import signal
import datetime as dt
import concurrent.futures
import importlib.machinery
import importlib.util
import re
import resource
import runpy
import pwd
import select
import subprocess
import sys
import shutil
import shlex
import socket
import stat
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from dataclasses import replace
from types import SimpleNamespace
from unittest import mock

from fleet_marshal.adapters import CommandOutcome, LiveExecutor
from fleet_marshal.adapters.codex_pro import CodexProAdapter
from fleet_marshal.agent_capability import mint as mint_agent_capability
from fleet_marshal.adapters.base import Command, FileInput
from fleet_marshal.core_profile import (
    CODEX_LINUX, CODEX_MAC, COORDINATOR, GATE_MASTERS, MAC_TRANSPORT_HELPER, PROFILE,
)
from fleet_marshal.delegation import root_grant
from fleet_marshal.dot import DOT_SEND_RPC_SECONDS, DOT_SEND_SSH_SECONDS
from fleet_marshal.dot_worker import DOT_SEND_SECONDS, HTTP_SECONDS
from fleet_marshal.errors import AiLinkError
from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS
from fleet_marshal.lanes import lane_for
from fleet_marshal.handoff import Bundle, bundle_bytes
from fleet_marshal.base_import import (
    BASE_SPOOL_ROOT,
    MAX_IMPORT_BYTES,
    BasePackReceipt,
    validate_import_receipt,
)
from fleet_marshal.util import sha256
from fleet_marshal.remote_capability import (
    execution_payload, expected_remote_request, mint, token_claims,
    validate_mint_request, verify,
)
from fleet_marshal.result_transfer import TERMINAL_TRANSFER_BUSY_EXIT
from fleet_marshal.util import hash_object

from .harness import configure_owner_checkout, PACKAGE_ROOT, TempCase


REMOTE = PACKAGE_ROOT / "bin" / "ai-link-remote"
WORKER_DIR = PACKAGE_ROOT.parent / "codex-worker"
CODEX_ENDPOINT = WORKER_DIR / "ai-link-codex-task"
GROK_ENDPOINT = WORKER_DIR / "ai-link-grok-task"
# The Grok endpoint belongs to an installation extension; a tree without it
# checks the Codex endpoint alone.
SHIPPED_ENDPOINTS = tuple(path for path in (CODEX_ENDPOINT, GROK_ENDPOINT)
                          if path == CODEX_ENDPOINT or path.is_file())
VERIFIER = PACKAGE_ROOT / "install" / "verify-endpoints.py"
SESSION_HELPER = PACKAGE_ROOT / "bin" / "marshal-local-session"
RESTORE = WORKER_DIR / "ai-link-restore-bundle"
CAPABILITY_VERIFIER = WORKER_DIR / "ai-link-verify-capability"
PRO_TRANSPORT = PACKAGE_ROOT / "bin" / "ai-link-pro-transport"
PRO_AGENT_RELAY_CLIENT = PACKAGE_ROOT / "bin" / "ai-link-agent-relay"
AGENT_GATEWAY = PACKAGE_ROOT / "bin" / "ai-link-agent-gateway"
# The wire carries the exact endpoint pinned by the authority.
MAC_ENDPOINT = LEGACY_ENDPOINTS[lane_for("codex", CODEX_MAC)]
MAC_MOBILITY_TRANSPORTS = tuple(
    row for row in PROFILE.transports
    if row["agent"] == "codex" and row["host"] == CODEX_MAC
    and row["transport"] == "ssh" and row["endpoint"] != MAC_ENDPOINT
)
MAC_GATE = ("/usr/bin/sudo", f"/usr/local/libexec/ai-link/{MAC_TRANSPORT_HELPER}")


def mac_ssh_files(source: str):
    """Create stand-ins for the root-owned files required by the shell wrapper."""
    for field, mode in (("key", 0o600), ("known_hosts", 0o644), ("proxy_known_hosts", 0o600)):
        path = re.search(rf"^{field}=(/root/\.ssh/[^\s]+)$", source, re.MULTILINE)
        yield Path(path.group(1)).name, mode
    hop = re.search(r"^secure_root_file (/root/\.ssh/[^\s]+) 600$", source, re.MULTILINE)
    yield Path(hop.group(1)).name, 0o600


GROK_SSH_ENDPOINTS = tuple(
    row["endpoint"] for row in PROFILE.transports
    if row["agent"] == "grok" and row["transport"] == "ssh"
)
GROK_MAC_ENDPOINT = LEGACY_ENDPOINTS.get(lane_for("grok", CODEX_MAC))
GROK_LINUX_ENDPOINT = LEGACY_ENDPOINTS.get(lane_for("grok", CODEX_LINUX))
MISSING_MAC_ENDPOINT = "mac-node-backup-ssh"
TASK_ID = "task-00000000-0000-4000-8000-000000000000"
ATTEMPT = "1"
ROOT_RELAY_REASON = (
    "ROOT_RELAY: Darwin kernel process identity requires root; run outside sandbox: "
    "sudo env PRO_WORKER_HOST_TESTS=1 PYTHONDONTWRITEBYTECODE=1 "
    "PYTHONPATH=ops/marshal /usr/local/bin/python3 -m unittest tests.test_endpoints -v"
)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
PAYLOAD_SHA = "a" * 64


def load_pro_agent_relayd():
    path = PACKAGE_ROOT / "install" / "pro-agent-relayd.py"
    loader = importlib.machinery.SourceFileLoader("endpoint_pro_agent_relayd", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    spec.loader.exec_module(module)
    return module


def load_agent_gateway():
    loader = importlib.machinery.SourceFileLoader(
        "endpoint_agent_gateway", str(AGENT_GATEWAY)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
EMPTY_SHA = sha256(b"")
MINT_REQUEST_FIELDS = (
    "provider", "host", "endpoint", "verb", "task_id", "attempt", "operands",
    "payload_sha256",
)


def mint_request(expected):
    return {field: expected[field] for field in MINT_REQUEST_FIELDS}


def endpoint_token(key: Path, provider: str, host: str, verb: str, operands, payload: bytes, *,
                   packet_sha="f" * 64):
    task_index = 1 if provider == "codex" else 0
    return mint(
        {
            "schema_version": 1, "provider": provider, "host": host, "verb": verb,
            "task_id": operands[task_index], "attempt": int(operands[task_index + 1]),
            "packet_sha256": packet_sha, "operands_sha256": hash_object(list(operands)),
            "payload_sha256": sha256(payload), "lease_id": "lease", "lease_owner": "runner",
        },
        key,
    )


def signing_material(root: Path, host: str) -> tuple[Path, Path]:
    private = root / f"{host}.ed25519"
    private.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private)],
        check=True,
    )
    allowed = root / f"{host}.allowed_signers"
    allowed.write_text(
        f"ai-link-control:{host} {private.with_suffix('.ed25519.pub').read_text().strip()}\n",
        encoding="ascii",
    )
    allowed.chmod(0o644)
    return private, allowed


def install_endpoint_verifier(home: Path, allowed_signers: Path) -> None:
    binary = home / ".local/bin/ai-link-verify-capability"
    binary.parent.mkdir(parents=True, exist_ok=True)
    body = CAPABILITY_VERIFIER.read_text(encoding="utf-8")
    body = body.replace(
        'Path("/usr/local/libexec/ai-link/remote-authority.allowed_signers")',
        f"Path({str(allowed_signers)!r})",
    ).replace(
        'Path("/usr/local/libexec/ai-link/authority-epoch")',
        f"Path({str(allowed_signers.parent / 'authority-epoch')!r})",
    ).replace("info.st_uid != 0", "info.st_uid != os.geteuid()").replace(
        "LEGACY_CODEX_RUNTIME = False", "LEGACY_CODEX_RUNTIME = True",
    )
    binary.write_text(body, encoding="utf-8")
    binary.chmod(0o755)


# The shipped example stands in for an installation profile the tree lacks.
PROFILE_EXAMPLES = {
    "coordinator.json": "coordinator-install.example.json",
    "mac-node.json": "mac-node.example.json",
    "linux-node-legacy.json": "linux-node-install.example.json",
}


def installation_profile(name: str) -> Path:
    private = VERIFIER.parent / "private" / name
    return private if private.is_file() else VERIFIER.parent / PROFILE_EXAMPLES[name]


def private_endpoint_fixture(body: str, endpoint: Path, **settings) -> str:
    """Keep the real private bootstrap, with fixture-owned paths and settings."""
    profile = endpoint.with_suffix(".json")
    profile.write_text(json.dumps({key: str(value) for key, value in settings.items()}))
    profile.chmod(0o644)
    reader = endpoint.with_name("worker-profile.py")
    reader.write_text("import json\n\ndef settings_for(data, role, entry):\n    return json.loads(data), {}\n")
    reader.chmod(0o644)
    return (body.replace("private_endpoint_profile=false", "private_endpoint_profile=true")
            .replace('anchor = Path("/")', f"anchor = Path({str(endpoint.parent)!r})")
            .replace("info.st_uid != 0", "info.st_uid != os.geteuid()", 2))


def install_test_codex_endpoint(
    root: Path, verifier: Path, projects: Path | None = None,
    endpoint_root: Path | None = None, restore: Path | None = None,
) -> Path:
    """Test copy only; production never accepts an environment-selected verifier."""
    endpoint = root / "ai-link-codex-task"
    body = CODEX_ENDPOINT.read_text(encoding="utf-8").replace(
            "capability_verifier=/usr/local/libexec/ai-link/ai-link-verify-capability",
            f"capability_verifier={verifier}",
        ).replace(
            "agent_relay=/usr/local/libexec/ai-link/ai-link-agent-relay",
            f"agent_relay={PRO_AGENT_RELAY_CLIENT}",
        )
    if restore is not None:
        body = body.replace(
            'restore_bundle="$HOME/.local/bin/ai-link-restore-bundle"',
            f'restore_bundle="{restore}"',
        )
    # Test copies must not depend on the live host's free RAM/disk.
    body = (
        body.replace("min_free_mb=2048", "min_free_mb=0")
        .replace("min_disk_mb=10240", "min_disk_mb=0")
        .replace(
            "ai_link_package_root=/usr/local/lib/ai-link",
            f"ai_link_package_root={PACKAGE_ROOT}",
        )
        .replace("ai_link_package_owner_uid=0", f"ai_link_package_owner_uid={os.geteuid()}")
    )
    capacity = root / "codex-provider-capacity"
    capacity.write_text(
        "#!/bin/sh\n"
        "case \"$1\" in\n"
        "  inherited) echo \"$(dirname \"$0\")/test-capacity-lease\" ;;\n"
        "  claim) mkdir -p \"$(dirname \"$0\")/test-capacity-lease\"; echo \"$(dirname \"$0\")/test-capacity-lease\" ;;\n"
        "  release) exit 0 ;;\n"
        "  status) printf '%s\\n' '{\"capacity\":3,\"active\":0,\"available\":3}' ;;\n"
        "  *) exit 64 ;;\n"
        "esac\n",
        encoding="ascii",
    )
    capacity.chmod(0o755)
    settings = {"host": CODEX_MAC, "capacity_helper": capacity}
    if projects is not None:
        settings["projects_root"] = projects
    if endpoint_root is not None:
        settings["state_root"] = endpoint_root
    endpoint.write_text(private_endpoint_fixture(body, endpoint, **settings), encoding="utf-8")
    endpoint.chmod(0o755)
    return endpoint


def run_remote(*args: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(REMOTE), *args],
        input=stdin,
        capture_output=True,
        check=False,
    )


def python_constant(path: Path, name: str):
    def value(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, str)):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            return value(node.left) * value(node.right)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "Path"
            and len(node.args) == 1
            and not node.keywords
        ):
            return Path(value(node.args[0]))
        raise AssertionError(f"unsupported constant expression in {path}: {ast.dump(node)}")

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return value(node.value)
    raise AssertionError(f"{path} does not define {name}")


def rss_bytes(who: int) -> int:
    value = resource.getrusage(who).ru_maxrss
    return int(value if sys.platform == "darwin" else value * 1024)


class ExactBaseConstantAgreementTests(unittest.TestCase):
    def test_every_stream_boundary_has_the_canonical_size_limit(self):
        self.assertEqual(
            python_constant(REMOTE, "MAX_IMPORT_BYTES"),
            MAX_IMPORT_BYTES,
        )
        self.assertEqual(
            python_constant(PRO_TRANSPORT, "MAX_IMPORT_PAYLOAD"),
            MAX_IMPORT_BYTES,
        )
        match = re.search(
            rb"^max_import_bytes=(\d+)$",
            CODEX_ENDPOINT.read_bytes(),
            flags=re.MULTILINE,
        )
        self.assertIsNotNone(match)
        self.assertEqual(int(match.group(1)), MAX_IMPORT_BYTES)

    def test_pro_import_preserves_a_full_hour_for_input_and_budgets_verification(self):
        from fleet_marshal.host_git import IMPORT_VERIFY_TIMEOUT, PRO_IMPORT_RECEIVE_TIMEOUT, PRO_IMPORT_TIMEOUT

        pack = FileInput(Path("/tmp/fixture.pack"), 20, "a" * 64)
        command = CodexProAdapter().import_base(
            "demo", TASK_ID, 1, PAYLOAD_SHA, "a" * 40, "github.com/example/demo", pack,
        )
        self.assertEqual(PRO_IMPORT_RECEIVE_TIMEOUT, 3600)
        self.assertEqual(PRO_IMPORT_TIMEOUT, PRO_IMPORT_RECEIVE_TIMEOUT + IMPORT_VERIFY_TIMEOUT)
        self.assertGreater(command.timeout, PRO_IMPORT_TIMEOUT)

    def test_coordinator_helper_uses_the_canonical_spool_root_and_size_limit(self):
        helper = SESSION_HELPER
        self.assertEqual(python_constant(helper, "BASE_SPOOL_ROOT"), BASE_SPOOL_ROOT)
        self.assertEqual(
            python_constant(helper, "MAX_BASE_PACK_BYTES"),
            MAX_IMPORT_BYTES,
        )

    def test_control_blob_role_is_exact_result_and_artifact_get_only(self):
        path = PACKAGE_ROOT / "install" / "blobd.py"
        loader = importlib.machinery.SourceFileLoader(
            f"fleet_marshal_surface_blobd_{id(self)}", str(path)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        for kind in ("result", "artifact"):
            module.BlobDaemon._authorize("control", "get", kind)
        for operation, kind in (
            ("put", "result"),
            ("stat", "result"),
            ("get", "handoff"),
            ("delete", "artifact"),
            ("list", "artifact"),
        ):
            with self.assertRaisesRegex(Exception, "control may not"):
                module.BlobDaemon._authorize("control", operation, kind)


class OneCredentialScannerTests(unittest.TestCase):
    """The endpoint must publish credential refusals and avoid duplicate scanner rules."""

    def source(self) -> str:
        return CODEX_ENDPOINT.read_text(encoding="utf-8")

    def test_endpoint_content_gate_returns_clean_without_invoking_scanner(self):
        source = self.source()
        match = re.search(r"(?m)^contains_secret\(\) \{\n.*?^\}", source, re.S)
        self.assertIsNotNone(match, "contains_secret() not found")
        function = match.group(0)
        result = subprocess.run(
            ["bash", "-c", function + "\ncontains_secret"],
            input=b"TOKEN=fixture-value-123456\x00\xff", capture_output=True,
            env={"PATH": "/usr/bin:/bin"},
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"")

    def test_the_endpoint_keeps_no_private_copy_of_the_rule(self):
        # The marker words may still appear in the shared module's name; what
        # must not reappear here is a second matcher spelling them out.
        source = self.source()
        self.assertNotIn("SERVICE_ROLE_KEY|TOKEN|SECRET", source)
        self.assertNotIn("gh[pousr]_[A-Za-z0-9]{20,}", source)

    def test_an_unscreenable_packet_is_refused_rather_than_admitted(self):
        source = self.source()
        self.assertIn("refuse_unscreenable_packet", source)
        self.assertIn("could not be screened for credentials", source)

    def test_a_credential_refusal_is_published_and_not_retried(self):
        source = self.source()
        for reason in (
            'admit_fail credentials false "packet looks like it contains credentials"',
            '"managed provider prompt looks like it contains credentials"',
        ):
            with self.subTest(reason=reason[:40]):
                self.assertIn(reason, source)
        self.assertNotIn('die "packet looks like it contains credentials"', source)
        # A packet that will look identical on every attempt is not retryable.
        self.assertNotIn("admit_fail credentials true", source)


class ReadAgentTransportTests(unittest.TestCase):
    endpoint = "lab-read-endpoint"
    row = {"provider": "echo", "protocol": "read-agent-v1", "host": "echo-host",
           "helper": "ai-link-lab-transport"}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        shutil.copytree(PACKAGE_ROOT / "fleet_marshal", root / "fleet_marshal",
                        ignore=shutil.ignore_patterns("__pycache__"))
        directory = root / "bin"
        directory.mkdir()
        self.remote = directory / REMOTE.name
        shutil.copy(REMOTE, self.remote)
        private = directory / "private"
        private.mkdir(mode=0o700)
        self.profile = private / "remote-endpoints.json"

    def load_main(self, row):
        self.profile.write_text(json.dumps({self.endpoint: row}), encoding="utf-8")
        self.profile.chmod(0o600)
        return runpy.run_path(str(self.remote))["main"]

    def test_profile_requires_read_protocol_safe_provider_and_fixed_helper(self):
        for changes in ({"protocol": None}, {"protocol": "unknown"}, {"provider": "codex"},
                        {"provider": "Echo"}, {"provider": "-echo"}, {"provider": "a" * 33},
                        {"provider": "echo/agent"}, {"helper": "../ai-link-lab-transport"}):
            with self.subTest(changes=changes), self.assertRaises(SystemExit):
                self.load_main({**self.row, **changes})
        self.load_main({**self.row, "provider": "a0-" + "b" * 29})

    def test_read_verbs_frame_exact_request_for_pinned_helper(self):
        main = self.load_main(self.row)
        packet = b"read-only question\n"
        identity = [TASK_ID, ATTEMPT, sha256(packet)]
        for verb in ("health", "preflight", "start", "status", "get", "cancel", "cleanup"):
            operands = [] if verb == "health" else identity.copy()
            if verb == "preflight":
                operands += ["a" * 40, "review", "b" * 64, "github.com/example-org/demo"]
            payload = packet if verb == "start" else b""
            mint = mock.Mock(return_value="signed-capability")
            with (
                self.subTest(verb=verb),
                mock.patch.dict(main.__globals__, remote_capability=mint),
                mock.patch.object(Path, "exists", return_value=True),
                mock.patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(payload))),
                mock.patch.dict(main.__globals__, relay_transport=mock.Mock(return_value=0)),
            ):
                self.assertEqual(main(["echo", self.endpoint, verb, *operands]), 0)
                execute = main.__globals__["relay_transport"]
                execute.assert_called_once()
                self.assertEqual(execute.call_args.args[0], [
                    "/usr/bin/sudo", "-n", "/usr/local/libexec/ai-link/ai-link-lab-transport",
                ])
                header, body = b"".join(execute.call_args.args[4]).split(b"\n", 1)
                self.assertEqual(body, payload)
                self.assertEqual(json.loads(header), {
                    "provider": "echo", "host": "echo-host", "endpoint": self.endpoint,
                    "verb": verb, "operands": operands, "payload_bytes": len(payload),
                    "payload_sha256": sha256(payload),
                    "capability": None if verb == "health" else mint.return_value,
                })
                if verb == "health":
                    mint.assert_not_called()
                else:
                    mint.assert_called_once_with(
                        "echo", "echo-host", self.endpoint, verb, operands, sha256(payload)
                    )

    def test_invalid_read_requests_never_reach_authority_or_helper(self):
        main = self.load_main(self.row)
        identity = [TASK_ID, ATTEMPT, PAYLOAD_SHA]
        for args in (["prepare", *identity], ["start", *identity, "--write"],
                     ["status", TASK_ID, "0", PAYLOAD_SHA], ["preflight", *identity],
                     ["get", TASK_ID, ATTEMPT, "bad-digest"]):
            mint = mock.Mock()
            with (
                self.subTest(args=args),
                mock.patch.dict(main.__globals__, remote_capability=mint),
                mock.patch.dict(main.__globals__, relay_transport=mock.Mock()) as namespace,
            ):
                with self.assertRaises(SystemExit) as refused:
                    main(["echo", self.endpoint, *args])
                self.assertEqual(refused.exception.code, 64)
                mint.assert_not_called()
                namespace["relay_transport"].assert_not_called()


class TransportValidationTests(unittest.TestCase):
    """Everything the transport refuses before it would ever reach a host."""

    def test_four_mib_chunk_passes_transport_validation_but_one_more_does_not(self):
        module = runpy.run_path(str(REMOTE))
        operands = ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, "1", "patch", "0", "4194304"]
        module["validate"]("codex", "chunk", operands)
        with self.assertRaises(SystemExit):
            module["validate"]("codex", "chunk", [*operands[:-1], "4194305"])

    def test_an_unknown_provider_host_or_verb_is_refused(self):
        invalid = [
            ("openai", MAC_ENDPOINT, "health"),
            ("codex", "mars", "health"),
            ("codex", MAC_ENDPOINT, "exec"),
            # A bare host word is no longer a route: only an installed pinned
            # endpoint name reaches a transport.
            ("codex", CODEX_MAC, "health"),
            ("codex", "node-a", "health"),
            ("grok", "node-b", "health"),
        ]
        if GROK_MAC_ENDPOINT is not None:
            invalid.append(("grok", GROK_MAC_ENDPOINT, "prepare", "p", TASK_ID, "a" * 40))
        for args in invalid:
            result = run_remote(*args)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn(b"ai-link-remote:", result.stderr)

    def test_a_malformed_task_id_never_becomes_a_path(self):
        if GROK_MAC_ENDPOINT is None:
            self.skipTest("profile has no macOS Grok endpoint")
        for hostile in (
            "../../etc/passwd",
            "task-x",
            "task-00000000-0000-4000-8000-00000000000g",
            "$(whoami)",
            "task-00000000-0000-4000-8000-000000000000;rm -rf /",
        ):
            result = run_remote(
                "grok", GROK_MAC_ENDPOINT, "get", hostile, ATTEMPT, PAYLOAD_SHA
            )
            self.assertNotEqual(result.returncode, 0, hostile)
            self.assertIn(b"task id is malformed", result.stderr)

    def test_a_hostile_project_name_is_refused(self):
        for hostile in ("../other", "a/b", "node-a;rm", "-rf", "'"):
            result = run_remote(
                "codex", MAC_ENDPOINT, "get", hostile, TASK_ID, ATTEMPT, PAYLOAD_SHA
            )
            self.assertNotEqual(result.returncode, 0, hostile)
            self.assertIn(b"not a bare, safe identifier", result.stderr)

    def test_a_base_sha_must_be_a_full_hex_commit(self):
        for hostile in ("HEAD", "main", "a" * 39, "../x", "a" * 40 + "z"):
            result = run_remote(
                "codex", MAC_ENDPOINT, "prepare", "demo", TASK_ID,
                ATTEMPT, PAYLOAD_SHA, hostile,
            )
            self.assertNotEqual(result.returncode, 0, hostile)
            self.assertIn(b"full lowercase hex commit sha", result.stderr)

    def test_the_only_start_flag_is_write(self):
        result = run_remote(
            "codex", MAC_ENDPOINT, "start", "demo", TASK_ID,
            ATTEMPT, PAYLOAD_SHA, "--sandbox=none", stdin=b"x",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"only flag", result.stderr)

    def test_start_requires_a_bounded_packet_on_stdin(self):
        empty = run_remote(
            "codex", MAC_ENDPOINT, "start", "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, stdin=b""
        )
        self.assertIn(b"reads its payload from stdin", empty.stderr)
        huge = run_remote(
            "codex", MAC_ENDPOINT, "start", "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA,
            stdin=b"x" * (512 * 1024 + 1),
        )
        self.assertIn(b"exceeds 512 KiB", huge.stderr)

    def test_investigate_profile_reaches_the_fixed_gate_for_preflight_and_start(self):
        payload = b"bounded investigate packet"
        calls = (
            (
                ("preflight", "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, "a" * 40,
                 "review", "b" * 64, "github.com/example-org/demo", "investigate-readonly"),
                b"",
            ),
            (
                ("start", "demo", TASK_ID, ATTEMPT, sha256(payload),
                 "--read-only-base", "a" * 40, "investigate-readonly"),
                payload,
            ),
        )
        for operands, stdin in calls:
            result = run_remote("codex", MAC_ENDPOINT, *operands, stdin=stdin)
            self.assertNotEqual(result.returncode, 64, result.stderr)
            self.assertNotIn(b"unknown Codex execution profile", result.stderr)
            self.assertNotIn(b"takes 4 or 5 or 6", result.stderr)

    def test_attempt_and_payload_identity_are_strict(self):
        if GROK_MAC_ENDPOINT is None:
            self.skipTest("profile has no macOS Grok endpoint")
        for attempt in ("0", "6", "01", "-1", "x"):
            result = run_remote(
                "grok", GROK_MAC_ENDPOINT, "status", TASK_ID, attempt, PAYLOAD_SHA
            )
            self.assertNotEqual(result.returncode, 0, attempt)
            self.assertIn(b"attempt must be", result.stderr)
        for payload_sha in ("a" * 63, "A" * 64, "g" * 64, "../" + "a" * 61):
            result = run_remote(
                "grok", GROK_MAC_ENDPOINT, "status", TASK_ID, ATTEMPT, payload_sha
            )
            self.assertNotEqual(result.returncode, 0, payload_sha)
            self.assertIn(b"payload sha", result.stderr)

    def test_claimed_payload_sha_is_checked_before_transport(self):
        result = run_remote(
            "codex", MAC_ENDPOINT, "start", "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA,
            stdin=b"different bytes",
        )
        self.assertEqual(result.returncode, 65)
        self.assertIn(b"payload sha does not match stdin", result.stderr)
        self.assertNotIn(b"gate is not installed", result.stderr)

    def test_restore_binds_all_digests_and_checks_the_document_before_transport(self):
        bundle = b'{"schema_version":1}'
        document_sha = sha256(bundle)
        arguments = (
            "codex", MAC_ENDPOINT, "restore", "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA,
            "b" * 64, "c" * 64, document_sha,
        )
        wrong = run_remote(*arguments[:-1], "d" * 64, stdin=bundle)
        self.assertEqual(wrong.returncode, 65)
        self.assertIn(b"document sha does not match stdin", wrong.stderr)
        for index in (7, 8, 9):
            malformed = list(arguments)
            malformed[index] = "not-a-digest"
            refused = run_remote(*malformed, stdin=bundle)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(b"64 lowercase hex", refused.stderr)

    def test_a_valid_call_goes_through_the_deployed_forced_command_gate(self):
        """The transport hands off to the existing gate; it never builds its own."""
        remote = runpy.run_path(str(REMOTE))
        self.assertEqual(remote["ENDPOINT_TRANSPORTS"][MAC_ENDPOINT]["gate"], MAC_GATE)
        if not Path(MAC_GATE[0]).exists():
            result = run_remote("codex", MAC_ENDPOINT, "health")
            self.assertEqual(result.returncode, 69)
            self.assertIn(f"authorized SSH gate is not installed: {MAC_GATE[0]}".encode(),
                          result.stderr)
            return
        execute = mock.Mock(return_value=0)
        with mock.patch.dict(remote["main"].__globals__, relay_transport=execute):
            self.assertEqual(remote["main"](["codex", MAC_ENDPOINT, "health"]), 0)
        self.assertEqual(execute.call_args.args[0], [MAC_GATE[0], "-n", MAC_GATE[1]])

    def test_every_non_health_grok_call_is_refused_before_transport(self):
        for host in GROK_SSH_ENDPOINTS:
            for verb in ("preflight", "start", "status", "get", "cancel", "cleanup"):
                operands = [TASK_ID, ATTEMPT, PAYLOAD_SHA]
                if verb == "preflight":
                    operands += ["a" * 40, "review", "b" * 64, "github.com/example-org/demo"]
                if verb == "start":
                    payload = b"x"
                    operands[2] = sha256(payload)
                else:
                    payload = b""
                result = run_remote("grok", host, verb, *operands, stdin=payload)
                self.assertNotEqual(result.returncode, 0, (host, verb))
                self.assertIn(b"administratively disabled", result.stderr, (host, verb))

    def test_the_transport_never_builds_an_ssh_command_of_its_own(self):
        body = REMOTE.read_text(encoding="utf-8")
        for forbidden in ("shell=True", "os.system", "subprocess.getoutput", '"-o"'):
            self.assertNotIn(forbidden, body)
        endpoints = runpy.run_path(str(REMOTE))["ENDPOINT_TRANSPORTS"]
        self.assertEqual(endpoints[MAC_ENDPOINT]["gate"], MAC_GATE)
        for endpoint in GROK_SSH_ENDPOINTS:
            health = run_remote("grok", endpoint, "health")
            self.assertEqual(health.returncode, 0, health.stderr)
            self.assertEqual(json.loads(health.stdout), {
                "available": False, "disabled": True, "provider": "grok",
            })

    def test_a_direct_endpoint_start_or_delivery_without_authority_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            codex = install_test_codex_endpoint(root, root / "verifier")
            cases = [(codex, ["start", "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])]
            if GROK_ENDPOINT in SHIPPED_ENDPOINTS:
                cases.insert(0, (GROK_ENDPOINT, ["start", TASK_ID, ATTEMPT, PAYLOAD_SHA]))
            for endpoint, arguments in cases:
                result = subprocess.run(
                    [str(endpoint), *arguments], input=b"unapproved prompt",
                    env={**os.environ, "HOME": str(root)}, capture_output=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0, endpoint.name)
                self.assertIn(b"remote capability", result.stderr, endpoint.name)


class AgentFamilyLargeResponseTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.gateway = load_agent_gateway()
        self.daemon = load_pro_agent_relayd()

    def gateway_response(self, body: bytes) -> bytes:
        path = self.root / f"agent-{len(body)}.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(1)

        def answer():
            connection, _ = server.accept()
            with connection:
                connection.makefile("rb").readline()
                connection.sendall(body)

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        try:
            result = self.gateway.forward(
                b'{"op":"ping","request":{},"request_id":"areq-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":1}\n',
                str(path),
            )
        finally:
            thread.join(timeout=10)
            server.close()
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        self.assertFalse(thread.is_alive())
        return result

    def test_gateway_and_command_transport_accept_large_family_results_and_artifacts(self):
        result = json.dumps(
            {"ok": True, "result": {"final": "r" * (5 * 1024 * 1024)}},
            separators=(",", ":"),
        ).encode() + b"\n"
        self.assertEqual(self.gateway_response(result), result)

        artifact_bytes = b"a" * (8 * 1024 * 1024)
        artifact = json.dumps(
            {
                "ok": True,
                "artifact": {
                    "encoding": "base64",
                    "body": base64.b64encode(artifact_bytes).decode("ascii"),
                },
            },
            separators=(",", ":"),
        ).encode() + b"\n"
        received = self.gateway_response(artifact)
        self.assertEqual(
            base64.b64decode(json.loads(received)["artifact"]["body"]),
            artifact_bytes,
        )

        responder = self.root / "large-family-response.py"
        responder.write_text(
            "import json,sys\n"
            "size=int(sys.argv[1])\n"
            "sys.stdin.buffer.read()\n"
            "sys.stdout.write(json.dumps({'ok':True,'result':'x'*size},separators=(',',':'))+'\\n')\n",
            encoding="utf-8",
        )
        responder.chmod(0o700)
        command_result = self.daemon.forward(
            (sys.executable, str(responder), str(5 * 1024 * 1024)),
            b'{}\n',
        )
        self.assertGreater(len(command_result), 4 * 1024 * 1024)
        command_artifact = self.daemon.forward(
            (sys.executable, str(responder), str(len(artifact) - 64)),
            b'{}\n',
        )
        self.assertGreater(len(command_artifact), 8 * 1024 * 1024)

    def test_gateway_and_command_transport_refuse_more_than_thirty_two_mib(self):
        oversized = (
            b'{"ok":true,"result":"'
            + b"x" * self.gateway.MAX_RESPONSE_BYTES
            + b'"}\n'
        )
        with self.assertRaises(AiLinkError):
            self.gateway_response(oversized)

        responder = self.root / "oversized-family-response.py"
        responder.write_text(
            "import sys\n"
            "sys.stdin.buffer.read()\n"
            f"sys.stdout.buffer.write(b'{{\"ok\":true,\"result\":\"' + b'x'*{33 * 1024 * 1024} + b'\"}}\\n')\n",
            encoding="utf-8",
        )
        responder.chmod(0o700)
        with self.assertRaises(AiLinkError):
            self.daemon.forward((sys.executable, str(responder)), b'{}\n')


class RemoteStreamingTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        loader = importlib.machinery.SourceFileLoader(
            "fleet_marshal_remote_streaming_under_test", str(REMOTE)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.module = importlib.util.module_from_spec(spec)
        loader.exec_module(self.module)
        self.gate = self.root / "frame-gate"
        self.gate.write_text(
            """#!/usr/bin/env python3
import hashlib, json, sys
header = json.loads(sys.stdin.buffer.readline())
digest = hashlib.sha256(); total = 0
while True:
    chunk = sys.stdin.buffer.read(65536)
    if not chunk: break
    digest.update(chunk); total += len(chunk)
print(json.dumps({"bytes": total, "sha256": digest.hexdigest(), "header": header}, sort_keys=True))
""",
            encoding="utf-8",
        )
        self.gate.chmod(0o755)
        self.module.ENDPOINT_TRANSPORTS[MAC_ENDPOINT] = {
            "provider": "codex",
            "host": CODEX_MAC,
            "gate": (str(self.gate), "no-argv-target"),
            "remote": "/unused",
        }
        self.module.remote_capability = lambda *_args: "x" * 64

    def call(self, arguments: list[str], payload):
        class Input:
            def __init__(self, data):
                if hasattr(data, "read"):
                    self.buffer = data
                else:
                    # A real descriptor, as stdin always is: the import reader
                    # switches it to non-blocking mode.
                    self.buffer = __import__("tempfile").TemporaryFile()
                    self.buffer.write(data)
                    self.buffer.seek(0)
        class Output:
            def __init__(self): self.buffer = __import__("io").BytesIO()
            def write(self, value): return self.buffer.write(value.encode())
            def flush(self): pass
        old = sys.stdin, sys.stdout, sys.stderr
        sys.stdin, sys.stdout, sys.stderr = Input(payload), Output(), Output()
        try:
            try: code = self.module.main(arguments)
            except SystemExit as stopped: code = int(stopped.code or 0)
            return code, sys.stdout.buffer.getvalue(), sys.stderr.buffer.getvalue()
        finally:
            sys.stdin, sys.stdout, sys.stderr = old

    def test_runner_remote_streams_import_frame_with_bounded_allocations(self):
        payload_path = self.root / "large-private.pack"
        chunk = b"large private pack\0" * 4096
        with payload_path.open("wb") as output:
            for _ in range(128):
                output.write(chunk)
        payload_bytes = payload_path.stat().st_size
        digest = file_sha256(payload_path)
        arguments = [
            "codex", MAC_ENDPOINT, "import-base", "demo", TASK_ID, ATTEMPT,
            PAYLOAD_SHA, "b" * 40, "github.com/example-org/demo", str(payload_bytes), digest,
        ]
        self_rss_before = rss_bytes(resource.RUSAGE_SELF)
        child_rss_before = rss_bytes(resource.RUSAGE_CHILDREN)
        tracemalloc.start()
        try:
            with payload_path.open("rb", buffering=0) as payload:
                code, stdout, stderr = self.call(arguments, payload)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(code, 0, stderr)
        result = json.loads(stdout)
        self.assertEqual(result["bytes"], payload_bytes)
        self.assertEqual(result["sha256"], digest)
        self.assertEqual(result["header"]["payload_bytes"], payload_bytes)
        self.assertEqual(result["header"]["payload_sha256"], digest)
        self.assertLess(peak, 16 * 1024 * 1024)
        self.assertLess(
            rss_bytes(resource.RUSAGE_SELF) - self_rss_before,
            64 * 1024 * 1024,
        )
        self.assertLess(
            rss_bytes(resource.RUSAGE_CHILDREN) - child_rss_before,
            64 * 1024 * 1024,
        )

        with payload_path.open("rb", buffering=0) as payload:
            truncated = self.call(
                [*arguments[:-2], str(payload_bytes + 1), digest], payload
            )
        self.assertEqual(truncated[0], 65)
        self.assertIn(b"ended before its signed byte count", truncated[2])

    def test_incremental_import_hint_keeps_the_digest_bound_to_the_pack(self):
        pack = b"small incremental pack"
        digest = sha256(pack)
        have_sha = "c" * 40
        arguments = [
            "codex", MAC_ENDPOINT, "import-base", "demo", TASK_ID, ATTEMPT,
            PAYLOAD_SHA, "b" * 40, "github.com/example-org/demo", have_sha,
            str(len(pack)), digest,
        ]
        code, stdout, stderr = self.call(arguments, pack)
        self.assertEqual(code, 0, stderr)
        forwarded = json.loads(stdout)
        self.assertEqual(forwarded["bytes"], len(pack))
        self.assertEqual(forwarded["sha256"], digest)
        self.assertEqual(forwarded["header"]["operands"][6], have_sha)
        self.assertEqual(forwarded["header"]["payload_sha256"], digest)

        malformed = list(arguments)
        malformed[9] = "not-a-sha"
        refused = self.call(malformed, pack)
        self.assertNotEqual(refused[0], 0)
        self.assertIn(b"have must be", refused[2])


class RemoteCapabilityCryptoTests(TempCase):
    def claims(self):
        operands = [TASK_ID, ATTEMPT, PAYLOAD_SHA]
        return {
            "schema_version": 1, "provider": "grok", "host": CODEX_MAC, "verb": "get",
            "task_id": TASK_ID, "attempt": 1, "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(operands), "payload_sha256": EMPTY_SHA,
            "lease_id": "lease", "lease_owner": "runner",
        }, operands

    def test_exact_replay_is_idempotent_but_every_mutation_is_refused(self):
        claims, operands = self.claims()
        key, allowed = signing_material(self.root / "signing", CODEX_MAC)
        token = mint(claims, key, now=100)
        for _ in range(2):
            self.assertEqual(
                verify(
                    token, allowed, provider="grok", host=CODEX_MAC, verb="get",
                    operands=operands, payload_sha256=EMPTY_SHA, now=101,
                )["task_id"],
                TASK_ID,
            )
        _wrong_key, wrong_allowed = signing_material(self.root / "wrong-signing", CODEX_MAC)
        mutations = (
            {"provider": "codex"}, {"host": CODEX_LINUX}, {"verb": "cancel"},
            {"operands": [TASK_ID, "2", PAYLOAD_SHA]}, {"payload_sha256": "0" * 64},
            {"key": wrong_allowed}, {"now": 100 + 901},
        )
        for mutation in mutations:
            arguments = {
                "provider": "grok", "host": CODEX_MAC, "verb": "get",
                "operands": operands, "payload_sha256": EMPTY_SHA, "now": 101,
            }
            other_key = mutation.pop("key", allowed)
            arguments.update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(Exception):
                verify(token, other_key, **arguments)

    def test_signed_task_and_result_delivery_between_package_generations(self):
        from fleet_marshal import remote_capability, result_transfer

        baseline = os.environ.get("AI_LINK_READER_SOURCE")
        legacy_package = Path(baseline) / "ops/ai-link/ai_link" if baseline else PACKAGE_ROOT / "fleet_marshal"
        shutil.copytree(legacy_package, self.root / "ai_link", ignore=shutil.ignore_patterns("__pycache__"))
        key, signers = signing_material(self.root / "signing", CODEX_MAC)
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", [str(self.root), *sys.path]):
            legacy = importlib.import_module("ai_link.remote_capability")
            legacy_transfer = importlib.import_module("ai_link.result_transfer")
            self.assertEqual(Path(legacy.__file__).parent, self.root / "ai_link")
            for coordinator, endpoint, receiver in (
                (remote_capability, legacy, result_transfer), (legacy, remote_capability, legacy_transfer)
            ):
                with self.subTest(coordinator=coordinator.__package__):
                    packet = b"task packet"
                    value = b"completed"
                    operands = ["demo", TASK_ID, ATTEMPT, sha256(packet)]

                    def authorize(verb, args, payload=b""):
                        claims = {"schema_version": 1, "provider": "codex", "host": CODEX_MAC,
                                  "verb": verb, "task_id": TASK_ID, "attempt": 1,
                                  "packet_sha256": sha256(packet), "operands_sha256": hash_object(args),
                                  "payload_sha256": sha256(payload), "lease_id": "lease", "lease_owner": "runner"}
                        token = coordinator.mint(claims, key)
                        fields = dict(provider="codex", host=CODEX_MAC, verb=verb,
                                      payload_sha256=sha256(payload))
                        with self.assertRaisesRegex(endpoint.AiLinkError, "exact operands"):
                            endpoint.verify(token, signers, operands=[*args, "wrong"], **fields)
                        self.assertEqual(endpoint.verify(token, signers, operands=args, **fields)["task_id"], TASK_ID)

                    authorize("start", [*operands, "--write"], packet)
                    authorize("status", operands)
                    authorize("manifest", [*operands, "1"])
                    def fetch(name, offset, size):
                        authorize("chunk", [*operands, "1", name, str(offset), str(size)])
                        return value[offset:offset + size]
                    descriptor = receiver.TransferFile("final", len(value), sha256(value))
                    self.assertEqual(receiver.assemble_file(descriptor, fetch), value)

    def test_public_verifier_file_cannot_mint_and_unsafe_files_are_refused(self):
        home = self.root / "home"
        verifier_home = self.root / "verifier-home"
        key, allowed = signing_material(self.root / "signing", CODEX_MAC)
        install_endpoint_verifier(verifier_home, allowed)
        verifier = verifier_home / ".local/bin/ai-link-verify-capability"
        claims, operands = self.claims()
        token = mint(claims, key)
        command = [str(verifier), "grok", CODEX_MAC, "get", token, "sha256:" + EMPTY_SHA, *operands]
        environment = {**os.environ, "HOME": str(home)}
        self.assertEqual(subprocess.run(command, env=environment).returncode, 0)
        other_key, other_allowed = signing_material(self.root / "other-signing", CODEX_MAC)
        install_endpoint_verifier(verifier_home, other_allowed)
        self.assertNotEqual(subprocess.run(command, env=environment).returncode, 0)
        forged = mint(claims, other_key)
        install_endpoint_verifier(verifier_home, allowed)
        self.assertNotEqual(
            subprocess.run([*command[:4], forged, *command[5:]], env=environment).returncode,
            0,
        )
        unsafe = self.root / "unsafe-allowed-signers"
        unsafe.symlink_to(allowed)
        install_endpoint_verifier(verifier_home, unsafe)
        self.assertNotEqual(subprocess.run(command, env=environment).returncode, 0)
        unsafe.unlink()
        os.link(allowed, unsafe)
        install_endpoint_verifier(verifier_home, unsafe)
        self.assertNotEqual(subprocess.run(command, env=environment).returncode, 0)
        unsafe.unlink()
        unsafe.write_bytes(b"x" * 16385)
        unsafe.chmod(0o644)
        install_endpoint_verifier(verifier_home, unsafe)
        self.assertNotEqual(subprocess.run(command, env=environment).returncode, 0)

    def test_verifier_refuses_a_key_that_changes_during_the_descriptor_read(self):
        loader = importlib.machinery.SourceFileLoader(
            "fleet_marshal_endpoint_capability_verifier", str(CAPABILITY_VERIFIER)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        key, allowed = signing_material(self.root / "swap-signing", CODEX_MAC)
        actual = allowed.stat()
        root_info = SimpleNamespace(
            st_mode=actual.st_mode, st_nlink=actual.st_nlink, st_uid=0,
            st_size=actual.st_size, st_dev=actual.st_dev, st_ino=actual.st_ino,
            st_mtime_ns=actual.st_mtime_ns,
        )
        changed = SimpleNamespace(**{**root_info.__dict__, "st_mtime_ns": actual.st_mtime_ns + 1})
        claims, operands = self.claims()
        token = mint(claims, key)
        real_fstat = module.os.fstat
        key_calls = 0

        def changing_fstat(descriptor):
            nonlocal key_calls
            value = real_fstat(descriptor)
            if (value.st_dev, value.st_ino) != (actual.st_dev, actual.st_ino):
                return value
            key_calls += 1
            return changed if key_calls >= 3 else root_info

        with (
            mock.patch.object(module.os, "fstat", side_effect=changing_fstat),
            mock.patch.object(
                module.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 0, b"Good signature", b""),
            ),
        ):
            with self.assertRaisesRegex(module.Refused, "changed while being verified"):
                module.verify(token, allowed, "grok", CODEX_MAC, "get", operands, EMPTY_SHA)


class RootProTransportTests(TempCase):
    def test_terminal_delivery_verbs_require_exact_signed_capability(self):
        for verb in ("manifest", "chunk"):
            operands = self.operands + (["1"] if verb == "manifest" else ["1", "result.patch", "0", "1024"])
            claims = {
                "schema_version": 1, "provider": "codex", "host": CODEX_MAC, "verb": verb,
                "task_id": TASK_ID, "attempt": 1, "packet_sha256": "f" * 64,
                "operands_sha256": hash_object(operands), "payload_sha256": EMPTY_SHA,
                "lease_id": "lease", "lease_owner": "runner",
            }
            token = mint(claims, self.key)
            with mock.patch.object(self.module, "run_control", return_value=0) as transport:
                code, _, error = self.call(self.frame(token, verb=verb, operands=operands))
                self.assertEqual(code, 0, error)
                self.assertEqual(transport.call_args.args[0][2], verb)
                transport.reset_mock()
                code, _, _ = self.call(self.frame(token, verb=verb, operands=operands + ["wrong"]))
                self.assertEqual(code, 65)
                transport.assert_not_called()

    def setUp(self) -> None:
        super().setUp()
        self.module = importlib.machinery.SourceFileLoader(
            "fleet_marshal_pro_transport_under_test", str(PRO_TRANSPORT)
        ).load_module()
        self.key, self.allowed = signing_material(self.root / "signing", CODEX_MAC)
        self.allowed.chmod(0o644)
        self.module.ALLOWED_SIGNERS = self.allowed
        self.module.ROOT_UID = os.geteuid()
        real_open_policy = self.module.open_policy
        self.module.open_policy = lambda path: real_open_policy(path, os.geteuid())
        # One pinned wrapper per endpoint.  The fixture installs the shipped
        # one and deliberately leaves a second wrapper uninstalled, so the
        # missing-wrapper refusal is exercised rather than assumed.
        self.module.GATE = str(self.root / "pinned-gate")
        Path(self.module.GATE).write_text("fixture", encoding="ascii")
        self.module.ENDPOINT_GATES = {
            MAC_ENDPOINT: self.module.GATE,
            MISSING_MAC_ENDPOINT: str(self.root / "absent-wg-gate"),
        }
        self.module.broker_admit = lambda token, claims, header: {
            "ok": True, "action": "admit", "receipt": "a" * 64
        }
        self.operands = ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA]

    def frame(self, token, payload: bytes = b"", **changes) -> bytes:
        value = {
            "provider": "codex", "host": CODEX_MAC, "verb": "get",
            "capability": token, "operands": self.operands,
            "payload_bytes": len(payload), "payload_sha256": sha256(payload),
        }
        value.update(changes)
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n" + payload

    def call(self, document: bytes):
        class Output:
            def __init__(self):
                self.buffer = io.BytesIO()
            def write(self, value):
                return self.buffer.write(value.encode())
        with (
            tempfile.TemporaryFile(mode="w+") as source,
            mock.patch.object(sys, "stdout", Output()) as stdout,
            mock.patch.object(sys, "stderr", Output()) as stderr,
            mock.patch.object(sys, "argv", [str(PRO_TRANSPORT)]),
            mock.patch.object(sys, "stdin", source),
        ):
            source.buffer.write(document)
            source.seek(0)
            try:
                code = self.module.main()
            except SystemExit as stopped:
                code = int(stopped.code or 0)
            return code, stdout.buffer.getvalue(), stderr.buffer.getvalue()

    def test_signed_exact_frame_reaches_only_pinned_gate_target_and_endpoint(self):
        claims = {
            "schema_version": 1, "provider": "codex", "host": CODEX_MAC, "verb": "get",
            "task_id": TASK_ID, "attempt": 1, "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(self.operands), "payload_sha256": EMPTY_SHA,
            "lease_id": "lease", "lease_owner": "runner",
        }
        token = mint(claims, self.key)
        real_run = subprocess.run
        calls = []

        def run(command, **kwargs):
            calls.append((command, kwargs))
            if "-Y" in command and "verify" in command:
                return real_run(command, **kwargs)
            return subprocess.CompletedProcess(command, 0, b"ok", b"")

        def control(command, payload, environment):
            calls.append((command, {"env": environment}))
            sys.stdout.buffer.write(b"ok")
            return 0

        with (
            mock.patch.object(self.module.subprocess, "run", side_effect=run),
            mock.patch.object(self.module, "run_control", side_effect=control),
        ):
            code, stdout, _stderr = self.call(self.frame(token))
        self.assertEqual(code, 0)
        self.assertEqual(stdout, b"ok")
        self.assertEqual(
            calls[-1][0],
            [self.module.GATE, self.module.ENDPOINT, "get", token, *self.operands],
        )
        self.assertNotIn("SSH_AUTH_SOCK", calls[-1][1]["env"])
        self.assertNotIn("PYTHONPATH", calls[-1][1]["env"])

    def test_only_admitted_salvage_uses_the_archive_deadline(self):
        claims = {
            "schema_version": 1, "provider": "codex", "host": CODEX_MAC, "verb": "cleanup",
            "task_id": TASK_ID, "attempt": 1, "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(self.operands), "payload_sha256": EMPTY_SHA,
            "lease_id": "lease", "lease_owner": "runner",
        }
        for extra, expected in (({}, 30), ({"salvage": True}, 3300),
                                ({"salvage": [{"archive_sha256": "a"*64}]}, 3300)):
            token = mint({**claims, **extra}, self.key)
            with mock.patch.object(self.module, "run_endpoint", return_value=0) as run:
                code, _, error = self.call(self.frame(token, verb="cleanup", operands=self.operands))
                self.assertEqual(code, 0, error)
                self.assertEqual(run.call_args.args[2], expected)

    def test_control_timeout_retires_master_without_exposing_capability(self):
        command = ["ssh", "endpoint", "get", "secret-capability"]
        with (
            mock.patch.object(self.module, "relay_transport",
                              side_effect=subprocess.TimeoutExpired(command, 30)) as relay,
            mock.patch.object(self.module, "retire_master") as retire,
            mock.patch.object(self.module, "die", side_effect=RuntimeError) as die,
        ):
            with self.assertRaises(RuntimeError):
                self.module.run_control(command, b"", {})
        retire.assert_called_once_with("ssh")
        self.assertEqual(relay.call_args.args[2], 30)
        self.assertNotIn("secret-capability", die.call_args.args[0])
        self.assertIn(CODEX_MAC, die.call_args.args[0])

    def test_dot_send_transport_keeps_the_worker_alive_for_its_full_budget(self):
        payload = b'{"text":"message","reply_to":null}'
        digest = sha256(payload)
        operands = [*self.operands[:3], digest]
        token = mint({
            "schema_version": 1, "provider": "codex", "host": CODEX_MAC, "verb": "dot-send",
            "task_id": TASK_ID, "attempt": 1, "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(operands), "payload_sha256": digest,
            "lease_id": "lease", "lease_owner": "runner",
        }, self.key)
        frame = self.frame(token, payload, verb="dot-send", operands=operands)
        with mock.patch.object(self.module, "relay_transport", return_value=0) as relay:
            code, _, error = self.call(frame)
        self.assertEqual(code, 0, error)
        command, verb, timeout, _, blocks = relay.call_args.args
        self.assertEqual(command, [self.module.GATE, self.module.ENDPOINT, "dot-send", token, *operands])
        self.assertEqual(verb, "dot-send")
        self.assertEqual(b"".join(blocks), payload)
        self.assertEqual(timeout, DOT_SEND_SSH_SECONDS)
        self.assertLess(DOT_SEND_SECONDS + HTTP_SECONDS, timeout)
        self.assertLess(timeout, DOT_SEND_RPC_SECONDS)

    def test_prepare_has_longer_mac_control_deadline_only(self):
        for host, verb, expected in (
            (CODEX_MAC, "prepare", 120), (CODEX_MAC, "get", 30),
            (CODEX_LINUX, "prepare", 30), (CODEX_MAC, "chunk", 90),
            (CODEX_LINUX, "chunk", 90), (CODEX_MAC, "dot-poll", 30),
        ):
            with self.subTest(host=host, verb=verb):
                with mock.patch.object(self.module, "HOST", host), mock.patch.object(
                    self.module, "relay_transport", return_value=0
                ) as relay:
                    command = ["gate", "endpoint", verb] + (["cap", "demo", TASK_ID, "1", PAYLOAD_SHA, "1", "patch", "0", "4194304"] if verb == "chunk" else [])
                    self.assertEqual(self.module.run_control(command, b"", {}), 0)
                self.assertEqual(relay.call_args.args[2], expected)

    def test_small_chunks_keep_the_old_timeout(self):
        with mock.patch.object(self.module, "relay_transport", return_value=0) as relay:
            self.module.run_control(["gate", "endpoint", "chunk", "cap", "demo", TASK_ID, "1", PAYLOAD_SHA, "1", "patch", "0", "262144"], b"", {})
        self.assertEqual(relay.call_args.args[2], 30)

    def test_chunk_deadline_refuses_bad_shape_without_printing_capability(self):
        for suffix in (["secret-capability"], ["cap", "demo", TASK_ID, "1", PAYLOAD_SHA, "1", "patch", "0", "4194305"]):
            with mock.patch.object(self.module, "die", side_effect=SystemExit(65)) as die, \
                    mock.patch.object(self.module.subprocess, "Popen") as launch:
                with self.assertRaises(SystemExit):
                    self.module.run_control(["gate", "endpoint", "chunk", *suffix], b"", {})
                launch.assert_not_called()
                self.assertEqual(die.call_args.args, ("invalid result chunk length", 65))

    def test_mux_errors_never_replay_an_endpoint_command(self):
        refusal = b"mux_client_request_session: session request failed: Session open refused by peer\r\n"
        for output, error in ((b"", refusal), (b"partial", refusal),
                              (b"", b"connection lost"), (b"", b"remote noise\n" + refusal)):
            program = f"import os; os.write(1, {output!r}); os.write(2, {error!r}); raise SystemExit(255)"
            command = [sys.executable, "-c" + program, "get"]
            stdout = io.TextIOWrapper(io.BytesIO())
            stderr = io.TextIOWrapper(io.BytesIO())
            with (
                mock.patch.object(sys, "stdout", stdout),
                mock.patch.object(sys, "stderr", stderr),
                mock.patch.object(subprocess, "Popen", wraps=subprocess.Popen) as spawn,
            ):
                self.assertEqual(self.module.run_control(command, b"exact", {}), 255)
            spawn.assert_called_once()
            self.assertEqual(stdout.buffer.getvalue(), output)
            self.assertEqual(stderr.buffer.getvalue(), error)

    def test_control_timeout_reaps_real_client_and_stops_its_proxy(self):
        pidfile = self.root / "proxy.pid"
        real_spawn = subprocess.Popen
        clients = []
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)

        def spawn(*args, **kwargs):
            try:
                process = real_spawn(*args, **kwargs, pass_fds=(write_fd,))
            finally:
                os.close(write_fd)
            clients.append(process)
            return process

        program = (
            "import os,time,pathlib; pid=os.fork(); "
            f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())) if pid==0 else None; "
            "time.sleep(60)"
        )
        started = time.monotonic()
        with mock.patch.object(self.module.subprocess, "Popen", side_effect=spawn), mock.patch.object(
            self.module, "die", side_effect=RuntimeError
        ):
            with self.assertRaises(RuntimeError):
                self.module.run_endpoint([sys.executable, "-c" + program, "get"], dict(os.environ),
                                         0.5, 1024, iter(()))
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual(clients[0].poll(), -signal.SIGKILL)
        self.assertTrue(pidfile.read_text(), "proxy did not start")
        # The forked proxy held this separate pipe open for its lifetime.
        ready, _, _ = select.select([read_fd], [], [], 2)
        self.assertEqual(ready, [read_fd], "proxy still holds the pipe open")
        self.assertEqual(os.read(read_fd, 1), b"")

    def test_import_pack_is_streamed_with_signed_size_and_digest(self):
        gate = self.root / "streaming-gate"
        gate.write_text(
            """#!/usr/bin/env python3
import hashlib, json, sys
digest = hashlib.sha256(); total = 0
while True:
    chunk = sys.stdin.buffer.read(65536)
    if not chunk: break
    digest.update(chunk); total += len(chunk)
print(json.dumps({"bytes": total, "sha256": digest.hexdigest()}, sort_keys=True))
""",
            encoding="utf-8",
        )
        gate.chmod(0o755)
        self.module.GATE = str(gate)
        self.module.ENDPOINT_GATES[MAC_ENDPOINT] = str(gate)
        payload = b"streamed pack bytes\0" * (1024 * 1024)
        digest = sha256(payload)
        operands = [
            "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, "b" * 40,
            "github.com/example-org/demo", str(len(payload)), digest,
        ]
        claims = {
            "schema_version": 1, "provider": "codex", "host": CODEX_MAC,
            "verb": "import-base", "task_id": TASK_ID, "attempt": 1,
            "packet_sha256": "f" * 64, "operands_sha256": hash_object(operands),
            "payload_sha256": digest, "lease_id": None, "lease_owner": None,
        }
        token = mint(claims, self.key)
        code, stdout, stderr = self.call(
            self.frame(
                token,
                payload,
                verb="import-base",
                operands=operands,
                payload_sha256=digest,
            )
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout), {"bytes": len(payload), "sha256": digest})

        incremental_operands = [
            "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, "b" * 40,
            "github.com/example-org/demo", "c" * 40, str(len(payload)), digest,
        ]
        incremental_claims = {
            **claims,
            "operands_sha256": hash_object(incremental_operands),
        }
        incremental_token = mint(incremental_claims, self.key)
        incremental = self.call(
            self.frame(
                incremental_token,
                payload,
                verb="import-base",
                operands=incremental_operands,
                payload_sha256=digest,
            )
        )
        self.assertEqual(incremental[0], 0, incremental[2])
        self.assertEqual(json.loads(incremental[1]), {"bytes": len(payload), "sha256": digest})

        wrong = "0" * 64
        wrong_operands = [*operands[:-1], wrong]
        wrong_claims = {
            **claims,
            "operands_sha256": hash_object(wrong_operands),
            "payload_sha256": wrong,
        }
        wrong_token = mint(wrong_claims, self.key)
        refused = self.call(
            self.frame(
                wrong_token,
                payload,
                verb="import-base",
                operands=wrong_operands,
                payload_sha256=wrong,
            )
        )
        self.assertEqual(refused[0], 65)
        self.assertIn(b"digest differs", refused[2])

    def test_no_capability_tamper_or_extra_field_can_reach_the_root_ssh_gate(self):
        claims = {
            "schema_version": 1, "provider": "codex", "host": CODEX_MAC, "verb": "get",
            "task_id": TASK_ID, "attempt": 1, "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(self.operands), "payload_sha256": EMPTY_SHA,
            "lease_id": "lease", "lease_owner": "runner",
        }
        token = mint(claims, self.key)
        attacks = (
            self.frame(None), self.frame(token, host=CODEX_LINUX),
            self.frame(token, operands=["other", *self.operands[1:]]),
            self.frame(token)[:-1] + b'"extra":1}\n',
        )
        for attack in attacks:
            with self.subTest(attack=attack[:80]), mock.patch.object(
                self.module.subprocess, "run"
            ) as invoked:
                self.assertNotEqual(self.call(attack)[0], 0)
                for call in invoked.call_args_list:
                    self.assertNotEqual(call.args[0][0], self.module.GATE)

    def test_an_endpoint_whose_wrapper_is_absent_is_refused_not_substituted(self):
        """The failure mobility must not have: reaching the neighbouring chassis."""
        claims = {
            "schema_version": 1, "provider": "codex", "host": CODEX_MAC, "verb": "get",
            "task_id": TASK_ID, "attempt": 1, "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(self.operands), "payload_sha256": EMPTY_SHA,
            "lease_id": "lease", "lease_owner": "runner",
            "endpoint": MISSING_MAC_ENDPOINT,
        }
        token = mint(claims, self.key)
        with mock.patch.object(self.module.subprocess, "run") as invoked:
            code, _stdout, stderr = self.call(
                self.frame(token, endpoint=MISSING_MAC_ENDPOINT)
            )
        self.assertEqual(code, 69)
        self.assertIn(b"is not installed", stderr)
        invoked.assert_not_called()

    def test_an_unpinned_endpoint_never_selects_a_wrapper(self):
        with mock.patch.object(self.module.subprocess, "run") as invoked:
            code, _stdout, stderr = self.call(
                self.frame("x" * 64, endpoint="/usr/bin/ssh")
            )
        self.assertNotEqual(code, 0)
        self.assertIn(b"not an installed pinned route", stderr)
        invoked.assert_not_called()

    def test_unproved_mobility_wrappers_are_deterministic_refusals(self):
        if not MAC_MOBILITY_TRANSPORTS:
            self.skipTest("profile has no unserved macOS mobility transports")
        endpoint = "/usr/local/libexec/ai-link/ai-link-codex-task"
        keys = set()
        pins = set()
        for row in MAC_MOBILITY_TRANSPORTS:
            self.assertFalse(INSTALLED_TRANSPORTS[row["endpoint"]].served)
            wrapper = PACKAGE_ROOT / "bin" / Path(row["wrapper"]).name
            body = wrapper.read_text(encoding="utf-8")
            self.assertNotIn("${AI_LINK", body)
            self.assertNotIn("exec ssh", body)
            key = re.search(r"^key=(\S+)$", body, re.MULTILINE)
            self.assertIsNotNone(key, wrapper)
            keys.add(key.group(1))
            for pin in re.findall(r"^(?:proxy_)?known_hosts=(\S+)$", body, re.MULTILINE):
                pins.add(pin)
            result = subprocess.run(
                [str(wrapper), endpoint, "health"], capture_output=True, text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 69, wrapper)
            self.assertIn("not served", result.stderr)
            bad = subprocess.run(
                [str(wrapper), "/bin/sh"], capture_output=True, text=True, check=False
            )
            self.assertEqual(bad.returncode, 65, wrapper)
        self.assertEqual(len(keys), len(MAC_MOBILITY_TRANSPORTS))
        self.assertEqual(len(pins), 4)

    def test_transport_refuses_direct_nonroot_execution_before_reading_a_frame(self):
        self.module.ROOT_UID = os.geteuid() + 1
        with mock.patch.object(self.module, "read_frame") as framed:
            code, _stdout, stderr = self.call(b"")
        self.assertEqual(code, 77)
        self.assertIn(b"root sudo boundary", stderr)
        framed.assert_not_called()

    def test_broker_refusal_or_lost_reply_never_creates_ssh_before_exact_retry(self):
        """The online admission is the last authority check, not decoration.

        A timeout can mean that the broker committed an admission but its reply
        was lost.  The first call must launch no SSH process.  Retrying the
        exact same capability may receive the broker's durable retry receipt,
        after which the idempotent remote endpoint is reached exactly once.
        """
        claims = {
            "schema_version": 1, "provider": "codex", "host": CODEX_MAC, "verb": "get",
            "task_id": TASK_ID, "attempt": 1, "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(self.operands), "payload_sha256": EMPTY_SHA,
            "lease_id": "lease", "lease_owner": "runner",
        }
        token = mint(claims, self.key)
        real_run = subprocess.run
        gate_calls = []

        def run(command, **kwargs):
            if "-Y" in command and "verify" in command:
                return real_run(command, **kwargs)
            gate_calls.append(command)
            return subprocess.CompletedProcess(command, 0, b"ok", b"")

        admitted = mock.Mock(
            side_effect=[
                SystemExit(69),
                {"ok": True, "action": "retry", "receipt": "b" * 64},
            ]
        )
        self.module.broker_admit = admitted
        def control(command, payload, environment):
            gate_calls.append(command)
            return 0

        with mock.patch.object(self.module.subprocess, "run", side_effect=run), mock.patch.object(
            self.module, "run_control", side_effect=control
        ):
            first = self.call(self.frame(token))
            second = self.call(self.frame(token))
        self.assertEqual(first[0], 69)
        self.assertEqual(second[0], 0)
        self.assertEqual(len(gate_calls), 1)
        self.assertEqual(gate_calls[0][0], self.module.GATE)
        self.assertEqual(admitted.call_count, 2)

    def test_online_admission_precedes_the_pinned_ssh_gate(self):
        body = PRO_TRANSPORT.read_text(encoding="utf-8")
        admission = body.index("broker_admit(capability, claims, header)")
        launch = body.index("return run_control(", admission)
        self.assertLess(admission, launch)
        self.assertIn('"op": "remote_admit"', body)
        self.assertIn("token_sha256", body)


class RemoteCapabilityAuthorityTests(TempCase):
    def test_restored_control_mints_identity_accepted_by_exact_endpoint_pin(self):
        from fleet_marshal.authority import Authority

        module, store = self._control_store()
        engine, state = self._running_remote_state()
        request = mint_request(expected_remote_request(state, engine.registry, "status"))
        key, allowed = signing_material(self.root / "restored-authority", CODEX_MAC)
        authority = Authority(
            authority_id="au-" + "a" * 32, key_id="ak-" + "b" * 32,
            epoch=2, instance_id="ai-" + "c" * 32,
            established_at="2026-11-04T00:00:00Z", reason="test restore",
            source="test fixture",
        )
        with mock.patch.object(module, "project", return_value={state.task_id: state}), \
             mock.patch.object(module, "load_authority", return_value=authority):
            token = store.remote_mint(request, engine.registry, {CODEX_MAC: key})
        claims = verify(token, allowed, provider="codex", host=CODEX_MAC, verb="status",
                        operands=request["operands"], payload_sha256=request["payload_sha256"])
        self.assertEqual({name: claims.get(name) for name in authority.claims()}, authority.claims())

        loader = importlib.machinery.SourceFileLoader("restored_endpoint_verifier", str(CAPABILITY_VERIFIER))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        endpoint = importlib.util.module_from_spec(spec)
        loader.exec_module(endpoint)
        # Root-owned floor loading has separate tests; use its parsed shape here
        # so this regression also runs as an unprivileged developer on macOS.
        floor = {"authority_id": authority.authority_id, "key_id": authority.key_id,
                 "epoch": 2, "previous_key_id": None, "retired_key_ids": []}
        with mock.patch.object(endpoint, "read_epoch_floor", return_value=floor):
            endpoint.check_authority_epoch(claims)
            for missing in ("authority_id", "authority_key_id"):
                with self.subTest(missing=missing), self.assertRaises(endpoint.Refused):
                    endpoint.check_authority_epoch({k: v for k, v in claims.items() if k != missing})
            for field, value in (("authority_id", "au-" + "d" * 32),
                                 ("authority_key_id", "ak-" + "e" * 32)):
                with self.subTest(wrong=field), self.assertRaises(endpoint.Refused):
                    endpoint.check_authority_epoch({**claims, field: value})

    def test_remote_transport_does_not_copy_unrelated_task_history(self):
        module, store = self._control_store()
        engine, state = self._running_remote_state()
        request = mint_request(expected_remote_request(state, engine.registry, "status"))
        key, _ = signing_material(self.root / "single-task-signing", CODEX_MAC)
        other = replace(state, task_id="task-00000000-0000-4000-8000-000000000001")
        projection = {state.task_id: state, other.task_id: other}
        with mock.patch.object(module, "project", return_value=projection) as projected, \
             mock.patch.object(module.copy, "deepcopy", wraps=module.copy.deepcopy) as copies:
            token = store.remote_mint(request, engine.registry, {CODEX_MAC: key})
            claims = module.remote_token_claims(token)
            admission = {**request, "jti": claims["jti"], "token_sha256": sha256(token.encode("ascii"))}
            self.assertEqual(store.remote_admit(admission, engine.registry)["action"], "admit")
            self.assertEqual(store.remote_admit(admission, engine.registry)["action"], "retry")
            projected.assert_called()
            self.assertFalse(any(call.args[0] is projection or call.args[0] is other
                                 for call in copies.call_args_list))

    def test_large_patch_range_mints_and_verifies_exact_task_and_offset(self):
        module, store = self._control_store()
        engine, state = self._running_remote_state()
        request = mint_request(expected_remote_request(state, engine.registry, "chunk"))
        request["operands"].extend(["patch", str(64 * 1024 * 1024 + 1), "4194304"])
        key, allowed = signing_material(self.root / "large-range-signing", CODEX_MAC)
        with mock.patch.object(module, "project", return_value={state.task_id: state}):
            token = store.remote_mint(request, engine.registry, {CODEX_MAC: key})
            oversized = {**request, "operands": [*request["operands"][:-1], "4194305"]}
            with self.assertRaisesRegex(AiLinkError, "chunk capability range is outside its bound"):
                store.remote_mint(oversized, engine.registry, {CODEX_MAC: key})
            changed_task = {**request, "operands": list(request["operands"])}
            changed_task["operands"][1] = "task-00000000-0000-4000-8000-000000000001"
            with self.assertRaises(AiLinkError):
                store.remote_mint(changed_task, engine.registry, {CODEX_MAC: key})
        claims = verify(token, allowed, provider="codex", host=CODEX_MAC, verb="chunk",
                        operands=request["operands"], payload_sha256=request["payload_sha256"])
        self.assertEqual(claims["task_id"], state.task_id)
        changed_offset = list(request["operands"])
        changed_offset[-2] = str(64 * 1024 * 1024 + 2)
        with self.assertRaises(AiLinkError):
            verify(token, allowed, provider="codex", host=CODEX_MAC, verb="chunk",
                   operands=changed_offset, payload_sha256=request["payload_sha256"])

    def _control_store(self):
        path = PACKAGE_ROOT / "install" / "controld.py"
        loader = importlib.machinery.SourceFileLoader(
            f"fleet_marshal_admission_broker_{id(self)}", str(path)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        store = module.ControlStore(self.root / "admission.sqlite3")
        self.addCleanup(store.close)
        return module, store

    def _running_remote_state(self):
        engine = self.engine(executor_id="scheduler-a")
        state = self.claimed(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=CODEX_MAC, memory_policy="clean",
        )
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        from fleet_marshal.memory import MemoryResult
        memory = MemoryResult("clean", "disabled", "none", "policy clean")
        engine._record_memory(state, memory)
        state = engine.task(state.task_id)
        engine._start_execution(
            state, engine.plan_for(state, memory), type("E", (), {"name": "fake"})()
        )
        state = engine.task(state.task_id)
        engine._append(
            state.task_id,
            "session_started",
            {
                "adapter": "heavy-codex", "session_id": state.task_id,
                "workdir": "demo", "plan_sha256": state.lease["plan_sha256"],
                "executor": "fake",
            },
            "session:admission",
        )
        return engine, engine.task(state.task_id)

    def _minted_admission(self, *, state=None, verb="start"):
        module, store = self._control_store()
        engine, current = self._running_remote_state() if state is None else state
        expected = expected_remote_request(current, engine.registry, verb)
        request = mint_request(expected)
        key, allowed = signing_material(self.root / f"authority-{verb}", CODEX_MAC)
        with mock.patch.object(module, "project", return_value={current.task_id: current}):
            token = store.remote_mint(request, engine.registry, {CODEX_MAC: key})
        claims = verify(
            token, allowed, provider="codex", host=CODEX_MAC, verb=verb,
            operands=request["operands"], payload_sha256=request["payload_sha256"],
        )
        admission = {
            "jti": claims["jti"], "token_sha256": sha256(token.encode("ascii")),
            **request,
        }
        return module, store, engine, current, token, claims, admission

    def test_broker_derives_and_signs_the_fence_without_a_client_ledger_projection(self):
        path = PACKAGE_ROOT / "install" / "controld.py"
        loader = importlib.machinery.SourceFileLoader("fleet_marshal_remote_broker", str(path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        store = module.ControlStore(self.root / "control.sqlite3")
        self.addCleanup(store.close)
        proposed = {
            "provider": "codex", "host": CODEX_MAC, "verb": "get",
            "task_id": TASK_ID, "attempt": 1,
            "operands": ["demo", TASK_ID, "1", PAYLOAD_SHA],
            "payload_sha256": EMPTY_SHA,
        }
        authoritative = SimpleNamespace(
            task_id=TASK_ID, packet={"delegation_authority": None}
        )
        claims = {
            "schema_version": 1, "provider": "codex", "host": CODEX_MAC,
            "verb": "get", "task_id": TASK_ID, "attempt": 1,
            "packet_sha256": "f" * 64,
            "operands_sha256": hash_object(proposed["operands"]),
            "payload_sha256": EMPTY_SHA, "lease_id": "server-lease",
            "lease_owner": "scheduler-a",
        }
        key = self.root / f"{CODEX_MAC}.ed25519"
        key.write_text("test fixture", encoding="ascii")
        with (
            mock.patch.object(store, "_records_unlocked", side_effect=lambda **kw: (r for r in [{"seq": 1}])),
            mock.patch.object(module, "project", return_value={TASK_ID: authoritative}),
            mock.patch.object(module, "validate_mint_request", return_value=claims) as validate,
            mock.patch.object(module, "mint_remote_capability", return_value="signed.token") as sign,
            mock.patch.object(
                module,
                "remote_token_claims",
                side_effect=lambda _token: {
                    **sign.call_args.args[0], "issued_at": 1,
                    "expires_at": 4102444800,
                },
            ),
        ):
            self.assertEqual(
                store.remote_mint(proposed, object(), {CODEX_MAC: key}), "signed.token"
            )
        # The fourth argument is the running topology, passed so the mint
        # reprojects inventory and node lifecycle inside the store lock.
        validate.assert_called_once_with(
            proposed,
            authoritative,
            mock.ANY,
            None,
            managed_agent_capability=None,
        )
        signed_claims = sign.call_args.args[0]
        self.assertEqual(sign.call_args.args[1], key)
        self.assertEqual({key: signed_claims[key] for key in claims}, claims)
        self.assertRegex(signed_claims["jti"], r"^[0-9a-f]{64}$")
        self.assertNotIn("lease_id", proposed)
        self.assertNotIn("lease_owner", proposed)

    def test_managed_pro_remote_mint_hashes_the_exact_token_bearing_launch(self):
        module, store = self._control_store()
        engine, current = self._running_remote_state()
        current.packet["delegation_authority"] = root_grant(
            task_id=current.task_id,
            origin="owner",
            repo=current.repo,
            repo_identity=current.packet["repo_identity"],
            scope=current.packet["scope"],
        )
        agent_key = b"managed-endpoint-test-key-material"
        with mock.patch.object(
            module, "project", return_value={current.task_id: current}
        ):
            capability = store.agent_mint(
                {
                    "task_id": current.task_id,
                    "packet_sha256": current.packet_sha256,
                    "attempt": current.attempt,
                    "session_nonce": sha256(b"managed-mac-live-canary"),
                },
                key=agent_key,
            )
        prompt = execution_payload(current, "codex")
        launch = CodexProAdapter.launch_payload(
            prompt,
            task_id=current.task_id,
            attempt=current.attempt,
            agent_capability=capability,
        )
        expected = expected_remote_request(
            current,
            engine.registry,
            "start",
            managed_agent_capability=capability,
        )
        request = mint_request(expected)
        signing_key, allowed = signing_material(
            self.root / "managed-mac-authority", CODEX_MAC
        )
        with mock.patch.object(
            module, "project", return_value={current.task_id: current}
        ):
            token = store.remote_mint(
                request, engine.registry, {CODEX_MAC: signing_key}
            )
        claims = verify(
            token,
            allowed,
            provider="codex",
            host=CODEX_MAC,
            verb="start",
            operands=request["operands"],
            payload_sha256=request["payload_sha256"],
        )
        self.assertEqual(request["payload_sha256"], sha256(launch))
        self.assertEqual(request["operands"][3], sha256(launch))
        self.assertEqual(claims["payload_sha256"], sha256(launch))

    def test_pro_service_replay_survives_family_key_rotation(self):
        from fleet_marshal.broker import BrokerBackend
        from fleet_marshal.errors import ForbiddenError

        module, store = self._control_store()
        engine, live = self._running_remote_state()
        live.packet["delegation_authority"] = root_grant(
            task_id=live.task_id, origin="owner", repo=live.repo,
            repo_identity=live.packet["repo_identity"], scope=live.packet["scope"],
        )
        states = {live.task_id: live}
        mint_request_data = {"task_id": live.task_id, "session_nonce": "a" * 64}
        principal = f"codex@{CODEX_MAC}"
        old_key, new_key = b"o" * 32, b"n" * 32
        signing_key, allowed = signing_material(self.root / "service-signing", CODEX_MAC)
        keys = {CODEX_MAC: signing_key}

        def broker_call(frame):
            self.assertEqual(frame["op"], "pro_service_digest")
            return {"digest": store.pro_service_digest(frame["request"], engine.registry)}

        def mint_service(state, command, verb):
            expected = expected_remote_request(
                state, engine.registry, verb, managed_agent_capability=old_token,
            )
            request = mint_request(expected)
            self.assertEqual(list(command.argv[-4:]), request["operands"])
            self.assertEqual(request["operands"][3], launch_digest)
            signed = store.remote_mint(request, engine.registry, keys)
            claims = verify(signed, allowed, provider="codex", host=CODEX_MAC, verb=verb,
                            operands=request["operands"], payload_sha256=EMPTY_SHA)
            frame = {**request, "jti": claims["jti"],
                     "token_sha256": sha256(signed.encode("ascii"))}
            self.assertEqual(store.remote_admit(frame, engine.registry)["action"], "admit")
            with self.assertRaises(AiLinkError):
                verify(signed, allowed, provider="codex", host=CODEX_MAC, verb="get",
                       operands=request["operands"], payload_sha256=EMPTY_SHA)
            with self.assertRaises(AiLinkError):
                verify(signed, allowed, provider="codex", host=CODEX_MAC, verb=verb,
                       operands=[*request["operands"][:2], "2", launch_digest],
                       payload_sha256=EMPTY_SHA)
            return claims, frame

        engine.control = BrokerBackend(self.root / "unused.sock")
        with mock.patch.object(store, "_projection_unlocked", return_value=states), \
             mock.patch.object(engine.control, "_call", side_effect=broker_call):
            old_token = store.agent_mint(mint_request_data, key=old_key)
            launch_digest = sha256(execution_payload(live, "codex", managed_agent_capability=old_token))
            live.prompt_accepted = True
            live.prompt_acceptance = {"delivery_id": hash_object({
                "task_id": live.task_id, "attempt": live.attempt,
                "session_id": live.task_id, "payload_sha256": launch_digest,
            })}
            for read_only in (False, True):
                with self.assertRaisesRegex(ForbiddenError, "signature is invalid"):
                    store.verify_agent_token(old_token, new_key, principal=principal, read_only=read_only)
            with self.assertRaisesRegex(ForbiddenError, "signature is invalid"):
                store.agent_mint(mint_request_data, key=new_key)
            for verb in ("cleanup", "cancel", "start", "get"):
                with self.subTest(verb=verb), self.assertRaises(AiLinkError):
                    engine.control.pro_service_digest(live.task_id, live.attempt, verb)

            cancelled_request = engine.cancel(live.task_id, "operator requested stop")
            cancelling = replace(cancelled_request, packet=live.packet, prompt_accepted=True,
                                 prompt_acceptance=live.prompt_acceptance)
            states[live.task_id] = cancelling
            with self.assertRaises(AiLinkError):
                engine.control.pro_service_digest(live.task_id, live.attempt, "cleanup")
            cancel_receipt = {}

            def cancel_attempt(command):
                _, frame = mint_service(cancelling, command, "cancel")
                cancel_receipt.update(frame)
                return CommandOutcome(0, b'{"state":"done"}')

            executor = mock.Mock()
            executor.run.side_effect = cancel_attempt
            self.assertEqual(engine.reconcile_cancel(live.task_id, executor).status, "cancelled")
            executor.run.assert_called_once()

            terminal = replace(
                live, status="failed", lease=None, terminal_cleanup={
                    "state": "pending", "attempt": live.attempt, "session_id": live.task_id,
                    "worktree": "demo", "terminal_status": "failed", "lane": live.lane,
                },
            )
            states[live.task_id] = terminal
            with self.assertRaises(AiLinkError):
                store.remote_admit(cancel_receipt, engine.registry)
            with self.assertRaises(ForbiddenError):
                engine.control.pro_service_digest(live.task_id, live.attempt + 1, "cleanup")
            with self.assertRaises(ForbiddenError):
                engine.control.pro_service_digest(TASK_ID, live.attempt, "cleanup")
            with self.assertRaisesRegex(ForbiddenError, "signature is invalid"):
                store.agent_mint({**mint_request_data, "existing_only": True}, key=new_key)

            command = engine._verified_node_cleanup_command(terminal)
            claims, cleanup_frame = mint_service(terminal, command, "cleanup")
            self.assertNotIn("salvage", claims)
            salvage = replace(terminal, terminal_cleanup={**terminal.terminal_cleanup, "salvage": True})
            states[live.task_id] = salvage
            with self.assertRaisesRegex(ValueError, "salvage was revoked"):
                store.remote_admit(cleanup_frame, engine.registry)
            claims, _ = mint_service(salvage, engine._verified_node_cleanup_command(salvage), "cleanup")
            self.assertIs(claims["salvage"], True)
            self.assertEqual(store._managed_remote_agent_capability(salvage), old_token)

    def test_managed_pro_preflight_precedes_the_agent_capability(self):
        module, store = self._control_store()
        engine = self.engine(executor_id="scheduler-a")
        current = self.submit(
            engine,
            mode="review",
            target_agent="codex",
            target_host=CODEX_MAC,
            source_host=CODEX_MAC,
            memory_policy="clean",
        ).task
        current.packet["delegation_authority"] = root_grant(
            task_id=current.task_id,
            origin="owner",
            repo=current.repo,
            repo_identity=current.packet["repo_identity"],
            scope=current.packet["scope"],
        )
        expected = expected_remote_request(current, engine.registry, "preflight")
        request = mint_request(expected)
        signing_key, allowed = signing_material(
            self.root / "managed-mac-preflight-authority", CODEX_MAC
        )
        with mock.patch.object(
            module, "project", return_value={current.task_id: current}
        ):
            token = store.remote_mint(
                request, engine.registry, {CODEX_MAC: signing_key}
            )
        claims = verify(
            token,
            allowed,
            provider="codex",
            host=CODEX_MAC,
            verb="preflight",
            operands=request["operands"],
            payload_sha256=request["payload_sha256"],
        )
        self.assertEqual(claims["payload_sha256"], EMPTY_SHA)
        self.assertEqual(claims["attempt"], 1)

    def test_unconsumed_token_is_revoked_immediately_by_cancel(self):
        module, store, engine, state, _token, claims, admission = self._minted_admission()
        cancelled = replace(state, status="cancelling", lease=None)
        with (
            mock.patch.object(store, "agent_state", return_value=cancelled),
            self.assertRaisesRegex(Exception, "not allowed while the task is cancelling"),
        ):
            store.remote_admit(admission, engine.registry)
        row = store.connection.execute(
            "SELECT state, receipt FROM remote_admissions WHERE jti=?", (claims["jti"],)
        ).fetchone()
        self.assertEqual(row, ("minted", None))

    def test_unconsumed_token_is_revoked_immediately_after_lease_reclaim(self):
        module, store, engine, state, _token, claims, admission = self._minted_admission()
        reclaimed = replace(
            state,
            lease={**state.lease, "lease_id": "c" * 64, "lease_owner": "scheduler-b"},
        )
        with (
            mock.patch.object(store, "agent_state", return_value=reclaimed),
            self.assertRaisesRegex(ValueError, "lease_id was revoked"),
        ):
            store.remote_admit(admission, engine.registry)
        self.assertNotEqual(claims["lease_id"], reclaimed.lease["lease_id"])

    def test_expired_admission_is_refused_before_state_or_ssh_can_be_consulted(self):
        module, store, engine, state, _token, claims, admission = self._minted_admission()
        projected = mock.Mock(return_value={state.task_id: state})
        with (
            mock.patch.object(module, "project", projected),
            mock.patch.object(module.time, "time", return_value=claims["expires_at"] + 1),
            self.assertRaisesRegex(ValueError, "expired"),
        ):
            store.remote_admit(admission, engine.registry)
        projected.assert_not_called()

    def test_admission_is_single_use_with_an_exact_lost_reply_receipt(self):
        module, store, engine, state, token, claims, admission = self._minted_admission()
        with mock.patch.object(module, "project", return_value={state.task_id: state}):
            first = store.remote_admit(admission, engine.registry)
        self.assertEqual(first["action"], "admit")
        # Simulate a committed admission whose response was lost. Even after a
        # cancellation wins later, the exact same token/frame recovers the one
        # durable receipt rather than consuming a second start capability.
        cancelled = replace(state, status="cancelling", lease=None)
        with mock.patch.object(module, "project", return_value={state.task_id: cancelled}):
            retried = store.remote_admit(admission, engine.registry)
        self.assertEqual(retried, {**first, "action": "retry"})
        self.assertEqual(
            store.connection.execute(
                "SELECT COUNT(*) FROM remote_admissions WHERE token_sha256=? AND state='admitted'",
                (sha256(token.encode("ascii")),),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(token_claims(token)["jti"], claims["jti"])

    def test_admission_rejects_replay_mutation_wrong_task_attempt_and_token(self):
        module, store, engine, state, _token, _claims, admission = self._minted_admission()
        mutations = (
            {"jti": "d" * 64},
            {"token_sha256": "0" * 64},
            {"task_id": "task-11111111-1111-4111-8111-111111111111"},
            {"attempt": admission["attempt"] + 1},
            {"operands": ["other-project", *admission["operands"][1:]]},
            {"payload_sha256": "1" * 64},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), mock.patch.object(
                module, "project", return_value={state.task_id: state}
            ), self.assertRaises(ValueError):
                store.remote_admit({**admission, **mutation}, engine.registry)

    def test_only_root_boundary_can_admit_while_runner_can_only_mint(self):
        broker = (PACKAGE_ROOT / "install" / "controld.py").read_text(encoding="utf-8")
        mint_branch = broker.split('elif operation == "remote_mint":', 1)[1].split(
            'elif operation == "remote_admit":', 1
        )[0]
        admit_branch = broker.split('elif operation == "remote_admit":', 1)[1].split(
            'else:\n                    response = {"ok": False', 1
        )[0]
        self.assertIn('if role != "runner"', mint_branch)
        self.assertIn('if role != "boundary"', admit_branch)
        self.assertIn("store.remote_admit", admit_branch)

    def test_preflight_is_rederived_and_wrong_host_attempt_or_project_is_refused(self):
        engine = self.engine()
        state = self.submit(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=CODEX_MAC, memory_policy="clean",
        ).task
        expected = expected_remote_request(state, engine.registry, "preflight")
        request = mint_request(expected)
        validate_mint_request(request, state, engine.registry)
        for mutation in (
            {"host": CODEX_LINUX}, {"provider": "grok"}, {"attempt": 2},
            {"operands": ["other", *expected["operands"][1:]]},
        ):
            with self.assertRaises(Exception):
                validate_mint_request({**request, **mutation}, state, engine.registry)

    def test_import_base_mint_requires_exact_delegated_authority(self):
        engine = self.engine()
        authorized = self.submit(
            engine,
            mode="review",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
            memory_policy="clean",
            delegation_origin="standing-policy",
            inherited_authorize_request_id="delegate:remote-import-authority",
        ).task
        digest = "d" * 64
        expected = expected_remote_request(authorized, engine.registry, "import-base")
        request = mint_request(expected)
        request["operands"] = [*request["operands"], "4096", digest]
        request["payload_sha256"] = digest
        claims = validate_mint_request(request, authorized, engine.registry)
        self.assertEqual(claims["verb"], "import-base")
        self.assertEqual(claims["payload_sha256"], digest)

        incremental_request = {**request}
        incremental_request["operands"] = [
            *expected["operands"], "c" * 40, "4096", digest,
        ]
        incremental_claims = validate_mint_request(
            incremental_request, authorized, engine.registry
        )
        self.assertEqual(
            incremental_claims["operands_sha256"],
            hash_object([*expected["operands"], "c" * 40, "4096", digest]),
        )
        malformed_incremental = {
            **incremental_request,
            "operands": [*expected["operands"], "not-a-sha", "4096", digest],
        }
        with self.assertRaisesRegex(AiLinkError, "have SHA is malformed"):
            validate_mint_request(malformed_incremental, authorized, engine.registry)

        legacy = self.submit(
            engine, mode="implement", source_agent="claude", source_host=COORDINATOR,
            target_agent="codex", target_host=CODEX_MAC, preflight_host=COORDINATOR,
            delegate_authorize_request_id="delegate:legacy-remote-import",
        ).task
        legacy_request = mint_request(expected_remote_request(
            legacy, engine.registry, "import-base",
        ))
        legacy_request["operands"] += ["4096", digest]
        legacy_request["payload_sha256"] = digest
        self.assertEqual(
            validate_mint_request(legacy_request, legacy, engine.registry)["verb"],
            "import-base",
        )

        unauthorized = self.submit(
            engine,
            mode="implement",
            source_agent="claude",
            source_host=COORDINATOR,
            target_agent="codex",
            target_host=CODEX_MAC,
            preflight_host=COORDINATOR,
        ).task
        other = expected_remote_request(unauthorized, engine.registry, "import-base")
        refused = mint_request(other)
        refused["operands"] = [*refused["operands"], "4096", digest]
        refused["payload_sha256"] = digest
        with self.assertRaisesRegex(Exception, "authorized delegated preflight"):
            validate_mint_request(refused, unauthorized, engine.registry)

        tampered = {**request, "operands": list(request["operands"])}
        tampered["operands"][4] = "f" * 40
        with self.assertRaisesRegex(Exception, "operands"):
            validate_mint_request(tampered, authorized, engine.registry)

    def test_linux_grok_lane_has_no_signing_authority(self):
        if GROK_LINUX_ENDPOINT is None:
            self.skipTest("profile has no Linux Grok endpoint")
        engine = self.engine()
        state = self.submit(
            engine, mode="review", target_agent="grok", target_host=CODEX_LINUX,
            source_host=COORDINATOR, memory_policy="clean",
        ).task
        with self.assertRaisesRegex(AiLinkError, rf"{re.escape(GROK_LINUX_ENDPOINT)}.*not served"):
            expected_remote_request(state, engine.registry, "preflight")

    def test_cancel_and_terminal_cleanup_use_no_resurrected_lease(self):
        engine = self.engine(executor_id="scheduler-a")
        state = self.claimed(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=CODEX_MAC, memory_policy="clean",
        )
        session = {
            "adapter": "heavy-codex", "session_id": state.task_id,
            "workdir": "demo", "plan_sha256": "e" * 64, "executor": "runner-a",
        }
        for status, verb in (("cancelling", "cancel"), ("completed", "cleanup"),
                             ("failed", "cleanup"), ("cancelled", "cleanup")):
            projected = replace(state, status=status, lease=None, session=session)
            if verb == "cancel":
                projected.cancellation = {"attempt": state.attempt}
            else:
                projected.terminal_cleanup = {
                    "state": "pending", "attempt": state.attempt, "session_id": state.task_id,
                    "worktree": session["workdir"], "terminal_status": status, "lane": state.lane,
                }
            expected = expected_remote_request(projected, engine.registry, verb)
            self.assertIsNone(expected["lease_id"])
            claims = validate_mint_request(
                mint_request(expected), projected, engine.registry
            )
            self.assertIsNone(claims["lease_id"])
            with self.assertRaisesRegex(Exception, "malformed"):
                validate_mint_request(
                    {**mint_request(expected), "lease_id": session["plan_sha256"]},
                    projected,
                    engine.registry,
                )

    def test_client_never_downloads_or_projects_the_ledger_to_mint(self):
        body = REMOTE.read_text(encoding="utf-8")
        self.assertNotIn('"op": "read"', body)
        self.assertNotIn("projected_fence", body)
        self.assertNotIn("since", body)
        self.assertNotIn("lease_id", body)

    def test_presession_cleanup_authority_requires_exact_pending_request(self):
        engine = self.engine()
        state = self.claimed(engine, mode='review', target_agent='codex',
            target_host=CODEX_MAC, source_host=CODEX_MAC, memory_policy='clean')
        for status in ('failed', 'cancelled'):
            cleanup = dict(state='pending', attempt=state.attempt, session_id=state.task_id, lane=state.lane,
                           worktree=state.repo, terminal_status=status)
            projected = replace(state, status=status, lease=None, session=None, terminal_cleanup=cleanup)
            request = mint_request(expected_remote_request(projected, engine.registry, 'cleanup'))
            self.assertEqual(validate_mint_request(request, projected, engine.registry)['verb'], 'cleanup')
            for field, value in (('state', 'completed'), ('attempt', 0),
                                 ('worktree', 'foreign'), ('session_id', 'foreign'),
                                 ('terminal_status', 'completed')):
                wrong = replace(projected, terminal_cleanup={**cleanup, field: value})
                with self.subTest(status=status, field=field), self.assertRaises(AiLinkError):
                    validate_mint_request(request, wrong, engine.registry)
            for verb in ('start', 'status', 'get', 'manifest', 'cancel'):
                live = replace(projected, status='cancelling' if verb == 'cancel' else 'running')
                with self.subTest(verb=verb), self.assertRaises(AiLinkError):
                    validate_mint_request(mint_request(expected_remote_request(live, engine.registry, verb)),
                                          live, engine.registry)

    def test_every_remote_verb_and_path_is_rederived_not_trusted_from_the_runner(self):
        engine = self.engine(executor_id="scheduler-a")
        state = self.claimed(
            engine, mode="implement", target_agent="codex", target_host=CODEX_MAC,
            source_host=CODEX_MAC, memory_policy="clean",
        )
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        from fleet_marshal.memory import MemoryResult
        memory = MemoryResult("clean", "disabled", "none", "policy clean")
        engine._record_memory(state, memory)
        state = engine.task(state.task_id)
        engine._start_execution(
            state, engine.plan_for(state, memory), type("E", (), {"name": "fake"})()
        )
        state = engine.task(state.task_id)
        for verb in ("prepare", "start", "status", "get"):
            expected = expected_remote_request(state, engine.registry, verb)
            request = mint_request(expected)
            if verb == "start":
                with self.assertRaisesRegex(Exception, "endpoint binding"):
                    validate_mint_request(request, state, engine.registry)
                continue
            if verb in {"status", "get"}:
                with self.assertRaisesRegex(Exception, "endpoint binding"):
                    validate_mint_request(request, state, engine.registry)
                continue
            validate_mint_request(request, state, engine.registry)
            mutated = list(request["operands"])
            mutated[0] = "other-project"
            with self.assertRaisesRegex(Exception, "operands"):
                validate_mint_request({**request, "operands": mutated}, state, engine.registry)

    def test_start_claims_the_server_derived_current_lease_and_exact_endpoint(self):
        moment = dt.datetime(2026, 8, 13, 1, 0, tzinfo=dt.timezone.utc)
        engine = self.engine(executor_id="scheduler-a", clock=lambda: moment)
        state = self.claimed(
            engine, mode="review", target_agent="codex", target_host=CODEX_MAC,
            source_host=CODEX_MAC, memory_policy="clean",
        )
        engine._execution_tokens[state.task_id] = (
            str(state.lease["lease_id"]), str(state.lease["lease_owner"])
        )
        from fleet_marshal.memory import MemoryResult
        memory = MemoryResult("clean", "disabled", "none", "policy clean")
        engine._record_memory(state, memory)
        state = engine.task(state.task_id)
        engine._start_execution(
            state, engine.plan_for(state, memory), type("E", (), {"name": "fake"})()
        )
        state = engine.task(state.task_id)
        expected = expected_remote_request(state, engine.registry, "start")
        request = mint_request(expected)
        with self.assertRaisesRegex(Exception, "endpoint binding"):
            validate_mint_request(request, state, engine.registry)
        engine._append(
            state.task_id, "session_started",
            {"adapter": "heavy-codex", "session_id": state.task_id,
             "workdir": "demo", "plan_sha256": state.lease["plan_sha256"], "executor": "fake"},
            "session:test",
        )
        state = engine.task(state.task_id)
        expected = expected_remote_request(state, engine.registry, "start")
        request = mint_request(expected)
        claims = validate_mint_request(request, state, engine.registry)
        self.assertEqual(claims["lease_id"], state.lease["lease_id"])
        old_lease = claims["lease_id"]
        with self.assertRaisesRegex(Exception, "malformed"):
            validate_mint_request({**request, "lease_id": "old-lease"}, state, engine.registry)

        later = self.engine(
            executor_id="scheduler-b", clock=lambda: moment + dt.timedelta(hours=2)
        )
        later.reap()
        reclaimed = later.claim(lane_for("codex", CODEX_MAC), task_id=state.task_id)
        self.assertNotEqual(reclaimed.lease["lease_id"], old_lease)
        later._execution_tokens[reclaimed.task_id] = (
            str(reclaimed.lease["lease_id"]), str(reclaimed.lease["lease_owner"])
        )
        later._start_execution(
            reclaimed, later.plan_for(reclaimed, memory), type("E", (), {"name": "fake"})()
        )
        reclaimed = later.task(reclaimed.task_id)
        current = expected_remote_request(reclaimed, later.registry, "start")
        current_claims = validate_mint_request(
            mint_request(current), reclaimed, later.registry
        )
        self.assertEqual(current_claims["lease_id"], reclaimed.lease["lease_id"])
        self.assertNotEqual(current_claims["lease_id"], old_lease)


class EndpointSourceTests(unittest.TestCase):
    """Structural guarantees the endpoint scripts must keep."""

    def endpoints(self) -> list[Path]:
        return list(SHIPPED_ENDPOINTS)

    def test_test_codex_endpoint_binds_the_fixture_capacity_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            endpoint = install_test_codex_endpoint(root, root / "verifier")
            profile = json.loads(endpoint.with_suffix(".json").read_text())
            self.assertEqual(profile["capacity_helper"], str(root / "codex-provider-capacity"))
            self.assertTrue(os.access(profile["capacity_helper"], os.X_OK))

    def test_the_endpoints_exist_and_are_executable(self):
        for path in self.endpoints():
            self.assertTrue(path.is_file(), path)
            self.assertTrue(os.access(path, os.X_OK), path)

    def test_no_endpoint_evaluates_caller_supplied_text(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            for forbidden in ("eval ", "eval\t", "bash -c", "sh -c", '$(cat "$packet")'):
                self.assertNotIn(forbidden, body, f"{path.name}: {forbidden}")
            # The packet only ever reaches the provider through a redirect.
            self.assertIn('< "$packet"', body, path.name)

    def test_every_endpoint_validates_its_task_id(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("valid_task_id()", body, path.name)
            self.assertRegex(body, r"task-\[0-9a-f\]\{8\}", path.name)

    def test_the_codex_endpoint_never_merges_pushes_or_deletes_a_branch(self):
        body = CODEX_ENDPOINT.read_text(encoding="utf-8")
        for forbidden in ("git push", "git merge", "git rebase", "git cherry-pick", "branch -D", "reset --hard"):
            self.assertNotIn(forbidden, body, forbidden)
        # The worktree may be removed; the branch that carries commits may not.
        self.assertIn("worktree remove", body)
        self.assertIn("branch_kept", body)

    def test_the_endpoints_persist_before_they_return(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("meta.json", body, path.name)
            # Metadata is fsynced and renamed, and the directory entry is
            # fsynced too: a crash must leave no result rather than a result
            # whose bytes and hashes disagree.
            self.assertIn("os.replace(source, target)", body, path.name)
            self.assertIn("os.fsync(directory)", body, path.name)
            self.assertIn("get", body, path.name)

    def test_the_endpoints_survive_the_transport_dying(self):
        """SIGHUP must not kill the run or, worse, only the finalizer."""
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("trap '' HUP", body, path.name)
            self.assertNotIn("trap 'rm -rf \"$lock_dir\"' EXIT HUP", body, path.name)
        # macOS has no setsid(1). The Codex start worker must leave sshd's
        # process group through Python before it waits for the provider.
        codex = CODEX_ENDPOINT.read_text(encoding="utf-8")
        start = codex.split("  start)", 1)[1].split("  status)", 1)[0]
        self.assertIn("os.setsid()", codex)
        self.assertIn("spawn_detached_start", start)
        self.assertLess(start.index("trap '' HUP"), start.index("spawn_detached_start"))
        self.assertLess(start.index("acceptance.json"), start.index("launch_codex_session"))
        self.assertIn("cat \"$directory/acceptance.json\"", start)
        self.assertNotIn("wait \"$child\"; rc=$?\n    cat \"$directory/meta.json\"", start)

    def test_detached_codex_worker_keeps_only_the_validated_package_root(self):
        body = CODEX_ENDPOINT.read_text(encoding="utf-8")
        detached = body.split("spawn_detached_start()", 1)[1].split("\nPY\n}", 1)[0]
        self.assertIn("ai_link_package_root=/usr/local/lib/ai-link", body)
        self.assertIn('export AI_LINK_PACKAGE_ROOT="$ai_link_package_root"', body)
        self.assertIn('"AI_LINK_PACKAGE_ROOT",', detached)
        self.assertNotIn("PYTHONPATH", detached)

    def test_the_endpoints_read_a_forced_command_argv(self):
        """With command=... in authorized_keys, argv arrives in the environment."""
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("SSH_ORIGINAL_COMMAND", body, path.name)
            self.assertIn("refusing an unexpected token", body, path.name)

    def test_the_endpoints_reclaim_only_a_dead_lock(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("kill -0", body, path.name)
            if path == CODEX_ENDPOINT:
                self.assertIn("fcntl.LOCK_EX", body)
                self.assertIn("existing_owner_alive", body)
                self.assertIn("os.rename(lock_dir, stale)", body)
            else:
                self.assertIn("already running (pid", body, path.name)

    def test_the_endpoints_bound_packet_and_output_size(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("max_packet_bytes=524288", body, path.name)
            self.assertIn("max_output_bytes=", body, path.name)
            self.assertIn("contains_secret", body, path.name)

    def test_the_endpoints_kill_the_whole_process_group_on_timeout(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("setsid", body, path.name)
            self.assertIn('kill -KILL -"$child"', body, path.name)
        codex = CODEX_ENDPOINT.read_text(encoding="utf-8")
        start = codex.split("  start)", 1)[1].split("  status)", 1)[0]
        self.assertIn("wait_for_process_group", start)
        self.assertLess(
            start.index('wait_for_process_group "$child"'),
            start.index('> "$directory/child.pid"'),
            "a provider PID is not a usable group fence before PGID == PID",
        )

    def test_the_endpoints_take_a_single_job_lock(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            if path == CODEX_ENDPOINT:
                self.assertIn("fcntl.flock(guard, fcntl.LOCK_EX)", body)
                self.assertIn("os.mkdir(lock_dir, 0o700)", body)
            else:
                self.assertIn('mkdir "$lock_dir"', body, path.name)

    def test_no_endpoint_touches_provider_credentials(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            for forbidden in ("auth.json", ".credentials", "scp ", "rsync "):
                self.assertNotIn(forbidden, body, f"{path.name}: {forbidden}")

    def test_root_owned_codex_boundary_ignores_executor_environment_overrides(self):
        body = CODEX_ENDPOINT.read_text(encoding="utf-8")
        for attacker_controlled in (
            "AI_LINK_CODEX_ROOT", "AI_LINK_CODEX_PROJECTS", "AI_LINK_CODEX_BIN",
            "AI_LINK_RESTORE_BUNDLE", "AI_LINK_CODEX_MODEL", "AI_LINK_CODEX_TIMEOUT",
        ):
            self.assertNotIn(attacker_controlled, body)

    def test_every_non_health_call_is_signed_and_the_token_is_not_logged(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("ai-link-verify-capability", body, path.name)
            self.assertIn('if [[ "$verb" != health ]]', body, path.name)
            for leak in ('echo "$capability"', 'printf \'%s\' "$capability"', "set -x"):
                self.assertNotIn(leak, body, f"{path.name}: {leak}")

    def test_only_the_runner_role_can_ask_the_broker_to_mint(self):
        broker = (PACKAGE_ROOT / "install" / "controld.py").read_text(encoding="utf-8")
        branch = broker.split('elif operation == "remote_mint":', 1)[1].split(
            'else:\n                    response = {"ok": False', 1
        )[0]
        self.assertIn('if role != "runner"', branch)
        self.assertIn("store.remote_mint", branch)
        store_method = broker.split("def remote_mint(", 1)[1].split("def kz_begin(", 1)[0]
        self.assertIn("validate_mint_request", store_method)
        self.assertIn("with self.lock", store_method)

    def test_a_restarted_start_returns_the_existing_result(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn(
                'if [[ -f "$directory/meta.json" ]]',
                body,
                f"{path.name} must be idempotent on a reconnect",
            )

    def test_liveness_is_process_identity_not_a_directory(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            self.assertIn("boot_identity()", body, path.name)
            self.assertIn("process_start_identity()", body, path.name)
            self.assertIn("process_matches()", body, path.name)
            self.assertIn("runtime_alive()", body, path.name)
            self.assertNotIn(
                'elif [[ -d "$directory" ]]; then\n      printf \'{"state":"running"}',
                body,
            )

    def test_every_result_carries_exact_attempt_payload_and_acceptance_token(self):
        for path in self.endpoints():
            body = path.read_text(encoding="utf-8")
            if path == CODEX_ENDPOINT:
                self.assertIn('codex_records.py" readonly-meta', body)
                # test_codex_records checks these fields in the serialized record.
            else:
                self.assertIn('"attempt":%d', body, path.name)
                self.assertIn('"payload_sha256":%s', body, path.name)
                self.assertIn('"acceptance_token":%s', body, path.name)
            self.assertIn("acceptance.json", body, path.name)


class TerminalSnapshotPublicationTests(TempCase):
    """Exercise the embedded terminal-freeze program, not just shell syntax."""

    @staticmethod
    def transfer_script() -> str:
        body = CODEX_ENDPOINT.read_text(encoding="utf-8")
        return body.split("write_transfer_manifest() {", 1)[1].split(
            "<<'PY'\n", 1
        )[1].split("\nPY\n}", 1)[0]

    def seed_terminal(
        self,
        name: str,
        *,
        generation: int = 1,
        optional_files: tuple[str, ...] = (),
    ) -> Path:
        directory = self.root / name
        directory.mkdir()
        (directory / "meta.json").write_text(
            json.dumps(
                {
                    "task_id": TASK_ID,
                    "attempt": int(ATTEMPT),
                    "payload_sha256": PAYLOAD_SHA,
                    "generation": generation,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )
        (directory / "final.txt").write_bytes(b"terminal bytes\n" * 17)
        payloads = {
            "patch": ("result.patch", b"diff --git a/a b/a\n" + b"+bounded patch\n"),
            "agent_result": (
                "agent-result.json",
                json.dumps(
                    {"task_id": TASK_ID, "packet_sha256": PAYLOAD_SHA},
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8") + b"\n",
            ),
        }
        for logical_name in optional_files:
            filename, content = payloads[logical_name]
            (directory / filename).write_bytes(content)
        return directory

    def execute_transfer(
        self, source: str, directory: Path, stdout, *, generation: int = 1
    ) -> None:
        compiled = compile(source, "embedded-write-transfer-manifest.py", "exec")
        with mock.patch.object(
            sys, "argv", [
                "embedded", str(directory), TASK_ID, ATTEMPT, PAYLOAD_SHA,
                str(generation),
            ]
        ), mock.patch.object(sys, "stdout", stdout):
            exec(compiled, {"__name__": "__main__"})

    def run_transfer(
        self, source: str, directory: Path, *, generation: int = 1, timeout: int = 5
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [
                sys.executable, "-c", source, str(directory), TASK_ID,
                ATTEMPT, PAYLOAD_SHA, str(generation),
            ],
            capture_output=True,
            timeout=timeout,
            check=False,
        )

    def test_retry_result_without_metadata_generation_uses_signed_request(self):
        directory = self.seed_terminal("retry-generation")
        path = directory / "meta.json"
        meta = json.loads(path.read_text())
        del meta["generation"]
        path.write_text(json.dumps(meta) + "\n")
        result = self.run_transfer(self.transfer_script(), directory, generation=2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["generation"], 2)
        replay = self.run_transfer(self.transfer_script(), directory, generation=2)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(replay.stdout, result.stdout)
        other = self.run_transfer(self.transfer_script(), directory, generation=1)
        self.assertNotEqual(other.returncode, 0)

    def test_declared_metadata_generation_mismatch_still_refused(self):
        directory = self.seed_terminal("explicit-generation", generation=1)
        result = self.run_transfer(self.transfer_script(), directory, generation=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"terminal metadata generation mismatch", result.stderr)

    def test_embedded_freeze_compiles_executes_full_writes_and_syncs_in_order(self):
        source = self.transfer_script()
        directory = self.seed_terminal("ordered")
        staging = directory / "terminal-1.tmp"
        staging.mkdir()
        (staging / "crash-leftover").write_text("partial", encoding="utf-8")
        frozen = directory / "terminal-1"
        events: list[str] = []
        copied_short_writes = 0
        manifest_short_writes = 0
        original_fsync = os.fsync
        original_fchmod = os.fchmod
        original_rename = os.rename
        original_write = os.write

        def label(descriptor: int) -> str:
            current = os.fstat(descriptor)
            for path in (
                staging / "meta.json",
                staging / "final.txt",
                staging / "manifest.json",
                staging,
                frozen,
                directory,
            ):
                if path.exists() and os.stat(path).st_ino == current.st_ino:
                    return path.name
            return "unknown"

        def observe_fsync(descriptor: int):
            events.append(f"fsync:{label(descriptor)}")
            return original_fsync(descriptor)

        def observe_fchmod(descriptor, mode):
            events.append(f"fchmod:{label(descriptor)}:{mode:o}")
            return original_fchmod(descriptor, mode)

        def observe_rename(source_path, target_path, *args, **kwargs):
            events.append(f"rename:{Path(source_path).name}->{Path(target_path).name}")
            return original_rename(source_path, target_path, *args, **kwargs)

        def short_write(descriptor: int, data):
            nonlocal copied_short_writes, manifest_short_writes
            current = label(descriptor)
            if current == "manifest.json":
                manifest_short_writes += 1
            else:
                copied_short_writes += 1
            return original_write(descriptor, memoryview(data)[:7])

        output = SimpleNamespace(buffer=io.BytesIO())
        with mock.patch.object(os, "fsync", side_effect=observe_fsync), mock.patch.object(
            os, "fchmod", side_effect=observe_fchmod
        ), mock.patch.object(
            os, "rename", side_effect=observe_rename
        ), mock.patch.object(os, "write", side_effect=short_write):
            self.execute_transfer(source, directory, output)

        manifest = json.loads(output.buffer.getvalue())
        self.assertEqual(manifest["task_id"], TASK_ID)
        self.assertEqual((frozen / "final.txt").read_bytes(), (directory / "final.txt").read_bytes())
        self.assertFalse(staging.exists(), "a crashed staging directory is recoverable")
        self.assertGreater(copied_short_writes, 2, "copied files were retried after short writes")
        self.assertGreater(manifest_short_writes, 1, "manifest was retried after short writes")

        copy_fsyncs = [events.index(f"fsync:{name}") for name in ("meta.json", "final.txt")]
        copy_chmods = [events.index(f"fchmod:{name}:400") for name in ("meta.json", "final.txt")]
        manifest_fsync = events.index("fsync:manifest.json")
        staging_fsync = events.index("fsync:terminal-1.tmp")
        renamed = events.index("rename:terminal-1.tmp->terminal-1")
        frozen_chmod = events.index("fchmod:terminal-1:500")
        frozen_fsync = events.index("fsync:terminal-1")
        parent_fsyncs = [index for index, event in enumerate(events) if event == "fsync:ordered"]
        for synced, chmodded in zip(copy_fsyncs, copy_chmods):
            self.assertLess(chmodded, synced)
        self.assertLess(max(copy_fsyncs), manifest_fsync)
        self.assertLess(manifest_fsync, staging_fsync)
        self.assertLess(staging_fsync, renamed)
        self.assertLess(renamed, frozen_chmod)
        self.assertLess(frozen_chmod, frozen_fsync)
        self.assertGreater(parent_fsyncs[-1], renamed)
        self.assertGreater(parent_fsyncs[-1], frozen_fsync)
        self.assertEqual(stat.S_IMODE(frozen.stat().st_mode), 0o500)
        for path in frozen.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400, path.name)

    def test_writer_validator_and_replay_agree_for_three_and_four_files(self):
        source = self.transfer_script()
        variants = (
            ("three-patch", ("patch",), ["meta", "final", "patch"]),
            (
                "three-agent-result",
                ("agent_result",),
                ["meta", "final", "agent_result"],
            ),
            (
                "four-files",
                ("patch", "agent_result"),
                ["meta", "final", "patch", "agent_result"],
            ),
        )
        for label, optional_files, expected_names in variants:
            with self.subTest(label=label):
                directory = self.seed_terminal(
                    label, optional_files=optional_files
                )
                published = self.run_transfer(source, directory)
                self.assertEqual(
                    published.returncode,
                    0,
                    published.stderr.decode(errors="replace"),
                )
                replay = self.run_transfer(source, directory)
                self.assertEqual(
                    replay.returncode,
                    0,
                    replay.stderr.decode(errors="replace"),
                )
                self.assertEqual(replay.stdout, published.stdout)
                snapshot = directory / "terminal-1"
                self.assertEqual(
                    published.stdout,
                    (snapshot / "manifest.json").read_bytes(),
                )
                manifest = json.loads(published.stdout)
                self.assertEqual(
                    [item["name"] for item in manifest["files"]], expected_names
                )
                for item in manifest["files"]:
                    filename = {
                        "meta": "meta.json",
                        "final": "final.txt",
                        "patch": "result.patch",
                        "agent_result": "agent-result.json",
                    }[item["name"]]
                    frozen = (snapshot / filename).read_bytes()
                    self.assertEqual(len(frozen), item["bytes"])
                    self.assertEqual(
                        hashlib.sha256(frozen).hexdigest(), item["sha256"]
                    )

    def test_staged_snapshot_is_fully_validated_before_rename(self):
        source = self.transfer_script()
        cases = (
            (
                "file-hash",
                "published terminal snapshot file differs from its manifest",
            ),
            (
                "manifest-frame",
                "published terminal manifest is not one canonical frame",
            ),
        )
        for mutation, expected_error in cases:
            with self.subTest(mutation=mutation):
                directory = self.seed_terminal(
                    f"staged-validation-{mutation}",
                    optional_files=("patch", "agent_result"),
                )
                staging = directory / "terminal-1.tmp"
                original_fsync = os.fsync
                original_rename = os.rename
                corrupted = False
                renamed = False

                def corrupt_after_staging_sync(descriptor):
                    nonlocal corrupted
                    result = original_fsync(descriptor)
                    if (
                        not corrupted
                        and staging.is_dir()
                        and (staging / "manifest.json").is_file()
                        and os.fstat(descriptor).st_ino == staging.stat().st_ino
                    ):
                        if mutation == "file-hash":
                            target = staging / "final.txt"
                            content = b"corrupt staged bytes\n"
                        else:
                            target = staging / "manifest.json"
                            content = target.read_bytes() + b" "
                        target.unlink()
                        target.write_bytes(content)
                        target.chmod(0o400)
                        corrupted = True
                    return result

                def observe_rename(*args, **kwargs):
                    nonlocal renamed
                    renamed = True
                    return original_rename(*args, **kwargs)

                output = SimpleNamespace(buffer=io.BytesIO())
                with mock.patch.object(
                    os, "fsync", side_effect=corrupt_after_staging_sync
                ), mock.patch.object(os, "rename", side_effect=observe_rename):
                    with self.assertRaisesRegex(SystemExit, expected_error):
                        self.execute_transfer(source, directory, output)
                self.assertTrue(corrupted)
                self.assertFalse(renamed)
                self.assertEqual(output.buffer.getvalue(), b"")
                self.assertFalse(staging.exists())
                self.assertFalse((directory / "terminal-1").exists())

    def test_broken_pipe_after_publication_never_enters_staging_cleanup(self):
        source = self.transfer_script()
        directory = self.seed_terminal("broken-pipe")

        def broken_output(target: Path):
            class BrokenOutput:
                class Buffer:
                    @staticmethod
                    def write(_data):
                        # Recreate the staging name after rename.  A mutant
                        # that drops the published guard will now enter the
                        # real shutil.rmtree cleanup path and hit the sentinel.
                        (target / "terminal-1.tmp").mkdir()
                        raise BrokenPipeError("transport disconnected")

                buffer = Buffer()
            return BrokenOutput()

        sentinel = AssertionError("cleanup after publication")
        with mock.patch.object(shutil, "rmtree", side_effect=sentinel):
            with self.assertRaises(BrokenPipeError):
                self.execute_transfer(source, directory, broken_output(directory))
        self.assertTrue((directory / "terminal-1" / "manifest.json").is_file())
        self.assertTrue((directory / "terminal-1.tmp").is_dir())

        mutant_directory = self.seed_terminal("broken-pipe-mutant")
        mutant = source.replace(
            "    if published:\n      raise\n",
            "    if False:  # mutation: publication is treated as staging\n      raise\n",
            1,
        )
        self.assertNotEqual(mutant, source)
        with mock.patch.object(shutil, "rmtree", side_effect=sentinel):
            with self.assertRaisesRegex(AssertionError, "cleanup after publication"):
                self.execute_transfer(
                    mutant, mutant_directory, broken_output(mutant_directory)
                )

    def test_post_rename_hardening_failure_is_retryable_and_never_served(self):
        source = self.transfer_script()
        directory = self.seed_terminal("post-rename-harden")
        original_rename = os.rename
        original_fchmod = os.fchmod
        renamed = False

        def rename_then_mark(*args, **kwargs):
            nonlocal renamed
            result = original_rename(*args, **kwargs)
            renamed = True
            return result

        def fail_published_harden(descriptor, mode):
            if renamed and mode == 0o500 and stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise PermissionError("injected post-rename fchmod failure")
            return original_fchmod(descriptor, mode)

        first = SimpleNamespace(buffer=io.BytesIO())
        with mock.patch.object(os, "rename", side_effect=rename_then_mark), mock.patch.object(
            os, "fchmod", side_effect=fail_published_harden
        ):
            with self.assertRaisesRegex(
                SystemExit, "published terminal snapshot could not be hardened"
            ):
                self.execute_transfer(source, directory, first)
        self.assertEqual(first.buffer.getvalue(), b"")
        snapshot = directory / "terminal-1"
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o700)
        self.assertFalse((directory / "terminal-1.tmp").exists())

        replay = SimpleNamespace(buffer=io.BytesIO())
        with self.assertRaises(SystemExit) as stopped:
            self.execute_transfer(source, directory, replay)
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(
            replay.buffer.getvalue(),
            (snapshot / "manifest.json").read_bytes(),
        )
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o500)

    def test_crash_after_rename_never_replays_bytes_that_fail_frozen_hashes(self):
        source = self.transfer_script()
        directory = self.seed_terminal("post-rename-crash")
        original_rename = os.rename
        original_fchmod = os.fchmod
        renamed = False

        def rename_then_mark(*args, **kwargs):
            nonlocal renamed
            result = original_rename(*args, **kwargs)
            renamed = True
            return result

        def crash_before_harden(descriptor, mode):
            if renamed and mode == 0o500 and stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise KeyboardInterrupt("injected crash after rename")
            return original_fchmod(descriptor, mode)

        interrupted = SimpleNamespace(buffer=io.BytesIO())
        with mock.patch.object(os, "rename", side_effect=rename_then_mark), mock.patch.object(
            os, "fchmod", side_effect=crash_before_harden
        ):
            with self.assertRaisesRegex(KeyboardInterrupt, "injected crash after rename"):
                self.execute_transfer(source, directory, interrupted)
        self.assertEqual(interrupted.buffer.getvalue(), b"")
        snapshot = directory / "terminal-1"
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o700)
        frozen_final = snapshot / "final.txt"
        frozen_final.unlink()
        frozen_final.write_bytes(b"corrupt post-crash bytes\n")
        frozen_final.chmod(0o400)

        replay = SimpleNamespace(buffer=io.BytesIO())
        with self.assertRaisesRegex(
            SystemExit, "published terminal snapshot file differs from its manifest"
        ):
            self.execute_transfer(source, directory, replay)
        self.assertEqual(replay.buffer.getvalue(), b"")

    def test_concurrent_replays_safely_harden_one_crash_left_0700_snapshot(self):
        source = self.transfer_script()
        directory = self.seed_terminal(
            "concurrent-replay-harden", optional_files=("patch", "agent_result")
        )
        published = self.run_transfer(source, directory)
        self.assertEqual(
            published.returncode, 0, published.stderr.decode(errors="replace")
        )
        snapshot = directory / "terminal-1"
        snapshot.chmod(0o700)
        second_entered = self.root / "second-harden-entered"
        first_captured = self.root / "first-directory-identity"
        second_hardened = self.root / "second-hardened"

        harden_hook = f'''            try:
                if os.environ.get("AI_LINK_RACE_ROLE") == "second":
                    open({str(second_entered)!r}, "wb").close()
                    deadline = time.monotonic() + 5.0
                    while not os.path.exists({str(first_captured)!r}):
                        if time.monotonic() >= deadline:
                            raise RuntimeError("first replay did not capture identity")
                        time.sleep(0.005)
                os.fchmod(frozen_fd, 0o500)
                if os.environ.get("AI_LINK_RACE_ROLE") == "second":
                    open({str(second_hardened)!r}, "wb").close()
'''
        coordinated = source.replace(
            '''            try:
                os.fchmod(frozen_fd, 0o500)
''',
            harden_hook,
            1,
        )
        identity_hook = f'''    snapshot_info = os.fstat(snapshot_fd)
    if os.environ.get("AI_LINK_RACE_ROLE") == "first":
        open({str(first_captured)!r}, "wb").close()
        deadline = time.monotonic() + 5.0
        while not os.path.exists({str(second_hardened)!r}):
            if time.monotonic() >= deadline:
                raise RuntimeError("second replay did not finish hardening")
            time.sleep(0.005)
'''
        coordinated = coordinated.replace(
            "    snapshot_info = os.fstat(snapshot_fd)\n",
            identity_hook,
            1,
        )
        self.assertNotEqual(coordinated, source)
        argv = [
            sys.executable, "-c", coordinated, str(directory), TASK_ID,
            ATTEMPT, PAYLOAD_SHA, "1",
        ]
        second = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={**os.environ, "AI_LINK_RACE_ROLE": "second"},
        )
        deadline = time.monotonic() + 3.0
        while not second_entered.exists() and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(second_entered.exists())
        first = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={**os.environ, "AI_LINK_RACE_ROLE": "first"},
        )
        processes = (first, second)

        def stop_processes():
            for process in processes:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=2)

        self.addCleanup(stop_processes)
        results = [process.communicate(timeout=8) for process in processes]
        manifest_bytes = (snapshot / "manifest.json").read_bytes()
        for process, (stdout, stderr) in zip(processes, results):
            self.assertEqual(
                process.returncode, 0, stderr.decode(errors="replace")
            )
            self.assertEqual(stdout, manifest_bytes)
            self.assertNotIn(
                b"published terminal snapshot changed during validation", stderr
            )
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o500)

    def test_parent_fsync_failure_keeps_the_renamed_snapshot_replayable(self):
        source = self.transfer_script()
        directory = self.seed_terminal("parent-fsync")
        original_fsync = os.fsync
        original_rename = os.rename
        renamed = False

        def rename_then_mark(*args, **kwargs):
            nonlocal renamed
            result = original_rename(*args, **kwargs)
            renamed = True
            return result

        def fail_parent_sync(descriptor):
            if renamed and os.fstat(descriptor).st_ino == directory.stat().st_ino:
                raise OSError("injected parent fsync failure")
            return original_fsync(descriptor)

        with mock.patch.object(os, "rename", side_effect=rename_then_mark), mock.patch.object(
            os, "fsync", side_effect=fail_parent_sync
        ):
            with self.assertRaisesRegex(OSError, "injected parent fsync failure"):
                self.execute_transfer(source, directory, SimpleNamespace(buffer=io.BytesIO()))
        self.assertTrue((directory / "terminal-1/manifest.json").is_file())
        self.assertFalse((directory / "terminal-1.tmp").exists())

        replay = SimpleNamespace(buffer=io.BytesIO())
        with mock.patch.object(os, "fsync", side_effect=fail_parent_sync):
            with self.assertRaises(SystemExit) as stopped:
                self.execute_transfer(source, directory, replay)
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(
            replay.buffer.getvalue(),
            (directory / "terminal-1/manifest.json").read_bytes(),
        )

    def test_publication_releases_task_lock_before_stdout_flush(self):
        source = self.transfer_script()
        directory = self.seed_terminal("unlock-before-flush")
        lock = directory / ".terminal.freeze.lock"
        observed = []
        probe = '''import fcntl, os, sys
descriptor = os.open(sys.argv[1], os.O_RDWR | os.O_NOFOLLOW)
try: fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
finally: os.close(descriptor)
'''

        class ProbeBuffer(io.BytesIO):
            def write(self, data):
                result = subprocess.run(
                    [sys.executable, "-c", probe, str(lock)],
                    capture_output=True,
                    check=False,
                )
                observed.append((result.returncode, result.stderr))
                return super().write(data)

        output = SimpleNamespace(buffer=ProbeBuffer())
        self.execute_transfer(source, directory, output)
        self.assertEqual(observed, [(0, b"")])
        self.assertEqual(
            output.buffer.getvalue(),
            (directory / "terminal-1/manifest.json").read_bytes(),
        )

    def test_snapshot_paths_refuse_unsafe_inodes_with_fixed_messages(self):
        source = self.transfer_script()
        victim = self.root / "victim"
        victim.mkdir()
        victim.chmod(0o755)
        cases = (
            (
                "published-symlink", "terminal-1", "symlink",
                "terminal snapshot directory is unsafe",
            ),
            (
                "published-file", "terminal-1", "file",
                "terminal snapshot directory is unsafe",
            ),
            (
                "staging-symlink", "terminal-1.tmp", "symlink",
                "terminal snapshot directory is unsafe",
            ),
            (
                "lock-symlink", ".terminal.freeze.lock", "symlink",
                "terminal snapshot task lock is unsafe",
            ),
            (
                "lock-directory", ".terminal.freeze.lock", "directory",
                "terminal snapshot task lock is unsafe",
            ),
        )
        for label, name, kind, message in cases:
            with self.subTest(label=label):
                directory = self.seed_terminal(label)
                target = directory / name
                if kind == "symlink":
                    target.symlink_to(victim, target_is_directory=True)
                elif kind == "directory":
                    target.mkdir()
                else:
                    target.write_text("unsafe\n", encoding="utf-8")
                result = self.run_transfer(source, directory)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, (message + "\n").encode())
                self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o755)
                self.assertFalse((victim / "manifest.json").exists())

        unsafe_parent = self.root / "unsafe-parent"
        unsafe_parent.write_text("not a directory\n", encoding="utf-8")
        result = self.run_transfer(source, unsafe_parent)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(
            result.stderr,
            b"terminal snapshot directory is unsafe\n",
        )

        directory = self.seed_terminal("manifest-symlink")
        first = self.run_transfer(source, directory)
        self.assertEqual(first.returncode, 0, first.stderr.decode(errors="replace"))
        snapshot = directory / "terminal-1"
        snapshot.chmod(0o700)
        (snapshot / "manifest.json").unlink()
        (snapshot / "manifest.json").symlink_to(self.root / "manifest-victim")
        snapshot.chmod(0o500)
        result = self.run_transfer(source, directory)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(
            result.stderr,
            b"terminal snapshot file is unsafe or oversized\n",
        )

    def test_replay_refuses_legacy_double_generation_before_serving_bytes(self):
        source = self.transfer_script()
        directory = self.seed_terminal("legacy-double")
        published = self.run_transfer(source, directory)
        self.assertEqual(
            published.returncode, 0, published.stderr.decode(errors="replace")
        )
        (directory / "terminal-2").mkdir()
        replay = self.run_transfer(source, directory)
        self.assertEqual(replay.returncode, 1)
        self.assertEqual(replay.stdout, b"")
        self.assertEqual(
            replay.stderr,
            b"multiple published terminal generations are unsafe\n",
        )

    def test_two_processes_publish_once_and_replay_the_exact_frame(self):
        source = self.transfer_script()
        directory = self.seed_terminal("concurrent-freeze")
        (directory / "final.txt").write_bytes(b"concurrent terminal bytes\n" * 200_000)
        audit = self.root / "rename.audit"
        wrapper = f'''import os, time
original = os.rename
def observed(source, target, *args, **kwargs):
    if source == "terminal-1.tmp" and target == "terminal-1":
        descriptor = os.open({str(audit)!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try: os.write(descriptor, (str(os.getpid()) + "\\n").encode("ascii"))
        finally: os.close(descriptor)
        time.sleep(0.1)
    return original(source, target, *args, **kwargs)
os.rename = observed
exec(compile({source!r}, "embedded-concurrent-freeze.py", "exec"))
'''
        argv = [
            sys.executable, "-c", wrapper, str(directory), TASK_ID, ATTEMPT,
            PAYLOAD_SHA, "1",
        ]
        processes = [
            subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for _ in range(2)
        ]
        results = [process.communicate(timeout=30) for process in processes]
        for process, (_stdout, stderr) in zip(processes, results):
            self.assertEqual(process.returncode, 0, stderr.decode(errors="replace"))
        frames = [stdout for stdout, _stderr in results]
        self.assertEqual(frames[0], frames[1])
        self.assertEqual(frames[0].count(b"\n"), 1)
        manifest_bytes = (directory / "terminal-1/manifest.json").read_bytes()
        self.assertEqual(frames[0], manifest_bytes)
        renames = audit.read_text(encoding="ascii").splitlines()
        self.assertEqual(len(renames), 1, renames)
        manifest = json.loads(manifest_bytes)
        for descriptor in manifest["files"]:
            filename = {
                "meta": "meta.json", "final": "final.txt",
                "patch": "result.patch", "agent_result": "agent-result.json",
            }[descriptor["name"]]
            frozen = (directory / "terminal-1" / filename).read_bytes()
            self.assertEqual(len(frozen), descriptor["bytes"])
            self.assertEqual(hashlib.sha256(frozen).hexdigest(), descriptor["sha256"])

    def test_held_task_lock_has_a_bounded_nonblocking_wait(self):
        source = self.transfer_script()
        directory = self.seed_terminal("bounded-lock")
        lock = directory / ".terminal.freeze.lock"
        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        started = time.monotonic()
        try:
            result = subprocess.run(
                [
                    sys.executable, "-c", source, str(directory), TASK_ID,
                    ATTEMPT, PAYLOAD_SHA, "1",
                ],
                capture_output=True,
                timeout=4,
                check=False,
            )
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)
        elapsed = time.monotonic() - started
        self.assertEqual(result.returncode, TERMINAL_TRANSFER_BUSY_EXIT)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(
            result.stderr,
            b"terminal snapshot freeze is busy; retry transfer only\n",
        )
        self.assertGreaterEqual(elapsed, 1.9)
        self.assertLess(elapsed, 3.5)
        self.assertFalse((directory / "terminal-1").exists())

    def test_dead_task_lock_holder_is_recovered_within_the_same_call(self):
        source = self.transfer_script()
        directory = self.seed_terminal("dead-lock-holder")
        lock = directory / ".terminal.freeze.lock"
        ready = self.root / "holder.ready"
        holder_code = '''import fcntl, os, sys, time
descriptor = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(descriptor, fcntl.LOCK_EX)
open(sys.argv[2], "w").write("ready\\n")
time.sleep(30)
'''
        holder = subprocess.Popen([sys.executable, "-c", holder_code, str(lock), str(ready)])
        def stop_holder():
            if holder.poll() is None:
                holder.kill()
            holder.wait(timeout=2)
        self.addCleanup(stop_holder)
        deadline = time.monotonic() + 3
        while not ready.is_file() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(ready.is_file())
        contender = subprocess.Popen(
            [
                sys.executable, "-c", source, str(directory), TASK_ID,
                ATTEMPT, PAYLOAD_SHA, "1",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        time.sleep(0.2)
        self.assertIsNone(contender.poll(), "contender did not wait for the live holder")
        holder.kill(); holder.wait(timeout=2)
        stdout, stderr = contender.communicate(timeout=4)
        self.assertEqual(contender.returncode, 0, stderr.decode(errors="replace"))
        self.assertEqual(stdout, (directory / "terminal-1/manifest.json").read_bytes())

    def test_one_task_lock_serializes_different_generations(self):
        source = self.transfer_script()
        for winning_generation in (1, 2):
            with self.subTest(winning_generation=winning_generation):
                directory = self.seed_terminal(
                    f"cross-generation-{winning_generation}",
                    generation=winning_generation,
                )
                audit = self.root / f"cross-generation-{winning_generation}.audit"
                wrapper = f'''import fcntl, os, sys, time
original = fcntl.flock
def observed(descriptor, operation):
    result = original(descriptor, operation)
    if operation & fcntl.LOCK_EX:
        output = os.open({str(audit)!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(output, (sys.argv[-1] + "|" + str(time.monotonic()) + "\\n").encode("ascii"))
        finally:
            os.close(output)
        time.sleep(0.25)
    return result
fcntl.flock = observed
exec(compile({source!r}, "embedded-cross-generation.py", "exec"))
'''
                processes = [
                    subprocess.Popen(
                        [
                            sys.executable, "-c", wrapper, str(directory), TASK_ID,
                            ATTEMPT, PAYLOAD_SHA, generation,
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                    for generation in ("1", "2")
                ]
                results = [process.communicate(timeout=5) for process in processes]
                self.assertEqual(
                    sorted(process.returncode for process in processes), [0, 1],
                    [stderr.decode(errors="replace") for _stdout, stderr in results],
                )
                entries = [
                    line.split("|")
                    for line in audit.read_text(encoding="ascii").splitlines()
                ]
                self.assertEqual({entry[0] for entry in entries}, {"1", "2"})
                self.assertEqual(len(entries), 2)
                acquired = sorted(float(entry[1]) for entry in entries)
                self.assertGreaterEqual(acquired[1] - acquired[0], 0.20)
                winner = directory / f"terminal-{winning_generation}"
                loser = directory / f"terminal-{3 - winning_generation}"
                self.assertTrue((winner / "manifest.json").is_file())
                self.assertFalse(loser.exists())
                successful = next(
                    stdout
                    for process, (stdout, _stderr) in zip(processes, results)
                    if process.returncode == 0
                )
                self.assertEqual(successful, (winner / "manifest.json").read_bytes())


class RequestBindingTests(unittest.TestCase):
    """What a retry is allowed to be, and what a terminal state is."""

    def test_a_retried_start_must_be_the_same_request(self):
        for path in SHIPPED_ENDPOINTS:
            body = path.read_text(encoding="utf-8")
            self.assertIn("bind_identity", body)
            self.assertIn("payload sha does not match stdin", body)
            self.assertIn("already bound to a different", body)

    def test_a_terminal_state_is_claimed_exactly_once(self):
        body = CODEX_ENDPOINT.read_text(encoding="utf-8")
        self.assertIn("claim_terminal()", body)
        self.assertIn('target="$directory/.terminal"', body)
        self.assertIn('process_start_identity "$$"', body)
        self.assertIn("assert_terminal_claim()", body)
        # Cancel claims the terminal state before it signals anything: that
        # claim is what stops a start that is still admitting from launching a
        # provider nobody is waiting for. Having claimed, it owns the metadata,
        # so the claim and the record cannot come apart.
        cancel = body.split("  cancel)")[1].split(";;")[0]
        self.assertIn("stop_bound_provider", cancel)
        self.assertIn("process_matches", body.split("stop_bound_provider()", 1)[1])
        self.assertLess(
            cancel.index('claim_terminal "$directory"'),
            cancel.index('stop_bound_provider "$directory"'),
        )
        self.assertIn("write_crash_meta", cancel)
        # The start worker refuses to launch once the claim exists, and
        # re-reads it after the provider identity is published.
        start = body.split("  start)", 1)[1].split("  status)", 1)[0]
        self.assertGreaterEqual(
            start.count('[[ -e "$directory/.terminal" || -L "$directory/.terminal" ]]'),
            2,
        )
        self.assertIn('die "corrupt terminal claim" 70', start)
        self.assertLess(
            start.index('[[ -e "$directory/.terminal" || -L "$directory/.terminal" ]]'),
            start.index("launch_codex_session &"),
        )
        self.assertGreaterEqual(body.count('claim_terminal "$directory"'), 2)

    def test_the_project_token_is_a_directory_not_a_repository_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            projects = root / "projects"
            checkout = projects / "different-directory"
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            subprocess.run(["git", "-C", str(checkout), "remote", "add", "origin",
                            "https://github.com/example-org/demo.git"], check=True)
            key, signers = signing_material(root / "signing", CODEX_MAC)
            home = root / "home"
            install_endpoint_verifier(home, signers)
            endpoint = install_test_codex_endpoint(root, home / ".local/bin/ai-link-verify-capability", projects)
            for name, expected in ((checkout.name, 0), ("demo", 69)):
                operands = [name, TASK_ID, ATTEMPT, PAYLOAD_SHA, "a" * 40, "review", "b" * 64,
                            "github.com/example-org/demo"]
                token = endpoint_token(key, "codex", CODEX_MAC, "preflight", operands, b"")
                result = subprocess.run([str(endpoint), "preflight", token, *operands],
                                        env={**os.environ, "HOME": str(home)}, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)
                if name == checkout.name:
                    receipt = json.loads(result.stdout)
                    self.assertEqual(receipt["facts"]["repo_path"], str(checkout))
                    self.assertTrue(receipt["checks"]["repo_identity"])
                else:
                    self.assertIn(b"not a registered git project", result.stderr)


@unittest.skipUnless(sys.platform == "darwin", "the endpoint contract targets Darwin")
@unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
    "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox (real ps/lsof)")
class EndpointIdentityAndLivenessTests(TempCase):
    requires_system_processes = True  # real ps/lsof; run this class outside the sandbox
    """Exercise the endpoint state machine without invoking a provider."""

    def run_grok(self, *args: str) -> subprocess.CompletedProcess:
        operands = list(args[1:])
        token = endpoint_token(self.capability_key, "grok", CODEX_MAC, args[0], operands, b"")
        environment = dict(os.environ)
        environment.update({"AI_LINK_GROK_ROOT": str(self.root / "grok"), "HOME": str(self.home)})
        return subprocess.run(
            [str(GROK_ENDPOINT), args[0], token, *operands],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def setUp(self) -> None:
        super().setUp()
        self.home = self.root / "home"
        self.capability_key, allowed = signing_material(self.root / "signing", CODEX_MAC)
        install_endpoint_verifier(self.home, allowed)

    def attempt_dir(self) -> Path:
        return self.root / "grok" / "tasks" / TASK_ID / f"attempt-{ATTEMPT}"

    def seed_identity(self, payload_sha: str = PAYLOAD_SHA) -> Path:
        directory = self.attempt_dir()
        directory.mkdir(parents=True)
        (directory / "identity").write_text(payload_sha + "\n", encoding="utf-8")
        return directory

    def test_a_directory_without_acceptance_is_never_reported_running(self):
        self.seed_identity()
        result = self.run_grok("status", TASK_ID, ATTEMPT, PAYLOAD_SHA)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({"state": "absent"}, json.loads(result.stdout))

    def test_a_different_payload_cannot_read_an_old_attempt(self):
        self.seed_identity("b" * 64)
        result = self.run_grok("get", TASK_ID, ATTEMPT, PAYLOAD_SHA)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("bound to a different payload", result.stderr)

    def test_a_dead_accepted_process_becomes_a_terminal_crash_result(self):
        directory = self.seed_identity()
        token = "c" * 64
        (directory / "acceptance.json").write_text(
            '{"state":"accepted","acceptance_token":"' + token + '"}\n',
            encoding="utf-8",
        )
        (directory / "runner.pid").write_text("99999999\n", encoding="utf-8")
        (directory / "runner.boot").write_text("not-this-boot\n", encoding="utf-8")
        (directory / "runner.start").write_text("not-this-process\n", encoding="utf-8")

        status = self.run_grok("status", TASK_ID, ATTEMPT, PAYLOAD_SHA)
        self.assertEqual(status.returncode, 0, status.stderr)
        value = json.loads(status.stdout)
        self.assertEqual(value["state"], "done")
        self.assertEqual(value["meta"]["state"], "crashed")
        self.assertEqual(value["meta"]["exit_code"], 70)
        self.assertEqual(value["meta"]["attempt"], 1)
        self.assertEqual(value["meta"]["payload_sha256"], PAYLOAD_SHA)
        self.assertEqual(value["meta"]["acceptance_token"], token)

        fetched = self.run_grok("get", TASK_ID, ATTEMPT, PAYLOAD_SHA)
        self.assertEqual(fetched.returncode, 0, fetched.stderr)
        self.assertEqual(json.loads(fetched.stdout)["meta"]["state"], "crashed")


@unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
    "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox (endpoint ps/lsof locks)")
class CodexBaseImportLifecycleTests(TempCase):
    requires_system_processes = True
    """The macOS endpoint imports an exact pack without moving its checkout."""

    def setUp(self) -> None:
        super().setUp()
        self.projects = self.root / "projects"
        self.repo = self.projects / "demo"
        self.source = self.root / "private-source"
        for repository in (self.repo, self.source):
            repository.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repository)], check=True)
            subprocess.run(
                ["git", "-C", str(repository), "config", "user.email", "test@example.invalid"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(repository), "config", "user.name", "AI Link Test"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(repository), "remote", "add", "origin", "git@github.com:example-org/demo.git"],
                check=True,
            )
        (self.repo / "README.md").write_text("registered checkout\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "registered"], check=True)
        (self.source / "private.bin").write_bytes(b"private object closure\n" * 4096)
        subprocess.run(["git", "-C", str(self.source), "add", "private.bin"], check=True)
        subprocess.run(["git", "-C", str(self.source), "commit", "-qm", "private base"], check=True)
        self.base = subprocess.check_output(
            ["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True
        ).strip()
        self.pack = subprocess.run(
            ["git", "-C", str(self.source), "pack-objects", "--stdout", "--revs"],
            input=(self.base + "\n").encode("ascii"), capture_output=True, check=True,
        ).stdout
        self.home = self.root / "home"
        self.environment = {**os.environ, "HOME": str(self.home)}
        self.capability_key, allowed = signing_material(self.root / "signing", CODEX_MAC)
        install_endpoint_verifier(self.home, allowed)
        self.endpoint_root = self.root / "endpoint"
        self.endpoint = install_test_codex_endpoint(
            self.root,
            self.home / ".local/bin/ai-link-verify-capability",
            projects=self.projects,
            endpoint_root=self.endpoint_root,
            restore=RESTORE,
        )

    def checkout_snapshot(self) -> tuple[str, bytes, bytes]:
        head = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        index = (self.repo / ".git/index").read_bytes()
        status = subprocess.check_output(
            ["git", "-C", str(self.repo), "status", "--porcelain=v1", "-z", "--untracked-files=all"]
        )
        return head, index, status

    def import_pack(
        self,
        document: bytes,
        *,
        task_id: str = TASK_ID,
        declared: bytes | None = None,
        base: str | None = None,
        have_sha: str | None = None,
    ) -> subprocess.CompletedProcess:
        authoritative = self.pack if declared is None else declared
        operands = [
            "demo", task_id, ATTEMPT, PAYLOAD_SHA, base or self.base,
            "github.com/example-org/demo",
        ]
        if have_sha is not None:
            operands.append(have_sha)
        operands += [str(len(authoritative)), sha256(authoritative)]
        token = endpoint_token(
            self.capability_key, "codex", CODEX_MAC, "import-base", operands, authoritative
        )
        return subprocess.run(
            [str(self.endpoint), "import-base", token, *operands],
            input=document, env=self.environment, capture_output=True, check=False,
        )

    def pack_for(self, base: str, have_sha: str | None = None) -> bytes:
        revisions = base + (f"\n^{have_sha}" if have_sha is not None else "") + "\n"
        return subprocess.run(
            ["git", "-C", str(self.source), "pack-objects", "--stdout", "--revs"],
            input=revisions.encode("ascii"), capture_output=True, check=True,
        ).stdout

    def seed_target_have(self, have_sha: str) -> None:
        pack = self.pack_for(have_sha)
        indexed = subprocess.run(
            ["git", "-C", str(self.repo), "index-pack", "--stdin"],
            input=pack, env=self.environment, capture_output=True, check=False,
        )
        self.assertEqual(indexed.returncode, 0, indexed.stderr.decode())

    def add_source_commit(self, name: str, content: str) -> str:
        (self.source / name).write_text(content, encoding="utf-8")
        subprocess.run(["git", "-C", str(self.source), "add", name], check=True)
        subprocess.run(["git", "-C", str(self.source), "commit", "-qm", name], check=True)
        return subprocess.check_output(
            ["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True
        ).strip()

    def test_pro_endpoint_exports_one_exact_commit_pack_without_moving_checkout(self):
        previous = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        (self.repo / "exported.txt").write_text("exported result\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "exported.txt"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "result"], check=True)
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        subprocess.run(["git", "-C", str(self.repo), "branch", "export-fixture", base], check=True)
        subprocess.run(["git", "-C", str(self.repo), "reset", "--hard", "-q", previous], check=True)
        before = self.checkout_snapshot()
        operands = [
            "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, base, "github.com/example-org/demo",
        ]
        token = endpoint_token(
            self.capability_key, "codex", CODEX_MAC, "export-base", operands, b""
        )
        exported = subprocess.run(
            [str(self.endpoint), "export-base", token, *operands],
            env=self.environment, capture_output=True, check=False,
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertTrue(exported.stdout.startswith(b"PACK"))
        quarantine = self.root / "export-check"
        quarantine.mkdir()
        (quarantine / "pack").mkdir()
        indexed = subprocess.run(
            ["git", "-C", str(self.repo), "index-pack", "--stdin"],
            input=exported.stdout,
            env={**os.environ, "GIT_OBJECT_DIRECTORY": str(quarantine)},
            capture_output=True, check=True,
        )
        self.assertRegex(indexed.stdout.decode(), r"[0-9a-f]{40}")
        self.assertEqual(self.checkout_snapshot(), before)

    def test_coordinator_boundary_imports_mac_pack_at_absent_commit_without_moving_checkout(self):
        helper_path = SESSION_HELPER
        loader = importlib.machinery.SourceFileLoader(
            f"fleet_marshal_coordinator_reverse_{id(self)}", str(helper_path)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        loader.exec_module(helper)
        helper.BASE_SPOOL_ROOT = self.root / "reverse-spool"
        helper.BASE_SPOOL_ROOT.mkdir()
        helper.ALLOWED_ROOTS = (str(self.root),)
        helper.GIT_BIN = "/usr/bin/git"
        helper.AGENT_USER = pwd.getpwuid(os.getuid()).pw_name
        if not Path("/proc/self/fd").is_dir():
            helper._fd_path = lambda descriptor: f"/dev/fd/{descriptor}"
        incoming = helper.BASE_SPOOL_ROOT / "incoming.pack"
        incoming.write_bytes(self.pack)
        incoming.chmod(0o600)
        helper.STREAMED_PAYLOAD_PATH = incoming
        helper.STREAMED_PAYLOAD_SHA256 = sha256(self.pack)
        packet_sha = "b" * 64
        operands = [
            str(self.repo), TASK_ID, ATTEMPT, packet_sha, self.base,
            "github.com/example-org/demo", str(len(self.pack)), sha256(self.pack),
        ]
        capability = {
            "task_id": TASK_ID, "attempt": 0, "packet_sha256": packet_sha,
        }
        # Normal developer checkouts carry transport and LFS settings. These
        # belong to the checkout owner and must never be interpreted by root.
        for key in ("core.sshCommand", "filter.lfs.process"):
            subprocess.run(["git", "-C", str(self.repo), "config", key, "false"], check=True)
        before = self.checkout_snapshot()
        # Even a mux transport returning zero for truncated stdout must not
        # turn that prefix into an accepted base: validate Git's own trailer.
        for damaged in (self.pack[:-1], self.pack[:len(self.pack)//2]):
            incoming.write_bytes(damaged)
            helper.STREAMED_PAYLOAD_PATH = incoming
            helper.STREAMED_PAYLOAD_SHA256 = sha256(damaged)
            damaged_operands = [*operands[:-2], str(len(damaged)), sha256(damaged)]
            with self.assertRaises(SystemExit) as refused, mock.patch.object(sys, "stderr", io.StringIO()) as errors:
                helper.import_reverse_base(damaged_operands, capability)
            self.assertEqual(refused.exception.code, 65)
            self.assertIn("provider rejected the exact-base pack", errors.getvalue())
            self.assertEqual(self.checkout_snapshot(), before)
        incoming.write_bytes(self.pack)
        helper.STREAMED_PAYLOAD_PATH = incoming
        helper.STREAMED_PAYLOAD_SHA256 = sha256(self.pack)
        with mock.patch.object(sys, "stdout", io.TextIOWrapper(io.BytesIO(), encoding="utf-8")) as output:
            code = helper.import_reverse_base(operands, capability)
            output.flush()
            raw = output.buffer.getvalue()
        self.assertEqual(code, 0)
        receipt = json.loads(raw)
        self.assertEqual(receipt["base_sha"], self.base)
        self.assertEqual(receipt["pack_sha256"], sha256(self.pack))
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.repo), "rev-parse", "--verify", f"{self.base}^{{commit}}"],
                text=True,
            ).strip(),
            self.base,
        )
        self.assertEqual(self.checkout_snapshot(), before)

    def test_named_linux_import_prepares_exact_task_checkout_and_retains_incremental_hint(self):
        body = self.endpoint.read_text()
        boot_id = self.root / "boot-id"
        boot_id.write_text("11111111-1111-4111-8111-111111111111\n")
        self.endpoint.write_text(
            body.replace("named_linux_base_import=false", "named_linux_base_import=true", 1)
                .replace("/proc/sys/kernel/random/boot_id", str(boot_id))
                .replace('value="$(ps -p "$1" -o lstart= 2>/dev/null)" || return 1',
                         'value="fixture-start:$1"')
        )
        before = self.checkout_snapshot()
        first = self.import_pack(self.pack)
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        prepared = self.run_bound("prepare", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base])
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        worktree = Path(json.loads(prepared.stdout)["worktree"])
        self.assertEqual((worktree / "private.bin").read_bytes(), (self.source / "private.bin").read_bytes())
        self.assertEqual(
            subprocess.check_output(["git", "-C", worktree, "rev-parse", "HEAD"], text=True).strip(),
            self.base,
        )

        newer = self.add_source_commit("incremental.txt", "sent incrementally\n")
        document = self.pack_for(newer, self.base)
        imported = self.import_pack(document, declared=document, base=newer, have_sha=self.base,
                                    task_id="task-11111111-1111-4111-8111-111111111111")
        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        self.assertEqual(
            subprocess.check_output(["git", "-C", self.repo, "rev-parse", "refs/ai-link/source-base"],
                                    text=True).strip(), newer,
        )
        self.assertEqual(self.checkout_snapshot(), before)

    def test_named_linux_terminal_import_cleanup_keeps_only_latest_cache(self):
        self.endpoint.write_text(self.endpoint.read_text().replace(
            "named_linux_base_import=false", "named_linux_base_import=true", 1,
        ).replace("/usr/sbin/sysctl -n kern.bootsessionuuid",
                  "printf %s 11111111-1111-4111-8111-111111111111")
          .replace('value="$(ps -p "$1" -o lstart= 2>/dev/null)" || return 1',
                   'value="fixture-start:$1"'))
        imported = self.import_pack(self.pack)
        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        first = json.loads(imported.stdout)
        newer = self.add_source_commit("new-cache", "newer\n")
        pack = self.pack_for(newer, self.base)
        task = "task-11111111-1111-4111-8111-111111111111"
        imported = self.import_pack(pack, declared=pack, base=newer, have_sha=self.base, task_id=task)
        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        second = json.loads(imported.stdout)
        git = ["git", "-C", self.repo]
        operands = ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA]
        token = endpoint_token(self.capability_key, "codex", CODEX_MAC, "cleanup", operands,
                               b"", packet_sha=PAYLOAD_SHA)
        for _ in range(2):
            cleaned = subprocess.run(
                [str(self.endpoint), "cleanup", token, *operands],
                env=self.environment, capture_output=True, check=False,
            )
            self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
        refs = subprocess.check_output([*git, "for-each-ref", "--format=%(refname)", "refs/ai-link"],
                                       text=True).splitlines()
        self.assertNotIn(first["quarantine_ref"], refs)
        self.assertCountEqual(refs, [second["quarantine_ref"], "refs/ai-link/source-base"])
        self.assertEqual(subprocess.check_output([*git, "rev-parse", "refs/ai-link/source-base"],
                                                 text=True).strip(), newer)

    def test_oversized_signed_source_pack_is_refused_before_import(self):
        operands = ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base,
                    "github.com/example-org/demo", str(MAX_IMPORT_BYTES + 1), sha256(b"")]
        token = endpoint_token(self.capability_key, "codex", CODEX_MAC, "import-base", operands, b"")
        result = subprocess.run([str(self.endpoint), "import-base", token, *operands], input=b"",
                                env=self.environment, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"invalid pack byte count", result.stderr)
        self.assertFalse((self.endpoint_root / "tasks" / TASK_ID).exists())

    def test_incremental_import_accepts_only_exact_difference_and_preserves_checkout(self):
        base = self.add_source_commit("incremental.txt", "incremental delta\n")
        pack = self.pack_for(base, self.base)
        self.seed_target_have(self.base)
        before = self.checkout_snapshot()
        task_id = "task-11111111-1111-4111-8111-111111111111"

        imported = self.import_pack(
            pack,
            task_id=task_id,
            declared=pack,
            base=base,
            have_sha=self.base,
        )

        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        receipt = json.loads(imported.stdout)
        self.assertEqual(receipt["schema_version"], 2)
        self.assertEqual(receipt["have_sha"], self.base)
        self.assertEqual(receipt["base_sha"], base)
        source = BasePackReceipt(
            task_id,
            int(ATTEMPT),
            PAYLOAD_SHA,
            base,
            "github.com/example-org/demo",
            base,
            sha256(pack),
            len(pack),
            self.root / "incremental.pack",
            self.base,
        )
        validate_import_receipt(imported.stdout, source=source, project="demo")
        malformed = {**receipt, "have_sha": None}
        with self.assertRaises(AiLinkError):
            validate_import_receipt(
                json.dumps(malformed, sort_keys=True, separators=(",", ":")).encode(),
                source=source,
                project="demo",
            )
        self.assertEqual(self.checkout_snapshot(), before)
        resolved = subprocess.run(
            ["git", "-C", str(self.repo), "rev-parse", "--verify", f"{base}^{{commit}}"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(resolved.returncode, 0, resolved.stderr)

    def test_incremental_import_rejects_missing_have_before_target_mutation(self):
        missing = "0" * 40
        before = sorted(path.name for path in (self.repo / ".git/objects/pack").glob("*") )
        task_id = "task-22222222-2222-4222-8222-222222222222"

        imported = self.import_pack(
            self.pack,
            task_id=task_id,
            have_sha=missing,
        )

        self.assertEqual(imported.returncode, 76, imported.stderr.decode())
        self.assertEqual(
            sorted(path.name for path in (self.repo / ".git/objects/pack").glob("*")),
            before,
        )
        self.assertNotEqual(
            subprocess.run(
                ["git", "-C", str(self.repo), "show-ref", "--verify", f"refs/ai-link/import/{task_id.removeprefix('task-')}/attempt-1"],
                capture_output=True, check=False,
            ).returncode,
            0,
        )

    def test_incremental_import_rejects_extra_objects_before_primary_install(self):
        base = self.add_source_commit("incremental.txt", "incremental delta\n")
        # A full pack contains the have closure too, so it is not the exact
        # difference promised by the v2 receipt.
        full_pack = self.pack_for(base)
        self.seed_target_have(self.base)
        before_packs = sorted(path.name for path in (self.repo / ".git/objects/pack").glob("*"))

        imported = self.import_pack(
            full_pack,
            task_id="task-33333333-3333-4333-8333-333333333333",
            declared=full_pack,
            base=base,
            have_sha=self.base,
        )

        self.assertEqual(imported.returncode, 65, imported.stderr.decode())
        self.assertIn(b"exact approved base difference", imported.stderr)
        self.assertEqual(
            sorted(path.name for path in (self.repo / ".git/objects/pack").glob("*")),
            before_packs,
        )
        self.assertNotEqual(
            subprocess.run(
                ["git", "-C", str(self.repo), "rev-parse", "--verify", f"{base}^{{commit}}"],
                capture_output=True, check=False,
            ).returncode,
            0,
        )

    def test_incremental_import_accepts_empty_difference_when_base_equals_have(self):
        pack = self.pack_for(self.base, self.base)
        self.seed_target_have(self.base)

        imported = self.import_pack(
            pack,
            task_id="task-44444444-4444-4444-8444-444444444444",
            declared=pack,
            base=self.base,
            have_sha=self.base,
        )

        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        receipt = json.loads(imported.stdout)
        self.assertEqual(receipt["schema_version"], 2)
        self.assertEqual(receipt["have_sha"], self.base)

    def test_real_repo_loop_exports_reviews_and_remediates_exact_commits_without_push(self):
        """A macOS result becomes the coordinator review base and the remediation parent."""
        implement_task = "task-11111111-1111-4111-8111-111111111111"
        review_task = "task-22222222-2222-4222-8222-222222222222"
        remediation_task = "task-33333333-3333-4333-8333-333333333333"
        packet_sha = "b" * 64
        initial_sha = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        pro_before = self.checkout_snapshot()

        # The two registered checkouts share the initial history only.  This is
        # fixture setup, not task transport: the post-task commit below is
        # deliberately absent on the coordinator until the exact pack crosses the boundary.
        coordinator_repo = self.root / "coordinator-projects" / "demo"
        coordinator_repo.parent.mkdir()
        subprocess.run(
            ["git", "clone", "-q", "--no-local", str(self.repo), str(coordinator_repo)],
            check=True,
        )
        subprocess.run(
            [
                "git", "-C", str(coordinator_repo), "remote", "set-url", "origin",
                "git@github.com:example-org/demo.git",
            ],
            check=True,
        )

        def snapshot(repository: Path) -> tuple[str, bytes, bytes]:
            return (
                subprocess.check_output(
                    ["git", "-C", str(repository), "rev-parse", "HEAD"], text=True
                ).strip(),
                (repository / ".git" / "index").read_bytes(),
                subprocess.check_output(
                    [
                        "git", "-C", str(repository), "status", "--porcelain=v1",
                        "-z", "--untracked-files=all",
                    ]
                ),
            )

        coordinator_before = snapshot(coordinator_repo)

        # The macOS Codex implementation creates one result commit, then the
        # registered checkout returns to its original branch.  The object
        # remains available for exact capability-bound export.
        feature = self.repo / "feature.txt"
        feature.write_text("implementation v1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "feature.txt"], check=True)
        subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-qm", "implement exact change"],
            check=True,
        )
        implementation_sha = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.repo), "diff", "--name-only", initial_sha, implementation_sha],
                text=True,
            ).splitlines(),
            ["feature.txt"],
        )
        subprocess.run(
            ["git", "-C", str(self.repo), "branch", "implementation-fixture", implementation_sha],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.repo), "reset", "--hard", "-q", initial_sha],
            check=True,
        )
        self.assertEqual(self.checkout_snapshot(), pro_before)
        self.assertNotEqual(
            subprocess.run(
                ["git", "-C", str(coordinator_repo), "cat-file", "-e", f"{implementation_sha}^{{commit}}"],
                capture_output=True,
                check=False,
            ).returncode,
            0,
        )

        export_operands = [
            "demo", review_task, ATTEMPT, packet_sha, implementation_sha,
            "github.com/example-org/demo",
        ]
        export_token = endpoint_token(
            self.capability_key, "codex", CODEX_MAC, "export-base", export_operands, b""
        )
        exported = subprocess.run(
            [str(self.endpoint), "export-base", export_token, *export_operands],
            env=self.environment,
            capture_output=True,
            check=False,
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertTrue(exported.stdout.startswith(b"PACK"))

        # The coordinator registered checkout imports only the task-bound object pack;
        # its branch, index and working tree remain byte-for-byte unchanged.
        helper_path = SESSION_HELPER
        loader = importlib.machinery.SourceFileLoader(
            f"fleet_marshal_coordinator_repo_loop_{id(self)}", str(helper_path)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        loader.exec_module(helper)
        helper.BASE_SPOOL_ROOT = self.root / "repo-loop-spool"
        helper.BASE_SPOOL_ROOT.mkdir()
        helper.ALLOWED_ROOTS = (str(self.root),)
        helper.GIT_BIN = "/usr/bin/git"
        helper.AGENT_USER = pwd.getpwuid(os.getuid()).pw_name
        if not Path("/proc/self/fd").is_dir():
            helper._fd_path = lambda descriptor: f"/dev/fd/{descriptor}"
        incoming = helper.BASE_SPOOL_ROOT / "incoming.pack"
        incoming.write_bytes(exported.stdout)
        incoming.chmod(0o600)
        helper.STREAMED_PAYLOAD_PATH = incoming
        helper.STREAMED_PAYLOAD_SHA256 = sha256(exported.stdout)
        import_operands = [
            str(coordinator_repo), review_task, ATTEMPT, packet_sha, implementation_sha,
            "github.com/example-org/demo", str(len(exported.stdout)), sha256(exported.stdout),
        ]
        capability = {
            "task_id": review_task,
            "attempt": 0,
            "packet_sha256": packet_sha,
        }
        with mock.patch.object(
            sys, "stdout", io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        ) as output:
            code = helper.import_reverse_base(import_operands, capability)
            output.flush()
            import_receipt = json.loads(output.buffer.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(import_receipt["base_sha"], implementation_sha)
        self.assertEqual(import_receipt["pack_sha256"], sha256(exported.stdout))
        self.assertEqual(snapshot(coordinator_repo), coordinator_before)

        # Claude on the coordinator reviews the exact result in a detached repo-native
        # worktree.  The review claims no writes and the registered checkout
        # remains clean while the provider-visible source is read-only.
        review_tree = self.root / "review-worktree"
        subprocess.run(
            [
                "git", "-C", str(coordinator_repo), "worktree", "add", "-q", "--detach",
                str(review_tree), implementation_sha,
            ],
            check=True,
        )
        try:
            self.assertEqual(
                (review_tree / "feature.txt").read_text(encoding="utf-8"),
                "implementation v1\n",
            )
            for current, directories, files in os.walk(review_tree):
                os.chmod(current, 0o500)
                for name in files:
                    path = Path(current) / name
                    if not path.is_symlink():
                        os.chmod(path, 0o400)
            if os.geteuid() != 0:
                with self.assertRaises(PermissionError):
                    (review_tree / "feature.txt").write_text(
                        "reviewer mutation\n", encoding="utf-8"
                    )
            self.assertEqual(snapshot(coordinator_repo), coordinator_before)
        finally:
            for current, directories, files in os.walk(review_tree):
                os.chmod(current, 0o700)
                for name in files:
                    path = Path(current) / name
                    if not path.is_symlink():
                        os.chmod(path, 0o600)
            subprocess.run(
                ["git", "-C", str(coordinator_repo), "worktree", "remove", "--force", str(review_tree)],
                check=True,
            )

        # The remediation starts exactly at the implementation result, not at
        # the original root base, and produces one inspectable follow-up commit.
        remediation_tree = self.root / "remediation-worktree"
        subprocess.run(
            [
                "git", "-C", str(self.repo), "worktree", "add", "-q", "--detach",
                str(remediation_tree), implementation_sha,
            ],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(remediation_tree), "config", "user.email", "test@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(remediation_tree), "config", "user.name", "AI Link Test"],
            check=True,
        )
        (remediation_tree / "feature.txt").write_text(
            "implementation v1\nreview remediation\n", encoding="utf-8"
        )
        subprocess.run(["git", "-C", str(remediation_tree), "add", "feature.txt"], check=True)
        subprocess.run(
            ["git", "-C", str(remediation_tree), "commit", "-qm", "remediate review"],
            check=True,
        )
        remediation_sha = subprocess.check_output(
            ["git", "-C", str(remediation_tree), "rev-parse", "HEAD"], text=True
        ).strip()
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(remediation_tree), "rev-parse", "HEAD^"], text=True
            ).strip(),
            implementation_sha,
        )
        remediation_paths = subprocess.check_output(
            [
                "git", "-C", str(remediation_tree), "diff", "--name-only",
                implementation_sha, remediation_sha,
            ],
            text=True,
        ).splitlines()
        self.assertEqual(remediation_paths, ["feature.txt"])
        subprocess.run(
            ["git", "-C", str(self.repo), "worktree", "remove", "--force", str(remediation_tree)],
            check=True,
        )
        self.assertEqual(self.checkout_snapshot(), pro_before)
        self.assertEqual(snapshot(coordinator_repo), coordinator_before)

        lineage = {
            implement_task: None,
            review_task: implement_task,
            remediation_task: review_task,
        }
        provenance = {
            implement_task: {
                "base_sha": initial_sha,
                "result_sha": implementation_sha,
                "changed_paths": ["feature.txt"],
                "tests": [{"command": "implement fixture", "status": "passed", "detail": ""}],
                "artifacts": [],
            },
            review_task: {
                "base_sha": implementation_sha,
                "result_sha": implementation_sha,
                "changed_paths": [],
                "tests": [{"command": "read exact source", "status": "passed", "detail": ""}],
                "artifacts": [],
            },
            remediation_task: {
                "base_sha": implementation_sha,
                "result_sha": remediation_sha,
                "changed_paths": remediation_paths,
                "tests": [{"command": "remediation fixture", "status": "passed", "detail": ""}],
                "artifacts": [],
            },
        }
        self.assertEqual(lineage[review_task], implement_task)
        self.assertEqual(lineage[remediation_task], review_task)
        self.assertEqual(provenance[review_task]["changed_paths"], [])
        self.assertEqual(provenance[remediation_task]["base_sha"], implementation_sha)
        self.assertEqual(provenance[remediation_task]["result_sha"], remediation_sha)
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.repo), "remote", "get-url", "origin"], text=True
            ).strip(),
            "git@github.com:example-org/demo.git",
        )

    def test_real_coordinator_revert_readd_delta_streams_into_real_import_without_bitmaps(self):
        subprocess.run(
            ["git", "-C", str(self.source), "config", "pack.useBitmaps", "false"],
            check=True,
        )
        (self.source / "reverted.txt").write_text("same historical blob\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.source), "add", "reverted.txt"], check=True)
        subprocess.run(["git", "-C", str(self.source), "commit", "-qm", "A add X"], check=True)
        blob_a = subprocess.check_output(
            ["git", "-C", str(self.source), "rev-parse", "HEAD:reverted.txt"], text=True
        ).strip()
        (self.source / "reverted.txt").unlink()
        subprocess.run(["git", "-C", str(self.source), "add", "-u", "reverted.txt"], check=True)
        subprocess.run(["git", "-C", str(self.source), "commit", "-qm", "H delete X"], check=True)
        have = subprocess.check_output(
            ["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True
        ).strip()
        (self.source / "reverted.txt").write_text("same historical blob\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.source), "add", "reverted.txt"], check=True)
        subprocess.run(["git", "-C", str(self.source), "commit", "-qm", "B re-add X"], check=True)
        base = subprocess.check_output(
            ["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True
        ).strip()
        blob_b = subprocess.check_output(
            ["git", "-C", str(self.source), "rev-parse", "HEAD:reverted.txt"], text=True
        ).strip()
        self.assertEqual(blob_a, blob_b)
        self.seed_target_have(have)

        helper_path = SESSION_HELPER
        loader = importlib.machinery.SourceFileLoader(
            f"fleet_marshal_coordinator_cross_boundary_{id(self)}", str(helper_path)
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        loader.exec_module(helper)
        spool_root = self.root / "base-spool"
        helper.BASE_SPOOL_ROOT = spool_root
        helper.ALLOWED_ROOTS = (str(self.root),)
        helper.GIT_BIN = "/usr/bin/git"
        helper.AGENT_USER = pwd.getpwuid(os.getuid()).pw_name
        if not Path("/proc/self/fd").is_dir():
            helper._fd_path = lambda descriptor: f"/dev/fd/{descriptor}"

        packet_sha = "b" * 64
        operands = [
            str(self.source),
            TASK_ID,
            ATTEMPT,
            packet_sha,
            base,
            "github.com/example-org/demo",
            have,
        ]
        capability = {
            "task_id": TASK_ID,
            "attempt": 0,
            "packet_sha256": packet_sha,
            "transfer": {"have_sha": have},
        }

        class Output:
            def __init__(self):
                self.buffer = io.BytesIO()

            def write(self, value):
                return self.buffer.write(value.encode("utf-8"))

            def flush(self):
                pass

        stdout, stderr = Output(), Output()
        saved = sys.stdout, sys.stderr
        source_before = (
            subprocess.check_output(
                ["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True
            ).strip(),
            (self.source / ".git/index").read_bytes(),
            subprocess.check_output(
                ["git", "-C", str(self.source), "status", "--porcelain=v1", "-z"]
            ),
        )
        # The runner's own directory is closed to the account that owns the checkout.
        closed, started_in = self.root / "service", os.getcwd()
        closed.mkdir()
        os.chdir(closed)
        closed.chmod(0)
        try:
            sys.stdout, sys.stderr = stdout, stderr
            code = helper.exact_base_transfer("export-base", operands, capability)
        finally:
            sys.stdout, sys.stderr = saved
            closed.chmod(0o700)
            os.chdir(started_in)
        self.assertEqual(code, 0, stderr.buffer.getvalue())
        self.assertEqual(stderr.buffer.getvalue(), b"")
        raw_receipt = stdout.buffer.getvalue()
        import fleet_marshal.base_import as base_import

        with mock.patch.object(base_import, "BASE_SPOOL_ROOT", spool_root):
            parsed = BasePackReceipt.parse(
                raw_receipt,
                task_id=TASK_ID,
                attempt=1,
                packet_sha256=packet_sha,
                base_sha=base,
                repo_identity="github.com/example-org/demo",
            )
        self.assertEqual(parsed.have_sha, have)
        root_bound = parsed.file_input()
        self.assertEqual(root_bound.owner_uid, 0)
        # The shipped helper runs as root. This source-tree fixture deliberately
        # runs it as the test uid, so adapt only the fixture's expected inode
        # owner; production parsing and FileInput remain hard-bound to uid 0.
        fixture_input = replace(root_bound, owner_uid=os.getuid())
        import_operands = [
            "demo",
            TASK_ID,
            ATTEMPT,
            packet_sha,
            base,
            "github.com/example-org/demo",
            parsed.have_sha,
            str(parsed.pack_bytes),
            parsed.pack_sha256,
        ]
        claims = {
            "schema_version": 1,
            "provider": "codex",
            "host": CODEX_MAC,
            "verb": "import-base",
            "task_id": TASK_ID,
            "attempt": 1,
            "packet_sha256": packet_sha,
            "operands_sha256": hash_object(import_operands),
            "payload_sha256": parsed.pack_sha256,
            "lease_id": None,
            "lease_owner": None,
        }
        token = mint(claims, self.capability_key)
        before = self.checkout_snapshot()
        outcome = LiveExecutor(
            binaries={"ai-link-remote": str(self.endpoint)},
            env=self.environment,
        ).run(
            Command(
                "real-cross-boundary-import",
                ("ai-link-remote", "import-base", token, *import_operands),
                stdin_file=fixture_input,
                timeout=120,
            )
        )
        self.assertEqual(outcome.exit_code, 0, outcome.stderr)
        receipt = validate_import_receipt(outcome.stdout, source=parsed, project="demo")
        self.assertEqual(receipt["base_sha"], base)
        self.assertEqual(receipt["have_sha"], have)
        self.assertEqual(receipt["pack_sha256"], parsed.pack_sha256)
        self.assertEqual(self.checkout_snapshot(), before)
        source_after = (
            subprocess.check_output(
                ["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True
            ).strip(),
            (self.source / ".git/index").read_bytes(),
            subprocess.check_output(
                ["git", "-C", str(self.source), "status", "--porcelain=v1", "-z"]
            ),
        )
        self.assertEqual(source_after, source_before)

    def run_bound(self, verb: str, operands: list[str]) -> subprocess.CompletedProcess:
        token = endpoint_token(
            self.capability_key, "codex", CODEX_MAC, verb, operands, b""
        )
        return subprocess.run(
            [str(self.endpoint), verb, token, *operands],
            env=self.environment,
            capture_output=True,
            check=False,
        )

    def seed_installed_pack(self, *, include_index: bool) -> str:
        """Model a kill after publishing pack, optionally after its index."""
        quarantine = self.root / "seed-objects"
        (quarantine / "pack").mkdir(parents=True)
        indexed = subprocess.run(
            ["git", "-C", str(self.repo), "index-pack", "--stdin"],
            input=self.pack,
            capture_output=True,
            check=True,
            env={**os.environ, "GIT_OBJECT_DIRECTORY": str(quarantine)},
        )
        pack_id = indexed.stdout.decode("ascii").split()[-1]
        target = self.repo / ".git/objects/pack"
        target.mkdir(parents=True, exist_ok=True)
        installed_pack = target / f"pack-{pack_id}.pack"
        shutil.copyfile(
            quarantine / "pack" / f"pack-{pack_id}.pack",
            installed_pack,
        )
        installed_pack.chmod(0o400)
        if include_index:
            installed_index = target / f"pack-{pack_id}.idx"
            shutil.copyfile(
                quarantine / "pack" / f"pack-{pack_id}.idx",
                installed_index,
            )
            installed_index.chmod(0o400)
        return pack_id

    def test_retry_recovers_a_crash_after_pack_publish(self):
        before = self.checkout_snapshot()
        pack_id = self.seed_installed_pack(include_index=False)
        imported = self.import_pack(self.pack)
        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        receipt = json.loads(imported.stdout)
        self.assertEqual(receipt["pack_id"], pack_id)
        self.assertTrue((self.repo / f".git/objects/pack/pack-{pack_id}.idx").is_file())
        self.assertEqual(self.checkout_snapshot(), before)

    def test_retry_recovers_a_crash_after_index_before_ref(self):
        before = self.checkout_snapshot()
        pack_id = self.seed_installed_pack(include_index=True)
        imported = self.import_pack(self.pack)
        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        receipt = json.loads(imported.stdout)
        self.assertEqual(receipt["pack_id"], pack_id)
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.repo), "rev-parse", receipt["quarantine_ref"]],
                text=True,
            ).strip(),
            self.base,
        )
        self.assertEqual(self.checkout_snapshot(), before)

    def test_retry_accepts_a_git_published_read_only_pack(self):
        before = self.checkout_snapshot()
        pack_id = self.seed_installed_pack(include_index=True)
        pack_dir = self.repo / ".git/objects/pack"
        (pack_dir / f"pack-{pack_id}.pack").chmod(0o444)
        (pack_dir / f"pack-{pack_id}.idx").chmod(0o444)
        imported = self.import_pack(self.pack)
        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        self.assertEqual(json.loads(imported.stdout)["pack_id"], pack_id)
        self.assertEqual(self.checkout_snapshot(), before)

    def test_terminal_cleanup_removes_only_the_task_import_ref_and_receipt(self):
        self._check_terminal_import_cleanup(missing_meta=False)

    def test_terminal_cleanup_missing_meta_still_requires_retained_verified_git(self):
        self._check_terminal_import_cleanup(missing_meta=True)

    def _check_terminal_import_cleanup(self, *, missing_meta):
        before = self.checkout_snapshot()
        imported = self.import_pack(self.pack)
        self.assertEqual(imported.returncode, 0, imported.stderr.decode())
        receipt = json.loads(imported.stdout)
        prepared = self.run_bound(
            "prepare", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base]
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        directory = self.endpoint_root / "tasks" / TASK_ID / "attempt-1"
        (directory / "meta.json").write_text(
            '{"state":"done","work_preserved":false}\n', encoding="utf-8"
        )
        branch = json.loads(prepared.stdout)["branch"]
        (directory / "worktree-state.json").write_text(json.dumps(dict(valid=True, head=self.base, branch=branch)))
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "refs/heads/" + branch, self.base], check=True)
        if missing_meta:
            (directory / "meta.json").unlink()
        cleaned = self.run_bound(
            "cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA]
        )
        self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
        self.assertFalse((directory / "import-base.json").exists())
        self.assertNotEqual(
            subprocess.run(
                ["git", "-C", str(self.repo), "show-ref", "--verify", "--quiet", receipt["quarantine_ref"]]
            ).returncode,
            0,
        )
        self.assertEqual(self.checkout_snapshot(), before)

    def test_cleanup_removes_all_terminal_attempt_trees_but_keeps_patches(self):
        self.assertEqual(self.import_pack(self.pack).returncode, 0)
        trees, directories, branches = [], [], []
        for attempt in ('1', '2'):
            prepared = self.run_bound('prepare', ['demo', TASK_ID, attempt, PAYLOAD_SHA, self.base])
            self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
            info = json.loads(prepared.stdout)
            tree = Path(info['worktree'])
            directory = self.endpoint_root / 'tasks' / TASK_ID / ('attempt-' + attempt)
            (directory / 'meta.json').write_text('{"state":"done","work_preserved":false}')
            (directory / 'worktree-state.json').write_text(json.dumps(
                dict(valid=True, head=self.base, branch=info['branch'])))
            (directory / 'recovery.patch').write_bytes(b'keep recovery ' + attempt.encode())
            subprocess.run(['git', '-C', str(self.repo), 'update-ref',
                            'refs/heads/' + info['branch'], self.base], check=True)
            trees.append(tree)
            directories.append(directory)
            branches.append(info['branch'])
        (directories[0] / 'runner.pid').write_text(str(os.getpid()))
        busy = self.run_bound('cleanup', ['demo', TASK_ID, '2', PAYLOAD_SHA])
        self.assertNotEqual(busy.returncode, 0, busy.stdout.decode())
        self.assertTrue(trees[0].exists())
        (directories[0] / 'runner.pid').unlink()
        alternate = self.endpoint_root / 'worktrees/foreign/attempt-1/.git/objects/info/alternates'
        alternate.parent.mkdir(parents=True)
        alternate.write_text(str(trees[0] / '.git/objects') + '\n')
        refused = self.run_bound('cleanup', ['demo', TASK_ID, '2', PAYLOAD_SHA])
        self.assertNotEqual(refused.returncode, 0, refused.stdout.decode())
        self.assertTrue(trees[0].exists())
        alternate.unlink()
        # Attempt 3 failed before preparation. Its absence must not prevent
        # cleanup of the older trees, nor create a fictitious attempt identity.
        remaining = sorted(int(attempt) for attempt, tree in zip(('1', '2'), trees) if tree.exists())
        cleaned = self.run_bound('cleanup', ['demo', TASK_ID, '3', PAYLOAD_SHA])
        self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
        # Report exactly the trees this retry removed, never one already gone.
        self.assertEqual(sorted(json.loads(cleaned.stdout)['attempts_cleaned']), remaining)
        self.assertFalse((directories[0].parent / 'attempt-3').exists())
        for index, (tree, directory, branch) in enumerate(zip(trees, directories, branches), 1):
            self.assertFalse(tree.exists())
            self.assertEqual((directory / 'recovery.patch').read_bytes(), b'keep recovery ' + str(index).encode())
            self.assertEqual(subprocess.check_output(['git', '-C', str(self.repo), 'rev-parse', branch],
                             text=True).strip(), self.base)
        repeated = self.run_bound('cleanup', ['demo', TASK_ID, '3', PAYLOAD_SHA])
        self.assertEqual(repeated.returncode, 0, repeated.stderr.decode())

    def test_cleanup_absent_attempt_refuses_unbound_remnants(self):
        tree = self.endpoint_root / 'worktrees' / TASK_ID.removeprefix('task-') / 'attempt-1'
        tree.mkdir(parents=True)
        (tree / 'draft').write_text('keep')
        refused = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b'missing attempt metadata', refused.stderr)
        self.assertEqual((tree / 'draft').read_text(), 'keep')

    def test_cleanup_accepts_manual_removal_marker_and_retains_rescue(self):
        self.assertEqual(self.import_pack(self.pack).returncode, 0)
        prepared = self.run_bound('prepare', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base])
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        tree = Path(json.loads(prepared.stdout)['worktree'])
        marker = tree.with_suffix('.isolated')
        identity = json.loads(marker.read_text())
        info = tree.stat()
        identity['cleanup'] = dict(head=self.base, dev=info.st_dev, ino=info.st_ino,
                                   by='manual-20261014')
        marker.write_text(json.dumps(identity))
        directory = self.endpoint_root / 'tasks' / TASK_ID / 'attempt-1'
        (directory / 'recovery.patch').write_bytes(b'retain rescue')
        shutil.rmtree(tree)  # Only this test's disposable repository fixture.
        for _ in range(2):
            cleaned = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
            self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
            self.assertEqual((directory / 'recovery.patch').read_bytes(), b'retain rescue')
            # Retry identity moves beside the attempt metadata once the tree is gone.
            kept = marker if marker.exists() else directory / 'cleaned-isolated.json'
            self.assertEqual(json.loads(kept.read_text()), identity)

    def test_cleanup_of_prepared_only_tree_requires_clean_retained_base(self):
        self.assertEqual(self.import_pack(self.pack).returncode, 0)
        prepared = self.run_bound('prepare', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base])
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        tree = Path(json.loads(prepared.stdout)['worktree'])
        directory = self.endpoint_root / 'tasks' / TASK_ID / 'attempt-1'
        self.assertFalse((directory / 'meta.json').exists())
        self.assertFalse((directory / 'worktree-state.json').exists())
        (directory / 'recovery.patch').write_bytes(b'keep this patch')
        draft = tree / 'draft.txt'
        draft.write_text('unsaved work')
        refused = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70, refused.stderr.decode())
        self.assertIn(b'unsaved changes', refused.stderr)
        self.assertEqual(draft.read_text(), 'unsaved work')
        (tree / '.git/info/exclude').write_text('draft.txt\n')
        refused = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70, refused.stderr.decode())
        self.assertIn(b'unsaved changes', refused.stderr)
        self.assertEqual(draft.read_text(), 'unsaved work')
        draft.unlink()
        subprocess.run(['git', '-C', str(tree), 'commit', '--allow-empty', '-qm', 'private work'], check=True)
        refused = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70, refused.stderr.decode())
        self.assertIn(b'private HEAD differs', refused.stderr)
        # Only reset this disposable fixture, never a user's worktree.
        subprocess.run(['git', '-C', str(tree), 'reset', '--soft', self.base], check=True)
        import_ref = f'refs/ai-link/import/{TASK_ID.removeprefix("task-")}/attempt-{ATTEMPT}'
        subprocess.run(['git', '-C', str(self.repo), 'update-ref', '-d', import_ref], check=True)
        refused = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70, refused.stderr.decode())
        self.assertIn(b'not retained', refused.stderr)
        self.assertTrue(tree.exists())
        subprocess.run(['git', '-C', str(self.repo), 'update-ref', import_ref, self.base], check=True)
        # The reset left "private work" only in the reflog and ORIG_HEAD: keep it.
        held = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(held.returncode, 70, held.stderr.decode())
        self.assertIn(b'outside its branch', held.stderr)
        self.assertTrue(tree.exists())
        # Only this disposable fixture: drop the stray commit's last references.
        subprocess.run(['git', '-C', str(tree), 'reflog', 'expire', '--expire=now', '--all'], check=True)
        subprocess.run(['git', '-C', str(tree), 'update-ref', '-d', 'ORIG_HEAD'], check=True)
        cleaned = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
        self.assertFalse(tree.exists())
        self.assertEqual((directory / 'recovery.patch').read_bytes(), b'keep this patch')
        repeated = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(repeated.returncode, 0, repeated.stderr.decode())

    def test_cleanup_reads_crash_verification_instead_of_assuming_prepared_only(self):
        self.assertEqual(self.import_pack(self.pack).returncode, 0)
        prepared = self.run_bound('prepare', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base])
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        tree = Path(json.loads(prepared.stdout)['worktree'])
        branch = json.loads(prepared.stdout)['branch']
        directory = self.endpoint_root / 'tasks' / TASK_ID / 'attempt-1'
        snapshot = directory / 'worktree-state.crash.json'
        snapshot.write_text(json.dumps(dict(valid=False, head=self.base, branch=branch)))
        refused = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertNotEqual(refused.returncode, 0)
        self.assertTrue(tree.exists())
        snapshot.write_text(json.dumps(dict(valid=True, head=self.base, branch=branch)))
        subprocess.run(['git', '-C', str(self.repo), 'update-ref', 'refs/heads/' + branch, self.base], check=True)
        cleaned = self.run_bound('cleanup', ['demo', TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
        self.assertFalse(tree.exists())
        self.assertTrue(snapshot.exists())

    def test_cleanup_preserves_private_commit_and_refuses_conflicting_branch(self):
        self.assertEqual(self.import_pack(self.pack).returncode, 0)
        prepared = self.run_bound("prepare", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base])
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        tree = Path(json.loads(prepared.stdout)["worktree"])
        branch = json.loads(prepared.stdout)["branch"]
        (tree / "new.txt").write_text("unique result\n")
        subprocess.run(["git", "-C", str(tree), "add", "new.txt"], check=True)
        subprocess.run(["git", "-C", str(tree), "commit", "-qm", "result"], check=True)
        head = subprocess.check_output(["git", "-C", str(tree), "rev-parse", "HEAD"], text=True).strip()
        directory = self.endpoint_root / "tasks" / TASK_ID / "attempt-1"
        (directory / "meta.json").write_text('{"state":"done","work_preserved":false}\n')
        (directory / "worktree-state.json").write_text(json.dumps(dict(valid=True, head=head, branch=branch)))
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "refs/heads/" + branch, self.base], check=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertIn(b"exact task commit is not retained", refused.stderr)
        self.assertTrue(tree.exists())
        self.assertFalse((directory / "cleaned.json").exists())
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "-d", "refs/heads/" + branch, self.base], check=True)
        missing = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertNotEqual(missing.returncode, 0)
        self.assertTrue(tree.exists())
        subprocess.run(["git", "-C", str(self.repo), "fetch", "--no-write-fetch-head", str(tree), branch + ":" + branch], check=True, capture_output=True)
        extra = subprocess.check_output(["git", "-C", str(tree), "commit-tree", "HEAD^{tree}", "-p", head, "-m", "private extra"], text=True).strip()
        subprocess.run(["git", "-C", str(tree), "update-ref", "refs/heads/extra", extra], check=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertIn(b"additional private commits", refused.stderr)
        self.assertTrue(tree.exists())
        subprocess.run(["git", "-C", str(self.repo), "fetch", "--no-write-fetch-head", str(tree),
                        "refs/heads/extra:refs/heads/extra"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "-d", "refs/heads/extra", extra], check=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertIn(b"additional private commits", refused.stderr)
        self.assertTrue(tree.exists(), "an unreferenced object is not durable retention")
        for repo in (tree, self.repo):
            subprocess.run(["git", "-C", str(repo), "replace", extra, head], check=True)
            refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
            self.assertEqual(refused.returncode, 70)
            self.assertIn(b"additional private commits", refused.stderr)
            self.assertTrue(tree.exists(), "replacement must not hide unique history")
            subprocess.run(["git", "-C", str(repo), "replace", "-d", extra], check=True, capture_output=True)
        retained_tip = subprocess.check_output(["git", "-C", str(self.repo), "commit-tree",
            head + "^{tree}", "-p", extra, "-m", "retained descendant"], text=True).strip()
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "refs/heads/retained-other", retained_tip], check=True)
        for repo in (tree, self.repo):
            for relative in ("info/grafts", "shallow"):
                history_marker = repo / ".git" / relative
                history_marker.write_text(head + "\n")
                refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
                self.assertEqual(refused.returncode, 70)
                self.assertIn(b"truncated or grafted Git history", refused.stderr)
                self.assertTrue(tree.exists())
                history_marker.unlink()
        blob = subprocess.check_output(["git", "-C", str(tree), "hash-object", "-w", "--stdin"],
                                       input=b"private blob only\n").decode().strip()
        subprocess.run(["git", "-C", str(tree), "update-ref", "refs/tags/private-blob", blob], check=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertIn(b"additional private commits", refused.stderr)
        subprocess.run(["git", "-C", str(tree), "update-ref", "-d", "refs/tags/private-blob"], check=True)
        subprocess.run(["git", "-C", str(tree), "tag", "-a", "private-tag", "-m", "keep annotation", head], check=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertIn(b"additional private commits", refused.stderr)
        subprocess.run(["git", "-C", str(tree), "tag", "-d", "private-tag"], check=True, capture_output=True)
        (directory / "result.patch").write_text("retained recovery bytes")
        (directory / "runner.pid").write_text(str(os.getpid()))
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 69)
        self.assertIn(b"task process is alive", refused.stderr)
        (directory / "runner.pid").unlink()
        (tree / "unsaved.txt").write_text("not in result")
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertIn(b"unsaved changes", refused.stderr)
        self.assertEqual((tree / "unsaved.txt").read_text(), "not in result")
        (tree / "unsaved.txt").unlink()
        marker = self.repo.parent / "cleanup-must-not-execute"
        (tree / ".git/info/attributes").write_text("new.txt filter=untrusted\n")
        subprocess.run(["git", "-C", str(tree), "config", "extensions.worktreeConfig", "true"], check=True)
        (tree / ".git/config.worktree").write_text('[filter "untrusted"]\n clean = touch ' + shlex.quote(str(marker)) + '\n')
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(marker.exists())
        (tree / ".git/config.worktree").unlink()
        subprocess.run(["git", "-C", str(tree), "config", "--unset", "extensions.worktreeConfig"], check=True)
        (tree / ".git/info/attributes").unlink()
        for name in ("commondir", "modules"):
            blocked = tree / ".git" / name
            blocked.write_text("/untrusted\n")
            refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse(marker.exists())
            blocked.unlink()
        original_head = (tree / ".git/HEAD").read_bytes()
        (tree / ".git/HEAD").unlink()
        os.mkfifo(tree / ".git/HEAD")
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertIn(b"nonregular private Git metadata", refused.stderr)
        (tree / ".git/HEAD").unlink()
        (tree / ".git/HEAD").write_bytes(original_head)
        subprocess.run(["git", "-C", str(tree), "update-index", "--add", "--cacheinfo", "160000," + head + ",nested"], check=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertIn(b"private Git submodules", refused.stderr)
        self.assertFalse(marker.exists())
        subprocess.run(["git", "-C", str(tree), "update-index", "--force-remove", "nested"], check=True)
        subprocess.run(["git", "-C", str(tree), "config", "filter.untrusted.clean", "false"], check=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertIn(b"executable or redirected private Git config", refused.stderr)
        self.assertTrue(tree.exists())
        subprocess.run(["git", "-C", str(tree), "config", "--remove-section", "filter.untrusted"], check=True)
        subprocess.run(["git", "-C", str(tree), "update-index", "--assume-unchanged", "new.txt"], check=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertIn(b"hidden private worktree modifications", refused.stderr)
        self.assertTrue(tree.exists())
        subprocess.run(["git", "-C", str(tree), "update-index", "--no-assume-unchanged", "new.txt"], check=True)
        (tree / "node_modules").mkdir()
        (tree / ".git/info/exclude").write_text("node_modules/\n")
        dependency = tree.parent.parent / "other-task" / "attempt-1" / "node_modules"
        dependency.parent.mkdir(parents=True)
        dependency.symlink_to(tree / "node_modules")
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertIn(b"another attempt uses these dependencies", refused.stderr)
        dependency.unlink()
        other_alternate = dependency.parent / ".git/objects/info/alternates"
        other_alternate.parent.mkdir(parents=True)
        os.mkfifo(other_alternate)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertIn(b"unsafe Git alternates metadata", refused.stderr)
        self.assertTrue(tree.exists())
        other_alternate.unlink()
        alternate = self.repo / ".git/objects/info/alternates"
        alternate.write_text(str(tree / ".git/objects") + "\n")
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertIn(b"uses this Git object store", refused.stderr)
        self.assertTrue(tree.exists())
        alternate.unlink()
        if sys.platform == "darwin":
            process = subprocess.Popen(["/bin/sleep", "30"], cwd=tree)
            try:
                refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
                self.assertEqual(refused.returncode, 69)
                self.assertIn(b"process still uses the task directory", refused.stderr)
            finally:
                process.terminate()
                process.wait(timeout=5)
        for _ in range(2):
            cleaned = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
            self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
            self.assertEqual(json.loads(cleaned.stdout), {
                "state": "cleaned", "identity_retained": True, "branch_kept": branch,
                "attempts_cleaned": [1],
            })
        self.assertFalse(tree.exists())
        self.assertEqual((directory / "result.patch").read_text(), "retained recovery bytes")
        self.assertEqual(subprocess.check_output(["git", "-C", str(self.repo), "rev-parse", branch], text=True).strip(), head)
        self.assertEqual(subprocess.check_output(["git", "-C", str(self.repo), "show", branch + ":new.txt"], text=True), "unique result\n")

    def test_cleanup_resumes_partial_private_deletion_without_git_metadata(self):
        self.assertEqual(self.import_pack(self.pack).returncode, 0)
        prepared = self.run_bound("prepare", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base])
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        tree = Path(json.loads(prepared.stdout)["worktree"])
        branch = json.loads(prepared.stdout)["branch"]
        directory = self.endpoint_root / "tasks" / TASK_ID / "attempt-1"
        (directory / "meta.json").write_text('{"state":"done","work_preserved":false}')
        (directory / "worktree-state.json").write_text(json.dumps(dict(valid=True, head=self.base, branch=branch)))
        (directory / "result.patch").write_text("keep result")
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "refs/heads/" + branch, self.base], check=True)
        pending = tree.with_name(tree.name + ".deleting")
        pending.symlink_to(tree, target_is_directory=True)
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertTrue(tree.exists())
        pending.unlink()
        marker = Path(str(tree) + ".isolated")
        identity = json.loads(marker.read_text())
        info = tree.stat()
        identity["cleanup"] = dict(head=self.base, dev=info.st_dev, ino=info.st_ino)
        marker.write_text(json.dumps(identity))
        tree.rename(pending)
        shutil.rmtree(pending / ".git")  # interruption after partial removal
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "-d", "refs/heads/" + branch], check=True)
        tree.mkdir()
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertTrue(pending.exists())
        tree.rmdir()
        identity["cleanup"]["ino"] += 1
        marker.write_text(json.dumps(identity))
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertEqual(refused.returncode, 70)
        self.assertTrue(pending.exists())
        identity["cleanup"]["ino"] -= 1
        marker.write_text(json.dumps(identity))
        (pending / "read-only-directory").mkdir(mode=0o500)
        for _ in range(2):
            cleaned = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
            self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
        self.assertFalse(pending.exists())
        self.assertEqual((directory / "result.patch").read_text(), "keep result")
        self.assertEqual(subprocess.check_output(["git", "-C", str(self.repo), "rev-parse", self.base + "^{commit}"], text=True).strip(), self.base)

    def test_cleanup_does_not_report_success_when_linked_tree_removal_fails(self):
        self.assertEqual(self.import_pack(self.pack).returncode, 0)
        prepared = self.run_bound("prepare", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base])
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        tree = Path(json.loads(prepared.stdout)["worktree"])
        branch = json.loads(prepared.stdout)["branch"]
        shutil.rmtree(tree)
        Path(str(tree) + ".isolated").unlink()
        subprocess.run(["git", "-C", str(self.repo), "worktree", "add", "-b", branch, str(tree), self.base], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "worktree", "lock", str(tree)], check=True)
        directory = self.endpoint_root / "tasks" / TASK_ID / "attempt-1"
        (directory / "meta.json").write_text('{"state":"done","work_preserved":false}\n')
        (directory / "result.patch").write_text("keep result")
        refused = self.run_bound("cleanup", ["demo", TASK_ID, ATTEMPT, PAYLOAD_SHA])
        self.assertNotEqual(refused.returncode, 0)
        self.assertTrue(tree.exists())
        self.assertFalse((directory / "cleaned.json").exists())
        self.assertEqual((directory / "result.patch").read_text(), "keep result")

    def test_private_pack_import_and_exact_retry_preserve_registered_checkout(self):
        before = self.checkout_snapshot()
        attempt_dir = self.endpoint_root / "tasks" / TASK_ID / "attempt-1"
        attempt_dir.mkdir(parents=True)
        (attempt_dir / ".import-base.incoming.999").write_bytes(b"killed receive")
        stale_objects = attempt_dir / ".import-base.objects.999"
        stale_objects.mkdir()
        (stale_objects / "partial").write_bytes(b"killed index-pack")
        self.assertNotEqual(
            subprocess.run(
                ["git", "-C", str(self.repo), "cat-file", "-e", f"{self.base}^{{commit}}"]
            ).returncode,
            0,
        )
        first = self.import_pack(self.pack)
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        # Crash-window recovery after the pack/ref became durable but before
        # the receipt did: the exact retry recreates only the same receipt.
        (attempt_dir / "import-base.json").unlink()
        recovered = self.import_pack(self.pack)
        self.assertEqual(recovered.returncode, 0, recovered.stderr.decode())
        second = self.import_pack(self.pack)
        self.assertEqual(second.returncode, 0, second.stderr.decode())
        self.assertEqual(first.stdout, recovered.stdout)
        self.assertEqual(first.stdout, second.stdout)
        receipt = json.loads(first.stdout)
        self.assertEqual(receipt["pack_sha256"], sha256(self.pack))
        self.assertEqual(receipt["pack_bytes"], len(self.pack))
        self.assertTrue(receipt["closure_complete"])
        self.assertEqual(
            receipt["quarantine_ref"],
            f"refs/ai-link/import/{TASK_ID.removeprefix('task-')}/attempt-1",
        )
        self.assertEqual(
            subprocess.run(
                [
                    "git", "-C", str(self.repo), "rev-list", "--objects",
                    "--no-object-names", "--missing=error", self.base,
                ],
                stdout=subprocess.DEVNULL,
            ).returncode,
            0,
        )
        self.assertEqual(self.checkout_snapshot(), before)
        self.assertFalse((attempt_dir / ".verify-pack.err").exists())
        self.assertFalse(any(path.name.startswith(".import-base.") for path in attempt_dir.iterdir()))

    def test_concurrent_exact_import_has_one_durable_writer(self):
        before = self.checkout_snapshot()
        operands = [
            "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base,
            "github.com/example-org/demo", str(len(self.pack)), sha256(self.pack),
        ]
        token = endpoint_token(
            self.capability_key, "codex", CODEX_MAC, "import-base", operands, self.pack
        )
        command = [str(self.endpoint), "import-base", token, *operands]
        contenders = [
            subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=self.environment,
            )
            for _ in range(2)
        ]
        try:
            # Each contender may acquire the endpoint's global import lock
            # first. Feed them concurrently so the lock winner can never wait
            # for input held back while this test waits on the lock loser.
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(process.communicate, self.pack, 30) for process in contenders]
                results = [future.result(timeout=35) for future in futures]
        finally:
            for process in contenders:
                if process.poll() is None:
                    process.kill()
                process.communicate()
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
        self.assertEqual([process.returncode for process in contenders], [0, 0], results)
        self.assertEqual(results[0][0], results[1][0])
        self.assertEqual(self.checkout_snapshot(), before)
        receipt = self.endpoint_root / "tasks" / TASK_ID / "attempt-1/import-base.json"
        self.assertEqual(json.loads(receipt.read_text()), json.loads(results[0][0]))

    def test_truncation_digest_corruption_and_extra_objects_refuse_without_checkout_drift(self):
        attacks = [
            (self.pack[:-1], None),
            (self.pack[:-1], self.pack),
            (self.pack[:-1] + bytes([self.pack[-1] ^ 1]), self.pack),
        ]
        blob = subprocess.check_output(
            ["git", "-C", str(self.source), "hash-object", "-w", "--stdin"],
            input=b"unreachable extra object",
        ).decode().strip()
        extra_pack = subprocess.run(
            ["git", "-C", str(self.source), "pack-objects", "--stdout", "--revs"],
            input=(self.base + "\n" + blob + "\n").encode(), capture_output=True, check=True,
        ).stdout
        attacks.append((extra_pack, extra_pack))
        for index, (document, declared) in enumerate(attacks, start=1):
            task_id = f"task-00000000-0000-4000-8000-{index:012d}"
            before = self.checkout_snapshot()
            result = self.import_pack(document, task_id=task_id, declared=declared)
            self.assertNotEqual(result.returncode, 0, (index, result.stderr))
            self.assertEqual(self.checkout_snapshot(), before)


@unittest.skipUnless(
    sys.platform == "darwin", "the restore lifecycle requires macOS kern.boottime"
)
@unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
    "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox (real ps/lsof)")
class CodexHandoffRestoreLifecycleTests(TempCase):
    requires_system_processes = True  # real ps/lsof; run this class outside the sandbox
    def setUp(self) -> None:
        super().setUp()
        self.projects = self.root / "projects"
        self.repo = self.projects / "demo"
        self.repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "AI Link Test"], check=True)
        (self.repo / "README.md").write_text("base\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "base"], check=True)
        self.base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        self.environment = dict(os.environ)
        self.environment.update({"HOME": str(self.root / "home")})
        self.capability_key, allowed = signing_material(self.root / "signing", CODEX_MAC)
        install_endpoint_verifier(Path(self.environment["HOME"]), allowed)
        self.endpoint = install_test_codex_endpoint(
            self.root,
            Path(self.environment["HOME"]) / ".local/bin/ai-link-verify-capability",
            projects=self.projects,
            endpoint_root=self.root / "endpoint",
            restore=RESTORE,
        )
        prepared = self.run_endpoint("prepare", "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA, self.base)
        self.assertEqual(prepared.returncode, 0, prepared.stderr)

    def run_endpoint(self, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
        operands = list(args[1:])
        token = endpoint_token(
            self.capability_key, "codex", CODEX_MAC, args[0], operands, stdin or b""
        )
        return subprocess.run(
            [str(self.endpoint), args[0], token, *operands],
            input=stdin,
            env=self.environment,
            capture_output=True,
            check=False,
        )

    def handoff(self) -> tuple[bytes, str, str, str]:
        (self.repo / "README.md").write_text("carried change\n", encoding="utf-8")
        patch = subprocess.check_output(
            ["git", "-C", str(self.repo), "diff", "--binary", self.base]
        )
        data = b"untracked\n"
        bundle = Bundle(
            base_sha=self.base,
            patch=patch,
            untracked=[
                {"path": "notes.md", "data": data, "sha256": sha256(data), "bytes": len(data)}
            ],
        )
        document = bundle_bytes(bundle)
        return document, "b" * 64, bundle.digest(), sha256(document)

    def restore(self, document: bytes, archive: str, bundle: str, document_sha: str):
        return self.run_endpoint(
            "restore", "demo", TASK_ID, ATTEMPT, PAYLOAD_SHA,
            archive, bundle, document_sha, stdin=document,
        )

    def test_retry_returns_the_same_durable_restore_receipt_without_reapplying(self):
        document, archive, bundle, document_sha = self.handoff()
        first = self.restore(document, archive, bundle, document_sha)
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        second = self.restore(document, archive, bundle, document_sha)
        self.assertEqual(second.returncode, 0, second.stderr.decode())
        self.assertEqual(first.stdout, second.stdout)
        receipt = json.loads(first.stdout)
        self.assertEqual(receipt["archive_sha256"], archive)
        self.assertEqual(receipt["bundle_sha256"], bundle)
        self.assertEqual(receipt["bundle_document_sha256"], document_sha)

    def test_interrupted_restore_is_reset_to_the_bound_base_then_replayed(self):
        document, archive, bundle, document_sha = self.handoff()
        directory = self.root / "endpoint" / "tasks" / TASK_ID / "attempt-1"
        worktree = (
            self.root
            / "endpoint"
            / "worktrees"
            / TASK_ID.removeprefix("task-")
            / "attempt-1"
        )
        (worktree / "README.md").write_text("partial application\n", encoding="utf-8")
        (worktree / "partial.txt").write_text("left by killed helper\n", encoding="utf-8")
        (directory / "restore.pending").write_text(
            f"{archive}|{bundle}|{document_sha}\n", encoding="utf-8"
        )
        restored = self.restore(document, archive, bundle, document_sha)
        self.assertEqual(restored.returncode, 0, restored.stderr.decode())
        self.assertEqual((worktree / "README.md").read_text(), "carried change\n")
        self.assertEqual((worktree / "notes.md").read_text(), "untracked\n")
        self.assertFalse((worktree / "partial.txt").exists())

    def test_different_handoff_cannot_reuse_the_attempt(self):
        document, archive, bundle, document_sha = self.handoff()
        self.assertEqual(self.restore(document, archive, bundle, document_sha).returncode, 0)
        collision = self.restore(document, "d" * 64, bundle, document_sha)
        self.assertEqual(collision.returncode, 65)
        self.assertIn(b"different handoff", collision.stderr)

    def test_term_exits_restore_without_applying_or_leaking_locks(self):
        document, archive, bundle, document_sha = self.handoff()
        source = self.endpoint.read_text()
        needle = '    atomic_replace "$pending_tmp" "$directory/restore.pending"'
        self.assertEqual(source.count(needle), 1)
        self.endpoint.write_text(source.replace(needle, needle + '\n    kill -TERM "$$"'))
        result = self.restore(document, archive, bundle, document_sha)
        self.assertEqual(result.returncode, 143, result.stderr.decode())
        directory = self.root / 'endpoint/tasks' / TASK_ID / 'attempt-1'
        tree = self.root / 'endpoint/worktrees' / TASK_ID.removeprefix('task-') / 'attempt-1'
        self.assertEqual((tree / 'README.md').read_text(), 'base\n')
        self.assertFalse((directory / 'restore.json').exists())
        self.assertFalse((directory / '.restore.lock').exists())
        self.assertEqual(list((self.root / 'endpoint/run/task-locks').glob('*.lock')), [])

    def test_restore_rechecks_acceptance_after_claiming_lock(self):
        document, archive, bundle, document_sha = self.handoff()
        source = self.endpoint.read_text()
        needle = '    claim_restore_lock "$directory"'
        self.assertEqual(source.count(needle), 1)
        self.endpoint.write_text(source.replace(needle, '    touch "$directory/acceptance.json"\n' + needle))
        result = self.restore(document, archive, bundle, document_sha)
        self.assertEqual(result.returncode, 69, result.stderr.decode())
        self.assertIn(b'refusing to restore after execution was accepted', result.stderr)
        tree = self.root / 'endpoint/worktrees' / TASK_ID.removeprefix('task-') / 'attempt-1'
        self.assertEqual((tree / 'README.md').read_text(), 'base\n')
        self.assertEqual(list((self.root / 'endpoint/run/task-locks').glob('*.lock')), [])


class StartResultSealTests(TempCase):
    def test_normal_start_epilogue_seals_only_macos_attempt_one(self):
        projects = self.root / "projects"
        (projects / "demo" / ".git").mkdir(parents=True)
        home = self.test_home
        key, allowed = signing_material(self.root / "signing", CODEX_MAC)
        install_endpoint_verifier(home, allowed)
        endpoint_root = self.root / "endpoint"
        endpoint = install_test_codex_endpoint(
            self.root, home / ".local/bin/ai-link-verify-capability", projects, endpoint_root,
        )
        source = CODEX_ENDPOINT.read_text()
        # Exercise the actual shell epilogue and both real helpers without a
        # provider process or host-specific process-census privileges.
        epilogue = source[:source.index("\n  status)\n", source.index("\n  start)\n"))]
        epilogue = epilogue[epilogue.rindex('\n    remove_managed_launch_files "$directory"'):].rsplit(";;", 1)[0]

        def shell_function(name):
            start = source.index(name + "() {\n")
            end = source.index("\nPY\n}\n", start)
            return source[start:end + len("\nPY\n}\n")]

        script = "\n".join((
            "set -eu", 'directory="$1"; task="$2"; attempt="$3"; payload_sha="$4"; endpoint_platform="$5"',
            shell_function("remove_managed_launch_files"),
            source[source.index("sealable_result() {\n"):source.index("write_transfer_manifest() {\n")],
            shell_function("write_transfer_manifest"), epilogue,
        ))
        payload = sha256(b"start fixture")
        for seq, (platform, attempt, failure) in enumerate((
            ("darwin", 1, False), ("darwin", 2, False), ("linux", 1, False), ("darwin", 1, True),
            ("darwin", 1, "fifo"),
        )):
            with self.subTest(platform=platform, attempt=attempt, failure=failure):
                task = f"task-00000000-0000-4000-8000-{seq:012d}"
                folder = endpoint_root / "tasks" / task / f"attempt-{attempt}"
                folder.mkdir(parents=True)
                (folder / "identity").write_text(f"demo|{payload}\n")
                meta = json.dumps({"task_id": task, "attempt": attempt, "payload_sha256": payload,
                                   "state": "done", "exit_code": 0}).encode()
                (folder / "meta.json").write_bytes(meta)
                (folder / "acceptance.json").write_bytes(b"acceptance fixture")
                if failure is not True:
                    (folder / "final.txt").write_bytes(b"final fixture")
                if failure == "fifo":  # opening it would hold the place on the host for good
                    os.mkfifo(folder / "result.patch")
                (folder / "managed-prompt.txt").touch(mode=0o600)
                (folder / "runner.pid").write_text("fixture")
                log = folder / "daemon.log"
                with log.open("wb") as stderr:
                    result = subprocess.run(
                        ["/bin/bash", "-c", script, "test", str(folder), task, str(attempt), payload, platform],
                        stdout=subprocess.PIPE, stderr=stderr, timeout=10,
                    )
                self.assertEqual(result.returncode, 0, log.read_text())
                self.assertEqual(result.stdout, b"")
                self.assertEqual(log.read_text(), "terminal result seal failed; use manifest transfer\n" if failure else "")
                self.assertEqual((folder / "meta.json").read_bytes(), meta)
                self.assertEqual((folder / "acceptance.json").read_bytes(), b"acceptance fixture")
                self.assertFalse((folder / "managed-prompt.txt").exists())
                self.assertFalse((folder / "runner.pid").exists())
                published = folder / "terminal-1"
                if platform == "darwin" and attempt == 1 and not failure:
                    self.addCleanup(published.chmod, 0o700)
                    sealed = (published / "manifest.json").read_bytes()
                    operands = ["demo", task, str(attempt), payload, "1"]
                    token = endpoint_token(key, "codex", CODEX_MAC, "manifest", operands, b"")
                    replay = subprocess.run([str(endpoint), "manifest", token, *operands], capture_output=True,
                                            env={**os.environ, "HOME": str(home)}, timeout=10)
                    self.assertEqual(replay.returncode, 0, replay.stderr.decode())
                    self.assertEqual(replay.stdout, sealed)
                else:
                    self.assertFalse(published.exists())


class _CodexStartFixture(TempCase):
    """A real detached endpoint with a deterministic fake Codex provider."""

    PACKET = b"ai-link review packet\nreply with one word: ok\n"

    def setUp(self) -> None:
        # Detached lifecycle and its teardown require real host identities.
        # Synthetic admission/readiness tests use their own local fixtures
        # when the outer task sandbox denies process census/sysctl.
        try:
            for command in (["/bin/ps", "-p", str(os.getpid()), "-o", "lstart="],
                            ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"]):
                probe = subprocess.run(command, capture_output=True, timeout=5)
                if probe.returncode or not probe.stdout.strip():
                    self.fail("HOST_PROCESS enabled but required process identity probe failed; run outside sandbox")
        except (OSError, subprocess.TimeoutExpired):
            self.fail("HOST_PROCESS enabled but required process identity probe failed; run outside sandbox")
        super().setUp()
        self.projects = self.root / "projects"
        self.repo = self.projects / "demo"
        self.repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(
            ["git", "-C", str(self.repo), "config", "user.email", "test@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.repo), "config", "user.name", "AI Link Test"],
            check=True,
        )
        (self.repo / "README.md").write_text("base\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "base"], check=True)
        self.home = self.root / "home"
        self.environment = dict(os.environ)
        self.environment.update({
            "HOME": str(self.home),
            "USER": "agent",
            "LOGNAME": "agent",
            "SSH_ORIGINAL_COMMAND": "start",
        })
        self.capability_key, allowed = signing_material(self.root / "signing", CODEX_MAC)
        install_endpoint_verifier(self.home, allowed)
        self.endpoint_root = self.root / "endpoint"
        self.endpoint = install_test_codex_endpoint(
            self.root,
            self.home / ".local/bin/ai-link-verify-capability",
            projects=self.projects,
            endpoint_root=self.endpoint_root,
            restore=RESTORE,
        )
        self.payload_sha = sha256(self.PACKET)
        self.directory = self.endpoint_root / "tasks" / TASK_ID / f"attempt-{ATTEMPT}"
        self._install_fake_codex()
        self.addCleanup(self._stop_leftover_worker)

    def _start_root_agent_relay(self, gateway_command=None) -> None:
        daemon = load_pro_agent_relayd()
        daemon.STOP.clear()
        if gateway_command is None:
            gateway = self.root / "family-gateway.py"
            gateway.write_text(
                "import json,sys\n"
                "value=json.load(sys.stdin)\n"
                "op=value.get('op')\n"
                "cap=bool(value.get('capability'))\n"
                "child='task-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'\n"
                "if op=='submit_prepared':\n"
                " response={'ok':True,'created':True,'task':{'task_id':child,'status':'queued',"
                f"'lane':{lane_for('claude', COORDINATOR)!r},"
                "'packet_sha256':'b'*64}}\n"
                "elif op=='family_result':\n"
                " response={'ok':True,'result':{'final':'Claude completed the offline peer review.','provenance':{'base_sha':'a'*40,'result_sha':'a'*40,'changed_paths':[],'tests':[],'artifacts':[]}}}\n"
                "else:\n"
                " response={'ok':True,'surface':'fixture-family','capability_injected':cap}\n"
                "print(json.dumps(response,sort_keys=True,separators=(',',':')))\n",
                encoding="utf-8",
            )
            gateway.chmod(0o700)
            gateway_command = (sys.executable, str(gateway))
        config = daemon.RelayConfig(
            gateway_command=tuple(gateway_command),
            endpoint_verifier=self.home / ".local/bin/ai-link-verify-capability",
            endpoint_tasks_root=self.endpoint_root / "tasks",
            endpoint_uid=os.geteuid(),
            manual_uid=os.geteuid(),
        )
        store = daemon.RelayStore(self.root / "agent-relay.sqlite3")
        managed_runtime = Path(tempfile.mkdtemp(prefix="ai-link-agent-", dir="/tmp"))
        relay = daemon.Relay(config, store, managed_socket_root=managed_runtime)
        runtime = self.root / "agent-runtime"
        manual_socket = runtime / "agent.sock"
        register_socket = runtime / "register.sock"
        thread = threading.Thread(
            target=daemon.serve,
            kwargs={
                "relay": relay,
                "manual_socket": manual_socket,
                "registration_socket": register_socket,
                "socket_gid": os.getegid(),
                "socket_uid": os.geteuid(),
            },
            daemon=True,
        )
        thread.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if manual_socket.exists() and register_socket.exists():
                break
            time.sleep(0.01)
        self.assertTrue(register_socket.exists(), "root relay registration socket did not bind")
        config_path = self.home / ".config/ai-link/config.json"
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": str(self.home / ".local/share/ai-link-agent"),
                    "registry": None,
                    "control": {"backend": "agent-only"},
                    "owner": None,
                    "client_role": "codex",
                    "agent": {
                        "transport": "unix",
                        "socket": str(manual_socket),
                        "server_bound": True,
                    },
                    "trust_environment": False,
                },
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        config_path.chmod(0o600)
        alink = self.home / ".local/bin/alink"
        alink.parent.mkdir(parents=True, exist_ok=True)
        alink.write_text(
            "#!/usr/bin/env python3\n"
            "import os,sys\n"
            f"os.execv(sys.executable,[sys.executable,{str(PACKAGE_ROOT / 'bin/alink')!r},*sys.argv[1:]])\n",
            encoding="utf-8",
        )
        alink.chmod(0o755)
        body = self.endpoint.read_text(encoding="utf-8")
        body = body.replace(
            "agent_relay=/usr/local/libexec/ai-link/ai-link-agent-relay",
            f"agent_relay={PRO_AGENT_RELAY_CLIENT}",
        ).replace(
            "agent_relay_register_socket=/usr/local/var/run/ai-link-agent/register.sock",
            f"agent_relay_register_socket={register_socket}",
        ).replace(
            "agent_relay_managed_root=/usr/local/var/run/ai-link-agent/tasks",
            f"agent_relay_managed_root={managed_runtime}",
        )
        self.endpoint.write_text(body, encoding="utf-8")
        self.endpoint.chmod(0o755)

        def stop() -> None:
            daemon.STOP.set()
            for path in (manual_socket, register_socket):
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                        connection.connect(str(path))
                except OSError:
                    pass
            thread.join(timeout=3)
            store.close()
            shutil.rmtree(managed_runtime, ignore_errors=True)

        self.addCleanup(stop)

    def _install_fake_codex(self) -> None:
        binary = self.home / ".local/bin/codex"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text(
            """#!/usr/bin/env python3
import json, os, pathlib, socket, subprocess, sys, time
final = None
args = sys.argv
for index, item in enumerate(args):
    if item == "--output-last-message" and index + 1 < len(args):
        final = pathlib.Path(args[index + 1])
if final is None:
    sys.stderr.write("fake-codex: missing output-last-message\\n")
    raise SystemExit(2)
(final.parent / "launch.argv.json").write_text(json.dumps(args))
relay_socket = os.environ.get("AI_LINK_AGENT_SOCKET", "")
if relay_socket:
    request = (json.dumps({
        "schema_version": 1,
        "request_id": "areq-11111111111111111111111111111111",
        "op": "ping",
        "request": {},
    }, sort_keys=True, separators=(",", ":")) + "\\n").encode()
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.connect(relay_socket)
    connection.sendall(request)
    connection.shutdown(socket.SHUT_WR)
    response = json.loads(connection.makefile("rb").readline())
    connection.close()
    (final.parent / "managed.environment.json").write_text(json.dumps({
        "task_id": os.environ.get("AI_LINK_TASK_ID"),
        "agent_socket": relay_socket,
        "capability_exposed": bool(os.environ.get("AI_LINK_TASK_CAPABILITY")),
        "ping_ok": response.get("ok") is True,
    }, sort_keys=True))
    if (final.parent / "probe.family").exists():
        alink = pathlib.Path(__file__).with_name("alink")
        # Endpoint acceptance precedes managed-relay binding and provider
        # resume.  Publish an exact provider-side readiness handoff so an
        # integrated broker runner does not start its child-admission clock
        # while this detached launch is still establishing containment.
        (final.parent / "family.provider.ready").write_text(
            str(time.time()), encoding="ascii"
        )
        consulted = subprocess.run(
            [str(alink), "consult", "claude", "Review the exact managed macOS result."],
            capture_output=True, text=True, check=False, env=dict(os.environ),
            cwd=final.parent,
        )
        child = consulted.stdout.split()[0] if consulted.returncode == 0 else ""
        fetched = None
        if child:
            fetch_deadline = time.monotonic() + 10
            while time.monotonic() < fetch_deadline:
                fetched = subprocess.run(
                    [str(alink), "get", child, "--json"],
                    capture_output=True, text=True, check=False, env=dict(os.environ),
                    cwd=final.parent,
                )
                if fetched.returncode == 0:
                    break
                time.sleep(0.05)
        (final.parent / "family.flow.json").write_text(json.dumps({
            "consult_exit": consulted.returncode,
            "consult_stdout": consulted.stdout,
            "consult_stderr": consulted.stderr,
            "child": child,
            "get_exit": fetched.returncode if fetched else None,
            "get_stdout": fetched.stdout if fetched else "",
            "get_stderr": fetched.stderr if fetched else "",
            "capability_exposed": bool(os.environ.get("AI_LINK_TASK_CAPABILITY")),
        }, sort_keys=True))
count = final.parent / "launch.count"
count.write_text(str(int(count.read_text() or "0") + 1 if count.exists() else 1))
with (final.parent / "launch.log").open("a", encoding="utf-8") as handle:
    handle.write("launch\\n")
# The endpoint intentionally refuses to publish or signal a provider group
# until it has observed the wrapper's setsid transition.  Keep this fake alive
# across that boundary instead of depending on an arbitrary startup sleep.
fence_deadline = time.monotonic() + 10
while not (final.parent / "child.pid").is_file():
    if time.monotonic() >= fence_deadline:
        sys.stderr.write("fake-codex: provider fence was not published\\n")
        raise SystemExit(74)
    time.sleep(0.01)
delay = final.parent / "sleep.seconds"
release_gate = final.parent / "wait.for.release"
release = final.parent / "release.provider"
if release_gate.exists():
    while not release.exists():
        time.sleep(0.02)
else:
    time.sleep(float(delay.read_text()) if delay.exists() else 1.5)
provider_input = sys.stdin.buffer.read()
(final.parent / "provider.stdin").write_bytes(provider_input)
if (final.parent / "probe.readonly").exists():
    observed = pathlib.Path("README.md").read_text()
    refused = False
    try:
        pathlib.Path("README.md").write_text("provider mutation\\n")
    except OSError:
        refused = True
    (final.parent / "review.observed.json").write_text(json.dumps({
        "cwd": str(pathlib.Path.cwd()),
        "readme": observed,
        "write_refused": refused,
    }, sort_keys=True))
final.write_text("detached review complete\\n")
sys.stdout.write("ok\\n")
""",
            encoding="utf-8",
        )
        binary.chmod(0o755)

    def _stop_leftover_worker(self) -> None:
        stopped: set[int] = set()
        for name in ("runner.pid", "child.pid"):
            path = self.directory / name
            if not path.is_file():
                continue
            try:
                pid = int(path.read_text(encoding="utf-8").strip())
            except ValueError:
                continue
            if pid > 1:
                stopped.add(pid)
        # A finalizer can retire runner.pid immediately before its last Python
        # process exits. Census only this fixture's random root so teardown
        # cannot race late HOME/cache writes or signal another test.
        census = subprocess.run(
            ["ps", "-axo", "pid=,command="],
            capture_output=True,
            text=True,
            check=False,
        )
        marker = str(self.root)
        for line in census.stdout.splitlines():
            fields = line.strip().split(maxsplit=1)
            if len(fields) != 2 or marker not in fields[1]:
                continue
            try:
                pid = int(fields[0])
            except ValueError:
                continue
            if pid > 1 and pid != os.getpid():
                stopped.add(pid)
        for pid in stopped:
            try:
                if os.getpgid(pid) == pid:
                    os.killpg(pid, signal.SIGTERM)
                else:
                    os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.monotonic() + 2
        remaining = set(stopped)
        while remaining and time.monotonic() < deadline:
            for pid in tuple(remaining):
                try:
                    os.kill(pid, 0)
                except OSError:
                    remaining.discard(pid)
            if remaining:
                time.sleep(0.02)
        for pid in remaining:
            try:
                if os.getpgid(pid) == pid:
                    os.killpg(pid, signal.SIGKILL)
                else:
                    os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        deadline = time.monotonic() + 2
        while remaining and time.monotonic() < deadline:
            for pid in tuple(remaining):
                try:
                    os.kill(pid, 0)
                except OSError:
                    remaining.discard(pid)
            if remaining:
                time.sleep(0.02)

    def _stop_fronts(self, fronts) -> None:
        for front in fronts:
            if front.poll() is None:
                front.terminate()
                try:
                    front.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    front.kill()
                    front.wait(timeout=2)
            for stream in (front.stdin, front.stdout, front.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

    def _token(self, verb: str, operands, payload: bytes) -> str:
        return endpoint_token(self.capability_key, "codex", CODEX_MAC, verb, operands, payload)

    def _start_operands(self):
        return ["demo", TASK_ID, ATTEMPT, self.payload_sha]

    def _popen_start(self, token=None) -> subprocess.Popen:
        operands = self._start_operands()
        token = token or self._token("start", operands, self.PACKET)
        return subprocess.Popen(
            [str(self.endpoint), "start", token, *operands],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.environment,
        )

    def _run(self, verb: str, *operands: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
        token = self._token(verb, list(operands), stdin)
        return subprocess.run(
            [str(self.endpoint), verb, token, *operands],
            input=stdin,
            env=self.environment,
            capture_output=True,
            check=False,
        )

    def _wait_for_provider_admission(self) -> None:
        self._wait_for(self.directory / "provider-started", timeout=90)
        # provider-started is published immediately before admission.waiting
        # is removed. Wait for both transitions before retrying exact start.
        waiting = self.directory / "admission.waiting"
        deadline = time.monotonic() + 90
        while waiting.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(waiting.exists(), "provider admission did not finish")

    def _wait_for(self, path: Path, timeout: float = 10.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if path.is_file():
                return
            time.sleep(0.05)
        extras = ""
        log = ""
        if self.directory.is_dir():
            extras = ",".join(sorted(p.name for p in self.directory.iterdir()))
            daemon = self.directory / "daemon.log"
            if daemon.is_file():
                log = daemon.read_text(encoding="utf-8", errors="replace")[-2000:]
        raise AssertionError(f"timed out waiting for {path}; saw {extras}; log={log!r}")


@unittest.skipUnless(sys.platform == "darwin", "the endpoint contract targets Darwin")
@unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
    "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox (real ps/lsof)")
class InvestigateReadonlyEndpointTests(_CodexStartFixture):
    requires_system_processes = True  # real ps/lsof; run this class outside the sandbox

    def test_preflight_advertises_only_the_exact_readonly_profile(self):
        subprocess.run(
            ["git", "-C", str(self.repo), "remote", "add", "origin", "https://github.com/example-org/demo.git"],
            check=True,
        )
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        result = self._run(
            "preflight", "demo", TASK_ID, ATTEMPT, self.payload_sha, base,
            "review", "b" * 64, "github.com/example-org/demo", "investigate-readonly",
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["execution_profile"], "investigate-readonly")
        self.assertEqual(receipt["features"]["investigate_readonly"], 1)
        self.assertEqual(receipt["model"], "gpt-5.6-sol")
        self.assertEqual(receipt["features"]["model_selection"], 1)

    def test_preflight_uses_real_resources_not_actions_process_presence(self):
        binary = self.home / '.local/bin/codex'
        binary.write_text(binary.read_text().replace('args = sys.argv',
            'args = sys.argv\nif args[1:] == ["--version"]:\n    print("codex-cli test")\n    raise SystemExit(0)'))
        subprocess.run(['git', '-C', str(self.repo), 'remote', 'add', 'origin',
                        'https://github.com/example-org/demo.git'], check=True)
        body = self.endpoint.read_text()
        # Simulate a live Actions job without starting one or invoking a model.
        body = body.replace('    resources_ok=true; resource_detail="ok"',
            '    pgrep() { return 0; }\n'
            '    min_free_mb=2048; min_disk_mb=10240\n'
            '    resources_ok=true; resource_detail="ok"')
        for ram, disk, accepted in ((7488, 140940, True), (1024, 140940, True), (7488, 1024, False)):
            with self.subTest(ram=ram, disk=disk):
                self.endpoint.write_text(body.replace('    resources_ok=true;',
                    f'    free_mb() {{ echo {ram}; }}\n    disk_mb() {{ echo {disk}; }}\n    resources_ok=true;'))
                result = self._run('preflight', 'demo', TASK_ID, ATTEMPT, self.payload_sha,
                    '0' * 40, 'review', 'b' * 64, 'github.com/example-org/demo', 'investigate-readonly')
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                receipt = json.loads(result.stdout)
                self.assertEqual(receipt['checks']['resources'], accepted)
                self.assertFalse(receipt['checks']['base_present'])
                if accepted:
                    from fleet_marshal.engine import Engine
                    self.assertTrue(Engine._sole_missing_base(receipt), receipt)

    def test_missing_base_preflight_advertises_one_complete_existing_import_ref(self):
        subprocess.run(
            ["git", "-C", str(self.repo), "remote", "add", "origin", "https://github.com/example-org/demo.git"],
            check=True,
        )
        head = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        branch = subprocess.check_output(
            ["git", "-C", str(self.repo), "branch", "--show-current"], text=True
        ).strip()
        subprocess.run(["git", "-C", str(self.repo), "checkout", "-qb", "import-candidate", head], check=True)
        (self.repo / "imported.txt").write_text("previously imported\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "imported.txt"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "previous import"], check=True)
        imported = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        subprocess.run(
            ["git", "-C", str(self.repo), "update-ref", "refs/ai-link/import/previous/attempt-1", imported],
            check=True,
        )
        subprocess.run(["git", "-C", str(self.repo), "checkout", "-q", branch], check=True)
        missing = "0" * 40

        result = self._run(
            "preflight", "demo", TASK_ID, ATTEMPT, self.payload_sha, missing,
            "review", "b" * 64, "github.com/example-org/demo", "investigate-readonly",
        )

        self.assertEqual(result.returncode, 0, result.stderr.decode())
        receipt = json.loads(result.stdout)
        self.assertFalse(receipt["checks"]["base_present"])
        self.assertEqual(receipt["features"]["incremental_base_import"], 1)
        self.assertEqual(receipt["facts"]["incremental_base_have_sha"], imported)
        self.assertNotEqual(receipt["facts"]["incremental_base_have_sha"], head)

    @unittest.skipUnless(os.geteuid() == 0, ROOT_RELAY_REASON)
    def test_profile_runs_in_exact_clean_readonly_context_and_is_receipt_bound(self):
        self._start_root_agent_relay()
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        # Materialize the scoped path even if the registered checkout is sparse.
        sparse = self.repo / ".git/info/sparse-checkout"
        sparse.write_text("!/*\n", encoding="ascii")
        subprocess.run(
            ["git", "-C", str(self.repo), "config", "core.sparseCheckout", "true"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.repo), "read-tree", "-mu", "HEAD"], check=True
        )
        self.assertFalse((self.repo / "README.md").exists())
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "probe.readonly").write_text("probe\n", encoding="ascii")
        before = subprocess.check_output(
            ["git", "-C", str(self.repo), "status", "--porcelain=v1", "--untracked-files=all"],
            text=True,
        )
        witness = configure_owner_checkout(self.repo, self.root / "owner-hooks")
        started = self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha,
            "--read-only-base", base, "investigate-readonly", stdin=self.PACKET,
        )
        daemon = self.directory / "daemon.log"
        diagnostic = daemon.read_text(errors="replace") if daemon.is_file() else ""
        self.assertEqual(
            started.returncode, 0, started.stderr.decode() + "\n" + diagnostic
        )
        self._wait_for(self.directory / "meta.json", timeout=15)
        meta = json.loads((self.directory / "meta.json").read_text())
        self.assertEqual(meta["execution_profile"], "investigate-readonly")
        self.assertEqual(
            meta["acceptance"]["execution_profile"], "investigate-readonly"
        )
        observed = json.loads((self.directory / "review.observed.json").read_text())
        self.assertEqual(observed["readme"], "base\n")
        self.assertFalse(witness.exists())
        self.assertTrue(observed["write_refused"])
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.directory / "review-repo"), "status", "--porcelain=v1", "--untracked-files=all"],
                text=True,
            ),
            "",
        )
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.repo), "status", "--porcelain=v1", "--untracked-files=all"],
                text=True,
            ),
            before,
        )

    def test_profile_refuses_write_and_unknown_readonly_profile_operands(self):
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        wrong_write = self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha,
            "--write", "investigate-readonly", stdin=self.PACKET,
        )
        self.assertEqual(wrong_write.returncode, 65)
        wrong_read = self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha,
            "--read-only-base", base, "future-profile", stdin=self.PACKET,
        )
        self.assertEqual(wrong_read.returncode, 65)
        self.assertFalse((self.directory / "acceptance.json").exists())


@unittest.skipUnless(sys.platform == "darwin", "the endpoint contract targets Darwin")
@unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
    "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox (real ps/lsof)")
class CodexStartSurvivesTransportDeathTests(_CodexStartFixture):
    requires_system_processes = True  # real ps/lsof; run this class outside the sandbox
    """SSH can die around admission; the same identity keeps the result."""

    def test_terminal_manifest_freezes_serves_and_repeats_the_same_generation(self):
        self.directory.mkdir(parents=True)
        (self.directory / "identity").write_text(
            f"demo|{self.payload_sha}\n", encoding="utf-8"
        )
        (self.directory / "meta.json").write_text(
            json.dumps(
                {
                    "task_id": TASK_ID,
                    "attempt": int(ATTEMPT),
                    "payload_sha256": self.payload_sha,
                    "generation": 1,
                    "state": "done",
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )
        (self.directory / "final.txt").write_bytes(b"detached review complete\n")

        operands = ("demo", TASK_ID, ATTEMPT, self.payload_sha, "1")
        frozen = self._run("manifest", *operands)
        self.assertEqual(frozen.returncode, 0, frozen.stderr.decode())
        self.assertTrue(frozen.stdout.endswith(b"\n"))
        self.assertEqual(frozen.stdout.count(b"\n"), 1, "one canonical control frame")
        manifest = json.loads(frozen.stdout)
        self.assertEqual(
            frozen.stdout,
            (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode(),
        )
        snapshot = self.directory / "terminal-1"
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o500)
        for item in manifest["files"]:
            self.assertEqual(stat.S_IMODE((snapshot / {"meta": "meta.json", "final": "final.txt", "patch": "result.patch", "agent_result": "agent-result.json"}[item["name"]]).stat().st_mode), 0o400)

        chunk = self._run(
            "chunk", "demo", TASK_ID, ATTEMPT, self.payload_sha, "1", "final", "0", "4194304"
        )
        self.assertEqual(chunk.returncode, 0, chunk.stderr.decode())
        self.assertEqual(chunk.stdout, b"detached review complete\n")
        oversized = self._run(
            "chunk", "demo", TASK_ID, ATTEMPT, self.payload_sha, "1", "final", "0", "4194305"
        )
        self.assertEqual(oversized.returncode, 65)
        self.assertIn(b"result chunk exceeds bound", oversized.stderr)
        repeated = self._run("manifest", *operands)
        self.assertEqual(repeated.returncode, 0, repeated.stderr.decode())
        self.assertEqual(repeated.stdout, frozen.stdout)

        # A published filename cannot be swapped to a symlink and served by
        # the chunk endpoint even if the service account can modify its own
        # snapshot after an external mode change.
        victim = self.root / "chunk-victim.txt"
        victim.write_bytes(b"must never cross the endpoint\n")
        snapshot.chmod(0o700)
        (snapshot / "final.txt").unlink()
        (snapshot / "final.txt").symlink_to(victim)
        snapshot.chmod(0o500)
        refused = self._run(
            "chunk", "demo", TASK_ID, ATTEMPT, self.payload_sha,
            "1", "final", "0", "262144",
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(refused.stdout, b"")

    def test_writing_start_passes_the_flag_as_a_capability_operand(self):
        self.environment["PYTHONPATH"] = "/does/not-exist"
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        branch = f"ai-link/{TASK_ID.removeprefix('task-')}/attempt-{ATTEMPT}"
        policy = json.dumps(
            {
                "task_id": TASK_ID,
                "base_sha": base,
                "branch": "CURRENT_ATTEMPT_BRANCH",
                "scope": ["README.md"],
                "commit_count": 1,
                "merge_commits": False,
                "clean_worktree": True,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        packet = f"ai-link execution policy json: {policy}\nwrite fixture\n".encode()
        payload_sha = sha256(packet)
        prepared = self._run(
            "prepare", "demo", TASK_ID, ATTEMPT, payload_sha, base
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        started = self._run(
            "start",
            "demo",
            TASK_ID,
            ATTEMPT,
            payload_sha,
            "--write",
            stdin=packet,
        )
        self.assertEqual(started.returncode, 0, started.stderr.decode())
        initial = json.loads(started.stdout)
        self.assertIn(initial["state"], ("starting", "accepted"))
        if initial["state"] == "starting":
            self.assertEqual(initial.get("admission"), "waiting")
        # An asynchronous admission response is valid; acceptance must still
        # be persisted before the provider executes the writing capability.
        self._wait_for(self.directory / "acceptance.json", timeout=15)
        accepted = json.loads((self.directory / "acceptance.json").read_text())
        self.assertEqual(accepted["state"], "accepted")
        self.assertEqual(accepted["payload_sha256"], payload_sha)
        self._wait_for(self.directory / "meta.json", timeout=15)
        argv = json.loads((self.directory / "launch.argv.json").read_text())
        self.assertIn("agents.enabled=true", argv)
        self.assertIn("agents.max_concurrent_threads_per_session=3", argv)

    @unittest.skipUnless(os.geteuid() == 0, ROOT_RELAY_REASON)
    def test_managed_writing_start_grants_its_relay_socket_directory(self):
        self._start_root_agent_relay()
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        claims = {
            "capability_id": "ac-" + "3" * 32,
            "purpose": "managed-provider",
            "principal": f"codex@{CODEX_MAC}",
            "task_id": TASK_ID,
            "root_task_id": TASK_ID,
            "packet_sha256": "f" * 64,
            "repo": "demo",
            "repo_identity": "github.com/example-org/demo",
            "policy": "domestic-inherited-v1",
            "provider": "codex",
            "host": CODEX_MAC,
            "attempt": int(ATTEMPT),
            "session_nonce": "4" * 64,
            "issued_at": "2026-08-19T00:00:00Z",
            "expires_at": 2_000_000_000,
        }
        token = mint_agent_capability(
            claims, b"managed-write-endpoint-test-key-material"
        )
        launch = CodexProAdapter.launch_payload(
            self.PACKET,
            task_id=TASK_ID,
            attempt=int(ATTEMPT),
            agent_capability=token,
        )
        payload_sha = sha256(launch)
        prepared = self._run(
            "prepare", "demo", TASK_ID, ATTEMPT, payload_sha, base
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
        started = self._run(
            "start", "demo", TASK_ID, ATTEMPT, payload_sha, "--write", stdin=launch
        )
        self.assertEqual(started.returncode, 0, started.stderr.decode())
        self._wait_for(self.directory / "launch.argv.json", timeout=15)
        self._wait_for(self.directory / "managed.environment.json", timeout=15)
        observed = json.loads(
            (self.directory / "managed.environment.json").read_text(encoding="utf-8")
        )
        argv = json.loads(
            (self.directory / "launch.argv.json").read_text(encoding="utf-8")
        )
        managed_socket_parent = str(Path(observed["agent_socket"]).parent)
        self.assertIn(managed_socket_parent, argv)
        self.assertEqual(argv[argv.index(managed_socket_parent) - 1], "--add-dir")
        self.assertIn("sandbox_workspace_write.network_access=true", argv)

    def test_detached_worker_refuses_before_acceptance_without_bound_package(self):
        body = self.endpoint.read_text(encoding="utf-8")
        body = body.replace(
            f"ai_link_package_root={PACKAGE_ROOT}",
            f"ai_link_package_root={self.root / 'missing-ai-link-package'}",
        )
        self.endpoint.write_text(body, encoding="utf-8")
        self.endpoint.chmod(0o755)
        started = self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha,
            stdin=self.PACKET,
        )
        self.assertEqual(started.returncode, 69, started.stderr.decode())
        self.assertIn(b"package contract is unavailable", started.stderr)
        self.assertFalse((self.directory / "acceptance.json").exists())

    def test_detached_worker_refuses_mutable_symlinked_or_wrong_owner_package(self):
        original = self.endpoint.read_text(encoding="utf-8")
        cases = (
            ("group-writable-root", "root-mode", 0o775),
            ("world-writable-root", "root-mode", 0o777),
            ("group-writable-resultfile", "module-mode", 0o664),
            ("world-writable-resultfile", "module-mode", 0o666),
            ("symlinked-root", "symlink", None),
            ("symlinked-resultfile", "module-symlink", None),
            ("ownership-mismatch", "owner", None),
        )
        for name, mutation, mode in cases:
            with self.subTest(name=name):
                real_root = self.root / f"package-{name}"
                shutil.copytree(PACKAGE_ROOT / "fleet_marshal", real_root / "fleet_marshal")
                bound_root = real_root
                if mutation == "root-mode":
                    real_root.chmod(mode)
                elif mutation == "module-mode":
                    (real_root / "fleet_marshal/resultfile.py").chmod(mode)
                elif mutation == "symlink":
                    bound_root = self.root / f"package-link-{name}"
                    bound_root.symlink_to(real_root, target_is_directory=True)
                elif mutation == "module-symlink":
                    module = real_root / "fleet_marshal/resultfile.py"
                    target = real_root / "resultfile-target.py"
                    module.rename(target)
                    module.symlink_to(target)

                endpoint_body = original.replace(
                    f"ai_link_package_root={PACKAGE_ROOT}",
                    f"ai_link_package_root={bound_root}",
                )
                if mutation == "owner":
                    endpoint_body = endpoint_body.replace(
                        f"ai_link_package_owner_uid={os.geteuid()}",
                        f"ai_link_package_owner_uid={os.geteuid() + 1}",
                    )
                self.endpoint.write_text(endpoint_body, encoding="utf-8")
                self.endpoint.chmod(0o755)

                started = self._run(
                    "start", "demo", TASK_ID, ATTEMPT, self.payload_sha,
                    stdin=self.PACKET,
                )
                self.assertEqual(started.returncode, 69, started.stderr.decode())
                self.assertIn(b"package contract is unavailable", started.stderr)
                for artifact in (
                    "acceptance.json", "meta.json", "start.failed", "runner.pid",
                    "child.pid", "launch.argv.json",
                ):
                    self.assertFalse((self.directory / artifact).exists(), artifact)

    def test_read_only_start_limits_helpers_to_three(self):
        started = self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha, stdin=self.PACKET
        )
        self.assertEqual(started.returncode, 0, started.stderr.decode())
        self._wait_for(self.directory / "meta.json", timeout=15)
        argv = json.loads((self.directory / "launch.argv.json").read_text())
        self.assertIn("agents.enabled=true", argv)
        self.assertIn("agents.max_concurrent_threads_per_session=3", argv)
        self.assertEqual(argv[argv.index("--sandbox") + 1], "read-only")

    def test_exact_base_review_uses_a_clean_isolated_read_only_worktree(self):
        self._check_read_only_worktree_cleanup(interrupted=False)

    def test_read_only_cleanup_resumes_after_partial_deletion(self):
        self._check_read_only_worktree_cleanup(interrupted=True)

    def test_new_attempt_cleanup_finishes_older_read_only_metadata(self):
        self._check_read_only_worktree_cleanup(interrupted=True, metadata_only=True)

    def _check_read_only_worktree_cleanup(self, *, interrupted, metadata_only=False):
        cleanup_attempt = ATTEMPT
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        (self.directory).mkdir(parents=True, exist_ok=True)
        (self.directory / "probe.readonly").write_text("probe\n", encoding="ascii")
        before = subprocess.check_output(
            ["git", "-C", str(self.repo), "status", "--porcelain=v1", "--untracked-files=all"],
            text=True,
        )
        started = self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha,
            "--read-only-base", base, stdin=self.PACKET,
        )
        self.assertEqual(started.returncode, 0, started.stderr.decode())
        self._wait_for(self.directory / "meta.json", timeout=15)
        observed = json.loads((self.directory / "review.observed.json").read_text())
        self.assertEqual(observed["readme"], "base\n")
        self.assertTrue(observed["write_refused"])
        review = self.directory / "review-repo"
        self.assertEqual(Path(observed["cwd"]).resolve(), review.resolve())
        self.assertEqual(
            subprocess.check_output(["git", "-C", str(review), "rev-parse", "HEAD"], text=True).strip(),
            base,
        )
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(review), "status", "--porcelain=v1", "--untracked-files=all"],
                text=True,
            ),
            "",
        )
        self.assertEqual((self.repo / "README.md").read_text(), "base\n")
        self.assertEqual(
            subprocess.check_output(
                ["git", "-C", str(self.repo), "status", "--porcelain=v1", "--untracked-files=all"],
                text=True,
            ),
            before,
        )
        pending = review.with_name(review.name + ".deleting")
        import_ref = f"refs/ai-link/import/{TASK_ID.removeprefix('task-')}/attempt-1"
        subprocess.run(["git", "-C", str(self.repo), "update-ref", import_ref, base], check=True)
        (self.directory / "import-base.json").write_text(json.dumps({"quarantine_ref": import_ref, "base_sha": base}))
        # A temporarily unavailable foreign worktree must not be pruned by
        # this task's cleanup (nor lose its index/detached HEAD).
        foreign = self.repo.parent / "foreign-owner-tree"
        subprocess.run(["git", "-C", str(self.repo), "worktree", "add", "--detach", str(foreign), base],
                       check=True, capture_output=True)
        foreign_admin = Path((foreign / ".git").read_text().strip()[8:])
        foreign.rename(foreign.with_name("foreign-owner-tree-away"))
        if not interrupted:
            review.chmod(0o700)
            external = self.repo.parent / "external-hardlink"
            external.write_text("preserve mode and contents\n")
            external.chmod(0o444)
            ignored = review / "cleanup-ignored"
            os.link(external, ignored)
            excludes = self.repo.parent / "cleanup-excludes"
            excludes.write_text("cleanup-ignored\n")
            subprocess.run(["git", "-C", str(self.repo), "config", "core.excludesFile", str(excludes)], check=True)
            refused = self._run("cleanup", "demo", TASK_ID, ATTEMPT, self.payload_sha)
            self.assertEqual(refused.returncode, 70, refused.stderr.decode())
            self.assertTrue(ignored.exists())
            self.assertEqual(external.stat().st_mode & 0o777, 0o444)
            ignored.unlink()
            index = Path((review / ".git").read_text().strip()[8:]) / "index"
            original_index = index.read_bytes()
            index.write_bytes(b"corrupt-index")
            refused = self._run("cleanup", "demo", TASK_ID, ATTEMPT, self.payload_sha)
            self.assertEqual(refused.returncode, 70, refused.stderr.decode())
            self.assertTrue(review.exists())
            index.write_bytes(original_index)
        if interrupted:
            info = review.stat()
            (self.directory / "cleaned.json").write_text(json.dumps({"state": "cleaning", "read_only":
                {"base": base, "dev": info.st_dev, "ino": info.st_ino}}))
            review.rename(pending)
            pending.chmod(0o700)
            (pending / ".git").unlink()
            marker = self.directory / "cleaned.json"
            saved = json.loads(marker.read_text())
            saved["read_only"]["ino"] += 1
            marker.write_text(json.dumps(saved))
            refused = self._run("cleanup", "demo", TASK_ID, ATTEMPT, self.payload_sha)
            self.assertEqual(refused.returncode, 70)
            self.assertTrue(pending.exists())
            saved["read_only"]["ino"] -= 1
            marker.write_text(json.dumps(saved))
            if metadata_only:
                shutil.rmtree(pending)
                later = self.directory.parent / 'attempt-2'
                later.mkdir()
                (later / 'identity').write_text('demo|' + self.payload_sha)
                (later / 'meta.json').write_text('{"state":"done"}')
                cleanup_attempt = '2'
        cleaned = self._run(
            "cleanup", "demo", TASK_ID, cleanup_attempt, self.payload_sha
        )
        self.assertEqual(cleaned.returncode, 0, cleaned.stderr.decode())
        self.assertFalse(review.exists())
        self.assertFalse(pending.exists())
        repeated = self._run("cleanup", "demo", TASK_ID, cleanup_attempt, self.payload_sha)
        self.assertEqual(repeated.returncode, 0, repeated.stderr.decode())
        self.assertTrue((self.directory / "import-base.json").is_file())
        self.assertEqual(subprocess.check_output(["git", "-C", str(self.repo), "rev-parse", import_ref], text=True).strip(), base)
        registered = subprocess.check_output(["git", "-C", str(self.repo), "worktree", "list", "--porcelain"], text=True)
        self.assertNotIn(str(review), registered)
        self.assertTrue((foreign_admin / "index").is_file())
        self.assertTrue((foreign_admin / "HEAD").is_file())
        self.assertIn(str(foreign.resolve()), registered)

    @unittest.skipUnless(os.geteuid() == 0, ROOT_RELAY_REASON)
    def test_managed_launch_uses_a_server_bound_family_session(self):
        self._start_root_agent_relay()
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "probe.family").write_text("consult and read\n", encoding="ascii")
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True
        ).strip()
        claims = {
            "capability_id": "ac-" + "1" * 32,
            "purpose": "managed-provider",
            "principal": f"codex@{CODEX_MAC}",
            "task_id": TASK_ID,
            "root_task_id": TASK_ID,
            "packet_sha256": "f" * 64,
            "repo": "demo",
            "repo_identity": "github.com/example-org/demo",
            "policy": "domestic-inherited-v1",
            "provider": "codex",
            "host": CODEX_MAC,
            "attempt": int(ATTEMPT),
            "session_nonce": "2" * 64,
            "issued_at": "2026-08-19T00:00:00Z",
            "expires_at": 2_000_000_000,
        }
        token = mint_agent_capability(claims, b"managed-endpoint-test-key-material")
        launch = CodexProAdapter.launch_payload(
            self.PACKET,
            task_id=TASK_ID,
            attempt=int(ATTEMPT),
            agent_capability=token,
        )
        payload_sha = sha256(launch)
        started = self._run(
            "start", "demo", TASK_ID, ATTEMPT, payload_sha,
            "--read-only-base", base, stdin=launch,
        )
        self.assertEqual(started.returncode, 0, started.stderr.decode())
        # This path starts a real root-relay fixture and runs submit+get through
        # the installed alink client before the endpoint can publish its final
        # metadata fence. Give that process-heavy round trip its own bound.
        self._wait_for(self.directory / "meta.json", timeout=45)
        self.assertEqual((self.directory / "provider.stdin").read_bytes(), self.PACKET)
        observed = json.loads(
            (self.directory / "managed.environment.json").read_text(encoding="utf-8")
        )
        self.assertEqual(observed["task_id"], TASK_ID)
        self.assertFalse(observed["capability_exposed"])
        self.assertTrue(observed["ping_ok"])
        self.assertTrue(observed["agent_socket"].endswith(
            "/00000000000040008000000000000000.1.sock"
        ))
        self.assertFalse((self.directory / "agent-capability").exists())
        self.assertFalse((self.directory / "managed-prompt.txt").exists())
        flow = json.loads((self.directory / "family.flow.json").read_text())
        self.assertEqual(flow["consult_exit"], 0, flow)
        self.assertEqual(
            flow["child"], "task-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        )
        self.assertEqual(flow["get_exit"], 0, flow)
        self.assertIn("Claude completed the offline peer review", flow["get_stdout"])
        self.assertFalse(flow["capability_exposed"])
        self.assertNotIn("agent_capability", json.dumps(flow))
        self.assertNotIn(base64.b64encode(token), (self.directory / "packet.txt").read_bytes())
        combined = started.stdout + started.stderr + (
            self.directory / "daemon.log"
        ).read_bytes()
        self.assertNotIn(base64.b64encode(token), combined)

    def test_ssh_death_after_admission_keeps_the_same_identity_and_result(self):
        first = self._popen_start()
        # Always reap the transport front and close its pipes, including when a
        # loaded builder reaches one of the bounded diagnostic timeouts below.
        self.addCleanup(self._stop_fronts, [first])
        try:
            first.stdin.write(self.PACKET)
            first.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self._wait_for(self.directory / "acceptance.json", timeout=90)
        except AssertionError as error:
            front = ""
            if first.poll() is not None:
                front = f" rc={first.returncode} stdout={first.stdout.read()!r} stderr={first.stderr.read()!r}"
            else:
                front = " still-running"
            raise AssertionError(str(error) + front) from error
        first.send_signal(signal.SIGHUP)
        try:
            first.send_signal(signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            first.wait(timeout=2)
        except subprocess.TimeoutExpired:
            first.kill()
            first.wait(timeout=2)
        if first.stdout:
            first.stdout.close()
        if first.stderr:
            first.stderr.close()

        acceptance = json.loads((self.directory / "acceptance.json").read_text(encoding="utf-8"))
        self.assertEqual(acceptance["state"], "accepted")
        self.assertEqual(acceptance["task_id"], TASK_ID)
        self.assertEqual(acceptance["attempt"], 1)
        self.assertEqual(acceptance["payload_sha256"], self.payload_sha)
        token = acceptance["acceptance_token"]
        self.assertRegex(token, r"^[0-9a-f]{64}$")

        retry = self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha, stdin=self.PACKET
        )
        self.assertEqual(retry.returncode, 0, retry.stderr.decode())
        retry_body = json.loads(retry.stdout.decode())
        self.assertIn(retry_body["state"], ("starting", "accepted"))
        if retry_body["state"] == "accepted":
            self.assertEqual(retry_body["acceptance_token"], token)
        else:
            self.assertEqual(retry_body.get("admission"), "waiting")
        # A transport retry may report the still-running admission phase;
        # its durable receipt and terminal result must retain the first token.
        self.assertEqual(json.loads((self.directory / "acceptance.json").read_text())["acceptance_token"], token)

        self._wait_for(self.directory / "meta.json", timeout=90)
        fetched = self._run("get", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(fetched.returncode, 0, fetched.stderr.decode())
        payload = json.loads(fetched.stdout.decode())
        self.assertEqual(payload["meta"]["acceptance_token"], token)
        self.assertEqual(payload["meta"]["payload_sha256"], self.payload_sha)
        self.assertEqual(payload["meta"]["attempt"], 1)
        self.assertEqual(payload["final"], "detached review complete\n")
        self.assertEqual((self.directory / "launch.count").read_text(encoding="utf-8").strip(), "1")

    def test_sigkill_before_acceptance_does_not_take_the_worker_with_the_front(self):
        # Hold the real attempt-claim guard until a detached worker has
        # published readiness. This stops acceptance without editing endpoint
        # source or relying on a short sleep before killing the transport.
        guard = self.endpoint_root / "run/task-locks/.claim.guard"
        guard.parent.mkdir(parents=True, exist_ok=True)
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "wait.for.release").touch()
        with guard.open("a+b") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            first = self._popen_start()
            self.addCleanup(self._stop_fronts, [first])
            first.stdin.write(self.PACKET)
            first.stdin.close()
            self._wait_for(self.directory / "start.ready", timeout=90)
            ready = json.loads((self.directory / "start.ready").read_text())
            self.assertNotEqual(ready["pid"], first.pid)
            os.kill(int(ready["pid"]), 0)
            self.assertIsNone(first.poll(), "transport exited before SIGKILL")
            self.assertFalse((self.directory / "acceptance.json").exists())
            first.kill()
            first.wait(timeout=2)
            self.assertEqual(first.returncode, -signal.SIGKILL)
            first.stdout.close()
            first.stderr.close()
            fcntl.flock(handle, fcntl.LOCK_UN)

        self._wait_for(self.directory / "acceptance.json", timeout=90)
        acceptance = json.loads(
            (self.directory / "acceptance.json").read_text(encoding="utf-8")
        )
        self._wait_for_provider_admission()
        retry = self._run(
            "start", "demo", TASK_ID, ATTEMPT, self.payload_sha, stdin=self.PACKET
        )
        self.assertEqual(retry.returncode, 0, retry.stderr.decode())
        self.assertEqual(
            json.loads(retry.stdout)["acceptance_token"],
            acceptance["acceptance_token"],
        )
        (self.directory / "release.provider").touch()
        self._wait_for(self.directory / "meta.json", timeout=90)
        self.assertEqual(
            (self.directory / "launch.log").read_text(encoding="utf-8").splitlines(),
            ["launch"],
        )


@unittest.skipUnless(sys.platform == "darwin", "the endpoint contract targets Darwin")
@unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
    "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox (real ps/lsof)")
class CodexConcurrentExactStartTests(_CodexStartFixture):
    requires_system_processes = True  # real ps/lsof; run this class outside the sandbox
    """Exact transport retries share one lock holder and durable receipt."""

    def test_eight_concurrent_starts_launch_once_and_never_look_crashed(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "wait.for.release").touch()
        operands = self._start_operands()
        capability = self._token("start", operands, self.PACKET)
        # Exercise concurrent stale reclamation too.  A complete dead lock is
        # safe to reclaim, but the reclamation and replacement must be one
        # serialized transaction or two contenders can both become owners.
        stale = (
            self.endpoint_root
            / "run/task-locks"
            / f"{TASK_ID.removeprefix('task-')}.attempt-{ATTEMPT}.lock"
        )
        stale.mkdir(parents=True)
        (stale / "pid").write_text("99999999\n", encoding="ascii")
        (stale / "task").write_text("dead-owner\n", encoding="ascii")
        (stale / "boot").write_text("0" * 64 + "\n", encoding="ascii")
        (stale / "start").write_text("0" * 64 + "\n", encoding="ascii")
        fronts = [self._popen_start(capability) for _ in range(8)]
        self.addCleanup(self._stop_fronts, fronts)
        for front in fronts:
            try:
                front.stdin.write(self.PACKET)
                front.stdin.close()
            except BrokenPipeError:
                pass

        # Eight shell fronts serialize through stale-lock reclamation and pack
        # setup.  Under the full release suite the accepted receipt can take
        # longer than 30 seconds even though the one runner is making progress;
        # keep the wait bounded while leaving enough room for loaded builders.
        # `_wait_for` reports the directory entries and daemon tail on timeout.
        self._wait_for(self.directory / "acceptance.json", timeout=90)
        acceptance = json.loads(
            (self.directory / "acceptance.json").read_text(encoding="utf-8")
        )
        lock_pid = (stale / "pid").read_text(encoding="utf-8").strip()
        runner_pid = (self.directory / "runner.pid").read_text(encoding="utf-8").strip()
        self.assertEqual(runner_pid, lock_pid)

        # Acceptance is persisted before the fresh pool admission hysteresis.
        # Keep the fake provider alive while waiting for actual execution.
        self._wait_for_provider_admission()
        status = self._run("status", "demo", TASK_ID, ATTEMPT, self.payload_sha)
        self.assertEqual(status.returncode, 0, status.stderr.decode())
        status_body = json.loads(status.stdout)
        self.assertEqual(status_body["state"], "running")
        self.assertNotEqual(status_body.get("meta", {}).get("state"), "crashed")

        receipts = []
        failures = []
        for front in fronts:
            front.wait(timeout=10)
            stdout = front.stdout.read()
            stderr = front.stderr.read()
            front.stdout.close()
            front.stderr.close()
            if front.returncode != 0:
                failures.append((front.returncode, stderr.decode(errors="replace")))
                continue
            receipt = json.loads(stdout)
            if receipt["state"] in {"starting", "running"}:
                self.assertEqual(receipt.get("admission"), "waiting")
                if receipt["state"] == "running":
                    self.assertEqual(
                        receipt["acceptance"]["acceptance_token"],
                        acceptance["acceptance_token"],
                    )
                # The control front may return while admission is queued.
                # After admission, the same exact start must return the one
                # durable receipt, without creating a second provider.
                retried = self._run(
                    "start", "demo", TASK_ID, ATTEMPT, self.payload_sha,
                    stdin=self.PACKET,
                )
                self.assertEqual(retried.returncode, 0, retried.stderr.decode())
                receipt = json.loads(retried.stdout)
            receipts.append(receipt)
        self.assertFalse(failures, failures)
        self.assertEqual(len(receipts), 8)
        self.assertEqual(
            {receipt["acceptance_token"] for receipt in receipts},
            {acceptance["acceptance_token"]},
        )
        self.assertEqual({receipt["state"] for receipt in receipts}, {"accepted"})

        (self.directory / "release.provider").touch()
        self._wait_for(self.directory / "meta.json", timeout=90)
        meta = json.loads((self.directory / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["state"], "done")
        self.assertEqual(meta["acceptance_token"], acceptance["acceptance_token"])
        self.assertEqual(
            (self.directory / "launch.log").read_text(encoding="utf-8").splitlines(),
            ["launch"],
        )


class AuthoritySeparationTests(unittest.TestCase):
    """The control UID owns the record, never the ability to act."""

    def test_the_control_account_gets_no_shell_home_or_provider_credentials(self):
        installer = (PACKAGE_ROOT / "install" / "install-ai-link-control").read_text(
            encoding="utf-8"
        )
        self.assertIn("--shell /usr/sbin/nologin", installer)
        self.assertIn("--no-create-home", installer)
        self.assertIn("usermod --lock", installer)
        # Nothing anywhere gives any ai-link account a provider credential.
        # The control account deliberately owns the capability-signing key;
        # that key authorizes an already-approved exact operation and cannot
        # log in to a provider or an endpoint.
        for forbidden in (".codex", ".grok", ".claude"):
            self.assertNotIn(forbidden, installer, forbidden)
        self.assertIn("remote-signing-keys", installer)
        self.assertIn('install -o "$service_user" -g "$service_group" -m 0600', installer)
        self.assertNotIn('runuser -u "$service_user" --', installer)
        # SSH login keys belong only to the owner ingress and the separate
        # family-scoped agent gateway. The control signing/MAC keys are never
        # installed into authorized_keys and cannot open a shell.
        # Published through the descriptor-pinned state file path: owned by the
        # gateway account and private to it, never re-owned by name.
        self.assertIn(
            'activate_state_file "$agent_authorized_staged" '
            '"$agent_gateway_home/.ssh/authorized_keys" \\\n'
            '    "$agent_gateway_user:$agent_gateway_group:0600"',
            installer,
        )
        lines = installer.splitlines()
        for index, line in enumerate(lines):
            if "authorized_keys" not in line or line.lstrip().startswith("#"):
                continue
            # Shell continuations can name the destination several lines away
            # from the explicit owner/chown. Inspect the complete local block,
            # not an arbitrary three-line suffix.
            window = "\n".join(lines[max(0, index - 8) : index + 9])
            self.assertTrue(
                "ai-link-owner" in window
                or "ai-link-agent" in window
                or "agent_gateway_user" in window,
                window,
            )
            self.assertNotIn("service_user", window, window)
            self.assertNotIn("runner_user", window, window)

    def test_the_service_unit_grants_no_network_beyond_its_socket(self):
        unit = (PACKAGE_ROOT / "install" / "ai-link-control.service").read_text(
            encoding="utf-8"
        )
        self.assertIn("RestrictAddressFamilies=AF_UNIX", unit)
        self.assertIn("CapabilityBoundingSet=", unit)
        self.assertIn("ProtectHome=true", unit)

    def test_socket_groups_are_explicitly_separate_from_private_service_state(self):
        unit = (PACKAGE_ROOT / "install" / "ai-link-control.service").read_text(
            encoding="utf-8"
        )
        manifest = (PACKAGE_ROOT / "install" / "ai-link-control.manifest.tsv").read_text(
            encoding="utf-8"
        )
        self.assertIn("Group=ai-link-control", unit)
        self.assertIn(
            "SupplementaryGroups=ai-link-control-client ai-link ai-link-agent",
            unit,
        )
        self.assertIn("--socket-group ai-link-control-client", unit)
        socket_row = [
            line
            for line in manifest.splitlines()
            if line.startswith("socket\t/run/ai-link/control.sock\t")
        ][0]
        self.assertIn("\tai-link-control-client\t0660\t", socket_row)
        agent_row = [
            line
            for line in manifest.splitlines()
            if line.startswith("socket\t/run/ai-link/agent.sock\t")
        ][0]
        self.assertIn("\tai-link-agent\t0660\t", agent_row)


class ManifestTests(TempCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.verifier = runpy.run_path(str(VERIFIER))

    worker_sources = (
        "--worker-source-dir", str(WORKER_DIR.relative_to(PACKAGE_ROOT.parents[1])),
        "--capacity-helper", "codex-provider-capacity",
    )

    def test_the_source_side_of_the_manifest_verifies(self):
        result = subprocess.run(
            [
                sys.executable, str(VERIFIER), "--source-only",
                *self.worker_sources,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK:", result.stdout)

    def test_a_missing_installed_target_is_a_deployment_failure(self):
        result = subprocess.run(
            [sys.executable, str(VERIFIER), *self.worker_sources, "--root", str(self.root)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing target", result.stderr)
        self.assertIn("FAILED", result.stdout)

    def test_a_source_matching_installed_symlink_is_still_a_deployment_failure(self):
        target = self.root / "usr/local/libexec/ai-link/ai-link-codex-task"
        target.parent.mkdir(parents=True)
        target.symlink_to(CODEX_ENDPOINT)
        result = subprocess.run(
            [sys.executable, str(VERIFIER), *self.worker_sources, "--host", "mac-node", "--root", str(self.root)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("target is a symlink", result.stderr)

    def test_a_source_symlink_is_refused_before_hashing(self):
        repo = self.root / "repo"
        (repo / PACKAGE_ROOT.relative_to(PACKAGE_ROOT.parents[1]) / "fleet_marshal").mkdir(parents=True)
        source = repo / CODEX_ENDPOINT.relative_to(PACKAGE_ROOT.parents[1])
        source.parent.mkdir(parents=True)
        source.symlink_to(CODEX_ENDPOINT)
        result = subprocess.run(
            [
                sys.executable, str(VERIFIER), *self.worker_sources, "--source-only", "--host", "mac-node",
                "--repo-root", str(repo),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("source is a symlink", result.stderr)

    def test_every_manifest_row_names_a_real_source(self):
        repo_root = PACKAGE_ROOT.parents[1]
        coordinator = self.verifier["settings"](
            installation_profile("coordinator.json"), test_mode=True
        )
        mac = self.verifier["load_profile"](
            installation_profile("mac-node.json"), "mac-node", test_mode=True
        )
        if mac["registry_source"] == "CONFIGURE-REGISTRY-SOURCE":
            mac["registry_source"] = "ops/marshal/registry.example.json"
        linux = self.verifier["load_profile"](
            installation_profile("linux-node-legacy.json"), "linux-node", test_mode=True
        )
        manifest_rows = self.verifier["rows"]
        for rows in (
            manifest_rows(),
            manifest_rows(values=coordinator, role_profile=mac, test_mode=True),
            manifest_rows(role_profile=linux),
        ):
            self.assertGreaterEqual(len(rows), 5)
            for row in rows:
                with self.subTest(row=row):
                    name = row["source"]
                    self.assertRegex(row["mode"], r"^0[0-7]{3}$")
                    if name.startswith("worker:"):
                        basename = name.removeprefix("worker:")
                        if basename == "@capacity-helper@":
                            basename = "codex-provider-capacity"
                        self.assertTrue((WORKER_DIR / basename).is_file(), name)
                    elif name == "ops/marshal/fleet_marshal":
                        self.assertTrue((repo_root / name).is_dir(), name)
                    elif name != "-":
                        self.assertTrue((repo_root / name).is_file(), name)

    def test_the_control_manifest_declares_a_separate_authority_uid(self):
        manifest = (PACKAGE_ROOT / "install" / "ai-link-control.manifest.tsv").read_text(
            encoding="utf-8"
        )
        self.assertIn("ai-link-control", manifest)
        self.assertRegex(manifest, r"control\.sqlite3\tai-link-control\t\S+\t0600")
        self.assertIn("control.sock", manifest)
        # The executor user must never be the owner of the authority store.
        settings = self.verifier["settings"]
        settings_file = VERIFIER.parent / "private/coordinator.json"
        executor = settings(
            settings_file if settings_file.is_file() else None, test_mode=True
        )["executor_user"]
        for line in manifest.splitlines():
            if "control.sqlite3" in line:
                self.assertNotIn(executor, line)

    def test_linux_manifest_exports_only_public_endpoint_authority(self):
        install = VERIFIER.parent
        control = runpy.run_path(str(install / "verify-ai-link-control.py"))
        coordinator = control["settings"](
            installation_profile("coordinator.json"), test_mode=True
        )
        control_targets = {
            row["target"] for row in control["deployment_rows"](
                install / "ai-link-control.manifest.tsv", coordinator, test_mode=True
            )
        }
        self.assertIn(f"/etc/ai-link/remote-signing-keys/{CODEX_LINUX}.ed25519", control_targets)
        self.assertIn(f"/etc/ai-link/remote-authority-public/{CODEX_LINUX}.allowed_signers", control_targets)
        legacy = self.verifier["load_profile"](
            installation_profile("linux-node-legacy.json"), "linux-node", test_mode=True
        )
        for profile, signer, verifier in (
            (None, "/usr/local/libexec/ai-link/linux-node.allowed_signers",
             "/usr/local/libexec/ai-link/verify-ai-link-linux-node"),
            (legacy, legacy["allowed_signers"], legacy["verify_command"]),
        ):
            with self.subTest(signer=signer):
                linux_rows = [row for row in self.verifier["rows"](role_profile=profile)
                              if row["host"] == "linux-node"]
                by_target = {row["target"]: row for row in linux_rows}
                self.assertEqual(len(by_target), len(linux_rows))
                row = by_target[signer]
                self.assertEqual(
                    (row["source"], row["owner"], row["mode"]), ("-", "root", "0644")
                )
                self.assertIn("public Linux node verifier", row["notes"])
                self.assertEqual(
                    by_target[verifier]["source"],
                    "ops/marshal/install/verify-ai-link-linux-node.py",
                )
                for row in linux_rows:
                    self.assertNotRegex(
                        "\t".join(row.values()),
                        r"(?i)(remote-signing-keys/|private key|BEGIN OPENSSH PRIVATE KEY|ai-link-grok-task)",
                    )

    def test_mac_authority_boundary_bytes_are_root_owned_and_grok_is_not_served(self):
        legacy = self.verifier["load_profile"](
            installation_profile("mac-node.json"), "mac-node", test_mode=True
        )
        for profile in (None, legacy):
            with self.subTest(profile=profile and profile["host_id"]):
                rows = [row for row in self.verifier["rows"](role_profile=profile)
                        if row["host"] == "mac-node"]
                for name in ("ai-link-codex-task", "ai-link-verify-capability"):
                    target = f"/usr/local/libexec/ai-link/{name}"
                    matches = [row for row in rows if row["target"] == target]
                    self.assertEqual(len(matches), 1, matches)
                    row = matches[0]
                    self.assertEqual(
                        (row["source"], row["owner"], row["mode"]),
                        (f"worker:{name}", "root", "0755"),
                    )
                for row in rows:
                    self.assertNotIn("ai-link-grok-task", row["source"])
                    self.assertNotIn("ai-link-grok-task", row["target"])
        transport = runpy.run_path(str(PRO_TRANSPORT))
        self.assertIn(MAC_ENDPOINT, transport["ENDPOINT_GATES"])
        self.assertEqual(transport["ENDPOINT"], "/usr/local/libexec/ai-link/ai-link-codex-task")
        endpoint = CODEX_ENDPOINT.read_text(encoding="utf-8")
        self.assertIn(
            "capability_verifier=/usr/local/libexec/ai-link/ai-link-verify-capability",
            endpoint,
        )


class UnitFileTests(unittest.TestCase):
    def test_coordinator_python_services_bound_allocator_retention_without_new_work_limits(self):
        root = Path(__file__).resolve().parents[1] / "install"
        for name in ("control", "owner", "runner"):
            unit = (root / f"ai-link-{name}.service").read_text()
            self.assertIn("Environment=MALLOC_ARENA_MAX=2 MALLOC_TRIM_THRESHOLD_=131072", unit)

    def test_the_service_unit_is_hardened_and_runs_as_the_control_user(self):
        unit = (PACKAGE_ROOT / "install" / "ai-link-control.service").read_text(encoding="utf-8")
        for required in (
            "User=ai-link-control",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            "ProtectHome=true",
            "RestrictAddressFamilies=AF_UNIX",
            "CapabilityBoundingSet=",
            "ReadWritePaths=/var/lib/ai-link",
        ):
            self.assertIn(required, unit, required)
        self.assertNotIn("User=root", unit)

    @unittest.skipUnless((PACKAGE_ROOT / "install" / "ai-link-control-backup.service").is_file(),
                         "the optional backup extension is not part of this tree")
    def test_the_backup_timer_and_unit_are_present(self):
        for name in ("ai-link-control-backup.service", "ai-link-control-backup.timer"):
            body = (PACKAGE_ROOT / "install" / name).read_text(encoding="utf-8")
            self.assertIn("[Unit]", body)
        backup = (PACKAGE_ROOT / "install" / "ai-link-control-backup.service").read_text(
            encoding="utf-8"
        )
        # Python sqlite3 backup API is consistent under concurrent writers;
        # `cp` is not, and /usr/bin/sqlite3 is not a portability dependency.
        self.assertIn(
            "ExecStart=/usr/bin/python3 /usr/local/libexec/ai-link/ai-link-control-backup",
            backup,
        )
        self.assertNotRegex(backup, r"(?m)^ExecStart=/usr/bin/sqlite3")
        self.assertNotIn("cp /var/lib/ai-link/control.sqlite3", backup)


if __name__ == "__main__":
    unittest.main()
