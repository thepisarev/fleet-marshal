import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from .harness import PACKAGE_ROOT
from fleet_marshal.remote_capability import mint_health


INSTALL = PACKAGE_ROOT / "install"
GATE = runpy.run_path(str(INSTALL / "mac-node-gate.py"))
TRANSACTION = runpy.run_path(str(INSTALL / "mac-node-transaction.py"))
TOKEN = "token." + "a" * 32
PROJECT = "sample"
TASK = "task-00000000-0000-4000-8000-000000000001"
SHA = "a" * 40
PAYLOAD = "b" * 64


class MacNodeInstallTests(unittest.TestCase):
    def test_forced_gate_signed_read_only_grammar(self):
        parse = GATE["forced_arguments"]
        scope = "c" * 64
        remote = "github.com/example/project"
        for command in (
            f"preflight {TOKEN} {PROJECT} {TASK} 1 {PAYLOAD} {SHA} ask {scope} {remote}",
            f"start {TOKEN} {PROJECT} {TASK} 1 {PAYLOAD} --read-only-base {SHA}",
            f"get {TOKEN} {PROJECT} {TASK} 1 {PAYLOAD}",
            f"health {TOKEN}",
        ):
            with self.subTest(command=command.split()[0]):
                self.assertEqual(parse(f"{GATE['REMOTE_ENDPOINT']} {command}")[1], TOKEN)
        for command in (
            f"preflight {TOKEN} {PROJECT} {TASK} 1 {PAYLOAD} {SHA} implement {scope} {remote}",
            f"start {TOKEN} {PROJECT} {TASK} 1 {PAYLOAD} --write",
            f"restore {TOKEN} {PROJECT} {TASK} 1 {PAYLOAD}",
            "health",
            f"health {TOKEN} unexpected",
        ):
            with self.subTest(command=command.split()[0]), self.assertRaises(ValueError):
                parse(f"{GATE['REMOTE_ENDPOINT']} {command}")

    def test_signed_health_binds_host_and_endpoint(self):
        verifier = runpy.run_path(str(TRANSACTION["SOURCE_WORKER"] / "ai-link-verify-capability"))
        verify = verifier["verify"]
        Refused = verifier["Refused"]
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "signing"
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
            public = key.with_suffix(".pub")
            allowed = key.with_name("allowed_signers")
            allowed.write_bytes(b"ai-link-control:sample " + b" ".join(public.read_bytes().split()[:2]) + b"\n")
            token = mint_health("sample", "sample-ssh", key)

            # All signatures are real. Substitute only filesystem ownership and
            # the authority floor, which cannot be provisioned in a unit test.
            with patch.dict(verify.__globals__, {
                "open_allowed_signers": lambda path: os.open(path, os.O_RDONLY),
                "check_authority_epoch": lambda claims: None,
            }):
                for host, endpoint in (("sample", "sample-ssh"), ("other", "sample-ssh"),
                                       ("sample", "other-ssh")):
                    valid = host == "sample" and endpoint == "sample-ssh"
                    with self.subTest(host=host, endpoint=endpoint), (
                        contextlib.nullcontext() if valid else self.assertRaises(Refused)
                    ):
                        verify(token, allowed, "codex", host, "health", list(GATE["HEALTH_OPERANDS"]),
                               GATE["EMPTY_SHA"], signer_principal="ai-link-control:sample", endpoint_id=endpoint)

    def test_mac_marker_accepts_legacy_and_verifies_both_generations(self):
        read = TRANSACTION["read_current"]
        digest = TRANSACTION["digest"]
        marker = {"schema_version": 1, "binding": {}, "files": {},
                  "package": {"cli.py": digest(b"original")}}
        packages = {"ai_link": {"cli.py": b"original"}}
        def read_file(path, *args):
            return json.dumps(marker).encode() if path == TRANSACTION["MARKER"] else None
        with patch.dict(read.__globals__, {"read_file": read_file,
                        "read_package": lambda path, *args: packages.get(path.name)}):
            self.assertEqual(read()[2], packages)
            marker.update(active_package="fleet_marshal", retained_packages={"ai_link": marker["package"]},
                          package={"cli.py": digest(b"new")})
            packages["fleet_marshal"] = {"cli.py": b"new"}
            self.assertEqual(read()[2], packages)
            packages["ai_link"]["cli.py"] = b"tamper"
            with self.assertRaisesRegex(TRANSACTION["Refusal"], "differs from its receipt"):
                read()
            marker["active_package"] = "../other"
            with self.assertRaisesRegex(TRANSACTION["Refusal"], "unsupported package"):
                read()

    def test_named_mac_retries_optional_retirement_and_rolls_back_marker(self):
        install = TRANSACTION["install"]
        Transaction = TRANSACTION["Transaction"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            os.chown(root, -1, os.getgid())
            old, new = root / "ai_link", root / "fleet_marshal"
            package = {"__init__.py": b"init", "cli.py": b"cli"}
            for target in (old, new):
                target.mkdir(mode=0o755)
                target.chmod(0o755)
                os.chown(target, -1, os.getgid())
                for name, data in package.items():
                    (target / name).write_bytes(data)
                    (target / name).chmod(0o644)
                    os.chown(target / name, -1, os.getgid())
            marker = root / "install.json"
            binding = {"authorized": "key"}
            hashes = {name: TRANSACTION["digest"](data) for name, data in package.items()}
            original = {"binding": binding, "active_package": new.name,
                        "retained_packages": {old.name: hashes}, "package": hashes}
            original_bytes = json.dumps(original).encode()
            marker.write_bytes(original_bytes)
            args = SimpleNamespace(repo=None, enrollment=None, enrollment_sha256=None,
                                   host_key=next(new.iterdir()))
            def current():
                packages = {new.name: package}
                if old.exists():
                    packages[old.name] = package
                return json.loads(marker.read_bytes()), {}, packages

            class LocalTransaction(Transaction):
                def stage(self, path, data, uid, gid, mode, **options):
                    return super().stage(path, data, os.getuid(), os.getgid(), mode, **options)
            context = {
                "RUNTIME": root, "PACKAGE": new, "PACKAGES": {new, old}, "MARKER": marker,
                "JOURNAL": root / ".journal", "DESTINATIONS": {marker, new, old},
                "read_current": current, "read_file": lambda path, *_: path.read_bytes(),
                "parse_repo": lambda *_: None, "checked_transfer": lambda *_: b"release",
                "parse_enrollment": lambda *_: SimpleNamespace(node_name="node", platform="macos",
                                                               host="host", port=22, release_sha="a"*40),
                "executor": lambda: None, "prepare_inputs": lambda *_: None,
                "receipt_bytes": lambda *args, **kwargs: b"receipt",
                "install_files": lambda *_: (binding, {}, package, json.dumps({"binding": binding}).encode()),
                "key_update": lambda *_: b"1", "launch": lambda *args, **kwargs: True,
                "Transaction": LocalTransaction, "check_idle": lambda: None,
            }
            with patch.dict(install.__globals__, context):
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    install(args)
                self.assertIn("activation time", err.getvalue())
                activation_us = current()[0]["package_activation_us"]
                self.assertGreater(activation_us, 0)
                def held(path, cutoff):
                    self.assertEqual(path, old)
                    self.assertEqual(cutoff, activation_us)
                    return "PID 54 holds cli.py"
                with patch.dict(install.__globals__, {"package_use_reason": held}):
                    with contextlib.redirect_stderr(io.StringIO()) as err:
                        install(args)
                    self.assertIn("PID 54", err.getvalue())
                    self.assertTrue(old.is_dir())
                    self.assertEqual(current()[0]["retained_packages"], {old.name: hashes})
                before = marker.read_bytes()
                with (patch.dict(install.__globals__, {"package_use_reason": lambda path, cutoff: None}),
                      patch.dict(Transaction.retire_package.__globals__, {"package_use_reason": lambda path, cutoff: None})):
                    with patch.object(LocalTransaction, "commit", side_effect=RuntimeError("commit failed")):
                        with self.assertRaisesRegex(RuntimeError, "commit failed"):
                            install(args)
                    self.assertEqual((old / "cli.py").read_bytes(), b"cli")
                    self.assertEqual(marker.read_bytes(), before)
                    install(args)
                    self.assertFalse(old.exists())
                    self.assertEqual(current()[0]["retained_packages"], {})
                    install(args)
                    self.assertFalse(old.exists())

    def test_mac_idle_gate_refuses_pending_attempt_before_result(self):
        check = TRANSACTION["check_idle"]
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            attempt = state / "tasks/task-example/attempt-1"
            attempt.mkdir(parents=True)
            (attempt / "acceptance.json").write_bytes(b"{}")
            def run_executor(*args):
                if args[-1] == "health":
                    return SimpleNamespace(stdout=b'{"busy":false}')
                return subprocess.run(args, check=True)
            with patch.dict(check.__globals__, {"STATE": state, "as_executor": run_executor}):
                with self.assertRaisesRegex(TRANSACTION["Refusal"], "pending Mac task"):
                    check()
                (attempt / "meta.json").write_bytes(b"{}")
                check()

    def test_named_mac_installer_loads_enrollment_from_renamed_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            release = Path(temporary) / "ops/marshal"
            ignore_cache = shutil.ignore_patterns("__pycache__", "*.pyc")
            shutil.copytree(INSTALL, release / "install", ignore=ignore_cache)
            shutil.copytree(PACKAGE_ROOT / "fleet_marshal", release / "fleet_marshal", ignore=ignore_cache)
            check = ("import runpy,sys;"
                     "module=runpy.run_path(sys.argv[1]);"
                     "assert module['PACKAGE'].name == 'fleet_marshal';"
                     "assert module['parse_enrollment'].__module__ == 'fleet_marshal.node_add_protocol'")
            subprocess.run([sys.executable, "-IB", "-c", check,
                            str(release / "install/mac-node-transaction.py")], check=True)

    def test_public_package_uses_pinned_inventory_without_private_modules(self):
        root = PACKAGE_ROOT / "fleet_marshal"
        main = root / "__init__.py"
        runtime = root / "resultfile.py"
        private = root / "private" / "profile.py"
        files = {main: b"a", runtime: b"b", private: b"c"}
        read_paths = []

        def read(path, uid):
            read_paths.append(path)
            return files[path]

        sources = SimpleNamespace(blobs=dict.fromkeys(files, "blob"), read=read)
        self.assertEqual(TRANSACTION["public_package"](sources, os.getuid()),
                         {"__init__.py": b"a", "resultfile.py": b"b"})
        self.assertEqual(set(read_paths), {main, runtime})

    def test_named_worker_stamp_is_bound_to_reviewed_worker_source(self):
        data = (TRANSACTION["SOURCE_WORKER"] / "ai-link-codex-task").read_bytes()
        stamp = TRANSACTION["worker_bytes"]
        result = stamp(data, Path(sys.executable))
        subprocess.run(["/bin/bash", "-n"], input=result, check=True)
        self.assertIn(b"AI_LINK_PROVIDER_CAPACITY_LIMIT=1", result)
        self.assertIn(b"the named Mac accepts only read-only starts", result)
        self.assertIn(b'if true; then\n        # The Linux endpoint accepts only the signed raw packet.', result)
        with self.assertRaises(TRANSACTION["Refusal"]):
            stamp(data.replace(b'capacity_helper="$HOME/.local/libexec/ai-link-provider-capacity"', b""), Path(sys.executable))
