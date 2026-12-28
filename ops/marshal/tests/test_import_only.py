"""Real signed import/cleanup requests in disposable repositories."""
import json
import shutil
import subprocess
import time
import unittest

from . import test_endpoints as endpoint


class ImportOnlyTests(unittest.TestCase):
    def setUp(self):
        fixture = self.fixture = endpoint.CodexBaseImportLifecycleTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        # This fixture has no provider processes. Stub just the two host
        # identity queries used by the uncontended Darwin prepare locks.
        body = fixture.endpoint.read_text()
        body = body.replace("/usr/sbin/sysctl -n kern.bootsessionuuid", "echo test-boot")
        body = body.replace('ps -p "$1" -o lstart=', 'echo test-start')
        fixture.endpoint.write_text(body)
        self.directory = fixture.endpoint_root / "tasks" / endpoint.TASK_ID / "attempt-1"
        self.operands = ["demo", endpoint.TASK_ID, "1", endpoint.PAYLOAD_SHA]

    def command(self, task=endpoint.TASK_ID):
        f = self.fixture
        # endpoint_token signs f*64 as the packet hash. Launch bytes differ.
        args = ["demo", task, "1", "f" * 64, f.base, "github.com/example-org/demo",
                str(len(f.pack)), endpoint.sha256(f.pack)]
        token = endpoint.endpoint_token(
            f.capability_key, "codex", endpoint.CODEX_MAC, "import-base", args, f.pack)
        return [str(f.endpoint), "import-base", token, *args]

    def import_pack(self, *args):
        f = self.fixture
        result = subprocess.run(self.command(*args), input=f.pack, capture_output=True,
                                env=f.environment, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_import_without_prepare_preserves_absent_status_and_releases_only_exact_ref(self):
        f = self.fixture
        receipt = self.import_pack()
        ref = receipt["quarantine_ref"]
        git = ["git", "-C", str(f.repo)]
        status = f.run_bound("status", self.operands)
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertEqual(json.loads(status.stdout), {"state": "absent", "import_only": True})
        path = self.directory / "import-base.json"
        original = path.read_bytes()
        path.write_bytes(original.replace(b"f" * 64, b"e" * 64))
        self.assertNotEqual(f.run_bound("cleanup", self.operands).returncode, 0)
        self.assertEqual(subprocess.check_output(git + ["rev-parse", ref], text=True).strip(), f.base)
        path.write_bytes(original)
        subprocess.run(git + ["update-ref", ref, "HEAD"], check=True)
        self.assertNotEqual(f.run_bound("cleanup", self.operands).returncode, 0)
        self.assertEqual(path.read_bytes(), original)
        subprocess.run(git + ["update-ref", ref, f.base], check=True)
        subprocess.run(git + ["update-ref", "refs/heads/keep", f.base], check=True)
        for _ in range(2):
            result = f.run_bound("cleanup", self.operands)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["state"], "cleaned")
        self.assertFalse(path.exists())
        self.assertEqual(subprocess.run(git + ["show-ref", "--verify", "--quiet", ref]).returncode, 1)
        self.assertEqual(subprocess.check_output(git + ["rev-parse", "keep"], text=True).strip(), f.base)

    def set_checkout_limit(self, original, replacement):
        f = self.fixture
        package = f.root / "limited-package"
        shutil.copytree(endpoint.PACKAGE_ROOT / "fleet_marshal", package / "fleet_marshal",
                        ignore=shutil.ignore_patterns("__pycache__"))
        helper = package / "fleet_marshal/host_git.py"
        helper.write_text(helper.read_text().replace(original, replacement))
        f.endpoint.write_text(f.endpoint.read_text().replace(
            f"ai_link_package_root={endpoint.PACKAGE_ROOT}", f"ai_link_package_root={package}"))
        return helper

    def test_present_ancestor_is_checked_against_checkout_limit(self):
        f = self.fixture
        self.set_checkout_limit("MAX_CHECKOUT_ENTRIES = 100_000", "MAX_CHECKOUT_ENTRIES = 1")
        large = f.add_source_commit("second.bin", (f.source / "private.bin").read_text())
        subprocess.run(["git", "-C", f.source, "rm", "second.bin"], check=True, capture_output=True)
        subprocess.run(["git", "-C", f.source, "commit", "-qm", "small checkout"], check=True)
        tip = subprocess.check_output(["git", "-C", f.source, "rev-parse", "HEAD"], text=True).strip()
        pack = f.pack_for(tip)
        imported = f.import_pack(pack, declared=pack, base=tip,
                                 task_id=endpoint.TASK_ID[:-1] + "1")
        self.assertEqual(imported.returncode, 0, imported.stderr)
        preflight = f.run_bound("preflight", [
            *self.operands, large, "implement", "a" * 64, "github.com/example-org/demo",
        ])
        self.assertEqual(preflight.returncode, 0, preflight.stderr)
        receipt = json.loads(preflight.stdout)
        self.assertTrue(receipt["checks"]["base_present"])
        self.assertFalse(receipt["checks"]["checkout_within_limits"])
        self.assertFalse(receipt["ok"])
        prepare = f.run_bound("prepare", [*self.operands, large])
        self.assertEqual(prepare.returncode, 65, prepare.stderr)
        self.assertIn(b"checkout exceeds", prepare.stderr)
        self.assertFalse(self.directory.exists())

    def test_prepare_rejects_crlf_expansion_and_cleans_the_checkout(self):
        f = self.fixture
        attributes = "*.txt text eol=crlf\n"
        contents = "line\n" * 512
        f.add_source_commit(".gitattributes", attributes)
        base = f.add_source_commit("expanded.txt", contents)
        f.seed_target_have(base)
        source_bytes = 3 * 4096 + (f.source / "private.bin").stat().st_size
        source_bytes += len(attributes) + len(contents)
        limit = source_bytes + contents.count("\n") // 2
        helper = self.set_checkout_limit("MAX_CHECKOUT_BYTES = 1024 * 1024 * 1024",
                                         f"MAX_CHECKOUT_BYTES = {limit}")
        before = f.checkout_snapshot()
        preflight = f.run_bound("preflight", [
            *self.operands, base, "implement", "a" * 64, "github.com/example-org/demo",
        ])
        self.assertEqual(preflight.returncode, 0, preflight.stderr)
        self.assertTrue(json.loads(preflight.stdout)["checks"]["checkout_within_limits"])
        rejected = f.run_bound("prepare", [*self.operands, base])
        self.assertEqual(rejected.returncode, 65, rejected.stderr)
        self.assertIn(b"materialized checkout exceeds", rejected.stderr)
        tree_parent = f.endpoint_root / "worktrees" / endpoint.TASK_ID.removeprefix("task-")
        self.assertEqual(list(tree_parent.iterdir()), [])
        self.assertFalse((self.directory / "worktree-baseline.json").exists())
        self.assertEqual(f.checkout_snapshot(), before)

        shutil.copyfile(endpoint.PACKAGE_ROOT / "fleet_marshal/host_git.py", helper)
        prepared = f.run_bound("prepare", [*self.operands, base])
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        self.assertEqual((tree_parent / "attempt-1/expanded.txt").read_bytes(),
                         contents.replace("\n", "\r\n").encode())

    def test_cleanup_of_empty_directory_after_import_refusal_allows_exact_retry(self):
        f = self.fixture
        helper = self.set_checkout_limit("MAX_CHECKOUT_ENTRIES = 100_000", "MAX_CHECKOUT_ENTRIES = 1")
        large = f.add_source_commit("second.txt", "second file")
        pack = f.pack_for(large)
        refused = f.import_pack(pack, declared=pack, base=large)
        self.assertEqual(refused.returncode, 65, refused.stderr)
        self.assertIn(b"checkout exceeds", refused.stderr)
        self.assertEqual(list(self.directory.iterdir()), [])
        unknown = self.directory / ".unknown"
        unknown.touch()
        blocked = f.run_bound("cleanup", self.operands)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertTrue(unknown.exists())
        unknown.unlink()
        for _ in range(2):
            cleaned = f.run_bound("cleanup", self.operands)
            self.assertEqual(cleaned.returncode, 0, cleaned.stderr)
            self.assertEqual(json.loads(cleaned.stdout)["state"], "cleaned")
            self.assertFalse(self.directory.exists())
        shutil.copyfile(endpoint.PACKAGE_ROOT / "fleet_marshal/host_git.py", helper)
        retried = f.import_pack(pack, declared=pack, base=large)
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertEqual(json.loads(retried.stdout)["base_sha"], large)

    def test_stalled_eof_does_not_block_another_import_even_in_same_project(self):
        f = self.fixture
        # Stop just before the EOF probe. The receiver must already have read
        # the pack before the other attempt starts.
        gate = self.directory.parent / "receiving"
        f.endpoint.write_text(f.endpoint.read_text().replace(
            "    budget = deadline - time.monotonic()",
            f"    if remaining == 0: pathlib.Path({str(gate)!r}).touch()\n"
            "    budget = deadline - time.monotonic()"))
        with subprocess.Popen(self.command(), env=f.environment, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as slow:
            try:
                slow.stdin.write(f.pack)
                slow.stdin.flush()
                deadline = time.monotonic() + 15
                while not gate.exists() and slow.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(gate.exists())
                self.import_pack(endpoint.TASK_ID[:-1] + "1")
                self.assertIsNone(slow.poll())
                self.assertEqual(f.run_bound("cleanup", self.operands).returncode, 75)
            finally:
                _, err = slow.communicate(timeout=30)
            self.assertEqual(slow.returncode, 0, err)

    def test_missing_eof_expires_without_a_receipt(self):
        f = self.fixture
        f.endpoint.write_text(f.endpoint.read_text().replace(
            "deadline = time.monotonic() + receive_timeout", "deadline = time.monotonic() + 0.25"))
        with subprocess.Popen(self.command(), env=f.environment, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as slow:
            try:
                slow.stdin.write(f.pack)
                slow.stdin.flush()
                self.assertEqual(slow.wait(timeout=20), 75)
                self.assertIn(b"receive timed out", slow.stderr.read())
            finally:
                slow.communicate()
        self.assertFalse(self.directory.exists())
