"""Record phase contracts shared by the detached Codex endpoint and SSH front.

Static count of explicit /usr/bin/python3 launches in ai-link-codex-task.
Counts cover a new managed Astra write on the macOS node.
Use a registered local base, no contention, cache seed/install, poll, retry or
finalizer, a valid first commit and completion before the first watchdog check.

* Preflight (4): package, remote identity, catalog, receipt.
* Prepare (10): claim lock, two bindings, baseline, isolated marker, owner
  rename, three quoted return fields, release lock.
* SSH start (14 -> 10): capability hash (1 -> 0), four binds (4 -> 3),
  package, catalog, managed marker (3 -> 1), start.attempted (write, link,
  verify), detach. The prepare already published identity.
* Detached start through acceptance (12 -> 7): capability hash (1 -> 0), four
  existing binds (4 -> 0), lock, preflight deadline, managed packet match,
  catalog, capacity class, acceptance write and rename.
* Provider launch (10 -> 9): launch wrapper, check group, publish members,
  read relay deadline, check socket, read slot deadline, publish lease and
  provider-started, watchdog (1 -> 0), exec live supervisor.
* Completion and cleanup (13): capture and assess, two result-field reads,
  two promotion reads, write metadata and patch, create and link terminal
  claim, publish metadata, remove launch files, release lock.

Total 63 -> 53. Each terminal manifest and each chunk adds one, as does each
enabled cache seed/install. Long jobs add a Python check when the new watchdog
wakes. Helpers with their own shebangs and the old PATH-selected python3 token
generator are excluded. Read-only final metadata serialization (another
profile) drops from 11 json_string calls + 1 rewrite to 1 record writer.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from fleet_marshal.codex_records import readonly_meta, record_managed_launch


CODEX_ENDPOINT, = Path(__file__).resolve().parents[2].glob("*/ai-link-codex-task")


class RecordTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def test_concurrent_launch_retry_publishes_one_complete_marker(self):
        prompt = self.directory / "prompt"
        prompt.write_bytes(b"managed prompt")
        args = self.directory, "task", "2", "p" * 64, prompt
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda _: record_managed_launch(*args), range(8)))
        marker = self.directory / "managed-launch.json"
        inode = marker.stat().st_ino
        prompt.write_bytes(b"other prompt")
        with self.assertRaisesRegex(ValueError, "retry differs"):
            record_managed_launch(*args)
        self.assertEqual(marker.stat().st_ino, inode)
        self.assertEqual(json.loads(marker.read_text()), {
            "schema_version": 1, "task_id": "task", "attempt": 2, "launch_sha256": "p" * 64,
            "prompt_sha256": hashlib.sha256(b"managed prompt").hexdigest(),
        })
        self.assertEqual(sorted(p.name for p in self.directory.iterdir()), ["managed-launch.json", "prompt"])

    def test_readonly_terminal_metadata_uses_bound_values_and_binary_log_hashes(self):
        receipt = {"acceptance_token": "token"}
        (self.directory / "acceptance.json").write_text(json.dumps(receipt))
        for name in ("stdout.log", "stderr.log", "final.txt"):
            (self.directory / name).write_bytes(b"\x80" + name.encode())
        tmp = self.directory / ".meta.json.tmp"
        readonly_meta(self.directory, tmp, "task", "demo", "1", "payload", "token", "read-only",
                      "3", "start", "finish", 'host"\n', "packet-review", "model")
        expected = dict(task_id="task", project="demo", attempt=1, payload_sha256="payload",
                        acceptance_token="token", acceptance=receipt, state="done", mode="read-only",
                        exit_code=3, started_at="start", finished_at="finish", commit="", base="",
                        base_is_ancestor=False, worktree_dirty=False, diff_sha256="", host='host"\n',
                        execution_profile="packet-review", model="model")
        for name in ("stdout.log", "stderr.log", "final.txt"):
            expected[name.split(".")[0] + "_sha256"] = hashlib.sha256(b"\x80" + name.encode()).hexdigest()
        self.assertEqual(json.loads(tmp.read_text()), expected)
        self.assertFalse((self.directory / "meta.json").exists())

        readonly_meta(self.directory, tmp, "task", "demo", "1", "payload", "token", "read-only",
                      "3", "start", "finish", 'host"\n', "", "model")
        del expected["execution_profile"], expected["model"]
        self.assertEqual(json.loads(tmp.read_text()), expected)

    def test_acceptance_phase_keeps_capability_hash_and_random_private_token(self):
        source = CODEX_ENDPOINT.read_text()
        phase = source[source.index('    acceptance_tmp='):source.index('    # Record the launch')]
        setup = '''set -eu
directory="$1"; capability=dummy; task=task; project_name=demo; attempt=2; payload_sha=packet
mode=read-only; capability_claims='{}'; execution_profile=packet-review; model=fixture
'''
        tokens = []
        for _ in range(2):
            result = subprocess.run(["/bin/bash", "-c", setup + phase + 'echo "$acceptance_token"',
                                     "_", str(self.directory)], check=True, capture_output=True, text=True)
            receipt = json.loads((self.directory / ".acceptance.json.tmp").read_text())
            self.assertEqual(receipt["capability"]["token_sha256"], hashlib.sha256(b"dummy").hexdigest())
            token = result.stdout.strip()
            self.assertRegex(token, r"^[0-9a-f]{64}$")
            self.assertEqual(receipt["acceptance_token"], token)
            tokens.append(token)
        self.assertNotEqual(*tokens)

    def test_existing_binding_still_validates_value_and_rejects_symlink(self):
        source = CODEX_ENDPOINT.read_text()
        funcs = source[source.index("publish_bound_values() {"):source.index("runtime_alive() {")]
        script = 'set -eu\ndie() { exit "$2"; }\n' + funcs + '\nbind_value "$1" model "$2"'
        def bind(value):
            return subprocess.run(["/bin/bash", "-c", script, "_", str(self.directory), value]).returncode
        self.assertEqual(bind("original"), 0)
        marker = self.directory / "model"
        inode = marker.stat().st_ino
        self.assertEqual(bind("original"), 0)
        self.assertEqual(bind("another"), 65)
        self.assertEqual(marker.stat().st_ino, inode)
        marker.rename(self.directory / "original")
        marker.symlink_to(self.directory / "original")
        self.assertEqual(bind("original"), 70)

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_an_unreadable_binding_is_refused_as_a_conflict(self):
        directory = self.directory / "attempt"
        directory.mkdir()
        source = CODEX_ENDPOINT.read_text()
        funcs = source[source.index("publish_bound_values() {"):source.index("runtime_alive() {")]
        (directory / "mode").write_text("read-only\n")
        (directory / "mode").chmod(0)
        result = subprocess.run(
            ["/bin/bash", "-c", "set -eu\n" + funcs + '\nbind_value "$1" mode read-only', "_", str(directory)],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 65)
        self.assertIn("already bound to a different mode", result.stderr)

    def test_start_bindings_stop_at_the_first_conflict(self):
        directory = self.directory / "attempt"  # its parent gets private modes
        directory.mkdir()
        source = CODEX_ENDPOINT.read_text()
        funcs = source[source.index("publish_bound_values() {"):source.index("runtime_alive() {")]
        script = ('set -eu\n' + funcs
                  + '\nbind_identity "$1" demo payload mode readonly execution-profile fixture model test')
        (directory / "mode").write_text("write\n")
        result = subprocess.run(["/bin/bash", "-c", script, "_", str(directory)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 65)
        self.assertIn("already bound to a different mode", result.stderr)
        self.assertEqual((directory / "identity").read_text(), "demo|payload\n")
        self.assertEqual((directory / "mode").read_text(), "write\n")
        self.assertFalse((directory / "execution-profile").exists())
        self.assertFalse((directory / "model").exists())
