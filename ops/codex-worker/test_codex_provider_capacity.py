from __future__ import annotations

import json
import io
import contextlib
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
import time
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent
HELPER = ROOT / "codex-provider-capacity"

# The pool/queue/identity comparisons remain the real implementation. Supply
# only host probes: these tests own every PID passed to the fixture, and kill(0)
# lets the dead-process case observe exit without requiring host process access.
FIXTURE_PROBES = '''
def fixture_process_start(pid, table=None):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return ""
    return hashlib.sha256(str(pid).encode()).hexdigest()

def fixture_table(deadline=None, *, parents=None):
    pids = {os.getpid(), os.getppid()}
    if len(sys.argv) > 3 and sys.argv[1] == "claim":
        pids.add(int(sys.argv[3]))
    for field in ("pid", "waiter", "parent"):
        for record in pool_root().glob("*/*/" + field):
            value = record.read_text().strip()
            if value.isdigit():
                pids.add(int(value))
    return {pid: (pid, start, "Thu Oct 22 12:00:00 2026", True)
            for pid in pids if (start := fixture_process_start(pid))}

boot_identity = lambda deadline=None: "fixture-boot"
targeted_start = lambda pid, deadline: fixture_process_start(pid)
process_start = fixture_process_start
pressure_level = lambda timeout=5: int(os.environ.get("FIXTURE_PRESSURE", "1"))
process_table = fixture_table
ancestors = lambda pid, parents: set()
'''



def host_process_test(test):
    test.requires_system_processes = True
    return unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
        "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox")(test)


class ProviderCapacityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.environment = {
            **os.environ,
            "HOME": str(self.base / "home"),
            "AI_LINK_PROVIDER_CAPACITY_ROOT": str(self.base / "pool"),
            "AI_LINK_PROVIDER_CAPACITY_LIMIT": "3",
        }
        self.helper = self.base / "ai-link-provider-capacity"
        self.helper.write_text(HELPER.read_text().replace(
            'if __name__ == "__main__":', FIXTURE_PROBES + '\nif __name__ == "__main__":'))
        self.helper.chmod(0o755)
        self.leases: list[tuple[str, str]] = []

    def tearDown(self) -> None:
        for path, owner in self.leases:
            self.run_helper("release", path, owner, str(os.getpid()))
        self.temporary.cleanup()

    def run_helper(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.helper), *args], env=self.environment,
            text=True, capture_output=True, check=False,
        )

    def claim(self, owner: str) -> subprocess.CompletedProcess[str]:
        result = self.run_helper("claim", owner, str(os.getpid()))
        if result.returncode == 0:
            self.leases.append((result.stdout.strip(), owner))
        return result

    def test_configured_limit_file_and_pool_path_are_separate(self) -> None:
        config = self.base / "provider-limit"
        config.write_text("2\n")
        self.environment.pop("AI_LINK_PROVIDER_CAPACITY_LIMIT")
        self.environment["AI_LINK_PROVIDER_CAPACITY_CONFIG"] = str(config)
        self.assertEqual(json.loads(self.run_helper("status", "--json").stdout)["capacity"], 2)
        with patch.dict(self.environment, {"AI_LINK_PROVIDER_CAPACITY_ROOT": "relative-pool"}):
            result = self.run_helper("status", "--json")
        self.assertEqual(result.returncode, 64)
        self.assertIn("must be an absolute path", result.stderr)

    def test_three_distinct_jobs_coexist_and_fourth_waits_at_real_limit(self) -> None:
        # The refusal reason is the last completed pass; a 0.1 s wait could
        # expire before the first pass on a loaded CI runner.
        for owner in ("ai-link:one", "heavy-review:two", "probe:three"):
            result = self.claim(owner)
            self.assertEqual(result.returncode, 0, result.stderr)
        status = json.loads(self.run_helper("status", "--json").stdout)
        self.assertEqual(
            {key: status[key] for key in ("capacity", "active", "available")},
            {"capacity": 3, "active": 3, "available": 0},
        )
        full = self.run_helper(
            "claim", "probe:four", str(os.getpid()), "--wait", "2"
        )
        self.assertEqual(full.returncode, 75)
        self.assertIn("process limit", full.stderr)

    def test_same_task_owner_is_deduplicated_without_consuming_a_slot(self) -> None:
        first = self.claim("ai-link:task-1:attempt-1")
        self.assertEqual(first.returncode, 0, first.stderr)
        duplicate = self.claim("ai-link:task-1:attempt-1")
        self.assertEqual(duplicate.returncode, 76)
        status = json.loads(self.run_helper("status", "--json").stdout)
        self.assertEqual(status["active"], 1)
        self.assertEqual(status["available"], 2)

    def test_limit_downshift_counts_live_leases_in_high_numbered_slots(self) -> None:
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "6"
        for index in range(6):
            result = self.claim(f"probe:before-downshift:{index}")
            self.assertEqual(result.returncode, 0, result.stderr)
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "3"
        status = json.loads(self.run_helper("status", "--json").stdout)
        self.assertEqual(status["capacity"], 3)
        self.assertEqual(status["active"], 6)
        self.assertEqual(status["available"], 0)
        refused = self.run_helper(
            "claim", "probe:after-downshift", str(os.getpid()), "--wait", "2"
        )
        self.assertEqual(refused.returncode, 75)
        self.assertIn("process limit reached (3)", refused.stderr)

    def test_dead_process_lease_is_reclaimed_only_during_claim(self) -> None:
        sleeper = subprocess.Popen(["/bin/sleep", "30"], start_new_session=True)
        try:
            result = self.run_helper("claim", "probe:dead", str(sleeper.pid))
            self.assertEqual(result.returncode, 0, result.stderr)
            dead_path = result.stdout.strip()
        finally:
            if sleeper.poll() is None:
                try:
                    os.killpg(sleeper.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            try:
                sleeper.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(sleeper.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                sleeper.wait(timeout=5)
        before = json.loads(self.run_helper("status", "--json").stdout)
        # Nothing recorded is alive, so the dead lease does not occupy
        # capacity; status only reads and the next claim reclaims it.
        self.assertEqual(before["active"], 0)
        self.assertEqual(before["available"], before["capacity"])
        self.assertEqual(before["stale"], 1)
        replacement = self.claim("probe:replacement")
        self.assertEqual(replacement.returncode, 0, replacement.stderr)
        self.assertEqual(replacement.stdout.strip(), dead_path)

    def test_health_ignores_legacy_global_lock_but_honours_shared_capacity(self) -> None:
        home = Path(self.environment["HOME"])
        libexec = home / ".local/libexec"
        libexec.mkdir(parents=True)
        shutil.copy2(self.helper, libexec / self.helper.name)
        cache = libexec / "ai-link-worker-cache"
        cache.write_text("#!/bin/sh\n[ \"$1\" = auto ]\n")
        cache.chmod(0o755)
        legacy = home / ".local/share/ai-link-worker/run/.active.lock"
        legacy.mkdir(parents=True)
        fake = self.base / "fake-bin"
        fake.mkdir()
        fixtures = {
            "df": "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n/dev/test 1 1 20000 1%% /\\n'\n",
            "sandbox-exec": "#!/bin/sh\n[ \"$1\" = -D ] && [ \"$3\" = -f ] || exit 64\nshift 4\nexec \"$@\"\n",
        }
        for name, body in fixtures.items():
            path = fake / name
            path.write_text(body, encoding="ascii")
            path.chmod(0o755)
        probe = home / ".local/share/ai-link-worker/projects/.conformance-probe"
        probe.mkdir(parents=True)
        profile = home / ".local/etc/ai-link-worker/worker.sb"
        profile.parent.mkdir(parents=True)
        profile.write_text('(version 1)(allow default)')
        env = {**self.environment, "PATH": f"{fake}:/usr/bin:/bin"}
        # This test exercises health's shared-capacity decision. Actual sandbox
        # conformance belongs to its own host checks, not a nested test sandbox.
        dispatch = self.base / "worker-dispatch"
        dispatch.write_text((ROOT / "worker-dispatch").read_text().replace(
            "/usr/bin/sandbox-exec", str(fake / "sandbox-exec")))
        healthy = subprocess.run(
            ["/bin/bash", str(dispatch), "health"], env=env,
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(healthy.returncode, 0, healthy.stderr)
        self.assertIn("capacity=3", healthy.stdout)
        # Observe the protocol boundary with an intentionally failing cache wrap.
        selected = subprocess.run(["/bin/bash", str(dispatch), "select-prepare", "demo", "e30="],
                                  env=env, capture_output=True, text=True)
        self.assertNotEqual(selected.returncode, 0)
        self.assertEqual(selected.stdout.splitlines(), ["pro-checking", "pro-selected"])
        # Spare slots do not make a pressured or queued pool eligible.
        pressure_env = {**env, "FIXTURE_PRESSURE": "4"}
        refused = subprocess.run(["/bin/bash", str(dispatch), "select-prepare", "demo", "e30="],
                                 env=pressure_env, capture_output=True, text=True)
        self.assertEqual(refused.returncode, 75)
        self.assertEqual(refused.stdout.splitlines(), ["pro-checking"])
        for action in ("health", "status-all"):
            blocked = subprocess.run(["/bin/bash", str(dispatch), action], env=pressure_env,
                                     text=True, capture_output=True, check=False)
            if action == "health":
                self.assertEqual(blocked.returncode, 75, blocked.stderr)
            else:
                self.assertIn("eligible=no", blocked.stdout)
        queued = Path(self.environment["AI_LINK_PROVIDER_CAPACITY_ROOT"]) / "queue/00000000000000000001.wait"
        queued.mkdir(parents=True)
        for field, value in dict(owner="waiting", pid=str(os.getpid()), boot="fixture-boot",
                                 start=__import__("hashlib").sha256(str(os.getpid()).encode()).hexdigest(), waiter=str(os.getpid()),
                                 waiter_start=__import__("hashlib").sha256(str(os.getpid()).encode()).hexdigest(), parent=str(os.getpid()),
                                 parent_start=__import__("hashlib").sha256(str(os.getpid()).encode()).hexdigest()).items():
            (queued / field).write_text(value)
        waiting = subprocess.run(["/bin/bash", str(dispatch), "health"], env=env,
                                 text=True, capture_output=True, check=False)
        self.assertEqual(waiting.returncode, 75, waiting.stderr)
        shutil.rmtree(queued)
        for owner in ("probe:one", "probe:two", "probe:three"):
            self.assertEqual(self.claim(owner).returncode, 0)
        full = subprocess.run(
            ["/bin/bash", str(dispatch), "health"], env=env,
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(full.returncode, 75, full.stderr)
        self.assertIn("capacity", full.stderr)

    def test_canonical_paths_use_capacity_not_global_exclusivity(self) -> None:
        worker = (ROOT / "worker-exec").read_text()
        review = (ROOT / "codex-review-exec").read_text()
        endpoint = (ROOT / "ai-link-codex-task").read_text()
        for body in (worker, review):
            self.assertIn(' inherited "$$"', body)
            self.assertNotIn(' claim ', body)
            self.assertNotIn('active_lock="$worker_root/run/.active.lock"', body)
        self.assertIn('task_lock_root="$root/run/task-locks"', endpoint)
        self.assertIn('export AI_LINK_PROVIDER_CAPACITY_HOME="$capacity_home"', worker)
        self.assertNotIn('lock_dir="$root/run/.active.lock"', endpoint)

    @unittest.skipUnless(os.environ.get("AI_LINK_PRIVATE_WORKER_ADAPTER"),
                         "private worker adapter is optional")
    def test_adapter_checks_review_availability(self) -> None:
        adapter = Path(os.environ["AI_LINK_PRIVATE_WORKER_ADAPTER"]).read_text()
        review_block = adapter.split('if [[ "${1:-}" == review ]]', 1)[1].split(
            "[[ $# -gt 0 ]]", 1
        )[0]
        node = os.environ.get("AI_LINK_CODEX_NODE", "mac-node")
        self.assertIn(f"worker_available {node}", review_block)
        self.assertNotIn(f"worker_reachable {node}", review_block)

    @unittest.skipUnless(os.environ.get("AI_LINK_PRIVATE_WORKER_ADAPTER"),
                         "private worker adapter is optional")
    def test_adapter_sends_identity_and_prune_to_every_worker(self) -> None:
        adapter = Path(os.environ["AI_LINK_PRIVATE_WORKER_ADAPTER"]).read_text(encoding="utf-8")
        prepare = adapter.split('echo "[heavy] syncing $project to $worker"', 1)[1].split(
            "rsync_common=", 1
        )[0]
        self.assertIn(
            'dispatch "$worker" prepare "$project" "$identity_b64"', prepare
        )
        self.assertNotIn('dispatch "$worker" prepare "$project"\n', prepare)
        prune = adapter.split('if [[ "${1:-}" == prune ]]', 1)[1].split(
            "print_worker_header()", 1
        )[0]
        if nodes := os.environ.get("AI_LINK_PRIVATE_WORKER_NODES"):
            self.assertIn(f"for worker in {nodes}", prune)
        self.assertIn('dispatch "$worker" prune', prune)

    def test_cancelled_waiter_leaves_queue_without_acquiring(self) -> None:
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "1"
        self.assertEqual(self.claim("occupied").returncode, 0)
        waiter = subprocess.Popen([str(self.helper), "claim", "cancelled", str(os.getpid()), "--wait", "20"],
            env=self.environment, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                status = json.loads(self.run_helper("status", "--json").stdout)
                if "cancelled" in status["waiting"]:
                    break
                time.sleep(.02)
            else:
                self.fail("waiter did not join queue")
            waiter.terminate()
            out, err = waiter.communicate(timeout=5)
            self.assertEqual(waiter.returncode, 143, err)
            self.assertEqual(out, "")
            status = json.loads(self.run_helper("status", "--json").stdout)
            self.assertEqual(status["waiting"], [])
            self.assertEqual(status["active"], 1)
        finally:
            if waiter.poll() is None:
                waiter.kill()
            waiter.communicate(timeout=5)

    def test_fifo_waiters_cannot_be_overtaken(self) -> None:
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "1"
        occupied = self.claim("occupied")
        self.assertEqual(occupied.returncode, 0, occupied.stderr)
        queue = Path(self.environment["AI_LINK_PROVIDER_CAPACITY_ROOT"]) / "queue"
        processes = []
        try:
            for owner in ("first", "second", "third"):
                proc = subprocess.Popen([str(self.helper), "claim", owner, str(os.getpid()), "--wait", "120"],
                    env=self.environment, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                processes.append((owner, proc))
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if any(path.read_text().strip() == owner for path in queue.glob("*.wait/owner")):
                        break
                    time.sleep(.02)
                else:
                    self.fail("waiter did not join the shared queue")
            status = json.loads(self.run_helper("status", "--json").stdout)
            self.assertEqual(status["waiting"], ["first", "second", "third"])
            self.run_helper("release", occupied.stdout.strip(), "occupied", str(os.getpid()))
            for index, (owner, proc) in enumerate(processes):
                out, err = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 0, err)
                self.leases.append((out.strip(), owner))
                self.assertTrue(all(later.poll() is None for _, later in processes[index + 1:]))
                self.run_helper("release", out.strip(), owner, str(os.getpid()))
        finally:
            for _, proc in processes:
                if proc.poll() is None:
                    proc.terminate()
                proc.communicate(timeout=5)

    @unittest.skipUnless(Path("/usr/bin/perl").is_file(), "requires system Perl flock")
    def test_parked_follower_keeps_pid_and_lock_until_cancel(self):
        # Instrument both exec boundaries. The real system Perl must remain
        # asleep through at least two alarm ticks without spawning any Python.
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "1"
        self.environment["PARK_TRACE"] = str(self.base / "park.trace")
        source = self.helper.read_text().replace('park=sys.platform == "darwin"', 'park=True')
        source = source.replace(
            '$SIG{ALRM}->();\nwhile (!flock',
            'open(my $log, ">>", $ENV{PARK_TRACE}) or die; print $log "park $$\\n"; '
            'close($log); $SIG{ALRM}->();\nwhile (!flock')
        source = source.replace('    main()\n', """    if sys.argv[2] == "follower":
            with open(os.environ["PARK_TRACE"], "a") as trace:
                print("python", os.getpid(), file=trace)
        main()
""")
        self.helper.write_text(source)
        self.assertEqual(self.claim("occupied").returncode, 0)
        queue = Path(self.environment["AI_LINK_PROVIDER_CAPACITY_ROOT"]) / "queue"
        processes = []
        try:
            for owner in ("first", "follower"):
                process = subprocess.Popen(
                    [str(self.helper), "claim", owner, str(os.getpid()), "--wait", "120"],
                    env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                processes.append(process)
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    waiting = [path.read_text().strip() for path in queue.glob("*.wait/owner")]
                    trace = self.base / "park.trace"
                    if owner in waiting and (owner == "first" or
                            (trace.exists() and f"park {process.pid}" in trace.read_text())):
                        break
                    time.sleep(.03)
                else:
                    self.fail(f"{owner} did not reach its expected wait")
            time.sleep(2.2)
            expected = [f"python {process.pid}", f"park {process.pid}"]
            self.assertEqual(trace.read_text().splitlines(), expected)
            process.terminate()
            out, err = process.communicate(timeout=6)
            self.assertEqual(process.returncode, 143, err)
            self.assertEqual(out, "")
            self.assertEqual(trace.read_text().splitlines(), expected + [expected[0]])
            status = json.loads(self.run_helper("status", "--json").stdout)
            self.assertEqual(status["waiting"], ["first"])
            self.assertEqual(status["active"], 1)
            # The same predecessor is still alive: a follower whose own
            # absolute deadline expires must withdraw without a release event.
            timed = self.run_helper("claim", "follower", str(os.getpid()), "--wait", "2")
            self.assertEqual(timed.returncode, 75, timed.stderr)
            self.assertEqual(json.loads(self.run_helper("status", "--json").stdout)["waiting"], ["first"])
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                process.communicate(timeout=6)

    # Parking is Darwin-only in production; these tests force it with the
    # system Perl so Linux CI covers the same wakeup path.
    def force_park(self, trace_owner: str | None = None) -> None:
        self.park_marks = self.base / "parked"
        self.park_marks.mkdir()
        self.environment["FIXTURE_PARK_MARKS"] = str(self.park_marks)
        source = self.helper.read_text().replace('park=sys.platform == "darwin"', 'park=True')
        # Observe the real Perl handoff immediately before the blocking flock.
        # A fixture marker avoids querying the host's process table.
        source = source.replace('$SIG{ALRM}->();\nwhile (!flock', '''$SIG{ALRM}->();
open(my $entered, ">", "$ENV{FIXTURE_PARK_MARKS}/$$") or die $!;
close($entered);
while (!flock''')
        if trace_owner:
            self.environment["PARK_TRACE"] = str(self.base / "park.trace")
            source = source.replace('    main()\n', f"""    if sys.argv[2] == {trace_owner!r}:
            with open(os.environ["PARK_TRACE"], "a") as trace:
                print("python", os.getpid(), file=trace)
        main()
""")
        self.helper.write_text(source)

    def start_waiter(self, owner: str, pid: int | None = None) -> subprocess.Popen:
        return subprocess.Popen(
            [str(self.helper), "claim", owner, str(pid or os.getpid()), "--wait", "120"],
            env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def wait_until(self, predicate, message: str, timeout: float = 30) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(.03)
        self.fail(message)

    def queued(self, owner: str) -> bool:
        queue = Path(self.environment["AI_LINK_PROVIDER_CAPACITY_ROOT"]) / "queue"
        return any(path.read_text().strip() == owner for path in queue.glob("*.wait/owner"))

    def parked(self, process: subprocess.Popen) -> bool:
        return (self.park_marks / str(process.pid)).is_file() and process.poll() is None

    @staticmethod
    def stop(processes) -> None:
        for process in processes:
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()

    @unittest.skipUnless(Path("/usr/bin/perl").is_file(), "requires system Perl flock")
    def test_resumed_follower_keeps_waiting_while_claim_lock_is_busy(self):
        # Attack c1: the resume check ran before the guarded loop, so a busy
        # claim.lock at wakeup ended the claim with 70 and orphaned its ticket.
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "1"
        self.force_park()
        self.assertEqual(self.claim("occupied").returncode, 0)
        processes = []
        try:
            first = self.start_waiter("first")
            processes.append(first)
            self.wait_until(lambda: self.queued("first"), "first did not queue")
            follower = self.start_waiter("follower")
            processes.append(follower)
            self.wait_until(lambda: self.queued("follower") and self.parked(follower),
                            "follower did not park on its predecessor")
            descriptor = os.open(Path(self.environment["AI_LINK_PROVIDER_CAPACITY_ROOT"]) / "claim.lock", os.O_RDWR)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)  # a slow census holder
                first.kill()
                first.wait()
                time.sleep(7.5)  # longer than one guarded pass (6 s)
                self.assertIsNone(follower.poll(), "follower gave up while the lock was busy")
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)
            self.wait_until(lambda: json.loads(self.run_helper("status", "--json").stdout)["waiting"]
                            == ["follower"], "follower left the queue after the lock was freed", 15)
            self.assertIsNone(follower.poll())
            follower.terminate()
            _out, err = follower.communicate(timeout=10)
            self.assertEqual(follower.returncode, 143, err)
            self.assertEqual(json.loads(self.run_helper("status", "--json").stdout)["waiting"], [])
        finally:
            self.stop(processes)

    @unittest.skipUnless(Path("/usr/bin/perl").is_file(), "requires system Perl flock")
    def test_parked_follower_exits_once_when_its_owner_dies(self):
        # Attack c1: with a dead owner and a live parent the follower woke,
        # re-parked and woke again, several Python starts a second.
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "1"
        self.force_park(trace_owner="follower")
        trace = self.base / "park.trace"
        self.assertEqual(self.claim("occupied").returncode, 0)
        owner = subprocess.Popen(["sleep", "300"])
        processes = [owner]
        try:
            first = self.start_waiter("first")
            processes.append(first)
            self.wait_until(lambda: self.queued("first"), "first did not queue")
            follower = self.start_waiter("follower", owner.pid)
            processes.append(follower)
            self.wait_until(lambda: self.queued("follower") and self.parked(follower),
                            "follower did not park on its predecessor")
            owner.kill()
            owner.wait()
            _out, err = follower.communicate(timeout=20)
            self.assertEqual(follower.returncode, 70, err)
            # The original start plus a single resume after the owner died.
            self.assertLessEqual(trace.read_text().count("python"), 2, trace.read_text())
            # The follower notices first, or the head reclaims the dead owner's
            # ticket first; either way the claim ends without re-parking.
            self.assertRegex(err, "claiming process exited|claim waiter removed")
            self.assertEqual(json.loads(self.run_helper("status", "--json").stdout)["waiting"], ["first"])
        finally:
            self.stop(processes)

    @unittest.skipUnless(Path("/usr/bin/perl").is_file(), "requires system Perl flock")
    def test_parked_followers_wake_in_fifo_order_as_predecessors_advance(self):
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "1"
        self.force_park()
        occupied = self.run_helper("claim", "occupied", str(os.getpid()))
        self.assertEqual(occupied.returncode, 0, occupied.stderr)
        owners = ("a", "b", "c", "partner:d", "e")
        processes = []
        try:
            for owner in owners:
                processes.append(self.start_waiter(owner))
                self.wait_until(lambda owner=owner: self.queued(owner), f"{owner} did not queue")
            # Same-class followers park on their predecessor; the head and the
            # partner (another class) keep the bounded poll.
            for index in (1, 2, 4):
                self.wait_until(lambda index=index: self.parked(processes[index]),
                                f"{owners[index]} did not park")
            lease, holder = occupied.stdout.strip(), "occupied"
            for owner, process in zip(owners, processes):
                released = self.run_helper("release", lease, holder, str(os.getpid()))
                self.assertEqual(released.returncode, 0, released.stderr)
                out, err = process.communicate(timeout=20)
                self.assertEqual(process.returncode, 0, (owner, err))
                lease, holder = out.strip(), owner
            self.run_helper("release", lease, holder, str(os.getpid()))
        finally:
            self.stop(processes)

    def test_real_runner_cancelled_in_admission_does_not_leave_live_queue(self):
        self.environment["AI_LINK_PROVIDER_CAPACITY_LIMIT"] = "1"
        occupied = self.claim("occupied")
        self.assertEqual(occupied.returncode, 0, occupied.stderr)
        runner = subprocess.Popen([sys.executable, str(ROOT / "worker-runner.py"),
                                   "--capacity-helper", str(self.helper), "--capacity-owner", "cancelled-runner",
                                   "--", "/bin/true"], env=self.environment, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                status = json.loads(self.run_helper("status", "--json").stdout)
                if "cancelled-runner" in status["waiting"]:
                    break
                time.sleep(.05)
            else:
                self.fail("runner did not enter admission queue")
            runner.terminate()
            out, err = runner.communicate(timeout=10)
            self.assertEqual(runner.returncode, 143, err)
            status = json.loads(self.run_helper("status", "--json").stdout)
            self.assertEqual(status["waiting"], [])
            self.run_helper("release", occupied.stdout.strip(), "occupied", str(os.getpid()))
            self.assertEqual(self.claim("replacement").returncode, 0)
            self.assertEqual(list((Path(self.environment["AI_LINK_PROVIDER_CAPACITY_ROOT"]) / "queue").glob("*.wait")), [])
        finally:
            if runner.poll() is None:
                runner.kill()
                runner.communicate(timeout=5)


    def test_corrupt_sequence_recovers_without_wedging_admission(self):
        self.assertEqual(self.claim("before").returncode, 0)
        (Path(self.environment["AI_LINK_PROVIDER_CAPACITY_ROOT"]) / "sequence").write_text("")
        self.assertEqual(self.claim("after").returncode, 0)



class PressureAdmissionTests(unittest.TestCase):
    def setUp(self):
        loader = importlib.machinery.SourceFileLoader("capacity_under_test", str(HELPER))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.module = importlib.util.module_from_spec(spec)
        loader.exec_module(self.module)
        self.birth = "a" * 64
        if not getattr(getattr(self, self._testMethodName), 'requires_system_processes', False):
            # Synthetic censuses need a live non-init parent even when the
            # test runner itself has been reparented to PID 1.
            parent = patch.object(self.module.os, 'getppid', return_value=10000001)
            parent.start()
            self.addCleanup(parent.stop)

    def row(self, pid, birth=None, born="Thu Oct 22 12:00:00 2026", alive=True):
        return (pid, birth or self.birth, born, alive)

    def record(self, root, *, owner="owner", pid=100, members=None):
        (root / "slots").mkdir(exist_ok=True)
        slot = root / "slots/slot-1.lease"
        self.module.write_lease(slot, owner, pid, "boot", self.birth)
        if members is not None:
            (slot / "members").write_text(json.dumps({"version": 1, "members": members}))
        return slot

    def test_pressure_state_written_by_another_process_admits_after_recovery(self):
        # A different process must be able to age a persisted pressure sample
        # even when its monotonic clock has a different origin.
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pressure.json").write_text(json.dumps(dict(
                boot="boot", sampled_at=time.time() - 60, level=1,
                last_non_normal=time.time() - 60, admitted=True)))
            table = {pid: self.row(pid) for pid in (os.getpid(), os.getppid(), 300)}
            # One active slot: an empty pool is admitted regardless of the clock.
            self.record(root, pid=300, members=[dict(pid=300, start=self.birth)])
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "configured_limit", return_value=8),
                  patch.object(m, "process_table", return_value=table),
                  patch.object(m, "pressure_level", return_value=1),
                  patch.object(m.time, "monotonic", return_value=0.01),
                  contextlib.redirect_stdout(io.StringIO()) as output):
                m.status(True)
            self.assertTrue(json.loads(output.getvalue())["admitted"])

    def test_pressure_stamp_from_the_future_is_sampled_again(self):
        # After the clock is set back, a future sampled_at must not
        # keep reusing an old "admitted" while the kernel reports pressure.
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pressure.json").write_text(json.dumps(dict(
                boot="boot", sampled_at=time.time() + 3600, level=1,
                last_non_normal=None, admitted=True)))
            with patch.object(m, "pressure_level", return_value=4):
                self.assertFalse(m.pressure_admits(root, "boot", time.time(), 1))

    def test_waiting_starts_are_spaced(self):
        # Concurrent provider startups can overload the host.
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertTrue(m.start_spaced(root, time.time()))
            (root / "last-start").touch()
            now = (root / "last-start").stat().st_mtime
            self.assertFalse(m.start_spaced(root, now + 1))
            self.assertTrue(m.start_spaced(root, now + m.START_SPACING_SECONDS))

    def test_partner_jobs_leave_the_owner_one_slot_at_any_limit(self):
        # Scale the partner limit with capacity and reserve an owner slot
        # whenever there is more than one slot.
        m = self.module
        self.assertEqual([m.partner_limit(n) for n in (1, 8, 9, 16)], [1, 7, 8, 15])
        self.assertTrue(m.eligible_owner("partner:x", 14, 16))
        self.assertFalse(m.eligible_owner("partner:x", 15, 16))
        self.assertTrue(m.eligible_owner("ai-link:owner", 15, 16))

    def test_eighth_partner_runs_ninth_waits_and_owner_bypasses_blocked_queue(self):
        m, clock = self.module, [0.0]
        table = {pid: self.row(pid) for pid in (os.getpid(), os.getppid())}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "configured_limit", return_value=9),
                  patch.object(m, "process_table", return_value=table),
                  patch.object(m, "pressure_level", return_value=1),
                  patch.object(m.time, "monotonic", side_effect=lambda: clock[0]),
                  patch.object(m.time, "sleep", side_effect=lambda n: clock.__setitem__(0, clock[0]+n)),
                  contextlib.redirect_stdout(io.StringIO()) as output,
                  contextlib.redirect_stderr(io.StringIO())):
                def status():
                    output.seek(0)
                    output.truncate()
                    m.status(True)
                    return json.loads(output.getvalue())

                for index in range(7):
                    m.claim(f"partner:job-{index}", os.getpid(), 0)
                with patch.dict(m.os.environ, {"AI_LINK_WORKER_PARTNER": "1"}):
                    self.assertTrue(status()["admitted"])
                m.claim("partner:eighth", os.getpid(), 0)
                self.assertEqual(status()["active"], 8)
                with patch.dict(m.os.environ, {"AI_LINK_WORKER_PARTNER": "1"}):
                    self.assertFalse(status()["admitted"])
                with self.assertRaises(SystemExit) as refused:
                    m.claim("partner:ninth", os.getpid(), 1)
                self.assertEqual(refused.exception.code, 75)
                self.assertGreater(clock[0], 0)
                self.assertEqual(status()["active"], 8)

                waiter = m.enqueue(root, "partner:ninth", os.getpid(), "boot", self.birth,
                    dict(waiter=str(os.getpid()), waiter_start=self.birth,
                         parent=str(os.getppid()), parent_start=self.birth))
                self.assertEqual(status()["waiting"], ["partner:ninth"])
                self.assertEqual(status()["queued"], 0)
                with patch.object(m, "targeted_start", return_value=self.birth):
                    m.claim("ai-link:owner", os.getpid(), 1)
                self.assertEqual(status()["active"], 9)
                self.assertTrue(waiter.exists())

    def test_process_table_matches_shell_identity_of_padded_lstart(self):
        # macOS ps pads lstart; the endpoint and supervisor hash the trimmed
        # text; a padded hash would make a task wait behind its own lease.
        m = self.module
        padded = "  4242     1 Ss   Fri Oct 23 01:05:58 2026    \n"
        result = subprocess.CompletedProcess([], 0, stdout=padded, stderr="")
        with patch.object(m.subprocess, "run", return_value=result):
            table = m.process_table()
        bare = "Fri Oct 23 01:05:58 2026"
        self.assertEqual(table[4242][1], hashlib.sha256(bare.encode()).hexdigest())
        self.assertEqual(table[4242][2], bare)
        time.strptime(table[4242][2])  # group birth fencing parses it
        with (patch.object(m.os, "kill") as kill,
              patch.object(m.subprocess, "run", return_value=subprocess.CompletedProcess(
                  [], 0, stdout=f"Ss   {bare}    \n")) as ps):
            self.assertEqual(m.targeted_start(4242, time.monotonic() + 5), table[4242][1])
            kill.assert_called_once_with(4242, 0)
            self.assertEqual(ps.call_args.args[0], ["/bin/ps", "-p", "4242", "-o", "stat=,lstart="])

    def test_pressure_hysteresis_and_idle_warn_progress(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(m, "pressure_level", return_value=2):
                self.assertFalse(m.pressure_admits(root, "boot", 0, 1))
                self.assertTrue(m.pressure_admits(root, "boot", 1, 0))
            for level in (4, None):
                with patch.object(m, "pressure_level", return_value=level):
                    self.assertFalse(m.pressure_admits(root, "boot", 10, 0, readonly=True))
            with patch.object(m, "pressure_level", return_value=1):
                self.assertFalse(m.pressure_admits(root, "boot", 2, 1))
                self.assertTrue(m.pressure_admits(root, "boot", 11, 1))

    def test_pressure_read_only_does_not_create_or_rewrite_state(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(m, "pressure_level", return_value=2):
                self.assertTrue(m.pressure_admits(root, "boot", 1, 0, readonly=True))
                self.assertEqual(list(root.iterdir()), [])
                m.pressure_admits(root, "boot", 2, 1)
                before = (root / "pressure.json").read_bytes()
                m.pressure_admits(root, "boot", 100, 0, readonly=True)
                self.assertEqual((root / "pressure.json").read_bytes(), before)

    def test_non_head_uses_only_targeted_parent_probe_on_repeat(self):
        m, clock = self.module, [0.]
        table = {pid: self.row(pid) for pid in (os.getppid(), os.getpid())}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with m.Guard(root):
                head = m.enqueue(root, "first", os.getpid(), "boot", self.birth, dict(
                    waiter=str(os.getpid()), waiter_start=self.birth,
                    parent=str(os.getppid()), parent_start=self.birth))
            with ((head / "poller").open("xb") as poller,
                  patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "configured_limit", return_value=8),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "targeted_start", return_value=self.birth) as targeted,
                  patch.object(m.time, "monotonic", side_effect=lambda: clock[0]),
                  patch.object(m, "pressure_level", return_value=1),
                  patch.object(m, "process_table", return_value=table) as census):
                m.fcntl.flock(poller, m.fcntl.LOCK_EX)
                def sleep(delay):
                    self.assertEqual(delay, 5)
                    census.assert_not_called()
                    if clock[0] == 0:
                        self.assertEqual([call.args[0] for call in targeted.call_args_list],
                                         [os.getppid(), os.getpid()])
                    else:
                        targeted.assert_called_once_with(os.getppid(), 11.)
                        # Simulate sudden death: the kernel drops the poller's
                        # lock; the next waiter may now run a fenced census.
                        poller.close()
                        (head / "waiter_start").write_text("")
                    targeted.reset_mock()
                    clock[0] += delay
                with patch.object(m.time, "sleep", side_effect=sleep), contextlib.redirect_stdout(io.StringIO()):
                    m.claim("second", os.getppid(), 20)
                census.assert_called_once()
                self.assertFalse(head.exists())

    def test_one_snapshot_is_taken_under_lock_per_claim_pass(self):
        m, clock, guarded, sleeps = self.module, [0.0], [False], []
        original_guard = m.Guard
        class CheckedGuard(original_guard):
            def __enter__(self):
                result = super().__enter__()
                guarded[0] = True
                return result
            def __exit__(self, *args):
                guarded[0] = False
                return super().__exit__(*args)
        def table(deadline=None):
            self.assertTrue(guarded[0])
            return {pid: self.row(pid) for pid in (100, os.getpid(), os.getppid())}
        def sleep(delay):
            sleeps.append(delay)
            clock[0] += delay
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.record(root)
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "configured_limit", return_value=1),
                  patch.object(m, "Guard", CheckedGuard),
                  patch.object(m, "process_table", side_effect=table) as census,
                  patch.object(m, "pressure_level", return_value=1),
                  patch.object(m.time, "monotonic", side_effect=lambda: clock[0]),
                  patch.object(m.time, "sleep", side_effect=sleep)):
                with self.assertRaises(SystemExit) as error:
                    m.claim("waiting", os.getpid(), 3)
            self.assertEqual(error.exception.code, 75)
            self.assertEqual(sleeps, [.5, 1, 1.5])
            # Three claim passes; withdrawing an empty ticket needs no census.
            self.assertEqual(census.call_count, 3)
            self.assertEqual(list((root / "queue").glob("*.wait")), [])

    def test_transient_census_failure_does_not_cancel_waiting_claim(self):
        m, clock = self.module, [0.0]
        table = {pid: self.row(pid) for pid in (os.getpid(), os.getppid())}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = [0]
            def census(deadline=None):
                calls[0] += 1
                if calls[0] == 2:
                    self.assertEqual(len(list((root / "queue").glob("*.wait"))), 1)
                    raise m.CensusUnavailable("transient")
                return table
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "process_table", side_effect=census),
                  patch.object(m, "pressure_admits", side_effect=[False, True]),
                  patch.object(m.time, "monotonic", side_effect=lambda: clock[0]),
                  patch.object(m.time, "sleep", side_effect=lambda n: clock.__setitem__(0, clock[0]+n)),
                  contextlib.redirect_stdout(io.StringIO()) as output):
                m.claim("waiting", os.getpid(), 5)
            self.assertEqual(calls[0], 3)
            self.assertTrue(Path(output.getvalue().strip()).exists())

    def test_missing_anchor_expands_group_and_reused_anchor_does_not(self):
        m = self.module
        born = "Thu Oct 22 12:00:00 2026"
        with tempfile.TemporaryDirectory() as directory:
            slot = self.record(Path(directory), members=[dict(pid=200, start=self.birth, group=True, born=born)])
            table = {201: self.row(200, "b"*64, "Thu Oct 22 12:00:01 2026"),
                     202: self.row(200, "c"*64, "Thu Oct 22 11:59:59 2026"),
                     300: self.row(300)}
            self.assertEqual(m.recorded_targets(slot, table), [(200, self.birth), (201, "b"*64)])
            table[200] = self.row(200, "d"*64)
            self.assertEqual(m.recorded_targets(slot, table), [(200, self.birth)])
            del table[200]
            # Missing legacy birth bounds quarantine the group without guessed signals.
            (slot / "members").write_text(json.dumps({"version": 1, "members": [dict(pid=200, start=self.birth, group=True)]}))
            self.assertEqual(m.recorded_targets(slot, table), [(200, self.birth)])
            with patch.object(m.os,"kill") as kill:
                self.assertFalse(m.cleanup_pass(slot, table, 0))
                kill.assert_not_called()
            table[200] = self.row(200, self.birth, born)
            self.assertEqual(m.recorded_targets(slot, table), [(200,self.birth),(201,"b"*64)])
            self.assertEqual(m.member_document(slot)["members"][0]["born"],born)

    def test_missing_leader_cleanup_signals_background_group_member(self):
        m = self.module
        born = "Thu Oct 22 12:00:00 2026"
        with tempfile.TemporaryDirectory() as directory:
            slot = self.record(Path(directory), members=[dict(pid=200, start=self.birth, group=True, born=born)])
            table = {201: self.row(200, "b" * 64, "Thu Oct 22 12:00:01 2026")}
            with patch.object(m.os, "kill") as kill, patch.object(m.time, "monotonic", return_value=0), \
                    patch.object(m.time, "time", return_value=0):
                self.assertFalse(m.cleanup_pass(slot, table, 0))
                kill.assert_called_once_with(201, signal.SIGTERM)
                # The common helper leaves reaping to the runner and init.
                table[201] = (*table[201][:3], False)
                self.assertTrue(m.cleanup_pass(slot, table, 0))
                kill.assert_called_once_with(201, signal.SIGTERM)

    def test_quarantine_counts_as_occupied_but_other_slots_progress(self):
        m = self.module
        table = {200: self.row(200), os.getpid(): self.row(os.getpid()), os.getppid(): self.row(os.getppid())}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = self.record(root, members=[dict(pid=200, start=self.birth)])
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "configured_limit", return_value=2),
                  patch.object(m, "process_table", return_value=table),
                  patch.object(m, "pressure_level", return_value=1),
                  patch.object(m.os, "kill") as kill,
                  contextlib.redirect_stdout(io.StringIO()) as out):
                m.claim("other", os.getpid(), 0)
                self.assertTrue(slot.exists())
                out.truncate(0); out.seek(0)
                m.status(True)
                status = json.loads(out.getvalue())
            self.assertEqual((status["active"], status["available"], status["stale"]), (2, 0, 1))
            self.assertIn(unittest.mock.call(200, signal.SIGTERM), kill.call_args_list)

    def test_shared_cleanup_has_one_deadline_for_many_unkillable_records(self):
        m, clock = self.module, [0.0]
        table = {pid: self.row(pid) for pid in range(200, 210)}
        with tempfile.TemporaryDirectory() as directory:
            root, records = Path(directory), []
            for pid in table:
                record = root / f"{pid}.json"
                record.write_text(json.dumps({"version": 1, "members": [dict(pid=pid, start=self.birth)]}))
                records.append(record)
            with (patch.object(m, "process_table", return_value=table),
                  patch.object(m.os, "kill"),
                  patch.object(m.time, "monotonic", side_effect=lambda: clock[0]),
                  patch.object(m.time, "sleep", side_effect=lambda n: clock.__setitem__(0, clock[0]+n))):
                with self.assertRaises(SystemExit) as error:
                    m.cleanup_records(root, records, "boot")
            self.assertEqual(error.exception.code, 70)
            self.assertAlmostEqual(clock[0], m.CLEANUP_SECONDS)
            self.assertTrue(all(m.member_identities(record) for record in records))

    def test_cleanup_escalates_and_waits_for_next_census_before_freeing(self):
        m, clock, signals = self.module, [0.0], []
        table = {200: self.row(200)}
        def kill(pid, sig):
            signals.append(sig)
            if sig == signal.SIGKILL:
                table.clear()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = self.record(root, members=[dict(pid=200, start=self.birth)])
            with (patch.object(m, "process_table", side_effect=lambda deadline: dict(table)),
                  patch.object(m.os, "kill", side_effect=kill),
                  patch.object(m.time, "monotonic", side_effect=lambda: clock[0]),
                  patch.object(m.time, "time", side_effect=lambda: clock[0]),
                  patch.object(m.time, "sleep", side_effect=lambda n: clock.__setitem__(0, clock[0]+n))):
                m.cleanup_records(root, [slot], "boot")
            self.assertFalse(slot.exists())
            self.assertEqual(signals[0], signal.SIGTERM)
            self.assertEqual(signals[-1], signal.SIGKILL)
            self.assertLess(clock[0], m.CLEANUP_SECONDS)

    def test_replaced_lease_is_not_cleaned_by_previous_release(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = self.record(root)
            expected = {slot: m.record_identity(slot)}
            old = slot.with_name("old.lease")
            slot.rename(old)
            # Same owner and birth: only inode binding distinguishes this claim.
            self.record(root)
            with patch.object(m, "process_table", return_value={}), patch.object(m.os, "kill") as kill:
                m.cleanup_records(root, [slot], "boot", expected=expected)
            self.assertTrue(slot.exists())
            kill.assert_not_called()

    def test_dead_owner_stop_does_not_wait_thirty_seconds(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = self.record(root)
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "process_table", return_value={}),
                  patch.object(m.time, "sleep") as sleep):
                self.assertEqual(m.stop_owner("owner"), 0)
            self.assertFalse(slot.exists())
            sleep.assert_not_called()

    def test_atomic_members_follow_queue_into_lease(self):
        m = self.module
        table = {pid: self.row(pid) for pid in (os.getpid(), os.getppid(), 200)}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            members = root / "members.json"
            document = {"version": 1, "members": [dict(pid=200, start=self.birth, group=True)]}
            members.write_text(json.dumps(document))
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "process_table", return_value=table),
                  patch.object(m, "pressure_level", return_value=1),
                  contextlib.redirect_stdout(io.StringIO()) as out):
                m.claim("atomic", os.getpid(), 0, str(members))
            slot = Path(out.getvalue().strip())
            self.assertEqual(json.loads((slot / "members").read_text()), document)
            self.assertEqual(list((root / "queue").glob("*.wait")), [])

    def test_unclean_release_preserves_survivors_plain_release_does_not_signal(self):
        m, clock = self.module, [0.0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = self.record(root, members=[dict(pid=200, start=self.birth)])
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "process_table", return_value={100:self.row(100), 200:self.row(200)}),
                  patch.object(m.os, "kill") as kill,
                  patch.object(m.time, "monotonic", side_effect=lambda: clock[0]),
                  patch.object(m.time, "sleep", side_effect=lambda n: clock.__setitem__(0, clock[0]+n))):
                with self.assertRaises(SystemExit):
                    m.release(str(slot), "owner", 100, unclean=True)
                self.assertTrue(slot.exists())
                kill.reset_mock()
                m.release(str(slot), "owner", 100)
                kill.assert_not_called()
            self.assertFalse(slot.exists())

    def test_status_is_read_only_and_empty_stale_slot_is_reclaimable(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.record(root)
            before = {str(p):p.read_bytes() for p in root.rglob("*") if p.is_file()}
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "configured_limit", return_value=1),
                  patch.object(m, "process_table", return_value={}),
                  patch.object(m, "pressure_level", return_value=1),
                  patch.object(m.os, "kill") as kill,
                  contextlib.redirect_stdout(io.StringIO()) as out):
                m.status(True)
            status = json.loads(out.getvalue())
            # Nothing recorded is alive: the next claim reclaims it, so health
            # must let heavy reach that claim (no wedge after a reboot).
            self.assertEqual((status["active"], status["available"], status["stale"]), (0,1,1))
            self.assertEqual(before, {str(p):p.read_bytes() for p in root.rglob("*") if p.is_file()})
            kill.assert_not_called()

    def test_single_census_parses_births_and_excludes_zombies(self):
        m = self.module
        result = subprocess.CompletedProcess([], 0, "100 100 Z Thu Oct 22 12:00:00 2026\n200 200 S Thu Oct 22 12:00:01 2026\n")
        with patch.object(m.subprocess, "run", return_value=result) as run:
            table = m.process_table()
        self.assertFalse(m.identity_live(100, table[100][1], table))
        self.assertTrue(m.identity_live(200, table[200][1], table))
        self.assertEqual(run.call_count, 1)

    def test_birth_and_ancestry_share_one_ps_snapshot(self):
        m = self.module
        birth = "Thu Oct 22 12:00:00 2026"
        snapshot = f"300 200 100 S {birth}\n200 100 100 S {birth}\n100 200 100 Z {birth}\n"
        parents = {}
        with patch.object(m.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, snapshot)) as run:
            table = m.process_table(parents=parents)
        self.assertEqual(m.ancestors(300, parents), {300, 200, 100})
        self.assertTrue(m.identity_live(200, hashlib.sha256(birth.encode()).hexdigest(), table))
        self.assertFalse(m.identity_live(100, table[100][1], table))
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0], ["/bin/ps", "-axo", "pid=,ppid=,pgid=,stat=,lstart="])

    def test_census_timeout_is_retryable(self):
        m = self.module
        with patch.object(m.subprocess, "run", side_effect=subprocess.TimeoutExpired("ps", 5)):
            with self.assertRaises(m.CensusUnavailable):
                m.process_table()

    def test_cleanup_diagnostics_use_one_bounded_file(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = self.record(root)
            with patch.object(m, "MAX_CLEANUP_EVENTS", 3):
                for n in range(10):
                    m.record_cleanup(root, slot, str(n))
            self.assertEqual(len((root / "cleanup.log").read_text().splitlines()), 3)
            self.assertFalse((root / "cleanup-events").exists())

    def test_cancel_after_atomic_promotion_cleans_lease_not_missing_queue_path(self):
        m = self.module
        table = {pid: self.row(pid) for pid in (os.getpid(), os.getppid())}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            replace = m.os.rename
            def interrupted(source, target):
                replace(source, target)
                if str(source).endswith(".wait"):
                    raise SystemExit(143)
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "process_table", return_value=table),
                  patch.object(m, "pressure_level", return_value=1),
                  patch.object(m.os, "rename", side_effect=interrupted)):
                with self.assertRaises(SystemExit) as error:
                    m.claim("cancelled", os.getpid(), 0)
            self.assertEqual(error.exception.code, 143)
            self.assertEqual(list((root / "slots").glob("*.lease")), [])
            self.assertEqual(list((root / "queue").glob("*.wait")), [])

    def test_expired_wait_cannot_admit_even_if_probe_returns_free_capacity(self):
        m, clock = self.module, [0.0]
        table = {pid: self.row(pid) for pid in (os.getpid(), os.getppid())}
        def pressure(*args, **kwargs):
            clock[0] = 2
            return True
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "process_table", return_value=table),
                  patch.object(m, "pressure_admits", side_effect=pressure),
                  patch.object(m.time, "monotonic", side_effect=lambda: clock[0])):
                with self.assertRaises(SystemExit) as error:
                    m.claim("late", os.getpid(), 1)
            self.assertEqual(error.exception.code, 75)
            self.assertEqual(list((root / "slots").glob("*.lease")), [])

    def test_dead_queued_survivors_quarantine_one_slot_without_holding_fifo(self):
        m = self.module
        table = {pid: self.row(pid) for pid in (os.getpid(), os.getppid(), 200)}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "queue").mkdir()
            waiting = root / "queue/00000000000000000001.wait"
            m.write_lease(waiting, "dead", 100, "boot", self.birth,
                          {"members": json.dumps({"version":1,"members":[dict(pid=200,start=self.birth)]})})
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "configured_limit", return_value=2),
                  patch.object(m, "process_table", return_value=table),
                  patch.object(m, "pressure_level", return_value=1),
                  patch.object(m.os, "kill"),
                  contextlib.redirect_stdout(io.StringIO()) as out):
                m.claim("next", os.getpid(), 0)
                out.seek(0);out.truncate(0)
                m.status(True)
            status = json.loads(out.getvalue())
            self.assertEqual((status["active"],status["available"],status["queued"]), (2,0,0))
            self.assertTrue(waiting.exists())

    def test_inheritance_requires_exact_live_ancestor_birth(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = self.record(root, members=[dict(pid=300, start="c"*64)])
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "ancestors", return_value={100,200}),
                  patch.object(m, "process_table", return_value={100:self.row(100,"b"*64),300:self.row(300,"c"*64)})):
                self.assertIsNone(m.inherited(200))
                self.assertEqual(m.lookup("other", "owner"), 300)
                with patch.object(m, "process_table") as census, patch.object(m, "boot_identity") as boot:
                    self.assertIsNone(m.lookup("missing", "also-missing"))
                    census.assert_not_called()
                    boot.assert_not_called()
                with patch.object(m,"process_table",return_value={100:self.row(100)}):
                    self.assertEqual(m.inherited(200),slot)

    def test_empty_pool_inheritance_needs_no_host_probe(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(m, "pool_root", return_value=Path(directory)), \
             patch.object(m, "process_table") as census, patch.object(m, "boot_identity") as boot:
            self.assertIsNone(m.inherited(os.getpid()))
        census.assert_not_called()
        boot.assert_not_called()

    def test_clean_release_checks_owner_and_members_in_one_locked_pass(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slot = self.record(root, members=[dict(pid=200, start=self.birth)])
            with (patch.object(m, "pool_root", return_value=root),
                  patch.object(m, "boot_identity", return_value="boot"),
                  patch.object(m, "process_table", return_value={100: self.row(100)}) as census,
                  patch.object(m.os, "kill") as kill):
                m.release(str(slot), "owner", 100, cleanup=True)
            self.assertFalse(slot.exists())
            census.assert_called_once()
            kill.assert_not_called()

    def test_atomic_state_interruption_preserves_previous_value(self):
        m = self.module
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sequence"
            m.atomic_write(target,"41")
            with patch.object(m.os,"replace",side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    m.atomic_write(target,"42")
            self.assertEqual(target.read_text(),"41")
            self.assertEqual(list(target.parent.iterdir()),[target])

    def test_owner_dead_before_first_queue_cleans_supplied_members(self):
        m = self.module
        table = {os.getpid():self.row(os.getpid()), os.getppid():self.row(os.getppid()),200:self.row(200)}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            members = root / "members.json"
            members.write_text(json.dumps({"version":1,"members":[dict(pid=200,start=self.birth)]}))
            def kill(pid,sig):
                table.pop(pid,None)
            with (patch.object(m,"pool_root",return_value=root),
                  patch.object(m,"boot_identity",return_value="boot"),
                  patch.object(m,"process_table",side_effect=lambda deadline:dict(table)),
                  patch.object(m.os,"kill",side_effect=kill) as signaler):
                with self.assertRaises(SystemExit) as error:
                    m.claim("dead-before-queue",100,5,str(members))
            self.assertEqual(error.exception.code,70)
            signaler.assert_called_once_with(200,signal.SIGTERM)
            self.assertEqual(list((root/"queue").glob("*.wait")),[])

    def test_cleanup_deadline_checked_between_slow_records(self):
        m, clock = self.module,[0.0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records=[]
            for pid in range(200,210):
                path=root/f"{pid}.json"
                path.write_text('{"version":1,"members":[]}')
                records.append(path)
            def slow_cleanup(*args,**kwargs):
                clock[0]+=3
                return False
            with (patch.object(m,"process_table",return_value={}),
                  patch.object(m,"cleanup_pass",side_effect=slow_cleanup) as cleanup,
                  patch.object(m.time,"monotonic",side_effect=lambda:clock[0]),
                  patch.object(m.time,"sleep",side_effect=lambda n:clock.__setitem__(0,clock[0]+n))):
                with self.assertRaises(SystemExit):
                    m.cleanup_records(root,records,"boot")
            self.assertEqual(cleanup.call_count,2)
            self.assertEqual(clock[0],m.CLEANUP_SECONDS)

    def test_boot_probe_timeout_fails_closed(self):
        m = self.module
        with (patch.object(m.Path,"is_file",return_value=False),
              patch.object(m.subprocess,"run",side_effect=subprocess.TimeoutExpired("sysctl",5))):
            with self.assertRaises(SystemExit) as error:
                m.boot_identity()
        self.assertEqual(error.exception.code,70)

    @host_process_test
    def test_real_host_process_identity_and_ancestors(self):
        m = self.module
        table = m.process_table()
        self.assertEqual(len(m.process_start(os.getpid(), table)), 64)
        parents = {}
        m.process_table(parents=parents)
        self.assertIn(os.getppid(), m.ancestors(os.getpid(), parents))


if __name__ == "__main__":
    unittest.main()
