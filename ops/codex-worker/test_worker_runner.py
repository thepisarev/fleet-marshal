from __future__ import annotations

import importlib.machinery
import importlib.util
import base64
import hashlib
import json
import os
import shutil
import signal
import argparse
import contextlib
import io
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock


RUNNER_PATH = Path(__file__).with_name("worker-runner.py")


def load_runner():
    loader = importlib.machinery.SourceFileLoader("pro_worker_runner", str(RUNNER_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def host_process_test(test):
    test.requires_system_processes = True
    return unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
        "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox")(test)


class ProWorkerRunnerTests(unittest.TestCase):
    def require_process_census(self, runner) -> None:
        if runner.process_table() is None:
            self.fail("HOST_PROCESS enabled but host denies ps census")

    def cleanup_detached_fixture(self, pidfile: Path) -> None:
        if not pidfile.exists():
            return
        pid = int(pidfile.read_text())
        # The unique fixture path is carried in argv so a reused PID cannot
        # turn test-failure cleanup into a signal to an unrelated process.
        try:
            probe = subprocess.run(
                ["/bin/ps", "-p", str(pid), "-o", "command="],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, timeout=1, check=False,
            )
            if probe.returncode == 0 and str(pidfile) in probe.stdout:
                os.kill(pid, signal.SIGKILL)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def assert_group_gone(self, runner) -> None:
        assert runner.process is not None
        with self.assertRaises(ProcessLookupError):
            os.killpg(runner.process.pid, 0)

    def wait_pid_gone(self, pid: int, timeout: float = 2.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.02)
        self.fail(f"detached process {pid} survived cleanup")

    def test_runtime_census_waits_at_least_one_second_between_probes(self) -> None:
        runner = load_runner()
        clock = [0.0]
        child = mock.Mock(pid=12345)
        child.poll.return_value = None
        probes = []

        def wait(*, timeout):
            if clock[0] + timeout >= 2.5:
                return 0
            clock[0] += timeout
            raise subprocess.TimeoutExpired("worker", timeout)

        child.wait.side_effect = wait
        with (
            mock.patch.object(sys, "argv", [str(RUNNER_PATH), "/bin/true"]),
            mock.patch.object(runner.subprocess, "Popen", return_value=child),
            mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(runner, "process_table", return_value={12345: (1, 12345, "birth")}) as table,
            mock.patch.object(runner.os, "write", return_value=1),
            mock.patch.object(runner, "runtime_census", side_effect=lambda deadline: probes.append(clock[0])),
            mock.patch.object(runner, "cleanup_group", return_value=True),
            mock.patch.dict(os.environ, {"AI_LINK_WORKER_CACHE_FD": ""}),
        ):
            self.assertEqual(runner.main(), 0)
        self.assertEqual(probes, [1.0, 2.0])
        table.assert_called_once_with(pids={os.getpid(), child.pid})

    def test_darwin_runtime_checks_only_the_worker_tree_and_lease_owner(self) -> None:
        runner = load_runner()
        runner.process = mock.Mock(pid=30)
        runner.leader_identity = runner.ProcessIdentity(30, "leader")
        runner.seen_descendants.update({runner.ProcessIdentity(40, "detached"),
                                        runner.ProcessIdentity(60, "dead"),
                                        runner.ProcessIdentity(70, "old")})
        by_parent = {30: {32}, 40: {50}, 70: {71}}
        rows = (
            "30 20 30 leader\n31 1 30 group\n32 30 32 child\n40 1 40 detached\n"
            "50 40 50 grandchild\n70 1 70 reused\n71 70 71 unrelated\n"
        )

        def query(operation, pid):
            return {31} if operation == "group" else by_parent.get(pid, set())

        def kill(pid, sig):
            self.assertEqual(sig, 0)
            if pid == 60:
                raise ProcessLookupError

        with (
            mock.patch.object(runner.sys, "platform", "darwin"),
            mock.patch.object(runner, "darwin_pid_queries", return_value=("children", "group", None)),
            mock.patch.object(runner, "query_pids", side_effect=query),
            mock.patch.object(runner, "darwin_process_lineage", return_value=None) as lineage,
            mock.patch.object(runner.os, "kill", side_effect=kill),
            mock.patch.object(runner.os, "getpid", return_value=20),
            mock.patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, rows)) as run,
        ):
            runner.runtime_census(time.monotonic() + 1)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], [
            "/bin/ps", "-p", "20,30,31,32,40,50,70,71", "-o", "pid=,ppid=,pgid=,lstart=",
        ])
        self.assertEqual({identity.pid for identity in runner.seen_descendants}, {31, 32, 40, 50, 60, 70})
        self.assertEqual({call.args[0].pid for call in lineage.call_args_list}, {31, 32, 50})

    def test_failed_darwin_pid_query_is_not_an_empty_or_partial_listing(self) -> None:
        runner = load_runner()
        with self.assertRaises(OSError):
            runner.query_pids(mock.Mock(return_value=-1), 30)

    def test_darwin_lineage_requires_same_birth_in_libproc_and_ps(self) -> None:
        runner = load_runner()
        started = 1767364496

        def probe(pid, flavor, arg, info, size):
            self.assertEqual((pid, flavor, size), (30, 18, 192))
            struct.pack_into("=Q", info, 120, started)
            struct.pack_into("=QQ", info, 152, 300, 100)
            return size

        with mock.patch.object(runner, "darwin_pid_queries", return_value=(None, None, probe)):
            birth = time.asctime(time.localtime(started))
            self.assertEqual(runner.darwin_process_lineage(runner.ProcessIdentity(30, birth)), (300, 100))
            self.assertIsNone(runner.darwin_process_lineage(runner.ProcessIdentity(30, "old birth")))

    def test_ps_timeout_is_unknown_not_an_empty_tree(self) -> None:
        runner = load_runner()
        with mock.patch.object(
            runner.subprocess, "run", side_effect=subprocess.TimeoutExpired("ps", 1)
        ) as probe:
            self.assertIsNone(runner.process_table())
            self.assertEqual(runner.census_tree(), (None, False))
        self.assertTrue(all(call.kwargs["timeout"] == runner.PROBE_TIMEOUT_SECONDS
                            for call in probe.call_args_list))
        self.assertTrue(all(call.kwargs["env"]["LC_ALL"] == "C"
                            for call in probe.call_args_list))

    def test_lsof_timeout_cannot_confirm_tree_cleanup(self) -> None:
        runner = load_runner()
        with tempfile.TemporaryDirectory() as temporary:
            runner.cleanup_root = temporary
            with mock.patch.object(
                runner.subprocess, "run", side_effect=subprocess.TimeoutExpired("lsof", 1)
            ) as probe:
                self.assertFalse(runner.census_cleanup_root_processes({}))
            self.assertEqual(probe.call_args.kwargs["timeout"], runner.PROBE_TIMEOUT_SECONDS)

    def test_cleanup_root_never_targets_its_supervisor_or_ancestors(self) -> None:
        table = {10: (1, 10, "ancestor"), 20: (10, 20, "self"),
                 30: (20, 30, "leader"), 40: (1, 40, "detached"),
                 50: (1, 50, "sibling")}
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.dict(os.environ, {"AI_LINK_WORKER_CLEANUP_ROOT": temporary}):
                runner = load_runner()
            runner.process = mock.Mock(pid=30)
            listing = "".join(f"p{pid}\0\nfcwd\0n{temporary}\0\n" for pid in table if pid != 50)
            listing += f"p50\0\nfcwd\0n{temporary}-sibling\0\n"
            with (
                mock.patch.object(runner.os, "getpid", return_value=20),
                mock.patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, os.fsencode(listing))),
            ):
                self.assertTrue(runner.census_cleanup_root_processes(table))
        self.assertEqual(runner.seen_descendants, {runner.ProcessIdentity(40, "detached")})

    def test_cleanup_reuses_one_ps_snapshot_and_checks_pid_identity(self) -> None:
        runner = load_runner()
        runner.process = mock.Mock(pid=10)
        runner.seen_descendants.add(runner.ProcessIdentity(20, "old"))
        table = {20: (1, 20, "new")}
        with mock.patch.object(runner, "process_table", return_value=table) as probe:
            self.assertEqual(runner.census_tree(), (table, True))
            probe.assert_called_once()

    def test_cleanup_recovers_orphaned_children_of_the_original_leader(self) -> None:
        runner = load_runner()
        runner.process = mock.Mock(pid=30)
        runner.leader_identity = runner.ProcessIdentity(30, "leader")
        runner.observed_unique_ids.add(300)
        table = {40: (1, 40, "detached"), 41: (40, 41, "descendant"), 50: (1, 50, "unrelated")}
        lineage = {runner.ProcessIdentity(40, "detached"): (400, 300),
                   runner.ProcessIdentity(50, "unrelated"): (500, 123)}
        with (
            mock.patch.object(runner, "process_table", return_value=table),
            mock.patch.object(runner, "darwin_process_lineage", side_effect=lineage.get),
        ):
            self.assertEqual(runner.census_tree(), (table, True))
        self.assertEqual(runner.seen_descendants, {runner.ProcessIdentity(40, "detached"),
                                                   runner.ProcessIdentity(41, "descendant")})

    def test_cleanup_recovers_transitive_orphans_after_observed_intermediary_exits(self) -> None:
        runner = load_runner()
        runner.process = mock.Mock(pid=30)
        runner.leader_identity = runner.ProcessIdentity(30, "leader")
        runner.observed_unique_ids.add(300)
        intermediary = runner.ProcessIdentity(35, "intermediary")
        first_orphan = runner.ProcessIdentity(40, "first orphan")
        second_orphan = runner.ProcessIdentity(41, "second orphan")
        lineage = {intermediary: (350, 300), first_orphan: (400, 350), second_orphan: (410, 400)}
        running = {30: (20, 30, "leader"), 35: (30, 30, intermediary.started)}
        # Both detached descendants are now under launchd. The intermediary's
        # PID was reused and the terminal listing puts the newer orphan first.
        terminal = {41: (1, 41, second_orphan.started), 40: (1, 40, first_orphan.started),
                    35: (1, 35, "reused")}
        with (
            mock.patch.object(runner.sys, "platform", "darwin"),
            mock.patch.object(runner, "process_table", return_value=terminal),
            mock.patch.object(runner, "darwin_process_lineage", side_effect=lineage.get),
        ):
            runner.census_descendants(running)
            self.assertEqual(runner.observed_unique_ids, {300, 350})
            self.assertEqual(runner.census_tree(), (terminal, True))
        self.assertEqual(runner.seen_descendants, {intermediary, first_orphan, second_orphan})

    def test_census_never_adopts_descendants_of_reused_leader_pid(self):
        runner = load_runner()
        runner.process = mock.Mock(pid=30)
        runner.leader_identity = runner.ProcessIdentity(30, "old")
        runner.census_descendants({30: (1, 30, "new"), 40: (30, 30, "unrelated")})
        self.assertEqual(runner.seen_descendants, set())

    def test_lease_remembers_live_group_and_detached_process_births(self) -> None:
        runner = load_runner()
        runner.process = mock.Mock(pid=30)
        runner.leader_identity = runner.ProcessIdentity(30, "leader")
        with tempfile.TemporaryDirectory() as temporary:
            runner.owned_lease = temporary
            runner.lease_owner = "fixture"
            owner = os.getpid()
            for name, value in {"owner": "fixture", "pid": str(owner),
                                "start": hashlib.sha256(b"owner-birth").hexdigest()}.items():
                (Path(temporary) / name).write_text(value)
            runner.census_descendants({owner: (1, owner, "owner-birth"),
                                      30: (owner, 30, "leader"), 40: (1, 30, "orphan")})
            runner.census_descendants({owner: (1, owner, "owner-birth"),
                                      40: (1, 40, "orphan"), 50: (40, 50, "detached")})
            payload = json.loads((Path(temporary) / "members").read_text())
            self.assertEqual(payload, {"version": 1, "members": [
                {"pid": 30, "start": hashlib.sha256(b"leader").hexdigest(), "group": True, "born": "leader"},
                {"pid": 40, "start": hashlib.sha256(b"orphan").hexdigest()},
                {"pid": 50, "start": hashlib.sha256(b"detached").hexdigest()},
            ]})
            self.assertEqual((Path(temporary) / "members").stat().st_mode & 0o777, 0o600)
            (Path(temporary) / "owner").write_text("replacement")
            runner.seen_descendants.add(runner.ProcessIdentity(60, "new-member"))
            with self.assertRaisesRegex(OSError, "owner identity changed"):
                runner.remember_lease_members({owner: (1, owner, "owner-birth")})
            self.assertEqual(json.loads((Path(temporary) / "members").read_text()), payload)

    def test_launch_waits_for_persisted_birth_before_exec(self) -> None:
        runner = load_runner()
        runner.owned_lease = "/lease"
        child = mock.Mock(pid=30)
        events = []
        with (
            mock.patch.object(runner.subprocess, "Popen", return_value=child) as spawn,
            mock.patch.object(runner, "process_table", return_value={30: (20, 30, "birth")}),
            mock.patch.object(runner, "remember_lease_members", side_effect=lambda table: events.append("persist")),
            mock.patch.object(runner.os, "write", side_effect=lambda fd, data: events.append(data)),
        ):
            runner.launch_process(["/bin/true"])
        self.assertEqual(events, ["persist", b"1"])
        self.assertEqual(spawn.call_args.args[0][:3], ["/bin/bash", "-p", "-c"])
        self.assertTrue(spawn.call_args.kwargs["pass_fds"])

    def test_failed_birth_registration_never_releases_exec_gate(self) -> None:
        runner = load_runner()
        runner.owned_lease = "/lease"
        with (
            mock.patch.object(runner.subprocess, "Popen", return_value=mock.Mock(pid=30)),
            mock.patch.object(runner, "process_table", return_value=None),
            mock.patch.object(runner.os, "write") as permit,
        ):
            with self.assertRaisesRegex(RuntimeError, "cannot register"):
                runner.launch_process(["/bin/true"])
        permit.assert_not_called()

    def test_failed_registration_aborts_real_trampoline_without_task_work(self) -> None:
        runner = load_runner()
        runner.owned_lease = "/unopened-fixture-lease"
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "must-not-run"
            startup = Path(temporary) / "startup.sh"
            startup.write_text(': > "$TEST_STARTUP_MARKER"\n')
            command = [sys.executable, "-c", f"from pathlib import Path; Path({str(marker)!r}).touch()"]
            try:
                with (mock.patch.object(runner, "process_table", return_value=None),
                      mock.patch.dict(os.environ, {"BASH_ENV": str(startup),
                                                   "TEST_STARTUP_MARKER": str(marker)})):
                    with self.assertRaisesRegex(RuntimeError, "cannot register"):
                        runner.launch_process(command)
                self.assertIsNotNone(runner.process)
                self.assertEqual(runner.process.wait(timeout=5), 70)
                self.assertFalse(marker.exists())
            finally:
                if runner.process is not None and runner.process.poll() is None:
                    runner.process.kill()
                    runner.process.wait(timeout=5)

    @unittest.skipUnless(sys.platform == "darwin", "Pro exec uses Darwin's base64")
    def test_exec_trace_ends_before_running_task_shell(self) -> None:
        runner = load_runner()
        runner.phase_times = {}
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            libexec = home / ".local/libexec"
            libexec.mkdir(parents=True)
            runner.__file__ = str(libexec / RUNNER_PATH.name)
            worker = home / ".local/share/ai-link-worker"
            project = worker / "projects/demo"
            project.mkdir(parents=True)
            profile = home / ".local/etc/ai-link-worker/worker.sb"
            profile.parent.mkdir(parents=True)
            profile.touch()
            # The sandbox invocation itself is a host-only operation. Substitute
            # its launcher while exercising FD inheritance and the real exec.
            launch = libexec / "sandbox-for-test"
            launch.write_text('#!/bin/bash\nshift 7\nexec "$@"\n')
            launch.chmod(0o700)
            capacity = libexec / "ai-link-provider-capacity"
            capacity.write_text('#!/bin/bash\n[[ "$1" == inherited ]]\n')
            capacity.chmod(0o700)
            # The installed claude-worker-exec name reads the root-owned
            # profile; the unprofiled P6 name keeps this fixture self-contained.
            command = libexec / "ai-link-worker-exec"
            source = (RUNNER_PATH.parent / "worker-exec").read_text()
            command.write_text('#!/bin/bash\nexit 0\n')
            self.assertFalse(runner.exec_supports_trace(command))
            source = source.replace("/usr/bin/sandbox-exec", f'"{launch}"')
            source = source.replace('$(exec /bin/df -Pm "$worker_root")',
                                    '$(printf "header\\n/dev/fixture 50000 10000 40000 20%% /\\n")')
            command.write_text(source)
            command.chmod(0o700)

            def census(*, pids):
                return {pid: (os.getpid(), pid, "fixture-birth") for pid in pids}

            # The user shell observes neither the timing environment nor fd 9.
            payload = b'[[ ! ${KZC_WORKER_TIMING+x} ]] && ! { : >&9; } 2>/dev/null'
            with mock.patch.object(runner, "process_table", side_effect=census), \
                 mock.patch.dict(os.environ, {"HOME": str(home), "PRO_WORKER_CACHE_FD": "",
                                              "AI_LINK_WORKER_CACHE_FD": ""}):
                runner.launch_process([str(command), base64.b64encode(payload).decode(), str(project),
                                       str(worker / "run/demo.pid")])
                self.assertEqual(runner.process.wait(timeout=30), 0)
            runner.exec_trace.join(timeout=3)
            self.assertFalse(runner.exec_trace.is_alive())
            self.assertEqual([phase for phase in runner.phase_times if phase in runner.EXEC_PHASES],
                             list(runner.EXEC_PHASES))
            self.assertFalse((worker / "run/demo.pid").exists())

    def run_capacity_fixture(self, *, inherited=False, cleanup=(True,), popen_error=None, signal_during_cleanup=False, admission_delay=.04, expected_rc=None):
        runner = load_runner()
        runner.TIMEOUT_SECONDS = 0.1
        clock = [0.0]
        events = []
        child = mock.Mock(pid=12345)
        child.wait.return_value = 0
        polls = [None, 0]
        child.poll.side_effect = lambda: polls.pop(0) if polls else 0

        def run_helper(argv, **kwargs):
            events.append(argv[1])
            if argv[1] == "inherited":
                return subprocess.CompletedProcess(argv, 0 if inherited else 1, "/lease" if inherited else "")
            if argv[1] == "claim":
                clock[0] += admission_delay  # admission consumes the shared execution deadline
                return subprocess.CompletedProcess(argv, 0, "/lease\n")
            return subprocess.CompletedProcess(argv, 0, "")

        def spawn(*args, **kwargs):
            events.append("spawn")
            if popen_error:
                raise popen_error
            return child

        cleanup_results = iter(cleanup)
        def clean():
            events.append("cleanup")
            if signal_during_cleanup:
                runner.handle_signal(signal.SIGTERM, None)
            return next(cleanup_results)

        argv = [str(RUNNER_PATH), "--capacity-helper", "/helper",
                "--capacity-owner", "fixture", "--", "/bin/true"]
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(runner.subprocess, "run", side_effect=run_helper),
            mock.patch.object(runner.subprocess, "Popen", side_effect=spawn),
            mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(runner.time, "sleep", side_effect=lambda delay: clock.__setitem__(0, clock[0] + delay)),
            mock.patch.object(runner, "runtime_census"),
            mock.patch.object(runner, "process_table", return_value={child.pid: (1, child.pid, "birth")}),
            mock.patch.object(runner, "remember_lease_members"),
            mock.patch.object(runner.os, "write", return_value=1),
            mock.patch.object(runner, "cleanup_group", side_effect=clean),
            mock.patch.dict(os.environ, {"AI_LINK_WORKER_CACHE_FD": ""}),
        ):
            if popen_error:
                with self.assertRaises(type(popen_error)):
                    runner.main()
            else:
                self.assertEqual(runner.main(), expected_rc if expected_rc is not None else
                                 (143 if signal_during_cleanup else (0 if cleanup[0] else 70)))
        return events

    def test_lease_precedes_spawn_and_timer_and_outlives_cleanup(self) -> None:
        self.assertEqual(self.run_capacity_fixture(),
                         ["inherited", "claim", "spawn", "cleanup"])

    def test_inherited_lease_is_not_claimed_or_released(self) -> None:
        self.assertEqual(self.run_capacity_fixture(inherited=True),
                         ["inherited", "spawn", "cleanup"])

    def test_failed_cleanup_reports_failure_without_retry(self) -> None:
        self.assertEqual(self.run_capacity_fixture(cleanup=(False, True)),
                         ["inherited", "claim", "spawn", "cleanup"])

    def test_signal_during_cleanup_cannot_drop_lease_early(self) -> None:
        self.assertEqual(self.run_capacity_fixture(cleanup=(False, True), signal_during_cleanup=True),
                         ["inherited", "claim", "spawn", "cleanup"])

    def test_failed_launch_still_runs_cleanup(self) -> None:
        self.assertEqual(self.run_capacity_fixture(popen_error=OSError("spawn failed")),
                         ["inherited", "claim", "spawn", "cleanup"])

    @host_process_test
    def test_timeout_kills_the_whole_process_group(self) -> None:
        runner = load_runner()
        self.require_process_census(runner)
        runner.TIMEOUT_SECONDS = 0.1
        started = time.monotonic()
        with mock.patch.object(sys, "argv", [str(RUNNER_PATH), "/bin/sh", "-c", "sleep 30"]):
            self.assertEqual(runner.main(), 124)
        self.assertLess(time.monotonic() - started, 2)
        assert runner.process is not None
        self.assertIsNotNone(runner.process.poll())
        self.assert_group_gone(runner)

    @host_process_test
    def test_successful_leader_cleans_background_child(self) -> None:
        runner = load_runner()
        self.require_process_census(runner)
        with mock.patch.object(
            sys,
            "argv",
            [str(RUNNER_PATH), "/bin/sh", "-c", "sleep 30 & exit 0"],
        ):
            self.assertEqual(runner.main(), 0)
        self.assert_group_gone(runner)

    @host_process_test
    def test_nonzero_leader_cleans_background_child_and_preserves_rc(self) -> None:
        runner = load_runner()
        self.require_process_census(runner)
        with mock.patch.object(
            sys,
            "argv",
            [str(RUNNER_PATH), "/bin/sh", "-c", "sleep 30 & exit 7"],
        ):
            self.assertEqual(runner.main(), 7)
        self.assert_group_gone(runner)

    @host_process_test
    def test_success_cleans_real_setsid_descendant(self) -> None:
        runner = load_runner()
        self.require_process_census(runner)
        with tempfile.TemporaryDirectory() as temporary:
            pidfile = Path(temporary) / "detached.pid"
            program = (
                "import os,subprocess,time,pathlib,sys; "
                f"p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)',{str(pidfile)!r}], start_new_session=True); p.returncode=0; "
                f"pathlib.Path({str(pidfile)!r}).write_text(str(p.pid)); "
                f"time.sleep({.25 if sys.platform == 'darwin' else runner.CENSUS_INTERVAL_SECONDS + .5})"
            )
            try:
                with mock.patch.object(sys, "argv", [str(RUNNER_PATH), sys.executable, "-c", program]):
                    self.assertEqual(runner.main(), 0)
                self.wait_pid_gone(int(pidfile.read_text()))
            finally:
                self.cleanup_detached_fixture(pidfile)

    @host_process_test
    def test_nonzero_cleans_real_setsid_descendant(self) -> None:
        runner = load_runner()
        self.require_process_census(runner)
        with tempfile.TemporaryDirectory() as temporary:
            pidfile = Path(temporary) / "detached.pid"
            program = (
                "import os,subprocess,time,pathlib,sys; "
                f"p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)',{str(pidfile)!r}], start_new_session=True); p.returncode=0; "
                f"pathlib.Path({str(pidfile)!r}).write_text(str(p.pid)); "
                f"time.sleep({.25 if sys.platform == 'darwin' else runner.CENSUS_INTERVAL_SECONDS + .5}); sys.exit(9)"
            )
            try:
                with mock.patch.object(sys, "argv", [str(RUNNER_PATH), sys.executable, "-c", program]):
                    self.assertEqual(runner.main(), 9)
                self.wait_pid_gone(int(pidfile.read_text()))
            finally:
                self.cleanup_detached_fixture(pidfile)

    @unittest.skipUnless(sys.platform == "darwin", "lsof cwd census is macOS-specific")
    @host_process_test
    def test_immediate_setsid_child_is_recovered_from_disposable_cwd(self) -> None:
        runner = load_runner()
        self.require_process_census(runner)
        with tempfile.TemporaryDirectory() as temporary:
            pidfile = Path(temporary) / "detached.pid"
            runner.cleanup_root = temporary
            program = (
                "import subprocess,pathlib,sys; "
                f"p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)',{str(pidfile)!r}], start_new_session=True); p.returncode=0; "
                f"pathlib.Path({str(pidfile)!r}).write_text(str(p.pid))"
            )
            try:
                with mock.patch.object(
                    sys,
                    "argv",
                    [str(RUNNER_PATH), "/bin/sh", "-c", f"cd {temporary!s} && {sys.executable} -c {program!r}"],
                ):
                    self.assertEqual(runner.main(), 0)
                self.wait_pid_gone(int(pidfile.read_text()))
            finally:
                self.cleanup_detached_fixture(pidfile)

    def test_heavy_admission_preserves_timeout_and_duplicate_exit_codes(self):
        for code in (75, 76):
            with self.subTest(code=code):
                runner = load_runner()
                argv = [str(RUNNER_PATH), "--capacity-helper", "/helper",
                        "--capacity-owner", "fixture", "--", "/bin/true"]
                def helper(command, **kwargs):
                    result = subprocess.CompletedProcess(command, 1 if command[1] == "inherited" else code, "")
                    if kwargs.get("check"):
                        result.check_returncode()
                    return result
                with (mock.patch.object(sys, "argv", argv),
                      mock.patch.object(runner.subprocess, "run", side_effect=helper),
                      mock.patch.object(runner, "launch_process") as launch):
                    self.assertEqual(runner.main(), code)
                launch.assert_not_called()
                self.assertFalse(runner.owned_lease)

    def test_queue_time_consumes_runtime_budget(self):
        self.assertEqual(self.run_capacity_fixture(admission_delay=.2, expected_rc=124),
                         ["inherited", "claim", "cleanup"])




    @unittest.skipUnless(sys.platform == "darwin", "lsof cwd census is macOS-specific")
    @host_process_test
    def test_real_lsof_cwd_probe_independent_of_ps_permission(self):
        runner = load_runner()
        try:
            probe = subprocess.run(["/usr/sbin/lsof", "-a", "-p", str(os.getpid()), "-d", "cwd", "-Fn"],
                                   capture_output=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            self.fail("HOST_PROCESS enabled but host denies or times out real lsof")
        if probe.returncode:
            self.fail("HOST_PROCESS enabled but host denies real lsof cwd listing")
        with tempfile.TemporaryDirectory() as temporary:
            runner.cleanup_root = temporary
            child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"], cwd=temporary)
            try:
                table = {os.getpid(): (os.getppid(), os.getpid(), "self"),
                         child.pid: (os.getpid(), child.pid, "child")}
                self.assertTrue(runner.census_cleanup_root_processes(table))
                self.assertIn(runner.ProcessIdentity(child.pid, "child"), runner.seen_descendants)
            finally:
                child.terminate()
                child.wait(timeout=5)

    def test_heavy_queue_has_bounded_wait_within_total_central_budget(self):
        runner = load_runner()
        args = argparse.Namespace(capacity_helper="helper", capacity_owner="fixture", budget_seconds=2700)
        with (mock.patch.object(runner.time, "monotonic", return_value=100),
              mock.patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "/lease")) as run):
            runner.acquire_capacity(args, 2640)
            self.assertEqual(run.call_args.args[0][-2:], ["--wait", "300"])
            self.assertEqual(run.call_args.kwargs["timeout"], 310)
            runner.acquire_capacity(args, 120)
            self.assertEqual(run.call_args.args[0][-2:], ["--wait", "20"])
        self.assertLessEqual(runner.TIMEOUT_SECONDS + 60, 2700)

    def test_cleanup_uses_common_helper_and_retains_lease_on_failure(self):
        runner = load_runner()
        runner.owned_lease, runner.lease_owner = "/lease", "fixture"
        runner.capacity_helper = "helper"
        runner.process = mock.Mock(pid=30)
        with (mock.patch.object(runner, "census_tree", return_value=({}, True)),
              mock.patch.object(runner.subprocess, "run", side_effect=subprocess.CalledProcessError(70, "release")) as run):
            self.assertFalse(runner.cleanup_group())
        self.assertEqual(run.call_args.args[0], ["helper", "release", "/lease", "fixture", str(os.getpid()), "--cleanup"])
        self.assertGreaterEqual(run.call_args.kwargs["timeout"], 8)
        self.assertEqual(runner.owned_lease, "/lease")
        with (mock.patch.object(runner, "census_tree", return_value=({}, True)),
              mock.patch.object(runner.os, "killpg", side_effect=ProcessLookupError),
              mock.patch.object(runner.subprocess, "run") as run):
            self.assertTrue(runner.cleanup_group())
        self.assertEqual(runner.owned_lease, "")

    def test_cleanup_probes_and_helper_share_one_deadline(self):
        runner = load_runner()
        runner.owned_lease, runner.lease_owner = "/lease", "fixture"
        runner.process = mock.Mock(pid=30)
        clock = [100.0]
        def census(deadline):
            self.assertEqual(deadline, 110)
            clock[0] += 2
            return {}, True
        def cleanup(argv, **kwargs):
            self.assertEqual(kwargs["timeout"], 8)
            clock[0] += 6
        with (mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(runner, "census_tree", side_effect=census),
              mock.patch.object(runner.os, "killpg", side_effect=ProcessLookupError),
              mock.patch.object(runner.subprocess, "run", side_effect=cleanup)):
            self.assertTrue(runner.cleanup_group())
        runner.process.wait.assert_called_once_with(timeout=2)

    def test_unknown_cleanup_census_never_releases_lease(self):
        runner = load_runner()
        runner.owned_lease = "/lease"
        runner.process = mock.Mock(pid=30)
        with (mock.patch.object(runner, "census_tree", return_value=(None, False)),
              mock.patch.object(runner.os, "killpg", side_effect=ProcessLookupError),
              mock.patch.object(runner.subprocess, "run") as helper):
            self.assertFalse(runner.cleanup_group())
        self.assertEqual(helper.call_args.args[0][1:3], ["cleanup", "--members"])
        self.assertEqual(runner.owned_lease, "/lease")

    def test_unleased_cleanup_passes_recorded_group_to_common_helper(self):
        runner = load_runner()
        runner.process = mock.Mock(pid=30)
        runner.leader_identity = runner.ProcessIdentity(30, "birth")
        def cleanup(argv, **kwargs):
            self.assertEqual(argv[1:3], ["cleanup", "--members"])
            self.assertEqual(json.loads(Path(argv[3]).read_text()), runner.member_payload())
        with (mock.patch.object(runner, "census_tree", return_value=({}, True)),
              mock.patch.object(runner.os, "killpg", side_effect=ProcessLookupError),
              mock.patch.object(runner.subprocess, "run", side_effect=cleanup)):
            self.assertTrue(runner.cleanup_group())

    def test_cleanup_waits_for_group_reaping_and_preserves_leader_rc(self):
        for rc in (0, 7):
            with self.subTest(rc=rc):
                runner = load_runner()
                runner.process = mock.Mock(pid=30)
                runner.process.poll.return_value = rc
                runner.process.wait.return_value = rc
                runner.leader_identity = runner.ProcessIdentity(30, "birth")
                clock, events = [100.0], []
                def helper(*args, **kwargs):
                    events.append("helper")
                def reap(**kwargs):
                    events.append("reap")
                    return rc
                def probe(pid, sig):
                    self.assertEqual((pid, sig), (30, 0))
                    self.assertEqual(events[:2], ["helper", "reap"])
                    events.append("probe")
                    if clock[0] > 100:
                        raise ProcessLookupError
                runner.process.wait.side_effect = reap
                with (mock.patch.object(sys, "argv", [str(RUNNER_PATH), "/bin/true"]),
                      mock.patch.object(runner, "launch_process"),
                      mock.patch.object(runner, "census_descendants"),
                      mock.patch.object(runner, "census_tree", return_value=({}, True)),
                      mock.patch.object(runner.subprocess, "run", side_effect=helper),
                      mock.patch.object(runner.os, "killpg", side_effect=probe),
                      mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]),
                      mock.patch.object(runner.time, "sleep", side_effect=lambda delay: clock.__setitem__(0, clock[0] + delay)),
                      mock.patch.dict(os.environ, {"AI_LINK_WORKER_CACHE_FD": ""})):
                    self.assertEqual(runner.main(), rc)
                self.assertEqual(events, ["helper", "reap", "probe", "probe"])

    def test_group_reaping_uses_remaining_cleanup_deadline(self):
        runner = load_runner()
        runner.process = mock.Mock(pid=30)
        clock = [100.0]
        def helper(*args, **kwargs):
            clock[0] += 9.99
        with (mock.patch.object(runner, "census_tree", return_value=({}, True)),
              mock.patch.object(runner.subprocess, "run", side_effect=helper),
              mock.patch.object(runner.os, "killpg", return_value=None) as probe,
              mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]),
              mock.patch.object(runner.time, "sleep", side_effect=lambda delay: clock.__setitem__(0, clock[0] + delay))):
            self.assertFalse(runner.cleanup_group())
        self.assertAlmostEqual(clock[0], 110)
        self.assertEqual(probe.call_args_list, [mock.call(30, 0), mock.call(30, 0)])

    def test_review_directory_is_removed_but_project_and_results_survive(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            reviews = home / ".local/share/ai-link-worker/codex-review"
            invocation = reviews / "project.1234"
            invocation.mkdir(parents=True)
            (invocation / "scratch").write_text("temporary")
            result = reviews / "result.txt"
            result.write_text("durable")
            with mock.patch.dict(os.environ, KZC_WORKER_CLEANUP_ROOT=str(invocation)):
                os.environ.pop("AI_LINK_WORKER_CLEANUP_ROOT", None)
                runner = load_runner()
            with mock.patch.object(runner.Path, "home", return_value=home):
                runner.remove_review_directory()
                self.assertFalse(invocation.exists())
                self.assertTrue(result.exists())
                runner.cleanup_root = str(reviews)
                runner.remove_review_directory()
                self.assertTrue(reviews.exists())

    def test_pool_wait_is_reported_only_for_heavy_jobs(self):
        for owner, reported in (("heavy-worker:demo", True), ("partner:heavy-worker:p-demo", True),
                                ("heavy-review:demo", False), ("codex:task", False)):
            with self.subTest(owner=owner):
                runner = load_runner()
                stderr = io.StringIO()
                inherited = subprocess.CompletedProcess([], 1, stdout="")
                with (mock.patch.object(sys, "argv", [str(RUNNER_PATH), "--budget-seconds", "600",
                                                      "--capacity-helper", "helper", "--capacity-owner", owner,
                                                      "--", "/bin/true"]),
                      mock.patch.object(runner.subprocess, "run", return_value=inherited),
                      mock.patch.object(runner, "acquire_capacity"),
                      mock.patch.object(runner, "launch_process", side_effect=RuntimeError("stop")),
                      mock.patch.object(runner, "cleanup_group", return_value=True),
                      mock.patch.object(runner, "remove_review_directory"),
                      contextlib.redirect_stderr(stderr)):
                    with self.assertRaisesRegex(RuntimeError, "stop"):
                        runner.main()
                lines = [line for line in stderr.getvalue().splitlines() if "pool-wait" in line]
                if reported:
                    self.assertEqual(len(lines), 1)
                    self.assertRegex(lines[0], r"^\[heavy\] pool-wait=[0-9]+\.[0-9]s$")
                else:
                    self.assertEqual(lines, [])

    def test_runner_finishes_a_job_started_with_legacy_cache_variables(self):
        runner = load_runner()

        def launch(command):
            runner.process = mock.Mock()
            runner.process.poll.return_value = 0

        with (mock.patch.dict(os.environ, {"PRO_WORKER_CACHE_FD": "9",
                                          "PRO_WORKER_CACHE_WRAPPED": "demo"}, clear=True),
              mock.patch.object(sys, "argv", [str(RUNNER_PATH), "--", "/bin/true"]),
              mock.patch.object(runner.signal, "signal"),
              mock.patch.object(runner, "launch_process", side_effect=launch),
              mock.patch.object(runner, "cleanup_group", return_value=True),
              mock.patch.object(runner, "remove_review_directory"),
              mock.patch.object(runner.subprocess, "run") as finish):
            self.assertEqual(runner.main(), 0)
        finish.assert_called_once()
        self.assertEqual(finish.call_args.args[0][1:], ["finish", "demo"])
        self.assertEqual(finish.call_args.kwargs["pass_fds"], (9,))
        self.assertEqual(finish.call_args.kwargs["env"]["PRO_WORKER_SCHEDULE_PRUNE"], "1")

    def test_expired_central_budget_refuses_before_admission_or_launch(self):
        runner = load_runner()
        with (mock.patch.object(sys, "argv", [str(RUNNER_PATH), "--budget-seconds", "60", "--", "/bin/true"]),
              mock.patch.object(runner, "launch_process") as launch,
              mock.patch.object(runner, "acquire_capacity") as acquire):
            self.assertEqual(runner.main(), 124)
        launch.assert_not_called()
        acquire.assert_not_called()

    def test_review_has_per_invocation_execution_and_cleanup_directory(self):
        dispatch = RUNNER_PATH.with_name("worker-dispatch").read_text()
        review = RUNNER_PATH.with_name("codex-review-exec").read_text()
        self.assertIn('mktemp -d "$root/codex-review/$project.XXXXXXXX"', dispatch)
        self.assertIn('mktemp -d "$worker_root/codex-review/run.XXXXXXXX"', review)
        self.assertIn('-C "$execution_root"', review)
        self.assertIn('execution_root="${AI_LINK_WORKER_CLEANUP_ROOT:', review)

    def test_review_uses_legacy_dispatch_execution_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture_home = Path(temporary)
            bin_dir = fixture_home / ".local/bin"
            bin_dir.mkdir(parents=True)
            worker_root = fixture_home / "worker"
            execution = worker_root / "codex-review/project.12345678"
            execution.mkdir(parents=True)
            for name, body in {
                "capacity": '[[ "$1" == inherited ]]\n',
                "df": "printf 'header\\nfs 0 0 20000\\n'\n",
                "codex": 'while (( $# )); do\n'
                         '  case "$1" in\n'
                         '    -C) execution="$2"; shift ;;\n'
                         '    --output-last-message) output="$2"; shift ;;\n'
                         '  esac\n'
                         '  shift\n'
                         'done\n'
                         'cat >/dev/null\nprintf "%s\\n" "$execution" > "$output"\n',
            }.items():
                script = bin_dir / name
                script.write_text("#!/bin/bash\n" + body)
                script.chmod(0o755)
            review = fixture_home / "fixture-review"
            shutil.copyfile(RUNNER_PATH.with_name("codex-review-exec"), review)
            result = subprocess.run(
                ["/bin/bash", str(review),
                 str(worker_root / "run/project.codex-review.pid")],
                env={"HOME": temporary, "PATH": f"{bin_dir}:/usr/bin:/bin",
                     "AI_LINK_WORKER_ROOT": str(worker_root),
                     "AI_LINK_WORKER_CAPACITY": str(bin_dir / "capacity"),
                     "KZC_WORKER_CLEANUP_ROOT": str(execution)},
                input="fixture review packet\n", capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str(execution))

    def test_review_retention_reclaims_abandoned_directories_only_after_one_day(self):
        review = RUNNER_PATH.with_name("codex-review-exec").read_text()
        marker = "/usr/bin/python3 - \"$review_root\" <<'PY'\nimport os, pathlib"
        code = 'import os, pathlib' + review.split(marker, 1)[1].split('\nPY', 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, recent = root / "project.ABC12345", root / "project.DEF67890"
            old.mkdir(); recent.mkdir()
            (old / "scratch").write_text("discard")
            os.utime(old, (time.time() - 90000, time.time() - 90000))
            outside = root / "outside"
            outside.mkdir()
            symlink = root / "project.XYZ12345"
            symlink.symlink_to(outside, target_is_directory=True)
            result = subprocess.run([sys.executable, "-c", code, str(root)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(old.exists())
            self.assertTrue(recent.exists())
            self.assertTrue(symlink.is_symlink())
            self.assertTrue(outside.exists())

    @unittest.skipUnless(os.environ.get("AI_LINK_PRIVATE_WORKER_ADAPTER"),
                         "private worker adapter is optional")
    def test_dispatch_budget_includes_selection_and_transfer(self):
        source = Path(os.environ["AI_LINK_PRIVATE_WORKER_ADAPTER"]).read_text()
        self.assertLess(source.index('SECONDS=0'), source.index('worker="$(choose_worker'))
        self.assertLess(source.index('rsync_common=('), source.rindex('budget="$(remaining_budget)"'))
        self.assertIn('dispatch "$worker" run "$project" "$encoded" "$budget"', source)
    def test_runtime_budget_reserves_cleanup_time(self):
        runner = load_runner()
        with (mock.patch.object(sys, "argv", [str(RUNNER_PATH), "--budget-seconds", "120", "--", "/bin/true"]),
              mock.patch.object(runner.time, "monotonic", return_value=100),
              mock.patch.object(runner, "launch_process", side_effect=RuntimeError("capture")),
              mock.patch.object(runner, "cleanup_group", return_value=True)):
            args = runner.parse_args()
            self.assertEqual(args.budget_seconds - runner.CLEANUP_RESERVE_SECONDS, 60)



if __name__ == "__main__":
    unittest.main()
