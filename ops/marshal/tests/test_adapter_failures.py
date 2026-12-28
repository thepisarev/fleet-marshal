"""LiveExecutor failure cases with real pipes, process groups and output files."""

import errno
import fcntl
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from fleet_marshal.adapters.base import Command, FileOutput, LiveExecutor


class ExecutorFailureTests(unittest.TestCase):
    def setUp(self):
        self.executor = LiveExecutor(binaries={"git": sys.executable})
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(LiveExecutor, "TERMINATE_GRACE_SECONDS", 0.2))

    def test_full_stdin_pipe_cannot_block_executor_shutdown(self):
        cmd = Command("blocked", ("git", "-c", "import time; time.sleep(10)"),
                      stdin=b"x" * (4 * 1024 * 1024), timeout=1)
        outcomes = []
        thread = threading.Thread(target=lambda: outcomes.append(self.executor.run(cmd)))
        thread.start()
        thread.join(timeout=4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(outcomes[0].exit_code, 124)
        self.assertIn(b"blocked exceeded", outcomes[0].stderr)

    def test_large_stdin_reaches_reader_intact(self):
        data = bytes(range(256)) * 4096
        cmd = Command("echo", ("git", "-c",
                      "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"),
                      stdin=data, timeout=5)
        result = self.executor.run(cmd)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, data)

    def test_fsync_error_closes_output_and_preserves_prior_result(self):
        target = self.root / "result"
        target.write_bytes(b"old")
        cmd = Command("write", ("git", "-c", "print('new')"),
                      stdout_file=FileOutput(target, 1024))
        with patch("os.fsync", side_effect=OSError(errno.EIO, "disk error")) as sync:
            with self.assertRaisesRegex(OSError, "disk error"):
                self.executor.run(cmd)
        with self.assertRaises(OSError) as caught:
            os.fstat(sync.call_args.args[0])
        self.assertEqual(caught.exception.errno, errno.EBADF)
        self.assertEqual(list(self.root.iterdir()), [target])
        self.assertEqual(target.read_bytes(), b"old")

    def test_timeout_kills_child_ignoring_term_after_leader_exits(self):
        # A lock is released on death even if the orphan remains a zombie.
        lock = self.root / "lock"
        script = """
import fcntl, os, signal, sys, time
if os.fork() == 0:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    handle = open(sys.argv[1], "w")
    fcntl.flock(handle, fcntl.LOCK_EX)
    print("ready", flush=True)
time.sleep(10)
"""
        result = self.executor.run(Command(
            "group", ("git", "-c", script, str(lock)), timeout=1,
        ))
        self.assertEqual(result.exit_code, 124)
        self.assertEqual(result.stdout.strip(), b"ready")
        with lock.open() as handle:
            deadline = time.monotonic() + 2
            while True:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        self.fail("descendant still holds the lock after timeout")
                    time.sleep(0.02)
