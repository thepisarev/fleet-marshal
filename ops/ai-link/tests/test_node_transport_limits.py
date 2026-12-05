from contextlib import contextmanager
import hashlib
import io
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import threading
import tracemalloc
import unittest
from unittest import mock


TRANSPORT = Path(__file__).resolve().parents[1] / "bin/ai-link-node-transport"
MIB = 1024 * 1024
CHUNK_LENGTH = 32
EXPORT_LIMIT = 128
GET_LIMIT = 96
CHUNK = b"\x00\xfe" * (CHUNK_LENGTH // 2)
PACK = b"PACK\x00\xff" + bytes(EXPORT_LIMIT - 6)
GET_RESULT = b'{"state":"ready"}\n'
DIAGNOSTIC = b"fake SSH diagnostic\x00\xff\n"
IMPORT_HEADER = b'{"fixture":true}\n'

FAKE_SSH = r'''
import hashlib, os, signal, sys, time

signal.alarm(8)
verb = sys.argv[2]
framed = sys.argv[1] == "-n"
if "FIXTURE_STREAM" in os.environ:
    streams = {"stdout": sys.stdout.buffer, "stderr": sys.stderr.buffer}
    channel = os.environ["FIXTURE_STREAM"]
    other = "stderr" if channel == "stdout" else "stdout"
    streams[other].write(b"other remote stream\n")
    streams[other].flush()
    stream = streams[channel]
    remaining = int(os.environ["FIXTURE_LIMIT"]) + 1
    block = b"fake SSH bytes\n" * 4096
    while remaining:
        size = min(len(block), remaining)
        stream.write(block[:size])
        remaining -= size
    stream.flush()
    # Keep both pipes open after crossing the limit. The transport must stop
    # this process independently of EOF and of the import stdin transfer.
    time.sleep(30)
elif verb == "health":
    sys.stdout.buffer.write(b'{"ok":true}\n')
elif verb == "chunk":
    import json
    size = int(json.loads(sys.stdin.buffer.readline())["operands"][-1] if framed else sys.argv[-1])
    sys.stdout.buffer.write(b"\x00\xfe" * (size // 2))
elif verb == "import-base":
    if framed:
        sys.stdin.buffer.readline()
    data = sys.stdin.buffer.read()
    sys.stdout.buffer.write(hashlib.sha256(data).hexdigest().encode() + b"\n")
elif verb == "export-base":
    sys.stdout.buffer.write(b"PACK\x00\xff" + bytes(122))
elif verb == "get":
    sys.stdout.buffer.write(b'{"state":"ready"}\n')
sys.stderr.buffer.write(b"fake SSH diagnostic\x00\xff\n")
'''


class TransportLimitsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.gate = self.root / "fake-ssh"
        self.gate.write_text(f"#!{sys.executable}\n{FAKE_SSH}", encoding="utf-8")
        self.gate.chmod(0o755)
        self.pack = self.root / "import.pack"
        self.payload = b"input pack fixture\0" * 100_000
        self.pack.write_bytes(IMPORT_HEADER + self.payload)
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.endpoint = "/usr/local/libexec/ai-link/ai-link-codex-linux-task"
        self.transports = {}
        for name in ("node-transport", "pro-transport", "remote"):
            script = TRANSPORT.with_name("ai-link-" + name)
            # runpy returns a copy of the globals of functions defined in the script.
            entry = runpy.run_path(str(script))["main"]
            entry.__globals__.update(
                HOST="fixture-node", ENDPOINT=self.endpoint,
                MAX_EXPORT_STDOUT=EXPORT_LIMIT, MAX_TRANSFER_BYTES=GET_LIMIT,
            )
            self.transports[name] = entry.__globals__

    @contextmanager
    def stalled_import(self):
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "r") as source, os.fdopen(write_fd, "wb", buffering=0) as sender:
            sender.write(IMPORT_HEADER + self.payload[:64])
            # The fixture keeps the input open across rejection. Release it
            # eventually so a regression to blocking input cannot hang CI.
            watchdog = threading.Timer(10, sender.close)
            watchdog.start()
            try:
                yield source
                self.assertFalse(sender.closed, "transport waited for the stalled sender")
            finally:
                watchdog.cancel()
                watchdog.join()

    def call_transport(self, name, verb, *, channel=None, limit=None, stalled=False, via_sudo=False):
        processes = []
        spool_sizes = {}
        real_spawn = subprocess.Popen
        real_tempfile = tempfile.TemporaryFile

        def spawn(argv, **kwargs):
            if name == "remote":
                kwargs["env"] = environment
            if via_sudo:
                self.assertEqual(argv[0], "/usr/bin/sudo")
                argv = [str(self.gate), *argv[1:]]
            process = real_spawn(argv, **kwargs)
            processes.append(process)
            return process

        def temporary(*args, **kwargs):
            file = real_tempfile(*args, **kwargs)
            spool_sizes[file] = 0
            write = file.write

            def track_size(data):
                count = write(data)
                spool_sizes[file] = max(spool_sizes[file], file.tell())
                return count

            file.write = track_size
            return file

        command = [str(self.gate), self.endpoint, verb]
        if verb == "chunk":
            command += ["capability", "demo", "task-id", "1", "a" * 64, "1", "patch", "0", str(CHUNK_LENGTH)]
        environment = {"PATH": os.defpath}
        if channel is not None:
            environment.update(FIXTURE_STREAM=channel, FIXTURE_LIMIT=str(limit))
        stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
        stderr = io.TextIOWrapper(io.BytesIO(), write_through=True)
        source_context = self.stalled_import() if stalled else self.pack.open("r")
        tracemalloc.start()
        try:
            with (
                source_context as source,
                mock.patch.object(sys, "stdin", source),
                mock.patch.object(sys, "stdout", stdout),
                mock.patch.object(sys, "stderr", stderr),
                mock.patch.object(subprocess, "Popen", side_effect=spawn),
                mock.patch.object(os, "killpg", wraps=os.killpg) as kill_group,
                mock.patch.object(tempfile, "TemporaryFile", side_effect=temporary),
                mock.patch.object(tempfile, "tempdir", str(self.root)),
            ):
                try:
                    transport = self.transports[name]
                    if name == "remote":
                        endpoint = "fixture"
                        gate = "/usr/bin/sudo" if via_sudo else str(self.gate)
                        routes = {endpoint: {"provider": "codex", "host": "fixture-node",
                                             "gate": (gate, verb)}}
                        operands = ["demo", "task-00000000-0000-4000-8000-000000000000",
                                    "1", "a" * 64]
                        if verb == "health":
                            operands = []
                        elif verb == "chunk":
                            operands += ["1", "patch", "0", str(CHUNK_LENGTH)]
                        elif verb in {"import-base", "export-base"}:
                            operands += ["a" * 40, "github.com/example/demo"]
                            if verb == "import-base":
                                source.buffer.readline()
                                operands += [str(len(self.payload)), self.digest]
                        with (
                            mock.patch.dict(transport, ENDPOINT_TRANSPORTS=routes,
                                            remote_capability=lambda *args: "fake-capability"),
                            mock.patch.object(Path, "exists", return_value=True),
                        ):
                            code = transport["main"](["codex", endpoint, verb, *operands])
                    elif verb == "import-base":
                        # read_frame's buffered readline can prefetch pack bytes.
                        self.assertEqual(source.buffer.readline(), IMPORT_HEADER)
                        code = transport["stream_to_endpoint"](
                            command, len(self.payload), self.digest, environment,
                        )
                    elif verb == "export-base":
                        code = transport["stream_from_endpoint"](command, environment)
                    else:
                        code = transport["run_control"](command, b"", environment)
                except SystemExit as error:
                    code = error.code
            peak_allocated = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
            # Preserve the returncode observed at transport exit, before any
            # test-owned cleanup can reap a process it left behind.
            returncodes = [process.returncode for process in processes]
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()

        self.assertEqual(len(processes), 1)
        if channel is not None:
            stopped_with = signal.SIGTERM if via_sudo else signal.SIGKILL
            self.assertEqual(returncodes, [-stopped_with])
            kill_group.assert_called_once_with(processes[0].pid, stopped_with)
            self.assertLess(peak_allocated, 8 * MIB)
        spool_limits = {"export-base": EXPORT_LIMIT, "get": GET_LIMIT}
        if verb in spool_limits:
            self.assertEqual(len(spool_sizes), 1)
            size, = spool_sizes.values()
            self.assertLessEqual(size, spool_limits[verb])
            if channel is None and verb == "export-base":
                self.assertEqual(size, EXPORT_LIMIT)
        else:
            self.assertEqual(spool_sizes, {})
        self.assertTrue(all(file.closed for file in spool_sizes))
        self.assertCountEqual(self.root.iterdir(), [self.gate, self.pack])
        return code, stdout.buffer.getvalue(), stderr.buffer.getvalue()

    def test_overflow_stops_ssh_and_discards_both_streams(self):
        for name in self.transports:
            for verb, stdout_limit in (
                ("health", MIB), ("import-base", MIB), ("chunk", CHUNK_LENGTH),
                ("export-base", EXPORT_LIMIT), ("get", GET_LIMIT),
            ):
                for channel, limit in (("stdout", stdout_limit), ("stderr", 64 * 1024)):
                    with self.subTest(transport=name, verb=verb, channel=channel):
                        code, output, errors = self.call_transport(
                            name, verb, channel=channel, limit=limit,
                        )
                        self.assertEqual(code, 74, errors[:256])
                        self.assertEqual(output, b"")
                        self.assertIn(channel.encode(), errors)
                        self.assertIn(str(limit).encode(), errors)
                        self.assertNotIn(b"remote stream", errors)
                        self.assertNotIn(b"fake SSH bytes", errors)

    def test_import_output_overflow_interrupts_stalled_input(self):
        for name in self.transports:
            for channel, limit in (("stdout", MIB), ("stderr", 64 * 1024)):
                with self.subTest(transport=name, channel=channel):
                    code, output, errors = self.call_transport(
                        name, "import-base", channel=channel, limit=limit, stalled=True,
                    )
                    self.assertEqual(code, 74, errors[:256])
                    self.assertEqual(output, b"")

    def test_remote_uses_term_for_sudo_to_relay_before_reaping(self):
        code, output, errors = self.call_transport(
            "remote", "export-base", channel="stderr", limit=64 * 1024, via_sudo=True,
        )
        self.assertEqual(code, 74, errors)
        self.assertEqual(output, b"")
        self.assertIn(b"stderr exceeded 65536 bytes", errors)

    def test_remote_import_keeps_output_limit_exit_on_broken_pipe(self):
        remote = self.transports["remote"]
        # The pinned transport rejects before the large pack fits into its
        # input pipe, so the outer wrapper sees a broken pipe first.
        program = "import os; os.write(1, b'partial pack'); os.write(2, b'remote noise'); raise SystemExit(74)"
        for stalled in (False, True):
            stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
            stderr = io.TextIOWrapper(io.BytesIO(), write_through=True)
            source_context = self.stalled_import() if stalled else self.pack.open()
            with (
                self.subTest(stalled=stalled),
                source_context as source,
                mock.patch.object(sys, "stdin", source),
                mock.patch.object(sys, "stdout", stdout),
                mock.patch.object(sys, "stderr", stderr),
            ):
                source.buffer.readline()
                with self.assertRaises(SystemExit) as stopped:
                    remote["stream_import"](
                        [sys.executable, "-c", program], {}, len(self.payload), self.digest,
                    )
                self.assertEqual(stopped.exception.code, 74)
                self.assertEqual(stdout.buffer.getvalue(), b"")
                errors = stderr.buffer.getvalue()
                self.assertIn(b"exceeded its SSH output limit", errors)
                self.assertNotIn(b"remote noise", errors)

    def test_normal_responses_preserve_binary_output_and_diagnostics(self):
        for name in self.transports:
            for verb, expected in (
                ("health", b'{"ok":true}\n'),
                ("chunk", CHUNK),
                ("import-base", self.digest.encode() + b"\n"),
                ("export-base", PACK),
                ("get", GET_RESULT),
            ):
                with self.subTest(transport=name, verb=verb):
                    self.assertEqual(self.call_transport(name, verb), (0, expected, DIAGNOSTIC))
