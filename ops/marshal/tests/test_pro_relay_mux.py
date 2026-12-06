"""The Pro relay reuses one root-private SSH master to the family gateway."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from .test_endpoints import load_pro_agent_relayd


GATEWAY = (
    "/usr/bin/ssh", "-F/dev/null", "-T", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
    "-oClearAllForwardings=yes", "-oStrictHostKeyChecking=yes",
    "-oUserKnownHostsFile=/usr/local/etc/ai-link/agent-gateway.known_hosts",
    "-oConnectTimeout=10", "-oConnectionAttempts=1", "-oServerAliveInterval=15",
    "-oServerAliveCountMax=2", "-oIPQoS=none", "-oLogLevel=ERROR",
    "-i/usr/local/etc/ai-link/agent-gateway.identity", "ai-link-agent@203.0.113.9",
)

# Real OpenSSH (verified on 9.6p1 with MaxSessions 1): when the master refuses
# a session, the client silently opens its own connection, runs the command
# and exits 0, only printing a ControlSocket notice.  255 therefore means the
# built-in fallback failed too, possibly after the command already ran.
FAKE_SSH = r'''
import json, os, pathlib, sys
root = pathlib.Path(sys.argv[0]).parent
args = sys.argv[1:]
if "-O" in args:
    with (root / "control.jsonl").open("a") as out:
        out.write(json.dumps(args) + "\n")
    sys.exit(0)
frame = sys.stdin.buffer.read()
with (root / "calls.jsonl").open("a") as out:
    out.write(json.dumps({"args": args, "frame": frame.decode()}) + "\n")
mode = (root / "mode").read_text().strip()
if mode == "refuse":
    sys.stderr.write("ControlSocket /x already exists, disabling multiplexing\n")
if mode == "lost":
    sys.stderr.write("Connection to 203.0.113.9 closed by remote host.\n")
    sys.exit(255)
sys.stdout.write(json.dumps({"ok": True, "echo": frame.decode()}) + "\n")
'''


class RelayMuxTests(unittest.TestCase):
    def setUp(self):
        self.module = load_pro_agent_relayd()
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.mux = self.root / "mux"
        patcher = patch.object(self.module, "RELAY_MUX_DIR", self.mux)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.temp.cleanup)

    def test_options_are_prefixed_and_pinned_argv_is_unchanged(self):
        command, socket_path = self.module.multiplexed_command(GATEWAY)
        self.assertEqual(command[0], GATEWAY[0])
        self.assertEqual(command[-len(GATEWAY) + 1:], GATEWAY[1:])
        inserted = command[1:len(command) - len(GATEWAY) + 1]
        self.assertEqual(inserted, (
            "-oControlMaster=auto", "-oControlPersist=120",
            f"-oControlPath={socket_path}",
            "-oServerAliveInterval=5", "-oServerAliveCountMax=3",
        ))
        self.assertEqual(socket_path.parent, self.mux)
        self.assertRegex(socket_path.name, r"^[0-9a-f]{16}$")
        # Destination and forced-command identity are the configured ones.
        self.assertEqual(command[-1], "ai-link-agent@203.0.113.9")
        self.assertEqual(sum(item.startswith("-i") for item in command), 1)
        info = os.lstat(self.mux)
        self.assertEqual(info.st_mode & 0o777, 0o700)
        self.assertEqual(info.st_uid, os.geteuid())

    def test_socket_is_bound_to_the_exact_argv(self):
        first = self.module.relay_mux_socket(GATEWAY)
        self.assertEqual(first, self.module.relay_mux_socket(tuple(GATEWAY)))
        rotated = (*GATEWAY[:-2], "-i/usr/local/etc/ai-link/other.identity", GATEWAY[-1])
        moved = (*GATEWAY[:-1], "ai-link-agent@203.0.113.10")
        self.assertNotEqual(first, self.module.relay_mux_socket(rotated))
        self.assertNotEqual(first, self.module.relay_mux_socket(moved))
        self.assertLess(len(str(Path("/var/run/ai-link-mux") / first.name)) + 17, 104)

    def test_unsafe_directory_disables_sharing(self):
        self.mux.mkdir(mode=0o755)
        self.mux.chmod(0o755)
        self.assertIsNone(self.module.multiplexed_command(GATEWAY))
        self.mux.rmdir()
        target = self.root / "elsewhere"
        target.mkdir(mode=0o700)
        self.mux.symlink_to(target)
        self.assertIsNone(self.module.multiplexed_command(GATEWAY))

    def test_non_ssh_or_explicit_control_policy_is_left_alone(self):
        self.assertIsNone(self.module.multiplexed_command((sys.executable, "-c", "pass")))
        for option in ("-oControlPath=none", "-oControlMaster=no", "-S/tmp/x"):
            self.assertIsNone(self.module.multiplexed_command(
                (GATEWAY[0], option, *GATEWAY[1:])))
        self.assertFalse(self.mux.exists())

    def _fake_gateway(self, mode: str) -> tuple[str, ...]:
        fake = self.root / "ssh"
        fake.write_text(f"#!{sys.executable}\n" + FAKE_SSH)
        fake.chmod(0o755)
        (self.root / "mode").write_text(mode)
        return (str(fake), *GATEWAY[1:])

    def _records(self, name):
        path = self.root / name
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def _bind(self, command):
        path = self.module.relay_mux_socket(command)
        self.mux.mkdir(mode=0o700, exist_ok=True)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(path))
        self.addCleanup(listener.close)
        return path

    def test_refused_session_is_carried_by_ssh_itself_exactly_once(self):
        command = self._fake_gateway("refuse")
        raw = self.module.forward(command, b'{"op":"family_tell"}\n')
        self.assertEqual(json.loads(raw)["echo"], '{"op":"family_tell"}\n')
        (call,) = self._records("calls.jsonl")
        self.assertIn("-oControlMaster=auto", call["args"])
        self.assertEqual(self._records("control.jsonl"), [])

    def test_failure_after_exec_is_not_replayed_and_retires_master(self):
        command = self._fake_gateway("lost")
        path = self._bind(command)
        with self.assertRaises(self.module.AiLinkError):
            self.module.forward(command, b'{"op":"submit_prepared"}\n')
        self.assertEqual(len(self._records("calls.jsonl")), 1)
        (control,) = self._records("control.jsonl")
        self.assertEqual(control, ["-F", "/dev/null", "-S", str(path), "-O", "stop",
                                   "ai-link-agent@203.0.113.9"])

    def test_timeout_retires_master_without_replay(self):
        command = self._fake_gateway("ok")
        path = self._bind(command)
        real_run = subprocess.run
        calls = []

        def run(argv, *args, **kwargs):
            if "-O" not in argv:
                calls.append(argv)
                raise subprocess.TimeoutExpired(argv, 90)
            return real_run(argv, *args, **kwargs)

        with patch.object(self.module.subprocess, "run", side_effect=run):
            with self.assertRaises(self.module.AiLinkError):
                self.module.forward(command, b'{"op":"renew"}\n')
        self.assertEqual(len(calls), 1)
        (control,) = self._records("control.jsonl")
        self.assertEqual(control[2:6], ["-S", str(path), "-O", "stop"])

    def test_old_master_is_stopped_before_reuse(self):
        command = self._fake_gateway("ok")
        path = self._bind(command)
        self.module.forward(command, b'{"op":"family_status"}\n')
        self.assertEqual(self._records("control.jsonl"), [])
        old = time.time() - self.module.RELAY_MUX_MAX_AGE_SECONDS - 5
        os.utime(path, (old, old), follow_symlinks=False)
        self.module.forward(command, b'{"op":"family_status"}\n')
        (control,) = self._records("control.jsonl")
        self.assertEqual(control[2:6], ["-S", str(path), "-O", "stop"])
        self.assertEqual(len(self._records("calls.jsonl")), 2)

    def test_relay_start_exits_every_previous_master(self):
        command = self._fake_gateway("ok")
        first = self._bind(command)
        second = self._bind((*command[:-1], "ai-link-agent@203.0.113.10"))
        (self.mux / "not-a-socket").write_text("x")
        self.module.relay_mux_reset(command)
        controls = self._records("control.jsonl")
        self.assertEqual(sorted(c[3] for c in controls), sorted([str(first), str(second)]))
        self.assertTrue(all(c[5] == "exit" for c in controls))

    def test_healthy_master_carries_the_request(self):
        command = self._fake_gateway("ok")
        raw = self.module.forward(command, b'{"op":"family_status"}\n')
        self.assertTrue(json.loads(raw)["ok"])
        (call,) = self._records("calls.jsonl")
        self.assertEqual(call["args"][:3], [
            "-oControlMaster=auto", "-oControlPersist=120",
            f"-oControlPath={self.module.relay_mux_socket(command)}"])


if __name__ == "__main__":
    unittest.main()
