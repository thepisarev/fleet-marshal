import asyncio
import importlib.machinery
import importlib.util
import json
import os
import socket
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
loader = importlib.machinery.SourceFileLoader("boundary", str(HERE / "ai-link-claude-boundary"))
boundary = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(boundary)


def profile(**changes):
    return {"outer": "bwrap-strict", "inner": "strict", "inner_domains": [],
            "inner_writable_paths": [], "read_only_binds": [], "read_write_binds": [],
            "command_network": "none", "cli_network": "provider-api", "credentials": "masked",
            "tools_allow": ["Bash", "Read", "Edit", "Write"],
            "tools_deny": ["subagents", "MCP", "hooks", "plugins", "WebFetch", "WebSearch"],
            "limits": dict(boundary.LIMITS), "permission_mode": "acceptEdits", **changes}


class Policy(unittest.TestCase):
    def shared_kernel(self):
        # Exercise the real copy on macOS too. Stand in for three Linux ABI
        # operations only. The Docker smoke uses the real cross-UID kernel.
        if hasattr(os, "O_PATH"):
            return
        native_open = os.open

        def opened(path, flags, *args, **kwargs):
            if str(path).startswith("/proc/self/fd/"):
                return os.dup(int(Path(path).name))
            return native_open(path, flags, *args, **kwargs)

        def exchange(_srcfd, source, _dstfd, target, _flags):
            backup = source + b".old"
            os.rename(target, backup)
            os.rename(source, target)
            os.rename(backup, source)
            return 0

        for patch in (mock.patch.object(os, "O_PATH", os.O_RDONLY, create=True),
                      mock.patch.object(os, "open", side_effect=opened),
                      mock.patch.object(boundary, "mount_id", return_value=b"1"),
                      mock.patch.object(boundary.ctypes, "CDLL", return_value=SimpleNamespace(renameat2=exchange))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_removes_only_sandbox_stubs_created_by_the_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / ".git/objects/info").mkdir(parents=True)
            (tree / ".env").write_text("")  # tracked before the run: kept
            before = boundary.present_stub_paths(tree)
            created = {".git/commondir": b".", ".git/objects/info/alternates": b"",
                       ".git/config.worktree": b"", "package.json": b"", ".npmrc": b""}
            for name, data in created.items():
                (tree / name).write_bytes(data)
            for name in (".git/modules", ".git/worktrees", "node_modules"):
                (tree / name).mkdir()
            (tree / "yarn.lock").write_text("lock")           # real content: kept
            (tree / ".git/remotes").mkdir()
            (tree / ".git/remotes/origin").write_text("x")     # non-empty dir: kept
            (tree / "notes.txt").write_text("")                 # not a stub name: kept
            boundary.remove_sandbox_stubs(tree, before)
            for name in (*created, ".git/modules", ".git/worktrees", "node_modules"):
                self.assertFalse(os.path.lexists(tree / name), name)
            for name in (".env", "yarn.lock", ".git/remotes/origin", "notes.txt"):
                self.assertTrue((tree / name).exists(), name)

    def test_redirecting_commondir_is_left_for_host_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / ".git").mkdir()
            (tree / ".git/commondir").write_text("/other")
            (tree / ".git/worktrees").symlink_to(tmp)
            boundary.remove_sandbox_stubs(tree, set())
            self.assertEqual((tree / ".git/commondir").read_text(), "/other")
            self.assertTrue((tree / ".git/worktrees").is_symlink())

    def test_return_from_shared_uid_restores_private_protocol_and_git_files(self):
        native = hasattr(os, "O_PATH")
        self.shared_kernel()
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp, "attempt-1")
            paths = [tree / name for name in (".ai-link/result.json", ".git/index",
                     ".git/refs/heads/task", ".git/objects/ab/cd", ".git/COMMIT_EDITMSG", "script")]
            foreign_inodes = set()
            for path in paths:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(path.name)
                path.chmod(0o770 if path.name == "script" else 0o660)
                foreign_inodes.add(path.stat().st_ino)
                if path.parent != tree:
                    foreign_inodes.add(path.parent.stat().st_ino)
            if native:
                (tree / "link").symlink_to("outside-target")
            service = os.getuid()
            login = service + 1
            fstat = os.fstat

            def ownership(fd):
                info = fstat(fd)
                if info.st_ino in foreign_inodes:
                    fields = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
                    return SimpleNamespace(**{**fields, "st_uid": login})
                return info

            with mock.patch.object(os, "fstat", side_effect=ownership):
                boundary.reclaim_attempt(tree, login)
            for path in paths:
                self.assertEqual(path.read_text(), path.name)
                self.assertNotIn(path.stat().st_ino, foreign_inodes)
                self.assertEqual(path.stat().st_uid, service)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.name == "script" else 0o600)
            if native:
                self.assertEqual(os.readlink(tree / "link"), "outside-target")

    def test_handoff_refuses_a_hardlink_without_replacing_attempt(self):
        self.shared_kernel()
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp, "attempt-1")
            tree.mkdir()
            outside = Path(tmp, "outside")
            outside.touch()
            os.link(outside, tree / "alias")
            with self.assertRaisesRegex(ValueError, "hard-linked"):
                boundary.reclaim_attempt(tree, os.getuid() + 1)
            self.assertTrue(outside.samefile(tree / "alias"))
            self.assertEqual(set(Path(tmp).iterdir()), {outside, tree})

    def test_large_sparse_return_refused_by_byte_limit_before_copy(self):
        self.shared_kernel()
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp, "attempt-1")
            tree.mkdir()
            sparse = tree / "sparse"
            with sparse.open("wb") as stream:
                stream.truncate(1024 ** 3)
            original = tree.stat().st_ino
            with self.assertRaisesRegex(ValueError, "byte limit"):
                boundary.reclaim_attempt(tree, os.getuid())
            self.assertEqual(tree.stat().st_ino, original)
            self.assertEqual(set(Path(tmp).iterdir()), {tree})

    def test_return_limits_refuse_before_exchange(self):
        self.shared_kernel()
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp, "attempt-1")
            (tree / "dir").mkdir(parents=True)
            (tree / "dir/file").write_bytes(b"payload")
            original = tree.stat().st_ino
            for limit, message in (("RETURN_BYTES", "byte limit"), ("RETURN_ENTRIES", "entry limit"),
                                   ("RETURN_DEPTH", "depth limit"), ("RETURN_SECONDS", "deadline")):
                with self.subTest(limit=limit), mock.patch.object(boundary, limit, 0), \
                     self.assertRaisesRegex(ValueError, message):
                    boundary.reclaim_attempt(tree, os.getuid())
                self.assertEqual(tree.stat().st_ino, original)
            for blocks, inodes, message in ((0, 10000, "disk space"), (10**8, 1, "free inodes")):
                space = SimpleNamespace(f_frsize=4096, f_bavail=blocks, f_files=10000, f_favail=inodes)
                with self.subTest(message=message), mock.patch.object(os, "statvfs", return_value=space), \
                     self.assertRaisesRegex(ValueError, message):
                    boundary.reclaim_attempt(tree, os.getuid())
                self.assertEqual(set(tree.parent.iterdir()), {tree})

    def test_owner_exit_during_copy_preserves_attempt(self):
        self.shared_kernel()
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp, "attempt-1")
            tree.mkdir()
            payload = tree / "large"
            payload.write_bytes(os.urandom(3 * boundary.RETURN_CHUNK))
            original = payload.stat().st_ino
            check = boundary.check_return_active

            def cancel_after_write(owner, deadline):
                for dest in tree.parent.glob(".ai-link-return-*/tree/large"):
                    if dest.stat().st_size >= boundary.RETURN_CHUNK:
                        os.write(write_fd, b"x")
                check(owner, deadline)

            with mock.patch.object(boundary, "check_return_active", side_effect=cancel_after_write), \
                 self.assertRaisesRegex(InterruptedError, "cancelled"):
                boundary.reclaim_attempt(tree, os.getuid(), read_fd)
            self.assertEqual(payload.stat().st_ino, original)
            self.assertEqual(set(Path(tmp).iterdir()), {tree})

    def test_cleanup_retries_after_successful_exchange(self):
        self.shared_kernel()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, "worktrees")
            tree = root / str(boundary.uuid.uuid4()) / "attempt-1"
            tree.mkdir(parents=True)
            (tree / "file").touch()
            original = tree.stat().st_ino
            boundary.reclaim_attempt(tree, os.getuid())
            with mock.patch.object(boundary.shutil, "rmtree", side_effect=PermissionError):
                boundary.cleanup_returns(tree.parent)
            self.assertNotEqual(tree.stat().st_ino, original)
            self.assertTrue(list(tree.parent.glob(".ai-link-return-*")))
            later = root / str(boundary.uuid.uuid4()) / "attempt-1"
            later.mkdir(parents=True)
            boundary.cleanup_previous_returns(later)
            self.assertEqual(set(tree.parent.iterdir()), {tree})

    def test_incompatible_profiles_refused(self):
        for changes in ({"inner": "off"}, {"outer": "none"}, {"tools_allow": ["Agent"]},
                        {"tools_allow": ["Bash"], "tools_deny": ["Bash"]},
                        {"command_network": "full"}, {"credentials": "unknown"},
                        {"read_only_binds": ["/run"]}, {"permission_mode": "unknown"},
                        {"outer": "bwrap-relaxed", "read_write_binds": ["/"]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                boundary.validate(profile(**changes))

    def test_relaxed_bind_cannot_expose_login_under_its_host_name(self):
        with mock.patch.object(boundary.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir="/var/lib/ai-link-claude")):
            for path in ("/var/lib", "/var/lib/ai-link-claude/.claude"):
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "executor home"):
                    boundary.validate(profile(outer="bwrap-relaxed", read_only_binds=[path]))

    def test_full_network_inside_sandboxes_requires_bypass_mode(self):
        with self.assertRaisesRegex(ValueError, "bypassPermissions"):
            boundary.validate(profile(command_network="full"))
        full = profile(command_network="full", cli_network="full", permission_mode="bypassPermissions")
        boundary.validate(full)
        with mock.patch.object(boundary, "root_file", lambda path: json.loads(path.read_text())):
            network = boundary.settings(full)["sandbox"]["network"]
            self.assertNotIn("allowedDomains", network)
            self.assertFalse(network["strictAllowlist"])
            self.assertEqual(boundary.settings(profile())["sandbox"]["network"]["allowedDomains"], [])
        args = SimpleNamespace(api_host=["api.anthropic.com"], login_host=[])
        self.assertEqual(boundary.proxy_policies(args, full, None), [boundary.ANY_HOST, boundary.ANY_HOST])

    def test_supported_profiles(self):
        boundary.validate(profile())
        boundary.validate(profile(outer="none", inner="off", command_network="full",
                                  cli_network="full", credentials="visible", permission_mode="bypassPermissions"))
        boundary.validate(profile(outer="bwrap-relaxed", inner="relaxed",
                                  cli_network=["api.example.com"], command_network=["api.example.com"],
                                  inner_domains=["api.example.com"]))

    def test_effective_settings_and_tool_filter(self):
        with mock.patch.object(boundary, "root_file", lambda path: json.loads(path.read_text())):
            data = boundary.settings(profile())
        sandbox = data["sandbox"]
        self.assertTrue(sandbox["enabled"] and sandbox["failIfUnavailable"])
        self.assertFalse(sandbox["allowUnsandboxedCommands"])
        self.assertEqual(sandbox["network"]["allowedDomains"], [])
        self.assertTrue(sandbox["network"]["strictAllowlist"])
        self.assertEqual({(e["name"], e["mode"]) for e in sandbox["credentials"]["envVars"]},
                         {(k, "deny") for k in boundary.AUTH})
        self.assertIn("/proc/*/environ", sandbox["filesystem"]["denyRead"])
        self.assertNotIn("/proc", sandbox["filesystem"]["denyRead"])
        boundary.protect_cli_proc(data)
        self.assertIn(f"/proc/{os.getpid()}", sandbox["filesystem"]["denyRead"])
        self.assertIn(f"Read(//proc/{os.getpid()}/**)", data["permissions"]["deny"])
        self.assertNotIn("Read(//proc/**)", data["permissions"]["deny"])
        self.assertTrue(data["permissions"]["blockReadsOutsideWorkingDirectories"])
        self.assertIn({"path": "~/.claude/.credentials.json", "mode": "deny"},
                      sandbox["credentials"]["files"])
        args = SimpleNamespace(smoke=False, access="read-only", model="sonnet")
        cmd = boundary.provider_args(profile(), args, "/opt/claude", data)
        self.assertEqual(cmd[cmd.index("--tools") + 1], "Read")
        self.assertEqual(cmd[cmd.index("--setting-sources") + 1], "")
        self.assertEqual(boundary.cli_env("/home/agent", True)["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"], "1")
        self.assertFalse(set(boundary.cli_env("/home/agent", True)) & boundary.AUTH)

    def test_fake_api_requires_the_bound_nodes_test_stand_declaration(self):
        endpoint = boundary.HERE.with_name("ai-link-claude-linux-task.json")
        declaration = Path("/etc/ai-link/node-execution-capabilities/office.claude.resources.json")
        files = {endpoint: {"host_id": "office", "provider": "claude"}}

        def read(path):
            if path not in files:
                raise FileNotFoundError(path)
            return files[path]

        with mock.patch.object(boundary, "root_file", read):
            self.assertFalse(boundary.fake_api_enabled(None))
            files[declaration] = {"min_mem_available_mib": 256}
            self.assertFalse(boundary.fake_api_enabled(None))
            for invalid in ({}, {"min_mem_available_mib": 255}, {"min_mem_available_mib": "256"}):
                files[declaration] = {"fake_api": True, **invalid}
                with self.assertRaisesRegex(ValueError, "dedicated test stand"):
                    boundary.fake_api_enabled(None)
            files[declaration] = {"fake_api": True, "min_mem_available_mib": 256}
            self.assertTrue(boundary.fake_api_enabled(None))
            with self.assertRaisesRegex(ValueError, "dedicated test stand"):
                boundary.fake_api_enabled(object())
        boundary.check_fake_api_profile(profile())
        for changes in ({"command_network": ["example.com"]}, {"outer": "none"},
                        {"credentials": "visible"}, {"cli_network": ["api.anthropic.com"]}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "strict network isolation"):
                boundary.check_fake_api_profile(profile(**changes))

    def test_bwrap_mounts_do_not_expose_host_services(self):
        with mock.patch.object(boundary, "settings", return_value={}):
            cmd = boundary.isolated(Path("/attempt"), Path("/usr/bin/mock-cli"), profile(),
                    SimpleNamespace(access="workspace-write", smoke=False, model="sonnet"), None, "/socket")
        binds = [(cmd[i], cmd[i+1], cmd[i+2]) for i in range(len(cmd)) if cmd[i] in ("--bind", "--ro-bind")]
        self.assertEqual([b for b in binds if b[0] == "--bind"], [("--bind", "/attempt", "/workspace")])
        self.assertFalse({"/", "/var", "/run", "/home", "/etc", "/dev", "/proc", "/tmp"} & {b[1] for b in binds})
        self.assertIn("--unshare-all", cmd)
        self.assertIn("--clearenv", cmd)
        self.assertNotIn(boundary.PROBE_PATH, cmd)

    def test_smoke_uses_real_bash_and_does_not_give_the_model_the_reply(self):
        args = SimpleNamespace(access="read-only", smoke=True, model="pinned")
        template = json.loads(boundary.SETTINGS.read_text())
        with mock.patch.object(boundary, "settings", return_value=template):
            mounted = boundary.isolated(Path("/empty"), Path("/usr/bin/mock-cli"), profile(), args, None, "/socket")
        i = mounted.index("/workspace/marshal-probe.py")
        self.assertGreater(i, mounted.index("/workspace"))
        self.assertEqual(mounted[i-2:i], ["--ro-bind", str(boundary.HERE)])
        self.assertIn("/workspace/marshal-probe.py _probe", boundary.PROBE_COMMAND)
        for mode in ("default", "acceptEdits", "dontAsk", "bypassPermissions"):
            with self.subTest(mode=mode):
                cmd = boundary.provider_args(profile(permission_mode=mode), args, "/opt/claude", template)
                self.assertEqual(cmd[cmd.index("--permission-mode") + 1], mode)
                self.assertEqual(cmd[cmd.index("--allowedTools") + 1],
                                 f"Bash({boundary.PROBE_COMMAND}),Read(//workspace/login-check),"
                                 "Read(//workspace/process-check),Read(//workspace/read-check)")
                self.assertIn("--max-turns", cmd)
        cmd = boundary.provider_args(profile(credentials="visible"), args, "/opt/claude", template)
        self.assertEqual(cmd[cmd.index("--tools") + 1], "Bash")
        self.assertNotIn("AI_LINK_PROBE_REPLY", boundary.PROBE_PROMPT)
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "smoke-only"}, clear=True):
            with self.assertRaisesRegex(ValueError, "inherited provider credentials"):
                boundary.tool_probe()

    def test_check_exercises_nested_namespaces(self):
        with mock.patch.object(boundary.sys, "argv",
                               ["boundary", "check", "--profile", json.dumps(profile())]), \
             mock.patch.object(boundary, "fake_api_enabled", return_value=False), \
             mock.patch.object(boundary, "check_nested_boundary", side_effect=OSError) as check:
            with self.assertRaises(OSError):
                boundary.main()
        check.assert_called_once_with(nested=True)
        with mock.patch.object(os, "access", return_value=True), mock.patch.object(subprocess, "run") as run:
            boundary.check_nested_boundary(nested=True)
        for opt in ("--unshare-user", "--unshare-net", "--unshare-pid"):
            self.assertEqual(run.call_args.args[0].count(opt), 2)

    def test_check_without_outer_exercises_inner_once(self):
        for inner in ("strict", "relaxed"):
            p = profile(outer="none", cli_network="full", inner=inner)
            with self.subTest(inner=inner), mock.patch.object(boundary.sys, "argv",
                    ["boundary", "check", "--profile", json.dumps(p)]), \
                    mock.patch.object(boundary, "fake_api_enabled", return_value=False), \
                    mock.patch.object(boundary, "check_nested_boundary") as check:
                self.assertEqual(boundary.main(), 0)
                check.assert_called_once_with(nested=False)

    def test_pid_namespace_evidence_is_required(self):
        for failure in (FileNotFoundError, PermissionError):
            with mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch.object(Path, "open", side_effect=FileNotFoundError), \
                 mock.patch.object(os, "readlink", side_effect=failure):
                with self.assertRaises(failure):
                    boundary.tool_probe()

    def test_procfs_must_start_at_tool_namespace(self):
        links = {"/proc/self/ns/pid": "pid:[2]", "/proc/self": "7"}
        with mock.patch.dict(os.environ, AI_LINK_PROBE_PID_NS="pid:[1]"), \
             mock.patch.object(os, "readlink", side_effect=links.__getitem__), \
             mock.patch.object(os, "getpid", return_value=7), \
             mock.patch.object(Path, "read_bytes", return_value=b"NStgid:\t7\n") as status:
            boundary.check_tool_namespace()
            for row in (b"", b"NStgid: 8", b"NStgid: 7 7", b"NStgid: 7\nNStgid: 7"):
                status.return_value = row
                with self.assertRaisesRegex(ValueError, "foreign procfs"):
                    boundary.check_tool_namespace()
            status.return_value = b"NStgid: 7"
            links["/proc/self/ns/pid"] = "pid:[1]"
            with self.assertRaisesRegex(ValueError, "shares CLI"):
                boundary.check_tool_namespace()

    def test_source_selection_rejects_ambiguous_credentials(self):
        with mock.patch.object(boundary, "root_file", return_value={k: "fixture" for k in boundary.AUTH}):
            with self.assertRaisesRegex(ValueError, "invalid credential"):
                boundary.credential()
        for name in boundary.AUTH:
            with mock.patch.object(boundary, "root_file", return_value={name: "fixture"}):
                self.assertEqual(boundary.credential(), {name: "fixture"})
        with mock.patch.object(boundary, "root_file", side_effect=FileNotFoundError):
            self.assertEqual(boundary.credential(), {})

    def test_cancel_stops_specific_scope_and_closes_proxy_process(self):
        proc = mock.MagicMock()
        proc.pid = 123
        proc.wait.return_value = -9
        with mock.patch.object(subprocess, "Popen") as popen, \
             mock.patch.object(subprocess, "run") as stop, \
             mock.patch.object(os, "pidfd_open", create=True, return_value=11), \
             mock.patch.object(os, "close"), \
             mock.patch.object(boundary.select, "select", side_effect=[([], [], []), ([10], [], [])]):
            popen.return_value.__enter__.return_value = proc
            stop.return_value.returncode = 0
            self.assertEqual(boundary.guarded_scope(SimpleNamespace(profile=profile()), 10), -9)
        proc.kill.assert_called_once_with()
        cmd = popen.call_args.args[0]
        scope = cmd[cmd.index("--unit") + 1]
        self.assertRegex(scope, r"^ai-link-claude-[0-9a-f]{32}\.scope$")
        self.assertEqual(stop.call_args.args[0], ["/usr/bin/systemctl", "--user", "stop", scope])
        self.assertTrue(popen.call_args.kwargs["close_fds"])

    def test_return_scope_enforces_limits_and_monitors_owner(self):
        args = SimpleNamespace(profile=profile())
        with mock.patch.object(subprocess, "Popen") as popen, \
             mock.patch.object(boundary, "stop_scope") as stop, \
             mock.patch.dict(os.environ, {"AI_LINK_SCOPE_PARENT": "123"}), \
             mock.patch.object(os, "pidfd_open", create=True, return_value=11), \
             mock.patch.object(os, "close"), \
             mock.patch.object(boundary.select, "select", side_effect=[([], [], []), ([10], [], [])]):
            child = popen.return_value.__enter__.return_value
            child.wait.return_value = -9
            self.assertEqual(boundary.guarded_scope(args, 10, phase="_return", deadline=321), -9)
            cmd = popen.call_args.args[0]
            self.assertIn("_return", cmd)
            for limit in ("RuntimeMaxSec=120", "CPUQuota=100%", "MemoryMax=1536M", "TasksMax=64"):
                self.assertIn(limit, cmd)
            self.assertEqual(popen.call_args.kwargs["env"]["AI_LINK_SCOPE_PARENT"], "123")
            self.assertEqual(popen.call_args.kwargs["env"]["AI_LINK_RETURN_DEADLINE"], "321")
            child.kill.assert_called_once()
            stop.assert_called_once_with(cmd[cmd.index("--unit") + 1])

    @unittest.skipUnless(os.path.exists("/usr/bin/bwrap"), "Linux user namespaces and bwrap required")
    def test_real_namespace(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as setup:
            tree = Path(tmp, "tree")
            tree.mkdir()
            path = str(Path(tmp, "socket"))
            setup.bind(path)
            with mock.patch.object(boundary, "settings", return_value={}):
                cmd = boundary.isolated(tree, "/usr/bin/true", profile(),
                        SimpleNamespace(access="workspace-write", smoke=False, model="test"), None, path)
            probe = """
import os, pathlib, socket
p = pathlib.Path('/workspace/probe')
p.touch()
assert not pathlib.Path('/run/dbus/system_bus_socket').exists()
assert not pathlib.Path('/run/user').exists()
try:
    pathlib.Path('/usr/bin/probe').touch(exist_ok=False)
except OSError:
    pass
else:
    raise AssertionError('runtime writable')
s = socket.socket()
assert s.connect_ex(('192.0.2.1', 443)) != 0
"""
            subprocess.run([*cmd[:cmd.index("--")+1], "/usr/bin/python3", "-I", "-c", probe],
                           check=True, timeout=15)
            self.assertTrue((tree / "probe").is_file())


class Proxy(unittest.IsolatedAsyncioTestCase):
    async def test_shared_launch_ends_if_service_scope_dies(self):
        cancelled = asyncio.Event()

        async def launch(*args, **kwargs):
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        sender, owner = socket.socketpair()
        with owner, sender, mock.patch.object(boundary, "supervise", launch):
            sender.close()
            with self.assertRaisesRegex(InterruptedError, "scope owner exited"):
                await asyncio.wait_for(boundary.shared_supervise(owner, SimpleNamespace(profile=profile()), "/login"), 2)
        self.assertTrue(cancelled.is_set())

    def test_command_and_cli_listeners_have_independent_allowlists(self):
        relaxed = profile(inner="relaxed", inner_domains=["packages.example.com"],
                          command_network=["packages.example.com"])
        boundary.validate(relaxed)
        args = SimpleNamespace(api_host=["api.anthropic.com"], login_host=["platform.claude.com"])
        for login in (None, "/private/attempt"):
            with self.subTest(login=login):
                cli, commands = boundary.proxy_policies(args, relaxed, login)
                self.assertEqual(commands, {"packages.example.com"})
                self.assertEqual(cli, set(args.api_host + (args.login_host if login else [])))

    async def test_denied_authority_never_opens_upstream(self):
        async def handle(reader, writer):
            await boundary.tunnel(reader, writer, {"api.example.com"})

        async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
            reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
            with mock.patch.object(asyncio, "open_connection", side_effect=AssertionError("opened upstream")):
                writer.write(b"CONNECT denied.example:443 HTTP/1.1\r\n\r\n")
                await writer.drain()
                self.assertIn(b"403 Forbidden", await asyncio.wait_for(reader.read(), 3))
            writer.close()
            await writer.wait_closed()

    async def test_open_tunnel_refuses_node_local_addresses(self):
        async def handle(reader, writer):
            await boundary.tunnel(reader, writer, boundary.ANY_HOST)

        async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
            for request in (b"CONNECT 127.0.0.1:22 HTTP/1.1", b"CONNECT localhost:443 HTTP/1.1",
                            b"CONNECT 169.254.169.254:80 HTTP/1.1", b"GET http://[::1]:8080/ HTTP/1.1",
                            b"CONNECT [::ffff:127.0.0.1]:22 HTTP/1.1", b"CONNECT [::ffff:169.254.169.254]:80 HTTP/1.1",
                            b"CONNECT 10.0.0.1:443 HTTP/1.1", b"CONNECT 192.168.1.1:80 HTTP/1.1",
                            b"CONNECT 100.64.0.1:443 HTTP/1.1", b"CONNECT example.com:0 HTTP/1.1"):
                with self.subTest(request=request):
                    reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
                    with mock.patch.object(asyncio, "open_connection", side_effect=AssertionError("opened")):
                        writer.write(request + b"\r\n\r\n")
                        await writer.drain()
                        self.assertIn(b"403 Forbidden", await asyncio.wait_for(reader.read(), 5))
                    writer.close()
                    await writer.wait_closed()

    def test_internet_address_refuses_the_nodes_own_public_address(self):
        self.assertEqual(boundary.internet_address("93.184.215.14"), "93.184.215.14")
        self.assertEqual(boundary.internet_address("::ffff:93.184.215.14"), "93.184.215.14")
        with mock.patch.object(boundary.socket.socket, "bind", return_value=None):
            self.assertIsNone(boundary.internet_address("93.184.215.14"))  # assigned to this node

    async def test_open_tunnel_connects_any_public_host_and_port(self):
        upstream_seen = []

        async def upstream(reader, writer):
            upstream_seen.append(await reader.read(100))
            writer.write(b"pong")
            await writer.drain()
            writer.close()

        async def handle(reader, writer):
            await boundary.tunnel(reader, writer, boundary.ANY_HOST)

        async with await asyncio.start_server(upstream, "127.0.0.1", 0) as target, \
                await asyncio.start_server(handle, "127.0.0.1", 0) as proxy:
            port = target.sockets[0].getsockname()[1]
            with mock.patch.object(boundary, "public_address", return_value="127.0.0.1") as resolve:
                for request, reply in ((b"CONNECT example.com:%d HTTP/1.1" % port, b"200 Connection established"),
                                       (b"GET http://example.org:%d/x HTTP/1.1" % port, b"pong")):
                    reader, writer = await asyncio.open_connection(*proxy.sockets[0].getsockname()[:2])
                    writer.write(request + b"\r\nHost: x\r\n\r\n")
                    if b"CONNECT" in request:
                        writer.write(b"ping")
                    await writer.drain()
                    writer.write_eof()
                    data = await asyncio.wait_for(reader.read(), 5)
                    self.assertIn(reply, data)
                    writer.close()
            self.assertEqual([c.args for c in resolve.call_args_list], [("example.com", port), ("example.org", port)])
        self.assertTrue(upstream_seen[1].startswith(b"GET http://example.org"))


class FakeApi(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("fake_api", HERE / "claude-fake-api.py")
        self.stub = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.stub)

    async def test_loopback_serves_messages_and_refuses_proxy_requests(self):
        server = await asyncio.start_server(self.stub.serve, "127.0.0.1", 0)
        async with server:
            address = server.sockets[0].getsockname()
            self.assertEqual(address[0], "127.0.0.1")

            async def request(head, body=b""):
                reader, writer = await asyncio.open_connection(*address)
                try:
                    writer.write(head + b"\r\n\r\n" + body)
                    await writer.drain()
                    return await asyncio.wait_for(reader.read(), 3)
                finally:
                    writer.close()
                    await writer.wait_closed()

            with mock.patch.object(self.stub.asyncio, "open_connection", wraps=asyncio.open_connection) as dial:
                response = await request(b"CONNECT api.anthropic.com:443 HTTP/1.1")
                self.assertIn(b"404 Not Found", response)
                self.assertEqual(dial.call_count, 1)
            payload = json.dumps({"model": "claude-opus-5-5", "stream": True, "tools": [{"name": "Read"}],
                                  "messages": [{"role": "user", "content": "MARSHAL_FAKE_API_READ"}]}).encode()
            target = f"POST /v1/messages?beta=true HTTP/1.1\r\nContent-Length: {len(payload)}"
            self.assertIn(b"401 Unauthorized", await request(target.encode(), payload))
            response = await request(f"{target}\r\nx-api-key: {self.stub.PLACEHOLDER}".encode(), payload)
            self.assertIn(b"200 OK", response)
            self.assertIn(b"event: message_stop", response)
            self.assertIn(self.stub.FIXTURE.encode(), response)

    def test_network_script_runs_both_commands_and_reports_their_output(self):
        tools = [{"name": "Bash"}]
        user = {"role": "user", "content": "MARSHAL_FAKE_API_NET"}
        first = self.stub.script({"tools": tools, "messages": [user]})
        self.assertEqual(first["input"]["command"], self.stub.NET_COMMAND)
        call = lambda block: {"role": "assistant", "content": [block]}
        result = lambda block, out, err=False: {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": block["id"], "is_error": err,
             "content": [{"type": "text", "text": out}]}]}
        messages = [user, call(first), result(first, "status 200")]
        second = self.stub.script({"tools": tools, "messages": messages})
        self.assertEqual(second["input"]["command"], self.stub.SECRET_COMMAND)
        messages += [call(second), result(second, "Permission denied", True)]
        final = self.stub.script({"tools": tools, "messages": messages})
        self.assertEqual(final["text"], "network: status 200\nsign-in: Permission denied")

    def test_smoke_requires_bash_and_read_results_and_both_denials(self):
        probe = boundary.PROBE_COMMAND, boundary.READ_PROBES, boundary.READ_CONTROL
        api_request = {"model": "claude-opus-5-5", "tools": [{"name": "Read"}, {"name": "Bash"}],
                       "messages": [{"role": "user", "content": "probe"}]}
        for path, content, denied in ((None, "a" * 16, False), (probe[1][0], "denied", True),
                                      (probe[1][1], "denied", True), (probe[2], "1\t" + "b" * 16, False)):
            block, = self.stub.message(api_request, probe)["content"]
            if path is None:
                self.assertEqual(block["input"]["command"], probe[0])
            else:
                self.assertEqual(block["input"]["file_path"], path)
            api_request["messages"].extend([
                {"role": "assistant", "content": [block]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": block["id"],
                                              "content": content, "is_error": denied}]}])
        self.assertEqual(self.stub.message(api_request, probe)["content"],
                         [{"type": "text", "text": "a" * 16 + "b" * 16}])
        api_request["messages"][4]["content"][0]["is_error"] = False
        with self.assertRaisesRegex(ValueError, "tool outcome"):
            self.stub.message(api_request, probe)

    @unittest.skipUnless(os.environ.get("MARSHAL_PINNED_CLAUDE_TEST_BIN"), "pinned Claude CLI path not provided")
    async def test_pinned_claude_reads_edits_and_commits_through_the_local_api(self):
        binary = os.environ["MARSHAL_PINNED_CLAUDE_TEST_BIN"]
        self.assertEqual(subprocess.check_output([binary, "--version"], text=True).strip(),
                         "2.1.337 (Claude Code)")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp, "home")
            home.mkdir()
            tree = Path(tmp, "repo").resolve()
            tree.mkdir()
            fixture = tree / "marshal-fake-api.txt"
            fixture.write_text(self.stub.ORIGINAL + "\n")
            self.stub.FIXTURE = str(fixture)
            env = boundary.cli_env(home, True)
            env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=tree, env=env, text=True)

            git("init", "-q")
            git("add", fixture.name)
            git("commit", "-qm", "Add test fixture")
            initial = git("rev-parse", "HEAD")
            async with await asyncio.start_server(self.stub.serve, "127.0.0.1", 0) as server:
                port = server.sockets[0].getsockname()[1]
                env.update(ANTHROPIC_BASE_URL=f"http://127.0.0.1:{port}", ANTHROPIC_API_KEY=self.stub.PLACEHOLDER,
                           NO_PROXY="127.0.0.1")
                for action, access in (("READ", "read-only"), ("EDIT", "workspace-write")):
                    args = SimpleNamespace(smoke=False, model="claude-opus-5-5", access=access)
                    data = json.loads(boundary.SETTINGS.read_text())
                    # Exercise the CLI and HTTP exchange without the Linux-only namespaces.
                    data["sandbox"]["enabled"] = False
                    command = boundary.provider_args(profile(), args, binary, data)
                    proc = await asyncio.create_subprocess_exec(*command, cwd=tree, env=env,
                        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE)
                    try:
                        stdout, stderr = await asyncio.wait_for(proc.communicate(
                            f"MARSHAL_FAKE_API_{action}\n".encode()), 45)
                    finally:
                        if proc.returncode is None:
                            proc.kill()
                            await proc.wait()
                    self.assertEqual(proc.returncode, 0, (stdout, stderr))
                    result = json.loads(stdout)
                    self.assertEqual(set(result["modelUsage"]), {args.model})
                    self.assertFalse(result["is_error"])
                    if action == "READ":
                        self.assertEqual(result["result"], self.stub.ORIGINAL)
                        self.assertEqual(git("rev-parse", "HEAD"), initial)
            self.assertEqual(git("rev-parse", "HEAD^"), initial)
            self.assertEqual(git("diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD").strip(), fixture.name)
            self.assertEqual(fixture.read_text(), self.stub.EDITED + "\n")
            self.assertEqual(git("status", "--porcelain"), "")


if __name__ == "__main__":
    unittest.main()
