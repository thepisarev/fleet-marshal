from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock


GATE_PATH = Path(__file__).with_name("worker-ssh-gate")


def load_gate():
    loader = importlib.machinery.SourceFileLoader("pro_worker_gate", str(GATE_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def write_cache_shim(path, cache=GATE_PATH.with_name("worker-cache"), prelude=""):
    """Run the real cache helper with its account home redirected to $HOME."""
    path.write_text(f'#!{sys.executable}\nimport os, pwd, runpy, time, types\n'
                    'pwd.getpwuid = lambda uid: types.SimpleNamespace(pw_dir=os.environ["HOME"])\n'
                    + prelude + f'runpy.run_path({str(cache)!r}, run_name="__main__")\n')
    path.chmod(0o755)


def host_process_test(test):
    test.requires_system_processes = True
    return unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
        "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox")(test)


class ProWorkerGateTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = str(Path(temporary.name).resolve())
        self.gate = load_gate()
        self.gate.PROJECT_ROOT = root + "/projects"

    def receiver_argv(self, compressed=False):
        """Capture the real rsync wire command without SSH or a live worker."""
        rsync = shutil.which('rsync')
        self.assertIsNotNone(rsync, 'real rsync 3.2+ required')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'source'
            source.mkdir()
            capture = root / 'capture'
            capture.write_text(f'#!{sys.executable}\nimport json, os, sys\n'
                               'with open(os.environ["RSYNC_CAPTURE"], "w") as output:\n'
                               '    json.dump(sys.argv[2:], output)\n')
            capture.chmod(0o755)
            output = root / 'argv.json'
            completed = subprocess.run(
                [rsync, '-a', '--delete', *(['-z'] if compressed else []),
                 '-e', str(capture), str(source) + '/',
                 f'fixture:{self.gate.PROJECT_ROOT}/demo/'],
                env=dict(os.environ, RSYNC_CAPTURE=str(output)),
                capture_output=True, text=True, timeout=20)
            # The capture transport exits instead of starting a receiver.
            self.assertNotEqual(completed.returncode, 0)
            self.assertTrue(output.exists(), completed.stderr)
            return json.loads(output.read_text())

    def test_health_is_forwarded_exactly(self) -> None:
        command = f"{self.gate.DISPATCH} health"
        with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": command}, clear=False):
            with mock.patch.object(
                self.gate.os, "execv", side_effect=SystemExit(0)
            ) as execv:
                with self.assertRaisesRegex(SystemExit, "0"):
                    self.gate.main()
        execv.assert_called_once_with(self.gate.DISPATCH, [self.gate.DISPATCH, "health"])

    def test_ssh_environment_cannot_replace_dispatch_or_pass_configuration_to_children(self):
        injected = {
            "AI_LINK_WORKER_DISPATCH": "/tmp/wrong-dispatch",
            "AI_LINK_WORKER_CACHE": "/tmp/wrong-cache",
            "AI_LINK_WORKER_SOURCE_ROOTS": '["/tmp"]',
            "AI_LINK_PROVIDER_CAPACITY_ROOT": "/tmp/wrong-pool",
            "BASH_ENV": "/tmp/wrong-init",
        }
        with mock.patch.dict(os.environ, injected):
            gate = load_gate()
            self.assertNotEqual(gate.DISPATCH, injected["AI_LINK_WORKER_DISPATCH"])
            os.environ["SSH_ORIGINAL_COMMAND"] = shlex.join([gate.DISPATCH, "health"])
            def inspect(path, argv):
                self.assertEqual(argv, [gate.DISPATCH, "health"])
                self.assertEqual(path, gate.DISPATCH)
                self.assertTrue(injected.keys().isdisjoint(os.environ))
                raise SystemExit(0)
            with mock.patch.object(gate.os, "execv", side_effect=inspect) as execute:
                with self.assertRaisesRegex(SystemExit, "0"):
                    gate.main()
                execute.assert_called_once()

    def test_prepare_forwards_source_identity_without_shell(self) -> None:
        argv = [self.gate.DISPATCH, "prepare", "demo-source-123", "eyJzY2hlbWEiOjF9"]
        with mock.patch.dict(os.environ, SSH_ORIGINAL_COMMAND=" ".join(argv)):
            with mock.patch.object(self.gate.os, "execv", side_effect=SystemExit(0)) as execute:
                with self.assertRaisesRegex(SystemExit, "0"):
                    self.gate.main()
        execute.assert_called_once_with(self.gate.DISPATCH, argv)

    def test_prepare_rejects_missing_extra_and_shell_operands(self) -> None:
        for tail in ("demo", "demo ''", "demo e30= extra", "../escape e30=",
                     "demo 'e30=;id'", "demo '$(id)'", "demo e30=; id"):
            with self.subTest(tail=tail), mock.patch.dict(
                os.environ, SSH_ORIGINAL_COMMAND=f"{self.gate.DISPATCH} prepare {tail}"
            ), mock.patch.object(self.gate.os, "execv") as execute:
                with self.assertRaisesRegex(SystemExit, "126"):
                    self.gate.main()
                execute.assert_not_called()

    def test_global_status_is_forwarded_exactly(self) -> None:
        command = f"{self.gate.DISPATCH} status-all"
        with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": command}, clear=False):
            with mock.patch.object(
                self.gate.os, "execv", side_effect=SystemExit(0)
            ) as execv:
                with self.assertRaisesRegex(SystemExit, "0"):
                    self.gate.main()
        execv.assert_called_once_with(
            self.gate.DISPATCH, [self.gate.DISPATCH, "status-all"]
        )

    def test_review_and_review_astra_are_forwarded_with_exactly_three_argv(self) -> None:
        for action in ("review", "review-astra"):
            with self.subTest(action=action):
                command = f"{self.gate.DISPATCH} {action} demo"
                with mock.patch.dict(
                    os.environ, {"SSH_ORIGINAL_COMMAND": command}, clear=False
                ):
                    with mock.patch.object(
                        self.gate.os, "execv", side_effect=SystemExit(0)
                    ) as execv:
                        with self.assertRaisesRegex(SystemExit, "0"):
                            self.gate.main()
                execv.assert_called_once_with(
                    self.gate.DISPATCH, [self.gate.DISPATCH, action, "demo"]
                )

    def test_runtime_budget_is_numeric_bounded_and_forwarded(self):
        for action, tail in (("run", "e30="), ("review", ""), ("review-astra", "")):
            for budget in ("1", "2640", "2700"):
                argv = [self.gate.DISPATCH, action, "demo", *([tail] if tail else []), budget]
                with (mock.patch.dict(os.environ, SSH_ORIGINAL_COMMAND=" ".join(argv)),
                      mock.patch.object(self.gate.os, "execv", side_effect=SystemExit(0)) as execute):
                    with self.assertRaisesRegex(SystemExit, "0"):
                        self.gate.main()
                execute.assert_called_once_with(self.gate.DISPATCH, argv)
            for budget in ("0", "2701", "-1", "1.5", "NaN", "99999999", "--budget"):
                argv = [self.gate.DISPATCH, action, "demo", *([tail] if tail else []), budget]
                with (mock.patch.dict(os.environ, SSH_ORIGINAL_COMMAND=" ".join(argv)),
                      mock.patch.object(self.gate.os, "execv") as execute):
                    with self.assertRaisesRegex(SystemExit, "126"):
                        self.gate.main()
                execute.assert_not_called()

    def test_review_astra_refuses_any_extra_operand(self) -> None:
        for extra in ("--astra", "gpt-6-astra", "x"):
            with self.subTest(extra=extra):
                command = f"{self.gate.DISPATCH} review-astra demo {extra}"
                with mock.patch.dict(
                    os.environ, {"SSH_ORIGINAL_COMMAND": command}, clear=False
                ):
                    with self.assertRaisesRegex(SystemExit, "126"):
                        self.gate.main()

    def test_arbitrary_command_is_rejected(self) -> None:
        with mock.patch.dict(
            os.environ, {"SSH_ORIGINAL_COMMAND": "bash -c id"}, clear=False
        ):
            with self.assertRaisesRegex(SystemExit, "126"):
                self.gate.main()

    def test_sender_mode_is_rejected(self) -> None:
        argv = self.receiver_argv()
        argv.insert(2, '--sender')
        command = shlex.join(argv)
        with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": command}, clear=False):
            with self.assertRaisesRegex(SystemExit, "126"):
                self.gate.main()

    def test_expected_receiver_is_forwarded_through_sandbox(self) -> None:
        for compressed in (False, True):
            argv = self.receiver_argv(compressed)
            with (self.subTest(compressed=compressed),
                  mock.patch.dict(os.environ, SSH_ORIGINAL_COMMAND=shlex.join(argv)),
                  mock.patch.object(self.gate.os, 'chdir') as chdir,
                  mock.patch.object(self.gate.os, 'execv', side_effect=SystemExit(0)) as execv):
                with self.assertRaisesRegex(SystemExit, '0'):
                    self.gate.main()
                self.assertEqual(execv.call_args.args[0], self.gate.CACHE)
                self.assertEqual(execv.call_args.args[1][:3], [self.gate.CACHE, 'wrap-rsync', 'demo'])
                self.assertEqual(execv.call_args.args[1][3:], [
                    '/usr/bin/sandbox-exec', '-D', f'WORKDIR={self.gate.PROJECT_ROOT}/demo',
                    '-f', self.gate.SANDBOX, self.gate.RSYNC, *argv[1:]])
                chdir.assert_not_called()  # child enters cwd under its mirror lock

    def test_receiver_rejects_variations_of_real_client_argv(self):
        for compressed in (False, True):
            argv = self.receiver_argv(compressed)
            variants = [
                argv[:2] + [argv[2] + letter] + argv[3:]
                for letter in ('L', 'H', 'A', 'X', 'v', 'z')
            ] + [
                argv[:2] + ['--sender'] + argv[2:],
                argv[:3] + ['--compress-choice=zlib'] + argv[3:],
                argv[:3] + ['--delete-excluded'] + argv[4:],
                argv[:2] + argv[3:],  # missing server options
                argv[:3] + argv[4:],  # missing --delete
                argv[:3] + [argv[2]] + argv[3:],
                argv[:4] + ['--delete'] + argv[4:],
                argv[:-1] + [f'{self.gate.PROJECT_ROOT}/../escape/'],
                argv[:-1] + [f'{self.gate.PROJECT_ROOT}/demo/sub/'],
                argv + ['extra'],
            ]
            for altered in variants:
                with (self.subTest(argv=altered),
                      mock.patch.dict(os.environ, SSH_ORIGINAL_COMMAND=shlex.join(altered)),
                      mock.patch.object(self.gate.os, 'execv') as execute):
                    with self.assertRaisesRegex(SystemExit, '126'):
                        self.gate.main()
                    execute.assert_not_called()

    def test_sandbox_command_binds_workdir_before_loading_profile(self) -> None:
        workdir = f"{self.gate.PROJECT_ROOT}/fixture"
        argv = self.gate.sandbox_command(workdir, ["/usr/bin/true"])
        self.assertEqual(
            argv,
            [
                "/usr/bin/sandbox-exec",
                "-D",
                f"WORKDIR={workdir}",
                "-f",
                self.gate.SANDBOX,
                "/usr/bin/true",
            ],
        )

    def sandbox_profile(self, directory: Path) -> Path:
        configured = os.environ.get("AI_LINK_TEST_WORKER_PROFILE")
        if configured:
            return Path(configured)
        profile = directory / "worker.sb"
        profile.write_text('(version 1)\n(deny default)\n(allow process*)\n'
                           '(allow file-read* (subpath "/usr") (subpath "/System")'
                           ' (subpath (param "WORKDIR")))\n', encoding="utf-8")
        return profile

    def test_partner_prepare_requires_a_configured_source(self) -> None:
        for path, roots, accepted in (
            ("/srv/source/repo", '["/srv/source"]', True),
            ("/srv/source-other/repo", '["/srv/source"]', False),
            ("/srv/source/../repo", '["/srv/source"]', False),
            ("/srv/source/repo", "[]", False),
            ("/srv/source/repo", '["/"]', False),
        ):
            packet = base64.b64encode(json.dumps({"canonical_path": path}).encode()).decode()
            argv = [self.gate.DISPATCH, "prepare", "p-fixture", packet]
            with (self.subTest(path=path, roots=roots),
                  mock.patch.dict(self.gate.PROFILE, partner_only_roots=json.loads(roots)),
                  mock.patch.dict(os.environ, SSH_ORIGINAL_COMMAND=shlex.join(argv),
                                  AI_LINK_WORKER_SOURCE_ROOTS='["/srv/source"]'),
                  mock.patch.object(self.gate.os, "execv", side_effect=SystemExit(0)) as execute):
                with self.assertRaisesRegex(SystemExit, "0" if accepted else "126"):
                    self.gate.main(["--partner"])
                if accepted:
                    execute.assert_called_once_with(self.gate.DISPATCH, argv)
                else:
                    execute.assert_not_called()

    @unittest.skipUnless(
        sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(),
        "requires macOS sandbox-exec",
    )
    @host_process_test
    def test_real_profile_compiles_with_bound_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            profile = self.sandbox_profile(Path(temporary))
            with mock.patch.object(
                self.gate, "SANDBOX", str(profile)
            ):
                completed = subprocess.run(
                    self.gate.sandbox_command(temporary, ["/usr/bin/true"]),
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    @unittest.skipUnless(
        sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(),
        "requires macOS sandbox-exec",
    )
    def test_real_profile_fails_closed_without_workdir_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            profile = self.sandbox_profile(Path(temporary))
            completed = subprocess.run(
                ["/usr/bin/sandbox-exec", "-f", str(profile), "/usr/bin/true"],
                check=False, capture_output=True, text=True, timeout=5,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("expected pattern, got boolean", completed.stderr)

    def test_target_cannot_escape_project_root(self) -> None:
        self.assertTrue(self.gate.valid_target(f"{self.gate.PROJECT_ROOT}/demo/"))
        self.assertFalse(self.gate.valid_target(f"{self.gate.PROJECT_ROOT}/../demo"))
        self.assertFalse(self.gate.valid_target(f"{self.gate.PROJECT_ROOT}/demo/sub"))

    def test_existing_symlink_target_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "projects"
            outside = Path(temporary) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "demo").symlink_to(outside, target_is_directory=True)
            with mock.patch.object(self.gate, "PROJECT_ROOT", str(root)):
                self.assertFalse(self.gate.valid_target(f"{root}/demo/"))


class ProWorkerDispatchTests(unittest.TestCase):
    def test_prepare_preserves_partner_only_source_restriction(self):
        source = GATE_PATH.with_name("worker-dispatch").read_text()
        identity = source.split("install_source_identity() {", 1)[1].split("\n}\n", 1)[0]
        script = 'set -e\ninstall_source_identity() {' + identity + '\n}\n' + '''
identity_root="$1/identities"
workdir="$1/mirror"
project="$2"
mkdir -p "$identity_root" "$workdir"
install_source_identity "$3"
'''
        for project, path, accepted in (
            ("demo", "/srv/general/repo", True),
            ("p-demo", "/srv/general/repo", True),
            ("p-demo", "/srv/partner/repo", True),
            ("demo", "/srv/partner/repo", False),
            ("p-demo", "/srv/partner-other/repo", False),
        ):
            with self.subTest(project=project, path=path), tempfile.TemporaryDirectory() as temporary:
                record = {"schema": 1, "canonical_path": path, "repo_slug": "fixture",
                          "source_hash": "0" * 64, "remote_name": project}
                encoded = base64.b64encode(json.dumps(record).encode()).decode()
                result = subprocess.run(
                    ["/bin/bash", "-c", script, "fixture", temporary, project, encoded],
                    env=dict(os.environ, AI_LINK_WORKER_SOURCE_ROOTS='["/srv/general"]',
                             AI_LINK_WORKER_PARTNER_ONLY_ROOTS='["/srv/partner"]'),
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0 if accepted else 64, result.stderr)
                target = Path(temporary) / "identities" / f"{project}.json"
                if accepted:
                    self.assertEqual(json.loads(target.read_text()), record)
                else:
                    self.assertFalse(target.exists())

    def test_prepare_combined_scan_keeps_cache_and_deletes_sensitive_entries(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve()
            root = home / ".local/share/ai-link-worker"
            workdir = root / "projects/demo"
            identities = root / "identities"
            identities.mkdir(parents=True)
            helpers = home / ".local/libexec"
            helpers.mkdir(parents=True)
            write_cache_shim(helpers / "ai-link-worker-cache")
            capacity = helpers / "ai-link-provider-capacity"
            capacity.write_text("#!/bin/sh\nexit 1\n")
            capacity.chmod(0o700)
            source_root = "/home/agent"
            identity = dict(schema=1, canonical_path=f"{source_root}/demo", repo_slug="demo",
                            source_hash="0" * 64, remote_name="demo")
            raw = json.dumps(identity, sort_keys=True, separators=(",", ":"))
            (identities / "demo.json").write_text(raw + "\n")
            kept = ["src/regular", ".env.example", ".worker/cache/.env", "node_modules/dep/.secrets/x"]
            removed = ["src/.env", "src/.secrets/x", ".git/config", ".claude/nested/x",
                       "node_modules/dep/.git/config", ".worker/cache/.claude/x"]
            for name in kept + removed:
                item = workdir / name
                item.parent.mkdir(parents=True, exist_ok=True)
                item.touch()
            result = subprocess.run(["/bin/bash", str(GATE_PATH.with_name("worker-dispatch")),
                                     "prepare", "demo", base64.b64encode(raw.encode()).decode()],
                                    env=dict(os.environ, HOME=str(home),
                                             AI_LINK_WORKER_SOURCE_ROOTS=json.dumps([source_root])),
                                    capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(all((workdir / name).is_file() for name in kept))
            self.assertTrue(all(not (workdir / name).exists() for name in removed))

    def test_cache_enters_rsync_cwd_with_lock_held(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve()
            root = home / ".local/share/ai-link-worker"
            workdir = root / "projects/demo"
            workdir.mkdir(parents=True)
            (root / "run").mkdir()
            shim = home / "ai-link-worker-cache"
            write_cache_shim(shim)
            start = str(time.time_ns())
            result = subprocess.run([str(shim), "wrap-rsync", "demo", sys.executable, "-c", '''
import fcntl, os
fd = int(os.environ['AI_LINK_WORKER_CACHE_FD'])
# Both helper generations must recognize the inherited lock.
assert os.environ['AI_LINK_WORKER_CACHE_WRAPPED'] == os.environ['PRO_WORKER_CACHE_WRAPPED'] == 'demo'
assert os.environ['PRO_WORKER_CACHE_FD'] == str(fd)
assert os.path.samestat(os.stat('.'), os.fstat(fd))
with_fd = os.open('.', os.O_RDONLY)
try:
    fcntl.flock(with_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print(os.getcwd())
else:
    raise SystemExit('project lock is missing')
'''], env=dict(os.environ, HOME=str(home), KZC_GATE_START_NS=start), capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str(workdir))
            self.assertRegex(result.stderr, r"\[heavy\] sync-gate=\d+\.\d{3}s")

    def test_full_pool_refuses_health_and_global_eligibility(self):
        source = GATE_PATH.with_name("worker-dispatch").read_text()
        health = source[source.index('worker_health() {'):]
        health = health.split('if [[ "${1:-}" == prune', 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = root / "capacity"
            helper.write_text('#!/bin/bash\nprintf "capacity=2 active=2 available=0\\n"\n')
            helper.chmod(0o755)
            prefix = (f'root="{root}"; capacity_helper="{helper}"; cache_helper=/usr/bin/true\n'
                      'sandbox_conforms() { :; }\n'
                      'df() { printf "header\\nfixture 100000 0 100000 0 fixture\\n"; }\n')
            for action in ("health", "status-all"):
                with self.subTest(action=action):
                    result = subprocess.run(["/bin/bash", "-c", prefix + health, "fixture", action],
                                            text=True, capture_output=True, timeout=30)
                    if action == "health":
                        self.assertEqual(result.returncode, 75, result.stderr)
                        self.assertIn("provider capacity busy", result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("eligible=no", result.stdout)
                        self.assertNotIn("eligible=yes", result.stdout)

    def test_health_does_not_run_cache_maintenance(self):
        source = GATE_PATH.with_name("worker-dispatch").read_text()
        health = source[source.index('worker_health() {'):]
        health = health.split('if [[ "${1:-}" == status-all', 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = root / "capacity"
            helper.write_text('#!/bin/bash\necho "capacity=2 active=0 available=2 queued=0 admitted=true"\n')
            helper.chmod(0o755)
            cache = root / "cache"
            cache.write_text(f'#!/bin/bash\ntouch "{root}/cache-called"\nexit 99\n')
            cache.chmod(0o755)
            prefix = (f'root="{root}"; capacity_helper="{helper}"; cache_helper="{cache}"\n'
                      'sandbox_conforms() { :; }\n'
                      'df() { printf "header\\nfixture 100000 0 100000 0 fixture\\n"; }\n')
            result = subprocess.run(["/bin/bash", "-c", prefix + health, "fixture", "health"],
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("healthy", result.stdout)
            combined = subprocess.run(["/bin/bash", "-ec", prefix + health + '\nprintf "%s\\n" "$*"',
                                       "fixture", "select-prepare", "demo", "e30="],
                                      text=True, capture_output=True, timeout=5)
            self.assertEqual(combined.returncode, 0, combined.stderr)
            self.assertEqual(combined.stdout.splitlines(), ["pro-checking", "pro-selected", "prepare demo e30="])
            helper.write_text('#!/bin/sh\nexit 75\n')
            busy = subprocess.run(["/bin/bash", "-ec", prefix + health, "fixture",
                                   "select-prepare", "demo", "e30="], text=True, capture_output=True, timeout=5)
            self.assertEqual(busy.returncode, 75, busy.stderr)
            self.assertEqual(busy.stdout.splitlines(), ["pro-checking"])
            self.assertFalse((root / "cache-called").exists())

    def test_cache_wrap_consumes_the_original_dispatch_budget(self):
        dispatch = GATE_PATH.with_name("worker-dispatch")
        cache = GATE_PATH.with_name("worker-cache")
        for delay, lookup, project, expected in ((30, 1, "demo", 0), (30, 1, "p-demo", 0),
                                                  (61, 1, "demo", 124), (0, 0, "demo", 75),
                                                  (0, 70, "demo", 70)):
            with self.subTest(delay=delay, lookup=lookup, project=project), tempfile.TemporaryDirectory() as temporary:
                home = Path(temporary)
                helpers = home / ".local/libexec"
                helpers.mkdir(parents=True)
                workdir = home / ".local/share/ai-link-worker/projects" / project
                workdir.mkdir(parents=True)
                scripts = {
                    "date": '#!/bin/bash\necho 1000\n',
                    "ai-link-provider-capacity": 'import os, sys\nfrom pathlib import Path\n'
                        'class CensusUnavailable(Exception): pass\n'
                        'def die(message, code):\n print(message, file=sys.stderr)\n raise SystemExit(code)\n'
                        'def lookup(*owners):\n Path(os.environ["LOOKUP"]).write_text("\\n".join(owners))\n'
                        ' code = int(os.environ["LOOKUP_RC"])\n'
                        ' if code == 70: raise CensusUnavailable("fixture census failed")\n'
                        ' return 123 if code == 0 else None\n',
                    "ai-link-worker-runner.py": '#!/bin/bash\n'
                        '[[ "$AI_LINK_WORKER_CACHE_WRAPPED" == "$PRO_WORKER_CACHE_WRAPPED" ]] || exit 71\n'
                        '[[ -n "$AI_LINK_WORKER_CACHE_FD" && "$AI_LINK_WORKER_CACHE_FD" == "$PRO_WORKER_CACHE_FD" ]] || exit 71\n'
                        '[[ "$KZC_WORKER_CLEANUP_ROOT" == "$AI_LINK_WORKER_CLEANUP_ROOT" ]] || exit 71\n'
                        'printf "%s\\n" "$@" "$KZC_WORKER_CLEANUP_ROOT" > "$OUTPUT"\n',
                }
                for name, body in scripts.items():
                    path = helpers / name
                    path.write_text(body)
                    path.chmod(0o755)
                write_cache_shim(helpers / "ai-link-worker-cache", cache,
                                 'time.time = lambda: 1000 + int(os.environ["DELAY"])\n')
                output = home / "output"
                calls = home / "lookup"
                started = str(time.time_ns())
                result = subprocess.run(["/bin/bash", str(dispatch), "run", project, "dHJ1ZQ==", "120"],
                    env={**os.environ, "HOME": str(home), "PATH": str(helpers) + ":" + os.environ["PATH"],
                         "DELAY": str(delay), "OUTPUT": str(output), "LOOKUP": str(calls), "LOOKUP_RC": str(lookup),
                         "KZC_GATE_START_NS": started, "KZC_GATE_PARSED_NS": started},
                    capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, expected, result.stderr)
                prefix = "partner:" if project.startswith("p-") else ""
                self.assertEqual(calls.read_text().splitlines(),
                                 [f"{prefix}heavy-worker:{project}", f"{prefix}heavy-review:{project}"])
                if expected == 0:
                    args = output.read_text().splitlines()
                    self.assertEqual(args[:2], ["--budget-seconds", "90"])
                    self.assertEqual(args[4:6], ["--capacity-owner", f"{prefix}heavy-worker:{project}"])
                    self.assertEqual(args[-3:], [str(workdir), str(workdir.parent.parent / "run" / f"{project}.pid"),
                                                 str(workdir)])
                    self.assertRegex(result.stderr, r"\[heavy\] gate-times parse=0\.000 dispatch=\d+\.\d{3} "
                                                    r"cache=\d+\.\d{3} idle=\d+\.\d{3}")
                else:
                    self.assertFalse(output.exists())

    def test_run_entering_already_wrapped_keeps_the_original_budget(self):
        # During installation an older cache generation may hold the project
        # lock and re-execute this dispatch for run. Both marker generations
        # must be honoured without a second lock and without a fresh budget.
        dispatch = GATE_PATH.with_name("worker-dispatch")
        for legacy, now, expected in ((False, 1030, 0), (False, 1061, 124),
                                      (True, 1030, 0), (True, 1061, 124)):
            with self.subTest(legacy=legacy, now=now), tempfile.TemporaryDirectory() as temporary:
                home = Path(temporary)
                helpers = home / ".local/libexec"
                helpers.mkdir(parents=True)
                project = home / ".local/share/ai-link-worker/projects/demo"
                project.mkdir(parents=True)
                scripts = {
                    "date": f'#!/bin/bash\necho {now}\n',
                    "ai-link-provider-capacity": '#!/bin/bash\nexit 1\n',
                    "ai-link-worker-cache": '#!/bin/bash\nexit 75\n',
                    "ai-link-worker-runner.py": '#!/bin/bash\n'
                        '[[ "$AI_LINK_WORKER_CACHE_WRAPPED:$AI_LINK_WORKER_CACHE_FD" == "demo:9" ]] || exit 70\n'
                        '[[ "$KZC_WORKER_CLEANUP_ROOT" == "$AI_LINK_WORKER_CLEANUP_ROOT" ]] || exit 70\n'
                        'printf "%s\\n" "$@" > "$OUTPUT"\n',
                }
                for name, body in scripts.items():
                    path = helpers / name
                    path.write_text(body)
                    path.chmod(0o755)
                marker = ({"PRO_WORKER_CACHE_WRAPPED": "demo", "PRO_WORKER_CACHE_FD": "9",
                           "PRO_WORKER_DEADLINE": "1120"} if legacy else
                          {"AI_LINK_WORKER_CACHE_WRAPPED": "demo", "AI_LINK_WORKER_CACHE_FD": "9",
                           "AI_LINK_WORKER_DEADLINE": "1120"})
                output = home / "output"
                env = {key: value for key, value in os.environ.items()
                       if not key.startswith(("AI_LINK_WORKER_", "PRO_WORKER_"))}
                result = subprocess.run(["/bin/bash", str(dispatch), "run", "demo", "dHJ1ZQ==", "120"],
                    env={**env, **marker, "HOME": str(home), "PATH": str(helpers) + ":" + os.environ["PATH"],
                         "OUTPUT": str(output)},
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected == 0:
                    self.assertEqual(output.read_text().splitlines()[:2], ["--budget-seconds", "90"])
                else:
                    self.assertFalse(output.exists())

    def test_stop_visits_all_owners_and_propagates_cleanup_failure(self):
        source = GATE_PATH.with_name("worker-dispatch").read_text()
        stop = source.split('  stop)\n', 1)[1].split('\n    ;;', 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = root / "capacity"
            calls = root / "calls"
            helper.write_text('#!/bin/bash\nprintf "%s %s\\n" "$1" "$2" >> "$CALLS"\n'
                              '[[ "$2" != heavy-worker:fixture ]] || exit "${FIRST_RC:-0}"\n')
            helper.chmod(0o755)
            prefix = (f'capacity_helper="{helper}"; project=fixture; pidfile=unused; '
                      'review_pidfile=unused; exec_helper=unused; review_helper=unused\n'
                      'job_pid_from() { return 1; }\nset -- stop fixture\n')
            for code in (0, 75):
                with self.subTest(code=code):
                    calls.write_text("")
                    result = subprocess.run(["/bin/bash", "-c", prefix + stop],
                        env={**os.environ, "CALLS": str(calls), "FIRST_RC": str(code)},
                        text=True, capture_output=True, timeout=5)
                    self.assertEqual(calls.read_text().splitlines(),
                                     ["stop-owner heavy-worker:fixture", "stop-owner heavy-review:fixture"])
                    self.assertEqual(result.returncode, code, result.stderr)
                    if code:
                        self.assertIn("cleanup incomplete", result.stderr)
                        self.assertNotIn("job stopped", result.stdout)
                    else:
                        self.assertIn("job stopped: fixture", result.stdout)


if __name__ == "__main__":
    unittest.main()
