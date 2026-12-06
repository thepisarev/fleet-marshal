"""Process evidence required to retire a receipted package."""
import _csv
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


PROFILE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "install/install_profile.py"))


class PackageUseTests(unittest.TestCase):
    def test_live_holders(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            module = root / Path(_csv.__file__).name
            shutil.copyfile(_csv.__file__, module)
            for operation in (
                "handle = open(module, 'rb')",
                "os.chdir(root)",
                "spec = importlib.util.spec_from_file_location('_csv', module); "
                "extension = importlib.util.module_from_spec(spec); spec.loader.exec_module(extension)",
            ):
                with self.subTest(operation=operation):
                    code = ("import importlib.util, os, sys\nroot, module = sys.argv[1:]\n"
                            + operation + "\nprint('ready', flush=True)\nsys.stdin.read()")
                    with subprocess.Popen([sys.executable, "-IB", "-c", code, root, module],
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
                        try:
                            self.assertEqual(child.stdout.readline(), b"ready\n")
                            self.assertIn(f"PID {child.pid} ", PROFILE["package_use_reason"](root) or "")
                        finally:
                            child.stdin.close()
                            child.wait(timeout=10)

    def test_imported_python_source_in_live_wrapper(self):
        if sys.platform == "darwin":
            try:
                subprocess.run(["/bin/ps", "-p", str(os.getpid())], capture_output=True, check=True)
            except PermissionError:
                self.skipTest("Darwin sandbox forbids executing /bin/ps for the live census")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            package = root / "pkg"
            package.mkdir()
            (package / "__init__.py").touch()
            (package / "mod.py").write_text("value = 42")
            wrapper = root / "ai-link-family-mcp"
            wrapper.write_text("import sys\nsys.path.insert(0, sys.argv[1])\n"
                               "import pkg.mod\nprint(pkg.mod.value, flush=True)\nsys.stdin.read()")
            with subprocess.Popen([sys.executable, "-IB", wrapper, root], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as child:
                try:
                    self.assertEqual(child.stdout.readline(), b"42\n")
                    # Other installed wrappers on the test host can also predate this cutoff.
                    # Limit candidates to this test's wrapper, then use the real matcher.
                    def match_test_wrapper(argv):
                        argv = list(argv)
                        return str(wrapper) in argv and PROFILE["_package_command"](argv)

                    inspect = PROFILE["package_use_reason"]
                    with mock.patch.dict(inspect.__globals__, {"_package_command": match_test_wrapper}):
                        reason = inspect(package, time.time_ns() // 1000)
                    self.assertIn(f"PID {child.pid} uses a package entry point", reason or "")
                finally:
                    child.stdin.close()
                    child.wait(timeout=10)

    def test_darwin_census_permission_failure_retains_tree(self):
        with (tempfile.TemporaryDirectory() as temporary,
              mock.patch.object(sys, "platform", "darwin"),
              mock.patch.object(subprocess, "run", side_effect=PermissionError("ps denied"))):
            reason = PROFILE["package_use_reason"](Path(temporary), 1_000_000)
            self.assertIn("cannot inspect processes", reason)
            self.assertIn("ps denied", reason)

    def test_only_known_module_bytecode_may_be_discarded_with_the_tree(self):
        inspect = PROFILE["retirement_tree_reason"]
        with tempfile.TemporaryDirectory() as temporary:
            package = Path(temporary).resolve() / "ai_link"
            cache = package / "__pycache__"
            cache.mkdir(parents=True)
            (package / "cli.py").touch()
            (cache / "cli.cpython-311.pyc").touch()
            self.assertIsNone(inspect(package))
            extra = cache / "state.db"
            extra.touch()
            self.assertIn(str(extra), inspect(package))

    def test_linux_proc_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / "ai_link"
            process = root / "proc/123"
            (process / "fd").mkdir(parents=True)
            package.mkdir()
            link = process / "fd/7"
            link.symlink_to(package.with_name("ai_link2"))
            process_stat = process / "stat"
            process_stat.write_text("123 (python 3)) S " + "0 " * 18 + "100")
            maps = process / "maps"
            maps.touch()
            inspect = PROFILE["_linux_package_use_reason"]
            self.assertIsNone(inspect(package, process.parent))
            maps.write_text(f"a-b r-xp 0 00:00 0 {package}/lib.so (deleted)\n")
            self.assertIn("PID 123 maps", inspect(package, process.parent))
            maps.unlink()
            maps.mkdir()
            self.assertIn("cannot inspect PID 123", inspect(package, process.parent))
            process_stat.write_text("123 (python) Z " + "0 " * 18 + "100")
            self.assertIsNone(inspect(package, process.parent))
            process_stat.unlink()
            self.assertIsNone(inspect(package, process.parent))

    def test_linux_command_requires_process_to_predate_activation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / "ai_link"
            package.mkdir()
            proc = root / "proc"
            process = proc / "123"
            (process / "fd").mkdir(parents=True)
            (proc / "stat").write_text("btime 1000\n")
            (process / "stat").write_text("123 (marshal)) S " + "0 " * 18 + str(os.sysconf("SC_CLK_TCK")))
            (process / "cmdline").write_bytes(b"python3\0/usr/local/bin/marshal\0watch\0")
            (process / "maps").touch()
            inspect = PROFILE["_linux_package_use_reason"]
            self.assertIn("PID 123 uses", inspect(package, proc, 1_001_000_000))
            self.assertIsNone(inspect(package, proc, 1_000_999_999))

    def test_lsof_requires_positive_witness_and_complete_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()

            def lsof(*args, **kwargs):
                # Locate the fd held by the scanner using its known inode.
                for fd in range(3, 256):
                    try:
                        if os.path.samestat(os.fstat(fd), root.stat()):
                            break
                    except OSError:
                        pass
                return subprocess.CompletedProcess([], 0, (
                    f"p{os.getpid()}\0\nf{fd}\0n{root}\0\n").encode(), b"")

            inspect = PROFILE["_darwin_package_use_reason"]
            with mock.patch.object(subprocess, "run", side_effect=lsof):
                self.assertIsNone(inspect(root))
            ps = subprocess.CompletedProcess([], 0, (
                b" 30 Z Thu Jan  1 00:00:00 1970 /usr/local/bin/marshal\n"
                b" 31 Ss Thu Jan  1 00:00:01 1970 python3 -I /usr/local/lib/ai-link/manual.py\n"), b"")
            with mock.patch.object(subprocess, "run", return_value=ps):
                self.assertIn("PID 31 uses", inspect(root, 1_000_000))
            with mock.patch.object(subprocess, "run", side_effect=lambda args, **kw:
                                   ps if args[0] == "/bin/ps" else lsof()):
                self.assertIsNone(inspect(root, 999_999))

            warn = (b"lsof: WARNING: can't stat() apfs file system /Volumes/other\n"
                    b"      Output information may be incomplete.\n")

            def lsof_warning(*args, **kwargs):
                result = lsof()
                result.stderr = warn
                return result

            with mock.patch.object(subprocess, "run", side_effect=lsof_warning):
                self.assertIsNone(inspect(root))

            def unknown_lsof_warning(*args, **kwargs):
                result = lsof_warning()
                result.stderr += b"lsof: unexpected diagnostic"
                return result

            with mock.patch.object(subprocess, "run", side_effect=unknown_lsof_warning):
                self.assertIn("unexpected diagnostic", inspect(root))
            for output in (subprocess.CompletedProcess([], 0, b"", warn),
                           subprocess.CompletedProcess([], 0, b"", warn + b"permission denied"),
                           subprocess.CompletedProcess([], 1, b"", b""),
                           subprocess.CompletedProcess([], 0, b"", b"permission denied")):
                with mock.patch.object(subprocess, "run", return_value=output):
                    self.assertIn("incomplete lsof", inspect(root))
