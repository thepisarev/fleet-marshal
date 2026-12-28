import fcntl
import hashlib
import base64
import json
import importlib.machinery
import io
import os
import shutil
from pathlib import Path
import tempfile
import sys
import subprocess
import tarfile
import time
import unittest
from unittest.mock import patch

c = importlib.machinery.SourceFileLoader("cache", str(Path(__file__).with_name("worker-cache"))).load_module()

SYNTHETIC_NPM_TOKEN = 'fake-test-token'
NPM_RETRY_CONFIG = {f'npm_config_{option}': value for option, value in {
    'fetch_retries': '5', 'fetch_retry_mintimeout': '2000', 'fetch_retry_maxtimeout': '30000',
}.items()}


def setUpModule():
    home = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(home.cleanup)
    account = Path(home.name).resolve()
    defaults = patch.multiple(c, ACCOUNT_HOME=account, ROOT=account / '.local/share/ai-link-worker')
    defaults.start()
    unittest.addModuleCleanup(defaults.stop)


def write_sandbox_fixture(home):
    profile = home / '.local/etc/ai-link-worker/worker.sb'
    profile.parent.mkdir(parents=True)
    temporary = json.dumps(str(home / '.local/share/ai-link-worker/tmp'))
    profile.write_text(
        '(version 1)(allow default)(deny file-write*)'
        f'(allow file-write* (subpath (param "WORKDIR")) (subpath {temporary}) (literal "/dev/null"))'
    )


def host_process_test(test):
    test.requires_system_processes = True
    return unittest.skipUnless(os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
        "HOST_PROCESS: run with PRO_WORKER_HOST_TESTS=1 outside sandbox")(test)


class DependencyLifecycleTests(unittest.TestCase):
    def test_input_capture_pins_runtime_and_does_not_return_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / 'package.json').write_text('{"name":"app"}')
            (root / 'package-lock.json').write_text('{"lockfileVersion":3}')
            responses = [json.dumps(dict(node='v22', abi='127', platform='darwin', arch='x64')),
                         '10.9.0\n', json.dumps({'omit': ['dev'], 'registry': 'https://example.invalid/'})]
            with patch.object(c.subprocess, 'run', side_effect=[subprocess.CompletedProcess([], 0, text, '')
                                                               for text in responses]) as run:
                inputs = c.dependency_inputs(root, '/usr/local/bin/node', '/usr/local/bin/npm',
                    {'PATH': '/usr/local/bin', 'NODE_OPTIONS': '--require untrusted.js', 'CFLAGS': '-O2', 'NODE_ENV': 'test'})
            self.assertEqual(inputs['runtime']['npm'], '10.9.0')
            self.assertEqual(inputs['options']['omit'], ['dev'])
            self.assertNotIn(SYNTHETIC_NPM_TOKEN, repr(inputs))
            self.assertEqual(inputs['build_env'], {'CFLAGS': '-O2', 'NODE_ENV': 'test'})
            for call in run.call_args_list:
                self.assertNotIn('NODE_OPTIONS', call.kwargs['env'])
            protected = responses[:2] + [json.dumps({'//example.invalid/:_authToken': SYNTHETIC_NPM_TOKEN})]
            with patch.object(c.subprocess, 'run', side_effect=[subprocess.CompletedProcess([], 0, text, '')
                                                               for text in protected]):
                with self.assertRaisesRegex(ValueError, 'authorization'):
                    c.dependency_inputs(root, '/usr/local/bin/node', '/usr/local/bin/npm', {})
            (root / '.npmrc').symlink_to(root / 'package.json')
            with self.assertRaises(OSError), patch.object(c.subprocess, 'run') as run:
                c.dependency_inputs(root, '/usr/local/bin/node', '/usr/local/bin/npm', {})
            run.assert_not_called()

    def test_sample_has_no_root_scripts_but_keeps_dependency_settings(self):
        original = {'name': 'project', 'scripts': {'postinstall': 'node copy.js'},
                    'dependencies': {'module': '1.0.0'}, 'config': {'value': 'keep'}}
        sample = json.loads(c.dependency_sample_manifest(json.dumps(original).encode()))
        self.assertNotIn('scripts', sample)
        self.assertFalse(sample['gypfile'])
        self.assertEqual(sample['dependencies'], original['dependencies'])
        self.assertEqual(sample['config'], original['config'])
        self.assertIn('scripts', original)

    def test_cold_builder_is_sandboxed_and_cannot_inherit_arbitrary_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            arguments = dict(manifest=b'{"name":"app","scripts":{"postinstall":"private"}}',
                lockfile=b'{"lockfileVersion":3}', npmrc=b'legacy-peer-deps=true\n',
                node='/usr/local/bin/node', npm='/usr/local/bin/npm',
                options={'omit': ['dev'], 'ignore-scripts': False}, build_env={'CFLAGS': '-O2', 'NODE_ENV': 'test'})
            with c.descriptor(c.nofollow_directory(root)) as fd, \
                 c.descriptor(c.nofollow_directory(root.parent)) as key, \
                 patch.object(c.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'', b'')) as run, \
                 patch.object(c, 'tree_unused', return_value=True):
                c.build_dependency_sample(fd, root, key_fd=key, **arguments)
            argv, kwargs = run.call_args.args[0], run.call_args.kwargs
            self.assertEqual(argv[0], '/usr/bin/sandbox-exec')
            self.assertIn('WORKDIR=' + str(root), argv)
            self.assertIn('--omit=dev', argv)
            self.assertIn('--ignore-scripts=false', argv)
            self.assertNotIn('NODE_OPTIONS', kwargs['env'])
            self.assertEqual(kwargs['env']['CFLAGS'], '-O2')
            self.assertEqual(kwargs['env']['NODE_ENV'], 'test')
            self.assertEqual(kwargs['env']['HOME'], str(root / '.home'))
            self.assertEqual(list((root / '.home').iterdir()), [])
            self.assertNotEqual(fd, key)
            self.assertEqual(kwargs['pass_fds'], (fd,))
            self.assertEqual(kwargs['env']['npm_config_cache'], str(root / '.npm-cache'))
            self.assertNotIn('scripts', json.loads((root / 'package.json').read_bytes()))
            self.assertEqual((root / '.npmrc').read_bytes(), arguments['npmrc'])
            self.assertEqual((root / 'package.json').stat().st_mode & 0o777, 0o600)

    def test_failed_or_still_live_install_is_not_publishable(self):
        for code, unused in ((1, True), (0, False), (0, None)):
            with self.subTest(code=code, unused=unused), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                with c.descriptor(c.nofollow_directory(root)) as fd, \
                     patch.object(c.subprocess, 'run', return_value=subprocess.CompletedProcess([], code, b'', b'private detail')), \
                     patch.object(c, 'tree_unused', return_value=unused):
                    with self.assertRaises(RuntimeError) as failure:
                        c.build_dependency_sample(fd, root, key_fd=fd, manifest=b'{"name":"app"}',
                            lockfile=b'{}', npmrc=None, node='/usr/local/bin/node',
                            npm='/usr/local/bin/npm', options={}, build_env={})
                    self.assertNotIn('private detail', str(failure.exception))

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('AI_LINK_WORKER_CACHE_LIFECYCLE_TEST') == '1',
                         'opt-in real npm lifecycle and APFS integration')
    def test_private_clone_hooks_match_clean_install_without_rebuilding_dependencies(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            node, npm = shutil.which('node'), shutil.which('npm')
            self.assertTrue(node and npm)
            archive = root / 'fixture.tgz'
            with tarfile.open(archive, 'w:gz') as tar:
                contents = {'package.json': json.dumps({'name': 'fixture', 'version': '1.0.0',
                    'scripts': {'postinstall': 'node build.js'}}).encode(),
                    'build.js': b"require('fs').appendFileSync('built', 'dependency built once\\n')"}
                for name, data in contents.items():
                    info = tarfile.TarInfo('package/' + name)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            hook = "node -e \"require('fs').appendFileSync('events', [process.env.npm_lifecycle_event,process.env.npm_command,process.env.NODE_ENV,process.env.npm_config_registry].join(' ')+'\\n')\""
            events = ['predependencies', 'dependencies', 'postdependencies', 'preinstall',
                      'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare']
            package = {'name': 'project', 'version': '1.0.0',
                       'dependencies': {'fixture': 'file:' + str(archive)},
                       'allowScripts': {'file:' + str(archive): True},
                       'scripts': {event: hook for event in events}}
            package['scripts']['preinstall'] = "node -e \"require('fs').mkdirSync('node_modules/.cache',{recursive:true})\" && " + hook
            manifest = json.dumps(package).encode()
            for name in ('baseline', 'sample', 'private'):
                (root / name).mkdir()
                if name != 'sample':
                    (root / name / 'package.json').write_bytes(manifest)
                    (root / name / '.npmrc').write_text('registry=https://registry.example.invalid/\n')
            for name in ('user.npmrc', 'global.npmrc'):
                (root / name).write_text('')
            env = {'PATH': os.environ['PATH'], 'HOME': str(root),
                   'npm_config_cache': str(root / 'cache'), 'npm_config_offline': 'true',
                   'npm_config_userconfig': str(root / 'user.npmrc'),
                   'npm_config_globalconfig': str(root / 'global.npmrc')}
            def run(argv, work):
                result = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            baseline, sample, private = (root / name for name in ('baseline', 'sample', 'private'))
            run([npm, 'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], baseline)
            run([npm, 'ci', '--no-audit', '--no-fund', '--omit=dev', '--include=dev'], baseline)
            self.assertTrue((baseline / 'node_modules/.cache').is_dir())
            write_sandbox_fixture(root)
            with c.descriptor(c.nofollow_directory(root)) as key, \
                 c.descriptor(c.nofollow_directory(sample)) as staging, \
                 patch.object(c, 'ACCOUNT_HOME', root):
                fcntl.flock(key, fcntl.LOCK_EX)
                c.build_dependency_sample(staging, sample, key_fd=key, manifest=manifest,
                    lockfile=(baseline / 'package-lock.json').read_bytes(),
                    npmrc=(baseline / '.npmrc').read_bytes(), node=node, npm=npm,
                    options={'omit': ['dev'], 'include': ['dev']}, build_env={}, timeout=60)
            self.assertFalse((sample / 'events').exists())
            self.assertEqual((sample / 'node_modules/fixture/built').read_text(), 'dependency built once\n')
            modules = sample / 'node_modules'
            try:
                for parent, directories, files in os.walk(modules):
                    for name in files:
                        (Path(parent) / name).chmod(0o444)
                    Path(parent).chmod(0o555)
                run(c.project_lifecycle_command(node, npm, private,
                    {'omit': ['dev'], 'include': ['dev']}, phase='before'), private)
                with c.descriptor(c.nofollow_directory(modules)) as source, \
                     c.descriptor(c.nofollow_directory(private)) as target:
                    c.clone_dependency_tree(source, target, 'node_modules', merge_existing=True)
                run(c.project_lifecycle_command(node, npm, private,
                    {'omit': ['dev'], 'include': ['dev']}, phase='after'), private)
                self.assertEqual((private / 'events').read_text(), (baseline / 'events').read_text())
                self.assertEqual((private / 'node_modules/fixture/built').read_text(), 'dependency built once\n')
                before = (private / 'events').read_bytes()
                run(c.project_lifecycle_command(node, npm, private, {'ignore-scripts': True}), private)
                self.assertEqual((private / 'events').read_bytes(), before)
                second = root / 'second'
                second.mkdir()
                (second / 'package.json').write_bytes(manifest)
                (second / '.npmrc').write_bytes((private / '.npmrc').read_bytes())
                run(c.project_lifecycle_command(node, npm, second, {}, phase='before'), second)
                with c.descriptor(c.nofollow_directory(modules)) as source, \
                     c.descriptor(c.nofollow_directory(second)) as target:
                    c.clone_dependency_tree(source, target, 'node_modules', merge_existing=True)
                run(c.project_lifecycle_command(node, npm, second, {}, phase='after'), second)
                self.assertEqual((second / 'events').read_bytes(), before)
                self.assertEqual((sample / 'node_modules/fixture/built').read_text(), 'dependency built once\n')
            finally:
                for parent, directories, files in os.walk(modules):
                    Path(parent).chmod(0o755)
            empty = root / 'empty'
            empty.mkdir()
            (empty / 'package.json').write_text(json.dumps({**package, 'dependencies': {}}))
            (empty / '.npmrc').write_bytes((private / '.npmrc').read_bytes())
            run([npm, 'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], empty)
            run([npm, 'ci', '--no-audit', '--no-fund'], empty)
            empty_expected = (empty / 'events').read_bytes()
            (empty / 'events').unlink()
            run(c.project_lifecycle_command(node, npm, empty, {}), empty)
            self.assertEqual((empty / 'events').read_bytes(), empty_expected)
            (empty / 'package.json').write_text('{"name":"no-hooks","version":"1.0.0"}')
            (empty / 'events').unlink()
            run(c.project_lifecycle_command(node, npm, empty, {}), empty)
            self.assertFalse((empty / 'events').exists())


class InstalledDependencyPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.key = 'a' * 64
        self.builds = 0
        self.idle = patch.object(c, 'tree_unused', return_value=True)
        self.scan = self.idle.start()
        self.addCleanup(self.idle.stop)

    def tearDown(self):
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            c.clear_directory(root, preserve=False)
        self.temporary.cleanup()

    def build(self, staging, key):
        self.builds += 1
        os.mkdir('node_modules', dir_fd=staging)
        with c.descriptor(c.archive_directory(staging, ('node_modules',))) as modules:
            with c.descriptor(os.open('built', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o755,
                                      dir_fd=modules)) as output:
                os.write(output, b'installed once')

    def test_single_population_multiple_simultaneous_readers_and_eviction_pin(self):
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            with c.installed_dependency_sample(root, self.key, self.build) as first:
                with c.installed_dependency_sample(root, self.key, self.build) as second:
                    self.assertEqual(os.fstat(first).st_ino, os.fstat(second).st_ino)
                    self.assertEqual(self.builds, 1)
                    self.assertFalse(os.fstat(first).st_mode & 0o222)
                    self.assertEqual(c.trim_dependency_images(root, 0), len(b'installed once'))
            self.assertEqual(c.trim_dependency_images(root, 0), 0)
        self.assertFalse((self.root / self.key).exists())

    def test_busy_builder_cannot_trigger_duplicate_install(self):
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            def building(staging, key):
                with self.assertRaises(BlockingIOError):
                    with c.installed_dependency_sample(root, self.key, self.build):
                        self.fail('second builder acquired busy key')
                self.build(staging, key)
            with c.installed_dependency_sample(root, self.key, building):
                self.assertEqual(self.builds, 1)

    def test_crashed_build_is_not_published_and_is_replaced_on_retry(self):
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            def broken(staging, key):
                self.build(staging, key)
                raise RuntimeError('install interrupted')
            with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                with c.installed_dependency_sample(root, self.key, broken):
                    self.fail('failed install was borrowed')
            self.assertFalse((self.root / self.key / 'node_modules').exists())
            with c.installed_dependency_sample(root, self.key, self.build):
                self.assertEqual(self.builds, 2)
            self.assertFalse((self.root / self.key / 'build').exists())

    def test_sample_symlink_is_not_followed_and_foreign_target_is_unchanged(self):
        key = self.root / self.key
        key.mkdir()
        outside = self.root / 'outside'
        outside.mkdir()
        (outside / 'keep').write_text('unchanged')
        (key / 'node_modules').symlink_to(outside)
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            with self.assertRaises(OSError):
                with c.installed_dependency_sample(root, self.key, self.build):
                    self.fail('followed sample symlink')
        self.assertEqual(self.builds, 0)
        self.assertEqual((outside / 'keep').read_text(), 'unchanged')

    def test_hardlinked_build_is_never_published(self):
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            def hardlinked(staging, key):
                self.build(staging, key)
                with c.descriptor(c.archive_directory(staging, ('node_modules',))) as modules:
                    os.link('built', 'duplicate', src_dir_fd=modules, dst_dir_fd=modules)
            with self.assertRaisesRegex(ValueError, 'hardlinks'):
                with c.installed_dependency_sample(root, self.key, hardlinked):
                    self.fail('hardlinked sample was published')
        self.assertFalse((self.root / self.key / 'node_modules').exists())

    def test_interruption_after_rename_is_rebuilt_not_reused(self):
        incomplete = self.root / self.key / 'node_modules'
        incomplete.mkdir(parents=True)
        (incomplete / 'partial').write_text('not published')
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            with c.installed_dependency_sample(root, self.key, self.build):
                self.assertEqual(self.builds, 1)
                self.assertFalse((incomplete / 'partial').exists())
                self.assertEqual((incomplete / 'built').read_text(), 'installed once')

    def test_mounted_staging_is_rejected_before_any_cleanup(self):
        staging = self.root / self.key / 'build'
        staging.mkdir(parents=True)
        (staging / 'keep').write_text('must survive')
        inode, original = staging.stat().st_ino, os.fstat
        def foreign_device(fd):
            info = original(fd)
            if info.st_ino == inode:
                values = list(info)
                values[2] += 1
                return os.stat_result(values)
            return info
        with c.descriptor(c.nofollow_directory(self.root)) as root, \
             patch.object(c.os, 'fstat', side_effect=foreign_device), \
             patch.object(c, 'clear_directory') as clear:
            with self.assertRaisesRegex(ValueError, 'staging crosses a mount'):
                with c.installed_dependency_sample(root, self.key, self.build):
                    self.fail('mounted staging accepted')
            clear.assert_not_called()
        self.assertEqual(self.builds, 0)
        self.assertEqual((staging / 'keep').read_text(), 'must survive')

    def test_orphan_or_unknown_scan_preserves_incomplete_build(self):
        staging = self.root / self.key / 'build'
        staging.mkdir(parents=True)
        (staging / 'keep').write_text('active npm output')
        for state in (False, None):
            self.scan.return_value = state
            with c.descriptor(c.nofollow_directory(self.root)) as root:
                with self.assertRaises(BlockingIOError):
                    with c.installed_dependency_sample(root, self.key, self.build):
                        self.fail('unsafe cleanup proceeded')
            self.assertEqual((staging / 'keep').read_text(), 'active npm output')
        self.assertEqual(self.builds, 0)

    def test_gc_preserves_sample_with_orphan_process(self):
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            with c.installed_dependency_sample(root, self.key, self.build):
                pass
            self.scan.return_value = False
            self.assertEqual(c.trim_dependency_images(root, 0), len(b'installed once'))
        self.assertTrue((self.root / self.key / 'node_modules/built').exists())

    def test_orphan_staging_blocks_reuse_without_inheriting_key_lock(self):
        children = []
        with c.descriptor(c.nofollow_directory(self.root)) as root:
            def interrupted(staging, key):
                self.build(staging, key)
                child = subprocess.Popen([sys.executable, '-c',
                    'import sys; print("ready", flush=True); sys.stdin.read()'],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                    pass_fds=(staging,))
                children.append(child)
                self.assertEqual(child.stdout.readline(), 'ready\n')
                raise RuntimeError('helper interrupted')
            try:
                with self.assertRaisesRegex(RuntimeError, 'helper interrupted'):
                    with c.installed_dependency_sample(root, self.key, interrupted):
                        self.fail('interrupted helper published')
                # The parent released its lock; the existing lsof gate, not
                # a lock inherited by npm, protects the orphan's directory.
                self.scan.return_value = False
                c.trim_dependency_images(root, 0)
                self.assertTrue((self.root / self.key / 'build').exists())
                with self.assertRaises(BlockingIOError):
                    with c.installed_dependency_sample(root, self.key, self.build):
                        self.fail('active staging was reused')
            finally:
                for child in children:
                    child.stdin.close()
                    child.wait(timeout=10)
                    child.stdout.close()
            self.scan.return_value = True
            with c.installed_dependency_sample(root, self.key, self.build):
                self.assertEqual(self.builds, 2)


@unittest.skipUnless(sys.platform == 'darwin', 'shared installer requires APFS')
class SharedDependencyInstallTests(unittest.TestCase):
    def test_cold_and_warm_callers_share_one_build_and_keep_private_mutations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            cache = root / 'cache'
            cache.mkdir()
            first, second = root / 'heavy', root / 'codex'
            first.mkdir()
            second.mkdir()
            inputs = dict(manifest=b'{"name":"app","scripts":{"preinstall":"node prepare.js","postinstall":"node copy.js"}}',
                lockfile=b'{"lockfileVersion":3}', npmrc=None,
                runtime=dict(node='v22', abi='127', npm='12', platform='darwin', arch='x64'),
                options={}, build_env={})
            def build(fd, path, **kwargs):
                os.mkdir('node_modules', dir_fd=fd)
                with c.descriptor(c.archive_directory(fd, ('node_modules',))) as modules:
                    with c.descriptor(os.open('module.js', os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                                              0o644, dir_fd=modules)) as output:
                        os.write(output, b'original')
            def lifecycle(command, **kwargs):
                self.assertEqual((kwargs['cwd'] / 'node_modules').exists(), command[-1] == 'after')
                if command[-1] == 'before':
                    cache_dir = kwargs['cwd'] / 'node_modules/.cache'
                    cache_dir.mkdir(parents=True)
                    (cache_dir / 'prepared').write_text('keep preinstall output')
                return subprocess.CompletedProcess([], 0)
            try:
                with patch.object(c, 'ROOT', cache), patch.object(c, 'dependency_inputs', return_value=inputs), \
                     patch.object(c, 'build_dependency_sample', side_effect=build) as builder, \
                     patch.object(c, 'tree_unused', return_value=True), \
                     patch.object(c.subprocess, 'run', side_effect=lifecycle) as run:
                    kwargs = dict(project='sample-project', node='/usr/local/bin/node',
                                  npm='/usr/local/bin/npm', env={'PATH': '/usr/local/bin:/usr/bin:/bin'})
                    key = c.install_shared_dependencies(first, **kwargs)
                    self.assertEqual(c.install_shared_dependencies(second, **kwargs), key)
                    self.assertEqual(builder.call_count, 1)
                    self.assertEqual((first / 'node_modules/.cache/prepared').read_text(), 'keep preinstall output')
                    self.assertEqual(run.call_count, 4)
                    self.assertEqual([call.args[0][-1] for call in run.call_args_list],
                                     ['before', 'after', 'before', 'after'])
                    self.assertEqual(run.call_args.args[0][0], '/usr/bin/sandbox-exec')
                    self.assertTrue(run.call_args.kwargs['env']['PATH'].startswith('/usr/local/bin:'))
                    (first / 'node_modules/module.js').write_bytes(b'private change')
                    self.assertEqual((second / 'node_modules/module.js').read_bytes(), b'original')
                    self.assertEqual((cache / 'npm-installed' / key / 'node_modules/module.js').read_bytes(), b'original')
                    with self.assertRaises(FileExistsError):
                        c.install_shared_dependencies(first, **kwargs)
                    self.assertEqual((first / 'node_modules/module.js').read_bytes(), b'private change')
            finally:
                with c.descriptor(c.nofollow_directory(root)) as opened:
                    c.clear_directory(opened, preserve=False)


class InstalledDependencyIdentityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.registry_root = Path(temporary.name)
        self.registry = {'aliases': {'sample-checkout': 'sample-project'},
            'repositories': {'sample-project': {'hosts': {
                'linux-node': {'path': str(self.registry_root / 'linux/sample-project')},
                'mac-node': {'path': str(self.registry_root / 'mac/sample-checkout')}}}}}
        self.inputs = dict(lockfile=b'{"lockfileVersion":3}', manifest=b'{"name":"app"}',
            npmrc=None, runtime=dict(node='v22.1.0', abi='127', npm='10.7.0',
                                    platform='darwin', arch='x64'),
            options={'ignore-scripts': False}, build_env={})

    def test_heavy_and_codex_names_share_one_project_key(self):
        heavy = c.dependency_project(self.registry, 'linux-node', 'sample-project')
        codex = c.dependency_project(self.registry, 'mac-node', 'sample-checkout')
        self.assertEqual(heavy, 'sample-project')
        self.assertEqual(c.installed_dependency_key(heavy, **self.inputs),
                         c.installed_dependency_key(codex, **self.inputs))

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('AI_LINK_WORKER_CACHE_ENTRY_TEST') == '1',
                         'opt-in real Heavy/Codex entry, npm registry and APFS')
    def test_real_heavy_and_codex_entries_reuse_installed_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            cache = root / 'worker'
            heavy = cache / 'projects/heavy-copy'
            heavy.mkdir(parents=True)
            (cache / 'identities').mkdir()
            (cache / 'identities/heavy-copy.json').write_text(json.dumps(
                {'remote_name': 'heavy-copy', 'repo_slug': 'sample-project'}))
            registry = root / 'registry.json'
            registry.write_text(json.dumps(self.registry))
            uuid = '11111111-1111-4111-8111-111111111111'
            codex = root / 'ai-link-codex/worktrees' / uuid / 'attempt-1'
            codex.mkdir(parents=True)
            task = root / 'ai-link-codex/tasks' / ('task-' + uuid) / 'attempt-1'
            task.mkdir(parents=True)
            (task / 'identity').write_text('sample-checkout|' + 'a' * 64)
            write_sandbox_fixture(root)
            (heavy / 'package.json').write_text(json.dumps({'name': 'entry-test', 'version': '1.0.0',
                'dependencies': {'is-number': '7.0.0'}}))
            env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': str(root),
                   'npm_config_cache': str(root / 'download-cache')}
            result = subprocess.run(['/usr/local/bin/npm', 'install', '--package-lock-only',
                '--ignore-scripts', '--no-audit', '--no-fund'], cwd=heavy, env=env,
                capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for name in ('package.json', 'package-lock.json'):
                (codex / name).write_bytes((heavy / name).read_bytes())
            with c.descriptor(c.nofollow_directory(heavy)) as held, \
                 patch.object(c, 'ROOT', cache), patch.object(c, 'REGISTRY', registry), \
                 patch.object(c, 'ACCOUNT_HOME', root), \
                 patch.dict(os.environ, {**env, 'AI_LINK_WORKER_CACHE_FD': str(held),
                    **NPM_RETRY_CONFIG}, clear=True):
                fcntl.flock(held, fcntl.LOCK_EX)
                first = c.shared_install_entry('install-heavy', 'heavy-copy')
                sample = cache / 'npm-installed' / first / 'node_modules/is-number/index.js'
                original, inode = sample.read_bytes(), sample.stat().st_ino
                second = c.shared_install_entry('install-codex', str(codex))
                self.assertEqual(first, second)
                self.assertEqual(sample.stat().st_ino, inode)
                self.assertEqual((codex / 'node_modules/is-number/index.js').read_bytes(), original)
                (heavy / 'node_modules/is-number/index.js').write_text('private mutation')
                self.assertEqual(sample.read_bytes(), original)
                self.assertEqual((codex / 'node_modules/is-number/index.js').read_bytes(), original)

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('AI_LINK_WORKER_CACHE_ENTRY_TEST') == '1',
                         'opt-in real outer Heavy wrapper, npm and APFS')
    def test_real_outer_heavy_wrapper_uses_shared_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve()
            worker = home / '.local/share/ai-link-worker'
            project = worker / 'projects/heavy-copy'
            project.mkdir(parents=True)
            (worker / 'identities').mkdir()
            (worker / 'identities/heavy-copy.json').write_text(json.dumps(
                {'remote_name': 'heavy-copy', 'repo_slug': 'sample-project'}))
            registry = home / 'registry.json'
            registry.write_text(json.dumps(self.registry))
            source = Path(__file__).resolve().parent
            helpers = home / '.local/libexec'
            helpers.mkdir(parents=True)
            # Only redirect fixture paths; all cache/capacity behaviour is real.
            helper = helpers / 'ai-link-worker-cache'
            helper.write_text('#!/usr/bin/python3\nimport importlib.machinery\nfrom pathlib import Path\n'
                f'c=importlib.machinery.SourceFileLoader("cache", {str(source / "worker-cache")!r}).load_module()\n'
                f'c.ACCOUNT_HOME=Path({str(home)!r})\nc.ROOT=Path({str(worker)!r})\n'
                f'c.REGISTRY=Path({str(registry)!r})\nraise SystemExit(c.main())\n')
            helper.chmod(0o700)
            shutil.copy2(source / 'codex-provider-capacity', helpers / 'ai-link-provider-capacity')
            (helpers / 'ai-link-provider-capacity').chmod(0o700)
            write_sandbox_fixture(home)
            (project / 'package.json').write_text(json.dumps({'name': 'outer-entry', 'version': '1.0.0',
                'dependencies': {'is-number': '7.0.0'}}))
            env = {'PATH': '/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(home)}
            locked = subprocess.run(['/usr/local/bin/npm', 'install', '--package-lock-only',
                '--ignore-scripts', '--no-audit', '--no-fund'], cwd=project,
                env={**env, 'npm_config_cache': str(home / 'downloads')},
                capture_output=True, text=True, timeout=120)
            self.assertEqual(locked.returncode, 0, locked.stdout + locked.stderr)
            command = base64.b64encode(b"node -e \"if(!require('is-number')(42))process.exit(1)\"").decode()
            with c.descriptor(c.nofollow_directory(project)) as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                args = ['/bin/bash', str(source / 'worker-exec'), command,
                        str(project), str(worker / 'run/heavy-copy.pid')]
                for iteration in range(2):
                    result = subprocess.run(args, env={**env, 'AI_LINK_WORKER_CACHE_FD': str(held)},
                        pass_fds=(held,), capture_output=True, text=True, timeout=180)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertNotIn('using ordinary npm ci', result.stderr)
                    self.assertEqual('shared_dependencies=' in result.stdout, iteration == 0)
                samples = list((worker / 'npm-installed').glob('*/node_modules/is-number/index.js'))
                self.assertEqual(len(samples), 1)
                self.assertEqual(samples[0].read_bytes(),
                                 (project / 'node_modules/is-number/index.js').read_bytes())

    def test_runtime_entries_resolve_same_project_and_preserve_workspace_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            cache = root / 'worker'
            heavy = cache / 'projects/heavy-copy'
            heavy.mkdir(parents=True)
            (cache / 'identities').mkdir()
            identity = cache / 'identities/heavy-copy.json'
            identity.write_text(json.dumps({'remote_name': 'heavy-copy', 'repo_slug': 'sample-project'}))
            registry = root / 'registry.json'
            hosts = self.registry['repositories']['sample-project']['hosts']
            hosts['worker-instance-a'] = hosts.pop('mac-node')
            hosts['controller-instance-b'] = hosts.pop('linux-node')
            registry.write_text(json.dumps(self.registry))
            uuid = '11111111-1111-4111-8111-111111111111'
            codex = root / 'ai-link-codex/worktrees' / uuid / 'attempt-1'
            codex.mkdir(parents=True)
            task = root / 'ai-link-codex/tasks' / ('task-' + uuid) / 'attempt-1'
            task.mkdir(parents=True)
            (task / 'identity').write_text('sample-checkout|' + 'a' * 64)
            (cache / 'home').mkdir()
            (cache / 'home/.npmrc').write_text('script-shell=/untrusted/from-another-job\n')
            def inspect_clean_home(*args, **kwargs):
                env = kwargs['env']
                self.assertFalse((Path(env['HOME']) / '.npmrc').exists())
                for name in ('userconfig', 'globalconfig'):
                    self.assertEqual(Path(env['npm_config_' + name]).read_bytes(), b'')
                return 'a' * 64
            ignore_scripts = 'npm_config_' + 'ignore_scripts'
            with c.descriptor(c.nofollow_directory(heavy)) as held, \
                 patch.object(c, 'ROOT', cache), patch.object(c, 'REGISTRY', registry), \
                 patch.dict(c.PROFILE, {'state_root': str(root / 'ai-link-codex'),
                    'host': 'worker-instance-a', 'coordinator_node': 'controller-instance-b'}), \
                 patch.dict(os.environ, {'AI_LINK_WORKER_CACHE_FD': str(held),
                    'AI_LINK_CODEX_ROOT': '/ignored', 'AI_LINK_COORDINATOR_NODE': 'ignored',
                    ignore_scripts: 'true', 'NPM_CONFIG_OMIT': 'dev', **NPM_RETRY_CONFIG,
                    'NODE_ENV': 'production'}, clear=True), \
                 patch.object(c, 'install_shared_dependencies', side_effect=inspect_clean_home) as install:
                fcntl.flock(held, fcntl.LOCK_EX)
                c.shared_install_entry('install-heavy', 'heavy-copy')
                c.shared_install_entry('install-codex', str(codex))
                self.assertEqual([call.args[1] for call in install.call_args_list], ['sample-project'] * 2)
                with patch.dict(c.PROFILE, {'host': 'Worker-instance-a'}):
                    with self.assertRaisesRegex(ValueError, 'unregistered'):
                        c.shared_install_entry('install-codex', str(codex))
                private = {'HOME', 'npm_config_userconfig', 'npm_config_globalconfig'}
                environments = [call.kwargs['env'] for call in install.call_args_list]
                self.assertEqual(*[{k: v for k, v in env.items() if k not in private}
                                   for env in environments])
                self.assertNotEqual(environments[0]['HOME'], environments[1]['HOME'])
                for env in environments:
                    self.assertNotEqual(env['HOME'], str(cache / 'home'))
                    for name in ('userconfig', 'globalconfig'):
                        self.assertEqual(Path(env['npm_config_' + name]).parent, Path(env['HOME']))
                environment = install.call_args.kwargs['env']
                self.assertEqual(environment[ignore_scripts], 'true')
                self.assertEqual(environment['NPM_CONFIG_OMIT'], 'dev')
                self.assertEqual(environment['NODE_ENV'], 'production')
                self.assertFalse(any('fetch_retry' in name or 'fetch_retries' in name
                                     for name in environment))
                with patch.dict(os.environ, {'npm_config_userconfig': '/owner/private.npmrc'}):
                    with self.assertRaisesRegex(ValueError, 'ordinary npm ci'):
                        c.shared_install_entry('install-codex', str(codex))
                with c.descriptor(c.nofollow_directory(heavy)) as contender:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                identity.write_text(json.dumps({'remote_name': 'other', 'repo_slug': 'sample-project'}))
                with self.assertRaises(ValueError):
                    c.shared_install_entry('install-heavy', 'heavy-copy')
                with self.assertRaises(ValueError):
                    c.shared_install_entry('install-codex', str(root / 'personal-project'))
                self.assertEqual(install.call_count, 2)

    def test_ambiguous_unregistered_or_absent_host_cannot_share(self):
        self.registry['repositories']['sample-project']['hosts']['workstation'] = {
            'path': str(self.registry_root / 'third/sample-project')}
        for host, name in [('mac-node', 'unknown'), ('workstation', 'sample-project')]:
            with self.assertRaises(ValueError):
                c.dependency_project(self.registry, host, name)
        self.registry['repositories']['other'] = {'hosts': {
            'mac-node': {'path': str(self.registry_root / 'other/sample-checkout')}}}
        with self.assertRaises(ValueError):
            c.dependency_project(self.registry, 'mac-node', 'sample-checkout')

    def test_all_install_identity_components_invalidate_key(self):
        original = c.installed_dependency_key('sample-project', **self.inputs)
        self.assertNotEqual(original, c.installed_dependency_key('other', **self.inputs))
        for field, value in [('lockfile', b'{"lockfileVersion":2}'),
                             ('manifest', b'{"name":"changed"}'), ('npmrc', b'registry=x'),
                             ('options', {'ignore-scripts': True}),
                             ('build_env', {'CXXFLAGS': '-march=native'}),
                             ('build_env', {'NODE_ENV': 'test'})]:
            with self.subTest(field=field):
                self.assertNotEqual(original, c.installed_dependency_key(
                    'sample-project', **{**self.inputs, field: value}))
        for field in self.inputs['runtime']:
            with self.subTest(runtime=field):
                inputs = {**self.inputs, 'runtime': {**self.inputs['runtime'], field: 'changed'}}
                self.assertNotEqual(original, c.installed_dependency_key('sample-project', **inputs))

    def test_local_workspace_and_project_lifecycle_inputs_are_not_shared(self):
        for replacement in (
                {'options': {'workspace': 'a'}}, {'options': {'workspaces': True}},
                {'manifest': b'{"workspaces":["packages/*"]}'},
                {'manifest': b'{"dependencies":{"helper":"file:vendor/helper"}}'},
                {'manifest': b'{"scripts":{"prepare":"node build.js"}}'},
                {'lockfile': b'{"packages":{"node_modules/helper":{"link":true}}}'},
                {'lockfile': b'{"packages":{"node_modules/helper":{"resolved":"file:helper"}}}'}):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                c.installed_dependency_key('sample-project', **{**self.inputs, **replacement})

    def test_credentials_are_not_cache_identity_and_runtime_is_required(self):
        original = c.installed_dependency_key('sample-project', **self.inputs)
        options = {**self.inputs['options'], '//registry.npmjs.org/:_authToken': SYNTHETIC_NPM_TOKEN}
        self.assertEqual(original, c.installed_dependency_key(
            'sample-project', **{**self.inputs, 'options': options}))
        with self.assertRaises(ValueError):
            c.installed_dependency_key('sample-project', **{**self.inputs, 'runtime': {}})

    def test_registry_bin_path_is_not_a_local_dependency(self):
        lock = {'lockfileVersion': 3, 'packages': {'node_modules/cli': {
            'version': '1.0.0', 'resolved': 'https://registry.npmjs.org/cli/-/cli-1.0.0.tgz',
            'bin': {'cli': './bin/cli.js', 'version': './bin/version.js', 'resolved': './bin/resolved.js'}}}}
        inputs = {**self.inputs, 'lockfile': json.dumps(lock).encode()}
        self.assertEqual(len(c.installed_dependency_key('sample-project', **inputs)), 64)
        lock['packages']['node_modules/cli']['dependencies'] = {'helper': '../helper'}
        with self.assertRaises(ValueError):
            c.installed_dependency_key('sample-project', **{**inputs, 'lockfile': json.dumps(lock).encode()})


class InstalledDependencyRetentionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        # Retention exercises real locks/deletion, not the host's macOS lsof.
        # Process inspection and its canary/parser have separate CacheTests.
        inspection = patch.object(c, 'tree_unused', return_value=True)
        inspection.start()
        self.addCleanup(inspection.stop)

    def sample(self, name, size=20, age=0):
        path = self.root / name
        (path / 'node_modules/module').mkdir(parents=True)
        (path / 'node_modules/module/data').write_bytes(b'x' * size)
        (path / 'node_modules/module/data').chmod(0o444)
        (path / 'node_modules/module').chmod(0o555)
        (path / 'node_modules').chmod(0o555)
        stamp = time.time() - age * c.DAY
        os.utime(path, (stamp, stamp))
        return path

    def trim(self, budget):
        with c.descriptor(c.nofollow_directory(self.root)) as fd:
            return c.trim_dependency_images(fd, budget)

    def test_budget_evicts_oldest_and_age_evicts_even_when_space_remains(self):
        oldest = self.sample('a' * 64, age=2)
        newest = self.sample('b' * 64)
        expired = self.sample('c' * 64, age=4)
        self.assertEqual(self.trim(25), 20)
        self.assertFalse(oldest.exists())
        self.assertFalse(expired.exists())
        self.assertTrue(newest.exists())

    def test_active_borrower_and_builder_are_preserved(self):
        target = self.sample('a' * 64, age=4)
        with c.descriptor(c.nofollow_directory(target)) as locked:
            fcntl.flock(locked, fcntl.LOCK_SH)
            self.assertEqual(self.trim(0), 20)
            fcntl.flock(locked, fcntl.LOCK_EX)
            self.assertIsNone(self.trim(0))
        self.assertTrue(target.exists())
        self.assertEqual(self.trim(0), 0)

    def test_interrupted_deletion_is_recovered_without_following_nested_links(self):
        leftover = self.sample('.pruned.123.456')
        outside = self.root / 'unrelated'
        outside.mkdir()
        (outside / 'keep').write_text('must survive')
        (leftover / 'external-link').symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.trim(1024), 0)
        self.assertFalse(leftover.exists())
        self.assertEqual((outside / 'keep').read_text(), 'must survive')

    def test_symlink_key_is_not_followed_or_removed(self):
        target = self.root / 'unrelated'
        target.mkdir()
        link = self.root / ('a' * 64)
        link.symlink_to(target, target_is_directory=True)
        self.assertIsNone(self.trim(0))
        self.assertTrue(link.is_symlink())
        self.assertTrue(target.exists())

    def test_last_use_change_during_scan_prevents_stale_eviction(self):
        target = self.sample('a' * 64, age=4)
        original = c.tree_bytes
        def touch_after_sizing(fd, **options):
            size = original(fd, **options)
            os.utime(target, None)
            return size
        with patch.object(c, 'tree_bytes', side_effect=touch_after_sizing):
            self.assertEqual(self.trim(0), 20)
        self.assertTrue(target.exists())


@unittest.skipUnless(sys.platform == 'darwin', 'APFS clone primitive')
class InstalledDependencyCloneTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.sample = self.root / 'sample'
        (self.sample / 'module').mkdir(parents=True)
        (self.sample / '.bin').mkdir()
        self.tool = self.sample / 'module/tool'
        self.tool.write_bytes(b'original executable\n')
        self.tool.chmod(0o555)
        (self.sample / '.bin/tool').symlink_to('../module/tool')
        for path in (self.sample / 'module', self.sample / '.bin', self.sample):
            path.chmod(0o555)
        self.addCleanup(self.restore_permissions)

    def restore_permissions(self):
        for path in (self.sample, self.sample / 'module', self.sample / '.bin'):
            if path.exists():
                path.chmod(0o755)

    def clone(self, name='node_modules'):
        with c.descriptor(c.nofollow_directory(self.sample)) as src, \
             c.descriptor(c.nofollow_directory(self.root)) as dst:
            c.clone_dependency_tree(src, dst, name)
        return self.root / name

    def test_preinstall_merge_preserves_conflicts_and_refuses_symlink_directories(self):
        for linked in (False, True):
            with self.subTest(linked=linked):
                destination = self.root / ('node_modules-' + str(linked))
                destination.mkdir()
                if linked:
                    outside = self.root / 'outside'
                    outside.mkdir()
                    (destination / 'module').symlink_to(outside)
                else:
                    (destination / 'module').mkdir()
                    (destination / 'module/tool').write_text('preinstall data')
                with c.descriptor(c.nofollow_directory(self.sample)) as src, \
                     c.descriptor(c.nofollow_directory(self.root)) as dst:
                    with self.assertRaises(OSError):
                        c.clone_dependency_tree(src, dst, destination.name, merge_existing=True)
                if not linked:
                    self.assertEqual((destination / 'module/tool').read_text(), 'preinstall data')
                else:
                    self.assertEqual(list(outside.iterdir()), [])
                self.assertEqual(self.tool.read_bytes(), b'original executable\n')

    def test_two_private_clones_preserve_sample_and_internal_links(self):
        first = self.clone('first')
        second = self.clone('second')
        (first / 'module/tool').write_bytes(b'changed privately\n')
        self.assertEqual(self.tool.read_bytes(), b'original executable\n')
        self.assertEqual((second / '.bin/tool').read_bytes(), b'original executable\n')
        self.assertTrue(os.access(second / 'module/tool', os.X_OK))
        self.assertFalse(self.tool.stat().st_mode & 0o222)
        self.assertNotEqual(self.tool.stat().st_ino, (second / 'module/tool').stat().st_ino)

    def test_existing_destination_is_untouched(self):
        destination = self.root / 'node_modules'
        destination.mkdir()
        (destination / 'keep').write_text('existing task data')
        with self.assertRaises(FileExistsError):
            self.clone()
        self.assertEqual((destination / 'keep').read_text(), 'existing task data')

    def test_eviction_of_sample_does_not_invalidate_private_clone(self):
        entry = self.root / ('a' * 64)
        entry.mkdir()
        renamed = entry / 'node_modules'
        self.sample.chmod(0o755)
        self.sample.rename(renamed)
        renamed.chmod(0o555)
        self.sample = renamed
        private = self.clone('private')
        with c.descriptor(c.nofollow_directory(self.root)) as fd:
            self.assertEqual(c.trim_dependency_images(fd, 0), 0)
        self.assertFalse(self.sample.exists())
        self.assertEqual((private / '.bin/tool').read_bytes(), b'original executable\n')

    def test_mutable_sample_is_rejected_and_partial_clone_removed(self):
        self.tool.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'mutable'):
            self.clone()
        self.assertFalse((self.root / 'node_modules').exists())

    def test_escaping_links_are_not_cloned(self):
        (self.sample / '.bin').chmod(0o755)
        (self.sample / '.bin/escape').symlink_to('../../outside')
        (self.sample / '.bin').chmod(0o555)
        with self.assertRaisesRegex(ValueError, 'escapes'):
            self.clone()
        self.assertFalse((self.root / 'node_modules').exists())

    def test_chained_link_cannot_hide_parent_escape(self):
        self.sample.chmod(0o755)
        (self.sample / 'a').symlink_to('.')
        (self.sample / 'b').symlink_to('a/../outside')
        self.sample.chmod(0o555)
        with self.assertRaisesRegex(ValueError, 'chained'):
            self.clone()
        self.assertFalse((self.root / 'node_modules').exists())


class CodexSessionRotationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.endpoint = self.home / '.local/share/ai-link-codex'
        self.tree = self.endpoint / 'worktrees/00000000-0000-4000-8000-000000000000/attempt-1'
        self.attempt = self.endpoint / 'tasks/task-00000000-0000-4000-8000-000000000000/attempt-1'
        self.attempt.mkdir(parents=True)
        locks = self.endpoint / 'run/task-locks'
        locks.mkdir(parents=True)
        (locks / '.claim.guard').touch()
        (self.attempt / 'meta.json').write_text(json.dumps({'state': 'done', 'exit_code': 0}))
        self.session = self.home / '.codex/sessions/2026/09/01/rollout-test.jsonl'
        self.session.parent.mkdir(parents=True)
        self.write_session(str(self.tree))
        for context in (patch.object(c, 'ROOT', self.home / '.local/share/ai-link-worker'),
                        patch.object(c, 'ACCOUNT_HOME', self.home)):
            context.start()
            self.addCleanup(context.stop)

    def write_session(self, cwd, age=20):
        self.session.write_text(json.dumps({'type': 'session_meta', 'payload': {'cwd': cwd}}) + '\n')
        stamp = time.time() - age * c.DAY
        os.utime(self.session, (stamp, stamp))

    def scan_output(self, names=()):
        root = self.home / '.codex/sessions'
        inode = root.stat().st_ino
        for fd in range(3, 256):
            try:
                if os.fstat(fd).st_ino == inode:
                    break
            except OSError:
                pass
        else:
            self.fail('scan must hold a directory canary')
        output = f'p{os.getpid()}\0f{fd}\0tDIR\0n{root}\0'.encode()
        for name in names:
            output += b'p2147483646\0f1\0tREG\0n' + os.fsencode(name) + b'\0'
        return output

    def run_rotation(self, names=(), rc=0, stderr=b''):
        def inspect(*args, **kwargs):
            return subprocess.CompletedProcess([], rc, self.scan_output(names), stderr)
        with patch.object(c.subprocess, 'run', side_effect=inspect):
            return c.prune_codex_sessions()

    def test_dependency_failure_does_not_suppress_session_rotation(self):
        for name in ('identities', 'projects', 'run'):
            (c.ROOT / name).mkdir(parents=True)
        with patch.object(c, 'prune_codex_dependencies', side_effect=FileNotFoundError('raced')), \
             patch.object(c, 'prune_codex_sessions', return_value=0) as rotate:
            self.assertEqual(c.prune(), 0)
        rotate.assert_called_once_with()

    def test_old_terminal_session_rotates_but_personal_never_does(self):
        self.write_session(str(self.home / 'GitHub/project'), age=1000)
        self.assertEqual(self.run_rotation(), 0)
        self.assertTrue(self.session.exists())
        self.write_session(str(self.tree), age=20)
        self.assertEqual(self.run_rotation(), 1)
        self.assertFalse(self.session.exists())

    def test_recent_open_or_live_task_session_is_preserved(self):
        self.write_session(str(self.tree), age=1)
        self.assertEqual(self.run_rotation(), 0)
        self.write_session(str(self.tree))
        for names in ([str(self.session)], [str(self.tree)], [str(self.tree / 'file.ts')]):
            self.assertEqual(self.run_rotation(names), 0)
        self.assertTrue(self.session.exists())

    def test_failed_and_readonly_sessions_rotate_only_in_proven_task_roots(self):
        for state in ('done', 'failed', 'cancelled', 'crashed'):
            for cwd in (self.tree, self.attempt / 'review-repo/src'):
                with self.subTest(state=state, cwd=cwd):
                    (self.attempt / 'meta.json').write_text(json.dumps({'state': state}))
                    self.write_session(str(cwd))
                    self.assertEqual(self.run_rotation([str(cwd)]), 0)
                    self.assertTrue(self.session.exists())
                    self.assertEqual(self.run_rotation(), 1)
                    self.assertFalse(self.session.exists())
        for cwd in (self.attempt, self.attempt / 'personal', self.attempt / 'review-repo-other'):
            self.write_session(str(cwd))
            self.assertEqual(self.run_rotation(), 0)
            self.assertTrue(self.session.exists())

    def test_promoted_write_rotates_even_with_legacy_useful_flag(self):
        meta = self.attempt / 'meta.json'
        success = dict(state='done', mode='write', work_preserved=True, exit_code=0,
                       worktree_dirty=False, branch_matches=True, exact_base_parent=True,
                       single_non_merge_commit=True)
        for changes in (dict(state='crashed'), dict(worktree_dirty=True), dict(branch_matches=False)):
            meta.write_text(json.dumps({**success, **changes}))
            self.assertEqual(self.run_rotation(), 0)
        meta.write_text(json.dumps(success))
        marker = self.attempt / 'needs-finalize.json'
        marker.touch()
        self.assertEqual(self.run_rotation(), 0)
        marker.unlink()
        self.assertEqual(self.run_rotation(), 1)
        self.assertFalse(self.session.exists())

    def test_rescue_missing_metadata_and_failed_inspection_preserve(self):
        self.assertEqual(self.run_rotation(rc=1), 0)
        self.assertEqual(self.run_rotation(stderr=b'cannot inspect'), 0)
        (self.attempt / 'meta.json').write_text(json.dumps({'state': 'done', 'work_preserved': True}))
        self.assertEqual(self.run_rotation(), 0)
        (self.attempt / 'meta.json').unlink()
        self.assertEqual(self.run_rotation(), 0)
        self.assertTrue(self.session.exists())

    def test_escape_ambiguous_header_and_symlink_preserve(self):
        self.write_session(str(self.tree / '../../../personal'))
        self.assertEqual(self.run_rotation(), 0)
        self.session.write_text('{}\n')
        stamp = time.time() - 20 * c.DAY
        os.utime(self.session, (stamp, stamp))
        self.assertEqual(self.run_rotation(), 0)
        self.session.unlink()
        personal = self.home / 'personal.jsonl'
        personal.write_text('keep')
        self.session.symlink_to(personal)
        self.assertEqual(self.run_rotation(), 0)
        self.assertEqual(personal.read_text(), 'keep')

    def test_file_modified_during_scan_is_not_deleted(self):
        def inspect(*args, **kwargs):
            with self.session.open('a') as stream:
                stream.write('new activity\n')
            return subprocess.CompletedProcess([], 0,
                self.scan_output(), b'')
        with patch.object(c.subprocess, 'run', side_effect=inspect):
            self.assertEqual(c.prune_codex_sessions(), 0)
        self.assertTrue(self.session.exists())

    def test_fifo_or_oversized_task_metadata_never_blocks_rotation(self):
        meta = self.attempt / 'meta.json'
        meta.unlink()
        os.mkfifo(meta)
        self.assertEqual(self.run_rotation(), 0)
        meta.unlink()
        meta.write_bytes(b' ' * 65537)
        self.assertEqual(self.run_rotation(), 0)
        self.assertTrue(self.session.exists())

    def test_rescue_or_task_lock_appearing_during_scan_preserves_session(self):
        for action in ('rescue', 'lock', 'pid', 'symlink'):
            with self.subTest(action=action):
                def inspect(*args, **kwargs):
                    output = self.scan_output()
                    if action == 'rescue':
                        (self.attempt / 'needs-finalize.json').write_text('{}')
                    elif action == 'lock':
                        (self.endpoint / 'run/task-locks' / (self.tree.parent.name + '.attempt-1.lock')).mkdir()
                    elif action == 'pid':
                        (self.attempt / 'runner.pid').write_text(str(os.getpid()))
                    else:
                        year = self.home / '.codex/sessions/2026'
                        year.rename(self.home / 'moved')
                        year.symlink_to(self.home / 'moved', target_is_directory=True)
                    return subprocess.CompletedProcess([], 0, output, b'')
                with patch.object(c.subprocess, 'run', side_effect=inspect):
                    self.assertEqual(c.prune_codex_sessions(), 0)
                self.assertTrue(self.session.exists())
                (self.attempt / 'needs-finalize.json').unlink(missing_ok=True)
                (self.attempt / 'runner.pid').unlink(missing_ok=True)
                lock = self.endpoint / 'run/task-locks' / (self.tree.parent.name + '.attempt-1.lock')
                if lock.exists():
                    lock.rmdir()

    def test_unnamed_file_in_scan_preserves_session(self):
        def inspect(*args, **kwargs):
            return subprocess.CompletedProcess([], 0,
                self.scan_output() + b'p2147483646\0f9\0tREG\0', b'')
        with patch.object(c.subprocess, 'run', side_effect=inspect):
            self.assertEqual(c.prune_codex_sessions(), 0)
        self.assertTrue(self.session.exists())


class CacheTests(unittest.TestCase):
    def test_dead_leader_with_younger_group_members_remains_live(self):
        pidfile = self.root / 'run/group.pid'
        pidfile.write_text('12345')
        stamp = time.time() - 120
        os.utime(pidfile, (stamp, stamp))
        newer = time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(stamp + 60))
        with patch.object(c.os, 'kill', side_effect=[ProcessLookupError(), None]), \
             patch.object(c.subprocess, 'run', return_value=subprocess.CompletedProcess(
                 [], 0, f'7 12345 {newer}\n', '')):
            self.assertTrue(c.live('group'))

    def test_wrap_reports_invalid_metadata_or_unknown_scan_without_temporary_retry(self):
        self.mirror('invalid', 0)
        pidfile = self.root / 'run/invalid.pid'
        for data in ('', 'garbage', '0', '9' * 40):
            pidfile.write_text(data)
            self.assertRaises(ValueError, c.wrap, 'invalid', ['/bin/true'])
        pidfile.write_text('12345')
        with patch.object(c, 'live', return_value=False), patch.object(c, 'tree_unused', return_value=None):
            with self.assertRaises(OSError) as error:
                c.wrap('invalid', ['/bin/true'])
            self.assertNotIsInstance(error.exception, BlockingIOError)
        self.assertEqual(pidfile.read_text(), '12345')

    def test_pid_inspection_does_not_hold_global_admission_lock(self):
        self.mirror('expired')
        def inspect(*args):
            with c.descriptor(c.directory(self.root / 'projects')) as other:
                fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return False
        with patch.object(c, 'live', side_effect=inspect):
            self.assertEqual(c.prune_project('expired'), 1)

    def test_wrap_exclusively_holds_only_its_project_until_exec(self):
        target = self.mirror('serialized', 0)
        other = self.mirror('independent', 0)
        def execute(executable, command, env):
            lock_fd = int(env['AI_LINK_WORKER_CACHE_FD'])
            self.assertEqual(env['AI_LINK_WORKER_CACHE_WRAPPED'], 'serialized')
            self.assertEqual(env['PRO_WORKER_CACHE_WRAPPED'], 'serialized')
            self.assertEqual(env['PRO_WORKER_CACHE_FD'], str(lock_fd))
            self.assertTrue(os.get_inheritable(lock_fd))
            self.assertEqual(os.fstat(lock_fd).st_ino, target.stat().st_ino)
            with c.descriptor(c.directory(target)) as competitor:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(competitor, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with c.descriptor(c.directory(other)) as unrelated:
                fcntl.flock(unrelated, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raise OSError('fixture exec')
        with patch.object(c.os, 'execvpe', side_effect=execute):
            self.assertRaises(OSError, c.wrap, 'serialized', ['/bin/true'])

    @unittest.skipUnless(sys.platform == 'darwin', 'executor uses macOS base64')
    def test_legacy_dispatch_lock_keeps_executor_pid_for_recovery(self):
        target = self.mirror('legacy', 0)
        pidfile = self.root / 'run/legacy.pid'
        source = Path(__file__).resolve().with_name('worker-exec')
        executor = self.root / source.name
        df = self.root / 'df'
        df.write_text("#!/bin/sh\nprintf 'header\nfixture 100000 0 1 0 fixture\n'\n")
        df.chmod(0o700)
        executor.write_text(source.read_text().replace('/bin/df -Pm', f'"{df}" -Pm'))
        profile = self.root / 'test.sb'
        profile.touch()
        # Model legacy dispatch re-entry and an in-flight job with only legacy markers.
        legacy_dispatch = '''
set -eu
[[ "$PRO_WORKER_CACHE_WRAPPED" == "$1" ]]
: <&"$PRO_WORKER_CACHE_FD"
unset AI_LINK_WORKER_CACHE_WRAPPED AI_LINK_WORKER_CACHE_FD
shift
exec /bin/bash "$@"
'''
        command = ['/bin/bash', '-c', legacy_dispatch, 'legacy-dispatch', 'legacy',
                   str(executor), 'dHJ1ZQ==', str(target), str(pidfile)]

        def execute(executable, argv, env):
            result = subprocess.run(argv, executable=executable,
                                    pass_fds=(int(env['PRO_WORKER_CACHE_FD']),),
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 69, result.stderr)
            self.assertIn('worker low on disk', result.stderr)

        env = {'HOME': str(self.root), 'PATH': '/usr/bin:/bin',
               'AI_LINK_WORKER_ROOT': str(self.root), 'AI_LINK_WORKER_PROFILE': str(profile),
               'AI_LINK_WORKER_CAPACITY': '/usr/bin/true'}
        with patch.dict(os.environ, env, clear=True), patch.object(c.os, 'execvpe', side_effect=execute):
            c.wrap('legacy', command)

        self.assertTrue(pidfile.read_text().strip().isdigit())
        with patch.object(c, 'live', return_value=False), \
             patch.object(c, 'tree_unused', return_value=False), patch.object(c.os, 'execvpe') as restart:
            with self.assertRaisesRegex(BlockingIOError, 'previous worker descendants still active'):
                c.wrap('legacy', command)
            restart.assert_not_called()
        self.assertTrue(pidfile.exists())

    def test_dispatch_does_not_destroy_recovery_pid_on_status_stop_or_reset(self):
        dispatch = Path(__file__).with_name('worker-dispatch').read_text()
        actions = dispatch.split('  status)\n', 1)[1]
        self.assertNotIn('rm -f "$pidfile"', actions)

    def test_recycled_pid_requires_newer_identity_for_every_group_member(self):
        pid = self.root / 'run/reused.pid'
        pid.write_text('12345')
        stamp = time.time() - 3600
        os.utime(pid, (stamp, stamp))
        newer = time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(stamp + 120))
        older = time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(stamp - 120))
        for output, expected in ((f'12345 12345 {newer}\n', True),
                                 (f'7 12345 {newer}\n', False),
                                 (f'12345 2 {newer}\n7 12345 {older}\n', False),
                                 ('', False), ('invalid', False)):
            with self.subTest(output=output), patch.object(c.subprocess, 'run',
                    return_value=subprocess.CompletedProcess([], 0, output, '')) as scan:
                self.assertEqual(c.pid_reused(pid, 12345), expected)
                self.assertEqual(scan.call_args.kwargs['env']['TZ'], 'UTC0')

    def test_recycled_pid_does_not_block_gc_but_unknown_identity_does(self):
        self.mirror('reused')
        (self.root / 'run/reused.pid').write_text('12345')
        for recycled, expected in ((False, True), (True, False)):
            with patch.object(c.os, 'kill', return_value=None), \
                 patch.object(c, 'pid_reused', return_value=recycled):
                self.assertEqual(c.live('reused'), expected)

    def test_wrap_refuses_live_or_unverified_previous_run_without_overwrite(self):
        self.mirror('previous', 0)
        pidfile = self.root / 'run/previous.pid'
        marker = self.root / 'run/previous.finished'
        marker.touch()
        for alive, scanned in ((True, True), (False, False)):
            pidfile.write_text('12345')
            with patch.object(c, 'live', return_value=alive), \
                 patch.object(c, 'tree_unused', return_value=scanned), \
                 patch.object(c.os, 'execvpe') as execute:
                self.assertRaises(BlockingIOError, c.wrap, 'previous', ['/bin/true'])
                execute.assert_not_called()
            self.assertEqual(pidfile.read_text(), '12345')
            self.assertTrue(marker.exists())

    def test_wrap_dead_worker_check_does_not_consult_review_pid(self):
        self.mirror('previous', 0)
        pidfile = self.root / 'run/previous.pid'
        pidfile.write_text('12345')
        (self.root / 'run/previous.codex-review.pid').write_text(str(os.getpid()))
        with patch.object(c, 'live', return_value=False) as live, \
             patch.object(c.os, 'execvpe', side_effect=OSError('fixture')):
            self.assertRaises(OSError, c.wrap, 'previous', ['/bin/true'])
            live.assert_called_once_with('previous', ('.pid',))
        self.assertFalse(pidfile.exists())

    def test_process_scan_does_not_hold_global_admission_lock(self):
        self.mirror('expired')
        def inspect(target, fd):
            with c.descriptor(c.directory(self.root / 'projects')) as other:
                fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with c.descriptor(c.directory(target)) as competing:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(competing, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return True
        with patch.object(c, 'tree_unused', side_effect=inspect):
            self.assertEqual(c.prune_project('expired'), 1)

    def test_busy_global_reacquire_preserves_scanned_copy(self):
        target = self.mirror('expired')
        with c.descriptor(c.directory(self.root / 'projects')) as other:
            def inspect(*args):
                fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return True
            with patch.object(c, 'tree_unused', side_effect=inspect):
                self.assertEqual(c.prune_project('expired'), 0)
        self.assertTrue((target / 'source').exists())

    def test_replaced_path_after_scan_is_not_deleted(self):
        target = self.mirror('expired')
        def inspect(*args):
            target.rename(self.root / 'saved')
            target.mkdir()
            (target / 'replacement').write_text('not scanned')
            return True
        with patch.object(c, 'tree_unused', side_effect=inspect):
            self.assertEqual(c.prune_project('expired'), 0)
        self.assertTrue((target / 'replacement').exists())
        self.assertTrue((self.root / 'saved/source').exists())

    @host_process_test
    @unittest.skipUnless(sys.platform == 'darwin', 'native runner and macOS lsof')
    def test_killed_supervisor_preserves_orphan_then_recovers_outputs(self):
        target = self.mirror('crashed', 0)
        pidfile, childfile = self.root / 'run/crashed.pid', self.root / 'child.pid'
        release = self.root / 'release'
        executor = Path(__file__).with_name('worker-exec').read_text()
        cleanup = executor.split('cleanup() {', 1)[1].split('\n}', 1)[0]
        script = ('set -eu\npidfile="$1"; job_tmp="$2"; capacity_lease=""\n'
                  'cleanup() {' + cleanup + '\n}\ntrap cleanup EXIT\n'
                  'echo $$ > "$pidfile"\n"$3" -c "$4" "$5" "$6" &\n'
                  'while [ ! -e "$7" ]; do sleep 0.02; done\n')
        child_code = ('import os,pathlib,sys,time; os.setsid(); '
                      'f=open(sys.argv[1]); pathlib.Path(sys.argv[2]).write_text(str(os.getpid())); time.sleep(60)')
        runner = Path(__file__).with_name('worker-runner.py')
        fd = c.directory(target)
        fcntl.flock(fd, fcntl.LOCK_EX)
        parent = subprocess.Popen([sys.executable, str(runner), '/bin/bash', '-c', script,
            'fixture', str(pidfile), str(self.root / 'job-tmp'), sys.executable,
            child_code, str(target / 'source'), str(childfile), str(release)],
            cwd='/', pass_fds=(fd,), env=dict(os.environ, AI_LINK_WORKER_CACHE_FD=str(fd),
            AI_LINK_WORKER_CACHE_WRAPPED='crashed'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(fd)
        child = shell = None
        def wait_for(predicate):
            deadline = time.monotonic() + 5
            while not predicate() and time.monotonic() < deadline:
                time.sleep(.02)
            self.assertTrue(predicate())
        def gone(pid):
            try:
                os.kill(pid, 0)
                return False
            except ProcessLookupError:
                return True
        try:
            wait_for(childfile.exists)
            child, shell = int(childfile.read_text()), int(pidfile.read_text())
            parent.kill()
            parent.wait(timeout=5)
            release.touch()
            wait_for(lambda: gone(shell))
            self.assertTrue(pidfile.exists())
            with patch.object(c, 'tree_unused', self.real_gate):
                self.assertEqual(c.prune(), 0)
                self.assertTrue((target / 'source').exists())
                os.kill(child, 15)
                wait_for(lambda: gone(child))
                self.assertEqual(c.prune(), 0)
            self.assertFalse((target / 'source').exists())
            self.assertFalse(pidfile.exists())
        finally:
            if parent.poll() is None:
                parent.kill()
                parent.wait(timeout=5)
            for pid in (child, shell):
                if pid is not None:
                    try:
                        os.kill(pid, 9)
                    except ProcessLookupError:
                        pass

    def test_recovery_scan_requires_canary_and_rejects_unknown_or_open_files(self):
        target = self.mirror('scan')
        with c.descriptor(c.directory(target)) as fd:
            canary = f'p{os.getpid()}\0f{fd}\0tDIR\0n{target}\0\n'.encode()
            for output, error, rc, expected in (
                    (canary, b'', 0, True),
                    (b'', b'', 0, None),
                    (canary, b'partial snapshot', 0, None),
                    (canary, b'', 1, None),
                    (canary + b'p123\0f1\0tREG\0', b'', 0, None),
                    (canary + f'p123\0f3\0tREG\0n{target}/source\0'.encode(), b'', 0, False)):
                with self.subTest(output=output, rc=rc), patch.object(c.subprocess, 'run',
                        return_value=subprocess.CompletedProcess([], rc, output, error)):
                    self.assertEqual(self.real_gate(target, fd), expected)
            for error in (OSError('missing'), subprocess.TimeoutExpired('lsof', 15)):
                with patch.object(c.subprocess, 'run', side_effect=error):
                    self.assertFalse(self.real_gate(target, fd))

    @host_process_test
    @unittest.skipUnless(sys.platform == 'darwin', 'native macOS lsof')
    def test_native_scan_protects_process_with_open_file_outside_its_cwd(self):
        target = self.mirror('scan')
        child = subprocess.Popen([sys.executable, '-c',
            'import sys,time; f=open(sys.argv[1]); print("ready",flush=True); time.sleep(30)',
            str(target / 'source')], cwd='/', stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), 'ready')
            with c.descriptor(c.directory(target)) as fd:
                self.assertFalse(self.real_gate(target, fd))
                child.terminate()
                child.wait(timeout=5)
                self.assertTrue(self.real_gate(target, fd))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            child.stdout.close()

    def test_live_process_group_protects_dead_leader(self):
        self.mirror('group')
        (self.root / 'run/group.pid').write_text('12345')
        with patch.object(c.os, 'kill', side_effect=[ProcessLookupError(), None]) as kill:
            self.assertTrue(c.live('group'))
            self.assertEqual([call.args for call in kill.call_args_list], [(12345, 0), (-12345, 0)])

    def test_recovery_scan_refusal_preserves_old_copy(self):
        target = self.mirror('unsafe')
        with patch.object(c, 'tree_unused', return_value=False):
            self.assertEqual(c.prune(), 0)
        self.assertTrue((target / 'source').exists())

    def test_dead_run_is_cleaned_but_prepared_mirror_is_preserved(self):
        abandoned, prepared = self.mirror('abandoned', 0), self.mirror('prepared', 0)
        pid = self.root / 'run/abandoned.pid'
        pid.write_text('12345')
        with patch.object(c.os, 'kill', side_effect=ProcessLookupError()):
            self.assertEqual(c.prune(), 0)
        self.assertFalse((abandoned / 'source').exists())
        self.assertFalse(pid.exists())
        self.assertTrue((prepared / 'source').exists())

    def test_prepare_clears_dead_run_before_next_transfer(self):
        self.mirror('prepared', 0)
        pid = self.root / 'run/prepared.pid'
        pid.write_text('12345')
        def execute(*args):
            self.assertFalse(pid.exists())
            raise OSError('stop fixture exec')
        with patch.object(c.os, 'kill', side_effect=ProcessLookupError()), \
             patch.object(c.os, 'execvpe', side_effect=execute):
            self.assertRaises(OSError, c.wrap, 'prepared', ['/bin/true'])

    def test_missing_lockfile_with_invalid_cache_parent_does_not_break_cleanup(self):
        tree = self.root / 'fixture'
        tree.mkdir()
        outside = self.root / 'outside'
        outside.mkdir()
        marker = outside / ('.clone-' + 'd' * 32)
        marker.write_bytes(b'not ours')
        cache = tree / 'cache'
        cache.symlink_to(outside, target_is_directory=True)
        c.sync_tree_archives(tree, ('cache',), True)
        self.assertEqual(marker.read_bytes(), b'not ours')
        cache.unlink()
        cache.write_bytes(b'not a directory')
        c.sync_tree_archives(tree, ('cache',), True)
        self.assertEqual(cache.read_bytes(), b'not a directory')

    def test_abandoned_clone_is_removed_even_without_lockfile(self):
        tree = self.root / 'fixture'
        leaf = tree / '.worker/cache/npm/_cacache/content-v2/sha512/aa/bb'
        leaf.mkdir(parents=True)
        temporary = leaf / ('.clone-' + 'd' * 32)
        temporary.write_bytes(b'abandoned')
        c.sync_tree_archives(tree, ('.worker', 'cache', 'npm'), True)
        self.assertFalse(temporary.exists())
        c.sync_tree_archives(tree, ('missing',), True)

    def test_low_space_harvest_sweeps_only_clones_without_retaining_archives(self):
        worker = self.root / 'worker'
        tree = worker / 'projects/fixture'
        leaf = tree / '.worker/cache/npm/_cacache/content-v2/sha512/aa/bb'
        leaf.mkdir(parents=True)
        archive = leaf / ('c' * 124)
        archive.write_bytes(b'keep private npm content')
        temporary = leaf / ('.clone-' + 'd' * 32)
        temporary.write_bytes(b'abandoned')
        unknown = leaf / '.clone-not-ours'
        unknown.write_bytes(b'keep')
        with patch.object(c, 'ROOT', worker), \
             patch.object(c, 'lockfile_archives', return_value={'aabb' + 'c' * 124}), \
             patch.object(c.shutil, 'disk_usage', return_value=type('Usage', (), {'free': 11 * 1024**3})()), \
             patch.object(c, 'transfer_archives') as transfer:
            c.sync_tree_archives(tree, ('.worker', 'cache', 'npm'), True)
            transfer.assert_not_called()
        self.assertFalse(temporary.exists())
        self.assertTrue(archive.exists())
        self.assertTrue(unknown.exists())

    def test_parallel_seeds_share_lock_and_busy_harvest_does_not_queue_seed(self):
        worker = self.root / 'worker'
        shared = worker / 'npm-archives'
        shared.mkdir(parents=True)
        tree = worker / 'projects/fixture'
        tree.mkdir(parents=True)
        with c.descriptor(c.directory(shared)) as other, \
             patch.object(c, 'ROOT', worker), \
             patch.object(c, 'lockfile_archives', return_value={'0' * 128}), \
             patch.object(c, 'transfer_archives', return_value=set()) as transfer, \
             patch.object(c, 'index_archives'):
            fcntl.flock(other, fcntl.LOCK_SH)
            c.sync_tree_archives(tree, ('.worker', 'cache', 'npm'), False)
            transfer.assert_called_once()
            transfer.reset_mock()
            fcntl.flock(other, fcntl.LOCK_EX)
            started = time.monotonic()
            c.sync_tree_archives(tree, ('.worker', 'cache', 'npm'), False)
            self.assertLess(time.monotonic() - started, 1)
            transfer.assert_not_called()

    def test_terminal_codex_cache_pruned_without_node_modules_but_live_kept(self):
        task = 'task-11111111-1111-1111-1111-111111111111'
        worker = self.root / 'worker'
        root = self.root / 'ai-link-codex'
        (worker / 'projects').mkdir(parents=True)
        locks = root / 'run/task-locks'
        locks.mkdir(parents=True)
        (locks / '.claim.guard').touch()
        attempt = root / 'tasks' / task / 'attempt-1'
        attempt.mkdir(parents=True)
        meta = attempt / 'meta.json'
        meta.write_text(json.dumps({'state': 'done', 'exit_code': 0}))
        os.utime(meta, (1, 1))
        tree = root / 'worktrees' / task[5:] / 'attempt-1'
        cache = tree / '.git/ai-link-npm-cache'
        cache.mkdir(parents=True)
        (cache / 'archive').write_bytes(b'disposable')
        (tree / 'source.ts').write_text('preserve')
        pid = attempt / 'runner.pid'
        pid.write_text(str(os.getpid()))
        original_remove = c.remove_tree
        def remove_unlocked(path):
            with (locks / '.claim.guard').open('r+') as guard:
                fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            original_remove(path)
        with patch.object(c, 'ROOT', worker), \
             patch.dict(c.PROFILE, {'state_root': str(root)}), \
             patch.object(c.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'')), \
             patch.object(c, 'tree_unused', return_value=True) as unused, \
             patch.object(c, 'remove_tree', side_effect=remove_unlocked), \
             patch.object(c, 'sync_heavy_archives', side_effect=ValueError('fixture cache miss')):
            self.assertEqual(c.prune_codex_dependencies(), 0)
            self.assertTrue(cache.exists())
            pid.unlink()
            self.assertEqual(c.prune_codex_dependencies(), 1)
            for status, code in ((status, code) for status in ('failed', 'cancelled', 'crashed', 'done')
                                 for code in (70, None)):
                with self.subTest(status=status, exit_code=code):
                    cache.mkdir()
                    (cache / 'archive').write_bytes(b'disposable')
                    (tree / 'node_modules').mkdir()
                    (tree / 'node_modules/dependency.js').write_text('reinstallable')
                    (attempt / 'recovery.patch').write_text('preserve patch')
                    meta.write_text(json.dumps({'state': status, 'work_preserved': True,
                                                **({'exit_code': code} if code is not None else {})}))
                    terminal = meta.read_text()
                    def changed_during_scan(_target, _opened):
                        meta.write_text('{"state":"running","exit_code":70}')
                        return True
                    unused.side_effect = changed_during_scan
                    self.assertEqual(c.prune_codex_dependencies(), 0)
                    self.assertTrue(cache.exists())
                    unused.side_effect = None
                    meta.write_text(terminal)
                    active = locks / (task[5:] + '.attempt-2.lock')
                    active.mkdir()
                    self.assertEqual(c.prune_codex_dependencies(), 0)
                    self.assertTrue(cache.exists())
                    active.rmdir()
                    self.assertEqual(c.prune_codex_dependencies(), 2)
                    self.assertTrue(meta.exists())
                    self.assertEqual((attempt / 'recovery.patch').read_text(), 'preserve patch')
        self.assertFalse(cache.exists())
        self.assertEqual((tree / 'source.ts').read_text(), 'preserve')

    def test_seed_deadline_kills_running_index_child(self):
        pidfile = self.root / 'index-child.pid'
        run = subprocess.run
        def slow_index(_argv, **kwargs):
            program = ('import os,time,pathlib; '
                       f'pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())); '
                       'time.sleep(30)')
            return run([sys.executable, '-c', program], **kwargs)
        def seed(_project, _harvest):
            c.index_archives(self.root, {'0' * 128})
        started = time.monotonic()
        with patch.object(c, '_sync_heavy_archives', side_effect=seed), \
             patch.object(c.subprocess, 'run', side_effect=slow_index):
            self.assertRaises(TimeoutError, c.sync_heavy_archives, 'fixture')
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(pidfile.exists())
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pidfile.read_text()), 0)

    def test_codex_cache_accepts_only_exact_private_attempt_path(self):
        tree = self.root / 'ai-link-codex/worktrees/11111111-1111-1111-1111-111111111111/attempt-1'
        with patch.dict(c.PROFILE, {'state_root': str(self.root / 'ai-link-codex')}), \
             patch.object(c, 'sync_tree_archives') as sync:
            c._sync_codex_archives(str(tree), harvest=True)
            sync.assert_called_once_with(tree, ('.git', 'ai-link-npm-cache'), True)
            for invalid in (str(self.root), str(tree / 'child'), str(tree.parent / 'attempt-0'),
                            str(tree).replace('11111111-1111-1111-1111-111111111111', 'not-a-task')):
                self.assertRaises(ValueError, c._sync_codex_archives, invalid)
            self.assertEqual(sync.call_count, 1)

    def test_archive_gc_continues_after_one_unlink_failure(self):
        leaf = self.root / 'sha512/00/00'
        leaf.mkdir(parents=True)
        stuck, removable = leaf / ('0' * 124), leaf / ('1' * 124)
        for path in (stuck, removable):
            path.write_bytes(b'cache')
            os.utime(path, (1, 1))
        unlink = os.unlink
        def fail_one(path, **kwargs):
            if path == stuck.name:
                raise PermissionError('fixture locked archive')
            return unlink(path, **kwargs)
        with c.descriptor(c.directory(self.root)) as root, patch.object(c.os, 'unlink', side_effect=fail_one):
            c.trim_archives(root, budget=0)
        self.assertTrue(stuck.exists())
        self.assertFalse(removable.exists())

    @unittest.skipUnless(sys.platform == 'darwin', 'requires native file metadata')
    def test_archive_extended_attributes_are_not_shared(self):
        source = self.root / 'source-attributes'
        source.write_bytes(b'archive')
        digest = hashlib.sha512(source.read_bytes()).hexdigest()
        subprocess.run(['/usr/bin/xattr', '-w', 'com.ai-link.cache-test', 'fixture', str(source)], check=True)
        destination = self.root / 'destination-attributes'
        destination.mkdir()
        with c.descriptor(os.open(source, os.O_RDONLY)) as src, \
             c.descriptor(c.directory(destination)) as dst:
            self.assertTrue(c.clone_archive(src, dst, digest[4:], digest))
        attrs = subprocess.run(['/usr/bin/xattr', str(destination / digest[4:])], capture_output=True, text=True, check=True)
        self.assertNotIn('com.ai-link.cache-test', attrs.stdout)
        original = subprocess.run(['/usr/bin/xattr', str(source)], capture_output=True, text=True, check=True)
        self.assertIn('com.ai-link.cache-test', original.stdout)

    def test_cache_deadline_is_restored_and_not_swallowed_as_miss(self):
        with patch.object(c.signal, 'signal') as handler, patch.object(c.signal, 'alarm') as alarm, \
             patch.object(c, '_sync_heavy_archives', side_effect=TimeoutError('expired')):
            self.assertRaises(TimeoutError, c.sync_heavy_archives, 'project')
            self.assertEqual(alarm.call_args_list, [unittest.mock.call(3), unittest.mock.call(0)])
            self.assertEqual(handler.call_count, 2)
        with c.descriptor(c.directory(self.root)) as fd, \
             patch.object(c, 'archive_directory', side_effect=TimeoutError('expired')):
            self.assertRaises(TimeoutError, c.transfer_archives, fd, fd, {'0' * 128})

    def test_archive_trim_respects_budget_age_and_non_digest_files(self):
        store = self.root / 'archives'
        leaf = store / 'sha512/00/00'
        leaf.mkdir(parents=True)
        old, fresh = leaf / ('0' * 124), leaf / ('1' * 124)
        old.write_bytes(b'old')
        fresh.write_bytes(b'fresh')
        os.utime(old, (1, 1))
        (leaf / 'unrelated').write_bytes(b'keep')
        staging = leaf / ('.clone-' + 'a' * 32)
        staging.write_bytes(b'interrupted')
        with c.descriptor(c.directory(store)) as fd:
            c.trim_archives(fd, budget=5)
        self.assertFalse(old.exists())
        self.assertFalse(staging.exists())
        self.assertTrue(fresh.exists())
        self.assertEqual((leaf / 'unrelated').read_bytes(), b'keep')

    def test_archive_sync_miss_and_symlink_workdir(self):
        work = self.mirror('sample')
        with patch.object(c, 'transfer_archives') as transfer:
            c.sync_heavy_archives('sample')
            transfer.assert_not_called()
        (self.root / 'projects/linked').symlink_to(work)
        self.assertRaises(ValueError, c.sync_heavy_archives, 'linked')

    def test_archive_index_uses_native_api_without_inherited_node_options(self):
        runtime = self.root / 'bin/node'
        cacache = self.root / 'npm/node_modules/cacache'
        with patch.dict(os.environ, {'NODE_OPTIONS': '--require=/untrusted.js',
                                     'AI_LINK_NODE_BIN': str(runtime), 'AI_LINK_NPM_CACACHE': str(cacache)}), \
             patch.object(c.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            c.index_archives(self.root, {'0' * 128, '../escape'})
        args, kwargs = run.call_args
        self.assertEqual(args[0][0], '/usr/bin/sandbox-exec')
        self.assertNotIn(str(runtime), args[0])
        self.assertNotIn(str(cacache), args[0])
        self.assertIn('/usr/local/bin/node', args[0])
        self.assertEqual(args[0][-2:], [str(self.root), '/usr/local/lib/node_modules/npm/node_modules/cacache'])
        self.assertEqual(len(json.loads(kwargs['input'])), 1)
        self.assertNotIn('NODE_OPTIONS', kwargs['env'])
        self.assertEqual(kwargs['timeout'], 30)

    def test_archive_index_failure_is_explicit(self):
        with patch.object(c.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1)):
            self.assertRaisesRegex(ValueError, 'indexing failed', c.index_archives, self.root, {'0' * 128})

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('AI_LINK_WORKER_CACHE_NPM_TEST') == '1',
                         'opt-in native npm integration')
    def test_offline_install_uses_private_archive_after_source_deleted(self):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode='w:gz') as tar:
            for name, payload in {'package.json': b'{"name":"cache-fixture","version":"1.0.0"}',
                                  'index.js': b'module.exports = 42;\n'}.items():
                info = tarfile.TarInfo('package/' + name)
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
        payload = archive.getvalue()
        digest = hashlib.sha512(payload).hexdigest()
        source = self.root / 'npm-archives'
        blob = source / 'sha512' / digest[:2] / digest[2:4] / digest[4:]
        blob.parent.mkdir(parents=True)
        blob.write_bytes(payload)
        work = self.mirror('npm-fixture')
        (work / 'package.json').write_text(json.dumps({'name': 'consumer', 'version': '1.0.0',
                                                     'dependencies': {'cache-fixture': '1.0.0'}}))
        (work / 'package-lock.json').write_text(json.dumps({'name': 'consumer', 'version': '1.0.0',
            'lockfileVersion': 3, 'packages': {
                '': {'name': 'consumer', 'version': '1.0.0', 'dependencies': {'cache-fixture': '1.0.0'}},
                'node_modules/cache-fixture': {'version': '1.0.0',
                    'resolved': 'https://registry.npmjs.org/cache-fixture/-/cache-fixture-1.0.0.tgz',
                    'integrity': 'sha512-' + base64.b64encode(bytes.fromhex(digest)).decode()}}}))
        cache = work / '.worker/cache/npm'
        content = cache / '_cacache/content-v2'
        content.mkdir(parents=True)
        c.sync_heavy_archives('npm-fixture')
        blob.unlink()  # Shared-store GC must not invalidate the private snapshot.
        for config in ('user.npmrc', 'global.npmrc'):
            (self.root / config).write_text('')
        env = dict(os.environ, npm_config_cache=str(cache), npm_config_offline='true',
                   npm_config_userconfig=str(self.root / 'user.npmrc'),
                   npm_config_globalconfig=str(self.root / 'global.npmrc'))
        env['PATH'] = '/usr/local/bin:/usr/bin:/bin'
        result = subprocess.run(['/usr/local/bin/npm', 'ci', '--offline', '--ignore-scripts',
                                 '--no-audit', '--no-fund'], cwd=work, env=env,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((work / 'node_modules/cache-fixture/index.js').read_bytes(),
                         b'module.exports = 42;\n')
        verified = subprocess.run(['/usr/local/bin/npm', 'cache', 'verify'], cwd=work,
                                  env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
        # npm ci removes and reconstructs node_modules itself. Verify that its
        # ordinary cache maintenance did not break the second offline install.
        repeated = subprocess.run(['/usr/local/bin/npm', 'ci', '--offline', '--ignore-scripts',
                                   '--no-audit', '--no-fund'], cwd=work, env=env,
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual(repeated.returncode, 0, repeated.stdout + repeated.stderr)
        c.sync_heavy_archives('npm-fixture', harvest=True)
        self.assertEqual(blob.read_bytes(), payload)
        os.utime(blob, (1, 1))
        with patch.object(c, 'clone_archive') as clone, patch.object(c, 'index_archives') as index:
            c.sync_heavy_archives('npm-fixture')
            clone.assert_not_called()
            self.assertEqual(index.call_args.args[1], set())
        self.assertGreater(blob.stat().st_mtime, time.time() - 5)
        # Exercise the same common store through the Codex attempt validator.
        worker = self.root / 'worker'
        worker.mkdir()
        source.rename(worker / 'npm-archives')
        tree = self.root / 'ai-link-codex/worktrees/11111111-1111-1111-1111-111111111111/attempt-1'
        tree.mkdir(parents=True)
        subprocess.run(['/usr/bin/git', 'init', '-q', str(tree)], check=True)
        for name in ('package.json', 'package-lock.json'):
            (tree / name).write_bytes((work / name).read_bytes())
        with patch.object(c, 'ROOT', worker), \
             patch.dict(c.PROFILE, {'state_root': str(self.root / 'ai-link-codex')}):
            c.sync_heavy_archives(str(tree), codex=True)
            codex_env = dict(env, npm_config_cache=str(tree / '.git/ai-link-npm-cache'))
            codex_install = subprocess.run(['/usr/local/bin/npm', 'ci', '--offline', '--ignore-scripts',
                                            '--no-audit', '--no-fund'], cwd=tree, env=codex_env,
                                           capture_output=True, text=True, timeout=60)
            self.assertEqual(codex_install.returncode, 0, codex_install.stdout + codex_install.stderr)
            shared_blob = worker / 'npm-archives/sha512' / digest[:2] / digest[2:4] / digest[4:]
            shared_blob.unlink()
            c.sync_heavy_archives(str(tree), harvest=True, codex=True)
            self.assertEqual(shared_blob.read_bytes(), payload)
            status = subprocess.run(['/usr/bin/git', '-C', str(tree), 'status', '--porcelain', '--untracked-files=all'],
                                    check=True, capture_output=True, text=True)
            self.assertNotIn('ai-link-npm-cache', status.stdout)
        outside = self.root / 'outside-index'
        outside.mkdir()
        index_path = cache / '_cacache/index-v5'
        index_path.rename(self.root / 'saved-index')
        index_path.symlink_to(outside)
        self.assertRaises(ValueError, c.index_archives, cache / '_cacache', {digest})
        self.assertEqual(list(outside.iterdir()), [])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.scope = patch.object(c, "ROOT", self.root)
        self.scope.start()
        self.addCleanup(self.scope.stop)
        self.real_gate = c.tree_unused
        gate = patch.object(c, 'tree_unused', return_value=True)
        gate.start()
        self.addCleanup(gate.stop)
        for name in ("projects", "identities", "run"):
            (self.root / name).mkdir()

    def mirror(self, name, days=8):
        target = self.root / "projects" / name
        target.mkdir()
        (target / "source").write_text("disposable")
        identity = self.root / "identities" / (name + ".json")
        identity.write_text("{}")
        age = time.time() - days * c.DAY
        os.utime(identity, (age, age))
        return target

    def test_old_removed_fresh_unregistered_and_results_preserved(self):
        old, fresh = self.mirror("old"), self.mirror("fresh", 0)
        other = self.root / "projects/.conformance-probe"
        other.mkdir()
        results = self.root / "ai-link-codex"
        results.mkdir()
        self.assertEqual(c.prune(), 1)
        self.assertFalse(old.exists())
        self.assertTrue(fresh.exists() and other.exists() and results.exists())

    def test_orphan_pruning_respects_age_usage_and_service_paths(self):
        projects = self.root / "projects"
        old = time.time() - 2 * c.DAY
        for name in ("orphan", "live", "used", "locked", "unsafe-passport",
                     ".conformance-probe", ".pruned.fixture", ".service", "fresh"):
            target = projects / name
            target.mkdir()
            (target / "data").write_text("keep until eligible")
            if name != "fresh":
                os.utime(target, (old, old))
        (self.root / "run/live.pid").write_text(str(os.getpid()))
        (self.root / "identities/unsafe-passport.json").symlink_to(self.root / "missing")
        (projects / "linked").symlink_to(projects / ".service")
        with c.descriptor(c.directory(projects / "locked")) as locked, \
             patch.object(c, "tree_unused", side_effect=lambda target, fd: target.name != "used"):
            fcntl.flock(locked, fcntl.LOCK_EX)
            self.assertEqual(c.prune(), 1)
        self.assertEqual({path.name for path in projects.iterdir()},
                         {"fresh", "live", "used", "locked", "unsafe-passport", "linked",
                          ".conformance-probe", ".pruned.fixture", ".service"})

    def test_orphan_that_gets_an_identity_during_scan_is_preserved(self):
        target = self.mirror("claimed")
        passport = self.root / "identities/claimed.json"
        passport.unlink()
        old = time.time() - 2 * c.DAY
        os.utime(target, (old, old))

        def inspect(path, fd):
            passport.write_text("{}")
            return True

        with patch.object(c, "tree_unused", side_effect=inspect):
            self.assertEqual(c.prune(), 0)
        self.assertTrue((target / "source").exists())
        self.assertTrue(passport.exists())

    def test_project_budget_keeps_live_used_busy_and_prepared_copies(self):
        names = ("live", "used", "busy", "prepared", "abandoned", "finished", "newest")
        for index, name in enumerate(names):
            target = self.mirror(name, 2 - index / 4)
            (target / ".worker").mkdir()
            (target / ".worker/data").write_bytes(bytes(128))
            # Cloned dependencies share blocks with the image; not budgeted.
            (target / "node_modules").mkdir()
            (target / "node_modules/clone").write_bytes(bytes(4096))
        expired = self.mirror("expired")
        (self.root / "run/live.pid").write_text(str(os.getpid()))
        (self.root / "run/abandoned.pid").write_text("12345")
        for name in ("used", "busy", "finished", "newest"):
            (self.root / "run" / (name + ".finished")).touch()
        with c.descriptor(c.directory(self.root / "projects/busy")) as busy, \
             patch.object(c, "tree_unused", side_effect=lambda target, fd: target.name != "used"), \
             patch.object(c, "pid_reused", side_effect=lambda path, pid: pid == 12345), \
             patch.dict(os.environ, AI_LINK_WORKER_PROJECT_BUDGET_BYTES="700"):
            fcntl.flock(busy, fcntl.LOCK_EX)
            self.assertEqual(c.prune(), 3)
        self.assertFalse(expired.exists())
        for name in ("abandoned", "finished"):
            self.assertFalse((self.root / "projects" / name).exists())
            self.assertFalse((self.root / "identities" / (name + ".json")).exists())
        for name in ("live", "used", "busy", "prepared", "newest"):
            self.assertTrue((self.root / "projects" / name / ".worker/data").exists())

    def test_successful_finish_leaves_copy_eligible_for_later_budget_pruning(self):
        target = self.mirror("finished", 0)
        (target / ".worker").mkdir()
        (target / ".worker/data").write_bytes(b"retained")
        with c.descriptor(c.directory(target)) as fd:
            c.clean_outputs("finished", fd)
        (target / ".worker").mkdir(exist_ok=True)
        (target / ".worker/data").write_bytes(b"retained")
        with patch.object(c, "clean_outputs", wraps=c.clean_outputs) as clean:
            self.assertEqual(c.prune(), 0)
            clean.assert_not_called()
        with patch.dict(os.environ, AI_LINK_WORKER_PROJECT_BUDGET_BYTES="0"):
            # The budget walk is throttled to once an hour.
            self.assertEqual(c.prune(), 0)
            (self.root / "run/project-budget.stamp").unlink()
            self.assertEqual(c.prune(), 1)
        self.assertFalse(target.exists())

    def test_cloned_node_modules_do_not_count_toward_the_project_budget(self):
        target = self.mirror("finished", 0)
        (target / "source").unlink()
        (target / "node_modules").mkdir()
        (target / "node_modules/clone").write_bytes(bytes(4096))
        (self.root / "run/finished.finished").write_bytes(c.CLEANED_MARKER)
        with patch.dict(os.environ, AI_LINK_WORKER_PROJECT_BUDGET_BYTES="1"):
            self.assertEqual(c.prune(), 0)
        self.assertTrue(target.exists())

    def test_disappearing_file_does_not_hide_live_project_size(self):
        live = self.mirror("live", 0)
        (live / "data").write_bytes(bytes(128))
        (live / "vanishing").touch()
        (self.root / "run/live.pid").write_text(str(os.getpid()))
        finished = self.mirror("finished", 0)
        (finished / "node_modules").mkdir()
        (finished / "node_modules/data").write_bytes(b"dependency")
        (self.root / "run/finished.finished").write_bytes(c.CLEANED_MARKER)
        original = os.listdir
        live_inode = live.stat().st_ino

        def listdir(path):
            names = original(path)
            if isinstance(path, int) and os.fstat(path).st_ino == live_inode:
                (live / "vanishing").unlink()
            return names

        with patch.object(c.os, "listdir", side_effect=listdir), \
             patch.dict(os.environ, AI_LINK_WORKER_PROJECT_BUDGET_BYTES="140"):
            self.assertEqual(c.prune(), 1)
        self.assertTrue(live.exists())
        self.assertFalse(finished.exists())

    def test_live_pid_and_locked_transfer_survive(self):
        live, transfer = self.mirror("live"), self.mirror("transfer")
        (self.root / "run/live.pid").write_text(str(os.getpid()))
        with c.descriptor(c.directory(transfer)) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH)
            self.assertEqual(c.prune(), 0)
        self.assertTrue(live.exists() and transfer.exists())

    def test_symlink_and_failed_deletion_retry(self):
        target = self.mirror("old")
        target.rename(self.root / "outside")
        target.symlink_to(self.root / "outside")
        self.assertEqual(c.prune(), 0)
        self.mirror("delete")
        with patch.object(c, "remove_tree", side_effect=OSError("busy")):
            self.assertEqual(c.prune(), 0)
        self.assertEqual(c.prune(), 1)
        self.assertTrue((self.root / "outside/source").exists())

    def test_three_day_retention_and_wrap_exit_code(self):
        for number in range(26):
            self.mirror("p" + str(number), 2)
        with patch.object(c.shutil, "disk_usage", return_value=type("Usage", (), {"free": 100 * 1024**3})()):
            self.assertEqual(c.prune(), 0)
        with patch.object(c.os, "execvpe", side_effect=OSError("fixture exec")) as execute:
            self.assertRaises(OSError, c.wrap, "p9", ["/bin/true"])
            self.assertEqual(execute.call_args.args[:2], ("/bin/true", ["/bin/true"]))
        self.assertLess(time.time() - (self.root / "identities/p9.json").stat().st_mtime, 5)
        with patch.object(c.shutil, "disk_usage", return_value=type("Usage", (), {"free": 0})()):
            self.assertEqual(c.prune(), 0)
        self.mirror("expired", 3.01)
        self.assertEqual(c.prune(), 1)

    def test_finish_keeps_dependencies_and_never_follows_symlinks(self):
        target = self.mirror("finished", 0)
        for name in ("node_modules", ".worker", "packages/a/node_modules", "dist"):
            path = target / name
            path.mkdir(parents=True)
            (path / "data").write_text("fixture")
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "keep").write_text("safe")
        (target / "linked").symlink_to(outside)
        with c.descriptor(c.directory(target)) as fd, patch.dict(os.environ, AI_LINK_WORKER_CACHE_FD=str(fd)):
            fcntl.flock(fd, fcntl.LOCK_SH)
            c.clean_outputs("finished")
        self.assertFalse((target / "source").exists() or (target / "dist").exists())
        for name in ("node_modules", ".worker", "packages/a/node_modules"):
            self.assertTrue((target / name / "data").exists())
        self.assertTrue((outside / "keep").exists())

    def test_runner_finish_schedules_prune_even_if_output_cleanup_fails(self):
        with patch.object(sys, "argv", ["cache", "finish", "demo"]), \
             patch.dict(os.environ, AI_LINK_WORKER_SCHEDULE_PRUNE="1"), \
             patch.object(c, "clean_outputs", side_effect=OSError("fixture")), \
             patch.object(c, "schedule_prune") as prune:
            with self.assertRaises(OSError):
                c.main()
            prune.assert_called_once_with()

    def test_legacy_runner_finishes_with_its_inherited_lock(self):
        target = self.mirror("legacy", 0)
        with c.descriptor(c.directory(target)) as fd, \
             patch.dict(os.environ, PRO_WORKER_CACHE_FD=str(fd), PRO_WORKER_SCHEDULE_PRUNE="1"), \
             patch.object(sys, "argv", ["cache", "finish", "legacy"]), \
             patch.object(c, "schedule_prune") as prune:
            os.environ.pop("AI_LINK_WORKER_CACHE_FD", None)
            os.environ.pop("AI_LINK_WORKER_SCHEDULE_PRUNE", None)
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.assertEqual(c.main(), 0)
            prune.assert_called_once_with()
        self.assertFalse((target / "source").exists())

    def test_finish_skips_another_transfer(self):
        target = self.mirror("busy", 0)
        with c.descriptor(c.directory(target)) as fd, c.descriptor(c.directory(target)) as other:
            fcntl.flock(other, fcntl.LOCK_SH)
            with patch.dict(os.environ, AI_LINK_WORKER_CACHE_FD=str(fd)):
                c.clean_outputs("busy")
        self.assertTrue((target / "source").exists())

    def test_interrupted_finish_retries_without_waiting_three_days(self):
        target = self.mirror("retry", 0)
        deps = target / "node_modules"
        deps.mkdir()
        (deps / "keep").write_text("dependency")
        with c.descriptor(c.directory(target)) as fd:
            with patch.object(c.os, "listdir", side_effect=OSError("interrupted")):
                self.assertRaises(OSError, c.clean_outputs, "retry", fd)
        self.assertTrue((self.root / "run/retry.finished").exists())
        self.assertEqual(c.prune(), 0)  # dependency mirror is retained
        self.assertFalse((target / "source").exists())
        self.assertTrue((deps / "keep").exists())
        self.assertEqual((self.root / "run/retry.finished").read_bytes(), c.CLEANED_MARKER)

    def test_new_transfer_clears_completion_before_exec(self):
        target = self.mirror("reuse", 0)
        marker = self.root / "run/reuse.finished"
        marker.touch()
        def execute(*args):
            self.assertFalse(marker.exists())
            raise OSError("fixture exec")
        with patch.object(c.os, "execvpe", side_effect=execute):
            self.assertRaises(OSError, c.wrap, "reuse", ["/bin/true"])
        c.prune()
        self.assertTrue((target / "source").exists())

    def test_unreadable_subdirectory_preserves_retry_marker(self):
        target = self.mirror("unreadable", 0)
        nested = target / "dist"
        nested.mkdir()
        (nested / "output").write_text("build")
        original = c.os.listdir
        def scan(path):
            if os.fstat(path).st_ino == nested.stat().st_ino:
                raise PermissionError("fixture unreadable directory")
            return original(path)
        with c.descriptor(c.directory(target)) as fd:
            with patch.object(c.os, "listdir", side_effect=scan):
                self.assertRaises(PermissionError, c.clean_outputs, "unreadable", fd)
        self.assertTrue((self.root / "run/unreadable.finished").exists())
        c.prune()
        self.assertFalse(nested.exists())
        self.assertEqual((self.root / "run/unreadable.finished").read_bytes(), c.CLEANED_MARKER)

    def test_directory_replaced_by_symlink_cannot_delete_external_files(self):
        target = self.mirror("replacement", 0)
        (target / "dist").mkdir()
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "keep").write_text("external data")
        original = c.os.open
        def opening(path, flags, *args, **kwargs):
            if path == "dist":
                (target / "dist").rmdir()
                (target / "dist").symlink_to(outside)
            return original(path, flags, *args, **kwargs)
        with c.descriptor(c.directory(target)) as fd:
            with patch.object(c.os, "open", side_effect=opening):
                self.assertRaises(OSError, c.clean_outputs, "replacement", fd)
        self.assertEqual((outside / "keep").read_text(), "external data")
        c.prune()
        self.assertEqual((outside / "keep").read_text(), "external data")

    def test_completion_marker_cannot_override_live_or_transfer_lock(self):
        target = self.mirror("protected", 0)
        (self.root / "run/protected.finished").touch()
        with c.descriptor(c.directory(target)) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH)
            c.prune()
        self.assertTrue((target / "source").exists())
        (self.root / "run/protected.pid").write_text(str(os.getpid()))
        c.prune()
        self.assertTrue((target / "source").exists())

    def test_failed_fresh_cleanup_does_not_block_other_projects(self):
        broken = self.mirror("broken", 1)
        good = self.mirror("good", 0)
        for name in ("broken", "good"):
            (self.root / "run" / (name + ".finished")).touch()
        original = c.clean_outputs
        def clean(name, fd):
            if name == "broken":
                raise PermissionError("fixture inaccessible")
            return original(name, fd)
        with patch.object(c, "clean_outputs", side_effect=clean):
            c.prune()
        self.assertTrue((broken / "source").exists())
        self.assertFalse((good / "source").exists())
        self.assertTrue((self.root / "run/broken.finished").exists())

    def test_old_marked_copy_detaches_without_output_traversal(self):
        old = self.mirror("oldmarked", 4)
        (self.root / "run/oldmarked.finished").touch()
        with patch.object(c, "clean_outputs", side_effect=AssertionError("unnecessary traversal")):
            self.assertEqual(c.prune(), 1)
        self.assertFalse(old.exists())
        self.assertFalse((self.root / "run/oldmarked.finished").exists())

    def test_output_cleanup_releases_global_directory_lock(self):
        self.mirror("cleanup", 0)
        (self.root / "run/cleanup.finished").touch()
        original = c.clean_outputs
        def clean(name, fd):
            with c.descriptor(c.directory(self.root / "projects")) as other:
                fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return original(name, fd)
        with patch.object(c, "clean_outputs", side_effect=clean):
            c.prune()

    def test_failed_detached_leftover_does_not_block_expired_project(self):
        stuck = self.root / "projects/.pruned.123.456"
        stuck.mkdir()
        old = self.mirror("removable", 4)
        original = c.remove_tree
        def remove(path):
            if path == stuck:
                raise PermissionError("fixture stuck leftover")
            original(path)
        with patch.object(c, "remove_tree", side_effect=remove):
            self.assertEqual(c.prune(), 1)
        self.assertTrue(stuck.exists())
        self.assertFalse(old.exists())

    def test_different_device_is_refused_before_descent(self):
        target = self.mirror("mount", 0)
        nested = target / "mounted"
        nested.mkdir()
        (nested / "keep").write_text("remote data")
        inode = nested.stat().st_ino
        original = c.os.fstat
        def fstat(fd):
            actual = original(fd)
            if actual.st_ino == inode:
                fields = list(actual)
                fields[2] += 1
                return os.stat_result(fields)
            return actual
        with c.descriptor(c.directory(target)) as fd:
            with patch.object(c.os, "fstat", side_effect=fstat):
                self.assertRaises(OSError, c.clean_outputs, "mount", fd)
        self.assertEqual((nested / "keep").read_text(), "remote data")

    def test_supervisor_completion_releases_inherited_lock(self):
        target = self.mirror("unlock", 0)
        with c.descriptor(c.directory(target)) as fd, patch.dict(os.environ, AI_LINK_WORKER_CACHE_FD=str(fd)):
            fcntl.flock(fd, fcntl.LOCK_EX)
            c.clean_outputs("unlock")
            with c.descriptor(c.directory(target)) as other:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_waiting_wrap_does_not_hold_global_lock(self):
        target = self.mirror("waiting", 0)
        with c.descriptor(c.directory(target)) as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)
            with patch.object(c.time, "sleep") as sleep, \
                 patch.object(c.os, "execvpe", side_effect=OSError("fixture exec")):
                self.assertRaises(BlockingIOError, c.wrap, "waiting", ["/bin/true"])
                sleep.assert_not_called()
            with c.descriptor(c.directory(self.root / "projects")) as root:
                fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_failed_detach_does_not_block_next_project(self):
        broken = self.mirror("renamefail", 5)
        good = self.mirror("next", 4)
        original = Path.rename
        def rename(path, destination):
            if path == broken:
                raise PermissionError("fixture rename refused")
            return original(path, destination)
        with patch.object(Path, "rename", new=rename):
            self.assertEqual(c.prune(), 1)
        self.assertTrue(broken.exists())
        self.assertFalse(good.exists())

    def test_prune_does_not_wait_on_global_lock(self):
        old = self.mirror("blocked", 4)
        with c.descriptor(c.directory(self.root / "projects")) as root:
            fcntl.flock(root, fcntl.LOCK_SH)
            self.assertEqual(c.prune(), 0)
        self.assertTrue(old.exists())

    def test_owned_readonly_output_is_removed(self):
        target = self.mirror("readonly", 0)
        nested = target / "dist"
        nested.mkdir()
        (nested / "output").write_text("generated")
        nested.chmod(0o500)
        with c.descriptor(c.directory(target)) as fd:
            c.clean_outputs("readonly", fd)
        self.assertFalse(nested.exists())

    def test_legacy_shared_cache_is_not_removed_without_usage_proof(self):
        cache = self.root / "home/.cache/npm"
        cache.mkdir(parents=True)
        (cache / "keep").write_text("possibly in use")
        with patch.object(c.time, "time", return_value=time.time() + 30 * c.DAY):
            c.prune()
        self.assertTrue((cache / "keep").exists())

    @unittest.skipUnless(sys.platform == 'darwin', 'requires native clonefile')
    def test_archive_clone_is_verified_private_and_does_not_overwrite(self):
        source = self.root / 'archive'
        data = b'fixture archive bytes'
        source.write_bytes(data)
        digest = hashlib.sha512(data).hexdigest()
        destination = self.root / 'blobs'
        destination.mkdir()
        with c.descriptor(os.open(source, os.O_RDONLY | os.O_NOFOLLOW)) as src, \
             c.descriptor(c.directory(destination)) as dst:
            self.assertTrue(c.clone_archive(src, dst, digest[4:], digest))
            self.assertFalse(c.clone_archive(src, dst, digest[4:], digest))
        output = destination / digest[4:]
        self.assertNotEqual(source.stat().st_ino, output.stat().st_ino)
        output.chmod(0o600)
        output.write_bytes(b'private mutation')
        self.assertEqual(source.read_bytes(), data)
        self.assertEqual(list(destination.iterdir()), [output])

    @unittest.skipUnless(sys.platform == 'darwin', 'requires native clonefile')
    def test_archive_wrong_hash_is_not_published(self):
        source = self.root / 'invalid'
        source.write_bytes(b'not the declared digest')
        destination = self.root / 'blobs'
        destination.mkdir()
        with c.descriptor(os.open(source, os.O_RDONLY | os.O_NOFOLLOW)) as src, \
             c.descriptor(c.directory(destination)) as dst:
            self.assertRaisesRegex(ValueError, 'differs', c.clone_archive, src, dst, '0' * 124, '0' * 128)
        self.assertEqual(list(destination.iterdir()), [])

    def test_lockfile_selects_exact_sha512_archives_across_versions(self):
        data = hashlib.sha512(b'fixture').digest()
        integrity = 'sha512-' + base64.b64encode(data).decode()
        for version in (1, 2, 3):
            lock = {'lockfileVersion': version,
                    'packages': {'node_modules/a': {'integrity': integrity, 'resolved': 'https://registry.npmjs.org/a/-/a-1.0.0.tgz'}},
                    'dependencies': {'a': {'integrity': integrity, 'resolved': 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', 'dependencies': {
                        'b': {'integrity': 'sha512-invalid'},
                        '../escape': {'integrity': 'sha1-ignored'}}}}}
            (self.root / 'package-lock.json').write_text(json.dumps(lock))
            self.assertEqual(c.lockfile_archives(self.root), {data.hex()})

    def test_private_and_non_registry_archives_are_not_shared(self):
        integrity = 'sha512-' + base64.b64encode(bytes(64)).decode()
        for url in ('https://private.example/a.tgz', 'file:../a.tgz',
                    'https://registry.npmjs.org/@private/a/-/a.tgz',
                    'https://registry.npmjs.org/a/-/a.tgz?token=synthetic-npm-token-for-tests',
                    'https://registry.npmjs.org.untrusted.example/a/-/a.tgz'):
            (self.root / 'package-lock.json').write_text(json.dumps({'lockfileVersion': 3,
                'packages': {'node_modules/a': {'integrity': integrity, 'resolved': url}}}))
            self.assertEqual(c.lockfile_archives(self.root), set())

    def test_invalid_or_symlink_lockfile_only_disables_cache_optimization(self):
        lock = self.root / 'package-lock.json'
        self.assertEqual(c.lockfile_archives(self.root), set())
        for content in ('[]', '{', '{"lockfileVersion":99}', '{"lockfileVersion":{}}',
                        '{"lockfileVersion":true}',
                        '{"lockfileVersion":3,"packages":"invalid"}'):
            lock.write_text(content)
            self.assertEqual(c.lockfile_archives(self.root), set())
        lock.unlink()
        lock.symlink_to(self.root / 'unrelated')
        self.assertEqual(c.lockfile_archives(self.root), set())
        lock.unlink()
        os.mkfifo(lock)
        self.assertEqual(c.lockfile_archives(self.root), set())

    @unittest.skipUnless(sys.platform == 'darwin', 'requires native clonefile')
    def test_transfer_selects_only_lockfile_digest_and_keeps_private_snapshot(self):
        source, dest = self.root / 'source-cache', self.root / 'private-cache'
        source.mkdir()
        dest.mkdir()
        data = b'needed archive'
        digest = hashlib.sha512(data).hexdigest()
        path = source / 'sha512' / digest[:2] / digest[2:4] / digest[4:]
        path.parent.mkdir(parents=True)
        path.write_bytes(data)
        with c.descriptor(c.directory(source)) as src, c.descriptor(c.directory(dest)) as dst:
            self.assertEqual(c.transfer_archives(src, dst, {digest, '0' * 128}), {digest})
        copied = dest / path.relative_to(source)
        path.unlink()
        self.assertEqual(copied.read_bytes(), data)

    def test_transfer_refuses_symlink_parent_and_non_regular_blob(self):
        source, dest = self.root / 'source-cache', self.root / 'private-cache'
        source.mkdir()
        dest.mkdir()
        (source / 'sha512').symlink_to(self.root)
        with c.descriptor(c.directory(source)) as src, c.descriptor(c.directory(dest)) as dst:
            self.assertEqual(c.transfer_archives(src, dst, {'0' * 128}), set())
        self.assertEqual(list(dest.iterdir()), [])
        (source / 'sha512').unlink()
        bucket = source / 'sha512/00/00'
        bucket.mkdir(parents=True)
        os.mkfifo(bucket / ('0' * 124))
        with c.descriptor(c.directory(source)) as src, c.descriptor(c.directory(dest)) as dst:
            self.assertEqual(c.transfer_archives(src, dst, {'0' * 128}), set())
        self.assertFalse((dest / 'sha512/00/00' / ('0' * 124)).exists())
