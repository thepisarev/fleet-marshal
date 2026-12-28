import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sqlite3
import sys
import tempfile
import unittest

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR, private_profile_installed
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX

from .harness import TempCase


VERIFY = runpy.run_path(str(Path(__file__).parents[1] / 'install/verify-install.py'))['verify']
VERIFY_JOURNAL = runpy.run_path(str(Path(__file__).parents[1] / 'install/verify-ai-link-control.py'))['verify_journal']


class JournalCompatibilityTests(TempCase):
    def test_state_metadata_rollback_refuses_a_replaced_directory(self):
        installer = Path(__file__).parents[1] / 'install/install-ai-link-control'
        source = installer.read_text()
        functions = source[source.index('state_metadata() {'):source.index('test_failure_checkpoint() {')]
        script = functions + '''
dry_run=0
test_mode=1
state_dir=$1
managed_claude_home="$state_dir/managed-claude"
capture_state_metadata
mv "$state_dir/backups" "$state_dir/original-backups"
mkdir -m 0700 "$state_dir/backups"
state_metadata ensure directory "$state_dir/backups" replacement:replacement:0700
state_metadata ensure directory "$state_dir/reports" service:service:0700
restore_state_metadata
'''
        state = self.root.resolve() / 'state'
        backups = state / 'backups'
        reports = state / 'reports'
        fake_root = self.root.resolve() / 'metadata'
        fake_backups = fake_root / (str(backups).lstrip('/') + '.meta')
        fake_reports = fake_root / (str(reports).lstrip('/') + '.meta')
        for path, metadata, contract in (
            (backups, fake_backups, '1234:1235:0750'),
            (reports, fake_reports, '1236:1237:0750'),
        ):
            path.mkdir(parents=True)
            path.chmod(0o750)
            metadata.parent.mkdir(parents=True, exist_ok=True)
            metadata.write_text(contract, encoding='ascii')
        original_inode = backups.stat().st_ino

        result = subprocess.run(
            ['bash', '-eu', '-c', script, 'rollback-test', str(state)],
            capture_output=True, text=True,
            env={**os.environ, 'AI_LINK_FAKE_META': str(fake_root)},
        )

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(str(backups), result.stderr)
        self.assertNotEqual(backups.stat().st_ino, original_inode)
        self.assertEqual(backups.stat().st_mode & 0o777, 0o700)
        self.assertEqual(fake_backups.read_text(encoding='ascii'), 'replacement:replacement:0700')
        self.assertEqual(reports.stat().st_mode & 0o777, 0o750)
        self.assertEqual(fake_reports.read_text(encoding='ascii'), '1236:1237:0750')

    def test_state_metadata_rollback_continues_after_refusing_a_link(self):
        installer = Path(__file__).parents[1] / 'install/install-ai-link-control'
        source = installer.read_text()
        functions = source[source.index('state_metadata() {'):source.index('test_failure_checkpoint() {')]
        script = functions + '''
dry_run=0
test_mode=1
state_metadata_kinds=(sqlite sqlite)
state_metadata_paths=("$1" "$2")
state_metadata_before=("$3" "$3")
restore_state_metadata
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state = root / 'state'
            state.mkdir()
            outside = root / 'outside'
            outside.touch(mode=0o640)
            rejected = state / 'control.sqlite3-wal'
            rejected.symlink_to(outside)
            restored = state / 'control.sqlite3-shm'
            restored.touch(mode=0o640)
            before = outside.stat()
            result = subprocess.run(
                ['bash', '-eu', '-c', script, 'rollback-test', str(rejected), str(restored),
                 f'{before.st_uid}:{before.st_gid}:600'],
                capture_output=True, text=True, env={**os.environ, 'AI_LINK_FAKE_META': ''},
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn('refusing symlinked SQLite state', result.stderr)
            after = outside.stat()
            self.assertEqual(
                (after.st_uid, after.st_gid, after.st_mode),
                (before.st_uid, before.st_gid, before.st_mode),
            )
            self.assertEqual(restored.stat().st_mode & 0o777, 0o600)

    def test_runner_drain_signals_only_main_and_timeout_never_stops_children(self):
        source = (Path(__file__).parents[1] / 'install/install-ai-link-control').read_text()
        function = source[source.index('drain_runner() ('):source.index('quiesce_clients() {')]
        for timeout in (False, True):
            with self.subTest(timeout=timeout):
                script = '''
dry_run=0; test_mode=0
install() { :; }
mktemp() { command mktemp "$TEST_ROOT/override.XXXXXX"; }
sleep() { SECONDS=$((SECONDS+901)); }
systemctl() {
  printf '%s\\n' "$*" >> "$TEST_ROOT/calls"
  case "$*" in
    *'-p MainPID'*)
      if [[ -e "$TEST_ROOT/signalled" && "$TIMEOUT" == 0 ]]; then echo 0; else echo 123; fi ;;
    *'-p Restart'*) echo no ;;
    *'-p ActiveState'*) echo inactive ;;
    'kill '*) touch "$TEST_ROOT/signalled" ;;
  esac
}
''' + function + '\ndrain_runner\n'
                with tempfile.TemporaryDirectory() as directory:
                    result = subprocess.run(['bash', '-eu', '-c', script], capture_output=True,
                        text=True, env={**os.environ, 'TEST_ROOT': directory, 'TIMEOUT': str(int(timeout))})
                    self.assertEqual(result.returncode, 75 if timeout else 0, result.stderr)
                    calls = (Path(directory) / 'calls').read_text().splitlines()
                    self.assertIn('kill --kill-who=main --signal=SIGTERM ai-link-runner.service', calls)
                    self.assertFalse(any(line.startswith(('stop ', 'restart ')) for line in calls))
                    self.assertEqual(calls.count('daemon-reload'), 2)
                    self.assertEqual(list(Path(directory).glob('override.*')), [])
        self.assertLess(source.index('\ndrain_runner\n'), source.index('\ndeployment_changes_started=1\n'))

    def test_center_upgrade_keeps_owner_bot_managed_so_it_is_restarted(self):
        # Stopping the required sockets stops the bot, so the upgrade must restart it.
        source = (Path(__file__).parents[1] / 'install/install-ai-link-control').read_text()
        units = source[source.index('managed_units=('):source.index('declare -a unit_enabled_before')]
        start = source.index('load_coordinator_profile "$profile_file" "$test_mode" install\n')
        profile = source[start:source.index('if [[ -n "$private_module" ]]', start)]
        script = units + 'load_coordinator_profile() { :; }\n' + profile + \
            'printf "%s\\n" "${managed_units[@]}"\n'
        result = subprocess.run(['bash', '-eu', '-c', script], capture_output=True, text=True, env={
            **os.environ, 'profile_file': 'p', 'test_mode': '1', 'requested_executor': '',
            'executor_user': 'e', 'center_checkpoint': '/backup', 'private_module': ''})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('ai-link-telegram-owner.service', result.stdout.splitlines())

    def test_installer_quiesces_socket_activation_and_restores_active_clients(self):
        source = (Path(__file__).parents[1] / 'install/install-ai-link-control').read_text()
        units = source[source.index('managed_units=('):source.index('declare -a unit_enabled_before')]
        functions = source[source.index('quiesce_clients() {'):source.index('capture_group_memberships() {')]
        script = units + functions + '''
run() { "$@"; }
systemctl() { printf '%s %s\\n' "$1" "$2"; }
for unit in "${managed_units[@]}"; do
  unit_enabled_before+=(enabled)
  unit_active_before+=(active)
done
quiesce_clients
resume_clients
'''
        result = subprocess.run(['bash', '-eu', '-c', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[:8], ['stop ' + unit for unit in (
            'ai-link-control-compaction.timer', 'ai-link-control-compaction.service',
            'ai-link-runner.service', 'ai-link-telegram-owner.service',
            'ai-link-owner.socket', 'ai-link-blob.socket',
            'ai-link-owner.service', 'ai-link-blob.service')])
        self.assertIn('start ai-link-telegram-owner.service', lines[8:])
        self.assertIn('start ai-link-control-compaction.timer', lines[8:])
        self.assertNotIn('start ai-link-control-compaction.service', lines[8:])
        # Optional Telegram is absent on a fresh install; inactive runner must
        # not become enabled/running merely because code was installed.
        script = script.replace('unit_enabled_before+=(enabled)', 'unit_enabled_before+=(not-found)')
        script = script.replace('unit_active_before+=(active)', 'unit_active_before+=(inactive)')
        result = subprocess.run(['bash', '-eu', '-c', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertIn('quiesce_clients\n  run systemctl stop ai-link-control.service\nfi\ncapture_database_metadata', source)
        self.assertRegex(source, r'quiesce_clients\n    systemctl stop ai-link-control.service\n  fi\n'
                                 r'  bash "\$checkpoint_hook" checkpoint')
        self.assertNotIn('run systemctl restart ai-link-control.service', source)

    @unittest.skipUnless(os.environ.get('AI_LINK_READER_SOURCE'), 'requires explicit reader baseline checkout')
    def test_reader_baseline_replays_current_journal_or_refuses_its_version(self):
        from .test_control_plane import load_controld
        from fleet_marshal.results import _gc_authority_states
        from fleet_marshal.roles import EVENT_ROLES
        engine = self.engine()
        waiting = self.submit(engine, mode='review', source_host=COORDINATOR,
                              target_agent='codex', target_host=CODEX_MAC).task
        # Historical capacity events carry an exact detail string recognized by the reader.
        capacity_detail = 'Pro CPU busy: load1=31.20, threshold=16; waiting'
        engine._append(waiting.task_id, 'target_preflight_deferred', dict(
            attempt=1, packet_sha256=waiting.packet_sha256, failure_count=1,
            retry_at='2030-01-01T00:00:00Z', detail=capacity_detail,
            exit_code=75, capacity_wait=True), 'compat:capacity')
        failed = self.claimed(engine, mode='review', source_host=COORDINATOR,
                              target_agent='codex', target_host=CODEX_MAC, prompt='different cleanup fixture')
        with engine.ledger.transaction(True) as txn:
            txn.append('execution_started', failed.task_id, dict(lease_id=failed.lease['lease_id'],
                executor='fake', attempt=failed.attempt, plan_sha256='a' * 64), 'compat:started')
            txn.append('provider_start_deferred', failed.task_id, dict(attempt=failed.attempt,
                failure_count=1, detail=capacity_detail,
                endpoint_state='prepared', capacity_wait=True), 'compat:provider-capacity')
        engine._append(failed.task_id, 'task_failed', dict(reason='failed before provider',
            stage='execute', exit_code=70, result_id=None, attempt=failed.attempt), 'compat:failed')
        engine._append(failed.task_id, 'terminal_cleanup_requested', dict(
            attempt=failed.attempt, lane=MAC_CODEX, session_id=failed.task_id,
            worktree=failed.repo, terminal_status='failed'), 'compat:cleanup')
        engine._append(failed.task_id, 'terminal_cleanup_deferred', dict(
            attempt=failed.attempt, failure_count=1, next_retry_at=None,
            detail='owner salvage is required'), 'compat:blocked')
        database = self.root / 'new-writer.sqlite3'
        writer = load_controld().ControlStore(database)
        try:
            for record in engine.ledger.read_verified():
                writer.append(event=record['event'], task_id=record['task_id'],
                    payload=record['payload'], idempotency_key=record['idempotency_key'],
                    peer_uid=os.getuid(), role=next(role for role in ('runner', 'owner', 'agent')
                                                   if role in EVENT_ROLES[record['event']]))
            records = writer.records()
            self.assertEqual(writer.connection.execute('PRAGMA user_version').fetchone()[0], 3)
        finally:
            writer.close()
        expected = {key: state.summary() for key, state in _gc_authority_states(database).items()}
        self.assertEqual(expected[failed.task_id]['terminal_cleanup']['state'], 'blocked')
        baseline = Path(os.environ['AI_LINK_READER_SOURCE']).resolve() / 'ops/ai-link'
        script = '''import json,runpy,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from ai_link.results import _gc_authority_states
from ai_link.util import CONTROL_PROJECTION_VERSION
from ai_link.errors import AiLinkError
check=runpy.run_path(str(Path(sys.argv[1])/'install/verify-ai-link-control.py'))['verify_journal']
database = Path(sys.argv[2])
if CONTROL_PROJECTION_VERSION < 3:
    old_store = runpy.run_path(str(Path(sys.argv[1]) / "install/controld.py"))["ControlStore"]
    for read in (old_store, check, _gc_authority_states):
        try:
            read(database)
        except (ValueError, AiLinkError) as error:
            assert 'unsupported control projection version 3' in str(error), error
        else:
            raise AssertionError('incompatible reader accepted version 3')
    # Replay the event envelopes separately from the upgraded SQLite schema.
    from ai_link.state import project
    states = project(json.load(sys.stdin))
    print(json.dumps({key: state.summary() for key, state in states.items()}))
else:
    check(database)
    print(json.dumps({key:state.summary() for key,state in _gc_authority_states(database).items()},sort_keys=True))
'''
        result = subprocess.run([sys.executable, '-I', '-c', script, str(baseline), str(database)],
                                input=json.dumps(records), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), expected)
        reopened = load_controld().ControlStore(database)
        try:
            self.assertEqual(reopened.records(), records)
        finally:
            reopened.close()

    def test_install_checks_journal_before_live_changes(self):
        installer = (Path(__file__).parents[1] / 'install/install-ai-link-control').read_text()
        check = installer.index('python3 "$here/verify-ai-link-control.py" --journal')
        self.assertLess(check, installer.index('\ncapture_unit_state\n'))
        self.assertLess(check, installer.index('\ncreate_group "$client_group"'))

    def test_candidate_replays_snapshot_without_mutation_and_rejects_corruption(self):
        engine = self.engine()
        self.approved(engine, target_host=COORDINATOR)
        records = engine.ledger.read_verified()
        database = self.root / 'snapshot.sqlite3'
        with sqlite3.connect(database) as connection:
            columns = ('seq', 'event', 'event_id', 'task_id', 'idempotency_key',
                       'recorded_at', 'previous_record_sha256', 'record_sha256', 'payload')
            connection.execute('CREATE TABLE events (' + ','.join(columns) + ')')
            for record in records:
                connection.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)',
                    tuple(json.dumps(record[key]) if key == 'payload' else record[key] for key in columns))
        before = database.read_bytes()
        mode = database.stat().st_mode
        self.assertEqual(VERIFY_JOURNAL(database), (len(records), 1))
        with self.assertRaisesRegex(ValueError, 'Local coordinator tasks must finish before installation'):
            VERIFY_JOURNAL(database, idle_lanes=(COORDINATOR_CLAUDE,))
        with self.assertRaisesRegex(ValueError, records[0]["task_id"]):
            VERIFY_JOURNAL(database, require_idle=True)
        if private_profile_installed():
            # The legacy API reads the original installation's settings.
            with self.assertRaisesRegex(ValueError, f'{COORDINATOR.upper()} tasks must finish before installation'):
                VERIFY_JOURNAL(database, require_idle_kz=True)
        self.assertEqual(database.read_bytes(), before)
        self.assertEqual(database.stat().st_mode, mode)
        with sqlite3.connect(database) as connection:
            connection.execute("UPDATE events SET record_sha256='corrupted' WHERE seq=1")
        with self.assertRaisesRegex(ValueError, 'chain/hash mismatch'):
            VERIFY_JOURNAL(database)

    def test_missing_database_is_not_created(self):
        database = self.root / 'missing.sqlite3'
        with self.assertRaises(ValueError):
            VERIFY_JOURNAL(database)
        self.assertFalse(database.exists())

    def test_future_projection_is_rejected_before_reading_events(self):
        database = self.root / 'future.sqlite3'
        with sqlite3.connect(database) as connection:
            connection.execute('PRAGMA user_version=99')
        before = database.read_bytes()
        with self.assertRaisesRegex(ValueError, 'unsupported control projection version 99'):
            VERIFY_JOURNAL(database)
        self.assertEqual(database.read_bytes(), before)


class InstallVerificationTests(unittest.TestCase):
    def test_archive_receipt_without_commit_time_still_requires_ancestry(self):
        installer = Path(__file__).parents[1] / 'install/install-ai-link-control'
        source = installer.read_text()
        lineage = source[source.index('check_source_lineage() {'):source.index('activate_install_receipt() {')]
        metadata = source[source.index('state_metadata() {'):source.index('capture_state_metadata() {')]
        script = lineage + metadata + '''
capture_source_identity() { :; }
state_dir=$1
source_history_available=false
source_dirty=false
verified_archive_commit=$2
verified_archive_previous=$3
allow_divergent_source=0
test_mode=1
dry_run=0
check_source_lineage
'''
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary).resolve()
            previous = 'a' * 40
            receipt = state / 'install-receipt.json'
            receipt.write_text(json.dumps({'source_commit': previous}))
            for proof, expected in (('', 65), (previous, 0)):
                with self.subTest(proof=proof):
                    result = subprocess.run(
                        ['bash', '-euo', 'pipefail', '-c', script, 'lineage-test',
                         str(state), 'b' * 40, proof],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
                    if expected:
                        self.assertIn('REFUSING archive without ancestry proof', result.stderr)

    def test_failed_git_status_does_not_attest_clean_source(self):
        installer = Path(__file__).parents[1] / 'install/install-ai-link-control'
        function = installer.read_text().split('capture_source_identity() {', 1)[1].split('\ncheck_source_lineage()', 1)[0]
        script = '''
source_history_available=false
source_dirty=false
repo_root=/fixture
git() {
  case "$*" in
    *status*) return 128 ;;
    *symbolic-ref*) echo main ;;
    *show*) echo 2026-10-15T00:00:00Z ;;
    *) echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
  esac
}
capture_source_identity() {''' + function + '''
capture_source_identity
printf '%s' "$source_history_available"
'''
        result = subprocess.run(['bash', '-ec', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'false')

    def test_receipt_checks_commit_bytes_tree_membership_and_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            package = root / 'usr/local/lib/ai-link/fleet_marshal'
            package.mkdir(parents=True)
            source = package / 'engine.py'
            source.write_bytes(b'original')
            name = '/' + str(source.relative_to(root))
            receipt = root / 'receipt.json'
            receipt.write_text(json.dumps(dict(source_commit='a' * 40,
                history_available=True, source_dirty=False,
                files={name: hashlib.sha256(b'original').hexdigest()},
                trees=['/' + str(package.relative_to(root))])))
            self.assertEqual(VERIFY(receipt, root, 'a' * 40), ('a' * 40, 1))
            with self.assertRaisesRegex(ValueError, 'commit'):
                VERIFY(receipt, root, 'b' * 40)
            source.write_bytes(b'hot patch')
            with self.assertRaisesRegex(ValueError, 'differs'):
                VERIFY(receipt, root)
            source.write_bytes(b'original')
            extra = package / 'unexpected.py'
            extra.write_bytes(b'extra')
            with self.assertRaisesRegex(ValueError, 'added or missing'):
                VERIFY(receipt, root)
            extra.unlink()
            extra = package / 'unexpected.pyc'
            extra.write_bytes(b'bytecode outside generated cache')
            with self.assertRaisesRegex(ValueError, 'added or missing'):
                VERIFY(receipt, root)
            extra.unlink()
            cache = package / '__pycache__'
            cache.mkdir()
            (cache / 'engine.pyc').symlink_to(source)
            with self.assertRaisesRegex(ValueError, 'symlink'):
                VERIFY(receipt, root)
            (cache / 'engine.pyc').unlink()
            source.unlink()
            elsewhere = root / 'elsewhere'
            elsewhere.write_bytes(b'original')
            source.symlink_to(elsewhere)
            with self.assertRaisesRegex(ValueError, 'symlink'):
                VERIFY(receipt, root)

    def test_receipt_covers_all_installed_package_generations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / 'usr/local/lib/ai-link'
            receipt = root / 'receipt.json'
            value = dict(files={}, trees=[])
            for name in ('ai_link', 'fleet_marshal'):
                package = library / name
                package.mkdir(parents=True)
                init = package / '__init__.py'
                init.write_bytes(name.encode())
                if value['trees']:
                    with self.assertRaisesRegex(ValueError, 'receipt trees'):
                        VERIFY(receipt, root)
                value['trees'].append('/' + str(package.relative_to(root)))
                value['files']['/' + str(init.relative_to(root))] = hashlib.sha256(init.read_bytes()).hexdigest()
                receipt.write_text(json.dumps(value))
                VERIFY(receipt, root)
            unknown = library / 'marshal'
            unknown.mkdir()
            (unknown / '__init__.py').touch()
            with self.assertRaisesRegex(ValueError, 'unsupported installed package'):
                VERIFY(receipt, root)
            (library / 'ai_link/__init__.py').write_text('changed')
            with self.assertRaisesRegex(ValueError, 'differs'):
                VERIFY(receipt, root)

    def test_retained_package_ignores_cache_but_refuses_symlinks_and_unreceipted_files(self):
        verify = runpy.run_path(str(Path(__file__).parents[1] / 'install/install_profile.py'))[
            'verify_retained_package']
        with tempfile.TemporaryDirectory() as temporary:
            package = Path(temporary) / 'ai_link'
            cache = package / '__pycache__'
            cache.mkdir(parents=True)
            source = package / 'engine.py'
            source.write_bytes(b'original')
            logical = '/usr/local/lib/ai-link/ai_link'
            receipt = dict(trees=[logical], files={
                logical + '/engine.py': hashlib.sha256(source.read_bytes()).hexdigest()})
            (cache / 'engine.pyc').touch()
            self.assertTrue(verify(package, receipt, logical))
            (cache / 'link').symlink_to(source)
            with self.assertRaisesRegex(ValueError, 'symlink'):
                verify(package, receipt, logical)
            (cache / 'link').unlink()
            (package / 'extra.py').touch()
            with self.assertRaisesRegex(ValueError, 'differs'):
                verify(package, receipt, logical)

    def test_old_receipt_without_hashes_is_not_a_verified_install(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipt = Path(temporary) / 'receipt.json'
            receipt.write_text('{"source_commit":"old"}')
            with self.assertRaisesRegex(ValueError, 'no installed file hashes'):
                VERIFY(receipt)
