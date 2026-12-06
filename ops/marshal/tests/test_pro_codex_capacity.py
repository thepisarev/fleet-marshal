"""Unit checks for the endpoint's ordinary capacity CLI lifecycle (no ps/lsof)."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from fleet_marshal.pro_codex_capacity import ProCapacity

from .test_endpoints import CODEX_ENDPOINT, install_test_codex_endpoint


class ProCodexCapacityTests(unittest.TestCase):
    def test_release_then_claim_updates_lease_and_records_only_known_process(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = root / "capacity.lease"
            record.write_text("old-slot\n")
            member = {"version": 1, "members": [{"pid": 123, "start": "a" * 64}]}
            record.with_suffix(".members").write_text(json.dumps(member))
            lease = root / "new-slot"
            lease.mkdir()
            with patch.dict(os.environ, {
                "AI_LINK_PRO_CAPACITY_HELPER": "/helper", "AI_LINK_PRO_CAPACITY_OWNER": "task",
                "AI_LINK_PRO_CAPACITY_PID": "456", "AI_LINK_PRO_CAPACITY_RECORD": str(record),
            }), patch("fleet_marshal.pro_codex_capacity.time.time", return_value=100), \
                 patch("fleet_marshal.pro_codex_capacity.subprocess.run") as run, \
                 patch("fleet_marshal.pro_codex_capacity.subprocess.Popen") as popen:
                run.return_value.stdout = ""
                popen.return_value = Mock(returncode=0, poll=Mock(return_value=0),
                    communicate=Mock(return_value=(str(lease) + "\n", "")))
                capacity = ProCapacity()
                capacity.release()
                self.assertEqual(record.read_text(), "")
                capacity.claim(160)
            self.assertEqual(run.call_args_list[0].args[0], ["/helper", "release", "old-slot", "task", "456"])
            self.assertEqual(popen.call_args.args[0], ["/helper", "claim", "task", "456", "--wait", "60", "--members", str(record.with_suffix(".members"))])
            self.assertEqual(record.read_text().strip(), str(lease))
            self.assertFalse((lease / "members").exists())  # Only the helper writes lease members.

    def test_failed_claim_cannot_publish_a_new_lease(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {
            "AI_LINK_PRO_CAPACITY_HELPER": "/helper", "AI_LINK_PRO_CAPACITY_OWNER": "task",
            "AI_LINK_PRO_CAPACITY_PID": "456", "AI_LINK_PRO_CAPACITY_RECORD": directory + "/lease",
        }), patch("fleet_marshal.pro_codex_capacity.subprocess.Popen", return_value=Mock(
            returncode=75, poll=Mock(return_value=75), communicate=Mock(return_value=("", "expired")))):
            with self.assertRaises(subprocess.CalledProcessError):
                ProCapacity().claim(10**12)
            self.assertFalse(Path(directory, "lease").exists())

    def test_expired_claim_does_not_start_helper(self):
        with patch.dict(os.environ, {"AI_LINK_PRO_CAPACITY_HELPER": "/helper", "AI_LINK_PRO_CAPACITY_RECORD": "/record"}), \
             patch("fleet_marshal.pro_codex_capacity.subprocess.run") as run:
            with self.assertRaisesRegex(RuntimeError, "deadline expired"):
                ProCapacity().claim(0)
            run.assert_not_called()

    def test_unleased_cleanup_uses_shared_helper_without_temporary_slot(self):
        with tempfile.TemporaryDirectory() as directory:
            record = Path(directory) / 'capacity.lease'
            members = record.with_suffix('.members')
            members.write_text('{"version":1,"members":[]}')
            with patch.dict(os.environ, {'AI_LINK_PRO_CAPACITY_HELPER': '/helper', 'AI_LINK_PRO_CAPACITY_RECORD': str(record)}), \
                 patch('fleet_marshal.pro_codex_capacity.subprocess.run') as run:
                run.return_value.stdout = ''
                ProCapacity().cleanup_unleased()
            self.assertEqual(run.call_args.args[0], ['/helper', 'cleanup', '--members', str(members)])
            self.assertEqual(list(Path(directory).iterdir()), [members])

    def test_failed_release_retains_lease_and_reuses_it_after_question(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lease = root / 'slot-1'
            lease.mkdir()
            (lease / 'owner').write_text('task')
            (lease / 'pid').write_text('123')
            (lease / 'boot').write_text('boot')
            (lease / 'start').write_text('start')
            record = root / 'capacity.lease'
            record.write_text(str(lease))
            with patch.dict(os.environ, {'AI_LINK_PRO_CAPACITY_HELPER': '/helper',
                    'AI_LINK_PRO_CAPACITY_OWNER': 'task', 'AI_LINK_PRO_CAPACITY_PID': '123',
                    'AI_LINK_PRO_CAPACITY_BOOT': 'boot', 'AI_LINK_PRO_CAPACITY_START': 'start',
                    'AI_LINK_PRO_CAPACITY_RECORD': str(record)}), \
                 patch('fleet_marshal.pro_codex_capacity.subprocess.run', side_effect=subprocess.TimeoutExpired('release', 15)), \
                 patch('fleet_marshal.pro_codex_capacity.subprocess.Popen') as popen:
                # Run the real launcher environment filter: retained leases
                # must still match after exec into the live supervisor.
                source = CODEX_ENDPOINT.read_text()
                environment = 'home = os.environ["HOME"]' + source.split('home = os.environ["HOME"]', 1)[1].split('\nif relay_socket:', 1)[0]
                scope = {"os": os}
                exec(environment, scope)
                with patch.dict(os.environ, scope["env"], clear=True):
                    capacity = ProCapacity()
                    with self.assertRaises(subprocess.TimeoutExpired):
                        capacity.release()
                    capacity.claim(10**12)
                popen.assert_not_called()
                self.assertEqual(record.read_text(), str(lease))

    def test_term_cancels_waiter_and_restores_signal_handler(self):
        with tempfile.TemporaryDirectory() as directory:
            import signal
            previous = signal.getsignal(signal.SIGTERM)
            process = Mock(returncode=143, poll=Mock(return_value=None))
            def interrupted(**kwargs):
                process.communicate.side_effect = None
                process.communicate.return_value = ('', '')
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            process.communicate.side_effect = interrupted
            with patch.dict(os.environ, {'AI_LINK_PRO_CAPACITY_HELPER': '/helper',
                    'AI_LINK_PRO_CAPACITY_RECORD': str(Path(directory) / 'capacity.lease')}), \
                 patch('fleet_marshal.pro_codex_capacity.subprocess.Popen', return_value=process):
                with self.assertRaises(SystemExit) as stopped:
                    ProCapacity().claim(10**12)
                self.assertEqual(stopped.exception.code, 143)
            self.assertTrue(process.terminate.called)
            self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    def test_missing_finalizer_lease_refuses_before_continue_without_unbounded_wait(self):
        source = CODEX_ENDPOINT.read_text()
        function = 'record_provider_group() {' + source.split('record_provider_group() {', 1)[1].split('\n}', 1)[0] + '\n}'
        with tempfile.TemporaryDirectory() as directory:
            script = ('directory="$1"; child=1234; child_start=birth; runner_boot=boot\n'
                'process_matches() { return 1; }\n'
                'wait() { echo unsafe-wait; return 1; }\n'
                'atomic_replace() { mv "$1" "$2"; }\n'
                + function + '\nrecord_provider_group ""')
            refused = subprocess.run(['/bin/bash', '-c', script, 'test', directory], capture_output=True, timeout=2)
            self.assertEqual(refused.returncode, 70, refused.stderr)
            self.assertEqual(refused.stdout, b'')
            self.assertFalse((Path(directory) / 'capacity.members').exists())
            # Omitting the operand is the distinct initial/unleased anchor path.
            primary = subprocess.run(['/bin/bash', '-c', script.replace('record_provider_group ""', 'record_provider_group'), 'test', directory], capture_output=True, timeout=2)
            self.assertEqual(primary.returncode, 0, primary.stderr)
            self.assertTrue((Path(directory) / 'capacity.members').exists())

    def test_endpoint_health_respects_existing_queue_and_pressure(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            endpoint = install_test_codex_endpoint(home, home / "unused-verifier")
            bindir = home / ".local/bin"
            bindir.mkdir(parents=True)
            for name in ("codex", "codex-code-mode-host"):
                path = bindir / name
                path.write_text("#!/bin/sh\necho fixture\n")
                path.chmod(0o700)
            helper = Path(json.loads(endpoint.with_suffix(".json").read_text())["capacity_helper"])
            helper.write_text('#!/bin/sh\nprintf "%s\\n" "$CAPACITY"\n')
            for queued, admitted, available, busy in [(0, True, 2, False), (1, True, 2, True),
                                                      (0, False, 2, True), (0, True, 0, True)]:
                with self.subTest(queued=queued, admitted=admitted, available=available):
                    state = dict(capacity=2, active=2-available, available=available, queued=queued, admitted=admitted)
                    result = subprocess.run([str(endpoint), "health"], capture_output=True, text=True,
                                            env={**os.environ, "HOME": directory, "CAPACITY": json.dumps(state)}, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["busy"], busy)

    def test_endpoint_acquires_stopped_provider_and_holds_slot_through_finalization(self):
        source = CODEX_ENDPOINT.read_text()
        self.assertNotIn("pro-worker-runner", source)
        self.assertNotIn("capacity-control", source)
        self.assertNotIn("provider_capacity finish", source)
        primary = source.index('    launch_codex_session &')
        claim = source.index('      if ! claim_provider_slot;', primary)
        resume = source.index('      kill -CONT "$child"', claim)
        finalize = source.index('        run_bounded_finalizer', resume)
        anchor = source.index('record_provider_group ||', primary)
        relay = source.index('      relay_args=(', primary)
        self.assertLess(anchor, relay)  # TERM during binding still has an unleased cleanup anchor.
        finalizer = source[source.index('run_bounded_finalizer() {'):source.index('run_bounded_finalizer() {') + 6000]
        self.assertLess(finalizer.index('record_provider_group "$lease"'), finalizer.index('kill -CONT "$child"'))
        self.assertIn('if relay_socket or os.environ.get("AI_LINK_PRO_CAPACITY_HELPER"):', source)
        self.assertLess(primary, claim)
        self.assertLess(claim, resume)
        self.assertNotIn('"$capacity_helper" release', source[claim:finalize])
        self.assertIn('claim_provider_slot "$admission_deadline"', source)
