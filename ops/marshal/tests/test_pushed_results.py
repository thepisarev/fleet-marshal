"""Exercise pushed bytes at the relay boundary, the ledger and the poller."""

import base64
import datetime as dt
import errno
import json
import logging
import os
import shutil
import socket
import stat
import threading
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fleet_marshal import pushed_results
from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.agent_protocol import ATTEMPT_RESULT, ATTEMPTS_SHADOW, build_request, parse_response
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.result_transfer import MAX_PUSHED_RESULT_BYTES, TerminalManifest, TransferFile
from fleet_marshal.scheduler import Scheduler
from fleet_marshal.util import canonical_json, new_task_id, sha256

from .harness import TempCase
from .test_control_plane import load_controld
from .test_pro_start_lifecycle import ProStartLifecycleCase

PAYLOAD = "a" * 64


def manifest(task, files, payload=PAYLOAD):
    return TerminalManifest(task, 1, 1, payload, "done", tuple(
        TransferFile(name, len(data), sha256(data)) for name, data in files.items()
    )).bytes()


def wire(task, files):
    encode = lambda data: base64.b64encode(data).decode("ascii")
    return {"task": task, "attempt": 1, "manifest": encode(manifest(task, files)),
            "files": {name: encode(data) for name, data in files.items()}}


class InboxTests(TempCase):
    def setUp(self):
        super().setUp()
        self.module = load_controld()
        self.store = self.module.ControlStore(self.root / "control.sqlite3")
        self.addCleanup(self.store.close)
        self.inbox = self.store.pushed_results
        self.inbox.owner = lambda: (os.geteuid(), os.getegid())
        self.inbox.logger = Mock()
        self.principal = self.store.deployment.relay_principal
        self.account = next(name for name, principal in self.store.deployment.principals.items()
                            if principal == self.principal)
        self.share = 100
        share = patch.object(pushed_results, "read_share", side_effect=lambda _: self.share)
        share.start()
        self.addCleanup(share.stop)
        self.now = dt.datetime.now(dt.timezone.utc)
        self.inbox.clock = self.now.timestamp
        self.task = new_task_id()
        self.state = SimpleNamespace(status="running", attempt=1, results={}, lease={
            "expires_at": (self.now + dt.timedelta(minutes=5)).isoformat()
        }, active_provider_identity=lambda: tuple(self.principal.split("@")))
        projection = patch.object(self.store, "_projection_unlocked", return_value={self.task: self.state})
        projection.start()
        self.addCleanup(projection.stop)
        self.files = {"meta": b"node meta\n", "final": b"node final\n"}
        self.request = wire(self.task, self.files)
        self.entry = self.inbox.directory / (self.task + ".1")

    def rpc(self, op=ATTEMPT_RESULT, request=None, *, account=None, **options):
        client, server = socket.socketpair()
        client.settimeout(5)
        resolver = lambda _: (1, 12345, 0)
        with patch.object(self.module.pwd, "getpwuid", return_value=SimpleNamespace(
            pw_name=account or self.account
        )), client:
            thread = threading.Thread(target=self.module.handle_agent, args=(server, self.store, b"key", resolver))
            thread.start()
            try:
                client.sendall(build_request(op, self.request if request is None else request, **options))
                client.shutdown(socket.SHUT_WR)
                with client.makefile("rb") as stream:
                    return parse_response(stream.readline())
            finally:
                thread.join(5)
                self.assertFalse(thread.is_alive())

    def test_principal_strict_body_and_operation_switch(self):
        self.assertIn(ATTEMPT_RESULT, self.rpc("ping", {})["operations"])
        self.assertNotIn(ATTEMPT_RESULT, self.rpc("ping", {}, account="unknown")["operations"])
        self.assertFalse(self.rpc(account="unknown")["ok"])
        self.assertFalse(self.rpc(capability="bearer")["ok"])
        self.assertFalse(self.rpc(request={**self.request, "node": "foreign"})["ok"])
        self.assertFalse(self.rpc(request={**self.request, "attempt": True})["ok"])
        self.assertFalse(self.rpc(request={**self.request, "task": new_task_id()})["ok"])
        self.share = 0
        ops = self.rpc("ping", {})["operations"]
        self.assertIn(ATTEMPTS_SHADOW, ops)
        self.assertNotIn(ATTEMPT_RESULT, ops)
        self.assertEqual(self.rpc(), {"ok": True, "stored": False})
        self.assertFalse(self.inbox.directory.exists())

    def test_wrong_size_digest_missing_extra_and_overall_size(self):
        encoded = self.request["files"]
        for files in ({**encoded, "meta": "eA=="}, {**encoded, "meta": "YWFhYWFhYWFhYQ=="},
                      {"meta": encoded["meta"]}, {**encoded, "other": ""}):
            with self.subTest(files=files):
                self.assertFalse(self.rpc(request={**self.request, "files": files})["ok"])
        self.assertFalse(self.rpc(request=wire(self.task, {
            **self.files, "final": b"x" * MAX_PUSHED_RESULT_BYTES
        }))["ok"])
        self.assertFalse(self.entry.exists())

    def test_only_running_on_this_node_with_live_lease_and_no_recorded_result(self):
        for field, value in (
            ("status", "claimed"), ("attempt", 2),
            ("active_provider_identity", lambda: ("codex", "other")),
            ("lease", {"expires_at": self.now.isoformat()}),
            ("results", {"recorded": {"attempt": 1}}),
        ):
            with self.subTest(field=field), patch.object(self.state, field, value):
                self.assertEqual(self.rpc(), {"ok": True, "stored": False})
        self.assertFalse(self.entry.exists())

    def test_durable_bytes_same_delivery_and_conflict(self):
        self.assertEqual(self.rpc(), {"ok": True, "stored": True})
        self.assertEqual(self.rpc(), {"ok": True, "stored": True})
        self.assertFalse(self.rpc(request=wire(self.task, {**self.files, "final": b"different"}))["ok"])
        self.inbox.logger.warning.assert_called_once()
        self.assertEqual(set(self.entry.iterdir()), {self.entry / key for key in ("manifest.json", *self.files)})
        self.assertEqual(list(self.inbox.directory.iterdir()), [self.entry])
        for path in (self.entry, self.inbox.directory, *self.entry.iterdir()):
            info = path.stat()
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o750 if path.is_dir() else 0o640)
            self.assertEqual((info.st_uid, info.st_gid), self.inbox.owner())
        for name, body in {**self.files, "manifest.json": manifest(self.task, self.files)}.items():
            self.assertEqual((self.entry / name).read_bytes(), body)
        self.assertEqual(self.store.records(), [])

    def test_count_bytes_free_space_and_expiry(self):
        self.inbox.directory.mkdir(mode=0o750)
        os.chown(self.inbox.directory, -1, os.getegid())
        self.inbox.directory.chmod(0o750)
        recent = self.inbox.directory / (new_task_id() + ".1")
        recent.mkdir()
        (recent / "meta").write_bytes(b"cache")
        old = self.inbox.directory / (new_task_id() + ".1")
        old.mkdir()
        expired = self.now.timestamp() - 3601
        os.utime(old, (expired, expired))
        temporary = self.inbox.directory / ".tmp-old"
        temporary.mkdir()
        with patch.object(pushed_results, "MAX_ENTRIES", 1):
            self.assertFalse(self.rpc()["ok"])
        self.assertFalse(old.exists())
        self.assertFalse(temporary.exists())
        with patch.object(pushed_results, "MAX_BYTES", len(manifest(self.task, self.files))):
            self.assertFalse(self.rpc()["ok"])
        with patch.object(pushed_results, "require_storage_space",
                          side_effect=OSError(errno.ENOSPC, "fixture")):
            self.assertFalse(self.rpc()["ok"])
        self.assertFalse(self.entry.exists())
        self.assertEqual(self.rpc(), {"ok": True, "stored": True})


class ShareTests(TempCase):
    def test_config_strict_and_reloaded(self):
        # Emulate root's owner check on a non-root test account; still read the
        # real file with the no-follow reader.
        path = self.root.resolve() / "config.json"
        read_record = pushed_results.read_record
        stat_at = os.stat

        def root_owner(name, *, dir_fd=None, follow_symlinks=True):
            info = stat_at(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
            if name == path.name and dir_fd is not None:
                return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_gid=info.st_gid)
            return info

        with patch.object(pushed_results.os, "stat", side_effect=root_owner), patch.object(
            pushed_results, "read_record",
            side_effect=lambda *args, **kw: read_record(
                *args, **{**kw, "owner": (os.geteuid(), path.stat().st_gid)}
            )
        ):
            self.assertEqual(pushed_results.read_share(path), 0)
            for text, expected in (('{"share":53}', 53), ('{"share":0}', 0), ('{"share":true}', 0),
                                   ('{"share":101}', 0), ('{"share":50,"extra":1}', 0),
                                   ('{"share":0,"share":53}', 0), ('oops', 0)):
                path.write_text(text)
                path.chmod(0o644)
                self.assertEqual(pushed_results.read_share(path), expected)
            path.write_text('{"share":53}')
            path.chmod(0o666)
            self.assertEqual(pushed_results.read_share(path), 0)

    def test_cohort_and_bounded_status_history(self):
        engine = self.engine()
        scheduler = Scheduler(engine, lanes=[MAC_CODEX])
        task = new_task_id()
        reader = engine.pushed_results
        bucket = int(sha256(task.encode())[:8], 16) % 100
        for share, expected in ((bucket, False), (bucket + 1, True)):
            with patch.object(pushed_results, "read_share", return_value=share):
                self.assertEqual(reader.includes(task), expected)
        now = dt.datetime.now(dt.timezone.utc)
        state = SimpleNamespace(attempt=1, live={"attempt": 1, "phase": "completed", "updated_at": now.isoformat()})
        for seconds in range(206):
            reader.recorded("pushed", state, (now + dt.timedelta(seconds=seconds)).isoformat())
        reader.recorded("ssh", state, (now + dt.timedelta(seconds=15)).isoformat())
        scheduler._publish(states={})
        status = json.loads(scheduler.status_path.read_text())["pushed_results"]
        self.assertEqual(status, {"pushed": 206, "ssh_in_share": 1, "ignored": {},
                                 "end_to_recorded_seconds": {"pushed": list(range(6, 206)), "ssh": [15]}})


class RunnerTests(ProStartLifecycleCase):
    def running_fixture(self, mode):
        engine = self.engine()
        task = self.codex_task(engine, mode=mode)
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def started(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{}')
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-start":
                return CommandOutcome(0, canonical_json(acceptance))
            if command.purpose == "codex-get":
                return CommandOutcome(69)
            if command.purpose == "codex-status":
                return CommandOutcome(0, canonical_json({"state": "running", "acceptance": acceptance}))
            raise AssertionError(command.purpose)

        outcome = engine.execute(task.task_id, FakeExecutor(handler=started))
        self.assertEqual(outcome.status, "running", outcome.detail)
        state = engine.task(task.task_id)
        self.assertTrue(state.prompt_accepted)
        acceptance = self.acceptance(engine, task)
        payload = acceptance["payload_sha256"]
        meta = {**acceptance, "acceptance": acceptance, "state": "done", "exit_code": 0}
        files = {"meta": b"", "final": b"saved result\n"}
        if mode == "implement":
            files["patch"] = b"exact patch\n"
            meta.update(base=state.packet["base_sha"], base_is_ancestor=True, worktree_dirty=False,
                        commit="b" * 40, branch=state.packet["branch"], branch_matches=True,
                        commit_count=1, single_non_merge_commit=True, exact_base_parent=True,
                        scope_ok=True, scope_violations=[], changed_paths=["README.md"], changed_paths_complete=True,
                        changed_path_count=1, committed_generated_paths=[], recovery_patch_complete=True,
                        finalizer_preserved_patch=True, diff_sha256=sha256(files["patch"]))
        files["meta"] = canonical_json(meta)
        raw = manifest(task.task_id, files, payload)

        def poll(command):
            if command.purpose == "codex-get":
                self.assertIn("manifest", command.argv)
                return CommandOutcome(0, raw)
            if command.purpose == "codex-result-chunk":
                name, offset, length = command.argv[-3:]
                return CommandOutcome(0, files[name][int(offset):int(offset) + int(length)])
            if command.purpose == "codex-status":
                return CommandOutcome(0, canonical_json({"state": "done", "acceptance": acceptance}))
            raise AssertionError(command.purpose)

        return engine, task.task_id, files, raw, poll

    def install_entry(self, engine, task, files, raw):
        inbox = self.root.resolve() / "pushed"
        engine.pushed_results = pushed_results.PushedResultReader(
            inbox, logging.getLogger(__name__), owner=lambda: (os.geteuid(), inbox.stat().st_gid),
        )
        key = inbox / (task + ".1")
        key.mkdir(parents=True)
        for path in (inbox, key):
            path.chmod(0o750)
        for name, data in {**files, "manifest.json": raw}.items():
            file = key / name
            file.write_bytes(data)
            file.chmod(0o640)
        return key

    def assert_ledger_equivalence(self, mode):
        engine, task, files, raw, poll = self.running_fixture(mode)
        alternate = self.root / "ssh-state"
        shutil.copytree(engine.store.root, alternate)
        self.state_dir = alternate
        ssh_engine = self.engine()
        self.install_entry(engine, task, files, raw)
        pushed = FakeExecutor(handler=lambda command: self.fail(command.purpose))
        ssh = FakeExecutor(handler=poll)
        with patch.object(pushed_results, "read_share", return_value=100), patch(
            "fleet_marshal.engine.now_iso", return_value="2026-12-28T00:00:00Z"
        ), patch(
            "fleet_marshal.results.now_iso", return_value="2026-12-28T00:00:00Z"
        ):
            for runner, executor in ((engine, pushed), (ssh_engine, ssh)):
                outcome = runner.execute(task, executor)
                self.assertEqual(outcome.status, "completed", outcome.detail)
        self.assertEqual(pushed.calls, [])
        self.assertIn("codex-get", self.purposes(ssh))
        self.assertIn("codex-result-chunk", self.purposes(ssh))
        self.assertEqual(engine.task(task).latest_result(), ssh_engine.task(task).latest_result())
        for actual, expected in zip(engine.ledger.read_verified(), ssh_engine.ledger.read_verified()):
            if actual["event"] == "task_completed":
                self.assertEqual(actual["payload"], expected["payload"])
        self.assertEqual(engine.pushed_results.status()["pushed"], 1)
        self.assertEqual(ssh_engine.pushed_results.status()["ssh_in_share"], 1)

    def test_read_only_result_is_identical_to_ssh(self):
        self.assert_ledger_equivalence("review")

    def test_writing_result_is_identical_to_ssh(self):
        self.assert_ledger_equivalence("implement")

    def test_disabled_uses_ssh_even_with_a_valid_entry(self):
        engine, task, files, raw, poll = self.running_fixture("review")
        self.install_entry(engine, task, files, raw)
        ssh = FakeExecutor(handler=poll)
        with patch.object(pushed_results, "read_share", return_value=0):
            self.assertEqual(engine.execute(task, ssh).status, "completed")
        self.assertIn("codex-get", self.purposes(ssh))
        self.assertEqual(engine.pushed_results.status()["ssh_in_share"], 0)

    def test_a_recorded_result_is_never_read_from_the_entry_again(self):
        engine, task, files, raw, _ = self.running_fixture("review")
        state = engine.task(task)
        with patch.object(pushed_results, "read_share", return_value=100):
            self.assertTrue(engine._pushed_result_in_share(state))
            state.results["r"] = {"result_id": "r", "attempt": 1}
            self.assertFalse(engine._pushed_result_in_share(state))

    @unittest.skipIf(os.geteuid() == 0, "root lists every directory")
    def test_the_runner_may_not_list_the_directory_above_the_inbox(self):
        engine, task, files, raw, _ = self.running_fixture("review")
        self.install_entry(engine, task, files, raw)
        reader = engine.pushed_results
        packet = json.loads(raw)["packet_sha256"]
        above = reader.directory.parent
        mode = above.stat().st_mode & 0o7777
        self.addCleanup(above.chmod, mode)
        above.chmod(0o311)
        with ExitStack() as stack:
            self.assertIsNotNone(reader.open(stack, task, packet))
        above.chmod(mode)
        reader.directory.chmod(0)
        self.addCleanup(reader.directory.chmod, 0o750)
        with ExitStack() as stack:
            self.assertIsNone(reader.open(stack, task, packet))
        self.assertEqual(reader.status()["ignored"], {"unreadable-inbox": 1}, "never in silence")

    def test_foreign_packet_is_ignored_before_choosing_ssh(self):
        engine, task, files, _, poll = self.running_fixture("review")
        self.install_entry(engine, task, files, manifest(task, files, "0" * 64))
        ssh = FakeExecutor(handler=poll)
        with self.assertLogs(__name__, "WARNING"), patch.object(pushed_results, "read_share", return_value=100):
            self.assertEqual(engine.execute(task, ssh).status, "completed")
        self.assertIn("codex-get", self.purposes(ssh))
        self.assertEqual(engine.pushed_results.status()["ignored"], {"wrong-packet": 1})

    def assert_corrupt_entry_falls_back_next_poll(self, link):
        engine, task, files, raw, poll = self.running_fixture("review")
        entry = self.install_entry(engine, task, files, raw)
        final = entry / "final"
        if link:
            target = self.root / "outside"
            target.write_bytes(files["final"])
            final.unlink()
            final.symlink_to(target)
        else:
            final.write_bytes(b"x" * len(files["final"]))
        with patch.object(pushed_results, "read_share", return_value=100):
            first = FakeExecutor(handler=poll)
            outcome = engine.execute(task, first)
            self.assertEqual(outcome.status, "REMOTE_TERMINAL_TRANSFER_PENDING", outcome.detail)
            self.assertNotIn("codex-get", self.purposes(first))
            self.assertNotIn("codex-result-chunk", self.purposes(first))
            self.assertFalse(engine.task(task).results)
            final.unlink()
            final.write_bytes(files["final"])
            final.chmod(0o640)
            second = FakeExecutor(handler=poll)
            outcome = engine.reconcile_terminal_transfer(task, second)
            self.assertEqual(outcome.status, "completed", outcome.detail)
            self.assertIn("codex-get", self.purposes(second))
        self.assertEqual(engine.pushed_results.status()["ignored"],
                         {"unreadable-file" if link else "wrong-digest": 1})

    def test_damaged_file_is_never_mixed_with_ssh_chunks(self):
        self.assert_corrupt_entry_falls_back_next_poll(link=False)

    def test_file_symlink_is_never_followed(self):
        self.assert_corrupt_entry_falls_back_next_poll(link=True)

    def test_scheduler_waits_until_entry_or_thirty_seconds_from_report(self):
        engine, task, files, raw, _ = self.running_fixture("review")
        state = engine.task(task)
        now = engine._clock()
        clock = [now]
        engine._clock = lambda: clock[0]
        scheduler = Scheduler(engine, lanes=[MAC_CODEX], monotonic=lambda: (clock[0] - now).total_seconds())
        scheduler._next_poll[task] = 90
        state.live = {"attempt": 1, "phase": "completed", "updated_at": now.isoformat()}
        with patch.object(pushed_results, "read_share", return_value=100):
            self.assertFalse(scheduler._poll_due(state))
            clock[0] = now + dt.timedelta(seconds=29.9)
            self.assertFalse(scheduler._poll_due(state))
            clock[0] = now + dt.timedelta(seconds=30)
            self.assertTrue(scheduler._poll_due(state))
            # A tick a moment later finds the report aged out; the wait still ends in a poll, once.
            clock[0] = now + dt.timedelta(seconds=29)
            self.assertFalse(scheduler._poll_due(state))
            clock[0] = now + dt.timedelta(seconds=30.1)
            self.assertTrue(scheduler._poll_due(state))
            self.assertFalse(scheduler._poll_due(state))
            clock[0] = now + dt.timedelta(seconds=2)
            self.assertFalse(scheduler._poll_due(state))
            self.install_entry(engine, task, files, raw)
            self.assertTrue(scheduler._poll_due(state))
            state.live = None
            self.assertFalse(scheduler._poll_due(state))
            clock[0] = now + dt.timedelta(seconds=90)
            self.assertTrue(scheduler._poll_due(state))
        state.live = {"attempt": 1, "phase": "completed", "updated_at": now.isoformat()}
        clock[0] = now
        with patch.object(pushed_results, "read_share", return_value=0):
            self.assertTrue(scheduler._poll_due(state))


if __name__ == "__main__":
    unittest.main()
