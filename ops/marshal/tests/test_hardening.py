"""Adversarial negative controls.

These are the tests an independent audit asked for. Several of them assert a
*limit* rather than a defence: where the current single-UID store genuinely
cannot stop an attacker who is already running as that UID, the test says so out
loud, so nobody can later mistake the hash chain for an authority boundary.
`ops/marshal/SECURITY.md` states the same thing in prose.
"""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from fleet_marshal.config import load_config
from fleet_marshal.core_profile import COORDINATOR
from fleet_marshal.errors import AiLinkError, ConflictError
from fleet_marshal.ledger import Ledger, Store
from fleet_marshal.registry import canonical_remote, load_registry
from fleet_marshal.util import canonical_json, hash_object

from .harness import BASE_SHA, TempCase
from .test_protocol import read_records, reseal, rewrite


class LedgerRehashTests(TempCase):
    """A same-UID attacker can reseal the file. This documents exactly that."""

    def test_a_full_rehash_by_the_same_uid_is_not_detectable_by_the_chain(self):
        engine = self.engine()
        state = self.submit(engine, prompt="Original approved task text.").task
        ledger = self.state_dir / "ledger.jsonl"

        records = read_records(ledger)
        records[0]["payload"]["packet"]["prompt"] = "Rewritten task text."
        # Recompute the packet hash and the whole chain, exactly as a process
        # running as this UID could.
        packet = records[0]["payload"]["packet"]
        packet["prompt_sha256"] = __import__("hashlib").sha256(
            packet["prompt"].encode()
        ).hexdigest()
        records[0]["payload"]["packet_sha256"] = hash_object(packet)
        rewrite(ledger, reseal(records))

        verified = Ledger(Store(self.state_dir)).read_verified()
        self.assertEqual(
            verified[0]["payload"]["packet"]["prompt"],
            "Rewritten task text.",
            "the hash chain cannot detect a rewrite by the UID that owns the file; "
            "this is a known limit, not a passing security control",
        )

    def test_a_rollback_to_an_earlier_state_is_likewise_undetectable(self):
        engine = self.engine()
        state = self.submit(engine).task
        engine.approve(state.task_id, state.packet_sha256)
        ledger = self.state_dir / "ledger.jsonl"
        records = read_records(ledger)
        rewrite(ledger, reseal(records[:1]))
        verified = Ledger(Store(self.state_dir)).read_verified()
        self.assertEqual(len(verified), 1)
        self.assertEqual(
            Ledger(Store(self.state_dir)).digest()["records"],
            1,
            "a truncated-and-resealed history reads as consistent; only an "
            "authority the executor cannot write can prevent this",
        )

    def test_partial_tail_from_an_interrupted_write_fails_closed(self):
        engine = self.engine()
        self.submit(engine)
        ledger = self.state_dir / "ledger.jsonl"
        data = ledger.read_bytes()
        # Simulate ENOSPC or a crash mid-record: the final line has no newline.
        ledger.write_bytes(data + b'{"schema_version":2,"seq":2,"event":"task_qu')
        with self.assertRaises(AiLinkError) as raised:
            Ledger(Store(self.state_dir)).read_verified()
        self.assertIn("truncated final record", str(raised.exception))

    def test_a_hardlinked_ledger_is_refused(self):
        engine = self.engine()
        self.submit(engine)
        ledger = self.state_dir / "ledger.jsonl"
        escape = self.root / "reachable-from-outside.jsonl"
        os.link(ledger, escape)
        with self.assertRaises(AiLinkError) as raised:
            Ledger(Store(self.state_dir)).read_verified()
        self.assertIn("hard link", str(raised.exception))

    def test_a_replaced_lock_inode_is_fenced(self):
        engine = self.engine()
        self.submit(engine)
        store = Store(self.state_dir)
        lock = store.lock
        descriptor = os.open(lock, os.O_RDWR)
        try:
            # Another process replaces the lock file; a naive implementation
            # would let two writers each believe they hold it.
            lock.unlink()
            lock.write_text("", encoding="utf-8")
            os.chmod(lock, 0o600)
            with self.assertRaises(ConflictError) as raised:
                Store.assert_same_inode(descriptor, lock)
            self.assertIn("replaced while the lock was held", str(raised.exception))
        finally:
            os.close(descriptor)

    def test_a_deleted_lock_is_fenced(self):
        store = Store(self.state_dir)
        descriptor = os.open(store.lock, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            store.lock.unlink()
            with self.assertRaises(ConflictError):
                Store.assert_same_inode(descriptor, store.lock)
        finally:
            os.close(descriptor)


class ConfigAuthorityTests(TempCase):
    def test_installed_owner_runtime_uses_its_workstation_config(self):
        from unittest.mock import patch

        from fleet_marshal import config as config_module
        from fleet_marshal import util

        marker = self.root / ".owner-workstation"
        marker.touch()
        user = self.root / "user.json"
        user.write_text(json.dumps({
            "schema_version": 1,
            "state_dir": str(self.state_dir),
            "client_role": "owner",
            "control": {"backend": "owner-rpc-only"},
            "owner": {"backend": "rpc", "key": str(self.root / "owner.key")},
            "trust_environment": False,
        }))
        user.chmod(0o600)
        system = self.root / "system.json"
        system.write_text(json.dumps({"schema_version": 1, "client_role": "claude"}))
        system.chmod(0o640)
        read_json_file = util.read_json_file

        def read_config(path):
            if path == system:
                raise PermissionError(13, "Permission denied", str(path))
            return read_json_file(path)

        with (patch.object(config_module, "OWNER_WORKSTATION_MARKER", marker),
              patch.object(config_module, "USER_CONFIG_PATH", user),
              patch.object(config_module, "SYSTEM_CONFIG_PATH", system),
              patch.object(util, "read_json_file", side_effect=read_config) as read,
              patch.dict(os.environ, {"AI_LINK_STATE_DIR": str(self.root / "hostile")})):
            loaded = load_config()
        read.assert_called_once_with(user)
        self.assertEqual(loaded.source, str(user))
        self.assertEqual(loaded.client_role, "owner")
        self.assertEqual(loaded.state_dir, self.state_dir.resolve())

        marker.unlink()
        with (patch.object(config_module, "OWNER_WORKSTATION_MARKER", marker),
              patch.object(config_module, "USER_CONFIG_PATH", user),
              patch.object(config_module, "SYSTEM_CONFIG_PATH", system)):
            self.assertEqual(load_config().client_role, "claude")

    def test_installed_owner_runtime_requires_the_owner_rpc_config(self):
        from unittest.mock import patch

        from fleet_marshal import config as config_module

        marker = self.root / ".owner-workstation"
        marker.touch()
        user = self.root / "user.json"
        with (patch.object(config_module, "OWNER_WORKSTATION_MARKER", marker),
              patch.object(config_module, "USER_CONFIG_PATH", user),
              patch.object(config_module, "SYSTEM_CONFIG_PATH", self.root / "missing-system.json")):
            with self.assertRaisesRegex(AiLinkError, "required owner workstation config"):
                load_config()
            user.write_text(json.dumps({"schema_version": 1, "client_role": "owner"}))
            user.chmod(0o600)
            with self.assertRaisesRegex(AiLinkError, "owner-rpc-only"):
                load_config()

    def test_runner_uses_its_root_selected_private_state_config(self):
        from unittest.mock import patch

        from fleet_marshal import config as config_module

        runner_config = self.root / "runner.json"
        runner_state = self.root / "runner-state"
        runner_config.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": str(runner_state),
                    "client_role": "runner",
                    "control": {"backend": "broker", "socket": "/run/ai-link/control.sock"},
                    "trust_environment": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(runner_config, 0o600)
        with patch.object(config_module, "RUNNER_CONFIG_PATH", runner_config), patch.object(
            config_module, "_effective_user_name", return_value="ai-link-runner"
        ):
            loaded = load_config()
        self.assertEqual(loaded.state_dir, runner_state.resolve())
        self.assertEqual(loaded.control["backend"], "broker")
        self.assertIsNone(loaded.owner)

    def test_runner_missing_role_config_fails_closed_even_with_hostile_environment(self):
        from unittest.mock import patch

        from fleet_marshal import config as config_module

        missing = self.root / "missing-runner.json"
        with patch.object(config_module, "RUNNER_CONFIG_PATH", missing), patch.object(
            config_module, "_effective_user_name", return_value="ai-link-runner"
        ), patch.dict(os.environ, {"AI_LINK_STATE_DIR": str(self.root / "hostile")}):
            with self.assertRaisesRegex(AiLinkError, "required runner config"):
                load_config()

    def test_environment_cannot_replace_the_config_authority(self):
        from unittest.mock import patch

        from fleet_marshal import config as config_module

        system = self.root / "system.json"
        hostile = self.root / "hostile.json"
        system.write_text(
            json.dumps({"schema_version": 1, "state_dir": str(self.root / "system")}),
            encoding="utf-8",
        )
        hostile.write_text(
            json.dumps({"schema_version": 1, "state_dir": str(self.root / "hostile")}),
            encoding="utf-8",
        )
        os.chmod(system, 0o600)
        os.chmod(hostile, 0o600)
        with patch.object(config_module, "SYSTEM_CONFIG_PATH", system):
            with patch.dict(os.environ, {"AI_LINK_CONFIG": str(hostile)}):
                loaded = load_config()
        self.assertEqual(loaded.state_dir, (self.root / "system").resolve())

    def test_an_installed_config_refuses_to_take_the_state_dir_from_the_environment(self):
        config = self.root / "config.json"
        installed_state = self.root / "installed-state"
        config.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": str(installed_state),
                    "control": {"backend": "local-ledger"},
                    "trust_environment": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(config, 0o600)
        hostile = self.root / "attacker-state"
        previous = os.environ.get("AI_LINK_STATE_DIR")
        os.environ["AI_LINK_STATE_DIR"] = str(hostile)
        try:
            loaded = load_config(config)
        finally:
            if previous is None:
                os.environ.pop("AI_LINK_STATE_DIR", None)
            else:
                os.environ["AI_LINK_STATE_DIR"] = previous
        self.assertEqual(loaded.state_dir, installed_state.resolve())
        self.assertFalse(loaded.trust_environment)

    def test_a_config_that_opts_in_still_allows_isolated_test_runs(self):
        config = self.root / "config.json"
        config.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": str(self.root / "installed"),
                    "control": {"backend": "local-ledger"},
                    "trust_environment": True,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(config, 0o600)
        os.environ["AI_LINK_STATE_DIR"] = str(self.root / "from-env")
        try:
            loaded = load_config(config)
        finally:
            os.environ.pop("AI_LINK_STATE_DIR", None)
        self.assertEqual(loaded.state_dir, (self.root / "from-env").resolve())

    def test_a_broker_config_can_never_opt_into_environment_authority(self):
        config = self.root / "config.json"
        config.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": str(self.root / "installed"),
                    "control": {"backend": "broker", "socket": "/run/ai-link/control.sock"},
                    "trust_environment": True,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(config, 0o600)
        with self.assertRaises(AiLinkError) as raised:
            load_config(config)
        self.assertIn("must set trust_environment=false", str(raised.exception))

    def test_a_group_writable_config_is_refused(self):
        config = self.root / "config.json"
        config.write_text(
            json.dumps({"schema_version": 1, "control": {"backend": "local-ledger"}}),
            encoding="utf-8",
        )
        os.chmod(config, 0o660)
        with self.assertRaises(AiLinkError) as raised:
            load_config(config)
        self.assertIn("group- or world-writable", str(raised.exception))

    def test_a_symlinked_or_hardlinked_config_is_refused(self):
        real = self.root / "real-config.json"
        real.write_text(json.dumps({"schema_version": 1}), encoding="utf-8")
        os.chmod(real, 0o600)
        link = self.root / "linked-config.json"
        link.symlink_to(real)
        with self.assertRaises(AiLinkError):
            load_config(link)
        hard = self.root / "hard-config.json"
        os.link(real, hard)
        with self.assertRaises(AiLinkError) as raised:
            load_config(hard)
        self.assertIn("hard link", str(raised.exception))

    def test_an_unknown_config_key_is_refused_rather_than_ignored(self):
        config = self.root / "config.json"
        config.write_text(
            json.dumps({"schema_version": 1, "backdoor": "yes"}), encoding="utf-8"
        )
        os.chmod(config, 0o600)
        with self.assertRaises(AiLinkError):
            load_config(config)


class CredentialBearingRemoteTests(unittest.TestCase):
    def test_every_credential_carrying_remote_shape_is_refused(self):
        hostile = [
            "https://" + "user:token" + "@github.com/example-org/demo.git",
            f"https://x-access-token:{'ghp_' + 'a' * 36}@github.com/example-org/demo.git",
            "https://github.com/example/demo.git?access_token=abcdef",
            "https://github.com/example/demo.git#token=abcdef",
            "https://github.com/example/demo.git?a=1&b=2",
        ]
        for remote in hostile:
            with self.assertRaises(AiLinkError, msg=remote):
                canonical_remote(remote, "test")

    def test_the_two_safe_transports_still_pass(self):
        self.assertEqual(
            canonical_remote("https://github.com/example/demo.git", "t"),
            canonical_remote("git@github.com:example/demo.git", "t"),
        )


class PathAndShaTests(TempCase):
    def test_a_zero_or_absent_base_sha_is_refused(self):
        engine = self.engine()
        for bad in ("0" * 40, "0" * 64):
            # A syntactically valid but non-existent object must fail preflight,
            # not be accepted because it "looks like" a SHA.
            with self.assertRaises(AiLinkError) as raised:
                self.submit(engine, base_sha=bad)
            self.assertIn("base_sha_available", str(raised.exception))

    def test_a_registry_path_that_does_not_exist_fails_before_any_state_is_written(self):
        self.registry_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "repositories": {
                        "demo": {
                            "hosts": {
                                COORDINATOR: {
                                    "path": str(self.root / "definitely-absent"),
                                    "remote": "git@github.com:example/demo.git",
                                }
                            }
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        engine = self.engine()
        with self.assertRaises(AiLinkError) as raised:
            self.submit(engine)
        self.assertIn("repo_path_present", str(raised.exception))
        self.assertEqual(engine.ledger.digest()["records"], 0)

    def test_a_registry_path_that_is_relative_or_unnormalised_is_refused(self):
        for bad in ("relative/path", "/srv/../etc", "/srv/demo/"):
            self.registry_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "repositories": {
                            "demo": {
                                "hosts": {
                                    COORDINATOR: {
                                        "path": bad,
                                        "remote": "git@github.com:example/demo.git",
                                    }
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(AiLinkError, msg=bad):
                load_registry(self.registry_path)


class RevalidationTests(TempCase):
    def test_the_repository_is_revalidated_immediately_before_execution(self):
        engine = self.engine()
        claimed = self.claimed(engine)
        self.write_result_file(claimed)
        # The remote is repointed after the claim but before the run.
        engine.git = self.fake_git(remotes={"origin": "https://github.com/someone/else.git"})
        outcome = engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertEqual(outcome.status, "failed")
        state = engine.task(claimed.task_id)
        self.assertIn("changed after the owner approved", state.failure["reason"])
        self.assertEqual(
            [call for call in engine.git.calls if call[0] == "config"] != [], True
        )


if __name__ == "__main__":
    unittest.main()
