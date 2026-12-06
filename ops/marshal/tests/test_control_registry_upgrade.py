"""Upgrade keeps local authority, not stale canonical paths or socket members."""
import json
import os
import stat
from contextlib import ExitStack
from types import SimpleNamespace
from unittest import mock

from fleet_marshal import registry
from fleet_marshal.core_profile import COORDINATOR
from fleet_marshal.errors import AiLinkError
from .harness import TempCase


class ControlRegistryUpgradeTests(TempCase):
    def setUp(self):
        super().setUp()
        self.current = self.root.resolve() / 'current.json'
        value = json.loads(self.registry_path.read_text())
        value['agents'] = {'claude@vps-p': dict(account='ai-link-p', transport='command',
            repositories=['demo'], source_host=COORDINATOR, source_root='/srv/partner')}
        self.current.write_text(json.dumps(value))
        self.current.chmod(0o644)

    def authority(self):
        # Simulate root ownership only; real openat/NOFOLLOW and file modes
        # remain exercised. No sudo or real account is needed by this fixture.
        original = os.fstat
        def facts(fd):
            values = list(original(fd))
            values[4] = 0
            if stat.S_ISDIR(values[0]):
                values[0] &= ~0o022
            return os.stat_result(values)
        stack = ExitStack()
        stack.enter_context(mock.patch.object(registry.os, 'fstat', side_effect=facts))
        stack.enter_context(mock.patch('pwd.getpwnam', return_value=SimpleNamespace(pw_uid=777, pw_gid=777)))
        stack.enter_context(mock.patch('grp.getgrgid', return_value=SimpleNamespace(gr_name='ai-link-p')))
        return stack

    def upgrade(self):
        return registry.prepare_control_registry_upgrade(self.registry_path, self.current)

    def test_preserves_only_agents_and_uses_reviewed_repository_map(self):
        reviewed = json.loads(self.registry_path.read_text())
        reviewed['repositories']['demo']['hosts'][COORDINATOR]['path'] = '/srv/reviewed'
        self.registry_path.write_text(json.dumps(reviewed))
        with self.authority():
            upgraded = self.upgrade()
        self.assertEqual(upgraded.raw['agents'], json.loads(self.current.read_text())['agents'])
        self.assertEqual(upgraded.host('demo', COORDINATOR)['path'], '/srv/reviewed')
        self.assertEqual([p['account'] for p in upgraded.agents.values()], ['ai-link-p'])

    def test_upgrade_keeps_checkouts_for_enrolled_nodes(self):
        value = json.loads(self.current.read_text())
        location = {
            'path': '/var/lib/ai-link-codex/projects/demo',
            'remote': value['repositories']['demo']['hosts'][COORDINATOR]['remote'],
        }
        value['repositories']['demo']['hosts']['office-pc'] = location
        value['repositories']['side'] = {'hosts': {'office-pc': {
            **location, 'path': '/var/lib/ai-link-codex/projects/side',
        }}}
        self.current.write_text(json.dumps(value))
        with self.authority():
            upgraded = registry.prepare_control_registry_upgrade(
                self.registry_path, self.current, node_hosts={'office-pc'},
            )
        self.assertEqual(upgraded.host('demo', 'office-pc'), location)
        self.assertEqual(upgraded.host('side', 'office-pc')['path'],
                         '/var/lib/ai-link-codex/projects/side')

    def test_missing_repository_or_os_account_refuses_without_writing(self):
        before = self.current.read_bytes()
        reviewed_before = self.registry_path.read_bytes()
        value = json.loads(reviewed_before)
        value['repositories']['replacement'] = value['repositories'].pop('demo')
        value['aliases'] = {}
        self.registry_path.write_text(json.dumps(value))
        with self.authority(), self.assertRaises(AiLinkError):
            self.upgrade()
        self.registry_path.write_bytes(reviewed_before)
        for account, group in ((None, 'ai-link-p'), (0, 'ai-link-p'), (777, 'ai-link'), (777, 'ai-link-control-client')):
            with self.authority(), mock.patch('pwd.getpwnam', side_effect=KeyError if account is None else None,
                    return_value=SimpleNamespace(pw_uid=account, pw_gid=777)), \
                 mock.patch('grp.getgrgid', return_value=SimpleNamespace(gr_name=group)), self.assertRaises(AiLinkError):
                self.upgrade()
        self.assertEqual(self.current.read_bytes(), before)

    def test_unsafe_authority_and_symlinks_refused_first_install_unchanged(self):
        self.current.chmod(0o666)
        with self.authority(), self.assertRaises(AiLinkError):
            self.upgrade()
        self.current.unlink()
        self.current.symlink_to(self.registry_path)
        with self.authority(), self.assertRaises(AiLinkError):
            self.upgrade()
        self.current.unlink()
        self.current.symlink_to(self.root / 'missing')
        with self.authority(), self.assertRaises(AiLinkError):
            self.upgrade()
        self.current.unlink()
        self.assertEqual(self.upgrade().raw, registry.load_registry(self.registry_path).raw)

    def test_control_runner_and_owner_accounts_cannot_be_remote_principals(self):
        value = json.loads(self.current.read_text())
        for name in ('ai-link-control', 'ai-link-runner', 'ai-link-owner'):
            value['agents']['claude@vps-p']['account'] = name
            self.current.write_text(json.dumps(value))
            with self.authority(), self.assertRaisesRegex(AiLinkError, 'distinct from installed owner accounts'):
                self.upgrade()
