"""The checked-in wrappers must accept the shipped implementations."""
import json
from pathlib import Path
import runpy
import shutil
import sys
from unittest.mock import patch
import tempfile
import unittest

from .harness import PACKAGE_ROOT


SYNTHETIC_PROFILE = {
    "host": "demo-host", "claude_user": "demo-claude", "grok_user": "demo-grok",
    "review_user": "demo-review", "claude_home": "/home/demo-claude",
    "grok_home": "/home/demo-grok", "review_home": "/home/demo-review",
    "session_cli": "/usr/local/bin/claude", "preflight_adapter": "session-preflight-v1",
}


class WrapperPinTests(unittest.TestCase):
    def test_shipped_implementation_matches_wrapper_pin(self):
        source = PACKAGE_ROOT / "bin"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "private").mkdir()
            profile = source / "private/session.json"
            if profile.is_file():
                shutil.copyfile(profile, directory / "private/session.json")
            else:
                # A tree without the installation profile pins against a synthetic one.
                (directory / "private/session.json").write_text(json.dumps(SYNTHETIC_PROFILE))
            for wrapper, implementation in (
                ("marshal-local-session", "ai-link-session"),
                ("marshal-local-agent", "ai-link-session-agent"),
            ):
                with self.subTest(wrapper=wrapper):
                    entry = directory / wrapper
                    adjacent = directory / implementation
                    shutil.copyfile(source / wrapper, entry)
                    shutil.copyfile(source / implementation, adjacent)
                    namespace = runpy.run_path(str(entry))
                    self.assertEqual(namespace["main"].__code__.co_filename, str(adjacent.resolve()))

    def test_renamed_kz_wrapper_loads_only_its_bound_session_generation(self):
        source = PACKAGE_ROOT / "bin"
        with tempfile.TemporaryDirectory() as temporary, patch.dict(sys.modules), patch.object(sys, "path", list(sys.path)):
            release = Path(temporary)
            directory = release / "bin"
            (directory / "private").mkdir(parents=True)
            (directory / "private/session.json").write_text(json.dumps(SYNTHETIC_PROFILE))
            shutil.copytree(PACKAGE_ROOT / "fleet_marshal", release / "fleet_marshal")
            sys.path.insert(0, str(PACKAGE_ROOT / "install"))
            from install_profile import stamp_python_package
            wrapper = directory / "marshal-local-session"
            implementation = directory / "ai-link-session"
            for path in (wrapper, implementation):
                path.write_bytes(stamp_python_package((source / path.name).read_bytes(), "fleet_marshal"))
            namespace = runpy.run_path(str(wrapper))
            self.assertEqual(namespace["AgentClient"].__module__, "fleet_marshal.agent_client")
            implementation.write_bytes(stamp_python_package((source / implementation.name).read_bytes(), "ai_link"))
            with self.assertRaises(SystemExit):
                runpy.run_path(str(wrapper))
