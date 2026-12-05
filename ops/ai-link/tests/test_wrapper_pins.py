"""The checked-in wrappers must accept the shipped implementations."""
import json
from pathlib import Path
import runpy
import shutil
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
