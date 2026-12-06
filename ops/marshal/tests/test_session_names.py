from __future__ import annotations

import unittest

from fleet_marshal.errors import AiLinkError
from fleet_marshal.util import session_display_name


EXAMPLE_REPO = "sample-project"


class SessionDisplayNameTests(unittest.TestCase):
    def test_same_topic_has_readable_deterministic_collision_suffix(self):
        first = session_display_name(
            "Сделай пагинацию советников", EXAMPLE_REPO, "claude",
            "task-ae000000-0000-4000-8000-00000000d140",
        )
        second = session_display_name(
            "Сделай пагинацию советников", EXAMPLE_REPO, "claude",
            "task-bbb00000-0000-4000-8000-00000000d140",
        )
        self.assertIn(f"{EXAMPLE_REPO} · Сделай пагинацию советников · Claude", first)
        self.assertNotEqual(first, second)
        self.assertLessEqual(len(first.encode("utf-8")), 120)

    def test_secret_control_bidi_and_long_prompt_never_enter_the_name(self):
        task = "task-ae000000-0000-4000-8000-00000000d140"
        for prompt, forbidden in (
            ("token=abcdefghijklmnop", "abcdefghijklmnop"),
            ("clean\nsecond\u202ehidden", "hidden"),
            ("x" * 10000, "x" * 200),
        ):
            with self.subTest(prompt=prompt[:20]):
                name = session_display_name(prompt, "demo", "claude", task)
                self.assertNotIn(forbidden, name)
                self.assertLessEqual(len(name.encode("utf-8")), 120)
