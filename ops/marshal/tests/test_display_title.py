from __future__ import annotations

import unittest

from fleet_marshal.errors import AiLinkError
from fleet_marshal.util import check_text, display_title_from_prompt


class DisplayTitleTests(unittest.TestCase):
    def test_uses_first_line_and_strips_heading(self) -> None:
        self.assertEqual(
            display_title_from_prompt("# Сделать пагинацию\n\nдлинный текст", "demo"),
            "Сделать пагинацию",
        )

    def test_truncates_and_rejects_secret_lines(self) -> None:
        long = "Нужно " + ("очень " * 30) + "аккуратно"
        title = display_title_from_prompt(long, "demo")
        self.assertLessEqual(len(title), 80)
        self.assertTrue(title.endswith("…"))
        self.assertEqual(
            display_title_from_prompt("TOKEN=test-only-123456789", "demo-repo"),
            "demo-repo",
        )
        self.assertEqual(display_title_from_prompt("   ", "repo"), "repo")
        for prefix in ("sk-ant-", "xai-"):
            with self.subTest(prefix=prefix):
                self.assertEqual(display_title_from_prompt(prefix + "a" * 26, "demo"), "demo")

    def test_check_text_rejects_jsonl_line_separators(self) -> None:
        for character in ("\u0085", "\u2028", "\u2029"):
            with self.assertRaises(AiLinkError):
                check_text(f"hello{character}world", "prompt", allow_newlines=True)
