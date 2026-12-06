"""Owner bot start check rides out a short Telegram outage instead of failing its unit."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fleet_marshal_telegram_owner.main import verify_identity_patiently  # noqa: E402
from fleet_marshal_telegram_owner.telegram import TelegramError  # noqa: E402


class FakeBot:
    def __init__(self, failures):
        self.failures = list(failures)
        self.calls = 0

    def verify_identity(self):
        self.calls += 1
        if self.failures:
            raise self.failures.pop(0)


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class StartupTests(unittest.TestCase):
    def test_transient_transport_error_is_retried(self):
        bot = FakeBot([TelegramError("transport", retryable=True)] * 2)
        clock = FakeClock()
        verify_identity_patiently(bot, sleep=clock.sleep, clock=clock.clock)
        self.assertEqual(bot.calls, 3)
        self.assertEqual(clock.sleeps, [2.0, 4.0])

    def test_permanent_error_fails_at_once(self):
        bot = FakeBot([TelegramError("bad token", retryable=False)])
        clock = FakeClock()
        with self.assertRaises(TelegramError):
            verify_identity_patiently(bot, sleep=clock.sleep, clock=clock.clock)
        self.assertEqual(clock.sleeps, [])

    def test_outage_longer_than_the_window_still_fails(self):
        bot = FakeBot([TelegramError("down", retryable=True)] * 100)
        clock = FakeClock()
        with self.assertRaises(TelegramError):
            verify_identity_patiently(bot, sleep=clock.sleep, clock=clock.clock)
        self.assertLessEqual(clock.now, 60)


if __name__ == "__main__":
    unittest.main()
