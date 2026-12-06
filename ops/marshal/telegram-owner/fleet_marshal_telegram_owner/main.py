#!/usr/bin/env python3
from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

for candidate in ("/usr/local/lib/ai-link", str(Path(__file__).resolve().parents[2])):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

from .app import OwnerBot, install_signal_handlers
from .config import load_config
from .telegram import TelegramError


#: A short Telegram or network outage at start must not fail the unit (and
#: with it a center deploy). Retry retryable errors within this window.
STARTUP_RETRY_SECONDS = 60  # below systemd's default 90 s start timeout


def verify_identity_patiently(bot, *, sleep=time.sleep, clock=time.monotonic) -> None:
    deadline = clock() + STARTUP_RETRY_SECONDS
    delay = 2.0
    while True:
        try:
            bot.verify_identity()
            return
        except TelegramError as error:
            if not error.retryable or clock() + delay > deadline:
                raise
            logging.warning("Telegram unavailable at start (%s); retrying in %.0f s", error, delay)
            sleep(max(delay, float(error.retry_after or 0)))
            delay = min(delay * 2, 20.0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai-link-telegram-owner")
    parser.add_argument("--config", default="/etc/ai-link/telegram-owner.json")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s ai-link-telegram-owner: %(message)s")
    bot = OwnerBot(load_config(args.config))
    try:
        if args.check:
            verify_identity_patiently(bot)
            bot.rpc.read("ping", {})
            print("ai-link-telegram-owner: ready")
            return 0
        install_signal_handlers(bot)
        bot.run()
        return 0
    finally:
        bot.store.close()


if __name__ == "__main__":
    raise SystemExit(main())
