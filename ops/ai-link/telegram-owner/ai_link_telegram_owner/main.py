#!/usr/bin/env python3
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

for candidate in ("/usr/local/lib/ai-link", str(Path(__file__).resolve().parents[2])):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

from .app import OwnerBot, install_signal_handlers
from .config import load_config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai-link-telegram-owner")
    parser.add_argument("--config", default="/etc/ai-link/telegram-owner.json")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s ai-link-telegram-owner: %(message)s")
    bot = OwnerBot(load_config(args.config))
    try:
        if args.check:
            bot.verify_identity()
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
