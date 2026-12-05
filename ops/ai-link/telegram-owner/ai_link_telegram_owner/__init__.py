"""Telegram owner console for the production AI-Link authority."""

from .app import OwnerBot
from .config import Config, load_config

__all__ = ["Config", "OwnerBot", "load_config"]
