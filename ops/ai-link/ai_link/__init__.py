"""Durable, auditable Codex <-> Claude task protocol.

The package is deliberately standard-library only. Every module is import-safe:
importing `ai_link` never touches the filesystem, spawns a process, or contacts
a host. Side effects belong to explicit calls from `ai_link.cli`.
"""

from __future__ import annotations

from .errors import AiLinkError

__all__ = ["AiLinkError"]
