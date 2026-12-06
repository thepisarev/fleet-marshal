"""Durable, auditable Codex <-> Claude task protocol.

The package is deliberately standard-library only. Every module is import-safe:
importing `fleet_marshal` never touches the filesystem, spawns a process, or contacts
a host. Side effects belong to explicit calls from `fleet_marshal.cli`.
"""

from __future__ import annotations

from .errors import AiLinkError, MarshalError

__all__ = ["AiLinkError", "MarshalError"]
