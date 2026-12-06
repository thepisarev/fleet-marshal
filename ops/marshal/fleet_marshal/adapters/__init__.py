"""Command-producing adapters and the executor boundary.

Every adapter *produces* a plan: an ordered list of exact argv vectors, each with
optional literal stdin. Nothing in this package runs a shell, builds a command
string, or interpolates task data into one. That is what makes hostile task text
harmless: a prompt containing `; rm -rf /`, a newline, or a bidirectional
override is only ever bytes on a pipe.
"""

from __future__ import annotations

from .base import (
    Command,
    CommandOutcome,
    Executor,
    FakeExecutor,
    LiveExecutor,
    Plan,
    PlanExecutor,
)
from .kzc_claude import KzcClaudeAdapter as CoordinatorClaudeAdapter

__all__ = [
    "Command",
    "CommandOutcome",
    "CoordinatorClaudeAdapter",
    "Executor",
    "FakeExecutor",
    "LiveExecutor",
    "Plan",
    "PlanExecutor",
]
