from __future__ import annotations


class AiLinkError(RuntimeError):
    """Every deliberate refusal. Always fail closed, never repair silently."""

    exit_code = 65


MarshalError = AiLinkError


class UsageError(AiLinkError):
    exit_code = 64


class UnavailableError(AiLinkError):
    """A gate refused: resources, availability, or a live boundary."""

    exit_code = 69


class ControlTransportError(UnavailableError):
    """No authoritative reply arrived from the control service."""


class ConflictError(AiLinkError):
    """Another holder owns the lease, lock, branch or worktree."""

    exit_code = 75


class ForbiddenError(AiLinkError):
    """The caller's role does not permit this event.

    Distinct from every other refusal on purpose: this one says the request was
    well-formed and legal for *somebody*, and the caller is not that somebody.
    Collapsing it into a generic error would hide the boundary in the logs.
    """

    exit_code = 77


class NotEnabledError(AiLinkError):
    """A live path that this build deliberately does not contain."""

    exit_code = 70
