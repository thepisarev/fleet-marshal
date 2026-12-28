"""Provider capability negotiation, health classification and cooldown.

A provider CLI is not a constant. Different machines may run different
versions, and a provider can be unavailable for reasons that have nothing to do
with the task: quota, rate limiting, an expired login, a dead network. Treating those as task failures would burn the attempt
budget and eventually discard perfectly good work.

So the rules here are:

* **negotiate on the real version.** `command -v` proves nothing. The adapter
  asks the installed CLI for its version, matches it against a capability
  profile, and refuses to run a version it has no profile for rather than
  guessing at flags;
* **classify the failure.** Quota, rate limit, auth and network are provider
  conditions. They put the *provider host* into a bounded exponential cooldown
  and return the task to its queue without consuming an attempt;
* **never lose the task.** A cooldown is a delay, not a verdict.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from typing import Any, Sequence

from .core_profile import COORDINATOR_LABEL
from .errors import AiLinkError
from .util import check_choice, check_int, check_name, check_text, parse_iso


PROVIDERS = ("claude", "codex", "grok", "worker")
CODEX_CYBER_POLICY_REASON = (
    "Codex provider refused the request under its cybersecurity policy. "
    "Do not resubmit or rephrase the same request; it needs provider access approval."
)

#: How a provider-side refusal is classified. Only `task` counts against the
#: task; everything else is the provider's condition, not the work's.
#:
#: `provider_failure` is the deliberate catch-all. There is no documented,
#: stable CLI exit-code taxonomy for Grok, so an unrecognised non-zero exit is
#: *not* guessed at: it is an unknown provider condition, it gets a short
#: cooldown, and it never triggers an automatic fallback.
FAILURE_CLASSES = (
    "ok",
    "quota",
    "rate_limit",
    "auth",
    "network",
    "missing",
    "incompatible",
    "provider_failure",
    "task",
)
PROVIDER_CLASSES = (
    "quota",
    "rate_limit",
    "auth",
    "network",
    "missing",
    "incompatible",
    "provider_failure",
)

#: Classes confident enough to allow an automatic, pre-approved fallback.
#: An unknown failure is not one of them: substituting a provider on a guess is
#: exactly how a "temporary hiccup" turns into work running somewhere the owner
#: did not intend.
AUTO_FALLBACK_CLASSES = ("quota", "rate_limit", "missing", "incompatible")

#: Bounded exponential backoff per (provider, host), in seconds.
COOLDOWN_SECONDS = {
    "quota": (900, 1800, 3600, 7200),
    "rate_limit": (60, 300, 900, 1800),
    "auth": (1800, 3600, 7200, 7200),
    "network": (60, 180, 600, 1800),
    "missing": (3600, 7200, 7200, 7200),
    "incompatible": (7200, 7200, 7200, 7200),
    "provider_failure": (120, 600, 1800, 3600),
}
MAX_COOLDOWN_SECONDS = 7200

PROVIDER_POLICIES = ("wait", "fallback", "ask")

#: Modes that write, or that hand authorship to someone. Silently changing which
#: provider authored a commit is not a scheduling detail — it changes who wrote
#: the code the owner is about to merge — so these default to asking.
AUTHORING_MODES = ("implement", "pair", "steward")


def default_provider_policy(mode: str) -> str:
    """`ask` for anything that writes or takes authorship, `fallback` for reads.

    An explicit owner choice always wins; this is only the default when the task
    does not state one.
    """
    return "ask" if mode in AUTHORING_MODES else "fallback"


def may_auto_fallback(mode: str, policy: str, classification: str) -> tuple[bool, str]:
    """Whether an unavailable provider may be substituted without asking."""
    if policy == "wait":
        return False, "policy is wait: the task keeps its provider and waits"
    if mode in AUTHORING_MODES:
        return False, (
            f"{mode} writes or takes authorship, so the provider is never changed "
            "without an explicit owner answer"
        )
    if policy == "ask":
        return False, "policy is ask: the owner decides which provider runs this"
    if classification not in AUTO_FALLBACK_CLASSES:
        return False, (
            f"{classification} is not a confidently understood provider condition; "
            "falling back on a guess is not allowed"
        )
    return True, f"read-only {mode} may fall back while the provider is {classification}"


# ---------------------------------------------------------------------------
# versions and capabilities
# ---------------------------------------------------------------------------

VERSION_RE = re.compile(r"(?<![0-9.])(\d+)\.(\d+)\.(\d+)(?![0-9])")


def parse_version(text: str) -> tuple[int, int, int]:
    """Pull a semantic version out of whatever the CLI prints."""
    match = VERSION_RE.search(text or "")
    if not match:
        raise AiLinkError(f"could not read a version from provider output: {text.strip()[:120]!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


@dataclass(frozen=True)
class Capabilities:
    """What a specific installed version of a provider CLI can actually do."""

    profile: str
    minimum: tuple[int, int, int]
    headless_argv: tuple[str, ...]
    structured_output: bool
    reports_session_id: bool
    accepts_model_flag: bool
    accepts_workdir_flag: bool
    #: Output formats this version actually advertises.
    output_formats: tuple[str, ...] = ("plain", "json")
    #: How a persisted headless session can be resumed on this version.
    resume_by: tuple[str, ...] = ("id",)
    #: Confirmed by running it, not by reading `--help`: the flag exists but
    #: is hidden from help output.
    supports_no_auto_update: bool = True
    notes: str = ""

    def describe(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "minimum": ".".join(str(part) for part in self.minimum),
            "headless_argv": list(self.headless_argv),
            "structured_output": self.structured_output,
            "reports_session_id": self.reports_session_id,
            "accepts_model_flag": self.accepts_model_flag,
            "accepts_workdir_flag": self.accepts_workdir_flag,
            "output_formats": list(self.output_formats),
            "resume_by": list(self.resume_by),
            "supports_no_auto_update": self.supports_no_auto_update,
            "notes": self.notes,
        }


def select_profile(
    version: tuple[int, int, int], profiles: Sequence[Capabilities]
) -> Capabilities:
    """The highest profile whose minimum this version satisfies.

    A version below every known profile is `incompatible` — the adapter refuses
    rather than sending flags an older CLI would misread.
    """
    eligible = [profile for profile in profiles if version >= profile.minimum]
    if not eligible:
        raise AiLinkError(
            "installed provider version "
            + ".".join(str(part) for part in version)
            + " is below every known capability profile; refusing to guess its flags"
        )
    return max(eligible, key=lambda profile: profile.minimum)


# ---------------------------------------------------------------------------
# health
# ---------------------------------------------------------------------------

#: A deliberately small allowlist. Each pattern is narrow enough that a match is
#: evidence, not a guess, and anything unmatched stays `provider_failure`.
#: xAI documents HTTP 429 for rate and credit limits and recommends exponential
#: backoff; the CLI has no documented exit-code taxonomy, so text is the only
#: signal available and it is treated with suspicion.
CLASSIFIERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "quota",
        re.compile(
            r"credit limit|out of credits|insufficient credits|"
            r"free[- ]usage limit|monthly (?:usage )?limit reached|"
            r"team (?:usage )?limit|billing",
            re.IGNORECASE,
        ),
    ),
    (
        "rate_limit",
        re.compile(
            r"\b429\b|too many requests|rate[ _-]?limit(?:ed|s)?\b|"
            r"capacity constraints?|please (?:retry|try again) (?:later|in)",
            re.IGNORECASE,
        ),
    ),
    (
        "auth",
        re.compile(
            r"\b401\b|\b403\b|unauthorized|not (?:logged in|authenticated)|"
            r"invalid api key|(?:auth|session|token) (?:has )?expired|please log ?in|"
            r"run `?grok auth",
            re.IGNORECASE,
        ),
    ),
    (
        "network",
        re.compile(
            r"network is unreachable|connection (?:refused|reset|timed out)|"
            r"temporary failure in name resolution|could not resolve host|"
            r"\b50[234]\b|bad gateway|service unavailable",
            re.IGNORECASE,
        ),
    ),
    ("missing", re.compile(r"command not found|no such file or directory", re.IGNORECASE)),
)

RETRY_AFTER_RE = re.compile(
    r"retry[- ]after[\"\':= ]+(\d{1,6})|reset(?:s)? in (\d{1,6}) ?s", re.IGNORECASE
)


@dataclass
class Classification:
    """A classification plus the evidence it was made from.

    The raw text is not stored — it can contain the task's own content — but its
    hash is, so a decision can be re-examined against the persisted result blobs
    without trusting a summary of them.
    """

    classification: str
    matched: str | None
    evidence_sha256: str
    retry_after_seconds: int | None = None

    def describe(self) -> dict[str, Any]:
        return {
            "classification": self.classification,
            "matched": self.matched,
            "evidence_sha256": self.evidence_sha256,
            "retry_after_seconds": self.retry_after_seconds,
        }


def parse_structured_output(stdout: str) -> dict[str, Any] | None:
    """Read `--output-format json`: text, stopReason, sessionId, requestId.

    Structured output is the preferred signal; text matching is the fallback for
    versions or failure paths that produce none.
    """
    import json

    candidate = (stdout or "").strip()
    if candidate.startswith("{"):
        try:
            value = json.loads(candidate)
        except ValueError:
            value = None
        if isinstance(value, dict):
            return value
    # Streaming JSON emits one object per line; the last complete one wins.
    for line in reversed((stdout or "").splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            value = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    return None


def retry_after_from(text: str) -> int | None:
    match = RETRY_AFTER_RE.search(text or "")
    if not match:
        return None
    for group in match.groups():
        if group:
            seconds = int(group)
            return min(seconds, MAX_COOLDOWN_SECONDS)
    return None  # pragma: no cover - a match always has one group


def classify_health(exit_code: int, text: str) -> Classification:
    """Health is decided by what the CLI *says*, not by its exit status.

    `grok models` exits 0 while printing "You are not authenticated", so trusting
    the return code would report a healthy provider that cannot run a single
    task. Auth patterns are therefore checked even on a clean exit.
    """
    from .util import sha256_text

    for name, pattern in CLASSIFIERS:
        match = pattern.search(text or "")
        if match:
            return Classification(name, match.group(0)[:64], sha256_text(text or ""), retry_after_from(text))
    if exit_code != 0:
        return Classification("provider_failure", None, sha256_text(text or ""))
    return Classification("ok", None, sha256_text(text or ""))


def classify_output(exit_code: int, text: str, structured: dict[str, Any] | None = None) -> Classification:
    """Decide whether a failure belongs to the provider or to the task.

    Order of trust: structured output first, then a narrow text allowlist, then
    `provider_failure` — never an optimistic guess that a nonzero exit means
    "quota" and can therefore be silently retried elsewhere.
    """
    from .util import sha256_text

    evidence = sha256_text(text or "")
    if exit_code == 0:
        stop_reason = (structured or {}).get("stopReason")
        if stop_reason in (None, "stop", "end_turn", "completed", "done"):
            return Classification("ok", None, evidence)
        # A clean exit with a stop reason we do not recognise is the task's
        # outcome to interpret, not a provider condition.
        return Classification("task", str(stop_reason)[:64], evidence)
    for name, pattern in CLASSIFIERS:
        match = pattern.search(text or "")
        if match:
            return Classification(
                name, match.group(0)[:64], evidence, retry_after_from(text)
            )
    return Classification("provider_failure", None, evidence, retry_after_from(text))


@dataclass
class HealthReport:
    provider: str
    host: str
    classification: str
    detail: str
    version: str | None = None
    capabilities: Capabilities | None = None

    @property
    def ok(self) -> bool:
        return self.classification == "ok"

    def describe(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "host": self.host,
            "classification": self.classification,
            "detail": self.detail[:1024],
            "version": self.version,
            "capabilities": self.capabilities.describe() if self.capabilities else None,
        }


def cooldown_for(classification: str, consecutive: int) -> int:
    """Bounded exponential backoff. `consecutive` is 1 for the first failure."""
    if classification not in COOLDOWN_SECONDS:
        return 0
    ladder = COOLDOWN_SECONDS[classification]
    index = min(max(consecutive, 1) - 1, len(ladder) - 1)
    return min(ladder[index], MAX_COOLDOWN_SECONDS)


def cooldown_until(
    now: dt.datetime, classification: str, consecutive: int
) -> dt.datetime:
    return now + dt.timedelta(seconds=cooldown_for(classification, consecutive))


@dataclass
class ProviderCooldown:
    provider: str
    host: str
    classification: str
    until: str
    consecutive: int
    detail: str = ""

    def active(self, now: dt.datetime) -> bool:
        return parse_iso(self.until, "cooldown.until") > now

    def describe(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "host": self.host,
            "classification": self.classification,
            "until": self.until,
            "consecutive": self.consecutive,
            "detail": self.detail[:512],
        }


def validate_cooldown_payload(payload: dict[str, Any], field_name: str = "payload") -> None:
    check_choice(payload["provider"], f"{field_name}.provider", PROVIDERS)
    check_name(payload["host"], f"{field_name}.host")
    check_choice(payload["classification"], f"{field_name}.classification", PROVIDER_CLASSES)
    parse_iso(payload["cooldown_until"], f"{field_name}.cooldown_until")
    check_int(payload["consecutive"], f"{field_name}.consecutive", minimum=1, maximum=64)
    check_text(payload["detail"], f"{field_name}.detail", max_bytes=4096, allow_empty=True, allow_newlines=True)


# ---------------------------------------------------------------------------
# fallback compatibility
# ---------------------------------------------------------------------------


@dataclass
class FallbackDecision:
    allowed: bool
    reason: str
    lane: str | None = None
    checks: list[str] = field(default_factory=list)


def fallback_compatible(
    *,
    mode: str,
    memory_policy: str,
    from_lane: str,
    to_lane: str,
    lanes: dict[str, Any],
    target_kind=None,
) -> FallbackDecision:
    """Whether work approved for one lane may run in another.

    A fallback is only ever allowed between lanes the owner already approved, and
    only when the substitution changes nothing the owner reasoned about:

    * the mode is unchanged, and a writing mode needs a lane that can write in an
      isolated worktree;
    * the memory policy is still satisfiable — only a Claude lane can bind the coordinator
      project memory, so a `project_readonly` task cannot fall back elsewhere;
    * a `review` keeps its independence: falling back onto the same provider that
      produced the work under review would defeat the point.
    """
    checks: list[str] = []
    source = lanes.get(from_lane)
    target = lanes.get(to_lane)
    if target is None or source is None:
        return FallbackDecision(False, f"unknown lane in fallback pair {from_lane} -> {to_lane}")
    if target.target_agent == "worker":
        return FallbackDecision(False, "a worker lane cannot stand in for an agent lane")
    checks.append("lane_known")

    from .topology import recorded_kind
    kind = target_kind or recorded_kind(to_lane)
    if not kind.admits_node_mode(mode):
        return FallbackDecision(False, f"{to_lane} has no installed driver for {mode}", checks=checks)
    local_checkout = kind.coordinator_checkout()
    if mode == "implement" and not local_checkout:
        return FallbackDecision(
            False,
            f"{to_lane} cannot implement in an isolated worktree; only a Claude lane can",
            checks=checks,
        )
    checks.append("write_scope")

    if memory_policy == "project_readonly" and not local_checkout:
        return FallbackDecision(
            False,
            f"{to_lane} cannot bind the {COORDINATOR_LABEL} project memory this task was approved with",
            checks=checks,
        )
    checks.append("memory_policy")

    if mode == "review" and target.target_agent == source.target_agent:
        return FallbackDecision(
            False,
            "an independent review may not fall back onto the same provider",
            checks=checks,
        )
    checks.append("independence")

    return FallbackDecision(True, f"{to_lane} satisfies mode, memory policy and write scope", to_lane, checks)
