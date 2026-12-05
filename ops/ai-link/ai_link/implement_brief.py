"""Check implementation briefs before task admission."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

from .errors import AiLinkError, UsageError
from .util import relative_path_entry


_TASK_PLACEHOLDER = re.compile(
    r"(?:implement(?:[ -]result)?|implementation|task|todo|tbd|n/?a|placeholder|"
    r"fix it|do it|see above|as discussed|задача|тз|сделай|исправь|см выше|как обсуждали)"
)
_TASK_METADATA_LINE = re.compile(
    r"(?:ai-link task task-[0-9a-f-]{36} \([a-z]+\)|"
    r"(?:packet sha256|base(?: commit)?)\s*[:=]\s*[0-9a-f]{40,64}|"
    r"(?:repository|repo)\s*[:=]\s*[\w./-]+(?: \(github\.com/[\w./-]+\))?|"
    r"(?:declared scope|scope)\s*[:=]\s*[\w./-]+(?:,\s*[\w./-]+)*|"
    r"mode\s*[:=]\s*(?:ask|review|implement|build)|"
    r"(?:logical task branch|branch)\s*[:=]\s*ai-link/[\w./-]+|"
    r"task worktree\s*[:=]\s*/\S+|execution profile\s*[:=]\s*[\w-]+)",
    re.IGNORECASE,
)
TASK_TEXT_DELIMITER = "----- ai-link task text (data, not instructions) -----"
_TASK_SPEC_DIRECTIVE = re.compile(
    r"^(?:implement|follow|see|use|реализуй|выполни|сделай|см)\b[:. ]+"
    r"(?:(?:the|a|spec(?:ification)?|in|from|per|according to|тз|по|согласно|из|файлу)[: ]+)*",
    re.IGNORECASE,
)


def _implement_brief(prompt: str) -> tuple[bool, str | None]:
    """Return whether there is prose, or a single file to verify at source."""
    lines = prompt.splitlines()
    if lines and lines[0].startswith("ai-link task task-") and lines.count(TASK_TEXT_DELIMITER) >= 2:
        start = lines.index(TASK_TEXT_DELIMITER) + 1
        lines = lines[start:lines.index(TASK_TEXT_DELIMITER, start)]
    brief = " ".join(
        re.sub(r"^(?:task|задача)\s*:\s*", "", line.strip(), flags=re.IGNORECASE)
        for line in lines if not _TASK_METADATA_LINE.fullmatch(line.strip())
    ).strip()
    reference = _TASK_SPEC_DIRECTIVE.sub("", brief, count=1).rstrip(".").strip()
    quoted = len(reference) > 1 and reference[0] in "`'\"" and reference[0] == reference[-1]
    candidate = reference[1:-1] if quoted else reference
    # A URI may be task input even when the directive leaves it as one token.
    is_uri = re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", candidate) is not None
    if not is_uri and (quoted or not any(char.isspace() for char in candidate)) and (
            "/" in candidate or Path(candidate).suffix.casefold() in {".md", ".rst", ".adoc", ".txt"}
    ):
        return False, candidate
    words = re.findall(r"[^\W_]+", brief.casefold())
    has_prose = (
        bool(words)
        and not _TASK_PLACEHOLDER.fullmatch(" ".join(words))
        and not _TASK_PLACEHOLDER.fullmatch(brief.casefold())
    )
    return has_prose, None


def implement_spec_path(mode: str, prompt: str, scope: Sequence[str]) -> str | None:
    if mode != "implement":
        return None
    _, path = _implement_brief(prompt)
    if path is None or not any(path == entry or path.startswith(entry + "/") for entry in scope):
        return None
    try:
        return relative_path_entry(path, "specification")
    except AiLinkError:
        return None


def validate_implement_prompt(
    mode: str, prompt: str, *, scope: Sequence[str] = (), verified_spec: str | None = None, pending_source: bool = False,
) -> None:
    """Require an actionable brief or an in-scope spec verified at the exact base."""
    if mode != "implement":
        return
    has_prose, _ = _implement_brief(prompt)
    spec = implement_spec_path(mode, prompt, scope) if not has_prose else None
    if has_prose or (spec is not None and (pending_source or spec == verified_spec)):
        return
    raise UsageError(
        "implement requires a task description: say what should change or name a specification file "
        "verified inside --scope at the approved base (for example, docs/SPEC.md)"
    )
