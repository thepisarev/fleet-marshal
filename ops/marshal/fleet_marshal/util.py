"""Hashing, canonical encoding, bounded input validation and path confinement.

Every value that reaches the ledger passes through this module first. The rules
here are the reason the rest of the system can treat ledger content as data
rather than as something that might be interpreted later.
"""

from __future__ import annotations

import base64
import datetime as dt
import errno
import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any


from .node_contract import TARGET_AGENTS

SCHEMA_VERSION = 2
LEGACY_SCHEMA_VERSION = 1
# SQLite payload/projection compatibility, independent of hashed envelopes.
# 0 is the historical unversioned DB; 1 adds capacity/terminal-cleanup shapes.
# 2 adds waiting_question_expired and the Pro attempt expiry disposition (retention).
# 3 requires repo-scoped manual bindings.
# 4 adds checkpoint segments. 5 adds terminal rows and compact retained envelopes.
CONTROL_PROJECTION_VERSION = 5

MAX_PROMPT_BYTES = 512 * 1024
MAX_TEXT_BYTES = 64 * 1024
MAX_FIELD_BYTES = 4096
MAX_COMMAND_BYTES = 4096
MAX_SCOPE_ENTRIES = 64
MAX_ARGV_ITEMS = 64
MAX_LIST_ITEMS = 256

ZERO_HASH = "0" * 64


def require_storage_space(directory: Path, incoming_bytes: int) -> None:
    """Admission check, not a reservation or an artifact-size ceiling."""
    stats = os.statvfs(directory)
    available = stats.f_bavail * stats.f_frsize
    # Leave room for ledger/status writes if concurrent work consumes space.
    reserve = 64 * 1024 * 1024
    if available < incoming_bytes + reserve:
        raise OSError(errno.ENOSPC, "insufficient free space for result delivery")

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
TASK_ID_RE = re.compile(r"^task-" + UUID4_RE.pattern[1:])
EVENT_ID_RE = re.compile(r"^ev-" + UUID4_RE.pattern[1:])
QUESTION_ID_RE = re.compile(r"^q-[0-9a-f]{16}$")
CHALLENGE_ID_RE = re.compile(r"^ch-[0-9a-f]{32}$")
RESULT_ID_RE = re.compile(r"^r-[0-9a-f]{8}-[0-9a-f]{16}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SECRETISH_TITLE = re.compile(
    r"(token|password|secret|api[_-]?key|authorization)\s*[:=]",
    re.IGNORECASE,
)
_LINE_BREAKS = frozenset("\u0085\u2028\u2029")


def display_title_from_prompt(prompt: str, fallback: str) -> str:
    """Short owner-facing title. Never the full prompt and never a secret line."""
    fallback = re.sub(r"\s+", " ", (fallback or "").strip())[:80] or "задача"
    if not isinstance(prompt, str) or not prompt.strip():
        return fallback
    line = prompt.strip().splitlines()[0]
    line = re.sub(r"^#+\s*", "", line)
    line = re.sub(r"\s+", " ", line).strip()
    if not line or _SECRETISH_TITLE.search(line) or contains_secret(line):
        return fallback
    if len(line) > 80:
        return line[:79].rstrip() + "…"
    return line


def session_display_name(prompt: str, repo: str, agent: str, task_id: str) -> str:
    """Readable session metadata, never an execution or recovery identity.

    The suffix is always present. That makes independently submitted tasks with
    the same human topic distinguishable without consulting mutable global
    state, while task/session/nonce remain the only machine identity.
    """
    safe_repo = re.sub(r"[^A-Za-z0-9._-]+", "-", str(repo)).strip("-")[:32] or "project"
    try:
        check_text(prompt, "session display prompt", max_bytes=MAX_PROMPT_BYTES, allow_newlines=True)
        topic = display_title_from_prompt(prompt, "задача")
        check_text(topic, "session display topic", max_bytes=240)
        if contains_secret(topic):
            topic = "задача"
    except Exception:  # display metadata must fail safe, never leak rejected bytes
        topic = "задача"
    label = {"claude": "Claude", "codex": "Codex", "grok": "Grok"}.get(
        str(agent).lower(), "Agent"
    )
    suffix = re.sub(r"[^0-9a-f]", "", str(task_id).lower())[:6] or "task"
    fixed = f"{safe_repo} ·  · {label} · {suffix}"
    budget = max(8, 120 - len(fixed.encode("utf-8")))
    encoded = topic.encode("utf-8")
    while len(encoded) > budget:
        topic = topic[:-1]
        encoded = topic.encode("utf-8")
    topic = topic.rstrip() or "задача"
    return f"{safe_repo} · {topic} · {label} · {suffix}"

# `owner` initiates but never executes; `worker` executes but never initiates.
SOURCE_AGENTS = ("owner", "codex", "claude", "grok")
AGENTS = ("codex", "claude", "grok")
MODES = ("ask", "review", "implement", "build", "dot")
WRITE_MODES = ("implement",)
# Named separately from "not a write mode" so that a gate which relaxes a rule
# for reading has to say which modes it means, and an unknown mode falls
# outside both tuples instead of quietly inheriting the relaxation.
READ_ONLY_MODES = ("ask", "review")
# `project_readonly` is the owner's "project-native" policy: repository
# instructions plus the coordinator Claude project memory for the registered checkout,
# bound read-only. `clean` is stateless, required for independent review.
MEMORY_POLICIES = ("clean", "project_readonly")

# One shared scanner shape across the stack means an owner learns a single
# rejection message.
SECRET_RE = re.compile(
    r"BEGIN [A-Z ]*PRIVATE KEY|"
    r"Authorization:\s*(?:Bearer|Basic)\s+\S+|"
    r"(?:^|[^A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
    r"sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{20,}|"
    r"xai-[A-Za-z0-9_-]{16,}|"
    # A JWT is unmistakable and is how a service-role key usually travels; the
    # assignment rule below cannot see it, because it reads a dotted value as a
    # property access.
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|"
    r"xox[baprs]-[A-Za-z0-9-]{20,}|[0-9]{6,12}:[A-Za-z0-9_-]{30,})",
    re.IGNORECASE | re.MULTILINE,
)
URI_CREDENTIAL_RE = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]{0,31}://[^\s/:@]+:[^\s@/]+@",
    re.IGNORECASE,
)

# Keep assignment matching separate from the broad token scanner. Bound the
# key length, match at identifier boundaries, and prefilter by marker to limit
# backtracking on ordinary prose and large logs.
SECRET_ASSIGNMENT_RE = re.compile(
    # The optional closing quote matters: `"clientSecret": "..."` in JSON is a
    # leak shape, and without it the key never reached the colon.
    r"(?<![A-Za-z0-9_-])(?P<key>[A-Z0-9_-]{0,96}(?:API[-_]?KEY|ACCOUNT[-_]?KEY|"
    r"SERVICE[-_]?ROLE[-_]?KEY|TOKEN|SECRET|PASSWORD|PASSWD)[A-Z0-9_-]{0,96})"
    r"[\"']?\s*[:=]\s*(?P<value>[^\r\n]*)",
    re.IGNORECASE,
)
# A matching key marks a candidate. Check its value for credential literals
# and allow ordinary expressions such as property accesses.
# Keep characters used by credential encodings (such as `+`, `/`, `=`,
# and `~`) out of the expression character set.
_EXPRESSION_CHARACTERS = frozenset(" \t$<>{}()[]?|&!*\\")
_PLACEHOLDER_MARKERS = (
    "placeholder", "example", "dummy", "changeme", "redacted", "not-a-secret",
    "not_a_secret", "your-", "your_", "xxxx", "<", "test-only", "fixture",
    "sample",
)
_NAME_ONLY_RE = re.compile(r"[A-Za-z_][A-Za-z_]*")
# An all-letters value is ambiguous: `estimatedInputTokens` is an identifier
# and `abcdefghijklmnopqrst` is a key. What separates them is how a programmer
# joins words - a camelCase hump or an underscore - so only a value carrying
# one of those is read as a name.
_WORD_JOIN_RE = re.compile(r"[a-z][A-Z]|_")
# Only sha256 width. 32 and 40 were here too until a review pointed out that
# a Twilio auth token is 32 hex characters and a 40-hex value is an ordinary
# password shape; exempting those widths handed both a free pass.
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")


def _value_carries_a_credential(raw: str, key: str) -> bool:
    """True when the assigned value is a literal that could be a secret."""
    value = raw.strip()
    if not value:
        return False
    quoted = value[0] in "\"'"
    if quoted:
        end = value.find(value[0], 1)
        if end < 1:
            return False
        value = value[1:end]
        # A quoted value with a space in it is prose or a version range
        # ("js-tokens": "^3.0.0 || ^4.0.0") - unless the key is a password,
        # where a passphrase of several words is the ordinary shape.
        if any(character.isspace() for character in value) and (
            "PASSW" not in key.upper()
        ):
            return False
    else:
        # `Password=Str0ngPassw0rd;Server=db` is a connection string: the
        # separator ends the value, it does not make the line code.
        value = re.split(r"[;,]", value, maxsplit=1)[0].strip()
        if any(character in _EXPRESSION_CHARACTERS for character in value) or (
            "." in value
        ):
            return False
    if not value:
        return False
    if _NAME_ONLY_RE.fullmatch(value) and _WORD_JOIN_RE.search(value):
        return False
    # `"token_file": "/etc/ai-link/…"` names where a secret is kept.
    if value.startswith(("/", "./", "../", "~/")):
        return False
    # Reading JSON keys (see the optional quote in the pattern) also means
    # meeting this system's own envelope: `acceptance_token`, `payload_sha256`,
    # `session_nonce` and `mac` all carry a digest. A bare hex digest is a
    # hash, not a credential, and quarantining every result that contains one
    # would stop the provider lanes rather than protect anything.
    if _DIGEST_RE.fullmatch(value):
        return False
    if any(marker in value.lower() for marker in _PLACEHOLDER_MARKERS):
        return False
    # `password: password` is object shorthand passing a variable along, and
    # `token: token` is the same. A value repeating its own key names it.
    if value.lower() == key.lower():
        return False
    return len(value) >= (8 if "PASSW" in key.upper() else 12)
# The prefilter only decides whether the pattern is worth running; the pattern
# decides everything else. Spelling out each joined form of "key" meant that
# `x-api-key:` never reached the pattern at all, so the bare word is listed and
# the regexp is left to judge.
_SECRET_ASSIGNMENT_MARKERS = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
)

# Bidirectional overrides can make a reviewed diff or an approval prompt read
# differently from the bytes that are actually executed. Task data never needs
# them, so they are rejected rather than escaped.
_BIDI = frozenset(
    chr(code)
    for code in (
        0x061C,
        0x200E,
        0x200F,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    )
)
_ALLOWED_CONTROL = frozenset("\n\t")


def canonical_json(value: Any) -> bytes:
    """Deterministic bytes for hashing and for one-line ledger records."""
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(value: str) -> str:
    return sha256(value.encode("utf-8"))


def hash_object(value: Any) -> str:
    return sha256(canonical_json(value))


def result_link_sha256(result: dict[str, Any] | None) -> str | None:
    """Hash immutable result identity, excluding projection-local wall time."""
    if result is None:
        return None
    return hash_object(
        {key: value for key, value in result.items() if key != "completed_at"}
    )


def new_task_id() -> str:
    return f"task-{uuid.uuid4()}"


def new_event_id() -> str:
    return f"ev-{uuid.uuid4()}"


def task_uuid(task_id: str) -> str:
    if not TASK_ID_RE.fullmatch(task_id):
        raise ValueError(f"not a task id: {task_id!r}")
    return task_id[len("task-") :]


def now_iso() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def parse_iso(value: str, field: str = "timestamp") -> dt.datetime:
    from .errors import AiLinkError

    if not isinstance(value, str):
        raise AiLinkError(f"{field} must be a string")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise AiLinkError(f"{field} is not an ISO-8601 timestamp") from error
    if parsed.tzinfo is None:
        raise AiLinkError(f"{field} has no timezone")
    return parsed.astimezone(dt.timezone.utc)


#: How many provably public tokens one text may carry before the scanner
#: stops making exceptions. A file legitimately configures a handful of
#: clients; hundreds are an attempt to make this loop expensive.
MAX_PUBLIC_TOKEN_EXEMPTIONS = 64

_CLIENT_TOKEN_RE = re.compile(
    r"eyJ[A-Za-z0-9_-]{8,}\.([A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}"
)


def _public_token_body_end(fragment: str) -> int | None:
    """True for a key that is already public to every visitor by design.

    A Supabase anon key ships inside the client bundle and reaches every
    browser that loads the page; the security boundary for it is row-level
    security, not secrecy. Refusing to carry one between the owner's own
    machines blocks ordinary review of any file that configures a client.

    The token states its own role, so nothing is inferred: `service_role`, a
    user session (`authenticated`), any other issuer, and anything that does
    not decode all remain credentials.

    Returns the offset just past `header.payload.` when the token is public, so
    the caller resumes *inside* the match. The claims are unsigned and the
    signature segment is only "more base64url characters", so a real token
    appended there would otherwise ride out of the machine inside a skipped
    span, which a plain bool return could not prevent.
    """
    match = _CLIENT_TOKEN_RE.search(fragment)
    if match is None:
        return None
    payload = match.group(1)
    payload += "=" * (-len(payload) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except Exception:  # noqa: BLE001 - any failure to decode means "not proven public"
        return None
    if not (
        isinstance(claims, dict)
        and claims.get("role") == "anon"
        and claims.get("iss") == "supabase"
    ):
        return None
    return match.end(1) + 1


def find_secret(text: str) -> tuple[str, int, str | None] | None:
    """Locate the first credential-shaped fragment: (rule, line, key or None).

    The caller decides whether naming the location is safe.  It is safe when
    the text is the caller's own outbound draft, and unsafe when the text is
    transported content that might be echoed into a log.
    """
    # Only a token proven public is stepped over, and only so many of them: a
    # text stuffed with JWT-shaped strings must not turn this guard into a
    # decode loop over every one of them.
    exemptions = 0
    position = 0
    while True:
        match = SECRET_RE.search(text, position)
        if match is None:
            break
        body_end = (
            _public_token_body_end(match.group(0))
            if exemptions < MAX_PUBLIC_TOKEN_EXEMPTIONS and "eyJ" in match.group(0)
            else None
        )
        if body_end is None:
            return ("credential token", text.count("\n", 0, match.start()) + 1, None)
        exemptions += 1
        # Strictly forward, and only past the part that was proven public.
        position = max(position + 1, match.start() + body_end)
    # Do not run the relatively expensive bounded-scheme search on arbitrary
    # multi-megabyte logs unless a URI delimiter exists at all.
    if "://" in text:
        match = URI_CREDENTIAL_RE.search(text)
        if match is not None:
            return ("credentials in a URL", text.count("\n", 0, match.start()) + 1, None)
    upper = text.upper()
    if not any(marker in upper for marker in _SECRET_ASSIGNMENT_MARKERS):
        return None
    for match in SECRET_ASSIGNMENT_RE.finditer(text):
        key = match.group("key")
        if not _value_carries_a_credential(match.group("value"), key):
            continue
        return (
            "assignment to a credential name",
            text.count("\n", 0, match.start()) + 1,
            key,
        )
    return None


def describe_secret(text: str) -> str:
    """One operator-readable line naming the match, never its value.

    A guard that refuses without saying what it saw turns a typo into hours of
    bisecting the packet by hand.  The key name is the author's own word and
    the value is always withheld, so this tells the author where to look
    without moving the secret anywhere it was not already.
    """
    found = find_secret(text)
    if found is None:
        return "no credential-shaped fragment"
    rule, line, key = found
    named = f' "{key}"' if key else ""
    return f"line {line}: {rule}{named} (value withheld)"


def contains_secret(text: str) -> bool:
    return find_secret(text) is not None


def check_text(
    value: Any,
    field: str,
    *,
    max_bytes: int = MAX_FIELD_BYTES,
    allow_newlines: bool = False,
    allow_empty: bool = False,
) -> str:
    """Validate free-form text before it becomes durable state.

    Rejects non-strings, empty values, oversized values, NUL and other C0
    control characters, DEL, and bidirectional overrides. Newlines and tabs are
    allowed only where a field is documented as multi-line.
    """
    from .errors import AiLinkError

    if not isinstance(value, str):
        raise AiLinkError(f"{field} must be a string")
    if not value and not allow_empty:
        raise AiLinkError(f"{field} must not be empty")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:  # lone surrogates
        raise AiLinkError(f"{field} is not encodable UTF-8") from error
    if len(encoded) > max_bytes:
        raise AiLinkError(f"{field} exceeds {max_bytes} bytes")
    allowed = _ALLOWED_CONTROL if allow_newlines else frozenset()
    for character in value:
        if character in allowed:
            continue
        code = ord(character)
        if character in _LINE_BREAKS:
            raise AiLinkError(f"{field} contains a line-breaking character")
        if code < 0x20 or code == 0x7F:
            raise AiLinkError(f"{field} contains a control character")
        if character in _BIDI:
            raise AiLinkError(f"{field} contains a bidirectional control character")
    return value


def check_name(value: Any, field: str) -> str:
    from .errors import AiLinkError

    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise AiLinkError(f"{field} must match {NAME_RE.pattern}")
    return value


def check_sha(value: Any, field: str) -> str:
    from .errors import AiLinkError

    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        raise AiLinkError(f"{field} must be a 40 or 64 character hex SHA")
    return value.lower()


def check_hex64(value: Any, field: str) -> str:
    from .errors import AiLinkError

    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise AiLinkError(f"{field} must be a lowercase SHA-256 hex digest")
    return value


def check_bool(value: Any, field: str) -> bool:
    from .errors import AiLinkError

    if not isinstance(value, bool):
        raise AiLinkError(f"{field} must be a boolean")
    return value


def check_int(value: Any, field: str, *, minimum: int, maximum: int) -> int:
    from .errors import AiLinkError

    if not isinstance(value, int) or isinstance(value, bool):
        raise AiLinkError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise AiLinkError(f"{field} must be between {minimum} and {maximum}")
    return value


def check_choice(value: Any, field: str, choices: tuple[str, ...]) -> str:
    from .errors import AiLinkError

    if value not in choices:
        raise AiLinkError(f"{field} must be one of: {', '.join(choices)}")
    return value


def check_string_list(
    value: Any, field: str, *, max_items: int = MAX_LIST_ITEMS, max_bytes: int = MAX_FIELD_BYTES
) -> list[str]:
    from .errors import AiLinkError

    if not isinstance(value, list):
        raise AiLinkError(f"{field} must be a list")
    if len(value) > max_items:
        raise AiLinkError(f"{field} exceeds {max_items} entries")
    return [check_text(item, f"{field}[{index}]", max_bytes=max_bytes) for index, item in enumerate(value)]


def check_keys(value: Any, field: str, required: set[str], optional: set[str] = frozenset()) -> dict[str, Any]:
    from .errors import AiLinkError

    if not isinstance(value, dict):
        raise AiLinkError(f"{field} must be an object")
    keys = set(value)
    missing = required - keys
    unexpected = keys - required - set(optional)
    if missing:
        raise AiLinkError(f"{field} is missing: {', '.join(sorted(missing))}")
    if unexpected:
        raise AiLinkError(f"{field} has unexpected fields: {', '.join(sorted(unexpected))}")
    return value


def relative_path_entry(value: Any, field: str) -> str:
    """A repository-relative scope entry that cannot escape its repository."""
    from .errors import AiLinkError

    text = check_text(value, field, max_bytes=1024)
    if text.startswith("/") or text.startswith("~"):
        raise AiLinkError(f"{field} must be repository-relative")
    parts = Path(text).parts
    if not parts or any(part in ("..", "") for part in parts):
        raise AiLinkError(f"{field} must not contain '..'")
    if str(Path(text)) != text.rstrip("/") or text.endswith("/"):
        raise AiLinkError(f"{field} must be normalized without a trailing slash")
    return text


def real_path(path: Path | str) -> Path:
    """The canonical path, with every symlink resolved.

    macOS canonicalises `/var` to `/private/var` and `/tmp` to `/private/tmp`,
    so a path that was merely joined and a path that was resolved are different
    strings for the same directory. Every comparison between two paths in this
    package goes through here, so a containment check cannot pass or fail for
    the accident of which form it was handed.
    """
    return Path(os.path.realpath(os.path.expanduser(str(path))))


def has_symlink_component(root: Path, target: Path) -> bool:
    """True when any component between `root` and `target` is a symlink."""
    current = root
    try:
        relative = target.relative_to(root)
    except ValueError:
        return True
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def resolve_within(root: Path, candidate: Path, field: str = "path") -> Path:
    """Resolve `candidate` and prove it stays beneath `root`."""
    from .errors import AiLinkError

    resolved_root = Path(root).resolve()
    resolved = Path(candidate).expanduser()
    resolved = (resolved_root / resolved) if not resolved.is_absolute() else resolved
    resolved = resolved.resolve()
    try:
        resolved.relative_to(resolved_root)
    except ValueError as error:
        raise AiLinkError(f"{field} escapes {resolved_root}: {candidate}") from error
    return resolved


def secure_dir(path: Path, *, preserve_group_read: bool = False) -> Path:
    """Create (or tighten) a directory nobody else can write.

    Use `preserve_group_read` for the memory snapshot tree so an agent running
    under a separate account can read snapshots created by the runner. This
    preserves group read and traverse permissions while removing group write
    and all access for others. The default mode is `0700`.
    """
    from .errors import AiLinkError

    if path.is_symlink():
        raise AiLinkError(f"refusing symlink directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not preserve_group_read:
        os.chmod(path, 0o700)
        return path
    current = stat.S_IMODE(path.stat().st_mode)
    # Group *read and traverse* may stay; group write, and anything at all for
    # others, may not.
    # Preserve setgid so nested snapshots inherit the memory directory's group.
    tightened = current & 0o2750
    # Do not chmod an already-exact setgid directory.  On Linux an unprivileged
    # owner outside the directory's group can set its mode, but the kernel
    # clears setgid during that call, breaking snapshot group inheritance.
    if tightened != current:
        os.chmod(path, tightened)
    return path


def read_json_file(path: Path, *, max_bytes: int = MAX_PROMPT_BYTES) -> Any:
    from .errors import AiLinkError

    if path.is_symlink():
        raise AiLinkError(f"refusing symlink JSON file: {path}")
    try:
        data = path.read_bytes()
    except FileNotFoundError as error:
        raise AiLinkError(f"file not found: {path}") from error
    except OSError as error:
        raise AiLinkError(f"cannot read {path}: {error}") from error
    if len(data) > max_bytes:
        raise AiLinkError(f"{path} exceeds {max_bytes} bytes")
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AiLinkError(f"invalid JSON: {path}: {error}") from error


def new_result_id(task_id: str, attempt: int, generation: int = 1) -> str:
    """Stable per execution attempt and result generation; carries no clock."""
    digest = sha256(f"{task_id}:{attempt}:{generation}".encode("utf-8"))
    return f"r-{digest[:8]}-{digest[8:24]}"


def new_challenge_id() -> str:
    import secrets

    return f"ch-{secrets.token_hex(16)}"


def question_id(text: str, salt: str) -> str:
    return "q-" + sha256(f"{salt}\x00{text}".encode("utf-8"))[:16]
