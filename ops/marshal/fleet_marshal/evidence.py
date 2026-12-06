"""Root-owned, bounded read-only evidence for the investigator profile.

The caller supplies only a policy operation, never a path, argv, URL or
credential.  Adding evidence for another system therefore requires an explicit
repository policy record rather than opening a generic command surface.
"""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .core_profile import PROFILE
from .errors import ForbiddenError
from .util import canonical_json, now_iso, sha256


MAX_BYTES = 64 * 1024
MAX_ROWS = 100
MAX_SECONDS = 5
_SECRET = re.compile(r"(?i)(password|secret|token|api[_-]?key|authorization)\s*[:=]\s*[^\s,]+")
_WRITE_SQL = re.compile(r"(?i)\b(insert|update|delete|replace|create|alter|drop|attach|detach|copy|pragma|vacuum|load_extension)\b")

# Only the installed profile can grant these repository-specific reads.
POLICIES = PROFILE.evidence_policies


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _bounded_utf8(data: bytes, maximum: int = MAX_BYTES) -> str:
    if len(data) > maximum:
        data = data[:maximum]
    return data.decode("utf-8", "strict")


def _clean(value: bytes | str) -> str:
    data = value.encode() if isinstance(value, str) else value
    if b"\0" in data or any(byte < 9 or 13 < byte < 32 for byte in data):
        raise ForbiddenError("evidence returned binary/control bytes")
    text = _bounded_utf8(data)
    text = _SECRET.sub(lambda match: match.group(1) + "=<redacted>", text)
    return _bounded_utf8(text.encode("utf-8"))


def _query(database: str, sql: str) -> list[list[Any]]:
    if not isinstance(sql, str) or len(sql.encode()) > 16 * 1024:
        raise ForbiddenError("database query is empty or oversized")
    folded = sql.strip()
    if not folded or not re.match(r"(?is)^(select|explain\s+query\s+plan)\b", folded):
        raise ForbiddenError("database evidence accepts SELECT only")
    if ";" in folded.rstrip(";") or "--" in folded or "/*" in folded or "*/" in folded:
        raise ForbiddenError("database evidence rejects comments and multiple statements")
    if _WRITE_SQL.search(folded):
        raise ForbiddenError("database evidence rejects write/DDL SQL")
    path = Path(database)
    if path.is_symlink() or not path.is_file():
        raise ForbiddenError("allowlisted evidence database is unavailable")
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        connection.execute("PRAGMA query_only=ON")
        started = time.monotonic()
        connection.set_progress_handler(lambda: 1 if time.monotonic() - started > MAX_SECONDS else 0, 1000)
        rows = connection.execute(folded.rstrip(";")).fetchmany(MAX_ROWS + 1)
        if len(rows) > MAX_ROWS:
            raise ForbiddenError("database evidence exceeded row limit")
        return [list(row) for row in rows]
    except sqlite3.DatabaseError as error:
        raise ForbiddenError("database evidence query was refused") from error
    finally:
        connection.close()


def run(*, repo: str, root_task_id: str, task_id: str, attempt: int, profile: str,
        operation: str, target: str, query: str | None = None) -> dict[str, Any]:
    """Run one allowlisted read and return its canonical, redacted receipt."""
    if profile != "investigate-readonly":
        raise ForbiddenError(f"{profile} has no investigator evidence capability")
    policy = POLICIES.get(repo)
    if policy is None:
        raise ForbiddenError("repository has no installed investigator evidence policy")
    request = {"operation": operation, "target": target, "query": query}
    if operation == "health":
        url = policy["http"].get(target)
        if url is None or query is not None:
            raise ForbiddenError("health target is not allowlisted")
        opener = urllib.request.build_opener(_NoRedirect())
        started_at = time.monotonic()
        try:
            with opener.open(url, timeout=MAX_SECONDS) as response:  # noqa: S310 - fixed policy URL
                result: Any = _clean(response.read(MAX_BYTES + 1))
        except (urllib.error.URLError, urllib.error.HTTPError) as error:
            raise ForbiddenError("health evidence request was refused") from error
        if time.monotonic() - started_at > MAX_SECONDS:
            raise ForbiddenError("health evidence exceeded its total time bound")
    elif operation in {"service", "network"}:
        argv = policy[operation].get(target)
        if argv is None or query is not None:
            raise ForbiddenError("live evidence target is not allowlisted")
        completed = subprocess.run(argv, capture_output=True, timeout=MAX_SECONDS, check=False, shell=False)
        result = _clean((completed.stdout + completed.stderr)[:MAX_BYTES + 1])
    elif operation == "database":
        database = policy["database"].get(target)
        if database is None or query is None:
            raise ForbiddenError("database target is not allowlisted")
        result = _clean(json.dumps(_query(database, query), ensure_ascii=False))
    else:
        raise ForbiddenError("evidence operation is not allowlisted")
    bounded = _bounded_utf8(result.encode("utf-8"))
    return {
        "schema_version": 1,
        "receipt_id": "ev-" + sha256(canonical_json({"root": root_task_id, "task": task_id, "attempt": attempt, "request": request, "result": bounded}))[:32],
        "root_task_id": root_task_id, "task_id": task_id, "attempt": attempt,
        "profile": profile, "policy_id": policy["id"], "operation": operation,
        "target": target, "request_sha256": sha256(canonical_json(request)),
        "result_sha256": sha256(bounded.encode()), "recorded_at": now_iso(),
        "result": bounded,
    }
