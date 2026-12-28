"""Local question reminders for a bound kzc transcript."""

from __future__ import annotations

import fcntl
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from .agent_client import SESSION_ID_ENV, remote_client_session
from .config import load_config
from .errors import AiLinkError
from .question_notice import open_questions, question_notice
from .util import HEX64_RE, TASK_ID_RE


def record_question_marks(tasks, *, all_mine: bool = False) -> None:
    session = os.environ.get(SESSION_ID_ENV, "")
    if not re.fullmatch(r"s-[A-Za-z0-9._-]+", session):
        return
    state = Path.home() / ".local/state/ai-link"
    gate = state / "wait-on"
    if not any((gate / name).is_file() for name in (session, "all")):
        return
    try:
        config = load_config()
        agent = config.agent or {}
        command = agent.get("command") or []
        if (config.owner is not None or agent.get("transport") != "command"
                or agent.get("server_bound") is not True or not command
                or Path(command[0]).name != "ssh"):
            return
        nonce = remote_client_session()
        if not HEX64_RE.fullmatch(nonce):
            raise ValueError("invalid client session")
        _record(state / "open", nonce, tasks, all_mine=all_mine)
    except (AiLinkError, OSError, ValueError) as error:
        # The broker reply remains useful if the local reminder is unavailable.
        print(f"Fleet Marshal: cannot update the question marker: {error}", file=sys.stderr)


def _record(root: Path, nonce: str, tasks, *, all_mine: bool) -> None:
    entries = {}
    had_questions = set()
    for task in tasks:
        task_id, seq = task.get("task_id"), task.get("last_seq")
        if not TASK_ID_RE.fullmatch(str(task_id)) or type(seq) is not int:
            continue
        if task.get("summary_truncated") and task.get("status") == "waiting" and "questions" not in task:
            continue
        if task.get("questions"):
            had_questions.add(task_id)
        entries[task_id] = {
            "last_seq": seq,
            "questions": [
                {
                    "question_id": question["question_id"],
                    "kind": question["kind"],
                    "notice": question_notice(task, question, all_mine=all_mine),
                    "text": " ".join(question["text"].split())[:2000],
                }
                for question in open_questions(task)
            ],
        }
    if not entries:
        return
    path = root / f".questions-{nonce}.json"
    if not had_questions and not path.is_file():
        return
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    with (root / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        record = {"schema_version": 1, "client_session": nonce, "tasks": {}}
        if path.exists():
            value = json.loads(path.read_text(encoding="utf-8"))
            if (not isinstance(value, dict) or value.get("schema_version") != 1
                    or value.get("client_session") != nonce or not isinstance(value.get("tasks"), dict)):
                raise ValueError("invalid question marker")
            record = value
        saved = record["tasks"]
        changed = False
        for task_id, entry in entries.items():
            previous = saved.get(task_id)
            if previous is not None:
                if not isinstance(previous, dict) or type(previous.get("last_seq")) is not int:
                    raise ValueError("invalid question marker entry")
                if entry["last_seq"] < previous["last_seq"] or entry == previous:
                    continue
            elif task_id not in had_questions:
                continue
            saved[task_id] = entry
            changed = True
        if changed:
            _replace(path, record)


def _replace(path: Path, value: dict) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     prefix=".mark-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream, ensure_ascii=False)
            stream.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
