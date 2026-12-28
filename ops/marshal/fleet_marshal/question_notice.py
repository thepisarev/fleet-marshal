"""Presentation of open questions from an authorized task summary."""

from __future__ import annotations

import re
import shlex


# The result-file example uses "clarification". Older questions can therefore
# describe an expansion in plain text even though the kind has its own value.
# Match language about changing the scope or performing work outside it.
_SCOPE_CHANGE = re.compile(
    r"\b(?:expand|extend|widen|broaden|расшир\w*)\b[^.?!]{0,80}\bscope\b"
    r"|\bscope (?:expansion|extension)\b"
    r"|\b(?:add|include|добав\w*|включ\w*)\b[^.?!]{0,100}\b(?:to (?:the )?|в )scope\b"
    r"|\b(?:edit|modify|write|create|add|change|touch|редактир\w*|править|"
    r"измен\w*|созда\w*|добав\w*|трон\w*)\b[^?!]{0,140}"
    r"\b(?:outside (?:of )?|out of |вне |за пределами )"
    r"(?:(?:the|current|approved|declared|existing|текущ\w*|согласованн\w*|"
    r"утвержд[её]нн\w*|заданн\w*)\s+){0,3}scope\b",
    re.IGNORECASE,
)


def open_questions(task: dict) -> list[dict]:
    if task.get("status") != "waiting":
        return []
    return [question for question in task.get("questions", []) if question.get("answer") is None]


def scope_expansion(question: dict) -> bool:
    kind = question.get("kind")
    if kind != "clarification":
        return kind == "expansion_request"
    text = question.get("text", "").replace("`", "").replace("--scope", "scope")
    return bool(_SCOPE_CHANGE.search(text))


def scope_expansion_command() -> str:
    # The executor's question text never becomes an argument in this example.
    return "alink delegate codex 'ОПИСАНИЕ ЗАДАЧИ' --scope path/to/needed-directory"


def question_notice(task: dict, question: dict, *, all_mine: bool = False) -> str:
    question_id = question["question_id"]
    if scope_expansion(question):
        action = (
            "расширение scope возможно только новой задачей с нужным --scope. "
            "Если нужный путь за пределами родительского scope, новую задачу ставит владелец. "
            f"Пример команды в репозитории задачи — {scope_expansion_command()}"
        )
    else:
        flags = ["--all-mine"] if all_mine and question.get("kind") == "clarification" else []
        action = shlex.join(["alink", "answer", task["task_id"], question_id, *flags]) + " 'ANSWER'"
        if question.get("kind") == "destructive_request":
            action += " (ответ владельца)"
    return f"ждёт ответа: {question_id} — {action}"


def agent_question_lines(task: dict, *, all_mine: bool = False) -> list[str]:
    lines = []
    for question in open_questions(task):
        lines.append(question_notice(task, question, all_mine=all_mine))
        lines.append(" ".join(question["text"].split()))
    return lines
