"""Clarifications belong to the existing task ledger, not a second queue."""
from __future__ import annotations

import json
import re
from typing import Any

from .errors import AiLinkError
from .util import check_int, check_keys, check_text

INPUT_STATES = frozenset({"prepared", "awaiting_approval", "approved", "queued", "claimed", "running"})
REQUEST_RE = re.compile(r"^(?:areq-[a-f0-9]{32}|req-[a-f0-9-]{36})$")


def task_messages(state) -> dict[str, Any]:
    """The durable coordinator record, separate from the model's own report."""
    return {"task_id": state.task_id, "messages": list(state.inputs.values()),
            "answers": [{"question_id": q.question_id, "question": q.text,
                         "answer": q.answer, "asked_at": q.asked_at,
                         "answered_at": q.answered_at,
                         "delivery": "accepted" if q.delivered_seq else "saved",
                         "delivered_seq": q.delivered_seq}
                        for q in state.questions.values() if q.answer is not None]}


def validate_input(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"request_id", "author", "attempt", "text"}, {"operation"})
    if payload.get("operation", "tell") not in {"tell", "interrupt"}:
        raise AiLinkError("unknown task input operation")
    if not isinstance(payload["request_id"], str) or not REQUEST_RE.fullmatch(payload["request_id"]):
        raise AiLinkError("clarification must carry an existing request id")
    check_text(payload["author"], "payload.author", max_bytes=256)
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=5)
    check_text(payload["text"], "payload.text", max_bytes=65536, allow_newlines=True)
    if not payload["text"].strip():
        raise AiLinkError("clarification is empty")


def input_attempt(state) -> int:
    if state.status not in INPUT_STATES:
        raise AiLinkError("this task no longer accepts clarifications; waiting questions use answer")
    # A reclaimed queue entry still belongs to its already running provider.
    if state.status in {"claimed", "running"} or state.lease_recovery:
        return state.attempt
    return state.attempt + 1


def recordable_input(state, *, request_id: str, author: str, text: str, operation: str = "tell") -> dict[str, Any]:
    if state.packet.get("target_agent") != "codex":
        raise AiLinkError("clarifications are currently supported for Codex tasks only")
    active_live = bool(state.live and state.live.get("attempt") == state.attempt and state.live.get("phase") == "running")
    if operation == "interrupt" and (state.status != "running" or not active_live):
        raise AiLinkError("interrupt requires an active live turn; queued tasks use cancel")
    if state.status in {"claimed", "running"} or state.lease_recovery:
        if not active_live:
            raise AiLinkError("this launch has no active live input channel; input was not saved")
    payload = {"request_id": request_id, "author": author,
               "attempt": input_attempt(state), "text": text}
    if operation != "tell":
        payload["operation"] = operation
    validate_input(payload)
    return payload


def validate_live(payload: dict[str, Any]) -> None:
    check_keys(payload, "payload", {"attempt", "thread_id", "turn_id", "phase", "activity", "deliveries"}, {"plan", "questions", "answer_ids"})
    check_int(payload["attempt"], "payload.attempt", minimum=1, maximum=5)
    for field in ("thread_id", "turn_id"):
        check_text(payload[field], f"payload.{field}", max_bytes=128)
    check_text(payload["activity"], "payload.activity", max_bytes=512, allow_newlines=True)
    if payload["phase"] not in {"running", "waiting", "completed", "interrupted", "failed"}:
        raise AiLinkError("unknown live phase")
    from .events import _validate_question
    questions = payload.get("questions", [])
    if not isinstance(questions, list) or len(questions) > 16:
        raise AiLinkError("live questions exceed bound")
    for question in questions:
        _validate_question(question)
        if question["asked_by"] != "codex":
            raise AiLinkError("live question must come from Codex")
    if len({q["question_id"] for q in questions}) != len(questions):
        raise AiLinkError("duplicate live questions")
    answer_ids = payload.get("answer_ids", [])
    if not isinstance(answer_ids, list) or len(answer_ids) > 16 or any(not isinstance(q, str) for q in answer_ids):
        raise AiLinkError("live answer acknowledgement exceeds bound")
    if len(set(answer_ids)) != len(answer_ids):
        raise AiLinkError("duplicate answer acknowledgement")
    if "plan" in payload:
        if not isinstance(payload["plan"], list) or len(payload["plan"]) > 16:
            raise AiLinkError("live plan preview exceeds 16 steps")
        for step in payload["plan"]:
            check_keys(step, "plan step", {"step", "status"})
            check_text(step["step"], "plan step text", max_bytes=1024, allow_newlines=True)
            if step["status"] not in {"pending", "inProgress", "completed"}:
                raise AiLinkError("unknown plan step status")
    if not isinstance(payload["deliveries"], dict) or len(payload["deliveries"]) > 64:
        raise AiLinkError("live delivery batch exceeds 64 acknowledgements")
    for identifier, status in payload["deliveries"].items():
        if not REQUEST_RE.fullmatch(identifier) or status not in {"accepted", "rejected", "unknown"}:
            raise AiLinkError("invalid live input acknowledgement")


def initial_inputs(state) -> list[dict[str, Any]]:
    cutoff = state.input_cutoffs.get(state.attempt, 0)
    return [item for item in state.inputs.values()
            if item["attempt"] == state.attempt and item["seq"] <= cutoff]


def with_initial_inputs(state, prompt: bytes) -> bytes:
    items = initial_inputs(state)
    if not items:
        return prompt  # Old acceptance/payload hashes must remain identical.
    return prompt + b"\n\nAdditional instructions from the task sender (original scope and permissions unchanged):\n" + json.dumps([
        {key: item[key] for key in ("request_id", "author", "text")}
        for item in items
    ], ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
