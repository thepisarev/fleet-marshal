"""The structured result contract a task writes back.

Result discovery never scrapes terminal output. The task writes one JSON file at
`<worktree>/.ai-link/result.json`; this module parses it with the same strictness
as any other durable input, and binds it to the task with the immutable packet
hash so a file left behind by a different task can never be adopted.
"""

from __future__ import annotations

import json
from typing import Any

from .core_profile import COORDINATOR
from .errors import AiLinkError
from .events import RESULT_PATH
from .lanes import lane_target
from .util import (
    CHALLENGE_ID_RE,
    MAX_PROMPT_BYTES,
    SCHEMA_VERSION,
    check_choice,
    check_hex64,
    check_keys,
    check_sha,
    check_text,
)


RESULT_FILE_FIELDS = {
    "schema_version",
    "task_id",
    "packet_sha256",
    "generation",
    "status",
    "commit",
    "branch",
    "diff_sha256",
    "report",
    "questions",
    "worker_receipts",
    "exit_code",
    "changed_paths",
    "tests",
}
RESULT_FILE_OPTIONAL_FIELDS = {"changed_paths", "tests"}
RESULT_STATUSES = ("completed", "failed", "question")
QUESTION_KINDS = ("clarification", "destructive_request", "expansion_request")
# Imported by the event decoder and engine under their historical Python names.
KZ_RESULT_CHANNELS = ("provider-file", "broker-submit")
MAX_CHANGED_PATHS = 4096


def kz_result_channel(
    *,
    mode: str,
    target_agent: str,
    target_host: str,
    delegation_authority: object,
) -> str | None:
    """Derive the immutable coordinator read-result boundary for a new task.

    Every read-only provider on the coordinator publishes through the purpose-limited broker
    boundary. Ordinary owner-launched Claude is process-bound to one exact
    task/result generation and therefore needs neither a generic Write tool nor
    traversal rights into the control-owned result backing. Other lanes already
    have their own endpoint/result contracts.
    """
    if mode not in {"ask", "review"} or target_host != COORDINATOR:
        return None
    if target_agent in {"claude", "grok"}:
        return "broker-submit"
    return None


def execution_result_channel(
    *,
    packet_channel: object,
    mode: str,
    target_agent: str,
    target_host: str,
    delegation_authority: object,
    lane: str,
) -> str | None:
    """Derive the result boundary for the durable current execution lane.

    A packet records its initially selected provider. A pre-approved fallback
    changes only the append-only lane state, never those immutable packet
    bytes. When that fallback is a coordinator peer, its technical result boundary is
    therefore derived from the durable lane rather than the original target.
    """
    if packet_channel is not None:
        return str(packet_channel)
    record = lane_target(lane)
    if record is not None:
        target_agent, target_host = record
    return kz_result_channel(
        mode=mode,
        target_agent=target_agent,
        target_host=target_host,
        delegation_authority=delegation_authority,
    )

TEMPLATE = {
    "schema_version": SCHEMA_VERSION,
    "task_id": "task-<uuid>",
    "packet_sha256": "<the packet sha ai-link showed you>",
    "generation": 1,
    "status": "completed | failed | question",
    "commit": "<40-hex commit on the task branch, or null>",
    "branch": "<task branch, or null>",
    "diff_sha256": "<sha256 of `git diff <base>..<commit>`, or null>",
    "report": "<markdown: what changed, what was verified, what was not>",
    "questions": [{"kind": "clarification", "text": "<blocking question for the owner>"}],
    "worker_receipts": ["ch-<challenge id of every worker run you relied on>"],
    "exit_code": 0,
}


def parse_result_file(
    data: bytes, *, task_id: str, packet_sha256: str, mode: str, generation: int
) -> dict[str, Any]:
    if len(data) > MAX_PROMPT_BYTES:
        raise AiLinkError(f"{RESULT_PATH} exceeds {MAX_PROMPT_BYTES} bytes")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AiLinkError(f"{RESULT_PATH} is not valid UTF-8 JSON: {error}") from error
    check_keys(
        value,
        RESULT_PATH,
        RESULT_FILE_FIELDS - RESULT_FILE_OPTIONAL_FIELDS,
        optional=RESULT_FILE_OPTIONAL_FIELDS,
    )
    if value["schema_version"] != SCHEMA_VERSION:
        raise AiLinkError(f"{RESULT_PATH}.schema_version must be {SCHEMA_VERSION}")
    if value["task_id"] != task_id:
        raise AiLinkError(f"{RESULT_PATH} belongs to a different task")
    if value["packet_sha256"] != packet_sha256:
        raise AiLinkError(
            f"{RESULT_PATH} is bound to a different packet hash; refusing to adopt it"
        )
    if value["generation"] != generation:
        raise AiLinkError(
            f"{RESULT_PATH}.generation is {value['generation']!r}, expected {generation}; "
            "refusing a stale result from an earlier question round"
        )
    status = check_choice(value["status"], f"{RESULT_PATH}.status", RESULT_STATUSES)
    report = check_text(
        value["report"],
        f"{RESULT_PATH}.report",
        max_bytes=MAX_PROMPT_BYTES,
        allow_newlines=True,
    )
    if value["commit"] is not None:
        check_sha(value["commit"], f"{RESULT_PATH}.commit")
    if value["branch"] is not None:
        check_text(value["branch"], f"{RESULT_PATH}.branch")
    if value["diff_sha256"] is not None:
        check_hex64(value["diff_sha256"], f"{RESULT_PATH}.diff_sha256")
    if not isinstance(value["exit_code"], int) or isinstance(value["exit_code"], bool):
        raise AiLinkError(f"{RESULT_PATH}.exit_code must be an integer")

    questions = value["questions"]
    if not isinstance(questions, list) or len(questions) > 16:
        raise AiLinkError(f"{RESULT_PATH}.questions must be a bounded list")
    parsed_questions = []
    for index, question in enumerate(questions):
        field = f"{RESULT_PATH}.questions[{index}]"
        check_keys(question, field, {"kind", "text"})
        parsed_questions.append(
            {
                "kind": check_choice(question["kind"], f"{field}.kind", QUESTION_KINDS),
                "text": check_text(
                    question["text"], f"{field}.text", max_bytes=64 * 1024, allow_newlines=True
                ),
            }
        )

    receipts = value["worker_receipts"]
    if not isinstance(receipts, list) or len(receipts) > 64:
        raise AiLinkError(f"{RESULT_PATH}.worker_receipts must be a bounded list")
    for index, challenge in enumerate(receipts):
        if not CHALLENGE_ID_RE.fullmatch(str(challenge)):
            raise AiLinkError(f"{RESULT_PATH}.worker_receipts[{index}] is malformed")

    changed_paths = value.get("changed_paths", [])
    if not isinstance(changed_paths, list) or len(changed_paths) > MAX_CHANGED_PATHS:
        raise AiLinkError(f"{RESULT_PATH}.changed_paths must be a bounded list")
    normalized_paths = []
    from .util import relative_path_entry

    for index, path in enumerate(changed_paths):
        normalized_paths.append(
            relative_path_entry(path, f"{RESULT_PATH}.changed_paths[{index}]")
        )
    if normalized_paths != sorted(set(normalized_paths)):
        raise AiLinkError(f"{RESULT_PATH}.changed_paths must be sorted and unique")
    tests = value.get("tests", [])
    if not isinstance(tests, list) or len(tests) > 128:
        raise AiLinkError(f"{RESULT_PATH}.tests must be a bounded list")
    parsed_tests = []
    for index, test in enumerate(tests):
        field = f"{RESULT_PATH}.tests[{index}]"
        check_keys(test, field, {"command", "status", "detail"})
        parsed_tests.append(
            {
                "command": check_text(test["command"], f"{field}.command", max_bytes=4096),
                "status": check_choice(
                    test["status"], f"{field}.status", ("passed", "failed", "skipped")
                ),
                "detail": check_text(
                    test["detail"], f"{field}.detail", max_bytes=16384,
                    allow_empty=True, allow_newlines=True,
                ),
            }
        )

    if status == "question" and not parsed_questions:
        raise AiLinkError(f"{RESULT_PATH}: status 'question' needs at least one question")
    if status == "completed" and parsed_questions:
        raise AiLinkError(f"{RESULT_PATH}: a completed result must not leave questions open")
    if status == "completed" and mode == "implement" and value["commit"] is None:
        raise AiLinkError(
            f"{RESULT_PATH}: an implement task must return the commit it produced"
        )
    return {
        "generation": generation,
        "status": status,
        "commit": value["commit"],
        "branch": value["branch"],
        "diff_sha256": value["diff_sha256"],
        "report": report,
        "questions": parsed_questions,
        "worker_receipts": list(receipts),
        "exit_code": value["exit_code"],
        "changed_paths": normalized_paths,
        "tests": parsed_tests,
    }
