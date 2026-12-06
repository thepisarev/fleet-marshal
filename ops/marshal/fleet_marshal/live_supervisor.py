"""Stdio provider process inside the existing endpoint's fenced process group.

The existing root relay authenticates this exact PID. One bounded exchange at
a time, no new socket/service, no recursive SSH retries, no automatic resume.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import pwd
import re
import subprocess
import stat
import sys
import time
from pathlib import Path

from .agent_client import AgentClient
from .pro_codex_capacity import ProCapacity
from .app_server import (AppServerError, CodexAppServer, DeliveryUnknown,
                         advisor_policy_installed, endpoint_overrides, load_advisor_policy,
                         read_trusted_installation_file, validate_mcp_status)
from .resultfile import parse_result_file
from .providers import CODEX_CYBER_POLICY_REASON
from .util import question_id, MAX_PROMPT_BYTES, TASK_ID_RE
from .investigator import READ_PROFILES
from .prompts import DELIMITER
# Compatibility for one release: an endpoint runner started before the shell
# timer imports these names from here after its admission.
from .provider_watchdog import provider_progress_delay, watch_provider  # noqa: F401



# Exact provider messages that only mean "the provider was not reachable".
# Matched whole, never forwarded: other provider text can contain secrets.
PROVIDER_UNREACHABLE_MESSAGES = frozenset((
    "workspace routing discovery failed",
))

def read_question_packet(prompt: str, sandbox: str) -> str | None:
    header = prompt.split(DELIMITER, 1)[0].splitlines()
    if (sandbox != "read-only" or len(header) < 5
            or not header[0].startswith("ai-link task ")
            or header[4] not in {"execution profile: " + p for p in READ_PROFILES}):
        return None
    match = re.fullmatch(r"packet sha256: ([0-9a-f]{64})", header[1])
    return match[1] if match else None


def text_questions(text: str, task: str, turn: str, packet_sha: str, generation: int) -> list[dict]:
    """Accept an explicit, bound question object from a read-only provider turn."""
    if packet_sha not in text:
        return []  # An example from another task is not this task's protocol.
    text = text.strip()
    if text.startswith("```json\n") and text.endswith("\n```"):
        text = text[8:-4]
    if not text.startswith("{"):
        return []
    if len(text.encode("utf-8")) > MAX_PROMPT_BYTES:
        if re.search(r'"status"\s*:\s*"question"', text):
            raise AppServerError("read-only question exceeds protocol size limit")
        return []
    try:
        raw = json.loads(text)
    except (ValueError, RecursionError):
        if re.search(r'"status"\s*:\s*"question"', text):
            raise AppServerError("invalid read-only question JSON")
        return []  # Ordinary read-only answers are not protocol output.
    if not isinstance(raw, dict) or raw.get("status") != "question":
        return []
    if raw.get("packet_sha256") != packet_sha:
        return []
    value = parse_result_file(text.encode("utf-8"), task_id=task,
                              packet_sha256=packet_sha, mode="review", generation=generation)
    return [{**q, "asked_by": "codex", "question_id": question_id(q["text"], f"{task}:{turn}:{i}")}
            for i, q in enumerate(value["questions"])]


def turn_questions(workdir: str, task: str, turn: str, generation: int = 1) -> list[dict]:
    """Read only this provider's bounded protocol output, never follow links."""
    try:
        directory = os.open(str(Path(workdir) / ".ai-link"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return []
    try:
        try:
            descriptor = os.open("result.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return []
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 524288:
                raise AppServerError("question result is not a bounded regular file")
            data = source.read(524289)
    finally:
        os.close(directory)
    raw = json.loads(data)
    if raw.get("status") != "question":
        return []  # The endpoint, not this observer, validates terminal commits.
    value = parse_result_file(data, task_id=task, packet_sha256=raw.get("packet_sha256"),
                              mode="implement", generation=generation)
    if value["status"] != "question":
        return []
    return [{**q, "asked_by": "codex", "question_id": question_id(q["text"], f"{task}:{turn}:{i}")}
            for i, q in enumerate(value["questions"])]


def persist(path: Path, value: dict | str) -> None:
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            if isinstance(value, str):
                target.write(value)
            else:
                json.dump(value, target, ensure_ascii=False)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


CAPACITY_WAIT_SECONDS = 86400
COORDINATOR_WAIT_SECONDS = 86400


ADVISOR_PROFILE = Path("/usr/local/lib/ai-link/advisor-profile")


def installed_advisor_policy():
    """A missing install-time selector preserves the existing auto deployment."""
    try:
        mode = read_trusted_installation_file(ADVISOR_PROFILE).strip()
    except FileNotFoundError:
        mode = b"auto"
    if mode == b"off" or (mode == b"auto" and not advisor_policy_installed()):
        return None
    if mode not in {b"auto", b"required"}:
        raise AppServerError("installed advisor profile must be off, auto or required")
    return load_advisor_policy()


def admitted_operator_mode(policy, acceptance, task, output, workdir, sandbox):
    """Bind grants to the signed start's endpoint receipt outside the worktree."""
    if not policy or not policy.operator_project(acceptance.get("project")):
        return "off"
    if (not TASK_ID_RE.fullmatch(task) or acceptance.get("task_id") != task
            or acceptance.get("state") != "accepted"):
        raise AppServerError("operator launch does not match the admitted task")
    attempt = acceptance["attempt"]
    if type(attempt) is not int or not 1 <= attempt <= 5:
        raise AppServerError("invalid operator launch attempt")
    # ai-link-codex-task writes acceptance.json after verifying the capability
    # over project, task, attempt and mode. The runner supplies the final path.
    # Reject copies placed in the task checkout or paired with another checkout.
    root = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local/share/ai-link-codex"
    directory = root / "tasks" / task / f"attempt-{attempt}"
    if output != directory / "final.txt":
        raise AppServerError("operator launch requires the endpoint acceptance directory")
    # The runner records the stopped child before relay registration/SIGCONT.
    # exec preserves that PID. A different process cannot reuse a live receipt.
    if (directory / "child.pid").read_text(encoding="ascii").strip() != str(os.getpid()):
        raise AppServerError("operator launch does not own the admitted provider process")
    if acceptance.get("mode") == "read-only" and sandbox == "read-only":
        if workdir in (directory / "cwd", directory / "review-repo"):
            return "read"
    if acceptance.get("mode") == "write" and sandbox == "workspace-write":
        if workdir == root / "worktrees" / task[5:] / f"attempt-{attempt}":
            return "write"
    raise AppServerError("operator workspace or sandbox differs from the admitted start")


class LiveAppServer(CodexAppServer):
    """Share the reader's queue condition with the one outstanding relay call."""

    def wait_for_activity(self, in_flight, timeout):
        notifications = self._notifications
        with notifications.not_empty:
            notifications.not_empty.wait_for(
                lambda: bool(notifications.queue) or self._closed or self._stream_fault
                or (in_flight is not None and in_flight.done()),
                timeout=timeout,
            )

    def wake_supervisor(self, _future=None):
        with self._notifications.not_empty:
            self._notifications.not_empty.notify()

    def _read(self):
        try:
            super()._read()
        finally:
            # EOF and malformed frames can close the reader without enqueueing.
            self.wake_supervisor()


def run(codex: str, workdir: str, sandbox: str, model: str, final: str,
        task: str, relay_socket: str, agents_enabled: str) -> int:
    if not relay_socket:
        raise AppServerError("live launch requires the existing managed task relay")
    policy = installed_advisor_policy()
    output = Path(final)
    auth_failed = False
    saved = output.parent / "live-state.json"
    if saved.exists() or saved.is_symlink():
        raise AppServerError("live attempt already exists; do not start another model")
    prompt = sys.stdin.read()
    question_packet = read_question_packet(prompt, sandbox)
    text_protocol = question_packet is not None
    generation_match = re.search(r"^This is result generation ([1-9][0-9]*)\.", prompt, re.MULTILINE)
    generation = int(generation_match[1]) if generation_match and not text_protocol else 1
    acceptance = json.loads((output.parent / "acceptance.json").read_text(encoding="utf-8"))
    operator_mode = admitted_operator_mode(policy, acceptance, task, output, Path(workdir), sandbox)
    attempt = int(acceptance["attempt"])
    relay = AgentClient(socket_path=relay_socket, timeout=12)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    client = LiveAppServer(["/usr/bin/nice", "-n", "5", codex, "app-server", "--listen", "stdio://",
        "--disable", "apps", "--disable", "hooks", "--disable", "plugins"],
        cwd=Path(workdir), stderr=sys.stderr,
        env=dict(os.environ))
    state = {"task_id": task, "attempt": attempt, "inputs": {}}
    pending, in_flight, sent = {}, None, {}
    last_message, phase, activity = "", "running", "Starting"
    failures, next_exchange = 0, 0.0
    delivery_uncertain = False
    plan = []
    questions, answer_ids = [], []
    answered_result = None
    waiting_heartbeat = 0.0
    capacity = ProCapacity()
    admission_marker = output.parent / "admission.waiting"

    def result_version():
        if text_protocol:
            return hashlib.sha256(last_message.encode("utf-8")).hexdigest()
        try:
            info = (Path(workdir) / ".ai-link/result.json").lstat()
            return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)
        except FileNotFoundError:
            return None

    def accept_response(response, acknowledged):
        nonlocal delivery_uncertain, phase, turn, questions, answer_ids, next_exchange, answered_result, waiting_heartbeat
        if phase == "waiting":
            if delivery_uncertain:
                raise AppServerError("live delivery is uncertain; refusing to strand a question or resend input")
            # Only a successful exchange renews coordinator waiting. Running
            # progress still comes from actual provider events, not polling.
            if time.monotonic() - waiting_heartbeat >= 60:
                persist(saved, state)
                waiting_heartbeat = time.monotonic()
        for identifier in acknowledged.get("deliveries", {}):
            pending.pop(identifier, None)
        for item in response["inputs"]:
            identifier = item["request_id"]
            if identifier in state["inputs"]:
                pending[identifier] = state["inputs"][identifier]
                continue
            if item["initial"]:
                status = "accepted"
            elif phase != "running":
                status = "rejected"
            elif delivery_uncertain:
                break
            else:
                # Persist before crossing the API; never resend on lost ACK.
                state["inputs"][identifier] = "unknown"
                persist(saved, state)
                try:
                    if item.get("operation") == "interrupt":
                        client.interrupt(expected_turn=turn)
                    else:
                        client.steer(item["text"], expected_turn=turn)
                    status = "accepted"
                except DeliveryUnknown:
                    status = "unknown"
                    delivery_uncertain = True
                except AppServerError:
                    status = "rejected"
            state["inputs"][identifier] = status
            pending[identifier] = status
            persist(saved, state)
        if phase == "waiting" and questions and not delivery_uncertain:
            answers = {item["question_id"]: item["text"] for item in response.get("answers", [])}
            if all(q["question_id"] in answers for q in questions):
                # The completed turn released its slot. Wait only once there
                # is actual work to do, and require the host ACK before turn/start.
                deadline = int(time.time()) + CAPACITY_WAIT_SECONDS
                state.update(phase="admission", admission_deadline_at=deadline)
                persist(saved, state)
                persist(admission_marker, {"admission_deadline_at": deadline})
                capacity.claim(deadline)
                admission_marker.unlink(missing_ok=True)
                # Record before turn/start: a lost ACK must not duplicate a turn.
                state["answer_delivery"] = "unknown"
                persist(saved, state)
                outcome = ("return the new outcome as your final answer without writing any files"
                           if text_protocol else "replace .ai-link/result.json with the new outcome")
                text = "Answers from the task coordinator. Continue the SAME task and preserved worktree; " + outcome + ". Scope and permissions unchanged.\n" + json.dumps([
                    {"question": q["text"], "answer": answers[q["question_id"]]} for q in questions], ensure_ascii=False)
                try:
                    answered_result = result_version()
                    turn = client.start_turn(text)
                except DeliveryUnknown:
                    delivery_uncertain = True
                    raise
                answer_ids = [q["question_id"] for q in questions]
                questions, phase = [], "running"
                state.update(turn_id=turn, phase=phase, answer_delivery="accepted", answer_ids=answer_ids)
                persist(saved, state)
                next_exchange = 0

    def observation():
        return {"attempt": attempt, "thread_id": client.thread_id, "turn_id": turn,
                "phase": phase, "activity": activity,
                "plan": plan,
                "questions": questions, "answer_ids": answer_ids,
                "deliveries": dict(list(pending.items())[:64])}
    try:
        client.initialize()
        effective = client.rpc("config/read", {"cwd": workdir, "includeLayers": False})["config"]
        roots = [str(Path(workdir)/".git"), str(Path(relay_socket).parent)] if sandbox == "workspace-write" else []
        config = endpoint_overrides(effective, writable_roots=roots,
            agents=agents_enabled == "true",
            network=sandbox == "workspace-write", advisors=policy is not None,
            operator_mode=operator_mode)
        # The owner authorizes web search for every task. It lives here,
        # not in the packet, so the launch SHA of every template stays the same.
        instructions = (
            "The owner authorizes web search for this task: you may search and read the public web "
            "with your web search tool whenever it helps, including in a read-only consultation. "
            "The packet's standard sentence against network access does not forbid web search, and "
            "the declared read scope limits repository files, not web search. If the owner's own "
            "task text asks you not to search, obey it. Never submit forms, log in, or change "
            "anything outside the task through the web.")
        if policy:
            instructions += policy.instructions(config)
        client.start_thread(model=model, cwd=Path(workdir), sandbox=sandbox, config=config,
                            instructions=instructions)
        mcp = client.rpc("mcpServerStatus/list", {"threadId": client.thread_id, "limit": 100})
        validate_mcp_status(mcp, config)
        turn = client.start_turn(prompt)
        state.update(thread_id=client.thread_id, turn_id=turn, phase=phase)
        persist(saved, state)
        while phase in {"running", "waiting"}:
            timeout = None if in_flight is not None else max(0, next_exchange - time.monotonic())
            if phase == "waiting":
                remaining = max(0, state["waiting_deadline_at"] - time.time())
                timeout = remaining if timeout is None else min(timeout, remaining)
            client.wait_for_activity(in_flight, timeout)
            if phase == "waiting" and time.time() >= state["waiting_deadline_at"]:
                raise AppServerError("coordinator answer deadline expired")
            event = client.notification(timeout=0)
            if event:
                # Provider policy diagnostics can contain credentials. Keep
                # only the fixed classification in the public event stream.
                if event["method"] == "turn/completed":
                    completed = event["params"]["turn"]
                    error = completed.get("error")
                    if isinstance(error, dict) and error.get("codexErrorInfo") == "cyberPolicy":
                        event = {**event, "params": {**event["params"], "turn": {
                            **completed, "error": {"codexErrorInfo": "cyberPolicy"}}}}
                print(json.dumps(event, ensure_ascii=False), flush=True)
                method, params = event["method"], event["params"]
                if method == "turn/plan/updated":
                    plan = [{"step": item["step"].encode("utf-8")[:1024].decode("utf-8", errors="ignore"), "status": item["status"]}
                            for item in params.get("plan", [])[:16]
                            if isinstance(item.get("step"), str) and item["step"].strip()
                            and item.get("status") in {"pending", "inProgress", "completed"}]
                    state["plan"] = plan
                    persist(saved, state)
                if method == "item/completed":
                    item = params["item"]
                    activity = str(item.get("type", "activity"))
                    if item.get("type") == "agentMessage":
                        last_message = item.get("text", "")
                        persist(output, last_message)
                if method == "turn/completed":
                    if params["turn"].get("id") != turn:
                        raise AppServerError("completion names another turn")
                    phase = params["turn"]["status"]
                    if phase not in {"completed", "interrupted", "failed"}:
                        phase = "failed"
                    if phase == "failed":
                        error = params["turn"].get("error") or {}
                        message = str(error.get("message", "")) if isinstance(error, dict) else ""
                        # Never forward provider error text: it can contain an API key.
                        auth_failed = bool(re.search(r"(?:status|HTTP)\s+401\b|\b401\s+(?:Unauthorized|Incorrect API key)", message, re.I))
                        reason = (CODEX_CYBER_POLICY_REASON
                                  if isinstance(error, dict) and error.get("codexErrorInfo") == "cyberPolicy"
                                  else "Codex provider authentication failed (HTTP 401)."
                                  if auth_failed
                                  else "Codex provider usage limit exceeded. Restore quota before retrying."
                                  if isinstance(error, dict) and error.get("codexErrorInfo") == "usageLimitExceeded"
                                  else "Codex provider server overloaded. No automatic resubmission was made."
                                  if isinstance(error, dict) and error.get("codexErrorInfo") == "serverOverloaded"
                                  else "Codex could not reach OpenAI from provider endpoint (network path to the provider). "
                                       "No automatic resubmission was made."
                                  if message.strip() in PROVIDER_UNREACHABLE_MESSAGES
                                  else "Codex provider turn failed.")
                        last_message = reason + ("\n\n" + last_message if last_message else "")
                        persist(output, last_message)
                    if phase == "completed":
                        if answered_result is not None and result_version() == answered_result:
                            raise AppServerError("continued turn left the answered protocol result unchanged; refusing to repeat its question")
                        questions = (text_questions(last_message, task, turn, question_packet, generation)
                                     if text_protocol else turn_questions(workdir, task, turn, generation))
                        if questions:
                            try:
                                capacity.release()
                            except (OSError, subprocess.SubprocessError, RuntimeError):
                                # Keep the recorded lease for retry/final cleanup.
                                # Capacity failure must not discard the question.
                                try:
                                    print("capacity release failed before coordinator question; lease retained", file=sys.stderr)
                                except OSError:
                                    pass
                            state["waiting_deadline_at"] = int(time.time()) + COORDINATOR_WAIT_SECONDS
                            phase, activity, answer_ids = "waiting", "Waiting for coordinator answer", []
                            persist(output, last_message)
                            next_exchange = 0
                    state["phase"] = phase
                    persist(saved, state)
            if in_flight is not None and in_flight.done():
                try:
                    response = in_flight.result()
                    # Validate the relay envelope before any local side effect.
                    # This RPC only reports observations and reads queued inputs;
                    # it never calls the model. A malformed reply may be transient; an uncertain model
                    # call or failed durable write must not be silently retried.
                    if not isinstance(response, dict) or not isinstance(response.get("inputs"), list):
                        raise ValueError("invalid live relay response")
                    for item in response["inputs"]:
                        if (not isinstance(item, dict)
                            or not all(isinstance(item.get(key), str) for key in ("request_id", "text"))
                            or not isinstance(item.get("initial"), bool)):
                            raise ValueError("invalid live relay input")
                    if not isinstance(response.get("answers", []), list):
                        raise ValueError("invalid live relay answers")
                    for item in response.get("answers", []):
                        if not isinstance(item, dict) or not all(isinstance(item.get(key), str) for key in ("question_id", "text")):
                            raise ValueError("invalid live relay answer")
                except Exception as error:
                    failures += 1
                    print(f"live delivery exchange failed: {type(error).__name__}", file=sys.stderr, flush=True)
                else:
                    failures = 0
                    # Local continuation failure is terminal, not a retryable
                    # relay outage. In particular never swallow a lost start ACK.
                    accept_response(response, sent)
                in_flight = None
                next_exchange = time.monotonic() + min(120, (2 if phase == "waiting" else 15) * (2 ** min(failures, 3)))
            if in_flight is None and time.monotonic() >= next_exchange:
                sent = observation()
                in_flight = pool.submit(relay.call, "provider_live", sent)
                in_flight.add_done_callback(client.wake_supervisor)
        persist(output, last_message)
        # Final observation is best effort; the existing endpoint result and
        # rescue remain authoritative if the coordinator cannot be reached.
        if in_flight is not None:
            try:
                accept_response(in_flight.result(timeout=15), sent)
            except Exception:
                pass
        try:
            # Bound terminal draining: close the live gate first, report late
            # inputs as rejected, then acknowledge that batch. An outage must
            # not trap a finished model in unbounded delivery retries.
            for _ in range(3):
                sent = observation()
                response = relay.call("provider_live", sent)
                accept_response(response, sent)
                if not pending and not response["inputs"]:
                    break
        except Exception as error:
            print(f"final live observation unavailable: {type(error).__name__}", file=sys.stderr)
        return (0 if phase == "completed" else 130 if phase == "interrupted"
                else 77 if auth_failed else 1)
    except Exception:
        state["phase"] = "failed"
        persist(saved, state)
        raise
    finally:
        client.close()
        pool.shutdown(wait=True)


if __name__ == "__main__":
    try:
        raise SystemExit(run(*sys.argv[1:]))
    except Exception as error:
        print(f"live supervisor failed: {type(error).__name__}: {error}", file=sys.stderr)
        raise SystemExit(1)
