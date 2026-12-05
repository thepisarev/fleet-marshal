"""Coordinator side of the agent adapter contract, v1 (`ADAPTER-CONTRACT.md`).

One adapter for every read-only agent behind an endpoint: it speaks the
contract's verbs through the pinned `ai-link-remote` transport and reads the
contract's answers.  A new agent is an endpoint plus a transport record whose
`protocol` is `READ_AGENT_PROTOCOL`; nothing here is agent-specific.

An agent whose endpoint predates the contract's answer form (Grok reports its
CLI's raw output) subclasses this and overrides `health_from_endpoint` and
`interpret` only.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ..errors import AiLinkError
from ..execution_routes import READ_AGENT_PROTOCOL  # noqa: F401  (re-exported)
from ..providers import Classification
from ..util import TASK_ID_RE, sha256_text
from .base import Command, Plan, build_command

REMOTE_BIN = "ai-link-remote"
REMOTE_ALLOWED = frozenset({"health", "preflight", "start", "status", "get", "cancel", "cleanup"})
REMOTE_FORBIDDEN = frozenset({"exec", "shell", "run", "ssh", "scp", "rsync"})
PAYLOAD_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")


class ReadAgentEndpointAdapter:
    """Contract v1 verbs for `agent` at `target` (the transport's host word)."""

    def __init__(self, agent: str, target: str):
        if not NAME_RE.fullmatch(agent) or not NAME_RE.fullmatch(target):
            raise AiLinkError(f"unsafe agent or endpoint name: {agent!r} {target!r}")
        self.agent = agent
        self.target = target
        self.name = agent
        self.display = agent

    # -- verbs -------------------------------------------------------------

    def _remote(self, verb: str, *operands: str, stdin: bytes | None = None,
                timeout: int = 300) -> Command:
        return build_command(
            f"{self.agent}-remote-{verb}",
            [REMOTE_BIN, self.agent, self.target, verb, *operands],
            verb=verb,
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            stdin=stdin,
            timeout=timeout,
            allow_nonzero=True,
        )

    def remote_health(self) -> Command:
        return self._remote("health", timeout=120)

    def preflight_submission(self, task_id: str, attempt: int, packet_sha256: str,
                             base_sha: str, mode: str, scope_sha256: str,
                             repo_identity: str) -> Command:
        """Bind a clean read-only run to one task and the current endpoint."""
        self._check_remote_identity(task_id, attempt, packet_sha256)
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", base_sha):
            raise AiLinkError("base sha must be a full lowercase commit id")
        if mode not in {"ask", "review", "audit"}:
            raise AiLinkError(f"a remote {self.display} endpoint only reads; {mode} needs a writer")
        if not PAYLOAD_SHA_RE.fullmatch(scope_sha256):
            raise AiLinkError("scope sha must be 64 lowercase hex characters")
        if not re.fullmatch(r"github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_identity):
            raise AiLinkError("repository identity is not canonical")
        return self._remote("preflight", task_id, str(attempt), packet_sha256, base_sha,
                            mode, scope_sha256, repo_identity, timeout=180)

    def start(self, task_id: str, packet: bytes, *, attempt: int,
              payload_sha256: str) -> Command:
        """Run on the endpoint, which persists before it returns."""
        self._check_remote_identity(task_id, attempt, payload_sha256)
        if hashlib.sha256(packet).hexdigest() != payload_sha256:
            raise AiLinkError(f"payload sha does not match the {self.display} packet bytes")
        return self._remote("start", task_id, str(attempt), payload_sha256,
                            stdin=packet, timeout=2000)

    def fetch(self, task_id: str, attempt: int, payload_sha256: str) -> Command:
        self._check_remote_identity(task_id, attempt, payload_sha256)
        return self._remote("get", task_id, str(attempt), payload_sha256)

    def remote_status(self, task_id: str, attempt: int, payload_sha256: str) -> Command:
        self._check_remote_identity(task_id, attempt, payload_sha256)
        return self._remote("status", task_id, str(attempt), payload_sha256, timeout=120)

    def cancel(self, task_id: str, attempt: int, payload_sha256: str) -> Command:
        self._check_remote_identity(task_id, attempt, payload_sha256)
        return self._remote("cancel", task_id, str(attempt), payload_sha256)

    def cleanup(self, task_id: str, attempt: int, payload_sha256: str) -> Command:
        self._check_remote_identity(task_id, attempt, payload_sha256)
        return self._remote("cleanup", task_id, str(attempt), payload_sha256)

    # -- answers -----------------------------------------------------------

    @staticmethod
    def _check_remote_identity(task_id: str, attempt: int, payload_sha256: str) -> None:
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError(f"unsafe task id: {task_id!r}")
        if not isinstance(attempt, int) or isinstance(attempt, bool) or not 1 <= attempt <= 5:
            raise AiLinkError(f"unsafe attempt: {attempt!r}")
        if not PAYLOAD_SHA_RE.fullmatch(payload_sha256):
            raise AiLinkError(f"unsafe payload sha: {payload_sha256!r}")

    @staticmethod
    def parse_endpoint_json(stdout: bytes, what: str) -> dict[str, Any]:
        try:
            value = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError(f"{what} did not return parseable JSON") from error
        if not isinstance(value, dict):
            raise AiLinkError(f"{what} did not return a JSON object")
        return value

    def verify_endpoint_identity(self, meta: dict[str, Any], *, task_id: str, attempt: int,
                                 payload_sha256: str) -> dict[str, Any]:
        """Refuse a result from a stale or different remote execution."""
        self._check_remote_identity(task_id, attempt, payload_sha256)
        for key, expected, noun in (("task_id", task_id, "task id"),
                                    ("attempt", attempt, "attempt"),
                                    ("payload_sha256", payload_sha256, "payload sha")):
            if meta.get(key) != expected:
                raise AiLinkError(f"the {self.display} endpoint returned a different {noun}")
        token = meta.get("acceptance_token")
        if not isinstance(token, str) or not PAYLOAD_SHA_RE.fullmatch(token):
            raise AiLinkError(f"the {self.display} endpoint returned no valid acceptance token")
        return meta

    def health_from_endpoint(self, stdout: bytes) -> Classification:
        """Contract v1.1: `health` says `ready` and, if not, why."""
        value = self.parse_endpoint_json(stdout, f"the {self.display} endpoint health")
        text = json.dumps(value, sort_keys=True)
        if value.get("protocol_version") != 1:
            return Classification("provider_failure", "protocol_version", sha256_text(text))
        if value.get("ready") is True:
            return Classification("ok", None, sha256_text(text))
        reason = str(value.get("reason") or "not ready")[:64]
        return Classification("provider_failure", reason, sha256_text(text))

    @staticmethod
    def interpret(exit_code: int, stdout: bytes, stderr: bytes
                  ) -> tuple[Classification, dict[str, Any] | None]:
        """Contract v1.1: the endpoint's stdout is `{"answer": "..."}`."""
        text = stdout.decode("utf-8", "replace")
        evidence = sha256_text(text + "\n" + stderr.decode("utf-8", "replace"))
        try:
            value = json.loads(text)
        except ValueError:
            value = None
        answer = value.get("answer") if isinstance(value, dict) else None
        if exit_code != 0:
            return Classification("provider_failure", f"exit {exit_code}", evidence), None
        if not isinstance(answer, str) or not answer.strip():
            return Classification("provider_failure", "no answer", evidence), None
        return Classification("ok", None, evidence), {"text": answer}

    def describe_plan(self, prompt: str, *, task_id: str, attempt: int = 1, **_: Any) -> Plan:
        packet = prompt.encode("utf-8")
        payload_sha256 = hashlib.sha256(packet).hexdigest()
        return Plan(
            adapter=self.name,
            lane=f"{self.target}-{self.agent}",
            steps=[self.remote_health(),
                   self.start(task_id, packet, attempt=attempt, payload_sha256=payload_sha256),
                   self.fetch(task_id, attempt, payload_sha256)],
            notes=["the endpoint persists its result before returning",
                   "a dropped connection is recovered with `get`, never by re-running",
                   "an unrecognised failure is provider_failure, never assumed to be quota"],
        )
