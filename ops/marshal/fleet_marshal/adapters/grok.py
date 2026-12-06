"""Grok as a first-class provider.

The contract this implements is the documented one:

* canonical automation is `grok -p PROMPT --output-format json`, and the JSON
  carries `text`, `stopReason`, `sessionId` and `requestId`. Streaming JSON is
  optional and is parsed if it appears;
* headless sessions persist and can be resumed by session id;
* authentication lives in `~/.grok/auth.json` and expires (about a week), so
  health includes an auth probe. That file is **never** read, copied or moved
  between hosts — only the CLI's own answer about its state is used;
* `--no-auto-update` is recommended for scripting, but older installed versions
  may not know the flag, so it is capability-probed rather than assumed;
* there is no documented, stable CLI exit-code taxonomy. Unknown failures are
  classified `provider_failure`, never optimistically as quota.

The adapter negotiates against the version the host actually reports.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ..core_profile import COORDINATOR
from ..errors import AiLinkError
from ..execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS, READ_AGENT_PROTOCOL
from ..lanes import lane_for
from ..providers import (
    Capabilities,
    Classification,
    classify_health,
    classify_output,
    parse_structured_output,
    parse_version,
    select_profile,
)
from .base import Command, Plan, build_command
from .read_agent import ReadAgentEndpointAdapter


GROK_BIN = "grok"
ALLOWED = frozenset({"-p", "--version", "models"})
FORBIDDEN = frozenset({"auth", "logout", "login", "update", "upgrade", "config"})

#: Ordered lowest-first. `select_profile` picks the highest satisfied minimum.
PROFILES: tuple[Capabilities, ...] = (
    Capabilities(
        profile="grok-0.2",
        minimum=(0, 2, 0),
        headless_argv=("-p",),
        structured_output=True,
        reports_session_id=True,
        accepts_model_flag=True,
        accepts_workdir_flag=False,
        output_formats=("plain", "json", "streaming-json"),
        resume_by=("id",),
        notes=(
            "0.2.101 advertises plain/json/streaming-json only and resumes by "
            "session id alone; streaming-messages-json and resume-by-title must not "
            "be sent to it"
        ),
    ),
    Capabilities(
        profile="grok-0.2.118",
        minimum=(0, 2, 118),
        headless_argv=("-p",),
        structured_output=True,
        reports_session_id=True,
        accepts_model_flag=True,
        accepts_workdir_flag=False,
        output_formats=("plain", "json", "streaming-json", "streaming-messages-json"),
        resume_by=("id", "title"),
        notes="0.2.118 adds streaming-messages-json and resume by title",
    ),
    Capabilities(
        profile="grok-1.x",
        minimum=(1, 0, 0),
        headless_argv=("-p",),
        structured_output=True,
        reports_session_id=True,
        accepts_model_flag=True,
        accepts_workdir_flag=True,
        output_formats=("plain", "json", "streaming-json", "streaming-messages-json"),
        resume_by=("id", "title"),
        notes="1.0.0 adds a working-directory flag",
    ),
)

#: The legacy remote dispatcher takes a host token. Keep declared endpoints
#: here even when scheduling currently has them disabled.
REMOTE_HOSTS = frozenset(
    record.host_token for record in INSTALLED_TRANSPORTS.values()
    if record.target_agent == "grok" and record.transport == "ssh"
    and record.protocol == READ_AGENT_PROTOCOL
)
#: Hosts where Grok runs as a local CLI. Any other host needs a declared
#: remote endpoint; without one there is no route, never a local fallback.
LOCAL_HOSTS = frozenset({"local", COORDINATOR})
COORDINATOR_ALLOWED = frozenset(
    {"grok-health", "prepare-review", "grok-run", "cancel-task", "terminal-cleanup"}
)
COORDINATOR_FORBIDDEN = frozenset(
    {"exec", "shell", "ssh", "scp", "rsync", "auth", "login", "update", "upgrade"}
)


class GrokAdapter(ReadAgentEndpointAdapter):
    """Grok on the coordinator, locally, and behind a contract endpoint.

    The endpoint verbs are the shared contract (`ReadAgentEndpointAdapter`).
    Grok's endpoint predates the contract's answer form and reports its CLI's
    raw output, so only health and result interpretation are Grok's own.
    """

    name = "grok"
    provider = "grok"
    display = "Grok"

    def __init__(self, host: str, capabilities: Capabilities | None = None) -> None:
        self.agent = "grok"
        self.target = host
        self.host = host
        self.lane = lane_for(self.agent, host)
        self.capabilities = capabilities
        self.supports_no_auto_update = False

    # -- capability negotiation ------------------------------------------

    def version_probe(self) -> Command:
        return build_command(
            "grok-version",
            [GROK_BIN, "--version"],
            verb="--version",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=30,
            allow_nonzero=True,
        )

    @staticmethod
    def classify_health_output(exit_code: int, stdout: bytes, stderr: bytes) -> Classification:
        """`grok models` exits 0 while saying "You are not authenticated"."""
        text = stdout.decode("utf-8", "replace") + "\n" + stderr.decode("utf-8", "replace")
        return classify_health(exit_code, text)

    def auth_probe(self) -> Command:
        """Ask the CLI whether it can still talk to the service.

        `models` is a cheap authenticated call, which is what makes it a real
        auth check: `command -v grok` would pass with an expired login. The
        credential file itself is never opened by ai-link.
        """
        return build_command(
            "grok-auth",
            [GROK_BIN, "models"],
            verb="models",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=60,
            allow_nonzero=True,
        )

    def negotiate(self, version_output: str) -> Capabilities:
        version = parse_version(version_output)
        self.capabilities = select_profile(version, PROFILES)
        return self.capabilities

    def probe_no_auto_update(self, help_output: str = "", probe_exit_code: int | None = None) -> bool:
        """Confirm the flag by running it, because `--help` hides it.

        Supported versions accept `--no-auto-update` and exit 0 without listing
        it in help output. Reading help alone would produce a false
        negative and leave scripted runs exposed to an auto-update mid-task, so a
        successful probe run is authoritative and help text is a fallback hint.
        """
        if probe_exit_code is not None:
            self.supports_no_auto_update = probe_exit_code == 0
        else:
            self.supports_no_auto_update = "--no-auto-update" in (help_output or "")
        return self.supports_no_auto_update

    def no_auto_update_probe(self) -> Command:
        return build_command(
            "grok-no-auto-update",
            [GROK_BIN, "--no-auto-update", "--version"],
            verb="--version",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=30,
            allow_nonzero=True,
        )

    def output_format(self) -> str:
        """The richest format this version actually advertises."""
        if self.capabilities is None:
            raise AiLinkError("capabilities have not been negotiated yet")
        for candidate in ("streaming-messages-json", "json"):
            if candidate in self.capabilities.output_formats:
                return "json" if candidate == "json" else candidate
        return "plain"

    def resume_argv(self, *, session_id: str | None = None, title: str | None = None) -> list[str]:
        """Resume a persisted headless session by whatever this version supports."""
        if self.capabilities is None:
            raise AiLinkError("capabilities have not been negotiated yet")
        if session_id:
            return ["--resume", session_id]
        if title and "title" in self.capabilities.resume_by:
            return ["--resume", title]
        raise AiLinkError(
            f"{self.capabilities.profile} can only resume a session by id; "
            "no session id was recorded for this task"
        )

    # -- execution --------------------------------------------------------

    def isolated_environment(self, profile_dir: Path) -> dict[str, str]:
        """The environment a `clean` run gets.

        Local Grok discovers `AGENTS.md`, `CLAUDE.md`, Claude skills, hooks and
        MCP definitions from the working directory and the user profile. That is
        exactly what `project_readonly` wants — and exactly what makes a `clean`
        review a lie if it is left switched on. So a clean run gets a profile
        directory of its own and an environment with every project- and
        user-scoped discovery variable removed.

        `~/.grok/auth.json` is never read, copied or relocated by ai-link; the
        isolation is about instructions and tools, not credentials.
        """
        return {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(profile_dir),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TERM": "dumb",
            "XDG_CONFIG_HOME": str(profile_dir / "config"),
            "XDG_DATA_HOME": str(profile_dir / "data"),
            # Explicitly emptied rather than merely absent, so an inherited
            # value cannot survive by being set somewhere upstream.
            "CLAUDE_CONFIG_DIR": "",
            "MCP_CONFIG": "",
            "GROK_MCP_CONFIG": "",
            "GROK_MEMORY": "",
        }

    def assert_clean_isolation(self, cwd: Path, repo_paths: list[Path]) -> None:
        """A clean run may not stand inside a repository checkout."""
        resolved = Path(cwd).resolve()
        for repo in repo_paths:
            candidate = Path(repo).resolve()
            if resolved == candidate or candidate in resolved.parents:
                raise AiLinkError(
                    f"a clean review cannot run inside {candidate}: local Grok would "
                    "discover that project's AGENTS/CLAUDE instructions, skills, hooks "
                    "and MCP servers, and the review would not be independent"
                )
        for marker in ("AGENTS.md", "CLAUDE.md", ".claude", ".mcp.json"):
            if (resolved / marker).exists():
                raise AiLinkError(
                    f"a clean review directory must not contain {marker}"
                )

    def _require_local_route(self) -> None:
        if self.host not in LOCAL_HOSTS:
            raise AiLinkError(
                f"no remote endpoint is installed for Grok on {self.host}; "
                "refusing to run it as a local command"
            )

    def run_task(self, prompt: str, *, model: str | None = None, workdir: Path | None = None) -> Command:
        if self.capabilities is None:
            raise AiLinkError(
                "refusing to run grok before negotiating capabilities with the "
                "installed version"
            )
        if self.host in REMOTE_HOSTS:
            raise AiLinkError(
                "remote Grok runs through the remote endpoint; use start()"
            )
        self._require_local_route()
        argv = [GROK_BIN, "-p", prompt, "--output-format", "json"]
        if self.supports_no_auto_update:
            argv.append("--no-auto-update")
        if model and self.capabilities.accepts_model_flag:
            argv.extend(["--model", model])
        if workdir and self.capabilities.accepts_workdir_flag:
            argv.extend(["--cwd", str(workdir)])
        return build_command(
            "grok-run",
            argv,
            verb="-p",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=1800,
            allow_nonzero=True,
        )

    # -- managed coordinator boundary ------------------------------------

    def _coordinator_command(
        self, purpose: str, verb: str, *operands: str,
        stdin: bytes | None = None, timeout: int = 120,
    ) -> Command:
        if self.host != COORDINATOR:
            raise AiLinkError("managed Grok operations are available only on the coordinator")
        endpoint = LEGACY_ENDPOINTS.get(self.lane, "")
        record = INSTALLED_TRANSPORTS.get(endpoint)
        if (record is None or record.transport != "local" or record.host_token != self.host
                or record.target_agent != self.agent or not record.served):
            raise AiLinkError("no managed Grok endpoint is installed on the coordinator")
        return build_command(
            f"grok-{COORDINATOR}-{purpose}", [Path(record.wrapper).name, verb, *operands],
            verb=verb, allowlist=COORDINATOR_ALLOWED, forbidden=COORDINATOR_FORBIDDEN,
            stdin=stdin, timeout=timeout, allow_nonzero=True,
        )

    def kz_health(self) -> Command:
        return self._coordinator_command("health", "grok-health")

    def prepare_kz_review(self, capability: str, operands: list[str]) -> Command:
        return self._coordinator_command(
            "prepare-review", "prepare-review", capability, *operands, timeout=300,
        )

    def kz_run(
        self,
        capability: str,
        workdir: Path,
        task_id: str,
        attempt: int,
        generation: int,
        prompt: bytes,
    ) -> Command:
        return self._coordinator_command(
            "run", "grok-run", capability, str(workdir), task_id,
            str(attempt), str(generation), stdin=prompt, timeout=2000,
        )

    def kz_terminal_cleanup(
        self,
        task_id: str,
        attempt: int,
        session_id: str,
        worktree: Path,
        status: str,
        capability: str,
    ) -> Command:
        return self._coordinator_command(
            "terminal-cleanup", "terminal-cleanup", capability, task_id,
            str(attempt), session_id, str(worktree), status,
        )

    def kz_cancel(self, task_id: str, session_id: str, capability: str) -> Command:
        return self._coordinator_command("cancel", "cancel-task", capability, task_id, session_id)

    def describe_kz_plan(self, *, task_id: str, workdir: Path) -> Plan:
        return Plan(
            adapter=self.name,
            lane=self.lane,
            # The run capability is minted only after execution_started has
            # committed, so the immutable plan records the health boundary and
            # exact workdir while _drive builds the fenced run command.
            steps=[self.kz_health()],
            notes=[
                f"dedicated grok-{COORDINATOR} UID and server-bound process ancestry",
                "exact-base detached read-only worktree with trusted external result backing",
                "read_file/grep/list_dir only; family actions use the bounded mediation loop",
            ],
        )

    # -- result interpretation -------------------------------------------

    @staticmethod
    def interpret(exit_code: int, stdout: bytes, stderr: bytes) -> tuple[Classification, dict[str, Any] | None]:
        """Structured output first, then the narrow text allowlist."""
        text = stdout.decode("utf-8", "replace")
        errors = stderr.decode("utf-8", "replace")
        structured = parse_structured_output(text)
        classification = classify_output(exit_code, f"{text}\n{errors}", structured)
        return classification, structured

    # -- remote endpoint --------------------------------------------------

    def _remote(self, verb: str, *operands: str, stdin: bytes | None = None, timeout: int = 300) -> Command:
        if self.host not in REMOTE_HOSTS:
            raise AiLinkError("no remote Grok endpoint is declared for the target host")
        return super()._remote(verb, *operands, stdin=stdin, timeout=timeout)

    @staticmethod
    def health_from_endpoint(stdout: bytes) -> Classification:
        """Classify a remote host from what its CLI actually said.

        The endpoint reports `grok models` output verbatim precisely because a
        zero exit code does not mean authenticated.
        """
        import json

        try:
            value = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError("the grok endpoint did not return parseable JSON") from error
        text = f"{value.get('version', '')}\n{value.get('models', '')}"
        return classify_health(int(value.get("models_rc", 0)), text)

    def describe_plan(
        self,
        prompt: str,
        *,
        model: str | None = None,
        task_id: str | None = None,
        attempt: int = 1,
    ) -> Plan:
        if self.host not in REMOTE_HOSTS:
            self._require_local_route()
        if self.host in REMOTE_HOSTS:
            if task_id is None:
                raise AiLinkError("a remote Grok task needs its task id")
            packet = prompt.encode("utf-8")
            payload_sha256 = hashlib.sha256(packet).hexdigest()
            steps: list[Any] = [
                self.remote_health(),
                self.start(
                    task_id,
                    packet,
                    attempt=attempt,
                    payload_sha256=payload_sha256,
                ),
                self.fetch(task_id, attempt, payload_sha256),
            ]
            notes = [
                "the endpoint persists stdout/stderr/final before returning",
                "a dropped connection is recovered with `get`, never by re-running",
                "~/.grok/auth.json is never read, copied or relocated",
            ]
        else:
            steps = [self.version_probe(), self.auth_probe()]
            if self.capabilities is not None:
                steps.append(self.run_task(prompt, model=model))
            notes = [
                "capabilities are negotiated against the version the host reports",
                "auth is probed with an authenticated call, never by reading ~/.grok/auth.json",
            ]
        notes.append("an unrecognised failure is provider_failure, never assumed to be quota")
        return Plan(adapter=self.name, lane=self.lane, steps=steps, notes=notes)
