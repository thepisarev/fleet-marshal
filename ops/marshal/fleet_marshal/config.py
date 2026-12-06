"""Where configuration authority comes from — and where it must not.

An inherited environment variable is attacker input in exactly the scenario this
system exists to survive: a task, a hook or a wrapper can set `AI_LINK_STATE_DIR`
and redirect the ledger to a directory it controls. So the precedence is:

1. the on-disk config file, which must be a regular, single-link, owner-only
   file — this is the production authority;
2. the built-in default;
3. the environment, **only** when the config file explicitly allows it.

Explicit CLI paths remain a development convenience only.  The CLI refuses
them when the installed control backend is the privileged broker, because an
executor must not be able to replace either the state store or the registry.

Point 4 is what keeps the test suite honest: fixtures set environment variables,
and a stock installation says `"trust_environment": false`, so the same code path
that tests exercise is the one that refuses in production.
"""

from __future__ import annotations

import logging
import os
import pwd
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import AiLinkError


STATE_ENV = "AI_LINK_STATE_DIR"
REGISTRY_ENV = "AI_LINK_REGISTRY"

#: The coordinator and its agents use the root-owned system config.
SYSTEM_CONFIG_PATH = Path("/etc/ai-link/config.json")
RUNNER_CONFIG_PATH = Path("/etc/ai-link/runner.json")
#: Published only alongside the per-user owner runtime by its installer.
OWNER_WORKSTATION_MARKER = Path(__file__).resolve().parents[1] / ".owner-workstation"
QUESTION_POLICY_PATH = Path("/etc/ai-link/question-policy.json")
DEFAULT_QUESTION_TTL = 7200


def load_question_ttl() -> int:
    """Load the policy at the ledger's write authority."""
    from .util import read_json_file

    try:
        _assert_trustworthy(QUESTION_POLICY_PATH)
        value = read_json_file(QUESTION_POLICY_PATH)
        if (not isinstance(value, dict) or set(value) != {"question_ttl"}
                or type(value["question_ttl"]) is not int
                or value["question_ttl"] < 1):
            raise AiLinkError("question_ttl must be a positive whole number of seconds")
        return value["question_ttl"]
    except FileNotFoundError:
        return DEFAULT_QUESTION_TTL
    except (OSError, AiLinkError, ValueError, RecursionError):
        logging.getLogger(__name__).warning(
            "Invalid question policy at %s. Using %d seconds.", QUESTION_POLICY_PATH, DEFAULT_QUESTION_TTL,
        )
        return DEFAULT_QUESTION_TTL

USER_CONFIG_PATH = Path.home() / ".config" / "ai-link" / "config.json"
DEFAULT_CONFIG_PATH = USER_CONFIG_PATH
DEFAULT_STATE_DIR = Path.home() / ".local" / "share" / "ai-link"

CONFIG_FIELDS = {
    "schema_version",
    "state_dir",
    "registry",
    "control",
    "owner",
    "client_role",
    "agent",
    "trust_environment",
    "node_state_dir",
}


@dataclass(frozen=True)
class Config:
    state_dir: Path
    #: Where the node lifecycle log lives.
    #:
    #: `state_dir` is deliberately per-client in the split-UID deployment: the
    #: runner has a private writable cache and the agent CLI has another. Node
    #: lifecycle is the opposite — one log for the whole contour, written by the
    #: owner and read by everyone, or a drain would be invisible to the very
    #: scheduler it is supposed to stop. A root-owned config names that one
    #: location; `None` means "the state dir", which is correct for a
    #: single-user workstation and for the test suite.
    node_state_dir: Path | None
    registry: Path | None
    control: dict[str, Any]
    owner: dict[str, Any] | None
    client_role: str | None
    agent: dict[str, Any] | None
    trust_environment: bool
    source: str

    def describe(self) -> dict[str, Any]:
        return {
            "state_dir": str(self.state_dir),
            "node_state_dir": str(self.node_state_dir) if self.node_state_dir else None,
            "registry": str(self.registry) if self.registry else None,
            "control": dict(self.control),
            "owner": dict(self.owner) if self.owner else None,
            "client_role": self.client_role,
            "agent": dict(self.agent) if self.agent else None,
            "trust_environment": self.trust_environment,
            "source": self.source,
        }


def _assert_trustworthy(path: Path) -> None:
    """A config file that anyone else can write is not authority."""
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink config file: {path}")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise AiLinkError(f"config must be a regular file: {path}")
    if info.st_uid not in (os.getuid(), 0):
        # Root-owned is the installed case and is *more* trustworthy than our
        # own UID, not less. Anything else could have been planted.
        raise AiLinkError(
            f"config file is owned by uid {info.st_uid}, which is neither root "
            f"nor the invoking user: {path}"
        )
    if info.st_nlink != 1:
        raise AiLinkError(f"config file has more than one hard link: {path}")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AiLinkError(f"config file is group- or world-writable: {path}")


def config_path() -> Path:
    """Return the service config or the default for a standalone CLI."""
    if _effective_user_name() == "ai-link-runner":
        # The runner has a private writable cache, while the agent-side CLI has
        # another one.  Sharing config.json would either make the scheduler
        # fail at startup or grant it write access to the agent's cache.
        return RUNNER_CONFIG_PATH
    if SYSTEM_CONFIG_PATH.exists():
        return SYSTEM_CONFIG_PATH
    return USER_CONFIG_PATH


def _effective_user_name() -> str:
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


def load_config(path: Path | None = None) -> Config:
    from .util import read_json_file

    # A user config cannot select the workstation role for the system-installed CLI.
    owner_workstation = path is None and OWNER_WORKSTATION_MARKER.is_file()
    if owner_workstation:
        target = USER_CONFIG_PATH
    else:
        target = Path(path) if path else config_path()
    if not target.exists():
        if owner_workstation:
            raise AiLinkError(f"required owner workstation config is missing: {target}")
        if path is None and target == RUNNER_CONFIG_PATH:
            # A production service account must never silently fall back to a
            # HOME/env-selected ledger when its root-owned role config is
            # missing or an install is only partly applied.
            raise AiLinkError(f"required runner config is missing: {target}")
        # No installed config: the built-in default, and the environment is
        # honoured so an isolated test or a deliberate local staging run works.
        # A production install writes the file and turns this off.
        return Config(
            state_dir=_env_state_dir() or DEFAULT_STATE_DIR.resolve(),
            node_state_dir=None,
            registry=_env_registry(),
            control={"backend": "local-ledger"},
            owner=None,
            client_role=None,
            agent=None,
            trust_environment=True,
            source="builtin-default",
        )
    _assert_trustworthy(target)
    value = read_json_file(target)
    if not isinstance(value, dict):
        raise AiLinkError(f"config must be a JSON object: {target}")
    unexpected = set(value) - CONFIG_FIELDS
    if unexpected:
        raise AiLinkError(f"unknown config keys: {', '.join(sorted(unexpected))}")
    if value.get("schema_version") != 1:
        raise AiLinkError("config must declare schema_version 1")
    trust_environment = bool(value.get("trust_environment", False))
    state_dir = value.get("state_dir")
    node_state_dir = value.get("node_state_dir")
    if node_state_dir is not None and (
        not isinstance(node_state_dir, str)
        or not Path(node_state_dir).is_absolute()
        or ".." in Path(node_state_dir).parts
    ):
        raise AiLinkError("config.node_state_dir must be an absolute lexical path without ..")
    registry = value.get("registry")
    control = value.get("control") or {"backend": "local-ledger"}
    owner = value.get("owner")
    client_role = value.get("client_role")
    if client_role is not None and client_role not in {
        "owner", "claude", "codex", "grok", "runner"
    }:
        raise AiLinkError("config.client_role must be owner, claude, codex, grok or runner")
    agent = value.get("agent")
    if agent is not None:
        if not isinstance(agent, dict):
            raise AiLinkError("config.agent must be an object")
        from .agent_client import AgentClient

        # Parsing here makes a root-owned config fail closed at load time.
        AgentClient.from_config(agent)
    if not isinstance(control, dict) or "backend" not in control:
        raise AiLinkError("config.control must be an object with a backend")
    if owner_workstation and (
        client_role != "owner" or owner is None or control.get("backend") != "owner-rpc-only"
    ):
        raise AiLinkError("owner workstation config must declare the owner role and owner-rpc-only backend")
    if owner is not None:
        if not isinstance(owner, dict) or owner.get("backend") != "rpc":
            raise AiLinkError("config.owner must be an object with backend=rpc")
        unexpected_owner = set(owner) - {"backend", "key", "gate", "outbox"}
        if unexpected_owner:
            raise AiLinkError(
                "unknown config.owner keys: " + ", ".join(sorted(unexpected_owner))
            )
        if not owner.get("key"):
            raise AiLinkError("config.owner.key is required for owner RPC")
        if trust_environment:
            raise AiLinkError("owner RPC config must set trust_environment=false")
    if control.get("backend") in {"broker", "agent-only"} and trust_environment:
        raise AiLinkError(
            "an authority-backed config must set trust_environment=false; inherited paths "
            "cannot participate in the privileged control boundary"
        )
    if control.get("backend") in {"broker", "agent-only"} and client_role is None:
        raise AiLinkError("an authority-backed config must declare its root-owned client_role")
    if control.get("backend") == "agent-only" and agent is None:
        raise AiLinkError("an agent-only config must declare its bounded family transport")
    if owner is not None and client_role not in (None, "owner"):
        raise AiLinkError("an owner RPC config cannot declare an agent client_role")
    resolved_state = Path(str(state_dir)).expanduser().resolve() if state_dir else None
    if trust_environment:
        resolved_state = _env_state_dir() or resolved_state
        registry = os.environ.get(REGISTRY_ENV) or registry
    if resolved_state is None:
        resolved_state = DEFAULT_STATE_DIR.resolve()
    return Config(
        state_dir=resolved_state,
        node_state_dir=(
            # Keep the root-owned lexical identity.  On macOS ``resolve()``
            # rewrites /var to /private/var, which makes an exact shared-path
            # proof disagree with the systemd unit even though both names hit
            # the same inode. Installed paths are required absolute above and
            # do not accept ``..`` from an environment.
            Path(str(node_state_dir)).expanduser() if node_state_dir else None
        ),
        registry=Path(str(registry)).expanduser().resolve() if registry else None,
        control=control,
        owner=dict(owner) if owner else None,
        client_role=client_role,
        agent=dict(agent) if agent else None,
        trust_environment=trust_environment,
        source=str(target),
    )


def _env_state_dir() -> Path | None:
    configured = os.environ.get(STATE_ENV)
    return Path(configured).expanduser().resolve() if configured else None


def _env_registry() -> Path | None:
    configured = os.environ.get(REGISTRY_ENV)
    return Path(configured).expanduser().resolve() if configured else None


def configured_state_dir() -> Path:
    return load_config().state_dir


def configured_registry() -> Path | None:
    return load_config().registry
