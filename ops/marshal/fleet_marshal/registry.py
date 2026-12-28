"""Canonical repository registry.

Repository identity is `host + owner/repo`, never the literal remote string:
`https://github.com/o/r.git` and `git@github.com:o/r.git` are the same
repository reached over two safe transports. Every host entry of one registered
repository must resolve to exactly one canonical identity.
"""

from __future__ import annotations

import os
import re
import json
import stat
import sys
import hashlib
import threading
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from .core_profile import CODEX_MAC, COORDINATOR
from .errors import AiLinkError, UsageError
from .util import (
    LEGACY_SCHEMA_VERSION,
    NAME_RE,
    check_name,
    read_json_file,
)


SCP_LIKE_RE = re.compile(r"(?:[^@/:\s]+@)?([^/:\s]+):(.+)")
SUPPORTED_SCHEMES = frozenset({"https", "ssh"})
_COORDINATOR_CLAUDE_PRINCIPAL = f"claude@{COORDINATOR}"
_MAC_CODEX_PRINCIPAL = f"codex@{CODEX_MAC}"
_SOURCE_PRINCIPALS = frozenset({
    _COORDINATOR_CLAUDE_PRINCIPAL, f"grok@{COORDINATOR}", _MAC_CODEX_PRINCIPAL,
})
# Reserve the coordinator's provider accounts as well as the shared services.
_RESERVED_ACCOUNTS = frozenset({
    "root", f"claude-{COORDINATOR}", "claude-ai-link", f"grok-{COORDINATOR}",
    "ai-link-agent", "ai-link-control", "ai-link-runner", "ai-link-owner",
})


def bundled_registry() -> Path:
    return Path(__file__).resolve().parent.parent / "registry.json"


def registry_path() -> Path:
    """The registry is configuration authority, so it follows config precedence.

    An inherited `AI_LINK_REGISTRY` only wins when the installed config says the
    environment may be trusted; a production install says it may not.
    """
    from .config import configured_registry

    return configured_registry() or bundled_registry()


def validate_remote(remote: str, context: str) -> None:
    """Reject every shape that can smuggle a credential into a remote.

    Userinfo is the obvious one. A query string or fragment is the less obvious
    one: `https://github.com/o/r.git?access_token=...` and `#token=...` both
    carry secrets, both would end up in the ledger and in logs, and neither is
    meaningful in a Git remote.
    """
    if not remote or any(char in remote for char in "\r\n\0"):
        raise AiLinkError(f"{context}.remote must be a non-empty single line")
    if len(remote) > 512:
        raise AiLinkError(f"{context}.remote is unreasonably long")
    if "://" in remote:
        parsed = urlsplit(remote)
        if not parsed.scheme or not parsed.netloc:
            raise AiLinkError(f"{context}.remote is not a valid URL")
        if parsed.username is not None or parsed.password is not None:
            raise AiLinkError(f"{context}.remote must not contain credentials")
        if parsed.query or parsed.fragment:
            raise AiLinkError(
                f"{context}.remote must not carry a query string or fragment; "
                "they are a common place for access tokens to hide"
            )
    elif "@" in remote.split(":", 1)[0] and remote.count("@") > 1:
        raise AiLinkError(f"{context}.remote has an ambiguous userinfo section")


def canonical_remote(remote: str, context: str) -> str:
    """Transport-independent `host/owner/repo` identity for a Git remote."""
    validate_remote(remote, context)
    if "://" in remote:
        parsed = urlsplit(remote)
        if parsed.scheme not in SUPPORTED_SCHEMES:
            raise AiLinkError(f"{context}.remote uses an unsupported scheme")
        host = (parsed.hostname or "").lower()
        path = parsed.path
    else:
        match = SCP_LIKE_RE.fullmatch(remote)
        if not match:
            raise AiLinkError(f"{context}.remote is not a supported Git remote")
        host, path = match.group(1).lower(), match.group(2)
    normalized = "/" + path.strip("/").lower()
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    if host != "github.com" or normalized.count("/") != 2:
        raise AiLinkError(f"{context}.remote must identify one GitHub repository")
    return host + normalized.lower()


class Registry:
    def __init__(self, value: dict[str, Any], source: Path) -> None:
        self.source = source
        self.raw = value
        self.repositories: dict[str, dict[str, Any]] = dict(value["repositories"])
        self.aliases: dict[str, str] = dict(value.get("aliases", {}))
        self.agents = value.get("agents", {})
        if not isinstance(self.agents, dict):
            raise AiLinkError("registry.agents must be an object")
        accounts = set()
        for principal, policy in self.agents.items():
            if not isinstance(principal, str) or not principal.startswith("claude@") or principal == _COORDINATOR_CLAUDE_PRINCIPAL:
                raise AiLinkError("remote agent must identify a distinct Claude host")
            check_name(principal.split("@", 1)[1], "remote agent host")
            required = {"account", "transport", "repositories"}
            if not isinstance(policy, dict) or not required <= set(policy) or set(policy) - required - {"source_host", "source_root", "max_concurrent", "repository_patterns", "pro_root", "profiles"}:
                raise AiLinkError("remote agent policy requires account, transport and repositories")
            if type(policy.get("max_concurrent", 3)) is not int or not 1 <= policy.get("max_concurrent", 3) <= 16:
                # One agent may fill the largest lane (inventory MAX_CAPACITY).
                raise AiLinkError("remote agent max_concurrent must be between 1 and 16")
            patterns = policy.get("repository_patterns", [])
            if not isinstance(patterns, list) or any(not isinstance(pattern, str) or not re.fullmatch(
                r"github\.com/[a-z0-9][a-z0-9-]{0,38}/\*", pattern) for pattern in patterns):
                raise AiLinkError("remote repository patterns must name explicit GitHub owners")
            if patterns:
                root = policy.get("pro_root")
                if "source_root" not in policy or not isinstance(root, str) or not root.startswith("/") or root == "/" or any(
                    part in {"", ".", ".."} for part in root.split("/")[1:]):
                    raise AiLinkError("lazy repositories require configured source and macOS node roots")
            if "profiles" in policy:
                from .investigator import PROFILES
                if not isinstance(policy["profiles"], list) or not policy["profiles"] or any(profile not in PROFILES for profile in policy["profiles"]):
                    raise AiLinkError("remote profiles must be a nonempty known profile list")
            if ("source_host" in policy) != ("source_root" in policy):
                raise AiLinkError("remote source requires both host and root")
            if "source_root" in policy:
                root = policy["source_root"]
                if policy["source_host"] != COORDINATOR or not isinstance(root, str) or not root.startswith("/") or any(
                    part in {"", ".", ".."} for part in root.split("/")[1:]
                ) or root == "/":
                    raise AiLinkError("remote source must be a lexical coordinator clone root")
            account = policy["account"]
            if (not isinstance(account, str)
                    or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", account)
                    or account in _RESERVED_ACCOUNTS or account in accounts):
                raise AiLinkError("remote agent account must be distinct from installed owner accounts")
            accounts.add(account)
            repos = policy["repositories"]
            if policy["transport"] != "command" or not isinstance(repos, list) or not (repos or patterns) or any(
                not isinstance(repo, str) or repo not in self.repositories for repo in repos
            ):
                raise AiLinkError("remote agent requires command transport and registered canonical repositories")
        templates = {}
        for policy in self.agents.values():
            for pattern in policy.get("repository_patterns", []):
                roots = (policy["source_root"], policy["pro_root"])
                if any(name.startswith("p-") for name in self.repositories) or templates.setdefault(pattern, roots) != roots:
                    raise AiLinkError("lazy namespace is reserved and matching templates must share clone roots")
        self._identity: dict[str, str] = {}
        for name, repository in self.repositories.items():
            remotes = {
                canonical_remote(location["remote"], f"repository {name}.hosts.{host}")
                for host, location in repository["hosts"].items()
            }
            self._identity[name] = next(iter(remotes))

    def canonical_name(self, repo: str) -> str:
        """Resolve one human-facing alias without ever guessing by path/name."""
        return self.aliases.get(repo, repo)

    def identity(self, repo: str) -> str:
        canonical = self.canonical_name(repo)
        self.repository(canonical)
        return self._identity[canonical]

    def repository(self, repo: str) -> dict[str, Any]:
        canonical = self.canonical_name(repo)
        entry = self.repositories.get(canonical)
        if entry is None:
            raise AiLinkError(f"unknown repository: {repo}")
        return entry

    def host_names(self, repo: str) -> list[str]:
        return sorted(self.repository(repo)["hosts"])

    def host(self, repo: str, host: str) -> dict[str, Any]:
        hosts = self.repository(repo)["hosts"]
        entry = hosts.get(host)
        if entry is None:
            raise AiLinkError(
                f"repository {repo} has no registered host {host!r} "
                f"(registered: {', '.join(sorted(hosts))})"
            )
        return entry

    def cleanup_project(self, state, host: str) -> str:
        """Operand for a terminal Codex cleanup, fenced by the endpoint's attempt identity."""
        self.ensure_packet_repository(state.packet)
        if self.canonical_name(state.repo) in self.repositories:
            return Path(self.host(state.repo, host)["path"]).name
        session = state.session or {}
        if session.get("adapter") == "heavy-codex" and session.get("session_id") == state.task_id:
            project = session.get("workdir", "")
            if isinstance(project, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", project):
                return project
        preflight = state.target_preflight or {}
        if preflight.get("attempt") == state.attempt and preflight.get("target_host") == host:
            project = (preflight.get("receipt") or {}).get("project")
            if isinstance(project, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", project):
                return project
        return state.repo

    def memory_checkout(self, repo: str, host: str) -> Path:
        """Claude's original project path, when it differs from the Git root.

        A project may keep its Claude project memory on an outer workspace
        while the Git repository is nested below it.  This is explicit registry data, never a basename guess.
        """
        location = self.host(repo, host)
        return Path(location.get("memory_path", location["path"]))

    def resolve_source(self, repo: str, *, principal: str, attested_path: str | None = None) -> dict[str, Any]:
        """Resolve logical requester to its configured physical Git authority."""
        repo = self.canonical_name(repo)
        policy = self.agents.get(principal)
        if policy is not None:
            if not self.agent_repository_allowed(principal, repo) or "source_root" not in policy:
                raise AiLinkError("remote repository has no configured source clone")
            location = self.host(repo, policy["source_host"])
            result = {**location, "path": str(Path(policy["source_root"]) / repo),
                      "host": policy["source_host"], "account": policy["account"],
                      "root": policy["source_root"], "principal": principal}
            result.pop("memory_path", None)
        else:
            host = principal.split("@", 1)[-1]
            if principal not in _SOURCE_PRINCIPALS:
                raise AiLinkError("source principal is not configured")
            result = {**self.host(repo, host), "host": host}
        if attested_path is not None and result["path"] != attested_path:
            raise AiLinkError("attested source differs from the configured clone")
        return result

    def remote_repository(self, principal: str, identity_or_name: str) -> str:
        policy = self.agents.get(principal)
        if policy is None:
            raise AiLinkError("remote principal is not configured")
        if identity_or_name.startswith("github.com/"):
            identity = canonical_remote("https://" + identity_or_name, "remote source")
            matches = [name for name in self.repositories if self.identity(name) == identity and self.agent_repository_allowed(principal, name)]
            explicit = [name for name in matches if name in self.raw["repositories"]]
            if explicit:
                matches = explicit
            if len(matches) > 1:
                raise AiLinkError("remote repository identity is not uniquely authorized")
            if matches:
                return matches[0]
            if not self._pattern_allows(policy, identity):
                raise AiLinkError("remote repository identity is outside the configured owners")
            name = self._lazy_name(identity)
            if name in self.repositories:
                raise AiLinkError("lazy repository name collides with a registered project")
            self._hydrate_lazy(policy, identity, name)
            return name
        name = self.canonical_name(identity_or_name)
        if not self.agent_repository_allowed(principal, name):
            raise AiLinkError("repository is outside the configured remote policy")
        return name

    @staticmethod
    def _pattern_allows(policy, identity):
        return any(identity.startswith(pattern[:-1]) and identity[len(pattern) - 1:] not in {"", ".", ".."}
                   for pattern in policy.get("repository_patterns", []))

    def agent_repository_allowed(self, principal, repo):
        policy = self.agents[principal]
        return repo in policy["repositories"] or (repo not in self.raw["repositories"] and
            repo in self._identity and self._pattern_allows(policy, self._identity[repo]))

    @staticmethod
    def _lazy_name(identity):
        """A checkout of this name is created by the node itself on its first task."""
        return "p-" + identity.rsplit("/", 1)[1][:40] + "-" + hashlib.sha256(identity.encode()).hexdigest()[:12]

    def _hydrate_lazy(self, policy, identity, name):
        remote = "https://" + identity + ".git"
        self.repositories[name] = {"hosts": {host: {"path": str(Path(root) / name), "remote": remote}
            for host, root in ((COORDINATOR, policy["source_root"]), (CODEX_MAC, policy["pro_root"]))}}
        self._identity[name] = identity

    def ensure_packet_repository(self, packet):
        """Best-effort replay hydration, never admission or policy enforcement."""
        name, identity = packet.get("repo"), packet.get("repo_identity")
        if not isinstance(name, str) or name in self.repositories or not isinstance(identity, str):
            return
        try:
            if canonical_remote("https://" + identity, "history") != identity or name != self._lazy_name(identity):
                return
        except (AiLinkError, ValueError):
            return
        for policy in self.agents.values():
            if self._pattern_allows(policy, identity):
                self._hydrate_lazy(policy, identity, name)
                return

    def source_for_packet(self, packet: dict[str, Any]) -> dict[str, Any]:
        """Preserve a physical clone through provider-authored descendants."""
        self.ensure_packet_repository(packet)
        path = (packet.get("binding_facts") or {}).get("repo_path")
        submitting_principal = f"{packet.get('source_agent')}@{packet.get('source_host')}"
        for principal, policy in self.agents.items():
            if "source_root" in policy and self.agent_repository_allowed(principal, packet["repo"]):
                source = self.resolve_source(packet["repo"], principal=principal)
                if source["path"] == path:
                    return source
                # Server-derived result follow-ups and their provider-authored
                # descendants keep the exact macOS node source; callers cannot choose
                # binding_facts. Recheck policy even for lazily registered repos.
                if (submitting_principal in {principal, _MAC_CODEX_PRINCIPAL}
                        and packet.get("parent_task_id") and packet.get("target_host") == CODEX_MAC
                        and path == self.host(packet["repo"], CODEX_MAC)["path"]):
                    return {**self.host(packet["repo"], CODEX_MAC), "host": CODEX_MAC}
        principal = submitting_principal
        if principal in self.agents:
            return self.resolve_source(packet["repo"], principal=principal, attested_path=path)
        if packet["repo"] not in self.raw["repositories"]:
            raise AiLinkError("lazy repository source policy was revoked")
        owner = self.host(packet["repo"], COORDINATOR)
        allowed = {None, owner["path"]}
        if principal == _MAC_CODEX_PRINCIPAL and CODEX_MAC in self.host_names(packet["repo"]):
            allowed.add(self.host(packet["repo"], CODEX_MAC)["path"])
        grant = packet.get("delegation_authority")
        if path not in allowed and isinstance(grant, dict) and grant.get("origin") != "owner":
            raise AiLinkError("attested source no longer matches an authorized clone")
        return {**owner, "host": COORDINATOR}

    def admission_source(self, packet: dict[str, Any]) -> dict[str, Any]:
        source = self.source_for_packet(packet)
        if "principal" in source or source["host"] == CODEX_MAC:
            return source
        return self.resolve_source(packet["repo"], principal=f"{packet['source_agent']}@{packet['source_host']}")

    def iter_locations(self) -> Iterator[tuple[str, str, dict[str, Any]]]:
        for repo, repository in sorted(self.repositories.items()):
            for host, location in sorted(repository["hosts"].items()):
                yield repo, host, location

    def locate(self, directory: Path) -> tuple[str, str]:
        """Infer (repo, host) from a directory, refusing every ambiguity.

        A path that matches more than one registered location, or none, is an
        error: guessing across a mismatch is exactly the failure the registry
        exists to prevent.
        """
        try:
            resolved = Path(directory).expanduser().resolve()
        except OSError as error:  # pragma: no cover - resolve rarely raises here
            raise AiLinkError(f"cannot resolve directory: {directory}") from error
        matches: list[tuple[int, str, str]] = []
        for repo, host, location in self.iter_locations():
            root = Path(location["path"])
            try:
                root_resolved = root.resolve()
            except OSError:
                continue
            for candidate in (root, root_resolved):
                if resolved == candidate or candidate in resolved.parents:
                    matches.append((len(candidate.parts), repo, host))
                    break
        if not matches:
            raise UsageError(
                f"{resolved} is not inside a registered repository checkout; "
                "pass --repo and --target-host explicitly"
            )
        deepest = max(match[0] for match in matches)
        best = {(repo, host) for depth, repo, host in matches if depth == deepest}
        if len(best) != 1:
            listed = ", ".join(f"{repo}@{host}" for repo, host in sorted(best))
            raise UsageError(f"{resolved} matches several registered locations: {listed}")
        repo, host = next(iter(best))
        return repo, host


def _authority_json(source: Path) -> Any:
    """Read and validate authority from the same descriptors, not a later stat."""
    opened = []
    try:
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        opened.append(descriptor)
        for component in source.absolute().parts[1:-1]:
            descriptor = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            opened.append(descriptor)
        descriptor = os.open(source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        opened.append(descriptor)
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise AiLinkError("registry authority must be a regular file")
        with os.fdopen(os.dup(descriptor)) as stream:
            value = json.load(stream)
        if isinstance(value, dict) and value.get("agents"):
            for index, fd in enumerate(opened):
                info = os.fstat(fd)
                kind_ok = stat.S_ISREG(info.st_mode) if index == len(opened) - 1 else stat.S_ISDIR(info.st_mode)
                if not kind_ok or info.st_uid != 0 or info.st_mode & 0o022:
                    raise AiLinkError("remote agent registry and parents must be root-owned and non-writable")
        return value
    except (OSError, ValueError) as error:
        raise AiLinkError(f"cannot read registry authority: {error}") from error
    finally:
        for descriptor in reversed(opened):
            os.close(descriptor)


def prepare_control_registry_upgrade(reviewed: Path, current: Path, *, node_hosts=()) -> Registry:
    """Keep agent policy and enrolled Linux checkouts in the reviewed host map.

    Run before installer mutations. NOFOLLOW authority loading also covers
    dangling symlinks; an absent policy is the ordinary first-install case.
    """
    import grp
    import pwd

    incoming = load_registry(reviewed)
    if os.path.lexists(current):
        installed = load_registry(current, require_authority=True)
        repositories = {name: {"hosts": dict(entry["hosts"])}
                        for name, entry in incoming.repositories.items()}
        node_hosts = frozenset(node_hosts)
        for name, entry in installed.repositories.items():
            # A project added with `marshal repo add` exists only here: keep its
            # source checkout together with its nodes.
            added = name not in repositories and not node_hosts.isdisjoint(entry["hosts"])
            for host, location in entry["hosts"].items():
                if host in node_hosts or added:
                    repositories.setdefault(name, {"hosts": {}})["hosts"].setdefault(host, location)
        incoming = parse_registry({**incoming.raw, "repositories": repositories,
                                   "agents": installed.raw.get("agents", {})}, reviewed)
    for policy in incoming.agents.values():
        try:
            account = pwd.getpwnam(policy["account"])
            primary_group = grp.getgrgid(account.pw_gid).gr_name
        except KeyError as error:
            raise AiLinkError("configured remote account/group must already exist") from error
        if account.pw_uid == 0 or primary_group in {"ai-link-control", "ai-link-control-client", "ai-link"}:
            raise AiLinkError("remote account must be nonroot without a raw control/CAS primary group")
    return incoming


def load_registry(path: Path | None = None, *, require_authority: bool = False) -> Registry:
    source = path or registry_path()
    value = _authority_json(source) if require_authority else read_json_file(source)
    return parse_registry(value, source)


class LiveRegistry:
    """The registry of a long-running service: a project added to the file is served at once.

    A file that cannot be read or parsed leaves the last good one in force. The
    agents section is authority fixed at start, so a change there waits for a restart.
    """

    def __init__(self, path: Path, *, require_authority: bool = False) -> None:
        self._path, self._require_authority = path, require_authority
        self._lock = threading.Lock()
        self._seen = self._signature()
        self._current = load_registry(path, require_authority=require_authority)

    def _signature(self) -> tuple[int, ...] | None:
        try:
            info = os.stat(self._path)
        except OSError:
            return None
        return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size

    def _follow(self) -> Registry:
        if self._signature() != self._seen:
            with self._lock:
                seen = self._signature()
                if seen != self._seen:
                    self._seen = seen
                    try:
                        fresh = load_registry(self._path, require_authority=self._require_authority)
                        if fresh.agents != self._current.agents:
                            raise AiLinkError("registry.agents changed; restart the services to apply it")
                        self._current = fresh
                    except (AiLinkError, OSError, ValueError) as error:
                        print(f"registry kept unchanged: {error}", file=sys.stderr, flush=True)
        return self._current

    def __getattr__(self, name: str) -> Any:
        return getattr(self._follow(), name)


def parse_registry(value: object, source: Path) -> Registry:
    if not isinstance(value, dict) or value.get("schema_version") != LEGACY_SCHEMA_VERSION:
        raise AiLinkError("registry must be an object with schema_version=1")
    repositories = value.get("repositories")
    if not isinstance(repositories, dict) or not repositories:
        raise AiLinkError("registry.repositories must be a non-empty object")
    for name, repository in repositories.items():
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise AiLinkError(f"invalid canonical repository name: {name!r}")
        if not isinstance(repository, dict) or set(repository) != {"hosts"}:
            raise AiLinkError(f"repository {name} must be an object with only 'hosts'")
        hosts = repository["hosts"]
        if not isinstance(hosts, dict) or not hosts:
            raise AiLinkError(f"repository {name}.hosts must be a non-empty object")
        remotes: set[str] = set()
        for host, location in hosts.items():
            context = f"repository {name}.hosts.{host}"
            check_name(host, f"host name in repository {name}")
            if not isinstance(location, dict) or not set(location).issubset(
                {"path", "remote", "memory_path", "source_pack_agents"}
            ) or not {"path", "remote"}.issubset(location):
                raise AiLinkError(
                    f"{context} must declare path and remote, with optional memory_path and source_pack_agents"
                )
            agents = location.get("source_pack_agents", [])
            if (not isinstance(agents, list)
                    or any(agent not in ("claude", "codex") for agent in agents)
                    or len(set(agents)) != len(agents)):
                raise AiLinkError(f"{context}.source_pack_agents must list distinct Linux executors")
            raw_path = location["path"]
            remote = location["remote"]
            if not isinstance(raw_path, str) or not Path(raw_path).is_absolute():
                raise AiLinkError(f"{context}.path must be absolute")
            if ".." in Path(raw_path).parts or str(Path(raw_path)) != raw_path:
                raise AiLinkError(f"{context}.path must be normalized")
            memory_path = location.get("memory_path")
            if memory_path is not None:
                if not isinstance(memory_path, str) or not Path(memory_path).is_absolute():
                    raise AiLinkError(f"{context}.memory_path must be absolute")
                if ".." in Path(memory_path).parts or str(Path(memory_path)) != memory_path:
                    raise AiLinkError(f"{context}.memory_path must be normalized")
            if not isinstance(remote, str):
                raise AiLinkError(f"{context}.remote must be a string")
            remotes.add(canonical_remote(remote, context))
        if len(remotes) != 1:
            raise AiLinkError(f"repository {name} hosts must declare one matching remote")
    aliases = value.get("aliases", {})
    if not isinstance(aliases, dict):
        raise AiLinkError("registry.aliases must be an object")
    for alias, canonical in aliases.items():
        if not isinstance(alias, str) or not NAME_RE.fullmatch(alias):
            raise AiLinkError(f"invalid repository alias: {alias!r}")
        if alias in repositories:
            raise AiLinkError(f"repository alias collides with a canonical name: {alias}")
        if not isinstance(canonical, str) or canonical not in repositories:
            raise AiLinkError(
                f"repository alias {alias!r} points to unknown canonical repository {canonical!r}"
            )
    return Registry(value, source)
