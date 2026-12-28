"""Route coordinator tasks to a Codex endpoint.

Read-only requests (`ask`, `review`) may use `heavy review` when
the route is authorized. Durable tasks, including `implement`, use
`ai-link-remote` to reach the `ai-link-codex-task` forced-command endpoint.

The durable endpoint writes stdout, stderr, the final message, the commit and
the diff to disk before returning so `get` can recover them after a disconnect.

Neither path can express an arbitrary command. `ai-link-remote` validates every
operand against its kind, and the endpoint accepts a fixed verb vocabulary with
the packet on stdin.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any

from ..host_git import NAMED_LINUX_IMPORT_RECEIVE_TIMEOUT, PRO_IMPORT_TIMEOUT
from ..base_import import MAX_IMPORT_BYTES
from ..core_profile import CODEX_MAC
from ..delegation import MAC_CODEX, changed_paths_within_scope
from ..errors import AiLinkError
from ..events import TARGETED_TEST_POLICY
from ..investigator import (
    CODEX_PROFILES, LEGACY_MODELS, PROFILES, READ_PROFILES, WRITE_PROFILES,
    is_astra, validate_model,
)
from ..execution_routes import LEGACY_ENDPOINTS, assert_servable, node_protocol, transport_for
from ..lanes import lane_for
from ..node_contract import CLAUDE_MODEL, CLAUDE_PROFILES, valid_claude_model
from ..resultfile import MAX_CHANGED_PATHS
from ..result_transfer import MAX_CHUNK_BYTES, MAX_MANIFEST_BYTES
from ..util import SHA_RE, TASK_ID_RE, canonical_json, hash_object
from .base import Command, CommandOutcome, FileInput, FileOutput, Plan, build_command


HEAVY_BIN = "heavy"
REMOTE_BIN = "ai-link-remote"
ALLOWED = frozenset({"review", "status", "workers"})
FORBIDDEN = frozenset({"stop", "reset", "logs"})
REMOTE_ALLOWED = frozenset(
    {
        "health",
        "preflight",
        "prepare",
        "import-base",
        "export-base",
        "restore",
        "start",
        "status",
        "get",
        "manifest",
        "chunk",
        "cancel",
        "cleanup",
        "dot-send",
        "dot-poll",
    }
)
REMOTE_FORBIDDEN = frozenset({"exec", "shell", "run", "ssh", "scp", "rsync"})
PAYLOAD_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ACCEPTANCE_BINDING_FIELDS = (
    "endpoint",
    "node_id",
    "instance_id",
    "lane",
    "profile",
    "target_agent",
    "inventory_generation",
    "route_generation",
    "node_authority_epoch",
)
LEGACY_CODEX_ENDPOINT = LEGACY_ENDPOINTS[MAC_CODEX]
MANAGED_LAUNCH_KIND = "ai-link-managed-launch"
MANAGED_LAUNCH_SCHEMA_VERSION = 1
SPARK_EXECUTION_PROFILE = "spark-apply-v1"
INVESTIGATE_EXECUTION_PROFILE = "investigate-readonly"
ASTRA_EXECUTION_PROFILE = "astra-investigate-v1"
ASTRA_APPLY_PROFILE = "astra-apply-v1"
SPARK_MODEL_RECEIPT = "gpt-5.3-codex-spark"
ASTRA_MODEL_RECEIPT = LEGACY_MODELS[ASTRA_EXECUTION_PROFILE]
# Compatibility export for consumers inspecting the pinned legacy profiles.
ASTRA_MODELS = frozenset(m for m in LEGACY_MODELS.values() if is_astra(m))
EXACT_MODEL_PROFILES = frozenset({SPARK_EXECUTION_PROFILE, *LEGACY_MODELS, *CODEX_PROFILES})
SOL_MODEL_RECEIPT = "gpt-5.6-sol"


def profile_operands(execution_profile: str, model: str | None, provider: str = "codex") -> list[str]:
    """Keep legacy argv byte-identical and bind exact IDs on generic profiles."""
    if execution_profile not in PROFILES:
        raise AiLinkError("unsupported Codex execution profile")
    if provider == "claude":
        if execution_profile not in CLAUDE_PROFILES or (model is not None and not valid_claude_model(model)):
            raise AiLinkError("Codex model selectors cannot be used on Claude lanes")
        # The exact Claude model is a signed claim. Opus keeps the legacy wire format.
        return [] if execution_profile == "packet-review" else [execution_profile]
    if valid_claude_model(model):
        raise AiLinkError("Claude model selectors require a Claude node lane")
    validate_model(execution_profile, model)
    if model is not None:
        return [execution_profile, model]
    return [] if execution_profile == "packet-review" else [execution_profile]


def expected_model(execution_profile: str, model: str | None = None) -> str:
    validate_model(execution_profile, model)
    if model is not None:
        return model
    if execution_profile == SPARK_EXECUTION_PROFILE:
        return SPARK_MODEL_RECEIPT
    return LEGACY_MODELS.get(execution_profile, SOL_MODEL_RECEIPT)


def astra_feature(execution_profile: str, model: str | None = None) -> str | None:
    """All Astra generations require their role-specific endpoint gate."""
    if not is_astra(expected_model(execution_profile, model)):
        return None
    return "astra_apply" if execution_profile in WRITE_PROFILES else "astra_investigate"


def _verify_model(
    receipt: dict[str, Any], execution_profile: str, noun: str,
    provider: str = "codex", model: str | None = None,
) -> None:
    actual = receipt.get("model")
    if provider == "claude":
        if execution_profile not in CLAUDE_PROFILES or actual != (model or CLAUDE_MODEL):
            raise AiLinkError(f"the Claude {noun} returned a different model")
        return
    expected = expected_model(execution_profile, model)
    if (execution_profile in EXACT_MODEL_PROFILES or actual is not None) and actual != expected:
        raise AiLinkError(f"the Codex {noun} returned a different fixed model")


class NodeAgentAdapter:
    """Bind each adapter instance to an installed Codex endpoint.

    The endpoint from the claim selects the root-owned gate in
    `ai-link-remote`. The default preserves routing for callers that omit
    the endpoint.
    """

    name = "heavy-codex"
    lane = MAC_CODEX

    def __init__(self, provider: str, endpoint: str, mode: str | None = None) -> None:
        record = assert_servable(transport_for(endpoint))
        if (record.target_agent != provider or record.transport != "ssh"
                or not node_protocol(provider, record.protocol)):
            raise AiLinkError(
                f"endpoint {endpoint!r} reaches {record.target_agent} with protocol "
                f"{record.protocol!r}; no node adapter for requested provider {provider!r}"
            )
        if not record.modes or mode is not None and mode not in record.modes:
            raise AiLinkError(f"endpoint {endpoint!r} does not serve mode {mode!r}")
        self.provider = provider
        if provider != "codex":
            self.name = provider
            self.lane = lane_for(provider, record.host_token)
        self.endpoint = record.endpoint
        #: The legacy host word, still carried because the signed capability and
        #: the far-side verifier bind it.  It is derived from the endpoint, never
        #: chosen: two endpoints may reach the same host token, and no caller can
        #: choose a host token that no endpoint reaches.
        self.host = record.host_token
        self.transport = record

    @classmethod
    def for_route(cls, route, mode: str | None = None) -> "NodeAgentAdapter":
        """Build the adapter the authority's route binding names."""
        if route.target_agent == "codex":
            return CodexProAdapter(route.endpoint, mode=mode)
        return cls(route.target_agent, route.endpoint, mode)

    # -- read-only quick path ---------------------------------------------

    def probe_workers(self) -> Command:
        return build_command(
            "probe-workers",
            [HEAVY_BIN, "workers"],
            verb="workers",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            timeout=60,
            allow_nonzero=True,
        )

    def request_review(self, packet: bytes) -> Command:
        """`heavy review` with the packet on stdin, for a quick read-only answer."""
        return build_command(
            "codex-review",
            [HEAVY_BIN, "review"],
            verb="review",
            allowlist=ALLOWED,
            forbidden=FORBIDDEN,
            stdin=packet,
            timeout=1800,
            allow_nonzero=True,
        )

    # -- durable path -----------------------------------------------------

    def health(self) -> Command:
        return build_command(
            "codex-health",
            [REMOTE_BIN, self.provider, self.endpoint, "health"],
            verb="health",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            timeout=90,
            allow_nonzero=True,
        )

    def prepare_worktree(
        self,
        project: str,
        task_id: str,
        attempt: int,
        packet_sha256: str,
        base_sha: str,
    ) -> Command:
        """Create the isolated worktree on Pro at the exact approved base."""
        self._check(project, task_id, attempt, packet_sha256)
        if not SHA_RE.fullmatch(base_sha):
            raise AiLinkError("base sha must be a full hex commit id")
        return build_command(
            "codex-prepare",
            [
                REMOTE_BIN,
                self.provider,
                self.endpoint,
                "prepare",
                project,
                task_id,
                str(attempt),
                packet_sha256,
                base_sha.lower(),
            ],
            verb="prepare",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            timeout=300,
            allow_nonzero=self.host == CODEX_MAC,
        )

    def preflight_submission(
        self,
        project: str,
        task_id: str,
        attempt: int,
        payload_sha256: str,
        base_sha: str,
        mode: str,
        scope_sha256: str,
        repo_identity: str,
        execution_profile: str = "packet-review",
        model: str | None = None,
    ) -> Command:
        """Read-only proof that the exact Pro target can accept this attempt."""
        self._check(project, task_id, attempt, payload_sha256)
        if not SHA_RE.fullmatch(base_sha):
            raise AiLinkError("base sha must be a full hex commit id")
        if mode not in {"ask", "review", "implement", "audit"}:
            raise AiLinkError("unsupported target preflight mode")
        if not PAYLOAD_SHA_RE.fullmatch(scope_sha256):
            raise AiLinkError("scope sha must be 64 lowercase hex characters")
        if not re.fullmatch(r"github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_identity):
            raise AiLinkError("repository identity is not canonical")
        return build_command(
            "codex-target-preflight",
            [
                REMOTE_BIN,
                self.provider,
                self.endpoint,
                "preflight",
                project,
                task_id,
                str(attempt),
                payload_sha256,
                base_sha.lower(),
                mode,
                scope_sha256,
                repo_identity,
                *profile_operands(execution_profile, model, self.provider),
            ],
            verb="preflight",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            timeout=180,
            allow_nonzero=True,
        )

    def import_base(
        self,
        project: str,
        task_id: str,
        attempt: int,
        packet_sha256: str,
        base_sha: str,
        repo_identity: str,
        pack: FileInput,
        *,
        have_sha: str | None = None,
    ) -> Command:
        """Deliver exact approved Git objects without moving the Pro checkout."""
        self._check(project, task_id, attempt, packet_sha256)
        if not SHA_RE.fullmatch(base_sha):
            raise AiLinkError("base sha must be a full hex commit id")
        if have_sha is not None and not SHA_RE.fullmatch(have_sha):
            raise AiLinkError("have sha must be a full hex commit id")
        if not re.fullmatch(r"github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_identity):
            raise AiLinkError("repository identity is not canonical")
        if not 0 < pack.bytes <= MAX_IMPORT_BYTES:
            raise AiLinkError("pack byte count is outside the import bound")
        if not PAYLOAD_SHA_RE.fullmatch(pack.sha256):
            raise AiLinkError("pack sha must be 64 lowercase hex characters")
        return build_command(
            "codex-import-base",
            [
                REMOTE_BIN,
                self.provider,
                self.endpoint,
                "import-base",
                project,
                task_id,
                str(attempt),
                packet_sha256,
                base_sha.lower(),
                repo_identity,
                *([have_sha.lower()] if have_sha is not None else []),
                str(pack.bytes),
                pack.sha256,
            ],
            verb="import-base",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            stdin_file=pack,
            timeout=(PRO_IMPORT_TIMEOUT + 120 if "codex-darwin" in self.transport.profiles
                     else NAMED_LINUX_IMPORT_RECEIVE_TIMEOUT),
            allow_nonzero=True,
        )

    def export_base(
        self,
        project: str,
        task_id: str,
        attempt: int,
        packet_sha256: str,
        base_sha: str,
        repo_identity: str,
        output: FileOutput,
    ) -> Command:
        """Stream one exact commit closure into the coordinator's runner spool."""
        self._check(project, task_id, attempt, packet_sha256)
        if not SHA_RE.fullmatch(base_sha):
            raise AiLinkError("base sha must be a full hex commit id")
        if not re.fullmatch(r"github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_identity):
            raise AiLinkError("repository identity is not canonical")
        return build_command(
            "codex-export-base",
            [
                REMOTE_BIN, self.provider, self.endpoint, "export-base",
                project, task_id, str(attempt), packet_sha256,
                base_sha.lower(), repo_identity,
            ],
            verb="export-base",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            stdout_file=output,
            timeout=1800,
            allow_nonzero=True,
        )

    def restore_bundle(
        self,
        project: str,
        task_id: str,
        attempt: int,
        payload_sha256: str,
        bundle: bytes,
        *,
        archive_sha256: str,
        bundle_sha256: str,
        bundle_document_sha256: str,
    ) -> Command:
        """Carry uncommitted work into the prepared worktree, and only there."""
        self._check(project, task_id, attempt, payload_sha256)
        for field, value in (
            ("archive sha", archive_sha256),
            ("bundle sha", bundle_sha256),
            ("bundle document sha", bundle_document_sha256),
        ):
            if not PAYLOAD_SHA_RE.fullmatch(value):
                raise AiLinkError(f"{field} must be 64 lowercase hex characters")
        if hashlib.sha256(bundle).hexdigest() != bundle_document_sha256:
            raise AiLinkError("bundle document sha does not match bundle bytes")
        return build_command(
            "codex-restore",
            [
                REMOTE_BIN,
                self.provider,
                self.endpoint,
                "restore",
                project,
                task_id,
                str(attempt),
                payload_sha256,
                archive_sha256,
                bundle_sha256,
                bundle_document_sha256,
            ],
            verb="restore",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            stdin=bundle,
            timeout=600,
        )

    def start(
        self,
        project: str,
        task_id: str,
        packet: bytes,
        *,
        attempt: int,
        payload_sha256: str,
        write: bool,
        base_sha: str | None = None,
        agent_capability: bytes | None = None,
        execution_profile: str = "packet-review",
        model: str | None = None,
        test_policy: str | None = None,
    ) -> Command:
        self._check(project, task_id, attempt, payload_sha256)
        # The authority carries this start parameter in the signed capability.
        # Keeping argv fixed lets the existing pinned transports relay it.
        if test_policy is not None and (
            test_policy != TARGETED_TEST_POLICY or not write or execution_profile == SPARK_EXECUTION_PROFILE
        ):
            raise AiLinkError("targeted test policy requires a non-Spark writing Codex start")
        launch = self.launch_payload(
            packet,
            task_id=task_id,
            attempt=attempt,
            agent_capability=agent_capability,
        )
        if hashlib.sha256(launch).hexdigest() != payload_sha256:
            raise AiLinkError("payload sha does not match the Codex packet bytes")
        argv = [
            REMOTE_BIN,
            self.provider,
            self.endpoint,
            "start",
            project,
            task_id,
            str(attempt),
            payload_sha256,
        ]
        if write:
            argv.append("--write")
        else:
            if not isinstance(base_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", base_sha):
                raise AiLinkError("read-only Codex start needs the exact base commit")
            argv += ["--read-only-base", base_sha]
        if execution_profile in WRITE_PROFILES and not write:
            raise AiLinkError("apply profile requires a writing Codex start")
        if execution_profile in READ_PROFILES and write:
            raise AiLinkError(f"{execution_profile} requires a read-only Codex start")
        argv.extend(profile_operands(execution_profile, model, self.provider))
        return build_command(
            "codex-start",
            argv,
            verb="start",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            stdin=launch,
            timeout=3000,
            allow_nonzero=True,
        )

    @staticmethod
    def launch_payload(
        packet: bytes,
        *,
        task_id: str,
        attempt: int,
        agent_capability: bytes | None,
    ) -> bytes:
        """Bind provider prompt and family token into the signed start bytes.

        Legacy tasks without inherited authority retain their byte-identical
        packet.  New managed tasks cross the existing remote-capability boundary
        as one canonical envelope whose SHA-256 is already the start/status/get
        identity; the family bearer is never added to immutable task data.
        """
        if agent_capability is None:
            return packet
        if not isinstance(agent_capability, bytes) or not 0 < len(agent_capability) <= 16 * 1024:
            raise AiLinkError("managed agent capability is not bounded bytes")
        return canonical_json(
            {
                "schema_version": MANAGED_LAUNCH_SCHEMA_VERSION,
                "kind": MANAGED_LAUNCH_KIND,
                "task_id": task_id,
                "attempt": attempt,
                "prompt": {
                    "encoding": "base64",
                    "bytes": len(packet),
                    "sha256": hashlib.sha256(packet).hexdigest(),
                    "body": base64.b64encode(packet).decode("ascii"),
                },
                "agent_capability": base64.b64encode(agent_capability).decode("ascii"),
                "agent_capability_sha256": hashlib.sha256(agent_capability).hexdigest(),
            }
        )

    def dot(self, project, task_id, attempt, digest, *, payload=None) -> Command:
        self._check(project, task_id, attempt, digest)
        verb = "dot-poll" if payload is None else "dot-send"
        return build_command(
            verb, [REMOTE_BIN, self.provider, self.endpoint, verb,
                   project, task_id, str(attempt), digest],
            verb=verb, allowlist=REMOTE_ALLOWED, forbidden=REMOTE_FORBIDDEN,
            stdin=payload, timeout=40, allow_nonzero=True,
        )

    def fetch_manifest(
        self, project: str, task_id: str, attempt: int, payload_sha256: str,
        generation: int = 1,
    ) -> Command:
        """Fetch only the bounded terminal manifest, never provider logs."""
        self._check(project, task_id, attempt, payload_sha256)
        if not isinstance(generation, int) or isinstance(generation, bool) or not 1 <= generation <= 99:
            raise AiLinkError("result generation is outside its bounded range")
        return build_command(
            "codex-get",
            [
                REMOTE_BIN, self.provider, self.endpoint, "manifest", project, task_id,
                str(attempt), payload_sha256, str(generation),
            ],
            verb="manifest",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            timeout=300,
            allow_nonzero=True,
        )

    # The signed manifest verb doubles as a state-or-result request on v1
    # endpoints. A nonterminal reply keeps legacy EX_UNAVAILABLE semantics.
    state_or_result = fetch_manifest

    @classmethod
    def versioned_poll_status(cls, outcome: CommandOutcome) -> dict[str, Any] | None:
        if outcome.exit_code != 69 or not 0 < len(outcome.stdout) <= MAX_MANIFEST_BYTES:
            return None
        try:
            document = cls.parse_endpoint_json(outcome.stdout, "codex poll status")
        except (AiLinkError, RecursionError):
            return None
        version = document.get("poll_protocol_version")
        return document if type(version) is int and version == 1 else None

    def fetch_chunk(
        self, project: str, task_id: str, attempt: int, payload_sha256: str,
        generation: int, name: str, offset: int, length: int,
    ) -> Command:
        """Retrieve one bounded byte range named by a verified manifest."""
        self._check(project, task_id, attempt, payload_sha256)
        if name not in {"meta", "final", "patch", "agent_result"}:
            raise AiLinkError("unsupported endpoint result file")
        if (
            not 1 <= generation <= 99
            or type(offset) is not int or offset < 0
            or (name != "patch" and offset > 64 * 1024 * 1024)
            or not 1 <= length <= MAX_CHUNK_BYTES
        ):
            raise AiLinkError("result chunk range is outside its bound")
        return build_command(
            "codex-result-chunk",
            [REMOTE_BIN, self.provider, self.endpoint, "chunk", project, task_id, str(attempt),
             payload_sha256, str(generation), name, str(offset), str(length)],
            verb="chunk", allowlist=REMOTE_ALLOWED, forbidden=REMOTE_FORBIDDEN,
            timeout=300, allow_nonzero=True,
        )

    def status(
        self, project: str, task_id: str, attempt: int, payload_sha256: str
    ) -> Command:
        """Ask the endpoint whether an accepted detached task still exists."""
        self._check(project, task_id, attempt, payload_sha256)
        return build_command(
            "codex-status",
            [
                REMOTE_BIN, self.provider, self.endpoint, "status", project, task_id,
                str(attempt), payload_sha256,
            ],
            verb="status",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            timeout=120,
            allow_nonzero=True,
        )

    def cancel(
        self, project: str, task_id: str, attempt: int, payload_sha256: str
    ) -> Command:
        self._check(project, task_id, attempt, payload_sha256)
        return build_command(
            "codex-cancel",
            [
                REMOTE_BIN, self.provider, self.endpoint, "cancel", project, task_id,
                str(attempt), payload_sha256,
            ],
            verb="cancel",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            timeout=120,
            allow_nonzero=True,
        )

    def cleanup(
        self, project: str, task_id: str, attempt: int, payload_sha256: str
    ) -> Command:
        """Remove the worktree. The task branch and its commits are owner data."""
        self._check(project, task_id, attempt, payload_sha256)
        return build_command(
            "codex-cleanup",
            [
                REMOTE_BIN, self.provider, self.endpoint, "cleanup", project, task_id,
                str(attempt), payload_sha256,
            ],
            verb="cleanup",
            allowlist=REMOTE_ALLOWED,
            forbidden=REMOTE_FORBIDDEN,
            timeout=300,
            allow_nonzero=True,
        )

    # -- results ----------------------------------------------------------

    @staticmethod
    def parse_endpoint_json(stdout: bytes, what: str) -> dict[str, Any]:
        try:
            value = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise AiLinkError(f"{what} did not return parseable JSON") from error
        if not isinstance(value, dict):
            raise AiLinkError(f"{what} did not return a JSON object")
        return value

    def verify_endpoint_identity(
        self,
        meta: dict[str, Any],
        *,
        task_id: str,
        attempt: int,
        payload_sha256: str,
        execution_profile: str = "packet-review",
        model: str | None = None,
    ) -> dict[str, Any]:
        """Bind a fetched result to the exact accepted remote execution."""
        self._check("identity-check", task_id, attempt, payload_sha256)
        if meta.get("task_id") != task_id:
            raise AiLinkError("the Codex endpoint returned a different task id")
        if meta.get("attempt") != attempt:
            raise AiLinkError("the Codex endpoint returned a different attempt")
        if meta.get("payload_sha256") != payload_sha256:
            raise AiLinkError("the Codex endpoint returned a different payload sha")
        token = meta.get("acceptance_token")
        if not isinstance(token, str) or not PAYLOAD_SHA_RE.fullmatch(token):
            raise AiLinkError("the Codex endpoint returned no valid acceptance token")
        if execution_profile != "packet-review":
            if meta.get("execution_profile") != execution_profile:
                raise AiLinkError("the Codex endpoint returned a different execution profile")
        _verify_model(meta, execution_profile, "endpoint", self.provider, model)
        return meta

    def verify_acceptance_document(
        self,
        document: dict[str, Any],
        *,
        task_id: str,
        project: str,
        attempt: int,
        payload_sha256: str,
        mode: str,
        plan_sha256: str,
        lease: dict[str, Any] | None,
        execution_profile: str = "packet-review",
        model: str | None = None,
        test_policy: str | None = None,
    ) -> dict[str, Any]:
        """Prove that an endpoint answer belongs to this exact execution.

        `running` is only a status word.  The nested acceptance is the proof:
        it binds task/attempt/payload, the immutable execution plan, the
        capability JTI and lease fence, and every route/node field the signed
        capability exposed to the endpoint.
        """
        receipt: Any = document
        if document.get("state") not in {"accepted"}:
            receipt = document.get("acceptance")
        if not isinstance(receipt, dict):
            meta = document.get("meta")
            receipt = meta.get("acceptance") if isinstance(meta, dict) else None
        if not isinstance(receipt, dict) or receipt.get("state") != "accepted":
            raise AiLinkError("the Codex endpoint returned no bound acceptance receipt")
        exact = {
            "task_id": task_id,
            "project": project,
            "attempt": attempt,
            "payload_sha256": payload_sha256,
            "mode": mode,
        }
        for field, expected in exact.items():
            if receipt.get(field) != expected:
                raise AiLinkError(
                    f"the Codex acceptance returned a different {field.replace('_', ' ')}"
                )
        if execution_profile != "packet-review":
            if receipt.get("execution_profile") != execution_profile:
                raise AiLinkError("the Codex acceptance returned a different execution profile")
        _verify_model(receipt, execution_profile, "acceptance", self.provider, model)
        token = receipt.get("acceptance_token")
        if not isinstance(token, str) or not PAYLOAD_SHA_RE.fullmatch(token):
            raise AiLinkError("the Codex acceptance has no valid endpoint token")
        capability = receipt.get("capability")
        if not isinstance(capability, dict):
            raise AiLinkError("the Codex acceptance has no capability binding")
        if capability.get("test_policy") != test_policy:
            raise AiLinkError("the Codex acceptance returned a different test policy")
        for field in ("jti", "token_sha256"):
            value = capability.get(field)
            if not isinstance(value, str) or not PAYLOAD_SHA_RE.fullmatch(value):
                raise AiLinkError(f"the Codex acceptance has no valid capability {field}")
        expected_lease = (
            (str(lease["lease_id"]), str(lease["lease_owner"]))
            if lease is not None
            else (None, None)
        )
        if (capability.get("lease_id"), capability.get("lease_owner")) != expected_lease:
            raise AiLinkError("the Codex acceptance belongs to a different lease fence")

        actual_binding = {
            field: capability.get(field) for field in ACCEPTANCE_BINDING_FIELDS
        }
        actual_plan_sha256 = self.acceptance_plan_sha256(
            project=project,
            task_id=task_id,
            attempt=attempt,
            payload_sha256=payload_sha256,
            mode=mode,
            execution_binding=actual_binding,
            execution_profile=execution_profile,
            model=model,
            test_policy=test_policy,
        )
        if receipt.get("plan_sha256") != actual_plan_sha256:
            raise AiLinkError("the Codex acceptance plan identity is not exact")
        if receipt.get("plan_sha256") != plan_sha256:
            raise AiLinkError("the Codex acceptance belongs to a different route or node")
        return receipt

    @staticmethod
    def acceptance_plan_sha256(
        *,
        project: str,
        task_id: str,
        attempt: int,
        payload_sha256: str,
        mode: str,
        execution_binding: dict[str, Any],
        execution_profile: str = "packet-review",
        model: str | None = None,
        test_policy: str | None = None,
    ) -> str:
        """Hash the exact endpoint plan before the remote boundary is crossed."""
        binding = {
            field: execution_binding.get(field) for field in ACCEPTANCE_BINDING_FIELDS
        }
        plan = {
            "provider": execution_binding.get("target_agent") or "codex",
            "project": project,
            "task_id": task_id,
            "attempt": attempt,
            "payload_sha256": payload_sha256,
            "mode": mode,
            "binding": binding,
        }
        if execution_profile != "packet-review":
            plan["execution_profile"] = execution_profile
        if plan["provider"] == "claude":
            if model not in (None, CLAUDE_MODEL):
                plan["model"] = model
        elif execution_profile in EXACT_MODEL_PROFILES or model is not None:
            plan["model"] = expected_model(execution_profile, model)
        if test_policy is not None:
            plan["test_policy"] = test_policy
        return hash_object(plan)

    @classmethod
    def verify_write_result(
        cls, meta: dict[str, Any], *, base_sha: str, scope: list[str] | None = None,
    ) -> dict[str, Any]:
        """Refuse a writing result the endpoint could not vouch for."""
        if meta.get("mode") != "write":
            raise AiLinkError("expected a writing result from the Codex endpoint")
        if meta.get("base") != base_sha:
            raise AiLinkError(
                f"the endpoint worked from base {meta.get('base')!r}, not the "
                f"approved {base_sha!r}"
            )
        if not meta.get("base_is_ancestor"):
            raise AiLinkError("the returned commit does not descend from the approved base")
        if meta.get("worktree_dirty"):
            raise AiLinkError(
                "the task worktree still has uncommitted changes; the result is "
                "not a complete commit"
            )
        required_true = {
            "branch_matches": "the endpoint task branch does not name the returned commit",
            "single_non_merge_commit": "the endpoint did not return exactly one non-merge commit",
            "exact_base_parent": "the returned commit does not have the approved base as its first parent",
            "scope_ok": "the returned commit escapes the approved scope",
            "recovery_patch_complete": "the endpoint recovery patch was truncated",
            "finalizer_preserved_patch": "the finalizer changed the preserved implementation",
        }
        for field, message in required_true.items():
            if meta.get(field) is not True:
                raise AiLinkError(message)
        if meta.get("commit_count") != 1:
            raise AiLinkError("the endpoint returned a commit count other than one")
        if meta.get("scope_violations") not in ([], None):
            raise AiLinkError("the endpoint returned out-of-scope changed paths")
        if meta.get("committed_generated_paths") not in ([], None):
            raise AiLinkError("the endpoint committed generated Python bytecode")
        changed = meta.get("changed_paths")
        if (
            not isinstance(changed, list)
            or not changed
            or len(changed) > MAX_CHANGED_PATHS
            or changed != sorted(set(changed))
            or not all(isinstance(path, str) and path for path in changed)
            or meta.get("changed_paths_complete") is not True
            or meta.get("changed_path_count") != len(changed)
        ):
            raise AiLinkError("the endpoint returned no bounded changed-path evidence")
        if scope is not None and not changed_paths_within_scope(scope, changed):
            raise AiLinkError("the returned commit escapes the approved scope")
        diff_sha = meta.get("diff_sha256")
        if not isinstance(diff_sha, str) or not PAYLOAD_SHA_RE.fullmatch(diff_sha):
            raise AiLinkError("the endpoint returned no exact patch digest")
        commit = meta.get("commit") or ""
        if not SHA_RE.fullmatch(commit):
            raise AiLinkError("the endpoint returned no usable commit id")
        if commit == base_sha:
            raise AiLinkError(
                "the Codex endpoint returned the approved base unchanged; an implement "
                "task must produce a new committed result"
            )
        return meta

    # -- plan -------------------------------------------------------------

    def describe_plan(
        self,
        *,
        mode: str,
        packet: bytes,
        project: str | None = None,
        task_id: str | None = None,
        base_sha: str | None = None,
        durable: bool = True,
        attempt: int = 1,
        execution_profile: str = "packet-review",
        model: str | None = None,
        test_policy: str | None = None,
    ) -> Plan:
        if mode in ("ask", "review") and not durable:
            if self.provider != "codex":
                raise AiLinkError("this node agent requires the durable endpoint")
            return Plan(
                adapter=self.name,
                lane=self.lane,
                steps=[self.probe_workers(), self.request_review(packet)],
                notes=[
                    "quick path: heavy review, ephemeral and read-only",
                    "a dropped connection loses this answer; prefer the durable path",
                ],
            )
        if project is None or task_id is None:
            raise AiLinkError("the durable Codex path needs a project and a task id")
        payload_sha256 = hashlib.sha256(packet).hexdigest()
        steps: list[Any] = [self.health()]
        write = mode == "implement"
        if write:
            if base_sha is None:
                raise AiLinkError("a writing Codex task needs its approved base sha")
            steps.append(
                self.prepare_worktree(
                    project, task_id, attempt, payload_sha256, base_sha
                )
            )
        steps.append(
            self.start(
                project,
                task_id,
                packet,
                attempt=attempt,
                payload_sha256=payload_sha256,
                write=write,
                base_sha=base_sha,
                execution_profile=execution_profile,
                model=model,
                test_policy=test_policy,
            )
        )
        steps.append(self.fetch_manifest(project, task_id, attempt, payload_sha256))
        return Plan(
            adapter=self.name,
            lane=self.lane,
            steps=steps,
            notes=[
                "the endpoint persists stdout/stderr/final/commit/diff before returning",
                "a dropped connection is recovered with `get`, never by re-running",
                "writing work happens only in an isolated worktree at the approved base",
                "no merge, push, rebase or branch deletion exists in this path",
            ],
        )

    @staticmethod
    def _check(
        project: str, task_id: str, attempt: int, payload_sha256: str
    ) -> None:
        if not project or any(character in project for character in " \t\r\n/\\"):
            raise AiLinkError(f"unsafe project name: {project!r}")
        if not TASK_ID_RE.fullmatch(task_id):
            raise AiLinkError(f"unsafe task id: {task_id!r}")
        if not isinstance(attempt, int) or isinstance(attempt, bool) or not 1 <= attempt <= 5:
            raise AiLinkError(f"unsafe attempt: {attempt!r}")
        if not PAYLOAD_SHA_RE.fullmatch(payload_sha256):
            raise AiLinkError(f"unsafe payload sha: {payload_sha256!r}")


class CodexProAdapter(NodeAgentAdapter):
    """The historical Codex entry point, including its default Mac endpoint."""

    def __init__(self, endpoint: str = LEGACY_CODEX_ENDPOINT, *, mode: str | None = None) -> None:
        super().__init__("codex", endpoint, mode)

    @classmethod
    def for_route(cls, route) -> "CodexProAdapter":
        if route.target_agent != "codex":
            raise AiLinkError("Codex adapter requires a Codex route")
        return cls(route.endpoint)
