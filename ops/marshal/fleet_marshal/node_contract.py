"""Wire vocabulary shared by the coordinator and named Linux executors."""
from pathlib import Path
import re

NODE_AGENTS = ("codex", "claude", "antigravity")
MEM_AVAILABLE_KEY = "min_mem_available_mib"
FAKE_API_KEY = "fake_api"
MIN_TEST_STAND_MEM_MIB = 256
EXTENDED_NODE_PROFILES = frozenset(f"{agent}-linux" for agent in NODE_AGENTS if agent != "codex")
TARGET_AGENTS = tuple(sorted((*NODE_AGENTS, "grok", "worker")))
CLAUDE_CLI_VERSION = "2.1.337 (Claude Code)"
CLAUDE_CLI_VERSIONS = ("2.1.335 (Claude Code)", CLAUDE_CLI_VERSION)
# SHA-256 of package/claude in the corresponding npm Linux platform tarball.
CLAUDE_NATIVE_SHA256 = {
    "2.1.337": {
        "x64": "e102f5752019657477a0f39f9c8eed2bab7bf99e6adbbe4be10f939a8990e282",
        "arm64": "1159d8c5981163c3c988f8f543f0314ae2decee19d9c97926bad203ce93fb5ca",
    },
}
CLAUDE_MODELS = {
    "opus": "claude-opus-5-5",
    "sonnet": "claude-sonnet-5-5",
    "haiku": "claude-haiku-5-5",
    "fable": "claude-fable-5-2",
}
CLAUDE_MODEL = CLAUDE_MODELS["opus"]
CLAUDE_MODEL_ID = re.compile(r"claude-[a-z0-9][a-z0-9._-]{0,120}")
CLAUDE_PROFILES = frozenset({"packet-review", "investigate-readonly"})
CLAUDE_MODEL_FEATURE = "claude_model_selection"
CLAUDE_MODEL_UPGRADE = (
    "node release too old: remove the Claude pair and re-enroll it from an updated "
    "coordinator release (ops/marshal/install/CLAUDE-NODE.md)"
)
CLAUDE_MODEL_UNAVAILABLE = 78
CLAUDE_WRITE_SCOPE_REQUIRED = "Claude node implementation requires a non-empty explicit --scope."
CLAUDE_WRITE_SCOPE_UPGRADE = "Agent write access requires node-side scope enforcement. Update the node."


def valid_mem_available_floor(value):
    return type(value) is int and value >= MIN_TEST_STAND_MEM_MIB


def node_resources_path(node, agent):
    return Path("/etc/ai-link/node-execution-capabilities") / f"{node}.{agent}.resources.json"


def valid_claude_model(model):
    return isinstance(model, str) and CLAUDE_MODEL_ID.fullmatch(model) is not None


def supports_claude_models(receipt):
    features = receipt.get("features") if isinstance(receipt, dict) else None
    version = features.get(CLAUDE_MODEL_FEATURE) if isinstance(features, dict) else None
    return type(version) is int and version == 1


def supports_node_write_scope(receipt):
    features = receipt.get("features") if isinstance(receipt, dict) else None
    version = features.get("node_write_scope_enforcement") if isinstance(features, dict) else None
    return type(version) is int and version == 1


def claude_write_scope_error(packet, receipt):
    if (packet["target_agent"] == "claude" and packet["mode"] == "implement"
            and packet.get("delegation_authority") is not None
            and not supports_node_write_scope(receipt)):
        return CLAUDE_WRITE_SCOPE_UPGRADE
    return None


def claude_read_scope_error(packet, receipt):
    if (packet.get("execution_profile") == "investigate-readonly"
            and not supports_claude_models(receipt)
            and any(", " in path for path in packet["scope"])):
        return ("node release too old: Claude read scope cannot be represented in the legacy text header "
                "(a path contains comma-space); use a node that supports JSON read scope")
    return None


def claude_model_refusal(model):
    return f"Claude model {model} is unavailable or was not used by the CLI"


def claude_capabilities(declaration):
    # Previous releases used a bare list of execution settings.
    if isinstance(declaration, list):
        return declaration, tuple(CLAUDE_MODELS.values())
    if isinstance(declaration, dict) and set(declaration) == {"profiles", "models"}:
        models = declaration["models"]
        if isinstance(models, list) and all(valid_claude_model(model) for model in models):
            if len(set(models)) == len(models):
                return declaration["profiles"], models
    raise ValueError("invalid Claude node capability declaration")
PROFILE_NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,63}")
PROFILE_DIGEST_RE = re.compile(r"[0-9a-f]{64}")

PROFILE_BINDING_FIELDS = ("node_execution_profile", "node_execution_profile_sha256")


def supports_execution_profiles(receipt):
    features = receipt.get("features") if isinstance(receipt, dict) else None
    version = features.get("node_execution_profile") if isinstance(features, dict) else None
    return type(version) is int and version == 1


def profile_receipt_error(packet, receipt):
    """A legacy packet needs no profile negotiation at any stage of replay."""
    if not any(key in packet for key in PROFILE_BINDING_FIELDS):
        return None
    if not supports_execution_profiles(receipt):
        return "узел не поддерживает профили исполнения"
    if any(key not in packet or packet[key] != receipt.get(key) for key in PROFILE_BINDING_FIELDS):
        return "target receipt differs from the approved node execution profile"
    return None
