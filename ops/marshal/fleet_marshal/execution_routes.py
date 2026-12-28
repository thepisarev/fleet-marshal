"""From a route binding to the transport that is actually invoked.

The authority writes a `RouteBinding` into the claim with the generation, node,
instance, and route. Resolve that binding to an `ExecutionRoute` and build
adapter commands from it so newly claimed tasks use the selected endpoint.

The installed profile and root-owned node catalog define the available
endpoints. Inventory and claims can select an endpoint by name. Each endpoint
binds a logical host, executor profile and transport, and any SSH connection
parameters stay inside the privileged transport. A named node serves
the lane derived from its logical host and executor.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar, Iterable

from .core_profile import PROFILE as _PROFILE
from .node_contract import NODE_AGENTS
from .errors import AiLinkError
from .linux_node_catalog import LEGACY_ENDPOINT, LEGACY_HOST, LINUX_GATE, load_linux_nodes, qualified_claude_route

#: The protocol of a read-only agent endpoint (`ADAPTER-CONTRACT.md`).  A
#: transport record with this protocol is driven by the shared
#: `adapters.read_agent.ReadAgentEndpointAdapter`; nothing in the engine names
#: the agent behind it.
READ_AGENT_PROTOCOL = "read-agent-v1"
NODE_MODES = frozenset({"ask", "review", "implement"})


def node_protocol(provider: str, protocol: str) -> bool:
    """Only Codex's shipped routes may omit the project-operand protocol."""
    return (provider == "codex" and not protocol or
            provider in NODE_AGENTS and protocol == f"{provider}-linux-v1")


SCHEMA_VERSION = 1


@dataclass(frozen=True)
class TransportRecord:
    """One installed, root-owned way to reach one class of executor."""

    #: The pinned endpoint name an inventory route may select.
    endpoint: str
    #: Which provider CLI answers there.  Bound, so a relocate cannot move a
    #: Codex node onto the Claude boundary.
    target_agent: str
    #: `ssh` crosses a machine boundary through a pinned wrapper; `local` stays
    #: on the control host and reaches a root-owned local boundary program.
    transport: str
    #: The legacy host word.  Still carried because the signed remote capability
    #: and the far-side verifier bind it, and because `lanes.py` speaks it.
    host_token: str
    #: The exact program the transport invokes.  Never taken from a request;
    #: this is what `verify-endpoints.py` and the installer prove exists.
    wrapper: str
    #: Node profiles this endpoint may terminate. Empty keeps legacy non-agent
    #: transports profile-agnostic; Codex endpoints always bind an OS profile.
    profiles: tuple[str, ...] = ()
    #: For `heavy` lanes: which worker the dispatcher is pinned to, or None for
    #: "the dispatcher decides".
    worker_pin: str | None = None
    #: Whether this release actually serves the endpoint.  A declared-but-unserved
    #: endpoint (Grok) is nameable so the inventory can describe the park
    #: truthfully, and is refused before anything is enqueued onto it.
    served: bool = True
    description: str = ""
    #: The endpoint protocol, when it is a shared one (`READ_AGENT_PROTOCOL`).
    #: Not part of `describe()`: the operator-facing record stays byte-stable.
    protocol: str = ""
    owner_read_only: ClassVar[bool] = False

    @property
    def modes(self) -> frozenset[str]:
        if (self.served and self.transport == "ssh" and self.target_agent == "codex"
                and node_protocol(self.target_agent, self.protocol)):
            return NODE_MODES - {"implement"} if self.owner_read_only else NODE_MODES
        return frozenset()

    def describe(self) -> dict[str, Any]:
        # Keep the public transport projection byte-compatible with Mobility
        # v2. Profile compatibility is an execution fence, not a new field in
        # the operator-facing endpoint record.
        return {
            "endpoint": self.endpoint,
            "target_agent": self.target_agent,
            "transport": self.transport,
            "host_token": self.host_token,
            "wrapper": self.wrapper,
            "worker_pin": self.worker_pin,
            "served": self.served,
            "description": self.description,
        }


@dataclass(frozen=True)
class NodeAgentTransport(TransportRecord):
    # A new driver must explicitly qualify every mode before publication.
    supported_modes: frozenset[str] = frozenset()

    @property
    def modes(self) -> frozenset[str]:
        return self.supported_modes if self.served else frozenset()


@dataclass(frozen=True)
class NamedMacTransport(TransportRecord):
    owner_read_only: ClassVar[bool] = True


#: Built-in profile endpoints also provide the transport vocabulary for replay.
INSTALLED_TRANSPORTS: dict[str, TransportRecord] = {
    record["endpoint"]: TransportRecord(
        record["endpoint"], record["agent"], record["transport"], record["host"],
        record["wrapper"], profiles=tuple(record["profiles"]),
        worker_pin=record["worker_pin"], served=record["served"],
        description=record["description"], protocol=record.get("protocol", ""),
    )
    for record in _PROFILE.transports
}


def installed_transports(*, linux_nodes=None) -> dict[str, TransportRecord]:
    """Resolve the built-in profile and catalog as one transport table."""
    from .inventory import installation_visible

    records = dict(INSTALLED_TRANSPORTS)
    legacy = records.get(LEGACY_ENDPOINT)
    if legacy is not None and (legacy.host_token, legacy.target_agent, legacy.profiles) != (
        LEGACY_HOST, "codex", ("codex-linux",)
    ):
        legacy = None
    reserved = [record for record in records.values()
                if record is not legacy]
    try:
        nodes = (load_linux_nodes(
            reserved_hosts={record.host_token for record in reserved},
            reserved_endpoints={record.endpoint for record in reserved},
        ) if linux_nodes is None else linux_nodes)
    except (OSError, ValueError) as error:
        raise AiLinkError(f"cannot load installed node catalog: {error}") from error
    if legacy is not None and (linux_nodes is not None or installation_visible()):
        # The built-in public row describes the source installation profile.
        # A deployed coordinator serves it only if the catalog or legacy
        # transport configuration supplies the endpoint.
        records.pop(LEGACY_ENDPOINT)
    for node in nodes.values():
        for agent, pair in node.routes.items():
            if agent in NODE_AGENTS and agent != "codex" and node.platform == "linux":
                served = qualified_claude_route(pair)
                records[pair.endpoint_id] = NodeAgentTransport(
                    endpoint=pair.endpoint_id, target_agent=agent, transport="ssh",
                    host_token=node.host_id, wrapper=f"/usr/local/libexec/ai-link/{LINUX_GATE}",
                    profiles=(f"{agent}-linux",), protocol=f"{agent}-linux-v1", served=served,
                    supported_modes=NODE_MODES if served else frozenset(),
                    description=f"{agent} on Linux" if served else f"{agent} on Linux (driver not installed)",
                )
        if "codex" not in node.routes:
            continue
        record_type = NamedMacTransport if node.serves_macos_codex else TransportRecord
        records[node.endpoint_id] = record_type(
            endpoint=node.endpoint_id,
            target_agent="codex",
            transport="ssh",
            host_token=node.host_id,
            wrapper=f"/usr/local/libexec/ai-link/{LINUX_GATE}",
            profiles=("codex-darwin",) if node.serves_macos_codex else ("codex-linux",),
            description=("Codex on a macOS node over a pinned SSH transport" if node.serves_macos_codex
                         else "Codex on a Linux node over a pinned SSH transport"),
        )
    return records


#: Which endpoint a lane uses when no inventory generation is staged.  This is
#: what makes the legacy generation take exactly the same code path as a
#: projected one: the adapters always execute an `ExecutionRoute`, and in the
#: legacy park the route is this constant rather than a ledger record.
LEGACY_ENDPOINTS: dict[str, str] = {
    lane["name"]: lane["endpoint"] for lane in _PROFILE.lanes if lane["endpoint"] is not None
}

#: The generation label an execution route carries when no inventory is staged.
LEGACY_GENERATION_ID = "gen-legacy"


@dataclass(frozen=True)
class ExecutionRoute:
    """The typed, allowlisted answer to "where does this task actually go?".

    Everything an adapter needs to build argv, and nothing it could use to build
    something else.  It is constructed only by `route_for_binding` and
    `legacy_route`, both of which resolve the endpoint through
    the installed transport table first.
    """

    endpoint: str
    target_agent: str
    transport: str
    host_token: str
    wrapper: str
    lane: str
    profile: str
    node_id: str
    instance_id: str
    inventory_generation: str
    route_generation: int
    authority_epoch: int
    route_name: str
    worker_pin: str | None = None
    protocol: str = ""

    @property
    def legacy(self) -> bool:
        return self.node_id == ""

    def binding_fields(self) -> dict[str, Any]:
        """The exact tuple every security-relevant operation is fenced against.

        Deliberately flat and deliberately complete: a capability, a durable
        admission receipt and a ledger claim all carry these same nine fields, so
        "the same execution" means the same thing in all three places.
        """
        return {
            "node_id": self.node_id,
            "instance_id": self.instance_id,
            "lane": self.lane,
            "profile": self.profile,
            "target_agent": self.target_agent,
            "endpoint": self.endpoint,
            "inventory_generation": self.inventory_generation,
            "route_generation": self.route_generation,
            "authority_epoch": self.authority_epoch,
        }

    def describe(self) -> dict[str, Any]:
        return {
            **self.binding_fields(),
            "transport": self.transport,
            "host_token": self.host_token,
            "wrapper": self.wrapper,
            "route": self.route_name,
            "worker_pin": self.worker_pin,
            "legacy": self.legacy,
        }


BINDING_FIELDS = (
    "node_id",
    "instance_id",
    "lane",
    "profile",
    "target_agent",
    "endpoint",
    "inventory_generation",
    "route_generation",
    "authority_epoch",
)


def transport_for(endpoint: Any) -> TransportRecord:
    """Resolve one pinned endpoint name, or refuse.

    The refusal is deliberately explicit about *why* an unknown name cannot be
    accepted: this is the exact point at which a hostile inventory, a hostile
    relocation or a hostile packet would try to name a machine.
    """
    if not isinstance(endpoint, str) or not endpoint:
        raise AiLinkError(
            "an execution route must name a pinned endpoint; a missing or "
            "non-string endpoint is refused"
        )
    records = installed_transports()
    record = records.get(endpoint)
    if record is None:
        raise AiLinkError(
            f"{endpoint!r} is not an installed transport endpoint. AI-Link never "
            "executes a runner-, packet- or inventory-supplied host, path or "
            "wrapper: an endpoint must already have a root-owned transport. "
            f"Installed: {', '.join(sorted(records))}"
        )
    return record


def assert_servable(record: TransportRecord) -> TransportRecord:
    if not record.served:
        raise AiLinkError(
            f"endpoint {record.endpoint!r} is declared but not served in this "
            "release; work is refused before it is enqueued rather than accepted "
            "onto a transport that does not exist"
        )
    return record


def route_for_binding(binding: Any, *, require_served: bool = True) -> ExecutionRoute:
    """Turn a recorded `RouteBinding` (or its payload) into a typed route.

    The binding is *authority output*, not client input — the claim authority
    wrote it inside the transaction that admitted the task — but it is still
    resolved through the installed table here rather than trusted, because the
    ledger is durable and this code has to keep being right about a record
    written by an older generation.
    """
    payload = binding.to_payload() if hasattr(binding, "to_payload") else dict(binding)
    record = transport_for(payload.get("endpoint"))
    if require_served:
        assert_servable(record)
    target_agent = str(payload.get("target_agent", ""))
    if target_agent != record.target_agent:
        raise AiLinkError(
            f"the task is bound to a {target_agent!r} executor and endpoint "
            f"{record.endpoint!r} reaches {record.target_agent!r}; an endpoint may "
            "never change which provider answers on it"
        )
    profile = str(payload.get("profile", ""))
    if record.profiles and profile not in record.profiles:
        raise AiLinkError(
            f"endpoint {record.endpoint!r} serves profiles "
            f"{', '.join(record.profiles)}, not {profile!r}"
        )
    lane = str(payload.get("lane", ""))
    if record.transport == "ssh" and node_protocol(target_agent, record.protocol):
        from .lanes import lane_target

        if lane_target(lane) != (target_agent, record.host_token):
            raise AiLinkError(
                f"endpoint {record.endpoint!r} reaches host {record.host_token!r}, "
                f"which does not match lane {lane!r}"
            )
    return ExecutionRoute(
        endpoint=record.endpoint,
        target_agent=record.target_agent,
        transport=record.transport,
        host_token=record.host_token,
        wrapper=record.wrapper,
        lane=lane,
        profile=profile,
        node_id=str(payload.get("node_id", "")),
        instance_id=str(payload.get("instance_id", "")),
        inventory_generation=str(payload.get("generation_id", LEGACY_GENERATION_ID)),
        route_generation=int(payload.get("route_generation", 1)),
        authority_epoch=int(payload.get("authority_epoch", 1)),
        route_name=str(payload.get("route", "")),
        worker_pin=record.worker_pin,
        protocol=record.protocol,
    )


def legacy_route(lane: str, *, require_served: bool = True) -> ExecutionRoute:
    """The route a lane uses when no inventory generation is staged.

    Identity fields are empty strings rather than invented identifiers: there is
    no node record in the legacy park, and inventing one would make a fence look
    satisfied that nothing ever established.  `ExecutionRoute.legacy` is how the
    authority tells the two apart.
    """
    endpoint = LEGACY_ENDPOINTS.get(lane)
    if endpoint is None:
        raise AiLinkError(
            f"lane {lane!r} is not supported end to end in the legacy generation. "
            "Serve an inventory generation that binds the lane to an installed endpoint."
        )
    record = transport_for(endpoint)
    if require_served:
        assert_servable(record)
    return ExecutionRoute(
        endpoint=record.endpoint,
        target_agent=record.target_agent,
        transport=record.transport,
        host_token=record.host_token,
        wrapper=record.wrapper,
        lane=lane,
        profile="",
        node_id="",
        instance_id="",
        inventory_generation=LEGACY_GENERATION_ID,
        route_generation=1,
        authority_epoch=1,
        route_name="legacy",
        worker_pin=record.worker_pin,
        protocol=record.protocol,
    )


def route_for_state(state: Any, *, require_served: bool = True) -> ExecutionRoute:
    """The route one task actually executes on.

    A bound task uses its recorded binding and nothing else — not the live
    topology.  That is what "the route of a running attempt is immutable" means
    operationally: a relocate that lands while an attempt is in flight moves the
    *node's* route generation, the recorded binding stops matching, and the
    authority refuses the next capability rather than silently switching wire.
    The attempt is then reclaimed (which rebinds it) or finished by hand.
    """
    binding = getattr(state, "route_binding", None)
    if binding:
        return route_for_binding(binding, require_served=require_served)
    return legacy_route(state.lane, require_served=require_served)


# ---------------------------------------------------------------------------
# inventory acceptance
# ---------------------------------------------------------------------------


def unsupported_endpoints(
    inventory: Any, records: dict[str, TransportRecord] | None = None,
) -> list[str]:
    """Every route of every node whose endpoint this release cannot reach."""
    if records is None:
        records = installed_transports()
    problems: list[str] = []
    for node_id, node in sorted(inventory.nodes.items()):
        for name in sorted(node.routes):
            route = node.routes[name]
            record = records.get(route.endpoint)
            if record is None:
                problems.append(
                    f"node {node_id} route {name!r} pins endpoint "
                    f"{route.endpoint!r}, which is not an installed transport"
                )
                continue
            if record.target_agent != node.target_agent:
                problems.append(
                    f"node {node_id} runs {node.target_agent} and route {name!r} "
                    f"pins endpoint {route.endpoint!r}, which reaches "
                    f"{record.target_agent}"
                )
            if record.transport != route.transport:
                problems.append(
                    f"node {node_id} route {name!r} declares transport "
                    f"{route.transport!r} and endpoint {route.endpoint!r} is "
                    f"reached over {record.transport!r}"
                )
            if record.host_token != node.host:
                problems.append(
                    f"node {node_id} declares host token {node.host!r} and endpoint "
                    f"{route.endpoint!r} is reached on {record.host_token!r}"
                )
            if record.profiles and node.profile not in record.profiles:
                problems.append(
                    f"node {node_id} profile {node.profile!r} cannot use endpoint "
                    f"{route.endpoint!r}, which serves {', '.join(record.profiles)}"
                )
    return problems


def unsupported_lanes(inventory: Any, known_lanes: Iterable[str]) -> list[str]:
    """Lane names this release has no end-to-end path for.

    A built-in name is always vocabulary.  Any other lane is accepted only as
    the derived name of its executors — `lane_for(agent, host)` for every node
    in it — because that is what lets every durable reader (packet validation,
    result boundary, provider identity) recover agent and host from the name
    alone, with no dependency on today's topology.  Accepting a
    lane does not serve it: a runner serves a lane only when it is also enabled
    in the host's root-owned `served-lanes.json` (`host_lanes`).

    Anything else — a free-form name, or a name that disagrees with its nodes —
    is refused before staging, rather than accepted and stranded.
    """
    from .lanes import lane_for

    known = set(known_lanes)
    problems: list[str] = []
    members: dict[str, list[Any]] = {}
    for node in inventory.nodes.values():
        members.setdefault(node.lane, []).append(node)
    for lane, nodes in sorted(members.items()):
        if lane in known:
            continue
        derived = {lane_for(node.target_agent, node.host) for node in nodes}
        if derived != {lane}:
            problems.append(
                f"lane {lane!r} is neither built in ({', '.join(sorted(known))}) "
                f"nor the agent-on-host name of its executors "
                f"({', '.join(sorted(derived))}); such a lane is not supported end "
                "to end, so this generation is refused at staging rather than "
                "accepted and stranded"
            )
    return problems


def unservable_active_routes(
    inventory: Any, records: dict[str, TransportRecord] | None = None,
) -> list[str]:
    """Active served-lane nodes whose default route cannot accept a claim.

    ``served=False`` rows are useful inventory vocabulary: they let a pending
    replacement or an administratively disabled Grok node be described without
    pretending its transport exists.  They are not placement vocabulary.  An
    active node in a lane this release serves can be selected immediately, so
    its default route must be served before the generation is accepted.

    Lifecycle relocation is deliberately checked again by the claim authority:
    it can select a non-default route after staging, and the lifecycle log is
    fresher than the root-owned inventory.
    """
    from .host_lanes import host_served_lanes

    served = set(host_served_lanes())
    if records is None:
        records = installed_transports()
    problems: list[str] = []
    for node_id, node in sorted(inventory.nodes.items()):
        if node.state != "active" or node.lane not in served:
            continue
        route = node.routes[node.default_route]
        record = records.get(route.endpoint)
        # Unknown endpoints get the more precise unsupported_endpoints refusal.
        if record is not None and not record.served:
            problems.append(
                f"active node {node_id} in served lane {node.lane!r} defaults to "
                f"route {node.default_route!r}, whose endpoint "
                f"{route.endpoint!r} is declared but not served in this release"
            )
    return problems


def acceptance_problems(
    inventory: Any,
    known_lanes: Iterable[str] | None = None,
    *,
    records: dict[str, TransportRecord] | None = None,
) -> list[str]:
    """Everything that would make this generation unusable, in one list."""
    from .lanes import LANES

    lanes = LANES if known_lanes is None else known_lanes
    if records is None:
        records = installed_transports()
    return [
        *unsupported_lanes(inventory, lanes),
        *unsupported_endpoints(inventory, records),
        *unservable_active_routes(inventory, records),
    ]


def assert_supported(
    inventory: Any, known_lanes: Iterable[str] | None = None,
    *, records: dict[str, TransportRecord] | None = None,
) -> dict[str, TransportRecord]:
    """Validate the inventory and return the installed transport snapshot it used."""
    if records is None:
        records = installed_transports()
    problems = acceptance_problems(inventory, known_lanes, records=records)
    if problems:
        raise AiLinkError(
            "this inventory generation cannot be served end to end: "
            + "; ".join(problems)
        )
    return records
