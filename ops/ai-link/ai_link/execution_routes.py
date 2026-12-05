"""From a route binding to the transport that is actually invoked.

The authority writes a `RouteBinding` into the claim with the generation, node,
instance, and route. Resolve that binding to an `ExecutionRoute` and build
adapter commands from it so newly claimed tasks use the selected endpoint.

Three properties make that safe:

* **the route is chosen from an installed table, never from the request.**
  `INSTALLED_TRANSPORTS` below is code in a root-owned package, not data.  A
  runner, a packet, an inventory file or a relocation may *select* one of these
  names; none of them can add one, and none of them can supply a hostname, a
  port, a user, a path or a wrapper.  An endpoint name that is not in the table
  is refused at staging time, at claim time and again at execution time;

* **the record says which kind of executor it reaches.**  An endpoint declares
  its `target_agent` and its transport.  A generation that pinned a Codex node
  to the coordinator Claude endpoint is refused when it is staged, so the adapter never
  has to ask whether the machine on the other end is the kind it thinks it is;

* **the wrapper path is derived, never carried.**  `wrapper` here is
  documentation and verification material. The remote client resolves the
  endpoint to a no-argument helper using its installed endpoint table. The
  helper selects the SSH gate from its own protected policy and checks the
  route and capability before invoking it.

What "mobility" therefore means in this release, exactly:

    move    an owner `node relocate` selects another *pinned* endpoint of the
            same node.  The next eligible claim binds it and the next task goes
            down a different wrapper.  The machine is the same one;
    replace an owner `node replace` fences the old incarnation; the new one is
            declared by an inventory generation on its own endpoint;
    add     an inventory generation declares another node in an *existing*
            logical lane, on an endpoint this table already contains.

What it does not mean, and what is refused rather than half-supported: a brand
new user-facing lane name.  `lanes.py` still owns the queue vocabulary, the
compatibility contract in `topology.compatibility_violations` is written against
it, and no installed transport reaches a lane that is not there.  A generation
that invents one is refused by `assert_supported` before it can be staged, with
the boundary named in the refusal.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .core_profile import PROFILE as _PROFILE
from .errors import AiLinkError

#: The protocol of a read-only agent endpoint (`ADAPTER-CONTRACT.md`).  A
#: transport record with this protocol is driven by the shared
#: `adapters.read_agent.ReadAgentEndpointAdapter`; nothing in the engine names
#: the agent behind it.
READ_AGENT_PROTOCOL = "read-agent-v1"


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


#: Every endpoint this release can actually reach.  Adding a row is a deliberate
#: act that also requires an installed wrapper, a manifest row and a matching
#: entry in the two transport programs; `tests/test_endpoints.py` refuses a row
#: that exists here and nowhere else.
INSTALLED_TRANSPORTS: dict[str, TransportRecord] = {
    record["endpoint"]: TransportRecord(
        record["endpoint"], record["agent"], record["transport"], record["host"],
        record["wrapper"], profiles=tuple(record["profiles"]),
        worker_pin=record["worker_pin"], served=record["served"],
        description=record["description"], protocol=record.get("protocol", ""),
    )
    for record in _PROFILE.transports
}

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
    `INSTALLED_TRANSPORTS` first.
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
    record = INSTALLED_TRANSPORTS.get(endpoint)
    if record is None:
        raise AiLinkError(
            f"{endpoint!r} is not an installed transport endpoint. AI-Link never "
            "executes a runner-, packet- or inventory-supplied host, path or "
            "wrapper: an endpoint must already exist in "
            "ai_link.execution_routes.INSTALLED_TRANSPORTS, with an installed "
            f"root-owned gate. Installed: {', '.join(sorted(INSTALLED_TRANSPORTS))}"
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
    return ExecutionRoute(
        endpoint=record.endpoint,
        target_agent=record.target_agent,
        transport=record.transport,
        host_token=record.host_token,
        wrapper=record.wrapper,
        lane=str(payload.get("lane", "")),
        profile=profile,
        node_id=str(payload.get("node_id", "")),
        instance_id=str(payload.get("instance_id", "")),
        inventory_generation=str(payload.get("generation_id", LEGACY_GENERATION_ID)),
        route_generation=int(payload.get("route_generation", 1)),
        authority_epoch=int(payload.get("authority_epoch", 1)),
        route_name=str(payload.get("route", "")),
        worker_pin=record.worker_pin,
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
            f"lane {lane!r} has no installed transport in the legacy generation. "
            "Dynamic user-facing lane names are not supported end to end in this "
            "release: the queue vocabulary is ai_link.lanes.LANES and every "
            "installed endpoint reaches one of those lanes. Add the lane, its "
            "profile and its transport together, or move a node inside an "
            "existing lane instead."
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


def unsupported_endpoints(inventory: Any) -> list[str]:
    """Every route of every node whose endpoint this release cannot reach."""
    problems: list[str] = []
    for node_id, node in sorted(inventory.nodes.items()):
        for name in sorted(node.routes):
            route = node.routes[name]
            record = INSTALLED_TRANSPORTS.get(route.endpoint)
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


def unservable_active_routes(inventory: Any) -> list[str]:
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
    problems: list[str] = []
    for node_id, node in sorted(inventory.nodes.items()):
        if node.state != "active" or node.lane not in served:
            continue
        route = node.routes[node.default_route]
        record = INSTALLED_TRANSPORTS.get(route.endpoint)
        # Unknown endpoints get the more precise unsupported_endpoints refusal.
        if record is not None and not record.served:
            problems.append(
                f"active node {node_id} in served lane {node.lane!r} defaults to "
                f"route {node.default_route!r}, whose endpoint "
                f"{route.endpoint!r} is declared but not served in this release"
            )
    return problems


def acceptance_problems(inventory: Any, known_lanes: Iterable[str] | None = None) -> list[str]:
    """Everything that would make this generation unusable, in one list."""
    from .lanes import LANES

    lanes = LANES if known_lanes is None else known_lanes
    return [
        *unsupported_lanes(inventory, lanes),
        *unsupported_endpoints(inventory),
        *unservable_active_routes(inventory),
    ]


def assert_supported(inventory: Any, known_lanes: Iterable[str] | None = None) -> None:
    problems = acceptance_problems(inventory, known_lanes)
    if problems:
        raise AiLinkError(
            "this inventory generation cannot be served end to end: "
            + "; ".join(problems)
        )
