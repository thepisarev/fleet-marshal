"""Which lanes exist, how much capacity each has, and where its work goes.

`lanes.py` still holds the lane table the first release shipped, and it is not
going away: it is the **legacy generation**, the thing a rollback returns to and
the reference every new generation is checked against.  This module is the
dual-read layer on top of it.

    no inventory installed   ->  legacy generation, byte-for-byte today's behaviour
    inventory installed      ->  projected generation, checked for compatibility

The projection has to satisfy a compatibility contract before it is allowed to
serve: the legacy served lanes keep their names, provider, host token and at
least their concurrency. Inventory-only lanes need an explicitly staged
inventory, and the historical endpoint lanes remain unserved. A generation
that would rename a lane, move it to another provider or shrink an existing
queue's capacity is refused *before* it is activated, because the alternative
is a queue full of tasks whose lane no longer exists.

The other thing that lives here is the **route binding**: the immutable
(generation, node, instance, route) tuple an admitted task carries for the rest
of its life.  Relocating a node changes what the *next* claim binds; it never
rewrites the plan of a task already in flight, and a rollback to an earlier
generation does not either.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .core_profile import CODEX_LINUX, CODEX_MAC, COORDINATOR, PROFILE as _INSTALL_PROFILE
from .errors import AiLinkError, UsageError
from .execution_routes import (
    INSTALLED_TRANSPORTS,
    LEGACY_ENDPOINTS,
    TransportRecord,
    assert_supported,
    route_for_binding,
)
from .inventory import (
    Inventory,
    PROFILES,
    SYSTEM_INVENTORY_PATH,
    installed_inventory_path,
    load_inventory_bytes,
    new_instance_id,
    new_node_id,
    parse_inventory,
)
from .lanes import INVENTORY_ONLY_LANES, LANES, SERVED_LIVE_LANES, Lane, lane_for
from .node_contract import EXTENDED_NODE_PROFILES
from .nodes import (
    EffectiveNode,
    NodeLifecycle,
    NodeLog,
    effective_nodes,
    project as project_lifecycles,
)
from .util import hash_object


#: The generation identifier used when no inventory has been staged.  It is a
#: real, nameable generation so a ledger entry can say which one bound a task.
LEGACY_GENERATION_ID = "gen-legacy"

# Keep existing inventory generations usable after a package upgrade.
# A migratable lane missing from a staged inventory has zero placement
# capacity until a new generation includes it.
MIGRATABLE_SERVED_LANES = INVENTORY_ONLY_LANES | (
    frozenset(SERVED_LIVE_LANES) & {lane_for("grok", COORDINATOR)}
)

# The served local Claude transport identifies the coordinator's agent gate.
# Another provider can share the gate when it uses the same local wrapper.
COORDINATOR_AGENT_TRANSPORT = INSTALLED_TRANSPORTS.get(
    LEGACY_ENDPOINTS.get(lane_for("claude", COORDINATOR), "")
)

#: Which profile a legacy lane is expressed as.  This is the only place the two
#: worlds are mapped onto each other, and `test_mobility.py` asserts that the
#: mapping stays total.
LEGACY_PROFILES = {lane["name"]: lane["profile"] for lane in _INSTALL_PROFILE.lanes}


@dataclass(frozen=True)
class ExecutorKind:
    """What kind of executor serves a lane: agent x platform x transport.

    Behaviour that belongs to a kind asks this instead of comparing lane names.
    `Topology.kind` builds it from the live generation (decisions made now);
    `recorded_kind` builds it from a task's own recorded binding, so ledger
    replay never depends on which inventory happens to be installed.
    """

    profiles: frozenset[str]
    endpoints: frozenset[str]
    live_transports: tuple[TransportRecord, ...] | None = None

    def transports(self) -> tuple[TransportRecord, ...]:
        if self.live_transports is not None:
            return self.live_transports
        return tuple(INSTALLED_TRANSPORTS[name] for name in sorted(self.endpoints)
                     if name in INSTALLED_TRANSPORTS)

    def codex_on_darwin(self) -> bool:
        """Codex on macOS: shared admission pool and cleanup acknowledged over
        a lossy hop, so longer backoff and capacity waits."""
        return bool(self.profiles) and all(
            PROFILES[name].target_agent == "codex" and PROFILES[name].platform == "darwin"
            for name in self.profiles)

    def codex_on_linux(self) -> bool:
        return any(
            PROFILES[name].target_agent == "codex" and PROFILES[name].platform == "linux"
            for name in self.profiles
        )

    def refuses_delegation_authority(self) -> bool:
        """Node lanes run without a standing delegation grant: no delegation from node tasks."""
        return self.codex_on_linux() or bool(self.profiles & {"claude-linux", "antigravity-linux"})

    def owner_read_only(self) -> bool:
        return any(record.owner_read_only for record in self.transports())

    def provider_manages_capacity(self) -> bool:
        return self.codex_on_darwin() and not self.owner_read_only()

    def remote_codex(self) -> bool:
        """Codex behind remote endpoints. Remote results are trusted as
        `remote_verified`, so any non-SSH endpoint disqualifies; an
        inventory-only lane without a known endpoint is judged by profile."""
        if self.profiles == {"claude-linux"}:
            routes = self.transports()
            return bool(routes) and all(route.target_agent == "claude" and route.transport == "ssh"
                                        and route.protocol == "claude-linux-v1" for route in routes)
        return (bool(self.profiles)
                and all(PROFILES[name].target_agent == "codex" for name in self.profiles)
                and all(record.transport == "ssh" for record in self.transports()))

    def remote_read_endpoint(self) -> bool:
        """A read-only agent behind an SSH endpoint speaking the adapter
        contract (`READ_AGENT_PROTOCOL`): driven by the shared adapter, whatever
        the agent is."""
        from .execution_routes import READ_AGENT_PROTOCOL

        transports = self.transports()
        return bool(transports) and all(
            record.protocol == READ_AGENT_PROTOCOL and record.transport == "ssh"
            for record in transports)

    def read_agent(self) -> str | None:
        """The one agent a read endpoint lane runs, or None."""
        agents = {record.target_agent for record in self.transports()}
        return agents.pop() if self.remote_read_endpoint() and len(agents) == 1 else None

    def admits_node_mode(self, mode: str) -> bool:
        """A staged Linux agent profile needs a served route for the requested mode."""
        if not self.profiles or not self.profiles.issubset(PROFILES):
            return False
        if self.profiles.isdisjoint(EXTENDED_NODE_PROFILES):
            return True
        routes = self.transports()
        return bool(routes) and all(mode in route.modes for route in routes)

    def coordinator_checkout(self) -> bool:
        """The local transport that owns the coordinator checkout and project memory."""
        boundary = COORDINATOR_AGENT_TRANSPORT
        return (boundary is not None and self.agent_boundary()
                and all(route.endpoint == boundary.endpoint for route in self.transports()))

    def agent_boundary(self, agent: str | None = None) -> bool:
        """Served across the coordinator's root-owned agent boundary.

        The runner uses exact-task capabilities and cannot traverse the
        provider account's home.
        """
        boundary = COORDINATOR_AGENT_TRANSPORT
        if boundary is None:
            return False
        transports = self.transports()
        return bool(transports) and all(
            record.host_token == COORDINATOR and record.wrapper == boundary.wrapper
            and record.transport == "local"
            and (agent is None or record.target_agent == agent)
            for record in transports)


def recorded_kind(lane: str, binding: dict[str, Any] | None = None) -> ExecutorKind:
    """The kind a task was admitted as: its route binding, else the built-in table."""
    profile = (binding or {}).get("profile")
    endpoint = (binding or {}).get("endpoint")
    if profile:
        profiles = {str(profile)}
    else:
        profiles = {LEGACY_PROFILES[lane]} if lane in LEGACY_PROFILES else set()
    if endpoint:
        endpoints = {str(endpoint)}
    else:
        endpoints = {LEGACY_ENDPOINTS[lane]} if lane in LEGACY_ENDPOINTS else set()
    return ExecutorKind(frozenset(profiles), frozenset(endpoints))


@dataclass(frozen=True)
class Placement:
    """Why a lane may or may not receive one more claim right now."""

    lane: str
    ok: bool
    detail: str
    node_id: str | None = None
    capacity: int = 0

    def describe(self) -> dict[str, Any]:
        return {
            "lane": self.lane,
            "ok": self.ok,
            "detail": self.detail,
            "node_id": self.node_id,
            "capacity": self.capacity,
        }


@dataclass(frozen=True)
class RouteBinding:
    """What an admitted task is pinned to for the rest of its life.

    Recorded once, on the first claim, and re-presented by every later claim of
    the same task.  It is what makes "the node moved" and "the task moved" two
    different events.

    It carries the *compatibility* of the node as well as its identity —
    `lane`, `profile`, `target_agent` — because identity alone is only a label.
    A generation that keeps `node_id` and `instance_id` while moving the machine
    to another lane or provider would otherwise satisfy every check here and
    then execute the bound task through a different adapter.

    `route_generation` moves whenever the pinned transport changes, and is what
    remote admission compares against so work admitted before a relocate cannot
    be re-admitted through the old endpoint afterwards.
    """

    generation_id: str
    node_id: str
    instance_id: str
    route: str
    endpoint: str
    authority_epoch: int
    lane: str
    profile: str
    target_agent: str
    route_generation: int = 1

    def to_payload(self) -> dict[str, Any]:
        return {
            "generation_id": self.generation_id,
            "node_id": self.node_id,
            "instance_id": self.instance_id,
            "route": self.route,
            "endpoint": self.endpoint,
            "authority_epoch": self.authority_epoch,
            "lane": self.lane,
            "profile": self.profile,
            "target_agent": self.target_agent,
            "route_generation": self.route_generation,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "RouteBinding":
        return cls(
            generation_id=str(payload["generation_id"]),
            node_id=str(payload["node_id"]),
            instance_id=str(payload["instance_id"]),
            route=str(payload["route"]),
            endpoint=str(payload["endpoint"]),
            authority_epoch=int(payload["authority_epoch"]),
            lane=str(payload["lane"]),
            profile=str(payload["profile"]),
            target_agent=str(payload["target_agent"]),
            route_generation=int(payload.get("route_generation", 1)),
        )

    @property
    def identity(self) -> tuple[str, str]:
        """The part that may never change for one task: which machine ran it."""
        return (self.node_id, self.instance_id)

    @property
    def compatibility(self) -> tuple[str, str, str]:
        """The part that may never change for one *node*: what kind of machine."""
        return (self.lane, self.profile, self.target_agent)


class Topology:
    """One activated generation of the executor park."""

    def __init__(
        self,
        *,
        generation_id: str,
        lanes: dict[str, Lane],
        nodes: dict[str, EffectiveNode],
        source: str,
        inventory: Inventory | None = None,
        lifecycle_head: str | None = None,
        node_state_dir: Path | None = None,
        identity_floor: dict[str, Any] | None = None,
        transport_records: dict[str, TransportRecord] | None = None,
    ) -> None:
        self.generation_id = generation_id
        self.lanes = dict(lanes)
        self.nodes = dict(nodes)
        self.source = source
        self.inventory = inventory
        self.lifecycle_head = lifecycle_head
        #: Where the lifecycle log lives, so this projection can be *re-read*
        #: rather than trusted.  A topology object is a snapshot; a snapshot is
        #: exactly what a drain has to be able to invalidate.
        self.node_state_dir = Path(node_state_dir) if node_state_dir else None
        self.identity_floor = identity_floor
        self.transport_records = transport_records

    # -- freshness -----------------------------------------------------

    def live(self) -> "Topology":
        """Re-project the lifecycle log against the same inventory generation.

        Called by the claim authority inside the transaction that would append
        `task_claimed`.  The inventory is a root-owned file that changes only
        with a reviewed redeploy, so it stays pinned; the lifecycle log changes
        every time the owner drains, relocates or revokes something, so it is
        never taken from a cache.

        A topology with no state directory is a pure projection — a conformance
        check or a rendered report — and answers for itself.
        """
        if self.inventory is None or self.node_state_dir is None:
            return self
        log = NodeLog(self.node_state_dir)
        records = log.read_verified()
        if self.identity_floor is not None:
            from .identity_floor import assert_inventory_authorized

            assert_inventory_authorized(self.identity_floor, self.inventory, records)
        return build_topology(
            self.inventory,
            project_lifecycles(records),
            lifecycle_head=(
                str(records[-1]["record_sha256"]) if records else "0" * 64
            ),
            state_dir=self.node_state_dir,
            # A generation that was activated stays activated: re-checking
            # compatibility here would let an unrelated lane edit take a claim
            # transaction down mid-flight.
            require_compatible=False,
            identity_floor=self.identity_floor,
        )

    # -- lanes ---------------------------------------------------------

    @property
    def legacy(self) -> bool:
        return self.inventory is None

    def lane(self, name: str) -> Lane:
        try:
            return self.lanes[name]
        except KeyError as error:
            raise AiLinkError(f"unknown lane: {name}") from error

    def drained_nodes(self) -> list[dict[str, str]]:
        return [{"node_id": node.node_id, "lane": node.lane, "state": node.state}
                for node in self.live().nodes.values() if node.state in {"draining", "disabled"}]

    def lane_nodes(self, lane: str) -> list[EffectiveNode]:
        return [node for node in self.nodes.values() if node.lane == lane]

    def lane_profiles(self, lane: str) -> frozenset[str]:
        """Node profiles serving `lane`; the built-in mapping when it has none.

        Behaviour that belongs to a kind of executor (agent x platform) asks
        this instead of comparing lane names, so a new node of the same kind
        gets the same policy under any name.
        """
        profiles = {node.profile for node in self.lane_nodes(lane)}
        if not profiles and lane in LEGACY_PROFILES:
            profiles = {LEGACY_PROFILES[lane]}
        return frozenset(profiles)

    def lane_endpoints(self, lane: str) -> frozenset[str]:
        """Pinned endpoints that may serve `lane`; the built-in one when none."""
        endpoints = {route.endpoint for node in self.lane_nodes(lane)
                     for route in node.node.routes.values()}
        if not endpoints and lane in LEGACY_ENDPOINTS:
            endpoints = {LEGACY_ENDPOINTS[lane]}
        return frozenset(endpoints)

    def kind(self, lane: str) -> ExecutorKind:
        """The executor kind serving `lane` in this generation."""
        endpoints = self.lane_endpoints(lane)
        records = self.transport_records
        transport_snapshot = None if records is None else tuple(
            records[name] for name in sorted(endpoints) if name in records
        )
        return ExecutorKind(self.lane_profiles(lane), endpoints, transport_snapshot)

    def check_named_mac_submission(
        self, lane: str, mode: str, fallback_lanes=(), *, owner: bool, delegated: bool,
    ) -> None:
        if any(self.kind(fallback).owner_read_only() for fallback in fallback_lanes):
            raise UsageError("a named macOS node requires an explicit target and cannot be a fallback")
        if not self.kind(lane).owner_read_only():
            return
        if mode not in {"ask", "review"}:
            raise UsageError(f"{lane} supports only owner ask and review in this release ({mode} is disabled)")
        if not owner or delegated:
            raise UsageError(f"{lane} accepts only direct owner tasks with family relay disabled")
        if fallback_lanes:
            raise UsageError(f"{lane} requires a fixed target without fallback lanes")

    def writer_for(self, lane: str) -> EffectiveNode | None:
        for node in sorted(self.lane_nodes(lane), key=lambda item: item.node_id):
            if node.node.exclusive_write:
                return node
        return None

    def capacity(self, lane: str) -> int:
        """Total concurrency the current generation grants a lane.

        In the legacy generation this is exactly `LANES[lane].concurrency`.  In a
        projected generation it is the sum over the lane's *schedulable* nodes,
        so draining the only node of a lane takes its capacity to zero and the
        lane simply stops claiming — the queue is untouched.
        """
        members = self.lane_nodes(lane)
        if not members:
            return self.lane(lane).concurrency
        capacity = sum(node.node.capacity for node in members if node.schedulable)
        return min(capacity, 1) if self.kind(lane).owner_read_only() else capacity

    def placement(
        self, lane: str, in_flight: dict[str, int] | None = None
    ) -> Placement:
        """Whether this lane may admit one more task, and *on which node*.

        `in_flight` counts admitted work per node so placement can enforce each
        node's capacity independently of the lane's total capacity.
        """
        if lane not in self.lanes:
            return Placement(lane, False, f"lane {lane} is not in generation {self.generation_id}")
        busy = dict(in_flight or {})
        members = self.lane_nodes(lane)
        if not members:
            # A legacy generation has no node records at all; the lane table is
            # the authority and capacity is enforced by the resource gate.
            return Placement(lane, True, "legacy lane table", None, self.lane(lane).concurrency)
        schedulable = sorted(
            (node for node in members if node.schedulable), key=lambda item: item.node_id
        )
        kind = self.kind(lane)
        single_slot = kind.owner_read_only()
        capacity = sum(node.node.capacity for node in schedulable)
        if single_slot:
            capacity = min(capacity, 1)
        if not schedulable:
            states = ", ".join(
                sorted(
                    {
                        f"{node.node_id}={node.state}/{node.health}"
                        for node in members
                    }
                )
            )
            return Placement(
                lane,
                False,
                f"no node of lane {lane} is accepting new work ({states}); already "
                "admitted work keeps running and the queue is preserved",
                None,
                0,
            )
        # A write resource has exactly one fenced owner. Scaling it out is an
        # owner decision expressed as a read profile, never a scheduler choice.
        writer = self.writer_for(lane)
        eligible = (
            [writer] if writer is not None and writer.schedulable else schedulable
        )
        served: list[EffectiveNode] = []
        refusals: list[str] = []
        for node in eligible:
            try:
                self.binding_on(node)
            except AiLinkError as error:
                refusals.append(f"{node.node_id}: {error}")
            else:
                served.append(node)
        if not served:
            return Placement(
                lane,
                False,
                f"no node of lane {lane} has a served active route "
                f"({'; '.join(refusals)}); the task stays queued",
                None,
                0,
            )
        for node in served:
            slots = sum(busy.values()) if single_slot else busy.get(node.node_id, 0)
            limit = 1 if single_slot else node.node.capacity
            if kind.provider_manages_capacity() or slots < limit:
                return Placement(
                    lane,
                    True,
                    f"{node.node_id} is active on route {node.active_route} "
                    f"({slots}/{limit} in flight)",
                    node.node_id,
                    capacity,
                )
        occupied = ", ".join(
            f"{node.node_id}={busy.get(node.node_id, 0)}/{node.node.capacity}"
            for node in served
        )
        return Placement(
            lane,
            False,
            f"every eligible node of lane {lane} is at capacity ({occupied}); the "
            "task keeps its place in the queue",
            None,
            capacity,
        )

    # -- route binding -------------------------------------------------

    def binding_for(
        self, lane: str, in_flight: dict[str, int] | None = None
    ) -> RouteBinding | None:
        """The binding a fresh claim on this lane would record."""
        placement = self.placement(lane, in_flight)
        if not placement.ok or placement.node_id is None:
            return None
        return self.binding_on(self.nodes[placement.node_id])

    def binding_on(self, node: EffectiveNode) -> RouteBinding:
        route = node.route()
        binding = RouteBinding(
            generation_id=self.generation_id,
            node_id=node.node_id,
            instance_id=node.instance_id,
            route=route.name,
            endpoint=route.endpoint,
            authority_epoch=node.authority_epoch,
            lane=node.lane,
            profile=node.profile,
            target_agent=node.target_agent,
            route_generation=node.route_generation,
        )
        # A binding is authority output.  Resolve it through the root-owned
        # transport table before returning it so an unknown or declared-only
        # endpoint can never reach the ledger and fail later at execution.
        route_for_binding(binding)
        return binding

    def honours(self, binding: RouteBinding) -> tuple[bool, str]:
        """May a task already bound to `binding` be claimed again right now?

        The answers that matter, and why each is what it is:

        * **the generation no longer carries node records at all** — refuse.
          Rolling back to the legacy lane table while a task is bound to a node
          would execute that task through a legacy adapter that never agreed to
          run it.  The rollback is not blocked; this one task is;
        * **the node is gone, revoked, draining or observed down** — refuse.  The
          owner has to approve a fallback; a write task must never quietly
          appear on another machine;
        * **the node is here but its incarnation or epoch moved** — refuse.  The
          identity was fenced, so the old plan is stale by construction;
        * **the node changed lane, profile or provider** — refuse.  This is the
          case identity alone cannot see: same `node_id`, same `instance_id`,
          different machine class.  A generation that does this is refused when
          it is projected, and a binding that survived one is refused here;
        * **the node moved to another pinned route** — allowed.  The task keeps
          its node and takes the new transport, which is what relocate is for.
        """
        node = self.nodes.get(binding.node_id)
        if node is None:
            if not self.nodes:
                return False, (
                    f"task is bound to node {binding.node_id}, and the running "
                    f"generation {self.generation_id} carries no node records; a "
                    "bound task is never executed through the legacy adapter — "
                    "retain the referenced generation until it finishes"
                )
            return False, (
                f"node {binding.node_id} is not in generation {self.generation_id}; "
                "an admitted task is never silently moved to another node"
            )
        if node.state == "revoked":
            return False, f"node {binding.node_id} is revoked"
        if not node.authorized:
            return False, (
                f"node {binding.node_id} is {node.state} and is not admitting work"
            )
        if not node.schedulable:
            return False, (
                f"node {binding.node_id} was observed {node.health}; the claim waits "
                "for the observation to clear or expire"
            )
        if node.instance_id != binding.instance_id:
            return False, (
                f"node {binding.node_id} was replaced (instance {binding.instance_id} "
                f"-> {node.instance_id}); the previous incarnation is fenced"
            )
        if (node.lane, node.profile, node.target_agent) != binding.compatibility:
            return False, (
                f"node {binding.node_id} is now {node.lane}/{node.profile}/"
                f"{node.target_agent} and the task is bound to "
                f"{'/'.join(binding.compatibility)}; an identity may not change "
                "what kind of machine it is"
            )
        if node.authority_epoch > binding.authority_epoch:
            return False, (
                f"node {binding.node_id} authority epoch moved "
                f"{binding.authority_epoch} -> {node.authority_epoch}; the bound "
                "plan is stale"
            )
        try:
            self.binding_on(node)
        except AiLinkError as error:
            return False, (
                f"node {binding.node_id} cannot accept a claim on its active route: "
                f"{error}"
            )
        return True, f"{binding.node_id} still honours the bound plan"

    def permits_execution(self, binding: RouteBinding) -> tuple[bool, str]:
        """May work *already bound* to `binding` keep executing right now?

        Deliberately not `honours`.  The two questions differ in exactly one
        place and that place is the whole point of `drain`:

        * `honours` decides whether a **new claim** may be made.  A draining node
          takes no new work, so it answers no;
        * this decides whether the **exact bound incarnation** may finish the
          work it already holds.  A draining node must answer yes, or `drain`
          would kill the running write it was invented to let finish.

        Everything else is stricter here than a claim, because this is the check
        a signed capability is minted and admitted against:

        * the node is gone, revoked, disabled or pending — refuse.  Only `active`
          and `draining` are incarnations that still hold work;
        * the incarnation moved — refuse.  A replacement is a different machine;
        * the epoch moved — refuse.  That is what revoke/replace raise, and it is
          what makes every capability minted before them stale at once;
        * lane, profile or provider moved — refuse.  Identity alone cannot see
          this, and it is the case where a token would still verify while naming
          a different machine class;
        * the pinned route generation moved — refuse.  A relocate landed under a
          running attempt.  The route of a running attempt is immutable, so the
          answer is not to switch wire silently: the attempt is refused a fresh
          capability until it is reclaimed onto the new route or finished.

        Observed health is *not* consulted.  An expired probe must never fence
        durable work; refusing a `get` because a machine missed one heartbeat is
        how a finished result becomes an unrecoverable one.
        """
        node = self.nodes.get(binding.node_id)
        if node is None:
            if not self.nodes:
                return False, (
                    f"the running generation {self.generation_id} carries no node "
                    f"records and this work is bound to {binding.node_id}; a bound "
                    "execution is never completed through the legacy adapter"
                )
            return False, (
                f"node {binding.node_id} is not in generation {self.generation_id}"
            )
        if node.state not in ("active", "draining"):
            return False, (
                f"node {binding.node_id} is {node.state}; only an active or "
                "draining incarnation may finish work it already holds"
            )
        if node.instance_id != binding.instance_id:
            return False, (
                f"node {binding.node_id} was replaced (instance "
                f"{binding.instance_id} -> {node.instance_id}); the previous "
                "incarnation is fenced and its late work is refused"
            )
        if (node.lane, node.profile, node.target_agent) != binding.compatibility:
            return False, (
                f"node {binding.node_id} is now {node.lane}/{node.profile}/"
                f"{node.target_agent} and the work is bound to "
                f"{'/'.join(binding.compatibility)}"
            )
        if node.authority_epoch != binding.authority_epoch:
            return False, (
                f"node {binding.node_id} authority epoch moved "
                f"{binding.authority_epoch} -> {node.authority_epoch}; every "
                "capability minted under the old epoch is stale"
            )
        if node.route_generation != binding.route_generation:
            return False, (
                f"node {binding.node_id} moved to route {node.active_route!r} "
                f"(route generation {binding.route_generation} -> "
                f"{node.route_generation}); a running attempt never migrates in "
                "place — reclaim it onto the new route or let it finish and "
                "relocate afterwards"
            )
        route = node.route()
        if route.endpoint != binding.endpoint:  # pragma: no cover - defensive
            return False, (
                f"node {binding.node_id} now answers on endpoint {route.endpoint!r}, "
                f"not the bound {binding.endpoint!r}"
            )
        return True, f"{binding.node_id} still holds this exact work"

    def execution_route(self, binding: RouteBinding):
        """The typed transport this bound work is allowed to use, or a refusal."""
        from .execution_routes import route_for_binding

        allowed, detail = self.permits_execution(binding)
        if not allowed:
            raise AiLinkError(f"execution binding is fenced: {detail}")
        return route_for_binding(binding)

    def rebind(self, binding: RouteBinding) -> RouteBinding:
        """The same node, at whatever route it currently answers on.

        Called on a re-claim.  Node and incarnation are carried over unchanged;
        only the transport record, its generation and the generation label may
        move, which is precisely what `relocate` is allowed to change.
        """
        node = self.nodes.get(binding.node_id)
        if node is None:
            return binding
        return self.binding_on(node)

    # -- reporting -----------------------------------------------------

    def describe(self) -> dict[str, Any]:
        from .host_lanes import host_served_lanes

        # Read once per report, not once per lane.
        served_live = set(host_served_lanes())
        return {
            "generation_id": self.generation_id,
            "source": self.source,
            "legacy": self.legacy,
            "lifecycle_head": self.lifecycle_head,
            "lanes": [
                {
                    "lane": name,
                    "host": lane.host,
                    "target_agent": lane.target_agent,
                    "concurrency": lane.concurrency,
                    "capacity": self.capacity(name),
                    "served_live": name in served_live,
                    "nodes": [
                        node.describe() for node in sorted(
                            self.lane_nodes(name), key=lambda item: item.node_id
                        )
                    ],
                    "placement": self.placement(name).describe(),
                }
                for name, lane in sorted(self.lanes.items())
            ],
        }


# ---------------------------------------------------------------------------
# building a topology
# ---------------------------------------------------------------------------


def legacy_topology() -> Topology:
    """Today's behaviour, named as a generation so it can be rolled back to."""
    return Topology(
        generation_id=LEGACY_GENERATION_ID,
        lanes={
            name: lane for name, lane in LANES.items()
            if name not in INVENTORY_ONLY_LANES
        },
        nodes={},
        source="ai_link.lanes.LANES",
        inventory=None,
    )


def project_lanes(nodes: dict[str, EffectiveNode]) -> dict[str, Lane]:
    """Turn node records into the lane table the rest of the system speaks.

    Lane *descriptions* are taken from the legacy table when the lane exists
    there, so a projected generation of today's park produces the same help text
    an operator already knows.
    """
    lanes: dict[str, Lane] = {}
    grouped: dict[str, list[EffectiveNode]] = {}
    for node in nodes.values():
        grouped.setdefault(node.lane, []).append(node)
    for name, members in sorted(grouped.items()):
        first = sorted(members, key=lambda item: item.node_id)[0]
        legacy = LANES.get(name)
        concurrency = sum(node.node.capacity for node in members)
        lanes[name] = Lane(
            name=name,
            host=first.node.host,
            target_agent=first.node.target_agent,
            concurrency=concurrency,
            description=(
                legacy.description
                if legacy is not None
                else f"{PROFILES[first.node.profile].description} ({name})"
            ),
        )
    return lanes


def compatibility_violations(lanes: dict[str, Lane]) -> list[str]:
    """What would break if this generation were activated.

    The host's runner configuration determines which built-in lanes must be
    present. Any generation that defines a previously served lane still has to
    preserve its provider, host and minimum concurrency.
    """
    from .host_lanes import host_served_lanes

    enabled = frozenset(host_served_lanes())
    problems: list[str] = []
    for name in SERVED_LIVE_LANES:
        legacy = LANES[name]
        candidate = lanes.get(name)
        if candidate is None:
            if name not in enabled or name in MIGRATABLE_SERVED_LANES:
                continue
            problems.append(
                f"lane {name} is served live and is missing from the generation"
            )
            continue
        if candidate.target_agent != legacy.target_agent:
            problems.append(
                f"lane {name} changes provider {legacy.target_agent} -> "
                f"{candidate.target_agent}; accepted tasks name the old one"
            )
        if candidate.host != legacy.host:
            problems.append(
                f"lane {name} changes host token {legacy.host} -> {candidate.host}"
            )
        if candidate.concurrency < legacy.concurrency:
            problems.append(
                f"lane {name} reduces concurrency {legacy.concurrency} -> "
                f"{candidate.concurrency}; drain the node instead of shrinking the lane"
            )
    for host in ("local", CODEX_MAC, CODEX_LINUX):
        name = lane_for("grok", host)
        candidate = lanes.get(name)
        if candidate is not None and name in SERVED_LIVE_LANES:  # pragma: no cover
            problems.append(f"lane {name} must remain unserved")
    return problems


def build_topology(
    inventory: Inventory,
    lifecycles: dict[str, NodeLifecycle] | None = None,
    *,
    lifecycle_head: str | None = None,
    require_compatible: bool = True,
    state_dir: Path | None = None,
    identity_floor: dict[str, Any] | None = None,
    transport_records: dict[str, TransportRecord] | None = None,
) -> Topology:
    """Project one inventory generation, refusing an incompatible one.

    Pass `state_dir` for anything that will make a decision: the log is read
    here, the resulting topology remembers where it came from, and `live()` can
    re-read it inside the transaction that acts on it.  Passing `lifecycles`
    directly is for conformance tooling and rendering, which decide nothing.
    """
    if state_dir is not None:
        log = NodeLog(Path(state_dir))
        if lifecycles is None:
            lifecycles = log.lifecycles()
        if lifecycle_head is None:
            lifecycle_head = log.head()
    nodes = effective_nodes(inventory, lifecycles)
    lanes = project_lanes(nodes)
    # Only deliberately unserved legacy lanes survive without a node record, so
    # `resolve_lane` keeps its historical Grok refusal.  A served-live lane may
    # never be supplied by the legacy table here: doing that masks a missing
    # executor in the candidate generation and strands its existing queue.
    merged = {
        name: lane
        for name, lane in LANES.items()
        if name not in SERVED_LIVE_LANES
    }
    merged.update(lanes)
    if require_compatible:
        problems = compatibility_violations(merged)
        if problems:
            raise AiLinkError(
                "the staged inventory generation is not compatible with the "
                "running one: " + "; ".join(problems)
            )
    # This is acceptance, not compatibility.  Tooling uses
    # ``require_compatible=False`` to render/diff a candidate, but no installed
    # inventory may name an unknown endpoint or make an unserved default route
    # claimable.  Keep this check unconditional so stage, activate and runtime
    # startup all fail closed at the same boundary.
    transport_records = assert_supported(inventory, LANES, records=transport_records)
    generation_id = (
        f"{inventory.generation_id}"
        if lifecycle_head in (None, "0" * 64)
        else f"{inventory.generation_id}-{str(lifecycle_head)[:8]}"
    )
    return Topology(
        generation_id=generation_id,
        lanes=merged,
        nodes=nodes,
        source=inventory.source,
        inventory=inventory,
        lifecycle_head=lifecycle_head,
        node_state_dir=state_dir,
        identity_floor=identity_floor,
        transport_records=transport_records,
    )


def current_topology(
    *,
    inventory_path: Path | None = None,
    state_dir: Path | None = None,
    identity_floor_path: Path | None = None,
    activation_journal_path: Path | None = None,
    identity_expected_uid: int | None = None,
) -> Topology:
    """The generation this process must obey.

    Dual read on purpose: an installation with no staged inventory keeps running
    on the legacy lane table, and a partially completed migration never leaves
    the contour without a topology.
    """
    path = inventory_path if inventory_path is not None else installed_inventory_path()
    if path is None:
        return legacy_topology()
    inventory, inventory_bytes = load_inventory_bytes(path)
    floor = None
    enforce_identity = (
        Path(path) == SYSTEM_INVENTORY_PATH or identity_floor_path is not None
    )
    if enforce_identity:
        from .identity_floor import (
            SYSTEM_ACTIVATION_JOURNAL_PATH,
            SYSTEM_IDENTITY_FLOOR_PATH,
            assert_inventory_authorized,
            coherent_floor_for_live,
        )

        expected_uid = 0 if identity_expected_uid is None else identity_expected_uid
        floor = coherent_floor_for_live(
            inventory_bytes,
            identity_floor_path or SYSTEM_IDENTITY_FLOOR_PATH,
            activation_journal_path or SYSTEM_ACTIVATION_JOURNAL_PATH,
            expected_uid=expected_uid,
        )
        records = NodeLog(Path(state_dir)).read_verified() if state_dir is not None else []
        assert_inventory_authorized(floor, inventory, records)
    if state_dir is None:
        return build_topology(inventory, identity_floor=floor)
    return build_topology(
        inventory, state_dir=Path(state_dir), identity_floor=floor
    )


# ---------------------------------------------------------------------------
# generating the compatible projection of today's park
# ---------------------------------------------------------------------------


def legacy_projection(
    *,
    node_ids: dict[str, str] | None = None,
    instance_ids: dict[str, str] | None = None,
    generation: int = 1,
    endpoints: dict[str, str] | None = None,
) -> Inventory:
    """An inventory that projects exactly onto today's lane table.

    This is what `install/stage-inventory.py --from-legacy` writes, and what the
    conformance harness compares a hand-written generation against.  Identities
    are random unless the caller supplies them, so re-running it does not
    silently reuse an identity that has been revoked.
    """
    chosen_ids = dict(node_ids or {})
    chosen_instances = dict(instance_ids or {})
    chosen_endpoints = dict(endpoints or {})
    nodes: dict[str, Any] = {}
    for name, lane in sorted(LANES.items()):
        if name in INVENTORY_ONLY_LANES:
            continue
        node_id = chosen_ids.get(name) or new_node_id()
        endpoint = chosen_endpoints.get(name) or LEGACY_ENDPOINTS[name]
        # The transport is a property of the installed endpoint, never a guess
        # from the host word: a pinned worker lane can use a local dispatcher,
        # which opens its own SSH connection, and calling that an `ssh` route
        # here would make the projection disagree with the transport table the
        # execution path resolves against.
        transport = INSTALLED_TRANSPORTS[endpoint].transport
        nodes[node_id] = {
            "profile": LEGACY_PROFILES[name],
            "lane": name,
            "host": lane.host,
            "capacity": lane.concurrency,
            "state": "active",
            "authority_epoch": 1,
            "instance_id": chosen_instances.get(name) or new_instance_id(),
            "exclusive_write": PROFILES[LEGACY_PROFILES[name]].writes,
            "routes": {
                "primary": {
                    "transport": transport,
                    "endpoint": endpoint,
                    "preference": 1,
                    "description": lane.description[:200],
                }
            },
            "default_route": "primary",
            "description": lane.description[:200],
        }
    return parse_inventory(
        {"schema_version": 1, "generation": generation, "nodes": nodes},
        source="legacy-projection",
    )


def generation_digest(topology: Topology) -> str:
    """A stable digest of what a generation actually decides.

    Used by the install/verify tooling so "the same generation" means the same
    placement decisions, not merely the same file name.
    """
    return hash_object(
        {
            "generation_id": topology.generation_id,
            "lanes": {
                name: {
                    "host": lane.host,
                    "target_agent": lane.target_agent,
                    "concurrency": lane.concurrency,
                    "capacity": topology.capacity(name),
                }
                for name, lane in sorted(topology.lanes.items())
            },
            "nodes": {
                node_id: {
                    "lane": node.lane,
                    "state": node.state,
                    "route": node.active_route,
                    "endpoint": node.route().endpoint,
                    "instance_id": node.instance_id,
                    "authority_epoch": node.authority_epoch,
                }
                for node_id, node in sorted(topology.nodes.items())
            },
        }
    )
