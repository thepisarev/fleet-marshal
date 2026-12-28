"""Bind task claims to an execution node at the authority.

`ClaimAuthority.authorise` reads the latest lifecycle records and active
inventory within the transaction that appends the claim. It checks capacity
per node to avoid overbooking, then writes the selected route into the payload.
Claims containing a client-supplied route are rejected to enforce this boundary.

The local ledger applies placement under its file lock. The broker service
applies placement within its SQLite transaction across a privilege boundary.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator

from .errors import AiLinkError, ConflictError, ForbiddenError
from .state import LANE_SLOT_STATES, TaskState


#: The events whose payload names a machine. Nothing else is placement.
PLACEMENT_EVENTS = frozenset({"task_claimed", "task_reclaimed"})


@dataclass(frozen=True)
class ClaimDecision:
    """The authority's answer, with the reason attached either way."""

    ok: bool
    detail: str
    binding: Any = None

    def describe(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "detail": self.detail,
            "route": self.binding.to_payload() if self.binding is not None else None,
        }


def in_flight_by_node(
    states: Iterable[TaskState], lane: str, *, topology=None, exclude: str | None = None
) -> dict[str, int]:
    """How many admitted tasks each node of `lane` is currently carrying.

    Derived from the ledger projection rather than kept as a counter: a counter
    is a second source of truth that can disagree with history after a crash,
    and the whole point of this transaction is that there is one.

    A busy task with no binding was admitted under the legacy generation and is
    counted against no node — it is not running on one.
    """
    # Sibling executor accounts share a physical Linux node. Project sibling
    # occupancy onto this lane's node IDs for both admission and diagnostics.
    peers = {}
    if topology is not None:
        linux_profiles = {"codex-linux", "claude-linux"}
        for member in topology.lane_nodes(lane):
            if member.node.profile not in linux_profiles:
                continue
            for other in topology.nodes.values():
                if (other.node.host == member.node.host and other.node.profile in linux_profiles
                        and other.node.lane != lane):
                    peers[other.node_id] = member.node_id
    counts: dict[str, int] = {}
    for state in states:
        if getattr(state, "mode", None) == "dot" or state.status not in LANE_SLOT_STATES:
            continue
        if exclude is not None and state.task_id == exclude:
            continue
        binding = state.route_binding
        if not binding:
            continue
        node_id = str(binding.get("node_id", ""))
        if state.lane != lane:
            node_id = peers.get(node_id, "")
        if node_id:
            counts[node_id] = counts.get(node_id, 0) + 1
    return counts


class ClaimAuthority:
    """Derives placement from live state, inside the caller's transaction.

    `provider` returns the topology this installation obeys, or `None` for the
    legacy generation. It is called on **every** decision and its result is
    immediately `live()`-refreshed, so a lifecycle record written a millisecond
    ago is seen. That is the cost of correctness here and it is one small file
    read under a lock that is already held.
    """

    def __init__(self, provider: Callable[[], Any]) -> None:
        self._provider = provider

    # -- deciding ------------------------------------------------------

    def topology(self):
        topology = self._provider()
        return None if topology is None else topology.live()

    @contextmanager
    def serialized(self, event: str) -> Iterator[None]:
        """Serialize a claim with lifecycle mutation, after the task lock.

        The caller already holds its ledger flock or SQLite writer transaction.
        We then take ``nodes.lock`` and keep it until the claim record is durable.
        Node mutation takes the same order in controld.  No code may acquire the
        task authority while holding ``nodes.lock``; that one-way order is what
        prevents a global deadlock while giving drain/claim one linear cutoff.
        """
        topology = self._provider()
        if (
            event not in PLACEMENT_EVENTS
            or topology is None
            or topology.node_state_dir is None
        ):
            yield
            return
        from .nodes import NodeLog

        with NodeLog(topology.node_state_dir).locked():
            yield

    def decide(
        self,
        *,
        lane: str,
        task_id: str,
        states: dict[str, TaskState],
    ) -> ClaimDecision:
        from .topology import RouteBinding

        topology = self.topology()
        state = states.get(task_id)
        existing = state.route_binding if state is not None else None
        dot = state is not None and state.mode == "dot"
        if dot and any(
            peer.task_id != task_id and peer.mode == "dot"
            and peer.status in LANE_SLOT_STATES
            for peer in states.values()
        ):
            return ClaimDecision(False, "Dot room is already occupied")

        if topology is None or topology.legacy or not topology.nodes:
            # The shipped state: no inventory generation is staged, the lane
            # table is the authority and no binding is recorded. Byte-identical
            # to the behaviour before Mobility v2 existed — *unless* this task is
            # already bound to a node, which means the contour rolled back to a
            # generation that cannot honour it. Running it anyway would execute
            # bound work through a legacy adapter that never agreed to run it, so
            # the task waits for its generation to come back instead.
            if existing is not None:
                return ClaimDecision(
                    False,
                    f"task {task_id} is bound to node {existing.get('node_id')} and the "
                    "running generation carries no node records; retain the "
                    "referenced inventory generation until this task finishes, or "
                    "cancel it — it is never silently run through a legacy adapter",
                )
            return ClaimDecision(True, "legacy generation records no route binding")

        busy = {} if dot else in_flight_by_node(states.values(), lane, topology=topology, exclude=task_id)

        if existing is not None:
            bound = RouteBinding.from_payload(existing)
            allowed, detail = topology.honours(bound)
            if not allowed:
                return ClaimDecision(False, detail)
            node = topology.nodes[bound.node_id]
            kind = topology.kind(lane)
            single_slot = kind.owner_read_only()
            slots = sum(busy.values()) if single_slot else busy.get(node.node_id, 0)
            limit = 1 if single_slot else node.node.capacity
            if not kind.provider_manages_capacity() and slots >= limit:
                return ClaimDecision(
                    False,
                    f"node {node.node_id} is at capacity "
                    f"({slots}/{limit}); the bound task "
                    "waits for its own machine rather than moving",
                )
            return ClaimDecision(
                True, f"re-claim on the bound node {node.node_id}", topology.rebind(bound)
            )

        placement = topology.placement(lane, busy)
        if not placement.ok or placement.node_id is None:
            return ClaimDecision(False, placement.detail)
        binding = topology.binding_on(topology.nodes[placement.node_id])
        return ClaimDecision(True, placement.detail, binding)

    # -- enforcing -----------------------------------------------------

    def authorise(
        self,
        *,
        event: str,
        task_id: str,
        payload: dict[str, Any],
        states: dict[str, TaskState],
    ) -> dict[str, Any]:
        """Return the payload the authority is willing to record.

        Raises `ForbiddenError` when the caller tried to decide for us, and
        `ConflictError` when placement refuses — the same class the claim path
        already treats as "not now, stay queued", so a refusal never fails a
        task and never moves it.
        """
        if event not in PLACEMENT_EVENTS:
            return payload
        if "route" in payload:
            raise ForbiddenError(
                "a claim request may not carry payload.route: which node runs a "
                "task is derived by the control authority inside the claim "
                "transaction, from the inventory generation and the node "
                "lifecycle log. A client-supplied binding is refused, not merged."
            )
        lane = payload.get("lane")
        if not isinstance(lane, str) or not lane:
            raise AiLinkError("a claim payload must name its lane")
        decision = self.decide(lane=lane, task_id=task_id, states=states)
        if not decision.ok:
            raise ConflictError(f"placement refused: {decision.detail}")
        if decision.binding is None:
            return payload
        return {**payload, "route": decision.binding.to_payload()}


def placement_refusal(error: Exception) -> bool:
    """Whether an append failure means "stay queued" rather than "fail"."""
    return isinstance(error, ConflictError) and "placement refused" in str(error)
