"""Resource gates.

A gate decides whether a *claim* may proceed. It never decides whether a
`submit` is accepted — accepting work while a lane is busy is the entire point
of a durable queue.

A gate only ever reads. It has no power to free resources, and in particular it
never stops, interrupts or signals an owner's live session: if the host is busy
the queued task simply stays queued.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .core_profile import COORDINATOR
from .topology import recorded_kind


@dataclass
class GateDecision:
    ok: bool
    detail: str
    facts: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        return {"ok": self.ok, "detail": self.detail, "facts": self.facts}


class ResourceGate:
    name = "gate"

    def check(self) -> GateDecision:  # pragma: no cover - interface
        raise NotImplementedError


@dataclass
class FakeGate(ResourceGate):
    """Deterministic gate for tests and for `--dry-run` inspection."""

    ok: bool = True
    detail: str = "fake gate"
    facts: dict[str, Any] = field(default_factory=dict)
    name: str = "fake"

    def check(self) -> GateDecision:
        return GateDecision(self.ok, self.detail, dict(self.facts))


class CoordinatorHostGate(ResourceGate):
    """Total-host memory/swap/load gate for the coordinator's Claude lane.

    Thresholds match the review gate's so one machine is not governed by two
    different opinions of "busy".
    """

    name = f"{COORDINATOR}-host"
    # Every new claim leaves a conservative reserve for the system and for the
    # session's first growth. Existing interactive Claude sessions already reduce
    # MemAvailable, so they are accounted even when they are not in AI-Link's
    # ledger. The scheduler starts at most one new session per lane tick, then
    # measures again; it never burst-claims eight against one stale reading.
    min_available_kib = 768 * 1024
    min_swap_free_kib = 512 * 1024
    min_disk_free_bytes = 2 * 1024 * 1024 * 1024
    min_disk_free_fraction = 0.10
    max_load = 3.0

    def __init__(
        self,
        proc: Path | None = None,
        platform: str | None = None,
        disk: Path | None = None,
    ) -> None:
        #: Require a successful read when the caller explicitly supplies procfs.
        self.explicit_proc = proc is not None
        self.proc = Path(proc) if proc else Path("/proc")
        self.platform = platform or sys.platform
        # Never statvfs /proc: it is a pseudo-filesystem and commonly reports
        # zero blocks, which would fail every healthy claim. Measure the
        # filesystem that actually stores runner state/CAS, falling back to /.
        default_disk = Path("/var/lib/ai-link-runner")
        self.disk = Path(disk) if disk else (default_disk if default_disk.exists() else Path("/"))

    def _meminfo(self) -> dict[str, int]:
        values: dict[str, int] = {}
        for line in (self.proc / "meminfo").read_text(encoding="utf-8").splitlines():
            key, _, rest = line.partition(":")
            parts = rest.split()
            if parts and parts[0].isdigit():
                values[key] = int(parts[0])
        return values

    def _load1(self) -> float:
        try:
            return os.getloadavg()[0]
        except (OSError, AttributeError):  # pragma: no cover - unusual platforms
            return 0.0

    def _procfs(self) -> tuple[int, int, float] | GateDecision:
        try:
            memory = self._meminfo()
            load1 = float((self.proc / "loadavg").read_text(encoding="utf-8").split()[0])
        except (OSError, ValueError, IndexError) as error:
            return GateDecision(False, f"cannot read host resource state: {error}", {})
        return memory.get("MemAvailable", 0), memory.get("SwapFree", 0), load1

    def _portable(self) -> GateDecision:
        """Check load on platforms without procfs.

        Report memory as unmeasured and leave memory limits to the worker-side
        gate.
        """
        load1 = self._load1()
        facts = {"load1": load1, "memory": "unmeasured", "platform": self.platform}
        if load1 > self.max_load:
            return GateDecision(False, f"load1 {load1} exceeds {self.max_load}", facts)
        return GateDecision(
            True,
            f"load1 {load1} is within limits; memory is not measurable on "
            f"{self.platform}, so only the worker-side gate bounds it",
            facts,
        )

    def check(self) -> GateDecision:
        if not self.explicit_proc and not self.platform.startswith("linux"):
            return self._portable()
        probed = self._procfs()
        if isinstance(probed, GateDecision):
            return probed
        available, swap_free, load1 = probed
        try:
            disk = os.statvfs(self.disk)
            disk_free = disk.f_bavail * disk.f_frsize
            disk_total = disk.f_blocks * disk.f_frsize
        except OSError as error:
            return GateDecision(False, f"cannot read host disk state: {error}", {})
        facts = {
            "available_mib": available // 1024,
            "swap_free_mib": swap_free // 1024,
            "load1": load1,
            "disk_free_mib": disk_free // (1024 * 1024),
            "disk_free_percent": round((disk_free / disk_total) * 100, 2) if disk_total else 0,
        }
        if available < self.min_available_kib:
            return GateDecision(
                False,
                f"need at least {self.min_available_kib // 1024} MiB available RAM, "
                f"have {available // 1024} MiB",
                facts,
            )
        if swap_free < self.min_swap_free_kib:
            return GateDecision(
                False,
                f"need at least {self.min_swap_free_kib // 1024} MiB free swap, "
                f"have {swap_free // 1024} MiB",
                facts,
            )
        if load1 > self.max_load:
            return GateDecision(False, f"load1 {load1} exceeds {self.max_load}", facts)
        if disk_total <= 0 or disk_free < self.min_disk_free_bytes or (
            disk_free / disk_total < self.min_disk_free_fraction
        ):
            return GateDecision(
                False,
                "disk reserve is below 2 GiB or 10%; CAS-producing work stays queued",
                facts,
            )
        return GateDecision(True, "host has capacity", facts)


# Compatibility for callers that imported the original gate class.
KzHostGate = CoordinatorHostGate


class LaneCapacityGate(ResourceGate):
    """Concurrency limit for one lane, composed with a host gate."""

    def __init__(self, lane: str, concurrency: int, in_flight: int, inner: ResourceGate) -> None:
        self.lane = lane
        self.concurrency = concurrency
        self.in_flight = in_flight
        self.inner = inner
        self.name = f"lane:{lane}"

    def check(self) -> GateDecision:
        if self.in_flight >= self.concurrency and (not recorded_kind(self.lane).codex_on_darwin() or self.concurrency == 0):
            return GateDecision(
                False,
                f"lane {self.lane} is at capacity ({self.in_flight}/{self.concurrency}); "
                "the task stays queued and no live session is disturbed",
                {"lane": self.lane, "in_flight": self.in_flight, "concurrency": self.concurrency},
            )
        decision = self.inner.check()
        facts = {"lane": self.lane, "in_flight": self.in_flight, **decision.facts}
        return GateDecision(decision.ok, decision.detail, facts)


class DelegatedGate(ResourceGate):
    """For remote lanes the authoritative gate lives on the worker.

    `heavy` and `claude-worker-dispatch` already re-check reachability, RAM,
    disk, load and their own global job lock immediately before process
    creation, and fail fast with exit 69/75. Re-implementing a weaker copy of
    that here would only create a second opinion that can disagree.
    """

    def __init__(self, lane: str) -> None:
        self.lane = lane
        self.name = f"delegated:{lane}"

    def check(self) -> GateDecision:
        return GateDecision(
            True,
            f"{self.lane} capacity is enforced by the worker dispatcher at launch",
            {"delegated_to": "heavy/claude-worker-dispatch"},
        )


def gate_for_lane(
    lane: str, concurrency: int, in_flight: int, host: ResourceGate | None = None
) -> ResourceGate:
    inner = host or (CoordinatorHostGate() if recorded_kind(lane).agent_boundary("claude") else DelegatedGate(lane))
    return LaneCapacityGate(lane, concurrency, in_flight, inner)
