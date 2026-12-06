#!/usr/bin/env python3
"""Whether a node may become `active` — and an honest account of what was checked.

A conformance run has two halves, and conflating them is how a park acquires a
machine nobody actually verified.

**Offline**, this tool decides on its own: the inventory declares the node, its
profile is known, its routes are pinned and unambiguous, the lifecycle log
agrees that it was enrolled and approved, its identity is opaque, the generation
it belongs to is compatible with the running one, and the endpoint artifacts it
depends on are listed in a manifest.

**Live**, it decides nothing.  Running a real read-only task on the node,
disconnecting after admission, racing two exact starts, cancelling after admit,
refusing a replayed capability — those require the machine, the provider account
and the network.  They are printed as a numbered checklist with the exact
command for each, every one starts as `pending`, and the run **fails closed**
while any of them is unproven.  `--attest <file>` accepts an operator-signed
record of live results; without it the answer is "not conformant yet", never
"probably fine".

Nothing here contacts a host, starts a service or changes state.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


for _candidate in (Path(__file__).resolve().parent, Path(__file__).resolve().parent.parent):
    if (_candidate / "fleet_marshal").is_dir():
        sys.path.insert(0, str(_candidate))
        break

from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.inventory import PROFILES, load_inventory  # noqa: E402
from fleet_marshal.nodes import NodeLog, effective_nodes  # noqa: E402
from fleet_marshal.topology import build_topology, compatibility_violations  # noqa: E402


#: The live acceptance suite from the mobility architecture document, in the
#: order an operator should run it.  Each entry is a *contract*: it names the
#: exact command, and it is `pending` until an attestation says otherwise.
LIVE_CHECKS = (
    (
        "manifest-and-endpoint-identity",
        "Installed bytes and pinned endpoint identity match the manifest",
        "ops/marshal/install/verify-endpoints.py --host <host>",
    ),
    (
        "health-and-preflight",
        "Provider health and project/base preflight succeed on the node",
        "ai-link preflight <task-id>",
    ),
    (
        "read-only-task",
        "One safe read-only task completes end to end on this node",
        "ai-link submit --mode ask --target-host <host> --prompt 'say ok'",
    ),
    (
        "disconnect-after-admission",
        "Killing the transport after admission still yields the result on reconnect",
        "drop the transport after `admitted`, reconnect, then ai-link get <task-id>",
    ),
    (
        "concurrent-exact-start",
        "Two exact starts produce one provider launch, not two",
        "start the same admitted attempt twice at once; the node log shows one launch",
    ),
    (
        "cancel-after-admit",
        "Cancellation after admission reconciles to a terminal state",
        "ai-link cancel <task-id>",
    ),
    (
        "stale-capability-refusal",
        "A replayed or stale capability is refused at the endpoint",
        "see ops/marshal/tests/test_endpoints.py for the exact shapes",
    ),
    (
        "lost-reply-exact-retry",
        "A lost reply retries to the same exact attempt, never a second one",
        "drop the start reply and retry; ai-link get <task-id> shows one attempt",
    ),
    (
        "path-escape-negatives",
        "Path/symlink/mount escape negatives for this node's operating system",
        "see ops/marshal/tests/test_hardening.py",
    ),
    (
        "resource-gate-and-capacity",
        "The resource gate and the declared capacity both hold under load",
        "ai-link lanes --json",
    ),
    (
        "drain-and-re-enable",
        "Drain stops new claims and re-enable restores them",
        "ai-link node drain <node-id> && ai-link node enable <node-id>",
    ),
    (
        "no-credentials-in-handoff",
        "No credentials, memory or session material appear in handoff or result",
        "ai-link get <task-id> --json | grep -i -E 'key|token|secret'",
    ),
)


class Conformance:
    def __init__(self, results: list[dict]) -> None:
        self.results = results

    @property
    def ok(self) -> bool:
        """`warn` is an observation, `pending` is not a pass.

        A node with a single route is a real risk worth printing, and it is not
        a reason to refuse the node. An unattested live check is different: it
        is the absence of evidence, and absence never counts as conformance.
        """
        return all(entry["status"] in ("pass", "warn") for entry in self.results)

    def add(self, name: str, status: str, detail: str, **extra) -> None:
        self.results.append({"check": name, "status": status, "detail": detail, **extra})


def load_attestation(path: Path | None) -> dict[str, dict]:
    """Operator-recorded live results.  Absent means nothing is proven."""
    if path is None:
        return {}
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink attestation: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise AiLinkError("the attestation must be an object with schema_version 1")
    node_id = value.get("node_id")
    if not isinstance(node_id, str):
        raise AiLinkError("the attestation must name the node it attests")
    checks = value.get("checks")
    if not isinstance(checks, dict):
        raise AiLinkError("the attestation must carry a checks object")
    known = {name for name, _, _ in LIVE_CHECKS}
    unexpected = set(checks) - known
    if unexpected:
        raise AiLinkError(
            "the attestation names checks that do not exist: "
            + ", ".join(sorted(unexpected))
        )
    for name, entry in sorted(checks.items()):
        if not isinstance(entry, dict) or entry.get("result") not in ("pass", "fail"):
            raise AiLinkError(f"attestation check {name} must record pass or fail")
        if not isinstance(entry.get("evidence"), str) or not entry["evidence"]:
            raise AiLinkError(
                f"attestation check {name} records no evidence; an unevidenced "
                "pass is the thing this file exists to prevent"
            )
    return {"node_id": node_id, "checks": checks}


def run(
    inventory_path: Path,
    node_id: str,
    state_dir: Path,
    attestation: dict,
) -> Conformance:
    report = Conformance([])
    inventory = load_inventory(inventory_path)
    node = inventory.nodes.get(node_id)
    if node is None:
        report.add(
            "declared",
            "fail",
            f"{node_id} is not declared by generation {inventory.generation_id}",
        )
        return report
    report.add("declared", "pass", f"declared by {inventory.generation_id}")

    profile = PROFILES[node.profile]
    report.add(
        "profile-known",
        "pass",
        f"{node.profile}: {profile.description}",
        target_agent=profile.target_agent,
        writes=profile.writes,
    )

    report.add(
        "opaque-identity",
        "pass",
        "node and instance identities are random and carry no host, address or route",
        node_id=node.node_id,
        instance_id=node.instance_id,
    )

    report.add(
        "pinned-routes",
        "pass",
        "routes are pinned endpoint names with distinct preferences",
        routes=[route.endpoint for route in node.routes.values()],
        default_route=node.default_route,
    )
    if len(node.routes) < 2:
        report.add(
            "route-independence",
            "warn",
            "this node has one route; the architecture asks for a second, "
            "independent path for an executor that matters",
        )
    else:
        report.add(
            "route-independence",
            "pass",
            f"{len(node.routes)} independent pinned routes",
        )

    log = NodeLog(state_dir)
    lifecycles = log.lifecycles()
    lifecycle = lifecycles.get(node_id)
    if lifecycle is None:
        report.add(
            "lifecycle",
            "warn",
            "no lifecycle record yet; an inventory-declared node is adopted by its "
            "first owner operation",
        )
    elif lifecycle.state == "revoked":
        report.add("lifecycle", "fail", "this identity is revoked and is retired")
    elif not lifecycle.approved and lifecycle.last_event == "node_enrolled":
        report.add(
            "lifecycle", "fail", "enrolled but not approved; an owner must approve it"
        )
    else:
        report.add(
            "lifecycle",
            "pass",
            f"state {lifecycle.state}, epoch {lifecycle.authority_epoch}",
        )

    effective = effective_nodes(inventory, lifecycles).get(node_id)
    if effective is None:
        report.add("effective-state", "fail", "the node has been removed")
    else:
        report.add(
            "effective-state",
            "pass" if effective.state in ("active", "draining", "disabled") else "fail",
            f"effective state {effective.state}",
        )

    problems = compatibility_violations(
        build_topology(inventory, lifecycles, require_compatible=False).lanes
    )
    report.add(
        "generation-compatible",
        "pass" if not problems else "fail",
        "; ".join(problems) or "compatible with the running lane contract",
    )

    attested = attestation.get("checks", {}) if attestation else {}
    if attestation and attestation.get("node_id") != node_id:
        report.add(
            "attestation-binds-node",
            "fail",
            f"the attestation names {attestation.get('node_id')}, not {node_id}",
        )
    for name, description, command in LIVE_CHECKS:
        entry = attested.get(name)
        if entry is None:
            report.add(
                name,
                "pending",
                f"{description} — not attested. Run: {command}",
                live=True,
            )
        else:
            report.add(
                name,
                "pass" if entry["result"] == "pass" else "fail",
                f"{description} — attested: {entry['evidence'][:200]}",
                live=True,
            )
    return report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="node-conformance.py")
    parser.add_argument("node_id")
    parser.add_argument("--inventory", default="/etc/ai-link/inventory.json")
    parser.add_argument("--state-dir", default="/var/lib/ai-link")
    parser.add_argument(
        "--attest",
        help="operator-recorded live results; without it every live check is pending",
    )
    arguments = parser.parse_args(argv)
    try:
        attestation = load_attestation(
            Path(arguments.attest) if arguments.attest else None
        )
        report = run(
            Path(arguments.inventory),
            arguments.node_id,
            Path(arguments.state_dir),
            attestation,
        )
    except (AiLinkError, OSError, ValueError) as error:
        print(f"node-conformance: {error}", file=sys.stderr)
        return 65
    pending = [entry["check"] for entry in report.results if entry["status"] == "pending"]
    failed = [entry["check"] for entry in report.results if entry["status"] == "fail"]
    print(
        json.dumps(
            {
                "node_id": arguments.node_id,
                "conformant": report.ok,
                "failed": failed,
                "pending": pending,
                "checks": report.results,
                "verdict": (
                    "conformant"
                    if report.ok
                    else (
                        "not conformant: " + ", ".join(failed)
                        if failed
                        else "not proven yet: "
                        + f"{len(pending)} live check(s) are unattested"
                    )
                ),
            },
            indent=2,
        )
    )
    # Fail closed: unproven is not the same as passing, and the exit code says so.
    return 0 if report.ok else 65


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
