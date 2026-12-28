# Spec: a fresh report of the node replaces the poll of a running attempt

Approved by the owner on 2026-12-28, for a share of tasks first. This finishes step 4 of SPEC-NODE-OWNED-ATTEMPTS.
The node already reports the phase of every unfinished attempt every 15 s (SPEC-NODE-SHADOW-REPORTS). The center still opens
a remote command per task every 90 s to learn the same. Nothing on the node changes.

## Center: `controld`

After `ShadowReports.receive` has accepted a report (not ignored), it publishes a small view for the runner:
`/var/lib/ai-link/node-reports/<principal>.json`, `{"received_at": <center clock>, "running": ["<task>.<attempt>", ...]}`.

- Only attempts whose phase is `running` and that have no entry in `pending` (no current disagreement, confirmed or not).
- Directory 0750 and file 0640, owner of the coordinator, group `ai-link-control-client`, replaced atomically, the same
  ownership code as the inbox of pushed results; share that code, do not copy it. At most 256 KiB, else no publication.
- Published only while the share is above 0. A failure is logged once per kind and never fails the report.

## Runner

`/etc/ai-link/node-reports.json` `{"share": 0..100}`, read with `read_share`; missing or invalid means 0. In share by the
same hash of the task as pushed results. Effective at once.

In `Scheduler._poll_due`, only where a background poll would be due by its pace alone, a task skips it when all hold:

1. Codex on the macOS node, status `running`, prompt accepted, attempt 1, no result recorded, no turn reported as ended,
   no cancellation: the conditions of `_pushed_result_in_share`, with this share.
2. The view was received at most 60 s ago by the center's clock and not in the future, by the principal the task is bound to,
   and names exactly this task and attempt.
3. The lease is live and belongs to this executor.
4. The last real poll of this task that succeeded was at most 10 minutes ago. The runner keeps that time in memory; after its
   restart the first poll is real. This bounds every error of the report, such as a reused process id.
5. Its result does not already lie in the inbox of pushed results.
6. The bound node and route still permit the execution, checked at every skip: a relocate or revoke is seen as today.

A lease shorter than 20 minutes (the default is 30) turns skipping off.

A skipped poll must do what the real one does for a running task besides asking: **renew the lease** through the existing
`renew_lease`, only when `_lease_needs_renewal`. When the renewal fails, the poll is not skipped. The next look comes after
30 s, and a view that has become stale or no longer names the task makes the poll due at once.

Never skipped: foreground polls, unaccepted starts, ended turns, results on their way, cancellations, terminal transfers, cleanup.
Any error in reading or judging the view means: poll as today. The view is read once per lane tick, not once per task. The path
is opened without listing its parent: the runner may pass through `/var/lib/ai-link` but not read it.

## Counted

In the runner status, beside `pushed_results`: skipped polls, real polls of tasks in share, and the reasons for real polls
(`stale`, `absent`, `bound`, `lease`, `unreadable`).

## Tests

Each condition alone makes the poll happen; share 0 changes nothing; the lease is renewed over an hour of skipped polls and no
other executor can claim the task; a report that stops brings the poll back within 60 s plus one tick; phase `ended`, `lost`,
`conflict` or absent brings it back at once; ten minutes force a real poll; restart of the runner; clock steps; other
principal, other attempt, damaged, oversized, symlinked or wrongly owned file; an unreadable directory is counted, not
silent; cancellation is as fast as before; the view is published by a real `controld` and read by a real scheduler in one test.
New modules go into `install/install_profile.py` and `install/private/linux_node_extension.py`.
