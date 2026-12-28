# Spec: the result comes by itself (first part of step 4 of SPEC-NODE-OWNED-ATTEMPTS)

Today the coordinator learns of an end, opens ssh for `manifest`, then one ssh per file. The node now sends the same
bytes before it is asked. **Only the delivery changes.** Every check the engine makes on a manifest and its files stays
where it is and sees the same bytes; ssh stays as the way back for every case not listed here.

In scope: Codex on the macOS node, attempt 1 (all of the last 259 results), results up to 2.5 MiB in all. Out of scope:
other attempts, larger results, Linux nodes, cleanup (still asked by the coordinator), starts.

## Endpoint: seal at the end

At the very end of a normal detached `start`, after `meta.json` is published and the launch files are removed, for
attempt 1 on macOS, the worker runs the existing `write_transfer_manifest` with generation 1 and drops its output.
Same function, same lock, same snapshot that a later `manifest` replays. A failure is one line in `daemon.log` and
changes neither the exit code nor any record: the coordinator will ask as today. Not on any other exit path.

## Node: notice and send

In `fleet_marshal/node_books.py` and the publisher thread of the relay.

- While an attempt is moving, look every 2 s at the moving attempts only, for a published `terminal-1/manifest.json`.
  No process, the same passive reading as now, at most the known moving ones. The full scan keeps its 15 s.
- Send `attempt_result` once: `{task, attempt, manifest, files}`; manifest and files as base64, exact bytes, names as in
  the manifest. Files are read through the existing no-follow reader and must match size and SHA-256 of the manifest.
  Too large, unreadable or not matching: do not send, log once per kind.
- Only when the center lists `attempt_result` in `ping.operations`. One request in flight, shared with the reports. A
  failure is tried again after 5 s, twice, then left to ssh. Delivery is recorded in the books (column added by an
  explicit migration, since databases exist), so a restart does not send again.

## Center: `controld`

- Same principal rule as `attempts_shadow`. Strict keys and sizes. `TerminalManifest.parse` with the task and attempt of
  the message, generation 1, and the packet hash the manifest itself names (the engine compares it with the real one).
  Every named file present, no other, size and SHA-256 exact.
- The ledger must hold this attempt as `running` on this node under a live lease. Otherwise answer `ok`, `stored: false`.
  A result already recorded: the same. Nothing is written to the journal.
- Store under `/var/lib/ai-link/pushed-results/<task>.<attempt>/`: files, then `manifest.json`, all synced, then one
  rename from a temporary name. Owner the control account, group `ai-link-control-client`, directories 0750, files 0640.
  A second delivery with the same bytes is `stored: true`; with other bytes it is refused and logged.
- Delivery never decides anything. Entries older than one hour and leftover temporaries are removed at the next delivery;
  at most 200 entries and 200 MiB, else refuse. Free disk below the existing storage floor: refuse.
- Switch: `/etc/ai-link/pushed-results.json`, `{"share": 0..100}`, root-owned; missing or invalid means 0. With 0 the
  operation is not offered. Read at each ping and each delivery, no restart needed.

## Center: runner

- One helper answers the two seams of `engine.py`, the first `state_or_result` and `_fetch_result_chunk`, from the stored
  entry instead of ssh: only for a running, accepted Codex task on the macOS node, attempt 1, generation 1, and when
  `int(sha256(task_id)[:8], 16) % 100 < share`. It opens without following links, checks owner and mode, and reads each
  file once per result. Anything unexpected: as if there were no entry.
- An entry whose packet hash is not the expected one is ignored and logged; ssh then answers.
- If anything after a stored manifest fails, the same poll does not mix sources: it ends as such a failure does today, the
  entry is marked unusable in memory, and the next poll uses ssh.
- The scheduler: after a reported end of turn (`_completed_turn_pending`), for tasks in the share, wait for the entry up to
  30 s from the time of that report (the node needs 11 to 18 s to write it) before the poll by ssh; poll at once when it appears. The wait is a check of one path
  per lane tick. Without a reported end nothing changes, and the 90 s poll also takes an entry when there is one.
- Count in `runner-status.json`: results taken from entries, by ssh inside the share, ignored entries with a reason; and
  the seconds from the reported end to the recorded result, last 200 of each way.

## Tests

Endpoint: sealed at the end for attempt 1, not for attempt 2, not on Linux; failure of the seal leaves exit code and
records alone; a later `manifest` returns the same bytes. Node: sends once, retry, restart, old database migrated, large
result, changed file, center without the operation. Center: principal, foreign keys, wrong size and hash, a missing or
extra file, not running, other node, same and different second delivery, limits, share 0. Engine: a whole read-only and a
whole writing result from an entry with **no ssh command for manifest or chunk**, equal in the ledger to the one by ssh; share
0; wrong packet hash; damaged file; a link in place of a file; failure then ssh. Scheduler: waits at most 30 s, polls at
once when the entry appears, does not wait outside the share.
