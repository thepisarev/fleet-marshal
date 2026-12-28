# Spec: the node owns the attempt (second draft, after the attack of 2026-12-27)

Two advisors answered ARCHITECTURE-REVIEW.md separately and named the same cause: the center drives
a remote process step by step, through commands without memory, over a link that breaks. Every
step then needs a remote proof, a guess, a retry, a state and an event. The first draft merged
their answers; Astra attacked it (NO-GO, nine points). This draft answers those points. It is not
approved for migration as a whole: the node-owned attempt experiment passed, and the owner approved steps 2 and 3
only. Steps 4 to 7 need a separate decision. The experiment program is in the Git history under `proof-node-owned/`.

## Decision

- The **center** owns: submission, authority, queue, choice of node, acceptance of the result, audit.
- The **node** owns an attempt from the moment it accepts it until the center confirmed the result:
  preparation, start, supervision, question delivery, sealing, cleanup, its own capacity.
- One long-running `marshal-node` per node. Each running attempt has its own supervisor that outlives it.
- The node opens one connection to the center (ssh, pinned key, forced command). The center has no key to
  the node. The name of the node comes from the ssh key, never from the JSON.

## One exchange: `sync`

There are no separate state, offer and acknowledgement messages. The node repeats one request, the center
one reply; both are complete, so a lost, repeated or late one is repaired by the next.

- Node: instance, authority generation seen, free places, every attempt it knows with packet hash, phase and
  manifest hash, every undelivered item of its outbox (question, child, notice), every command it applied.
- Center: offers not yet accepted, commands not yet applied, results it wants, acknowledgements.
- A result travels as one whole object of limited size with its hash. No ranges.
- **Absence proves nothing.** An attempt missing from the list is never read as ended.

## Invariants

1. `(task, attempt)` is unique and bound for good to one packet hash, one node and one node instance. The
   center holds at most one live assignment per task, by a unique index; an unclear one counts as live.
2. The node stores an offer before it answers. The same offer again returns the first answer; the same
   `(task, attempt)` with other bytes is refused.
3. **One launch marker** per attempt, a file created exclusively and synced outside the database, decides
   whether the attempt may start. Supervisor, cancel and deadline all compete for that file. A database
   restored from a backup therefore cannot start an attempt twice.
4. **Ended means the whole process tree is gone.** Model and children inherit a lock; the lock is free only
   when the last of them is gone. A dead supervisor is not an end: the node waits or kills the tree, then seals.
   A free lock proves this only within the boot that started the tree. After a reboot the supervisor's record
   "the tree is gone" must exist; a final record alone is not enough, because a background process may have been
   cut in the middle of a write. (Found by the experiment: 22 of 178 runs.)
   The lock is necessary, not sufficient: a child started with closed descriptors lives on while the lock is free
   (verified). On Linux the attempt is over when its control group is empty; on macOS when a census by session, parent
   and recorded birth finds nothing and no process works in the tree. If this cannot be told, place and tree are kept.
5. A tree that ended without its final record is `interrupted`: sealed, shown to the owner, never repeated by
   itself. The owner may repeat it and then accepts that the model may have worked twice.
6. Only two facts permit attempt n+1 without the owner: the marker says "never started", or the packet was refused.
   After three such attempts the task goes to the owner. (Found by the experiment: 23 attempts in a second.)
7. An acknowledgement names task, attempt, packet hash and manifest hash. The center sends it after the object
   is complete, checked, synced and the acceptance is committed. Only a full match permits deletion.
8. Outbox and inbox items have identifiers and are stored before they are sent or acted on. "Stored", "being
   delivered" and "applied" are different. A crash while a text goes into a session leaves `delivery unclear`,
   shown to the owner, never sent again by itself. An item belongs to one attempt and one session.
9. The identifier of a child comes from parent, attempt and its number; budget is taken in the same transaction.
10. A local pause (capacity, disk) is a phase with a reason, never a failed attempt.
   A node accepts only what it has a place for soon, and every `sync` renews the start deadline: a pause never turns
   into "never started".
11. Every wait has a stored moment at which the owner hears of it, also for a node that never came.

12. A seal is a statement about Git, not only about files: one commit on the packet's base, all paths in scope, read
    through the isolated reader after the tree is gone. The center does not repeat this for a remote node.
13. A finalizer is a second start inside the attempt, at most two, each with its own marker.

The inventory of the present endpoint (INVENTORY-ENDPOINT.md, 138 checks) found 13 protections this draft did not
cover. Its part 4 is binding: step 4 needs points 1, 2, 5 and 10; step 5 points 3, 4 and 6 to 11; step 7 point 12.
Its part 3 lists checks without a known reason; each is answered before the step that would drop it.

## Authority

- A packet is signed and carries generation, start deadline and budget. A child's rights are the intersection
  with its parent's grant, computed at the center.
- Revocation: a connected node obeys at the next exchange. A node without a link may still start what it accepted,
  until the start deadline (10 minutes). This is chosen, because immediate revocation excludes work without a link.
- The model may not write to the node database, the control socket, the marker or the sealed result. Today both run
  under one account, so this rests on the sandbox and is checked by a test for each profile before step 4.

## What this does not promise

- Death of the only disk loses unsent work. The attempt becomes unclear and goes to the owner.
- A restore of the whole disk, markers included, must begin with a new node instance (part of the runbook).
- Hashes show damage. They do not prove that a node was honest or that its tests ran.
- Continuing a session after the machine is lost.

## Disk

Per attempt a quota; a reserve for database, markers and manifests that attempts cannot use; the node stops
accepting before the reserve is reached and says so; the owner can release a sealed result by hand.

## States

Center: `queued`, `assigned`, `waiting_owner`, `closed`, with outcome and reason. Node: `accepted`, `running`,
`sealed`, `released`; preparation is a reason within `accepted`. One table lists the permitted transitions and a
test walks all of them.

## Steps

The flag of a node chooses the driver of **new** tasks. A task keeps its driver, so both drivers stay until the
last old attempt is closed; rolling back means "no new tasks for the new driver", then drain.

0. Small speed-ups of the present system.
1. **Experiment.** Passed, with the findings recorded in invariants 4 and 6.
2. **Records and compatibility.** Identifiers, node database, protocol version. An inventory of the checks in the
   present wrapper (commit, paths, symlinks, principal, grant, environment, cleanup limits), each with its new place.
3. **Shadow reports** over the existing relay connection, beside the polls. A missing attempt is a fault of the
   books, not an end. Ends when cuts and restarts made on purpose show no disagreement, not after a number of days.
4. **Result by itself**, for attempts still started the old way: seal, whole object, acknowledgement, local cleanup.
5. **Local start** for one class, read-only review. Three heavy preparations, four starts.
6. **Questions, children, other modes, Linux.**
7. **Center tables**: compare, switch reads. After the last old task and a proven restore of a backup, delete the old
   driver, and the relay with it. This step alone cannot be undone by the flag.

## Targets, measured separately

- Free place to first model turn: from about 100 s to 30 s. Waiting for a place is reported apart: with 12 places
  and work of 428 s a wave of 52 must queue.
- End of turn to stored result: from 30 s to 5 s. Remote commands per task: from 30 to at most 5.
- Scheduler below 5 % of a core with any number of finished tasks.
- The size of the code is not a criterion. Expected is 30 to 40 thousand lines instead of 99; unproven.
