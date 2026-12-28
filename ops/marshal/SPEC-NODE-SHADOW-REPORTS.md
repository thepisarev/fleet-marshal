# Spec: books of the node and shadow reports (steps 2 and 3 of SPEC-NODE-OWNED-ATTEMPTS)

The node keeps its own books of attempts and tells the center about them. The center compares them with its
ledger. Nothing else changes: no scheduling, polling, state transition, cleanup or placement may read a report.

## Node: `fleet_marshal/node_books.py`

`NodeBooks(database, tasks_root)`, standard library, Python 3.9. It runs inside the resident `pro-agent-relayd.py`, in a
thread of its own; a failure there is logged once per kind and never disturbs the relay.

- `scan()` reads attempt directories passively. It starts **no process**, follows no symlink, reads only the files
  named below with a size limit, and writes nothing into them. The endpoint verb `status` must not be used: it recovers.
- Phase of an attempt, the first that fits:

| Phase | Proof |
| --- | --- |
| `cleaned` | `cleaned.json` with the final `state` (it first says `cleaning`) |
| `sealed` | a published `terminal-<n>/manifest.json`, directory mode 0500; highest `n` |
| `ended` | `meta.json` |
| `running` | `acceptance.json`, `provider-started`, and the recorded child or runner pid exists in this boot |
| `lost` | `acceptance.json`, `provider-started`, no result, and neither pid exists; seen in two scans in a row |
| `accepted` | `acceptance.json` |
| `starting` | `start.attempted` |

- Database `node-books.sqlite3` beside the relay's own state, WAL, `synchronous=full`. Table `attempts`: primary key
  `(task, attempt)`, hash of the launch payload (from `acceptance.json`, `payload_sha256`; null before), phase, result hash
  (SHA-256 of the bytes of `manifest.json`), first seen, last change. A directory that disappeared leaves its row with
  phase `removed`. A node instance identifier is created with the database.
- The payload hash never changes for a row; another value is recorded as `conflict` and reported.
- A row that is `cleaned` or `removed` is not read again. The first scan of thousands of old directories runs in slices
  and may not hold a core. A normal scan touches only rows not finished and new names.
- `report()`: instance, a counter that grows with every report, whether the first scan is complete, all rows not
  finished, and rows finished within 24 hours. Sorted. At most 2 MiB; beyond that no report and one logged line.

## Message

Operation `attempts_shadow` in the existing envelope. The node sends it only when the center lists it in
`ping.operations`; it asks again every 10 minutes. Period 15 s while an attempt is before `ended` or something changed
since the last accepted report, else 5 minutes: old attempts that were never cleaned do not keep the fast pace. Work
finished before the books existed keeps the date of its directory (live check: 4359 of 4377 rows would have been news). One request in flight; errors back off up to 5 minutes. Managed and manual local
sockets refuse the operation: only the daemon itself sends it.

## Center: `fleet_marshal/shadow_reports.py`, called by `controld`

- The node is the principal of the connection, never a name in the message. Strict validation; unknown keys refuse.
- State per node in `/var/lib/ai-link/shadow-attempts/<principal>.json`, replaced atomically, mode 0600: time of receipt,
  instance, counter, last report, counters, the last 200 confirmed disagreements. Nothing goes into the event journal.
- An older counter of the same instance is ignored. A new instance is recorded as such.
- Compare with the ledger through the cheapest existing read of single tasks. Do not project all tasks per report.
  Attempts the ledger holds on this node as claimed or running must be found by a bounded read; if none exists, keep the
  set known from the reports and add the active tasks from the existing coalesced snapshot, at most once a minute.

| Ledger, same attempt | Agreeing phases |
| --- | --- |
| claimed, no acceptance recorded | absent, `starting`, `accepted`, `running`, `ended`, `sealed` |
| running | `accepted`, `running`, `ended`, `sealed` |
| result recorded or terminal | `ended`, `sealed`, `cleaned`, `removed`, absent when older than 24 hours |

- The center does not compare hashes: the node keeps the hash of the launch payload, the ledger that of the packet, and
  neither side holds the other (checked on 40 live attempts). The packet itself arrives with step 5.
- `conflict`, `lost`, or a pair outside the table is a disagreement. It is confirmed when it holds in
  reports that span at least 90 s, and closed with a time when it ends. A confirmed one is logged once.
- **Gain**: for each attempt the first report that says `ended` or later, and the time the ledger recorded the result.
  Keep count, median and the largest difference of the last 500.

## Tests

Node: each phase from real files; partly written files; a file that disappears during the scan; symlinks; unknown
modes; a pid that is gone; two attempts of one task; removal; restart with the same database; a lost database gives a new
instance; 5000 finished directories: the second scan reads none of them; no process is started (patch `subprocess` and
`os.fork` to fail). Message: older center (operation not offered), refusal, timeout, one in flight. Center: principal
binding, refusal of foreign keys and sizes, late counter, new instance, every pair of the table, confirmation after 90 s,
closing, and one test that scheduling reads nothing of this.
