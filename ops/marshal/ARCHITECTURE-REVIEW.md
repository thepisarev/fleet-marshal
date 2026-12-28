# Fleet Marshal: facts for an architecture review

The question: if we kept only what the system must do, which architecture would do it with far
fewer parts, processes and failure modes? Two months of work were mostly fixes. The owner wants
to know whether the shape itself should change.

## What it must do

- A Claude session on the coordinator (2 CPU, 8 GB) hands a task with a repository, an exact
  commit and allowed paths to an executor. Main load: Codex on a Mac Pro (macOS). Also Claude on
  Linux nodes. The center must stay on its own Linux host and must not depend on the Mac.
- Up to 12 tasks run at once on the Mac; bursts of 40 to 60 submissions are normal.
- A task survives a restart of the center, of the relay and of the network. It never runs twice and
  never disappears; every wait ends with a visible reason.
- The result (patch, final text, evidence) comes back complete, and work is not lost on failure.
- Children may be delegated within the grant of their parent. The model runs in a sandbox and gets
  neither keys nor the right to widen its scope. One owner; no hostile tenants, but the model's
  output and the task tree are untrusted.
- It is also a public project that strangers install.

## Size and history

- 53 thousand lines in `fleet_marshal/`, 46 thousand in installers, endpoints and commands, without
  tests. Largest: `engine.py` 8837, `codex-worker/ai-link-codex-task` (bash with embedded
  Python, runs on the node) 7802, `install/controld.py` 7612, `bin/ai-link-session` 6033,
  `cli.py` 3995, `install/pro-endpoint-transaction.py` 3025, `install/pro-agent-relayd.py` 2402.
- 13 task states, about 65 event kinds, 5 long-running services on the center, one relay on the Mac.
- 683 commits in two months, 221 of them fixes. Repeating themes: the center guesses what happened
  on the node (start, transfer, cleanup) from timeouts and polls; admission and backoff to the Mac;
  compaction and replay of the journal; installer transactions; two generations of names.

## How one Codex task runs today

The runner is a loop over all known tasks (5200, nearly all finished). For every step it starts
`ai-link-remote` (Python) -> sudo -> `ai-link-pro-transport` (Python; checks a signed capability) ->
ssh -> forced command `ai-link-codex-task` (bash; checks the capability again, starts dozens of
short Python and Git processes) on the Mac. Steps: preflight, export and import of the base,
preflight again, prepare, start, manifest or status polls every 30 s, chunks of the result, cleanup.
A separate relay on the Mac holds a connection to the center and pushes live state and questions.

## Measured

| | 52 tasks, up to 12 at once |
| --- | --- |
| Preflight | median 38 s, p90 56; in a burst of 40: median 98, max 254 |
| Claimed to session | 15 s |
| Session to first model turn | 42 s, max 431 |
| Model at work | 428 s |
| Cleanup | 23 s, max 125 |
| Remote commands | 1559, about 30 per task; 1.3 s of CPU on the center each |
| CPU on the center | commands 95 % of a core, the scheduler 28 % |

- An empty ssh to the Mac takes 0.5 s, `git` there 0.2 s, but a new `python3` 0.23 s and
  the wrapper's own start 1.6 s.
- The relay reported the end of the model turn in 108 of 110 cases; the poll found the other two.
  From that report to the stored result: median 30 s, max 87.
- Two tasks were lost: starts refused by a local pause were counted as failures of the task.
- At most three preparations run at once: thirteen once saturated the disk of the Mac.

## Constraints

- Migration in steps, each deployable alone and reversible; work goes on meanwhile.
- No new paid services. macOS and Debian/Ubuntu executors. Python and the standard library today.
- What the current code protects against for a real reason must be named before it is dropped.

## Added 2026-12-27: what a process costs on the macOS host

Every program, `/usr/bin/true` included, spends 53 ms of CPU before `main()` on the idle host and 107 ms under the wave (shared
cores, reduced clock; measured at loads of 4 and 108). The loader reports three
overridden system libraries (IO80211, WiFiPeerToPeer, SharedUtils), all from the OpenCore Legacy Patcher, and
therefore builds the loaders of 1099 libraries anew in each process. No environment variable avoids it. The host
started 32 processes a second during the wave: about 3.4 of 8 cores at the price under load. So the number of launches, not the work inside
them, sets the pace of this host. One resident node process per host is worth more here than on Linux.
