# Fleet Marshal agent adapter contract, v1.1

How to connect a new agent CLI (Kimi, Gemini, OpenCode, …) to a node. This is
the boundary a contributor implements; everything on the coordinator side of it
is shared.

**Scope of v1: read-only agents** (`ask`, `review`). The agent reads a packet
and answers; it never writes to a repository. Agents that write (`implement`)
also need the worktree and patch-return protocol and are a later version of
this contract.

**Start here:** copy [`examples/echo-agent-task`](examples/echo-agent-task),
replace `health_details()` and `run_agent()` with your CLI, and run the
conformance kit (`tests/adapter_contract.py`) against your copy. The reference
passes every check (`tests/test_adapter_contract.py`).

## Coordinator side

`fleet_marshal/adapters/read_agent.py` (`ReadAgentEndpointAdapter`) drives every
endpoint of this contract through the pinned `ai-link-remote` transport. A
transport record with `protocol="read-agent-v1"` makes a lane use it; the
engine does not name the agent. (Grok's endpoint predates the `ready`/`answer`
form and keeps its own health and result reading in a subclass.)

## The shape

A node runs one **endpoint** per agent: a single executable, reached by the
coordinator as an SSH forced command (or directly, on the same machine). The
endpoint owns the agent's process, its output and its on-disk record. The
coordinator never runs the agent itself and never builds a shell command.

```
coordinator ──ssh, forced command──▶ <agent>-task VERB ...  ──stdin──▶ agent CLI
             ◀── one JSON line ─────                        ◀─stdout── (answer)
```

## Invocation

```
<agent>-task health
<agent>-task VERB CAPABILITY TASK-ID ATTEMPT PAYLOAD-SHA
    VERB         start | status | get | cancel | cleanup
    CAPABILITY   short-lived signed authority for exactly this call
    TASK-ID      task-<uuid4>
    ATTEMPT      1..5
    PAYLOAD-SHA  sha256 of the packet, 64 lowercase hex
```

* As a forced command the arguments arrive in `SSH_ORIGINAL_COMMAND`. Split on
  whitespace only, accept tokens of `[A-Za-z0-9._/:+=-]`, refuse anything else.
  There is no quoting, globbing or expansion anywhere.
* Only `start` reads stdin: the packet, at most 512 KiB.
* Every answer is **one JSON line on stdout**, exit code 0. Every refusal is
  **one line on stderr**, nothing on stdout, and a contract exit code.
* `health` and `status` are called often, under load: keep them cheap — no
  heavy interpreter start-up or imports per call, no call into the agent CLI
  for `status`.

## Exit codes

| code | meaning | what the coordinator does |
|------|---------|---------------------------|
| 0 | answered | reads the JSON line |
| 64 | usage: malformed verb, id, attempt, sha, packet size | fails the call; never retries it unchanged |
| 65 | refused: capability, payload mismatch, attempt bound to another payload, credential in the packet | fails the task; a retry would be refused again |
| 69 | unavailable: no such attempt/result, result cleaned, low memory or disk, verifier missing | retries later or reports |
| 70 | internal: corrupt record, the endpoint itself failed | reports; the record stays for inspection |
| 75 | busy: the endpoint is running another task | retries later; nothing was started |

## Verbs

### `health`
No capability, no task. Reports, the coordinator judges.

```json
{"endpoint": "<agent>-task", "agent": "<agent>", "protocol_version": 1,
 "host": "<short hostname>", "busy": false, "ready": true,
 "reason": "<why not ready, when ready is false>", "...": "agent-specific facts"}
```

`ready` says whether the agent CLI can run a task now. Decide it from what the
CLI says, not from its exit code: many CLIs exit 0 while printing "not logged
in". The coordinator starts nothing on an endpoint that is not `ready`.

### `start` — run and persist
1. Read stdin; refuse empty or > 512 KiB (64), a sha that does not match
   stdin (65), a packet that looks like it carries credentials (65).
2. **Bind** the attempt to the payload sha. An attempt is bound to one payload
   forever: a later `start` of the same attempt with another payload is 65.
3. **A retry answers, it never reruns:** if the attempt already has a terminal
   record or an acceptance, print it and stop.
4. One run per endpoint: if another task is running, 75.
5. Write `acceptance` atomically, *then* start the agent: packet on **stdin
   only**, in its own process group, in an **empty working directory outside
   every repository** (a CLI that discovers instructions, hooks or tool servers
   from its cwd must find nothing), with a runtime limit.
6. Ignore SIGHUP: losing the SSH connection loses the connection, never the run.
7. Persist stdout/stderr (bounded), then write the **terminal record last and
   atomically**, and print it. A crash before that point is "no result", never
   a result whose hashes disagree with its bytes.

Acceptance:
```json
{"state": "accepted", "task_id": "...", "attempt": 1, "payload_sha256": "...",
 "acceptance_token": "<random>", "host": "..."}
```
Terminal record (`meta`):
```json
{"task_id": "...", "attempt": 1, "payload_sha256": "...", "acceptance_token": "...",
 "state": "done" | "crashed", "exit_code": 0, "started_at": "...", "finished_at": "...",
 "stdout_sha256": "...", "stdout_bytes": 0, "stderr_sha256": "...", "stderr_bytes": 0,
 "host": "..."}
```

### `status`
`{"state": "absent"}` · `{"state": "running", "acceptance": {...}}` ·
`{"state": "done", "meta": {...}}`. If the attempt was accepted but its runner
is gone (crash, reboot), `status` writes a `crashed` record (exit code 70) and
answers `done`: a dead run becomes a record, never a hang. Decide "runner is
alive" from something the runner holds (a lock), not from a PID alone.

### `get`
`{"meta": {...}, "stdout": "...", "stderr": "..."}`, where the hashes and sizes
in `meta` match the returned bytes. **`stdout` is one JSON object
`{"answer": "<text>"}`**: the endpoint normalises its CLI's output, so the
coordinator reads one form for every agent. A run is successful when
`exit_code` is 0 and `answer` is non-empty text; anything else is a provider
failure, never silently retried elsewhere. 69 if there is no accepted attempt, no
terminal record yet, or the result was cleaned.

### `cancel`
`{"state": "absent"}` · `{"state": "already-done", "meta": {...}}` ·
`{"state": "cancelling"}` (signal sent to the agent's process group) ·
`{"state": "done", "meta": {...}}` (the runner was already gone: crashed record).

### `cleanup`
Only after a terminal record (else 69). Removes the packet and output, keeps the
identity, answers `{"state": "cleaned", "identity_retained": true}`. Afterwards
`get` is 69, and the attempt still refuses another payload.

## Capability

Every verb except `health` is authorised by the coordinator's capability. The
endpoint calls its verifier — an executable at a **fixed path**, never chosen by
the caller or the environment — as

```
verify-capability AGENT HOST VERB CAPABILITY sha256:<payload> TASK-ID ATTEMPT PAYLOAD-SHA
```

where `<payload>` is the packet sha for `start` and the sha256 of the empty
string for every other verb. Exit 0 admits the call; anything else is 65. The
capability is never persisted or logged.

## What an endpoint never does

* run a shell, `eval`, or put task data in an argument;
* read a repository, credentials or the coordinator's state;
* reach the network on the task's behalf beyond what the agent CLI itself needs;
* delete an attempt's identity, or answer for an attempt from another payload.

## Checking an endpoint

```python
from tests.adapter_contract import EndpointContract

class MyAgentContract(EndpointContract, unittest.TestCase):
    def endpoint_argv(self): ...      # your endpoint command
    def endpoint_env(self): ...       # its environment (data root, PATH)
    def verifier_calls(self): ...     # what your stub verifier was asked
    def simulate_crash(self, task, attempt, payload): ...  # accepted, runner gone
    def hold_busy(self): ...          # context: another task is running
```

The kit checks health, persistence and hash agreement, idempotent `start`,
payload binding, stdin/sha agreement, packet bounds and credential refusal, the
capability on every verb, the argument grammar, forced-command parsing, status
and crash records, cancel answers, the busy refusal, and cleanup.
