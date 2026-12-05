# Fleet Marshal security

Fleet Marshal dispatches coding agents with access to repositories and the
tools installed on their executors. The coordinator, owner client, Telegram
console and executor accounts each have different access. Provision those
identities separately and give each task the repository access it needs.

## Coordinator, owner and executors

The coordinator holds the authority store and task ledger. Keep that state,
its configuration and private signing keys out of executor accounts. A
compromised coordinator can authorize work across the fleet.

Authorization is bound to the exact task packet hash. The owner can approve a
packet manually or authorize it to run once preflight passes. Installed
standing policy can authorize eligible root tasks, and eligible child tasks
can inherit authorization within their parent grant, including its allowed
lanes, paths, modes and attempt budget. These paths can authorize work without
a separate manual approval. The runner claims admitted work and records
results.

Use restricted endpoints and separate operating system accounts to enforce
these roles. Give each node the public verification material it needs and keep
deployment identifiers and transport details in private inventory and
configuration.

## Telegram owner console

The sidecar accepts updates from private chats and checks both the numeric
sender ID and chat ID against configured allowlists. It uses authenticated owner
RPC through the local owner gateway, and reads use the same owner HMAC key as
mutations. Protect that key, the bot token, the configuration and stored state,
including the owner outbox and saved messages. The control service rejects
explicit `observer` assignments in its role map.

The sidecar's system account, `ai-link-owner`, is also a member of the raw
control socket's group, `ai-link-control-client`. The socket has mode `0660`,
and the control service maps the account's peer UID to the `owner` role. Treat
compromise of the sidecar process as compromise of an owner account. The
control database and its journal files use the control service's private
group.

Telegram action buttons carry opaque nonces tied to the sender and chat.
Pending confirmations expire. For new `approve`, `answer`, `cancel` and
`retry` requests, the owner backend rejects a stale packet hash, task status
or ledger sequence. `tell` and `interrupt` use the current task state without
the packet hash, status and sequence from the confirmation card. Both apply to
Codex tasks, and `interrupt` requires an active live turn. If a reply is
ambiguous, the client retries the same staged request.

## Results and host access

Implementation worktrees isolate Git changes. Filesystem access depends on the
execution profile and the executor's operating system account. When the
coordinator can verify the result locally, it checks the commit, computes the
patch and turns a result that exceeds the declared scope into a question for
the owner. For remotely verified Codex results it uses endpoint evidence. On
the Claude Code implementation route that uses target preflight, it accepts
the task- and packet-bound result file as commit evidence without independently
checking Git or generating `result.patch`.

Before integration, verify the returned commit and any available patch against
the approved base and writable paths, and compare test claims with verified
receipts where available. Ledger records support audit, and a compromised
executor can still affect the work it produces.

Pin transport host keys, restrict endpoint commands and keep provider
credentials out of packets, prompts and logs. A same-account development run
shares filesystem permissions with other processes under that UID. Use
separate accounts in deployment and verify actual file ownership and modes.
Review any optional module's access before provisioning it. Treat pattern
scans as a check for known forms of secrets, and inspect release material
before publishing it. Test backup and recovery with separately protected
configuration and recovery keys.

## Reporting vulnerabilities

A private reporting channel is pending for the public release. Keep
credentials, private deployment details and reproducible exploit details out
of public issues while that channel is being set up.
