![Fleet Marshal — Give the task once. Let your agents take it from here.](media/banner.svg)

**Give the task once. Let your agents take it from here.**

![One task enters Fleet Marshal, splits into two assignments, then returns as a single result.](media/hero-loop.svg)

[Quick start](#quick-start)

For an existing installation, follow [the upgrade and rollback procedure](install/INSTALLATION.md#upgrade-and-rollback).

## How it works

![Claude on VPS takes the owner's task and sends the implementation to Codex on the home server and the review to Grok on VPS. Both results return to Claude, who can ask the owner a question and delivers the combined result.](media/how-it-works.svg)

Fleet Marshal routes tasks to configured executors as capacity becomes
available. Implementation uses a separate Git worktree. Review the returned
commit against the approved base and writable paths before merging. The
available verification and patch artifacts depend on the execution route.
Once the coordinator accepts a task, you can disconnect and check it later
with the same task ID.

In this release, internal paths and services use the `ai-link` name, as in
`/etc/ai-link` and `ai-link-control.service`.

The [video demo](media/out/fleet-marshal-demo-v6.mp4) follows a task from
delegation to the final result.

## Telegram owner console

![Telegram question from Claude on VPS for Fix CSV export. Keep the header row in an empty export? The buttons are Reply with text, Stop…, and Technical details.](media/telegram-card.svg)

The mockup uses English copy and sample task data. The console speaks English
by default; `BOT_LANG=ru` switches it to Russian
([setup](telegram-owner/README.md)).

Open the bot's private chat and send `/start` to see what needs a decision,
what's running and what's queued. Open a task to get its own message, which
the console edits as its state changes. When the executor reports live
progress, the card can also show the last activity and progress through its
plan. The task lists hide entries when `grok` matches the lane, target,
requested provider, actual provider or requested lane. Heavy jobs can appear
in those lists. `/task ID` and `/result ID` look up tasks directly through
owner RPC.

The following are examples of the status text shown on cards.

| What is happening | Card text |
| --- | --- |
| Checks before execution | 🔍 Checking readiness |
| Waiting for an executor | ⏳ Queued |
| Running | 🟣 Running |
| Processing the result | 📦 Model turn complete · processing the result |
| Model turn interrupted | Model turn interrupted |
| Waiting for confirmation that the task stopped | ⏹ Stop requested · waiting for confirmation |
| Task stopped | ⛔ Stopped |
| Task failed | 🔴 Failed |

The **⚠️ Запустить задачу?** card shows a task summary and up to eight scope
paths. It can appear during `prepared`, and approval becomes valid once the
task reaches `awaiting_approval`. The executor's question appears under
**❓ {executor} ждёт ответа** with **Ответить текстом**. The completed card
says **✅ {executor} закончил** and offers **Показать итог** and **Файлы**.

- **Дополнить задачу** lets you add context to a queued Codex task or a live
  Codex turn. Reply with one message and tap **Передать**. Fleet Marshal saves
  the clarification separately from its delivery to the executor. The packet's
  approved scope and permissions continue to apply.
- **Мои уточнения** shows up to five recent input records, including interrupt
  requests, and their delivery status, such as **Принято исполнителем** or
  **Доставка не подтверждена**. The button can also appear on a finished card
  with saved records.
- **Прервать текущий ход…** asks you to confirm with **Прервать ход**. This
  requests an interruption of the live Codex turn. The confirmation reports
  that the request was recorded. The turn outcome arrives separately, and
  changes from an interrupted turn can be recovered from the executor.
  **Остановить…** requests cancellation of the whole task.

The clarification controls require the owner gateway to advertise `tell` and
`messages`. The interrupt button additionally requires `interrupt` and a
running task with an active model turn. Submit new tasks from the CLI, then
use Telegram for decisions and follow-up. See the
[Telegram owner console setup](telegram-owner/README.md).

## Fleet Marshal and Orca

[Orca](https://github.com/stablyai/orca) is a desktop and mobile console for a
person. It runs CLI agents such as Claude Code and Codex in separate Git
worktrees, locally, over SSH or on its own `orca serve`, with diff review,
agent chat, schedules and account switching.

Fleet Marshal dispatches work across a fleet of nodes for agents, not for a
person's screen:

- **Queue and capacity.** When an agent reaches the concurrent task limit
  set for it in inventory, further tasks wait in the queue. Orca runs as
  many agents as you open.
- **Task frame.** A task is bound to an exact commit and an explicit list of
  writable paths. The agent receives exactly that, not the whole repository.
- **Approval before start, and an audit trail.** The owner approves a task
  before it runs. Every task event goes into a verifiable hash-chained journal
  that survives coordinator and node restarts.
- **Agents delegate to agents** within the budget of a task family. A result
  comes back as a patch artifact that is accepted explicitly.
- **No third-party cloud.** No telemetry, relay or push through outside
  services. Notifications and approvals go through your own Telegram bot.

Orca offers what Fleet Marshal does not: a GUI and mobile client, cron and
pull-request triggers, and account switching. Use Orca as a console for
working with agents by hand; use Fleet Marshal for an autonomous, managed
fleet of agent nodes. The two do not conflict.

## Quick start

Use two Linux hosts with systemd, such as Debian 12 or Ubuntu 24.04. Run the
coordinator and the x86_64 Codex node on separate hosts. The coordinator must
be able to reach the node's SSH server at its enrollment address. For cloud
hosts, see [Enroll a Linux VPS](install/INSTALLATION.md#enroll-a-linux-vps).
See [Manual installation](install/INSTALLATION.md#manual-installation) for the
underlying steps and [the security model](SECURITY.md) for role boundaries.
To carry enrollment files between hosts, use the
[manual enrollment exchange](install/INSTALLATION.md#manual-enrollment-exchange).

### Prepare the hosts

On both hosts, install the prerequisites and start OpenSSH. On a minimal
image without `sudo`, provision it from the root console first.
If OpenSSH uses socket activation, disable `ssh.socket` before starting the service.

```sh
sudo apt-get update
sudo apt-get install bash ca-certificates git openssh-client openssh-server python3 sudo
if systemctl is-active --quiet ssh.socket; then sudo systemctl disable --now ssh.socket; fi
sudo systemctl enable --now ssh.service
```

On the coordinator, set `RELEASE_REPO_URL` and `RELEASE_COMMIT` from the
reviewed release metadata and check out that commit. Keep the checkout under
administrator control and run the install command from its root.

```sh
sudo git clone "$RELEASE_REPO_URL" /opt/fleet-marshal
cd /opt/fleet-marshal
sudo git checkout --detach "$RELEASE_COMMIT" &&
  test "$(sudo git rev-parse HEAD)" = "$RELEASE_COMMIT" &&
  test -z "$(sudo git status --porcelain)" &&
  P=ops/marshal
```

Continue only if `P` is set: the checkout is at the release commit and clean.

```sh
test -n "$P" && echo "Release checkout verified"
```

On the node, install `dbus-user-session` and `libpam-systemd`, and check that
`systemd-logind` is active and `/sys/fs/cgroup/cgroup.controllers` exists.
If `ai-link-codex` doesn't exist yet, create it as a system user with the
home `/var/lib/ai-link-codex` and shell `/usr/sbin/nologin`. Provision a
release-supported `/usr/local/bin/codex` and authorize it under that account.

On the coordinator, set `REPO`, `REPO_REMOTE` and `REPO_BASE` to the repository
name, its GitHub URL and the reviewed commit with a tracked `README.md`.
The installer clones it over HTTPS under the service accounts, so a private
repository needs read access for them. Without network access to GitHub, place
a readable mirror on each host and map the URL to it with
`git config --system url.file:///srv/marshal-project.git.insteadOf "$REPO_REMOTE"`.

```sh
REPO_SPEC="$REPO=$REPO_REMOTE@$REPO_BASE"
```

### Install the coordinator and node

Pass `--profile FILE` to use a reviewed coordinator profile. Each command
prints its plan before installation. Use `--dry-run` to review the plan and
`--yes` to confirm it when running without a terminal.

```sh
sudo "$P/bin/marshal" install coordinator --repo "$REPO_SPEC"
```

Set `NODE_HOST` to the node's SSH address and `NODE_ADMIN` to its
administrator login. The remote administrator needs noninteractive sudo
for the bootstrap. Run the following as your coordinator administrator
with your SSH agent available. Pass `--port PORT` for a custom port or
`--ssh-identity FILE` to select an administrative identity. This command
defaults to `--platform linux --agent codex`.

```sh
marshal node add office-pc --host "$NODE_HOST" --login "$NODE_ADMIN"
marshal node list
```

The command uses the Ed25519 host key from your known_hosts. For an unknown
host, pass `--accept-new-host-key` and compare the displayed SHA-256
fingerprint with a trusted source, such as
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` at the node console.
Confirm that fingerprint in the separate terminal prompt. If setup is
interrupted, rerun the same command to resume it.

### Connect the owner CLI

On the coordinator, install the owner CLI and switch to its account. Pass
`--ssh-port PORT` to the installer if the coordinator's SSH server uses a
non-default port. You can omit `--repo` to reuse the specification from the
coordinator phase. If you choose a different account with `--user`, its home
still uses the registered path `/home/marshal-operator`. Set `REPO` again in the
operator's shell before changing to its project checkout.

```sh
sudo "$P/bin/marshal" install owner --repo "$REPO_SPEC"
sudo -iu marshal-operator
export PATH="$HOME/.local/bin:$PATH"
cd "projects/$REPO"
```

### Submit an ask and retrieve the result

From the registered `operator-src` checkout, set `REPO` to the configured
repository name if it is unset. Use the lane ID from the inventory when submitting.

```sh
marshal doctor
marshal lanes
marshal submit --mode ask --repo "$REPO" --source-host operator-src \
  --lane office-pc-codex --target-host office-pc --target-agent codex \
  --base-sha "$(git rev-parse HEAD)" --scope README.md \
  --prompt 'Reply in one line: Linux Codex is connected.' --json
```

Save `task_id` and `packet_sha256` from the response as `TASK_ID` and
`PACKET_SHA256`. Check preflight and wait for `awaiting_approval`.

```sh
marshal status "$TASK_ID"
```

Approve the exact packet and follow the run.

```sh
marshal approve "$TASK_ID" --sha "$PACKET_SHA256"
marshal follow "$TASK_ID"
```

When the task has completed, retrieve the saved result through owner RPC.

```sh
marshal get "$TASK_ID"
```

A listed lane confirms queue visibility. The end-to-end check passes when
preflight succeeds, the runner claims the task and `get` returns the Linux
Codex response for the same task ID.

You can retrieve results after a disconnect. Save any result you need to keep,
since eligible terminal results can be collected after the seven-day retention
window.

For an implementation, choose a route and execution profile that support
`implement`. Pass each writable path with a separate `--scope PATH`, check
the scope and base in the packet before approval, and review the returned
changes before integration.

## How scheduling and recovery work

An inventory entry describes an executor and its routes, capacity and
lifecycle state. One machine can run several executors. The built-in Claude
Code and managed Grok routes run on the coordinator, with Grok serving
read-only reviews. Codex uses a configured macOS SSH endpoint by default.
The separate Linux x86_64 Codex route requires activated inventory and
refuses delegated packets. Build and test jobs use the Heavy dispatcher.
Inventory selects supported endpoints, and unknown endpoints are rejected.

The scheduler admits work against configured capacity and applicable resource
and write checks. A queued task is still waiting for execution. Provider
cooldowns and permitted fallback routes affect placement according to the
task's policy.

The coordinator records submission, approval, execution and result events.
Where an executor or transport fails, the scheduler uses the recorded attempt
and its lease to decide whether to recover, defer or retry.

## Operator notes

Use the registered paths, endpoint IDs and principals for the installed fleet.

<details>
<summary>Inventory, delegation, installation and recovery</summary>

### Inventory staging

The [manual Linux inventory](install/inventory-examples/coordinator-linux.json)
defines one Linux Codex route, and [Flotilla](install/inventory-examples/flotilla.json)
illustrates all three public roles. The remaining
[examples](install/inventory-examples/) illustrate the schema. Replace placeholder
node and instance IDs with provisioned identities, and keep each new entry
disabled until its lane is served and its endpoint verified. Lane IDs bind
packets, grants and ledger records, so rename them only as part of an explicit
migration.

Schema 2 groups executors by node and agent and derives `lane`, `host` and
`profile`. A legacy lane backed by multiple executors has no equivalent
schema-2 entry. Use `stage-inventory.py source [GENERATION_ID]` to obtain
editable schema-2 source. Staging and activation render canonical schema 1
for compatibility with existing readers and inventory rollback. Stage edited
source under a new generation number. A generation ID binds exact bytes.

### Agent delegation and capacity

Managed agents can delegate within their task family grant. Descendants keep
the repository identity and can narrow scope, execution mode and budget.
Manual sessions need a configured standing policy. Managed sessions use their
bound parent. Use `alink consult AGENT "TASK"` for a read-only consultation
with `claude`, `codex` or `grok`, and `alink delegate codex "TASK" --scope PATH`
for implementation on the macOS Codex route. Use a stable deduplication key
when retrying submission.

Use `alink list` to see existing work, `alink find --dedupe-key KEY` to find
work within the authenticated task family, and `alink children ROOT` to inspect
lineage from an agent session. The `marshal` shortcuts for consultation and
agent lookup are pending. The owner can inspect descendants with
`marshal children ROOT` (`ai-link children ROOT` on current installs).

Keep the task ID while preflight runs and use it to check progress. Independent
tasks can overlap, subject to resource checks and write conflicts within the
family.
On macOS the relay uses launchd `ProcessType=Standard` so its verifier
children can start under build load. Resource checks still apply when CI is
running.

### Client configuration

With `trust_environment` enabled, environment paths override the configured
state directory and registry. Owner RPC, broker and agent-only configurations
require `trust_environment=false`, and the broker also rejects command-line
overrides of those paths. The owner client stages exact requests before
transport and uses its own pinned SSH route and owner key. Keep that key on
the authorized owner side. Agent clients use the separate family gateway,
whose broker binds authority to the configured principal and session.

### Если задача зависла

1. Выполни `alink stuck` или `marshal stuck` и найди задачу по её ID.
2. Скопируй команду из вывода. Для ответа замени `ТЕКСТ ОТВЕТА` своим текстом.
3. Флаг `--all-mine` позволяет ответить или отменить задачу, отправленную из другой сессии того же координатора.
4. Если видишь «нужен владелец», передай владельцу команду целиком. Его права нужны для включения узла или ответа на вопрос о расширении полномочий.
5. Через два часа без ответа на уточнение центр начинает остановку исполнителя. Запросы на удаление данных и расширение полномочий ждут решения владельца без срока. Центр читает `/etc/ai-link/question-policy.json` при запуске и сообщает срок планировщику. Например, `{"question_ttl": 3600}` задаёт срок в один час.

### Optional disposable PostgreSQL

Inside a supported managed macOS task, `ai-link agent-db start --json` uses
the task's executor socket and returns libpq variables for a disposable
loopback database. Pass them directly to the SQL subprocess and keep them out
of logs. Use `ai-link agent-db status` to inspect it and
`ai-link agent-db stop` when finished. `marshal agent-db` exposes the same
operations where the wrapper is installed.

The service uses a separately provisioned PostgreSQL 15 runtime and sets up
test roles. It allows up to 15 connections and monitors a 4 GiB data limit.
The managed-task check `tests/managed_pg_smoke.py` creates `pgcrypto` during
the test. Run it on an idle attempt with no database active. Harnesses that
need superuser, role creation or Unix sockets need an adapted setup.

### Private base recovery and remote source

Register the source and target checkouts with their observed repository
identities. A receipt showing only a missing base can enter the exact-base
recovery path for an authorized inherited implementation. The coordinator
pins the approved Git objects and checks the source checkout fingerprint
before and after packing. The transfer uses a bounded, digest-checked pack
and task-bound capabilities. Preflight runs again after a successful import.
Incremental recovery can use a common ancestor and fall back to a full pack.

For installations that configure remote source admission, provision a
distinct source account and read-only repository access, pin the transport
and register the source root and repository policy. The source service
proves branch ancestry and pins the exact commit for retry and delegation.
Review the reserved repository namespace on the target before enabling
derived registrations. Protect the configured principal as a trust boundary.
Session bindings separate tasks within that principal and same-account
processes share its access. Lost-session lookup, clarification and cancellation
can use `--all-mine` within the authenticated principal's task family.

### Install verification, upgrade and removal

Install from the intended clean source commit. For the core and the macOS
Codex endpoint, run `python3 install/verify-install.py RECEIPT --commit COMMIT`
against the installed receipt and intended commit. The verifier checks source
identity and recorded file paths and hashes. Verify the Linux x86_64 endpoint
with its platform-specific verifier and install marker. When rotating the
macOS relay's outbound key or host pin, retire its cached SSH masters or restart
the relay during the approved maintenance window.

Before upgrading a legacy control database to a build with repo-scoped manual
bindings, drain tasks, stop control, ingress and runner, and take a private
SQLite backup. Confirm `PRAGMA integrity_check` returns `ok` and record the
schema version. Version 3 requires the matching pre-upgrade snapshot to roll
back to a build that accepts only versions through 1 or 2. Quiesce services,
save a separate copy of the upgraded database and validate the restored
snapshot with the previous build before starting it. Account for operations
recorded after the snapshot. Review the archived files and configuration
from the prior generation before reinstalling it. Core rejects a downgrade
or diverging source history by default when it can compare the installed
source commit. A deliberate reinstall of the older generation may require
`--allow-divergent-source`.

Drain tasks before removing services. Every core uninstall checks for Telegram
sidecar remnants. If the sidecar has been installed, back up the files you
need and run `sudo telegram-owner/install/uninstall-ai-link-telegram-owner --purge-state`
before `sudo install/uninstall-ai-link-control`. See the
[sidecar guide](telegram-owner/README.md) for details.

| Component | Default removal | Destructive options and conditions |
| --- | --- | --- |
| Owner client | Remove the installed runtime, configuration and command and skill links manually. There is no dedicated uninstaller. | Save the owner credentials and outbox separately if needed. |
| Telegram sidecar | The uninstaller removes the package and unit and preserves the configuration, token, SQLite state and RPC records. | `--purge-state` also removes the retained sidecar data and configuration, including the token. |
| Core | Removes services, installed code and generated configuration. Preserves durable state, keys, accounts and operator configuration. | `--purge-data` deletes durable state, keys and remaining core configuration. Add `--remove-account` to also remove managed accounts, groups and provider homes. |
| macOS Codex endpoint | The platform uninstaller removes managed endpoint files, its install receipt and managed SSH access. It preserves task state and the separately provisioned gateway identity and host pin. | `--purge-state` deletes task state. Use the allowed-signers and transport public-key files for that installation when invoking the uninstaller. |
| Linux x86_64 Codex endpoint | The platform uninstaller removes endpoint files, the marker and managed SSH access, and restores the prior shell, user-manager and linger state for an existing account. It preserves that account's task state by default. | `--purge-state` deletes task state. An installer-created account and home are removed only if the account has no provider authentication, projects or task results. With any of these present, the uninstaller refuses removal. |

### Disaster recovery

The backup and disaster-recovery commands below belong to an optional
installation extension. The public installer does not create nightly copies or
install the backup timers, and `install/backup-export.py` refuses to run until
the extension is installed. Plan another way to back up `/var/lib/ai-link`
if you do not install it.

The nightly control-store backup uses Python's SQLite backup API. For
recovery of the whole authority, `install/backup-export.py` also captures CAS
handoffs, results, artifacts and owner RPC receipts in a manifest-hashed
snapshot bound to authority and inventory. Store the required SSH, signing and
recovery material separately. The snapshot excludes provider credentials and
transport keys.

The optional DR timer seals a fresh snapshot and sends it through a restricted
SSH key. The receiver verifies and encrypts it before publishing two
ciphertext copies. With retention enabled, the timer keeps one local sealed
snapshot and the receiver targets four verified versions. The sender checks
the receiver's confirmation against the snapshot name, manifest digest and
size. A copy on a disk attached to the receiver remains subject to deletion
by anyone with write access there. Keep the private
recovery key off the receiver with a separate secure copy. Verify restores in
a new, inactive directory and approve live cutover separately.

</details>
