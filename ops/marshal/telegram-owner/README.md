# Fleet Marshal Telegram owner console

The Telegram console is an optional sidecar. Install it on the coordinator when
the owner needs to watch and steer existing Fleet Marshal tasks from a private
Telegram chat. The core runs without this package, its configuration or a bot
token. See the [Fleet Marshal README](../README.md#telegram-owner-console)
for the live card, clarification controls and turn interruption. The
[security guide](../SECURITY.md#telegram-owner-console) covers the owner
boundary.

## Boundary

- The poller runs as `ai-link-owner`. It checks the configured bot ID and
  username and accepts private messages from exact numeric user and chat
  allowlists.
- Mutations use `OwnerClient` through the installed
  `/usr/local/libexec/ai-link/ai-link-owner-gateway`. The sidecar has no direct
  access to the engine, control socket or ledger.
- A button contains only an opaque database nonce. The database binds it to the
  user, chat, action, task, exact packet hash, status and sequence. The
  authority rejects stale actions.
- The client stages each exact mutation frame before transport. After a lost
  reply or restart it retries the same request ID and bytes through the
  gateway's receipt mechanism.
- Read-only refreshes use signed requests and bounded signed responses through
  the same gateway and owner service. These reads create no retry receipts.
- SQLite stores update offsets, watches and outbound messages with synchronous
  commits. After an ambiguous Telegram send, the console marks delivery
  uncertain and avoids an automatic duplicate.

## Operation

`/start` opens a single editable home screen with task counts and buttons.
Technical details are available from each card. Grok tasks are omitted.

The console edits each task card in place as its status changes. Use a card to
approve the exact packet, stop or retry a task, or reply to an open question.
On an approval card, one tap starts or declines the task. The card shows
the access mode and all scoped paths. For long lists, the buttons appear on
the last page after Telegram acknowledges all previous pages. The slash
command `/approve ID` opens a separate confirmation. Replies, stopping a
running task and retries also require confirmation.

Quiet mode hides routine start and running notifications and still delivers
questions, approvals, errors and results.
Task creation is available through the CLI.

Node names are shown as recorded in the task's source and target routes. For
older records with no target, the console can derive the executor's node from
the recorded lane name.

The slash commands use the same owner RPC as the cards.

| Command | Action |
| --- | --- |
| `/start` | Open the home screen |
| `/tasks`, `/task ID`, `/result ID` | Inspect tasks and results |
| `/watch ID`, `/unwatch ID` | Manage task notifications |
| `/cleanup` | Browse fresh cleanup refusals and conflicts that need attention. Select a task to confirm a retry or archive its work for one day and clean up. Pro discards eligible unfinished work after seven days. |
| `/approve ID`, `/cancel ID`, `/retry ID` | Open a confirmation |
| `/answer TASK [QUESTION] TEXT` | Enter an answer and review the confirmation |
| `/off`, `/on` | Toggle quiet mode |

## Installation

1. Install the core on the coordinator with working owner and gateway
   services. The core installer provisions the `ai-link-owner` account and its
   `ai-link` supplementary group; the sidecar also uses the installed owner
   gateway.
2. Prepare a private JSON file from `config.example.json`. Replace
   `expected_bot_id`, `expected_username`, `allowed_user_ids` and
   `allowed_chat_ids` with the bot and private chat identities. Use the paths
   below for the standard installation. Put the bot token in a separate
   private file.

   | Field | Standard installation path |
   | --- | --- |
   | `token_file` | `/etc/ai-link/telegram-owner.token` |
   | `state_path` | `/var/lib/ai-link-owner-telegram/state.sqlite3` |
   | `owner_key` | `/var/lib/ai-link-owner/ingress.key` |
   | `owner_gateway` | `/usr/local/libexec/ai-link/ai-link-owner-gateway` |
   | `owner_outbox` | `/var/lib/ai-link-owner-telegram/owner-rpc` |

   From a clean checkout of the intended source commit, install both prepared
   files and stage the sidecar.

   ```bash
   sudo install -o ai-link-owner -g ai-link-owner -m 0400 /path/to/private-config.json /etc/ai-link/telegram-owner.json
   sudo install -o ai-link-owner -g ai-link-owner -m 0400 /path/to/private-bot.token /etc/ai-link/telegram-owner.token
   sudo ops/marshal/telegram-owner/install/install-ai-link-telegram-owner --verify-ready
   ```

   The installer stages the package, systemd unit and tmpfiles fragment
   atomically. It verifies the file manifest and modes, prepares private
   writable state directories, rolls back the generation on validation failure
   and leaves the unit stopped and disabled. The readiness check runs under the
   service UID. It verifies private file metadata, then checks the bot
   identity, that no webhook is configured and a signed ephemeral owner
   gateway `ping`, without polling Telegram. For an upgrade, stop and disable
   an existing active or enabled unit in the approved maintenance window before
   running the installer.
3. Start the service after the readiness check succeeds. Confirm `/start`
   works from the allowlisted private chat, then enable startup at boot if
   desired.

   ```bash
   sudo systemctl start ai-link-telegram-owner.service
   sudo systemctl enable ai-link-telegram-owner.service
   ```

Maintain a single polling consumer for the token. The
[cutover procedure](cutover/README.md) covers migrating a bot already served by
another poller.

The console uses English by default (`BOT_LANG=en`). To use Russian, run
`sudo systemctl edit ai-link-telegram-owner.service` and add this drop-in.
Restart the sidecar after changing the language on an active installation.

```ini
[Service]
Environment=BOT_LANG=ru
```

An existing deployment can keep its bot token at a private custom path by
setting `token_file` in its JSON configuration. Keep it readable by
`ai-link-owner`, in a directory accessible to the service, with file mode
`0400`. Protect the JSON and owner ingress key with the same mode.

## Removal

The sidecar uninstaller stops and disables the unit and removes its installed
package and unit files. It preserves configuration, SQLite state, owner RPC
frames and receipts by default for rollback or diagnosis.

A full core purge requires removing the sidecar first with
`ops/marshal/telegram-owner/install/uninstall-ai-link-telegram-owner --purge-state`.
This also deletes the sidecar's standard state directory, JSON configuration
and token file. Handle any token at a custom path according to the private
deployment's removal procedure.
