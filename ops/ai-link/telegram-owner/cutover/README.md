# Migrating an existing Telegram bot to Fleet Marshal

Schedule the cutover and rollback window with the owner. A bot must have only
one `getUpdates` consumer throughout the transition: two pollers can race for
updates and Telegram can terminate one with HTTP 409. Stop the old poller and
confirm that it has exited before starting the sidecar. Keep the old service
and its private configuration available for rollback.

## Prepare the cutover

1. Install and verify the core and owner gateway on the coordinator. Stage
   the sidecar with `install/install-ai-link-telegram-owner` from the sidecar
   directory there, following the [installation guide](../README.md). Confirm
   that the new unit remains stopped and disabled.
2. Check that a restart of the old poller preserves queued updates. If its
   configuration uses `drop_pending_updates`, turn it off and verify the
   configuration and code the old service would actually load on rollback.
3. Stop and disable the old poller. Record the time and verify that the old
   unit is inactive and its cgroup is empty.
4. Make `migrate_config.py` available at a root-owned path on both hosts.
   Substitute the source and destination SSH aliases, installed script paths,
   source env paths and expected bot username in the example below. Both
   commands must run with access to the private files and the import requires
   root. Use non-interactive SSH and pipe the payload directly between
   commands; keep the token out of terminals and intermediate files.

   ```bash
   set -o pipefail
   ssh -T legacy-node 'sudo -n /path/to/migrate_config.py export-old --project-env /path/to/project.env --global-env /path/to/global.env' |
     ssh -T node-a 'sudo -n /path/to/migrate_config.py import-owner --expected-username "<bot_username>"'
   ```

   `export-old` applies the project env first, with the global env as a
   fallback. It emits only the token and the numeric allowlist and refuses a
   terminal. `import-owner` calls `getMe`, matches the supplied username and
   records the returned bot ID. It writes the token and JSON as
   `0400 ai-link-owner:ai-link-owner`. By default it writes
   `/etc/ai-link/telegram-owner.token` and `/etc/ai-link/telegram-owner.json`.
   An existing JSON file stops the import before it reads the payload or
   writes either file. `--replace-existing` explicitly replaces both files,
   including both allowlists and any custom settings in the JSON. Use it
   only during a planned cutover with a backup of the private files.
   Use `--token` or `--config` to select other absolute paths. If the JSON
   path changes, update both `ExecStart` and `ExecStartPre` in the
   local unit override and run the sidecar with `--config` and `--check` as
   `ai-link-owner` to verify it before starting.
5. For the standard JSON path, run
   `install/install-ai-link-telegram-owner --verify-ready` on the coordinator.
   The readiness check verifies the bot ID, username, private file metadata
   and absence of a webhook, then sends a signed gateway ping without polling
   Telegram.

Record the pre-cutover service state (unit enablement, active state and the
old poller's configuration) before you start, so the old path can be restored
exactly if the sidecar is rolled back.

## Start the sidecar

1. Reconfirm the old poller is stopped and disabled and the sidecar is inactive.
   Start `ai-link-telegram-owner.service` on the coordinator.
2. Confirm one sidecar poller is running and check its journal for conflicts
   or webhook errors. A competing poller can cause an HTTP 409.
3. From the allowlisted private chat, run `/tasks` and `/task ID`, then
   exercise a two-step approval on a scratch task. The new poller preserves
   updates queued during the handoff.
4. Enable the service after the observation window. Retain the stopped legacy
   unit and its private source env for rollback.

## Roll back

1. Stop and disable `ai-link-telegram-owner.service`. Confirm its cgroup is
   empty.
2. Confirm the old poller preserves queued updates, then start it.
3. Check the old service for HTTP 409 and send `/start` from the same chat.
   Keep the sidecar's state, offsets, pending actions, RPC frames and receipts
   for diagnosis.

For retirement of both the sidecar and core, follow the
[removal order](../README.md#removal).
