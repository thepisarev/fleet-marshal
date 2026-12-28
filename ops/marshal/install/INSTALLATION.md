# Fleet Marshal installation profiles

Follow the [Quick start](../README.md#quick-start) to install a coordinator,
enroll a named Linux Codex node with `marshal node add` and install the
owner CLI.

Install from an exact reviewed checkout. Keep the checkout and the inputs used
by privileged installers under administrator control. The installer profile
must be a regular single-link JSON file owned by root, with mode 0600, 0640 or
0644, below root-owned directories with no group or other write access.
Preserve the same profile for upgrade and removal. Installation templates and
example values live in this directory.

| Role | Install | Remove | Profile |
| --- | --- | --- | --- |
| Coordinator | `install-ai-link-coordinator` | `uninstall-ai-link-coordinator` | `coordinator-install.example.json` |
| macOS executor | `install-ai-link-mac-node` | `uninstall-ai-link-mac-node` | `mac-node.example.json` |
| Linux executor | `install-ai-link-linux-node` | `uninstall-ai-link-linux-node` | `linux-node-install.example.json` |
| Owner workstation | `install-ai-link-owner-workstation` | | `owner-workstation.example.json` |

On the Linux node, drain Claude tasks and run
`sudo /usr/local/libexec/ai-link/uninstall-ai-link-claude` to remove that pair.
See [Claude enrollment and removal](CLAUDE-NODE.md#remove-the-claude-pair)
for older installations and unfinished enrollments. The installer records files,
directories, the original clone tree and the account, linger and user-manager
changes in `/etc/ai-link/claude-pair-install.json`. Removal refuses acquired
HOME data, including a login session, extra project files and local CLI tools.
Move those items to protected storage first. To also remove the administrator's
`/etc/ai-link/claude-credentials`, pass `--purge-token`.

An active installation made before pair receipts requires manual reconciliation.
Preserve its HOME and checkout, compare the installed Claude-specific files
with the original release, and establish the account, linger and service
pre-state from the node's administrative records before retiring it.
Enroll again on a clean Claude pair to establish its removal receipt.

The coordinator defaults to `/etc/marshal/coordinator-install.json`. The public
example reads the operator's registry source from `/etc/marshal/registry-source.json`
and publishes the installed registry at `/etc/ai-link/registry.json`. For a
manual install, provision the registry source and supply the Mac agent gateway
public key with `--mac-agent-public-key`. The coordinator installs the scheduler unit
disabled. The provider accounts, provider homes, exact host IDs and runner lane
IDs come from the profile. When present, `runner_lanes` installs
`/etc/ai-link/served-lanes.json` as root:root with mode 0644. Include at
least one lane the runner can resolve. When it resolves an empty list,
the current scheduler falls back to the active topology's lanes. Omitting
the field leaves any existing file in place, and the runner uses the
built-in list if the file is absent. The
`ai-link-*` systemd unit names and product socket
and executable paths are shared with the service clients. The owner CLI is
available as `marshal` and `ai-link`, while managed agents use `alink`.

The Mac and Linux installers keep the forced commands at
`/usr/local/libexec/ai-link/ai-link-codex-task` and
`/usr/local/libexec/ai-link/ai-link-codex-linux-task`. Each publishes its
adjacent `<command>.json` as root with mode 0644. The capability verifier
receives an identical adjacent profile with these fields:
`schema_version`, `host_id`, `endpoint_id`, `executor_user`,
`state_dir`, `projects_dir`, `allowed_signers` and `signer_principal`.
The host and endpoint IDs must match the signed coordinator route. The Linux
example uses `linux-node-ssh`. The Mac example uses `mac-node-direct` for
the public direct transport. The signer principal must match the node's
signing authority. The Mac profile described in this section expects Codex in
the executor's `~/.local/bin/codex` and its capacity helper at
`~/.local/libexec/ai-link-provider-capacity`. Named Mac enrollment installs
its own capacity helper.
A private profile (`legacy_runtime`)
instead publishes the reviewed worker profile from the worker source
directory's `private/<command>.json`, together with `worker-profile.py`, and
installs a forced command that requires it. To verify all endpoint manifest source
rows in the combined checkout, pass the reviewed worker source directory and
capacity helper basename via `verify-endpoints.py --source-only
--worker-source-dir DIR --capacity-helper NAME`.

## Enroll a Linux VPS

Use a Debian or Ubuntu x86_64 VPS with systemd and cgroup v2. Fleet Marshal
supports `linux` with `codex` for this enrollment command. Support for
arm64 is pending.

1. Let the first boot finish before enrolling the node. If the image uses
   cloud-init, run `cloud-init status --wait` from the console or an SSH
   session after boot. Install the packages from [Prepare the hosts](../README.md#prepare-the-hosts),
   including `dbus-user-session` and `libpam-systemd` on the node, and make
   sure `systemd-logind` is running. Prepare `ai-link-codex`, install the
   supported `/usr/local/bin/codex`, and authorize it under that account.
   The installer enables linger and starts the user's systemd manager.
2. Check the SSH listener and firewall from the coordinator. If the image
   uses socket activation, verify the port on `ssh.socket` as well as the
   `sshd` configuration. When adjusting the port, reload and apply the
   socket configuration from the VPS console, or switch to `ssh.service`
   as in the Quick start. Allow inbound TCP on the chosen port from the
   coordinator in both the cloud firewall and the host firewall. A node
   behind NAT needs a reachable forwarded address or an overlay address.
   Enrollment and executor SSH skip `~/.ssh/config` and its `ProxyJump`
   rules via `-F /dev/null`.
3. Verify that `ai-link-codex` can reach the project repository or its
   system-configured mirror with noninteractive read access. The executor
   also needs access to its Codex provider. Run the enrollment from the
   coordinator as an administrator with a verified Ed25519 host pin and
   SSH credentials for the VPS login. For port `2222`, record the pin as
   `[host]:2222` in the coordinator administrator's `known_hosts`.

For an Ubuntu cloud login on port `2222`, set `NODE_HOST` to the reachable
address and use the following command.

```sh
cd /path/to/your/project
marshal node add build --host "$NODE_HOST" --port 2222 --login ubuntu --allow-source-history
marshal repo add
```

For an IPv6 literal, pass it without brackets in `--host`, for example
`2001:db8::10`. The pin for port `2222` uses `[2001:db8::10]:2222`. The cloud
administrator needs noninteractive sudo for enrollment. Tasks on
`build-codex` run under the separate `ai-link-codex` account.

Add `--agent codex --install-cli` to install the pinned Linux Codex executable
at `/usr/local/bin/codex`. When enrollment asks for authorization, run
`marshal node codex-login build` from the coordinator and complete device
sign-in. Rerun the original enrollment command to publish the lane. If the
coordinator already knows the node through Claude, omit `--host` to reuse its
address and host pin. Supply the usual source checkout or explicitly authorize
source transfer when the Codex account needs a project checkout.

Linux Codex and Claude enrollments install one daily sweep timer per executor.
It removes attempt directories and worktrees older than three days when their
task locks are clear. The service journal records removed paths and byte counts.
Run `marshal node status build` on the coordinator to see the last sweep summary
for each executor. Uninstall disables and removes that executor's timer.

For a dedicated Linux test stand, add `--test-stand-min-mem MIB` when enrolling
Codex or Claude. Use an integer of at least 256 MiB. Enrollment prints a
test-stand warning and writes `min_mem_available_mib` to
`/etc/ai-link/node-execution-capabilities/NODE.AGENT.resources.json` on the node
as a root-owned file with mode `0644`. Node health reports the effective floor
under the same key. The default is 1024 MiB of `MemAvailable`. The resource
declaration is local configuration retained across executor upgrades and
uninstalls. Remove the declaration to restore the default.

Enrollment publishes the node's platform, address, agent list and per-agent
SSH settings in the coordinator's node catalog. Concurrent task capacity
comes from the inventory entry for that agent. The next successful enrollment
of a new node migrates an existing catalog or the legacy Linux route while
preserving installed executor identities and route digests.

## Manual enrollment exchange

For an administrator who will carry the artifacts between hosts, check out
the same exact reviewed release on both machines. Set `P=ops/marshal` and
use the same `REPO_SPEC` on both hosts as in the Quick start. On the
coordinator, start the legacy `linux-node` installation and note the SHA-256
printed for the enrollment tar:

```sh
sudo "$P/bin/marshal" install coordinator --node-host "$NODE_HOST" --repo "$REPO_SPEC"
```

Use `--node-port PORT` if the node's SSH service uses a custom port. Carry
`/var/lib/marshal-install/node-enrollment.tar` over an authenticated channel
and check its digest as `ENROLLMENT_SHA`. Then run this on the node:

```sh
sudo "$P/bin/marshal" install node --enrollment "$ENROLLMENT_FILE" \
  --enrollment-sha256 "$ENROLLMENT_SHA" --repo "$REPO_SPEC"
```

Return `/var/lib/marshal-install/node-receipt.json` over the authenticated
channel, confirm the host key belongs to the intended node and check the
printed SHA-256 as `RECEIPT_SHA`. Complete the exchange on the coordinator:

```sh
sudo "$P/bin/marshal" install coordinator --node-receipt "$RECEIPT_FILE" \
  --node-receipt-sha256 "$RECEIPT_SHA"
```

This route serves `linux-node-codex` for target host `linux-node`.

## Upgrade and rollback

This procedure covers the first public release installed with
`marshal install coordinator` and its manual Linux enrollment exchange.
Keep the original release checkout on the coordinator and the original
`node-enrollment.tar` on the node. If the node's copy is gone, copy the
archive back from the coordinator's protected installation state. The
upgrade checks its digest against the node's install journal. Take and
verify a backup of both hosts before the maintenance window.

Use the **new** reviewed release checkout for all commands below. Set
`P=ops/marshal` in that checkout on each host. Pause submissions and
enrollment for the duration. Wait for existing tasks to finish. The
coordinator checks its task journal and reports task IDs if it finds
unfinished work. Let those tasks finish before retrying.

1. On the coordinator, run:

   ```sh
   sudo "$P/bin/marshal" upgrade coordinator --yes
   sudo systemctl stop ai-link-runner.service
   ```

2. On the Linux node, set `ENROLLMENT_FILE` to the original archive and run:

   ```sh
   sudo "$P/bin/marshal" upgrade node --enrollment "$ENROLLMENT_FILE" --yes
   ```

3. On the coordinator, start the runner with
   `sudo systemctl start ai-link-runner.service`. Run `marshal lanes`,
   retrieve a saved result with `marshal get`, and run a small task on
   `linux-node-codex`. The coordinator can now enroll additional nodes
   with `marshal node add`.

The upgrade carries the existing Linux route into the node catalog. The same
lane, endpoint, node and instance IDs, keys, host pins, project checkouts,
Codex login and task data remain available. The owner's workstation can
continue using its installed client. Each host saves a protected rollback
generation under `/var/lib/marshal-install/upgrade`.

### Return to the first release

Pause submissions and enrollment again. Wait for tasks on **all** lanes to
finish. Stop the coordinator runner, then run on the Linux node:

```sh
sudo "$P/bin/marshal" rollback node --yes
```

On the coordinator, set `ORIGINAL_CHECKOUT` to the root of the original,
clean release checkout. The command replays the current task journal with
that release before restoring the saved configuration and executables.

```sh
sudo "$P/bin/marshal" rollback coordinator --from "$ORIGINAL_CHECKOUT" --yes
sudo systemctl start ai-link-runner.service
```

Check the legacy lane, retrieve results from before and after the upgrade,
and submit a new task to `linux-node-codex`. The first release serves the
original Linux node. Additional nodes keep their installation and task data.
Their newer catalog, inventory and registry are saved in the protected
`current` snapshot for recovery. The live task journal, result store and
node identity history retain their latest contents.

Use `--dry-run` with the same arguments to check the command before applying
it. If a command fails, inspect its diagnostic and check the active services
before continuing on the other host. A restored generation can be retried
after fixing the reported issue. If a process is interrupted after saving
the legacy generation, use the rollback command to restore it. This
procedure supports one round trip. Keep the saved generations after rollback
for recovery.

## Enroll a named Mac

Fleet Marshal supports one public Mac per installation, on Apple Silicon or
Intel. Provision a standard account named `marshal` with its own UID of at
least 501, primary group `staff`, home at `/private/var/db/marshal/mac-node`,
and shell `/bin/bash` or `/bin/zsh`. Give this account its own projects and
Codex authorization. Install the native `codex` and its matching
`codex-code-mode-host` together in the executor's `~/.local/bin`, then run
`codex --version` and `codex login status` under the executor UID in a headless
shell. The Mac also needs Git, Python 3.11 or later, and a running launchd
system domain.

Allow SSH to the Mac from the coordinator and enable access for both the
enrollment administrator and the executor. The administrator needs
noninteractive sudo on the Mac. Set up the verified Ed25519 host pin and
administrator SSH identity as described for Linux enrollment above, then
run the enrollment command on the coordinator.

```sh
marshal node add studio --host "$NODE_HOST" --port "$NODE_PORT" \
  --login "$NODE_ADMIN" --platform macos
```

Enrollment checks the pinned SSH route and the remote platform first. The
Mac installer verifies Codex under the executor UID, adds a dedicated forced
SSH key and registers a recovery job with launchd. The coordinator publishes
the `studio-codex` lane and project location after signed health succeeds
over the installed route.

Use `--lane studio-codex --target-host studio --target-agent codex` to submit
an owner `ask` or `review`. The lane admits one active task and launches
Codex with the `read-only` sandbox, without depending on a GUI login.
`implement` is unavailable on this lane. Enrollment selects the installer's
`--no-relay` mode, which disables family delegation for these tasks.

On the Mac, run `sudo ops/marshal/install/uninstall-ai-link-mac-node --no-relay`
from the reviewed checkout to remove the forced key and recovery job. The
executor account, Codex authorization, projects and task state are retained.

The isolated check in [`mac-node-smoke.sh`](mac-node-smoke.sh) is intended for
a fresh, disposable macOS runner with passwordless sudo. It generates temporary
keys, sends signed requests to the node over loopback SSH, and runs a native
fake Codex in place of the provider CLI. The
check covers cancellation, the read-only launch flag, a denied write under
`sandbox-exec`, reinstall and removal. Checking provider authentication and
Codex's own sandbox requires a live run with real Codex. Use `--dry-run` to
print the steps without touching the host. The workflow template is
[`ci/mac-node-smoke.yml`](ci/mac-node-smoke.yml).

## Manual installation

Prepare the two machines as in the [Quick start](../README.md#quick-start)
and check out the same reviewed release on both. The commands below use
`P=ops/marshal` from the release root. After installation, follow the
[Quick start task walkthrough](../README.md#submit-an-ask-and-retrieve-the-result),
using lane `linux-node-codex` and target host `linux-node`.

### 1. Prepare the coordinator profile and registry

On the coordinator, create the account named in the profile and install the
two protected configuration files.

```sh
sudo useradd --create-home --user-group --home-dir /home/marshal-agent marshal-agent
sudo install -D -o root -g root -m 0644 "$P/install/coordinator-install.example.json" \
  /etc/marshal/coordinator-install.json
sudo install -D -o root -g root -m 0644 "$P/registry.example.json" \
  /etc/marshal/registry-source.json
sudoedit /etc/marshal/coordinator-install.json /etc/marshal/registry-source.json
```

Keep the example's `runner_lanes` set to `["linux-node-codex"]`. The installer
writes this list to `/etc/ai-link/served-lanes.json`, which the runner and
inventory compatibility check both read. Set the `linux_node` SSH host, login,
port and credential paths to match the Linux node.

In the registry, replace the example repo name, its alias target, the GitHub
remote and the checkout paths with your values. Register the owner checkout
under `operator-src` and the executor checkout under `linux-node`. Both need
the same GitHub remote and base commit. The commands below use the example
paths. Set `REPO_REMOTE` and `REPO_BASE` on the Linux node to the registered
remote and the reviewed commit with a tracked `README.md`.

### 2. Install the coordinator

The current installer requires a dedicated Mac agent gateway Ed25519 public
key even for this Linux-only fleet. Set `MAC_AGENT_PUB` to its absolute public
key path. The owner SSH identity and the Linux transport identity each have
their own key pair.

```sh
sudo "$P/install/install-ai-link-coordinator" \
  --profile /etc/marshal/coordinator-install.json \
  --mac-agent-public-key "$MAC_AGENT_PUB"
```

The installer provisions accounts and state for control, runner, owner, agent
gateway and providers. It starts the control service (`ai-link-control.service`),
the two ingress sockets (`ai-link-owner.socket` and `ai-link-blob.socket`) and the
model report timer (`ai-link-model-report.timer`). Start the runner after
activating inventory in step 4.

The coordinator keeps the task signing key and writes the public verifier to
`/etc/ai-link/remote-authority-public/linux-node.allowed_signers`. Its signer
principal is `ai-link-control:linux-node`. Separately, provision an Ed25519 SSH
transport key pair for the coordinator's Linux gate. Keep its private half
under coordinator administrator control. Send only its public half and the
allowed-signers file to the Linux node over an authenticated admin channel.

### 3. Build and install the Linux endpoint

Use a separate host for the Linux node. The coordinator and the node share
`/usr/local/lib/ai-link`, so the node installer refuses a host where it finds a
coordinator installation (exit 78) before it changes any file.

On the Linux node, make a compatible, administrator-managed
`/usr/local/bin/codex` available before running the installer. The catalog in
this source accepts `codex-cli 0.149.0` and `codex-cli 0.153.0` for the Linux
route. Create the executor account from the profile and provision Codex
authorization under that UID. The installer verifies the existing account
and sets its restricted login shell.

```sh
sudo useradd --system --create-home --user-group \
  --home-dir /var/lib/ai-link-codex --shell /usr/sbin/nologin ai-link-codex
sudo -H -u ai-link-codex /usr/local/bin/codex --version
sudo -H -u ai-link-codex mkdir -p /var/lib/ai-link-codex/projects
sudo -H -u ai-link-codex git clone "$REPO_REMOTE" /var/lib/ai-link-codex/projects/demo
sudo -H -u ai-link-codex git -C /var/lib/ai-link-codex/projects/demo checkout --detach "$REPO_BASE"
```

Set `WORKER_SOURCE` to the worker directory from the verified release checkout
(`ops/codex-worker`, next to `ops/marshal`).
It contains `ai-link-codex-task`, `ai-link-codex-catalog` and
`codex-provider-capacity`. Install the Linux profile and build the endpoint archive.

```sh
sudo install -D -o root -g root -m 0644 "$P/install/linux-node-install.example.json" \
  /etc/marshal/linux-node-install.json
sudo install -d -o root -g root -m 0700 /var/lib/marshal-install
W="$WORKER_SOURCE"
BUNDLE=/var/lib/marshal-install/linux-node.tar
sudo python3 -B "$P/install/build-linux-source-bundle.py" "$BUNDLE" \
  --worker-source "$W" --capacity-source "$W/codex-provider-capacity" \
  --profile /etc/marshal/linux-node-install.json
```

The builder prints the archive SHA-256. If you build on a separate release
machine, transfer the archive with the signer and transport public key.
Place all three inputs in the root-owned staging directory as regular
single-link files. Set `SIGNERS` and `SSH_PUB` to their absolute paths.
Record `BUNDLE_SHA`, `SIGNERS_SHA` and `SSH_PUB_SHA` from the verified build
and the coordinator's originals. Continue only after all three digests match.

```sh
printf '%s  %s\n' "$BUNDLE_SHA" "$BUNDLE" "$SIGNERS_SHA" "$SIGNERS" \
  "$SSH_PUB_SHA" "$SSH_PUB" | sudo sha256sum --check --strict
```

```sh
sudo "$P/install/install-ai-link-linux-node" \
  --profile /etc/marshal/linux-node-install.json \
  --bundle "$BUNDLE" --bundle-sha256 "$BUNDLE_SHA" \
  --allowed-signers "$SIGNERS" --allowed-signers-sha256 "$SIGNERS_SHA" \
  --transport-public-key "$SSH_PUB" --transport-public-key-sha256 "$SSH_PUB_SHA"
```

The installer sets up the endpoint state and project directories, pins the
transport public key to the worker's forced command, enables linger and
checks the user's `ai-link-codex.slice`. It invokes the installed verifier,
which runs `codex --version` under `ai-link-codex` and asks the catalog to
verify that version for the Linux profile `codex-linux-v1` and model
`gpt-5.6-sol`. Use the installed verifier for these runtime checks.
`--source-only` checks the release files.

```sh
sudo /usr/local/libexec/ai-link/verify-ai-link-linux-node \
  --profile /etc/marshal/linux-node-install.json
```

### 4. Verify transport and activate inventory

On the coordinator, install the dedicated SSH transport key and the Linux
node's independently verified Ed25519 host pin at the `identity` and
`known_hosts` paths from the coordinator profile. Both files must belong to
root and have mode 0600. The host pin file contains one line for the configured
host. Use `[host]:port` for a non-default port. The coordinator installer
configures the gate and the runner's sudoers rule. Verify endpoint health
through the dispatcher as the runner.

```sh
sudo -u ai-link-runner /usr/local/bin/ai-link-remote codex linux-node-ssh health
```

Copy the [Linux-only inventory](inventory-examples/coordinator-linux.json)
to a separate configuration file. It describes one slot on host `linux-node`
with lane `linux-node-codex`, profile `codex-linux` and endpoint
`linux-node-ssh`. Assign a real `node_id` and `instance_id` to the Codex entry
using `nd-` and `in-` followed by 32 lowercase hex digits each. Set its state
to `active` after verifying transport.

```sh
sudo install -D -o root -g root -m 0644 \
  "$P/install/inventory-examples/coordinator-linux.json" /etc/marshal/inventory-source.json
sudoedit /etc/marshal/inventory-source.json
sudo python3 -B "$P/install/stage-inventory.py" stage /etc/marshal/inventory-source.json
```

Set `STAGED_FILE` to the path in the `staged` field. Staging can retain a
generation and still exit 65 with compatibility problems. Proceed to cutover
only after validation passes.

```sh
sudo python3 -B "$P/install/stage-inventory.py" validate "$STAGED_FILE"
```

Stop the services and confirm the control and owner socket paths are gone.
Activate the generation, restore the control service and owner socket, then
enable the runner.

```sh
sudo systemctl stop ai-link-runner.service ai-link-owner.socket \
  ai-link-owner.service ai-link-control.service &&
  sudo test ! -e /run/ai-link/control.sock &&
  sudo test ! -e /run/ai-link/owner.sock &&
  sudo python3 -B "$P/install/stage-inventory.py" activate "$STAGED_FILE" &&
  sudo systemctl start ai-link-control.service ai-link-owner.socket &&
  sudo systemctl enable --now ai-link-runner.service
```

If activation fails after the services stop, start `ai-link-control.service`
and `ai-link-owner.socket` again before investigating the error.

### 5. Connect the owner CLI

On the coordinator, create the separate `marshal-operator` account. Its installed
owner CLI reads `~/.config/ai-link/config.json` and connects over the signed owner
SSH route. The workstation installer reads the profile at the fixed path
`/etc/ai-link/owner-workstation.json`.

```sh
sudo useradd --create-home --user-group --home-dir /home/marshal-operator --shell /bin/bash marshal-operator
sudo install -D -o root -g root -m 0644 "$P/install/owner-workstation.example.json" \
  /etc/ai-link/owner-workstation.json
sudoedit /etc/ai-link/owner-workstation.json
```

Set the profile's `target` to `ai-link-owner@127.0.0.1` for this same-host setup,
set `ssh_port` if the coordinator's SSH server uses a port other than 22, and
use authority `coordinator-owner`. The example's `registry_source` points to
the coordinator's installed registry. Set `REPO_REMOTE` and `REPO_BASE` to
the same remote and commit used on the Linux endpoint.

```sh
sudo -H -u marshal-operator mkdir -p /home/marshal-operator/projects
sudo -H -u marshal-operator git clone "$REPO_REMOTE" /home/marshal-operator/projects/demo
sudo -H -u marshal-operator git -C /home/marshal-operator/projects/demo checkout --detach "$REPO_BASE"
```

On the coordinator, replace only the public-key placeholder in
`/var/lib/ai-link-owner/.ssh/authorized_keys` with the base64 field from the
operator's Ed25519 public key.
Keep the forced command and key restrictions in place. The server copy of
the owner HMAC is `/var/lib/ai-link-owner/ingress.key`, owned by
`ai-link-owner` with mode `0400`. If provisioning requires creating the key,
generate it once under that account.

```sh
sudo -u ai-link-owner /usr/local/libexec/ai-link/ai-link-owner-keygen
```

Provision the client copy of this HMAC through a protected channel at
`/home/marshal-operator/.config/ai-link/owner-ingress.key`. Under `marshal-operator`, keep the
HMAC and the distinct SSH private identity
`/home/marshal-operator/.ssh/ai-link-owner` at mode `0600`. Pin the coordinator's
independently verified host key in `/home/marshal-operator/.ssh/known_hosts_ai_link_owner`.
Use `[127.0.0.1]:port` in the pin for a non-default SSH port and keep the exact
paths from the workstation profile.

Run the workstation installer as `marshal-operator`. It installs `marshal` under
`~/.local/bin` and must pass a signed ping to the configured coordinator before
submitting a task.

```sh
cd /opt/fleet-marshal
P=ops/marshal
"$P/install/install-ai-link-owner-workstation"
export PATH="$HOME/.local/bin:$PATH"
```

## Existing installations with an extension

Use the installation's profile and extension for upgrades and removal.
Provision extension components and their configuration separately from the
public release.

For an extension with a disaster recovery receiver, install its protected
profile and required modules before upgrading the receiver. The receiver
reads the mountpoint from its profile when no mountpoint argument is supplied.

If a profile names an extension, the installer requires its root-owned entry
point, sudoers rules, and deployment manifests before modifying the machine.
Keep the extension available for removal with the same profile.

## Extension points

- Off-host transports and disaster-recovery artifacts are not provisioned by
  the public installer; an installation extension supplies their locations.
- Confirm the owner workstation entry point and the owner client's configured
  endpoint pin before switching an existing installation to the public profile.
- The installation profile does not migrate inventory IDs that were signed
  under a previous profile.

## Первое сжатие журнала центра

1. Проверь ночные резервные копии за период хранения и сделай свежую согласованную
   копию SQLite через установленный помощник
   `sudo -u ai-link-control /usr/local/libexec/ai-link/ai-link-control-backup`.
   Сохрани копию отдельно до проверки нового сегмента. В промежуточной
   версии ff07da6a запуск службы копирования вызывает обрезку через
   ExecStartPost. На время обновления этой версии установи флаг
   `/etc/ai-link/disable-retention`. В файловой установке сохрани исходный JSONL при остановленных писателях.
2. Установи обновление, перезапусти controld, планировщик и долгоживущие клиенты
   брокера с новым кодом. До первой ручной обрезки центр продолжает работать с v3.
   Старый запущенный controld проверяет версию при входе в транзакцию записи
   и откажет в записи после перехода на v5. База с прежними сводками v4 также
   переходит на v5 при публикации сокращённых сводок. Старый клиент ждёт непрерывную
   последовательность с прежнего курсора и при чтении нового сегмента получит
   ошибку последовательности или неизвестного события. Старый файловый читатель
   также отвергнет журнал, который начинается с checkpoint. Файловый читатель
   fd4c4d35 уже поддерживает checkpoint, но отвергает его новое поле `format_version`.
   Для отката к нему сохрани JSONL до ручной публикации сегмента этого релиза.
3. Убедись, что служба копирования уже обновлена, затем сними временно
   установленный флаг, когда будешь готов включить обрезку. Проверь копию командой
   `python3 /usr/local/lib/ai-link/controld.py --compact-ledger --dry-run --store /path/to/copy.sqlite3`.
   В отчёте указаны число задач и событий, байты сериализованного журнала,
   число исторических нестандартных ключей и задачи, оставленные для восстановления.
   Поля `payload_bytes_before` и `payload_bytes_after` показывают объём JSON событий в байтах.
   В `retained_tasks_by_reason` и `retained_events_by_reason` приведена разбивка по причинам сохранения.
   Для сохранённых событий можно отдельно сравнить исходный payload и его размер в новом сегменте
   по полям `retained_payload_bytes_original` и `retained_payload_bytes_after`.
   Размер файла SQLite после удаления строк зависит от свободных страниц.
   У старой терминальной задачи статус получает метку `compacted`. Сохраняются итоговые поля
   и ключи защиты от дублей. Текст задания и результаты можно будет восстановить только из отдельной копии.
   Запросы и повторы уборки не продлевают семь дней хранения. Центр сохраняет полную историю
   при незавершённой передаче результата, заблокированной уборке или нехватке данных для сводки.
   Причина видна в `recovery_tasks`, подробности ошибки сводки — в `summary_errors`.
   Если хотя бы одной задаче нужна полная история, центр сохраняет всю семью делегирования.
4. Запусти `sudo -u ai-link-control python3 /usr/local/lib/ai-link/controld.py --compact-ledger --execute --store /var/lib/ai-link/control.sqlite3`.
   Дождись `"executed": true`. При пустом отборе повтори ручной запуск, когда
   появится подходящая задача. При изменении головы повтори команду со свежим снимком.
   Для файлового центра используй `ai-link compact-ledger --dry-run --json`, затем
   `ai-link compact-ledger --execute --json`.
5. Проверь холодное чтение истории и статус живой и сжатой задач обновлённым
   клиентом. Затем включи таймер командой
   `sudo systemctl enable --now ai-link-control-compaction.timer`. Вывод и
   причину отказа показывает `journalctl -u ai-link-control-compaction.service`.
   При обновлении формата уже включённый таймер ждёт ручной публикации сегмента через `--execute`.
   Это правило действует и для файлового планировщика, который запускает проверку раз в сутки.

Для приостановки обрезки и других операций retention создай `/etc/ai-link/disable-retention`. Для возврата
к старому формату понадобятся остановка писателей и восстановление копии,
сделанной до первой обрезки. Отдельно сохрани и сверь события, принятые позднее.
Экспериментальные v4-сегменты из ff07da6a без хеша полного списка исходных
событий также требуют восстановления из проверенной исходной истории.
