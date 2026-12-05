# Fleet Marshal installation profiles

Follow the [Quick start](../README.md#quick-start) to install a coordinator,
a Linux Codex node and an owner CLI with `marshal install`.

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
signing authority. A public Mac node expects Codex in the executor's
`~/.local/bin/codex` and its capacity helper at
`~/.local/libexec/ai-link-provider-capacity`. Provision both before use.
A private profile (`legacy_runtime`)
instead publishes the reviewed worker profile from the worker source
directory's `private/<command>.json`, together with `worker-profile.py`, and
installs a forced command that requires it. To verify all endpoint manifest source
rows in the combined checkout, pass the reviewed worker source directory and
capacity helper basename via `verify-endpoints.py --source-only
--worker-source-dir DIR --capacity-helper NAME`.

## Manual installation

Prepare the two machines and check out the release as in the
[Quick start](../README.md#quick-start). The commands below use
`P=ops/ai-link` from the release root. After installation, follow the
[Quick start task walkthrough](../README.md#submit-an-ask-and-retrieve-the-result).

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
(`ops/codex-worker`, next to `ops/ai-link`).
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
P=ops/ai-link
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
