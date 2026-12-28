# Add Claude Code to a Linux node

This runbook adds a Claude Code executor (`<node>-claude`) to a new Linux node
or to one that already runs Codex. The Claude executor has its own account,
key, forced command and lane, and can be removed alone.

Run these commands on the coordinator as the node's SSH administrator. For an
existing node, the Claude executor reuses its pinned SSH host key. Enable execution
profiles once with `sudo marshal node profile enable --reason "Claude executors on nodes"`.

An upgrade through `center-upgrade.sh` installs the enrollment helper and pins
the release used to bootstrap new nodes. It keeps the coordinator's existing
lanes. The project defaults to the release repository on a legacy center, or the only
registered project on a single-project coordinator. Set `node_add_repo` to
`NAME=HTTPS_URL@COMMIT` in `/etc/ai-link/coordinator-install.json` before the
upgrade to select a different registered project or commit. Finish any
enrollment in progress before upgrading to another release.

For a new node, specify `--host` and review the plan before enrolling. Use an
administrator with the node's Ed25519 host key already pinned, or verify the
fingerprint during enrollment with `--accept-new-host-key`.

```sh
marshal node add NODE --host HOST --agent claude --install-cli \
  --allow-source-history --source-checkout PATH --dry-run
```

Repeat with the same arguments and omit `--dry-run` to enroll a new node. The
commands below omit `--host` for nodes already in the catalog.

## Use an existing sign-in

If Alice already uses Claude Code on the node, enroll the pair in one step:

```sh
marshal node add NODE --agent claude --share-login alice --install-cli \
  --allow-source-history --source-checkout PATH
```

**Tasks run as Alice's UID.** Choose this mode with the account holder's
approval. Keep Alice's Claude Code at version 2.1.337 or newer so both clients
coordinate refresh through `~/.claude/.oauth_refresh.lock`. Older personal clients
use only `~/.claude.lock`. If Alice and the executor renew the session at the
same time, Alice can be signed out. The health check looks for personal CLI versions only at
`~/.local/bin/claude` and `/usr/local/bin/claude` when present and reports
older or unreadable versions in `shared_cli_warnings`. Check the version manually
if Alice launches Claude from another path. Copying the credentials
file would create two independently rotating refresh tokens. The executor sees a private HOME with the shared
session and refresh lock exposed at `$HOME/.claude` through a filtered
filesystem. Its tools cannot read the session. The executor uses the administrator's
settings and ignores Alice's instructions, hooks, plugins and MCP servers. Health and `marshal status TASK --json` identify the account in
`login_profile`, `login_user` and `login_uid`. Use a separate executor login if this UID is unsuitable.

After a shared write task, the executor makes a private copy of the attempt,
including its Git objects, before collecting the result. Allow disk space for
one additional copy of the worktree and its Git directory during handoff.

## Give the executor its own sign-in

```sh
marshal node add NODE --agent claude --install-cli --allow-source-history --source-checkout PATH
```

On first enrollment the node creates the executor account and imports the
project from the coordinator checkout at `PATH`. The history opt-in allows
the node to receive all Git objects reachable from the approved base. If the
health check asks for a sign-in, choose either command below on the coordinator.

* **Token or API key.** Run `marshal node claude-token NODE` and paste the value
  at the hidden prompt. Obtain a subscription token with `claude setup-token`.
  Automation can pipe one secret on stdin. Use `--type oauth` or
  `--type api-key` to select the kind explicitly. The node stores one key in
  `/etc/ai-link/claude-credentials`, owned by root, group ai-link-claude,
  mode 0640.
* **Interactive session.** Run `marshal node claude-login NODE`, open the
  sign-in URL and paste the code into the SSH terminal. The dedicated
  `claude auth login` process exits on completion and the pair runs its health
  check. This session belongs to `ai-link-claude`.
  Each task takes the executor session lock and saves a validated refresh.

Repeat the **same enrollment command** after sign-in to publish the lane.
Enrollment checks both sandboxes, the pinned CLI, tool access and one API
request through the forced command.

## What --install-cli requires

Use a Debian or Ubuntu node, an administrator with noninteractive sudo,
and network access to the npm package and Anthropic API. Enrollment installs
missing Git and Python 3 from the node's configured package sources.
`--install-cli`
provisions bubblewrap, socat and ripgrep, adds acl for shared login and npm
when needed, and installs the pinned native Claude
Code binary (2.1.337) at `/usr/local/bin/claude`. An existing executable must be a
root-owned regular file matching the pinned SHA-256 for the node architecture
and reporting the required version. Personal binaries under a
user's HOME can stay in place. Omit `--install-cli` on a provisioned node.

Shared login needs access to `/dev/fuse`, the fuse3 and python3-fusepy packages,
and a bubblewrap build with `--bind-fd` and `--ro-bind-fd`.
A nested bubblewrap launch must succeed as an ordinary account. On Ubuntu
24.04, check the AppArmor policy for bwrap if the installer reports user
namespace denial. The installer leaves kernel settings under administrator
control. Claude needs HTTPS access to `api.anthropic.com` and subscription
sessions also need `platform.claude.com` for refresh.

## First tasks (owner present)

One read-only and one write task on the new lane:

```sh
marshal submit --mode ask --lane NODE-claude --target-host NODE --target-agent claude \
  --repo REPO --base-sha SHA --scope README.md --prompt "Summarise README.md in one line."
marshal submit --mode implement --lane NODE-claude --target-host NODE --target-agent claude \
  --repo REPO --base-sha SHA --scope README.md --prompt "Append one line to README.md and commit it."
```

Check both with `marshal get TASK --json`: exit code 0, the lane, and for the
write task exactly one changed path. Then run one Codex task on `NODE-codex` to
confirm the neighbour still works.

## Choosing the model

Opus is the default. Select `--opus` (`claude-opus-5-5`), `--sonnet`
(`claude-sonnet-5-5`), `--haiku` (`claude-haiku-5-5`), or `--fable`
(`claude-fable-5-2`). Use `--model ID` to request an exact ID.

```sh
alink consult claude --node NODE --sonnet "Summarise README.md" --scope README.md
alink consult claude --node NODE --review --haiku "Review README.md" --scope README.md
alink claude --node NODE --haiku "Append one line to README.md and commit it" --scope README.md
```

`alink claude` and `alink delegate claude` submit implementation tasks.
Managed agents need an immutable root grant with the exact host, lane and
Claude read or write effect route, in addition to the inherited repository,
scope and task mode. The built-in domestic grants omit named Claude routes.
The selected node must be active and enrolled, and the submission uses its
`strict` isolation profile. For scoped reads the root must also grant
`investigate-readonly`. Drain active scoped Claude reads before updating the
executor and coordinator together. The new launch packet carries the scope
as a JSON array. Owners can also use
`marshal submit --target-agent claude --target-host NODE`.
`marshal status TASK --json` and `marshal get TASK --json` show the model.

The root-owned `/etc/ai-link/node-execution-capabilities/NODE.claude.json`
declares the node's exact allowed IDs in `models` alongside its existing
execution settings in `profiles`. A declaration in the previous list format
uses the four defaults. A model blocked by the node or unavailable to its
Claude account fails the task. Older executor releases continue serving Opus.
For other models, drain and remove the Claude pair using the
[pair removal procedure](INSTALLATION.md), then enroll it from a coordinator
release that supports model selection.

## Execution profiles

Every task runs under the pair's default profile `strict`: Claude in an outer
sandbox with network only to Anthropic, its commands in an inner sandbox without
network or the sign-in, permission mode `acceptEdits`. Shared login requires
the outer and inner sandboxes and masked credentials; networks, tools and the
permission mode may be widened. To run differently,
define a named profile on the coordinator and approve it:

```sh
marshal node profile list --agent claude NODE
marshal node profile show --agent claude NODE strict
sudo marshal node profile set --agent claude NODE relaxed-net \
  --approval standing --reason "…" < relaxed-net.json
```

A full executor (open internet, web tools, no prompts) that still hides the
sign-in from tools and commands:

```json
{"outer": "bwrap-relaxed", "command_network": "full", "cli_network": "full",
 "permission_mode": "bypassPermissions",
 "tools_allow": ["Bash", "Edit", "Glob", "Grep", "Read", "Write", "WebFetch", "WebSearch"],
 "tools_deny": ["MCP", "hooks", "plugins", "subagents"]}
```

`command_network: "full"` keeps the inner sandbox on and lifts its domain list,
which the CLI honours only in `bypassPermissions`. Its read denials and
`allowUnsandboxedCommands: false` still apply. The executor's proxy then admits
any host and port except the node's own loopback and link-local addresses.

Settings: `outer` (`bwrap-strict` | `bwrap-relaxed` | `none`), `inner`
(`strict` | `relaxed` | `off`), `command_network`, `cli_network`, `tools_allow`,
`tools_deny`, `credentials` (`masked` | `visible`), `permission_mode`, `limits`.
Anything weaker than `strict` needs the owner's approval: `standing` once, or
`per-task` bound to one prepared task (`--packet-sha256`). The node also has a
root-owned declaration of what it may run,
`/etc/ai-link/node-execution-capabilities/NODE.claude.json`; it starts strict-only.
To allow a weaker profile, the node administrator widens that file. A task whose
profile exceeds the declaration is refused with a reason, never silently weakened.
The profile name and hash are recorded with every task.

## Remove the Claude pair

Drain Claude tasks, then run the installed command on the node from any directory.

```sh
sudo /usr/local/libexec/ai-link/uninstall-ai-link-claude
```

It keeps the Codex executor. It keeps `/etc/ai-link/claude-credentials` unless `--purge-token`
is given. Preserve any separate executor session before removing its HOME. In
shared-login mode the human account and its Claude directory stay in place.
Uninstall revokes the previous login UID's traversal and attempt-tree ACLs.
Before changing the shared user, drain the pair, run uninstall, preserve any
acquired data it reports, and finish removal before enrolling the new user.
The system keeps `/usr/local/bin/claude` and packages installed by `--install-cli`.

### Cancel an unfinished enrollment

Once the original add command has exited, rerun it with the same inputs to
resume. To cancel an unpublished Claude enrollment, run `marshal node abandon NODE`
on the coordinator. The command uses the recorded administrator login, SSH identity
path and host pin. Use `--ssh-identity FILE` to override the recorded path or supply
a key for an older enrollment. The coordinator completes cancellation after the
node confirms that the pair was removed or is already absent. Use the node
replace or remove workflow for published pairs.

If the command reports that it could not verify cleanup, correct the SSH access
or resolve the node's refusal, then rerun `marshal node abandon NODE`. The
enrollment remains in `abandoning` while it waits for that confirmation.

### Exercise a dedicated test stand without signing in

Add `--test-stand-min-mem MIB --test-stand-fake-api` to your Linux Claude
enrollment command. The option requires a dedicated executor and the test-stand
memory declaration. The root-owned `NODE.claude.resources.json` holds
`"fake_api": true` alongside the memory floor. Health reports `fake_api` as a
boolean and enrollment checks that it agrees with the requested mode.

The pinned CLI uses a placeholder key and a per-run loopback Messages endpoint
inside the CLI network namespace. The CLI has only that listener in fake mode.
Tool commands retain the strict network policy. Enrollment uses the existing
sandbox probe with the scripted API.

For the two task scripts, add a repository-root file named
`marshal-fake-api.txt` containing `marshal fixture before` followed by a
newline. Scope tasks to that file. Send `MARSHAL_FAKE_API_READ` in a read-only
task to return its content. Send `MARSHAL_FAKE_API_EDIT` in an implementation
task to change the line to `marshal fixture after` and commit the file.
Send `MARSHAL_FAKE_API_NET` under a profile with `command_network: "full"` to
check that a command reaches `https://example.com` but cannot read
`~/.claude/marshal-test-secret` (create that file in the executor HOME first).

## Troubleshooting

| Message | Cause and fix |
| --- | --- |
| `strict node profile unavailable` | Nested `bwrap` fails: verify that an ordinary account can launch nested bwrap. |
| `owner sign-in required (...)` | No or expired sign-in: repeat the chosen sign-in command. |
| `node busy; retry later` | A task holds the subscription-login session; wait. |
| version not pinned | Install the pinned CLI or add the version to the catalog first. |
| `Remote node setup failed (...)` | The first line after it is the node-side cause. |
