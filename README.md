![Fleet Marshal — Give the task once. Let your agents take it from here.](ops/marshal/media/banner.svg)

# Fleet Marshal

**Give the task once. Let your agents take it from here.**

https://github.com/user-attachments/assets/e92d62e5-2bd4-4200-aeb6-127d4cbbdb06

> **The video shows where Fleet Marshal is heading.** In v0.2 the executor is
> Codex on Linux hosts, any Linux VPS and Macs; the coordinator runs on a
> separate Linux host. See the [roadmap](#roadmap) for the rest.

Fleet Marshal is a self-hosted coordinator for coding agents running on several
machines. An agent (or you) submits a task once; Fleet Marshal queues it within
each node's capacity, pins it to an exact Git commit and writable paths, asks the
owner for approval when needed, runs it on a node and returns the result as a
reviewable patch. Tasks survive restarts and disconnects, and the owner can follow
and answer them from a Telegram console. No third-party cloud and no telemetry.

- **Documentation and Quick start:** [ops/marshal/README.md](ops/marshal/README.md)
- **Installation details:** [ops/marshal/install/INSTALLATION.md](ops/marshal/install/INSTALLATION.md)
- **Security model:** [ops/marshal/SECURITY.md](ops/marshal/SECURITY.md)
- **Video demo:** [ops/marshal/media/out/fleet-marshal-demo-v6.mp4](ops/marshal/media/out/fleet-marshal-demo-v6.mp4)

## Install

On a Linux host with systemd, check out this release and install the
coordinator from the checkout root:

```sh
sudo ops/marshal/bin/marshal install coordinator --repo NAME=https://github.com/OWNER/REPO@SHA
```

Then join machines to the fleet, one command each:

```sh
marshal node add office-pc --host NODE_HOST --login NODE_ADMIN
marshal node add build-vps --host VPS_HOST --login VPS_ADMIN
marshal node add studio-mac --host MAC_HOST --login MAC_ADMIN --platform macos
marshal node list
```

`node add` checks the host key you trust, prepares the node over SSH and
resumes if it is interrupted. Every install command prints its plan first;
`--dry-run` shows it without changes. Prerequisites, values and the owner
console are in the [Quick start](ops/marshal/README.md#quick-start).

A Mac node in this release runs ask and review tasks (Codex read-only);
implementation tasks run on Linux nodes.

System paths and services still use the `ai-link` name
(`/etc/ai-link`, `ai-link-control.service`); they will be renamed in a later
release with an automatic migration.

## Roadmap

Done in v0.2:

- **`marshal node add`** — join a machine with one command.
- **Any Linux VPS and Macs as nodes**, not only Linux hosts at home.
- **Upgrade from v0.1.0 in place**, with rollback (v0.2.1) — see
  [upgrade and rollback](ops/marshal/install/INSTALLATION.md#upgrade-and-rollback).

Next:

1. **More agents** beside Codex: Claude Code, Gemini, Grok, Kimi, DeepSeek.
2. **A node on your laptop** for quick tasks next to you.
3. **Implementation tasks on Mac nodes.**
4. **Upgrades between any later releases** (today upgrades start from v0.1.0).

## License

[MIT](LICENSE)
