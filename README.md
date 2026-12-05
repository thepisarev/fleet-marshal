![Fleet Marshal — Give the task once. Let your agents take it from here.](ops/ai-link/media/banner.svg)

# Fleet Marshal

**Give the task once. Let your agents take it from here.**

![Fleet Marshal: every job goes where it runs best, the fleet keeps working overnight, one remote for every agent](docs/assets/demo.gif)

https://github.com/user-attachments/assets/e92d62e5-2bd4-4200-aeb6-127d4cbbdb06

Fleet Marshal is a self-hosted coordinator for coding agents running on several
machines. An agent (or you) submits a task once; Fleet Marshal queues it within
each node's capacity, pins it to an exact Git commit and writable paths, asks the
owner for approval when needed, runs it on a node and returns the result as a
reviewable patch. Tasks survive restarts and disconnects, and the owner can follow
and answer them from a Telegram console. No third-party cloud and no telemetry.

- **Documentation and Quick start:** [ops/ai-link/README.md](ops/ai-link/README.md)
- **Installation details:** [ops/ai-link/install/INSTALLATION.md](ops/ai-link/install/INSTALLATION.md)
- **Security model:** [ops/ai-link/SECURITY.md](ops/ai-link/SECURITY.md)
- **Video demo:** [ops/ai-link/media/out/fleet-marshal-demo-v6.mp4](ops/ai-link/media/out/fleet-marshal-demo-v6.mp4)

## Install in three commands

On two Linux hosts with systemd (coordinator and an x86_64 Codex node), check out
this release and run from the checkout root:

```sh
sudo ops/ai-link/bin/marshal install coordinator --node-host NODE_HOST --repo NAME=https://github.com/OWNER/REPO@SHA
sudo ops/ai-link/bin/marshal install node --enrollment FILE --enrollment-sha256 SHA --repo NAME=https://github.com/OWNER/REPO@SHA
sudo ops/ai-link/bin/marshal install coordinator --node-receipt FILE --node-receipt-sha256 SHA
sudo ops/ai-link/bin/marshal install owner
```

Every command prints its plan first; `--dry-run` shows it without changes. The
full prerequisites and the meaning of each value are in the
[Quick start](ops/ai-link/README.md#quick-start).

In this release internal paths and services still use the `ai-link` name
(`/etc/ai-link`, `ai-link-control.service`).

## License

[MIT](LICENSE)
