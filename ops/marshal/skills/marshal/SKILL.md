---
name: ai-link
description: Delegate durable work, consult an independent executor, and retrieve task results through Fleet Marshal.
---

# Fleet Marshal

Use Fleet Marshal to submit durable work to configured executors. Select a route that
exists in the installation's private configuration; executor and lane IDs are
exact identifiers, not interchangeable labels. Never work around a refusal by
starting an unmanaged process or copying credentials.

## Submit work

```sh
alink consult codex "Review the parser" --scope src/parser
alink delegate codex "Implement the parser" --scope src/parser --dedupe-key parser-v1
alink children TASK-ID
```

A consultation is read-only; delegation requests an implementation within the
specified scope. Repeat `--scope` for separate paths. Repository consultations
read the committed base, not uncommitted changes. Check `alink --help` if the installed version differs.

Use one model selector with an explicit `--scope`. Scoped Codex tasks default
to Sol. With catalog selection enabled on the coordinator, `--sol`, `--astra`,
`--terra` and new family flags such as `--nova` select the latest version in
the Pro catalog. Use `--model gpt-6.2-astra` to request that exact ID.
`--sol61`, `--sol6`, `--astra62`, `--astra6`, `--terra56` and `--luna` stay pinned.
Without a snapshot, family selection uses built-in versions. Until rollout,
the coordinator issues legacy profiles only. Astra admission applies to all
versions for both consultation and delegation.

Record the returned task ID. A queued or preflighting task is already submitted;
watch it instead of creating another. After a lost reply, search using the same
request or dedupe key. A refusal is a boundary, not permission to bypass it.

## Follow and retrieve

For several managed tasks use `alink watch-any TASK-A TASK-B`. It returns on
the first change. Remove settled IDs before waiting again. Answer any open
question before including that ID again.

| Exit | Meaning |
| --- | --- |
| 0 | Completed |
| 1 | Failed or cancelled |
| 2 | Open question |
| 3 | Nonterminal change, keep watching |
| 69 | Refusal, unavailable status or unsafe wait. Check the diagnostic. `agent broker is unavailable` and `agent gateway is unavailable` are temporary: repeat the same command with the same dedupe key |
| 124 | Stalled wait. Check the same task before resuming |

```sh
alink watch TASK-ID
alink get TASK-ID
alink answer TASK-ID QUESTION-ID "Clarification"
ai-link agent-artifacts TASK-ID --json
ai-link agent-artifact TASK-ID "PATH-FROM-MANIFEST" --result-id RESULT-ID --output ./artifact
alink rescue TASK-ID --output recovered.patch
ai-link agent-accept-result TASK-ID RESULT-ID
```

`watch` returns 2 for an unanswered question. Answer within the existing grant;
a reply does not widen scope or grant permissions. Read and verify all needed
artifacts before acknowledging the exact result generation. Rescue retrieves
saved work or retries delivery; it does not approve a patch or start a new task.
Review the base, scope and tests before applying a patch.

## Authority and boundaries

Descendants inherit the root task's repository, scope and authority. Delegate
independent, non-overlapping scopes; do not create a child with the same scope
just to repeat the parent's work. Read only results within the authorized task
family. An explicit parent must belong to that family.

Do not include credentials, authentication databases, private model state or
session transcripts in task packets or artifacts. Tasks do not authorize a
merge, push, deployment, service change, destructive action, or broader scope
unless the root grant explicitly allows it. Tests and builds needed for the
assigned task are part of that work.

For a semantic handoff, prepare a bounded checkpoint with the goal, constraints,
completed and remaining work, repository, exact base and current commit. Use
only the configured handoff command and report the durable task ID. A checkpoint
does not transfer the running model session.
