"""Count executable launches up to provider admission and after provider exit.

The fixture traces commands in both Bash entry points and the executable calls
made by their Python helpers. Shell builtins, functions and subshells without
an exec are excluded. System tools are counted at their invocation boundary.
"""

import collections
import json
import os
import re
import shlex
import subprocess
import sys
import unittest

from fleet_marshal.util import sha256
from .test_endpoints import ATTEMPT, TASK_ID, _CodexStartFixture


PYTHON_TRACE = r'''
import os
import runpy
import sys


def audit(event, arguments):
    if event not in {"subprocess.Popen", "os.exec", "os.posix_spawn"}:
        return
    stage = os.environ["START_TRACE_STAGE"]
    if not os.path.exists(MARKER) or (stage == "finish" and not os.path.exists(META)):
        log = TRACE + "." + stage
        name = os.path.basename(os.fsdecode(arguments[0]))
        with open(log, "a", encoding="utf-8") as stream:
            stream.write("exec\t" + name + "\n")


sys.addaudithook(audit)
sys.dont_write_bytecode = True
args = sys.argv[1:]
while args[0] in {"-S", "-I", "-B", "-IB"}:
    args.pop(0)
sys.argv = args
if args[0] == "-c":
    sys.argv = ["-c", *args[2:]]
    exec(compile(args[1], "<string>", "exec"), {"__name__": "__main__"})
elif args[0] == "-":
    exec(compile(sys.stdin.read(), "<stdin>", "exec"), {"__name__": "__main__"})
else:
    runpy.run_path(args[0], run_name="__main__")
'''


@unittest.skipUnless(sys.platform == "darwin" and os.environ.get("PRO_WORKER_HOST_TESTS") == "1",
                     "HOST_PROCESS: requires the Darwin process probes")
class StartProcessBudgetTests(_CodexStartFixture):
    requires_system_processes = True

    def instrument_start(self):
        trace = self.root / "start.trace"
        marker = self.directory / "provider-started"
        meta = self.directory / "meta.json"
        python = self.root / "trace-python3"
        python.write_text(f"#!/usr/bin/python3 -S\nTRACE = {str(trace)!r}\n"
                          f"MARKER = {str(marker)!r}\nMETA = {str(meta)!r}\n"
                          + PYTHON_TRACE)
        python.chmod(0o700)
        body = self.endpoint.read_text()
        functions = set(re.findall(r"^([\w-]+)\(\)", body, re.MULTILINE))
        builtins = set(subprocess.check_output(
            ["/bin/bash", "-c", "compgen -b"], text=True,
        ).split())
        # Use DEBUG rather than xtrace so commands with redirected stderr are
        # still counted. The trap only writes to fixture-owned files.
        setup = f"""
export START_TRACE_STAGE=worker
[[ -z "${{SSH_ORIGINAL_COMMAND:-}}" ]] || START_TRACE_STAGE=front
start_trace_debug() {{
    local raw="$1"
    if [[ "$START_TRACE_STAGE" == finish ]]; then
        [[ ! -e {shlex.quote(str(meta))} ]] || return 0
    else
        [[ ! -e {shlex.quote(str(marker))} ]] || return 0
    fi
    printf "shell\\t%s\\n" "${{raw%%$'\\n'*}}" >> {shlex.quote(str(trace))}."$START_TRACE_STAGE"
}}
set -T
trap 'start_trace_debug "$BASH_COMMAND"' DEBUG
"""
        body = body.replace("set -Eeuo pipefail", "set -Eeuo pipefail\n" + setup, 1)
        provider_wait = '\n    wait "$child"; rc=$?\n'
        self.assertEqual(body.count(provider_wait), 1)
        body = body.replace(provider_wait, provider_wait + "    START_TRACE_STAGE=finish\n")
        # Give the instrumented fixture time to reply on a loaded host.
        body = body.replace('admission_deadline=$((SECONDS + 20))',
                            'admission_deadline=$((SECONDS + 90))')
        # Wrap shell invocations without touching Python string literals that
        # name the interpreter (those execs are caught by the audit hook).
        body, interpreter_bindings = re.subn(
            r'^python3="/Library/.*"$', f"python3={shlex.quote(str(python))}",
            body, count=1, flags=re.MULTILINE,
        )
        self.assertEqual(interpreter_bindings, 1)
        body = re.sub(r'(?<!["\w/])/usr/bin/python3\b', str(python), body)
        body = body.replace('\n    "$capability_verifier" ',
                            f'\n    {shlex.quote(str(python))} "$capability_verifier" ')
        # Count find's batched chmod, which is launched by find itself.
        chmod = 'import os, sys; os.execv("/bin/chmod", ["/bin/chmod", *sys.argv[1:]])'
        body = body.replace(" -exec chmod ", f" -exec {shlex.quote(str(python))} -c {shlex.quote(chmod)} ")
        self.endpoint.write_text(body)
        capacity = self.root / "codex-provider-capacity"
        shebang, commands = capacity.read_text().split("\n", 1)
        capacity.write_text(shebang + "\n" + setup + commands)
        return trace, functions | builtins | {"case", "for", "select", "start_trace_debug"}

    @staticmethod
    def launches(path, shell_names):
        counts = collections.Counter()
        for row in path.read_text().splitlines():
            kind, command = row.split("\t", 1)
            if kind == "exec":
                counts[command] += 1
                continue
            # DEBUG reports shell source. Strip leading assignments and the
            # exec/command wrappers. A variable in command position is an
            # executable selected by the fixture, such as the relay client.
            if re.match(r'^\w+=\$?\(', command):
                continue
            command = re.sub(r"""^(?:\w+=(?:"[^"]*"|'[^']*'|[^\s"']+)\s+)+""", "", command)
            command = re.sub(r'^(?:exec|command)\s+', "", command)
            command = re.sub(r'^"\$\{python3:-[^}]*\}"', "python3", command)
            name = command.split(maxsplit=1)[0] if command else ""
            name = name.strip('"')
            if name in shell_names or not re.fullmatch(r'[\w$/.-]+', name):
                continue
            counts[os.path.basename(name)] += 1
        return counts

    def check_start(self, write, limit, worker_limit, finish_limit):
        base = subprocess.check_output(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True,
        ).strip()
        operands = ["demo", TASK_ID, ATTEMPT, self.payload_sha]
        if write:
            packet = self.PACKET
            policy = {"task_id": TASK_ID, "base_sha": base, "branch": "CURRENT_ATTEMPT_BRANCH",
                      "scope": ["README.md"], "commit_count": 1, "merge_commits": False,
                      "clean_worktree": True}
            packet = ("ai-link execution policy json: " + json.dumps(policy) + "\n").encode() + packet
            self.payload_sha = sha256(packet)
            operands[3] = self.payload_sha
            prepared = self._run("prepare", *operands, base)
            self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
            operands.append("--write")
            provider = self.home / ".local/bin/codex"
            with provider.open("a") as handle:
                handle.write("""
pathlib.Path("README.md").write_text("fixture implementation\\n", encoding="utf-8")
subprocess.run(["git", "add", "README.md"], check=True)
subprocess.run(["git", "commit", "-qm", "fixture implementation"], check=True)
protocol = pathlib.Path(".ai-link")
protocol.mkdir(exist_ok=True)
(protocol / "result.json").write_text(json.dumps({"status": "completed"}))
""")
        else:
            packet = self.PACKET
            operands.extend(("--read-only-base", base))
        trace, shell_names = self.instrument_start()
        result = self._run("start", *operands, stdin=packet)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(json.loads(result.stdout)["state"], {"starting", "accepted", "running"})
        self._wait_for_provider_admission()
        front = self.launches(trace.with_suffix(".trace.front"), shell_names)
        worker = self.launches(trace.with_suffix(".trace.worker"), shell_names)
        total = sum(front.values()) + sum(worker.values())
        print(f"start ({'write' if write else 'read-only'}): "
              f"front={sum(front.values())}, worker={sum(worker.values())}, total={total}",
              flush=True)
        meta = self.directory / "meta.json"
        self._wait_for(meta, timeout=90)
        outcome = json.loads(meta.read_text())
        self.assertEqual((outcome["state"], outcome["exit_code"]), ("done", 0), outcome)
        if write:
            self.assertTrue(outcome["single_non_merge_commit"], outcome)
            self.assertTrue(outcome["exact_base_parent"], outcome)
            self.assertEqual(outcome["changed_paths"], ["README.md"])
            self.assertFalse((self.directory / "finalizer.packet").exists())
        finish = self.launches(trace.with_suffix(".trace.finish"), shell_names)
        print(f"finish ({'write' if write else 'read-only'}): "
              f"total={sum(finish.values())}, commands={dict(finish)}", flush=True)
        self.assertIn("git", finish)
        self.assertNotIn("sleep", finish)
        self.assertLessEqual(sum(finish.values()), finish_limit, str(finish))
        self.assertIn("ai-link-codex-task", front)
        self.assertIn("$capacity_helper", worker)
        self.assertLessEqual(total, limit, f"front={front}; worker={worker}")
        # The front can run several more liveness probes while it polls on a
        # loaded host. Keep a tighter bound on the detached path itself.
        self.assertLessEqual(sum(worker.values()), worker_limit, str(worker))

    def test_readonly_start_budget(self):
        self.check_start(write=False, limit=135, worker_limit=78, finish_limit=17)

    def test_writing_start_budget(self):
        self.check_start(write=True, limit=104, worker_limit=55, finish_limit=48)
