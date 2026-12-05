"""Conformance kit for the agent adapter contract, v1 (`ADAPTER-CONTRACT.md`).

Mix `EndpointContract` into a `unittest.TestCase` that provides:

    endpoint_argv()      -> list[str]  the endpoint command, without arguments
    endpoint_env()       -> dict       environment for every call
    verifier_calls()     -> list[list[str]]  argv the capability verifier saw
    simulate_crash(task, attempt, payload)   accepted, then the runner died
    hold_busy()          -> context manager: the endpoint is running another task

and every contract test runs against that endpoint.  The reference endpoint
(`examples/echo-agent-task`) passes all of them: `tests/test_adapter_contract.py`.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import uuid
from dataclasses import dataclass

GOOD = "valid-capability"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
USAGE, REFUSED, UNAVAILABLE, INTERNAL, BUSY = 64, 65, 69, 70, 75


def new_task() -> str:
    return f"task-{uuid.uuid4()}"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Answer:
    code: int
    stdout: str
    stderr: str

    @property
    def json(self) -> dict:
        lines = self.stdout.splitlines()
        assert len(lines) == 1, f"one JSON line expected, got {self.stdout!r}"
        return json.loads(lines[0])


class EndpointContract:
    packet = b"Review this change and answer in one paragraph.\n"

    # -- calling the endpoint ---------------------------------------------

    def call(self, *args: str, stdin: bytes = b"", env: dict | None = None) -> Answer:
        result = subprocess.run(
            [*self.endpoint_argv(), *args], input=stdin, capture_output=True,
            env={**self.endpoint_env(), **(env or {})}, timeout=60,
        )
        return Answer(result.returncode, result.stdout.decode(), result.stderr.decode())

    def verb(self, verb: str, task: str, payload: str, *, attempt: str = "1",
             stdin: bytes = b"", capability: str = GOOD) -> Answer:
        return self.call(verb, capability, task, attempt, payload, stdin=stdin)

    def start(self, task: str, packet: bytes | None = None, **kwargs) -> Answer:
        packet = self.packet if packet is None else packet
        return self.verb("start", task, sha(packet), stdin=packet, **kwargs)

    def assertRefused(self, answer: Answer, code: int) -> None:
        self.assertEqual(answer.code, code, answer.stderr)
        self.assertEqual(answer.stdout, "", "a refusal prints nothing on stdout")
        self.assertEqual(len(answer.stderr.splitlines()), 1, "a refusal is one line")

    # -- health -----------------------------------------------------------

    def test_health_reports_protocol_and_idle_state(self):
        answer = self.call("health")
        self.assertEqual(answer.code, 0, answer.stderr)
        health = answer.json
        self.assertEqual(health["protocol_version"], 1)
        self.assertIs(health["busy"], False)
        self.assertTrue(health["endpoint"])
        self.assertIsInstance(health["ready"], bool)
        if not health["ready"]:
            self.assertTrue(health.get("reason"))

    # -- start: the run and its record --------------------------------------

    def test_start_returns_a_terminal_record_whose_hashes_match_get(self):
        task = new_task()
        meta = self.start(task).json
        self.assertEqual((meta["state"], meta["task_id"], meta["attempt"]), ("done", task, 1))
        self.assertEqual(meta["payload_sha256"], sha(self.packet))
        result = self.verb("get", task, sha(self.packet)).json
        self.assertEqual(result["meta"], meta)
        answer = json.loads(result["stdout"])["answer"]
        self.assertIsInstance(answer, str)
        self.assertTrue(answer.strip())
        for stream in ("stdout", "stderr"):
            data = result[stream].encode()
            self.assertEqual(meta[f"{stream}_sha256"], sha(data))
            self.assertEqual(meta[f"{stream}_bytes"], len(data))

    def test_a_retried_start_answers_from_the_record_and_never_reruns(self):
        task = new_task()
        first = self.start(task).json
        again = self.start(task).json
        self.assertEqual(again, first)
        self.assertEqual(again["acceptance_token"], first["acceptance_token"])

    def test_an_attempt_is_bound_to_one_payload_forever(self):
        task = new_task()
        self.start(task)
        self.assertRefused(self.start(task, b"another packet\n"), REFUSED)
        other = self.start(task, b"another packet\n", attempt="2").json
        self.assertEqual(other["attempt"], 2)

    def test_stdin_must_match_the_payload_sha(self):
        task = new_task()
        answer = self.verb("start", task, sha(b"announced"), stdin=b"different")
        self.assertRefused(answer, REFUSED)
        self.assertEqual(self.verb("status", task, sha(b"announced")).json, {"state": "absent"})

    def test_packet_bounds_and_credentials_are_refused(self):
        self.assertRefused(self.verb("start", new_task(), EMPTY_SHA256, stdin=b""), USAGE)
        big = b"x" * (512 * 1024 + 1)
        self.assertRefused(self.verb("start", new_task(), sha(big), stdin=big), USAGE)
        # Assembled so this file itself never carries a key header.
        secret = b"use this key -----BEGIN OPENSSH " + b"PRIVATE KEY-----\n"
        self.assertRefused(self.verb("start", new_task(), sha(secret), stdin=secret), REFUSED)

    # -- capability --------------------------------------------------------

    def test_every_verb_needs_the_capability_and_binds_the_right_payload(self):
        task = new_task()
        self.assertRefused(self.start(task, capability="forged"), REFUSED)
        self.assertEqual(self.verb("status", task, sha(self.packet)).json, {"state": "absent"})
        self.start(task)
        for verb in ("status", "get", "cancel", "cleanup"):
            with self.subTest(verb=verb):
                self.assertRefused(self.verb(verb, task, sha(self.packet), capability="forged"),
                                   REFUSED)
        seen = {call[2]: call[4] for call in self.verifier_calls()}
        self.assertEqual(seen["start"], "sha256:" + sha(self.packet))
        self.assertEqual(seen["status"], "sha256:" + EMPTY_SHA256)

    # -- argument grammar ---------------------------------------------------

    def test_malformed_arguments_are_usage_errors(self):
        good = sha(self.packet)
        for args in (("start", GOOD, "task-1", "1", good),
                     ("start", GOOD, new_task(), "9", good),
                     ("status", GOOD, new_task(), "1", "not-a-sha"),
                     ("status", GOOD, new_task(), "1"),
                     ("health", "extra"),
                     ("rm", GOOD, new_task(), "1", good)):
            with self.subTest(args=args):
                self.assertRefused(self.call(*args), USAGE)

    def test_a_forced_command_takes_its_arguments_from_ssh(self):
        answer = self.call(env={"SSH_ORIGINAL_COMMAND": "health"})
        self.assertEqual(answer.json["protocol_version"], 1)
        self.assertRefused(self.call(env={"SSH_ORIGINAL_COMMAND": "health; id"}), USAGE)

    # -- status, cancel, crash ---------------------------------------------

    def test_status_follows_the_attempt(self):
        task = new_task()
        self.assertEqual(self.verb("status", task, sha(self.packet)).json, {"state": "absent"})
        meta = self.start(task).json
        self.assertEqual(self.verb("status", task, sha(self.packet)).json,
                         {"state": "done", "meta": meta})

    def test_a_dead_runner_becomes_a_crashed_record_not_a_hang(self):
        task = new_task()
        self.simulate_crash(task, "1", sha(self.packet))
        status = self.verb("status", task, sha(self.packet)).json
        self.assertEqual((status["state"], status["meta"]["state"]), ("done", "crashed"))
        self.assertEqual(status["meta"]["exit_code"], INTERNAL)
        self.assertEqual(self.verb("get", task, sha(self.packet)).json["meta"], status["meta"])

    def test_cancel_of_a_finished_or_unknown_attempt_is_an_answer(self):
        task = new_task()
        self.assertEqual(self.verb("cancel", task, sha(self.packet)).json, {"state": "absent"})
        meta = self.start(task).json
        self.assertEqual(self.verb("cancel", task, sha(self.packet)).json,
                         {"state": "already-done", "meta": meta})

    def test_one_run_at_a_time_is_a_temporary_refusal(self):
        with self.hold_busy():
            self.assertIs(self.call("health").json["busy"], True)
            self.assertRefused(self.start(new_task()), BUSY)

    # -- cleanup ------------------------------------------------------------

    def test_cleanup_removes_output_and_keeps_the_identity(self):
        task = new_task()
        self.assertRefused(self.verb("get", task, sha(self.packet)), UNAVAILABLE)
        self.assertRefused(self.verb("cleanup", task, sha(self.packet)), UNAVAILABLE)
        self.start(task)
        self.assertEqual(self.verb("cleanup", task, sha(self.packet)).json,
                         {"state": "cleaned", "identity_retained": True})
        self.assertRefused(self.verb("get", task, sha(self.packet)), UNAVAILABLE)
        # The identity outlives the bytes: the attempt still refuses another payload.
        self.assertRefused(self.start(task, b"another packet\n"), REFUSED)
