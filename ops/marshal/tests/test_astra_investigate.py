from __future__ import annotations

import subprocess
import io
import unittest
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal.adapters.codex_pro import (
    ASTRA_EXECUTION_PROFILE,
    ASTRA_MODEL_RECEIPT,
    SPARK_EXECUTION_PROFILE,
    SPARK_MODEL_RECEIPT,
    CodexProAdapter,
)
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX, root_grant
from fleet_marshal.engine import Engine, _result_model
from fleet_marshal.errors import AiLinkError
from fleet_marshal.investigator import (
    ASTRA_INVESTIGATE,
    INVESTIGATE_READONLY,
    PACKET_REVIEW,
    profile_contains,
    validate_profile,
    validate_profile_contract,
)
from fleet_marshal.prompts import build_investigation_packet
from fleet_marshal.remote_capability import execution_payload, expected_remote_request
from .harness import BASE_SHA, TempCase
from .test_endpoints import CODEX_ENDPOINT

# test_astra62 reads the endpoint through this module.
ENDPOINT = CODEX_ENDPOINT


ROOT = Path(__file__).resolve().parents[3]
ALINK = ROOT / "ops/marshal/bin/alink"


class AstraInvestigateTests(TempCase):
    def test_profile_is_read_only_and_narrows_to_packet_review(self) -> None:
        self.assertEqual(validate_profile(ASTRA_INVESTIGATE, "review"), ASTRA_INVESTIGATE)
        with self.assertRaisesRegex(Exception, "read-only"):
            validate_profile(ASTRA_INVESTIGATE, "implement")
        self.assertTrue(profile_contains(ASTRA_INVESTIGATE, "packet-review"))

    def test_astra_profile_contract_rejects_non_codex_target(self) -> None:
        """Astra requires a Codex target for its evidence path."""
        valid = {
            "mode": "review", "target_agent": "codex", "target_host": CODEX_MAC,
            "lane": MAC_CODEX, "scope": ["ops/marshal"],
            "memory_policy": "clean", "fallback_lanes": [],
            # Astra deliberately does not require the Spark provider-policy pin.
            "provider_policy": "fallback",
        }
        self.assertEqual(validate_profile_contract(ASTRA_INVESTIGATE, **valid), ASTRA_INVESTIGATE)
        with self.assertRaises(AiLinkError):
            validate_profile_contract(ASTRA_INVESTIGATE, **{**valid, "target_agent": "claude"})

    def test_astra_profile_contract_rejects_other_hosts_and_non_clean_codex_shape(self) -> None:
        valid = {"mode": "review", "target_agent": "codex", "target_host": CODEX_MAC,
                 "lane": MAC_CODEX, "scope": ["ops/marshal"], "memory_policy": "clean",
                 "fallback_lanes": [], "provider_policy": "fallback"}
        self.assertTrue(profile_contains(PACKET_REVIEW, ASTRA_INVESTIGATE))
        for field, value in (("target_host", COORDINATOR), ("lane", COORDINATOR_CLAUDE), ("scope", []),
                             ("memory_policy", "project_readonly"), ("fallback_lanes", [COORDINATOR_CLAUDE])):
            with self.subTest(field=field), self.assertRaises(AiLinkError):
                validate_profile_contract(ASTRA_INVESTIGATE, **{**valid, field: value})

    def test_root_grant_allows_astra_to_narrow_to_a_packet_review(self) -> None:
        with patch("fleet_marshal.investigator.validate_profile", wraps=validate_profile) as checked:
            grant = root_grant(
                task_id="task-12345678-1234-4123-8123-123456789abc", origin="owner",
                repo="demo", repo_identity="github.com/example/demo", scope=["src"],
                execution_profile=ASTRA_INVESTIGATE,
            )
        self.assertEqual(grant["allowed_execution_profiles"], [ASTRA_INVESTIGATE, PACKET_REVIEW])
        checked.assert_called_once_with(ASTRA_INVESTIGATE, "review")

    def test_endpoint_and_adapter_pin_astra_model(self) -> None:
        endpoint = CODEX_ENDPOINT.read_text(encoding="utf-8")
        self.assertIn('astra_model="gpt-6-astra"', endpoint)
        self.assertIn('receipt["features"]["astra_investigate"] = 1', endpoint)
        packet = b"readonly packet"
        command = CodexProAdapter().start(
            "project", "task-12345678-1234-4123-8123-123456789abc", packet,
            attempt=1, payload_sha256=sha256(packet).hexdigest(), write=False,
            base_sha="a" * 40, execution_profile=ASTRA_EXECUTION_PROFILE,
        )
        self.assertEqual(command.argv[-1], ASTRA_EXECUTION_PROFILE)
        self.assertEqual(ASTRA_MODEL_RECEIPT, "gpt-6-astra")

    def test_adapter_enforces_fixed_and_optional_model_receipts(self) -> None:
        adapter = CodexProAdapter()
        task_id = "task-12345678-1234-4123-8123-123456789abc"
        payload = "a" * 64
        meta = {"task_id": task_id, "attempt": 1, "payload_sha256": payload,
                "acceptance_token": "b" * 64, "execution_profile": ASTRA_INVESTIGATE}
        for model in (None, "gpt-5.6-sol"):
            with self.subTest(model=model), self.assertRaisesRegex(AiLinkError, "fixed model"):
                adapter.verify_endpoint_identity({**meta, "model": model}, task_id=task_id,
                                           attempt=1, payload_sha256=payload,
                                           execution_profile=ASTRA_INVESTIGATE)
        self.assertEqual(adapter.verify_endpoint_identity({**meta, "model": ASTRA_MODEL_RECEIPT},
                                                    task_id=task_id, attempt=1,
                                                    payload_sha256=payload,
                                                    execution_profile=ASTRA_INVESTIGATE)["model"], ASTRA_MODEL_RECEIPT)
        legacy = {k: v for k, v in meta.items() if k != "execution_profile"}
        for profile in (PACKET_REVIEW, INVESTIGATE_READONLY):
            receipt = ({**legacy, "execution_profile": profile}
                       if profile != PACKET_REVIEW else legacy)
            for model in (None, "gpt-5.6-sol"):
                with self.subTest(profile=profile, model=model):
                    self.assertEqual(adapter.verify_endpoint_identity({**receipt, "model": model},
                                                                task_id=task_id, attempt=1,
                                                                payload_sha256=payload,
                                                                execution_profile=profile)["task_id"], task_id)
            with self.subTest(profile=profile, model="wrong"), self.assertRaisesRegex(AiLinkError, "fixed model"):
                adapter.verify_endpoint_identity({**receipt, "model": "gpt-5.3-codex-spark"},
                                           task_id=task_id, attempt=1, payload_sha256=payload,
                                           execution_profile=profile)

    def test_plan_hashes_keep_pre_astra_profile_identities(self) -> None:
        binding = {"target_agent": "codex", "target_host": CODEX_MAC, "endpoint": "x",
                   "node_id": "n", "node_incarnation": "i", "node_authority_epoch": "e"}
        arguments = dict(project="p", task_id="task-12345678-1234-4123-8123-123456789abc",
                         attempt=1, payload_sha256="a" * 64, mode="review", execution_binding=binding)
        expected = {
            PACKET_REVIEW: "3965c92284cf27e3a9cd05af08f6757c1da8cb4e8e6099a95bc3d62578054501",
            INVESTIGATE_READONLY: "fa49ce6068fa25d8202e2434ab6ad8940af42ffbdf2bf79c1c6a1403545a520e",
            SPARK_EXECUTION_PROFILE: "fc5b0b3f1d8f2e992bce8c14eb455f007532732ff1ad55c5712dc369c399f939",
        }
        for profile, digest in expected.items():
            with self.subTest(profile=profile):
                self.assertEqual(CodexProAdapter.acceptance_plan_sha256(
                    **arguments, execution_profile=profile), digest)

    def test_astra_investigation_packet_and_start_bind_exact_profile(self) -> None:
        packet = {"task_id": "task-12345678-1234-4123-8123-123456789abc", "mode": "review",
                  "repo": "demo", "repo_identity": "github.com/example/demo", "base_sha": "a" * 40,
                  "execution_profile": ASTRA_INVESTIGATE, "scope": ["ops/marshal"], "prompt": "Read it."}
        prompt = build_investigation_packet(packet, "b" * 64)
        self.assertIn(b"execution profile: astra-investigate-v1", prompt)
        adapter = CodexProAdapter()
        command = adapter.start("demo", packet["task_id"], prompt, attempt=1,
                                payload_sha256=sha256(prompt).hexdigest(), write=False,
                                base_sha=packet["base_sha"], execution_profile=ASTRA_INVESTIGATE)
        self.assertEqual(command.argv[-3:], ("--read-only-base", packet["base_sha"], ASTRA_INVESTIGATE))
        with self.assertRaisesRegex(AiLinkError, "read-only"):
            adapter.start("demo", packet["task_id"], prompt, attempt=1,
                          payload_sha256=sha256(prompt).hexdigest(), write=True,
                          execution_profile=ASTRA_INVESTIGATE)

    def test_engine_model_precedence_and_terminal_refusal_rules(self) -> None:
        state = SimpleNamespace(target_preflight={"receipt": {"model": "preflight"}}, results={}, packet={})
        self.assertEqual(_result_model(state), "preflight")
        state.target_preflight = None
        state.results = {"one": {"model": "result", "lane": MAC_CODEX}}
        self.assertEqual(_result_model(state), "result")
        state.results = {}
        state.packet = {"execution_profile": SPARK_EXECUTION_PROFILE}
        self.assertEqual(_result_model(state), SPARK_MODEL_RECEIPT)
        state.packet = {"execution_profile": ASTRA_INVESTIGATE}
        self.assertEqual(_result_model(state), ASTRA_MODEL_RECEIPT)
        self.assertEqual(Engine._receipt_failure_detail({"facts": {"model_detail": " Astra absent "}, "checks": {"model_catalog": False}}), "Astra absent")
        self.assertEqual(Engine._receipt_failure_detail({"facts": {"model_detail": "stale cache"}, "checks": {"resources": False}}), "resources")
        for code, stderr in ((64, b"unknown Codex execution profile"),
                             (65, b"unknown Codex execution profile"),
                             (1, b"the remote capability operands differ from authoritative state"),
                             (1, b"the remote capability endpoint differs from authoritative state")):
            with self.subTest(code=code, stderr=stderr), self.assertRaises(AiLinkError):
                Engine._raise_terminal_preflight_refusal(code, stderr)
        for stderr in (b"no schedulable served node", b"temporary unavailable"):
            with self.subTest(stderr=stderr):
                self.assertIsNone(Engine._raise_terminal_preflight_refusal(75, stderr))

    def test_investigation_profiles_sign_the_exact_bytes_sent_to_codex(self) -> None:
        for profile in (INVESTIGATE_READONLY, ASTRA_INVESTIGATE):
            with self.subTest(profile=profile):
                engine = self.engine()
                task = engine.prepare(
                    mode="review", repo="demo", target_host=CODEX_MAC, target_agent="codex",
                    source_host=CODEX_MAC,
                    base_sha=BASE_SHA, prompt="Inspect the scoped implementation.",
                    execution_profile=profile, scope=["ops/marshal"], memory_policy="clean",
                    provider_policy="wait", fallback_lanes=[], worktree_root=self.worktree_root,
                ).task
                # `start` is issued after a claim, so it carries the first
                # remote attempt rather than the prepared state's zero.
                task.attempt = 1
                payload = execution_payload(task, "codex")
                expected = expected_remote_request(task, engine.registry, "start")
                command = CodexProAdapter().start(
                    "demo", task.task_id, payload, attempt=task.attempt,
                    payload_sha256=expected["payload_sha256"], write=False, base_sha=BASE_SHA,
                    execution_profile=profile,
                )
                self.assertEqual(command.stdin, payload)
                self.assertEqual(expected["payload_sha256"], sha256(payload).hexdigest())
                preflight = expected_remote_request(task, engine.registry, "preflight")
                self.assertEqual(preflight["operands"][-1], profile)
                self.assertEqual(expected["operands"][-1], profile)

    def test_astra_admission_has_lock_limit_and_distinct_exit(self) -> None:
        helper = CODEX_ENDPOINT.with_name("ai-link-astra-admission").read_text()
        # macOS ships no flock(1): the lock, the count and the reservation
        # line live in one Python process under fcntl.flock.
        self.assertIn("fcntl.flock(descriptor, fcntl.LOCK_EX)", helper)
        self.assertNotIn("flock -x", helper)
        self.assertNotIn("cap=8", helper)
        self.assertNotIn("if total >= cap:", helper)
        self.assertNotIn("exit 77", helper)
        self.assertNotIn("exit 75", helper)

    def test_friendly_astra_requires_scope_before_submitting(self) -> None:
        result = subprocess.run(
            [str(ALINK), "codex", "--astra", "review this"],
            cwd=ROOT, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 64)
        self.assertIn("укажи границы задачи через --scope", result.stderr)

    def test_friendly_astra_refuses_ambiguous_or_writing_shapes_before_network(self) -> None:
        cases = (
            (["codex", "--astra", "--astra", "read", "--scope", "P"],
             "exactly one occurrence"),
            (["codex", "--astra", "read", "--scope", "P", "--execution-profile", "packet-review"],
             "cannot be combined"),
            (["consult", "claude", "--astra", "read", "--scope", "P"],
             "Codex model selectors cannot be used on Claude lanes"),
        )
        for arguments, detail in cases:
            with self.subTest(arguments=arguments):
                result = subprocess.run([str(ALINK), *arguments], cwd=ROOT, text=True,
                                        capture_output=True)
                self.assertEqual(result.returncode, 64)
                self.assertIn(detail, result.stderr)


def _load_script(name: str, path: Path, **environment: str):
    import importlib.machinery
    import importlib.util
    import os

    saved = {key: os.environ.get(key) for key in environment}
    os.environ.update(environment)
    try:
        loader = importlib.machinery.SourceFileLoader(name, str(path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    return module


class AstraSurfaceTests(unittest.TestCase):
    """Every argv/JSON surface names the profile the same way, or refuses it."""

    def test_cli_submit_surfaces_offer_astra(self) -> None:
        from fleet_marshal.cli import build_parser

        parser = build_parser()
        for verb in ("submit", "agent-submit"):
            with self.subTest(verb=verb):
                subparser = next(
                    action for action in parser._subparsers._group_actions
                )._name_parser_map[verb]
                choices = next(
                    action.choices for action in subparser._actions
                    if action.dest == "execution_profile"
                )
                self.assertIn(ASTRA_INVESTIGATE, choices)

    def test_remote_transport_admits_astra_only_in_the_read_only_slot(self) -> None:
        remote = _load_script("fleet_marshal_remote_astra", ROOT / "ops/marshal/bin/ai-link-remote")
        base = "c" * 40
        preflight = ["demo", "task-12345678-1234-4123-8123-123456789abc", "1", "a" * 64,
                     base, "review", "b" * 64, "github.com/example/demo"]
        remote.validate("codex", "preflight", [*preflight, ASTRA_INVESTIGATE])
        with self.assertRaises(SystemExit):
            remote.validate("codex", "preflight", [*preflight, "gpt-6-astra"])
        start = ["demo", "task-12345678-1234-4123-8123-123456789abc", "1", "a" * 64]
        remote.validate("codex", "start", [*start, "--read-only-base", base, ASTRA_INVESTIGATE])
        remote.validate("codex", "start", [*start, "--read-only-base", base, INVESTIGATE_READONLY])
        for operands in (
            [*start, "--write", ASTRA_INVESTIGATE],
            [*start, "--read-only-base", base, "gpt-6-astra"],
            [*start, "--read-only-base", base, ASTRA_INVESTIGATE, "extra"],
        ):
            with self.subTest(operands=operands), self.assertRaises(SystemExit):
                remote.validate("codex", "start", operands)

    def test_agent_relay_registers_astra_only_as_a_read_only_base_start(self) -> None:
        from .test_inherited_delegation import load_agent_relay

        relay = load_agent_relay()
        launch = b'{"exact":"managed launch"}'
        common = dict(endpoint_capability="signed.endpoint.token", project="demo",
                      task_id="task-11111111-1111-4111-8111-111111111111", attempt=1,
                      payload_sha256=sha256(launch).hexdigest(), launch=launch)
        relay.registration("admit", write=False, read_only_base="c" * 40,
                           execution_profile=ASTRA_INVESTIGATE, **common)
        for shape in (dict(write=True, read_only_base=None),
                      dict(write=False, read_only_base=None)):
            with self.subTest(shape=shape), self.assertRaisesRegex(AiLinkError, "malformed"):
                relay.registration("admit", execution_profile=ASTRA_INVESTIGATE, **shape, **common)

    def test_evidence_refuses_astra_by_name(self) -> None:
        from fleet_marshal import evidence
        from fleet_marshal.errors import ForbiddenError

        with self.assertRaisesRegex(ForbiddenError, "astra-investigate-v1 has no investigator evidence"):
            evidence.run(repo="demo", root_task_id="task-11111111-1111-4111-8111-111111111111",
                         task_id="task-11111111-1111-4111-8111-111111111111", attempt=1,
                         profile=ASTRA_INVESTIGATE, operation="read", target="README.md")

    def test_friendly_dedupe_key_carries_the_profile_only_for_astra(self) -> None:
        alink = _load_script("alink_astra_dedupe", ALINK)
        shape = alink.CONSULT["codex"]
        common = dict(parent_id=None, shape=shape, text="read it", repo="demo", base="c" * 40)

        def key(extra: list[str]) -> str:
            forwarded = alink.descendant_dedupe(extra=extra, **common)
            return forwarded[forwarded.index("--dedupe-key") + 1]

        plain = key(["--scope", "ops/marshal"])
        readonly = key(["--scope", "ops/marshal", "--execution-profile", INVESTIGATE_READONLY])
        astra = key(["--scope", "ops/marshal", "--execution-profile", ASTRA_INVESTIGATE])
        self.assertEqual(plain, readonly, "Sol reads keep their historical key")
        self.assertNotEqual(plain, astra, "an Astra read is a different piece of work")

    def test_execution_profile_is_a_singleton_so_dedupe_and_submit_agree(self) -> None:
        alink = _load_script("alink_profile_singleton", ALINK)
        for verb in (["codex"], ["consult", "codex"]):
            for profiles in (
                ["--execution-profile", "packet-review", "--execution-profile", ASTRA_INVESTIGATE],
                ["--execution-profile=packet-review", "--execution-profile=" + ASTRA_INVESTIGATE],
                ["--execution-profile", "packet-review", "--execution-profile=" + ASTRA_INVESTIGATE],
            ):
                with self.subTest(verb=verb, profiles=profiles), patch.object(
                    alink, "build_owner_client", side_effect=AssertionError("must not reach live authority")
                ), patch("sys.stderr", new_callable=io.StringIO) as error:
                    with self.assertRaises(SystemExit) as rejected:
                        alink.main([*verb, "read", "--scope", "P", *profiles])
                    self.assertEqual(rejected.exception.code, 64)
                    self.assertIn("accepts exactly one --execution-profile", error.getvalue())

    def test_astra_reads_only_the_options_before_the_double_dash(self) -> None:
        after = subprocess.run(
            [str(ALINK), "codex", "--astra", "p", "--", "--scope", "X"],
            cwd=ROOT, text=True, capture_output=True,
        )
        self.assertEqual(after.returncode, 64)
        self.assertIn("укажи границы задачи через --scope", after.stderr)
        mixed = subprocess.run(
            [str(ALINK), "codex", "--astra", "p", "--scope", "P", "--", "--execution-profile", "x"],
            cwd=ROOT, text=True, capture_output=True,
        )
        self.assertNotIn("cannot be combined", mixed.stderr)

    def test_astra_after_the_double_dash_is_left_alone(self) -> None:
        result = subprocess.run(
            [str(ALINK), "codex", "hi", "--scope", "P", "--", "--astra"],
            cwd=ROOT, text=True, capture_output=True,
        )
        self.assertNotIn("Astra", result.stderr)
        self.assertNotIn("--astra accepts", result.stderr)


class AstraEndpointPreflightTests(__import__("tests.test_spark_apply", fromlist=["x"]).SparkEndpointPreflightTests):
    """The shipped endpoint's preflight, with the fixture repository and a fake codex."""

    # The inherited Spark cases already run in their own module.
    test_missing_catalog_refuses_spark_while_regular_preflight_continues = None
    test_catalog_enables_only_the_fixed_mapping_and_raw_slug_is_rejected = None

    def preflight(self, profile=None, mode="review", task=None, catalog=None):
        import json
        import os

        if catalog is not None:
            path = self.home / ".codex/models_cache.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"models": [{"slug": slug} for slug in catalog]}), encoding="utf-8")
        operands = ["demo", task or "task-12345678-1234-4123-8123-123456789abc", "1", "d" * 64,
                    self.base, mode, "e" * 64, "github.com/example/demo"]
        if profile is not None:
            operands.append(profile)
        result = subprocess.run([str(self.endpoint), "preflight", "t" * 64, *operands],
                                env={**os.environ, "HOME": str(self.home)},
                                capture_output=True, check=False)
        return result, (json.loads(result.stdout) if result.returncode == 0 else None)

    def test_astra_preflight_binds_model_feature_and_catalog_strictly(self) -> None:
        result, receipt = self.preflight(ASTRA_INVESTIGATE, catalog=[ASTRA_MODEL_RECEIPT])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertTrue(receipt["ok"], receipt)
        self.assertEqual(receipt["execution_profile"], ASTRA_INVESTIGATE)
        self.assertEqual(receipt["model"], ASTRA_MODEL_RECEIPT)
        self.assertEqual(receipt["features"]["astra_investigate"], 1)
        self.assertNotIn("investigate_readonly", receipt["features"])
        self.assertTrue(receipt["checks"]["model_catalog"])

    def test_astra_without_its_model_in_the_catalog_is_a_named_refusal(self) -> None:
        result, receipt = self.preflight(ASTRA_INVESTIGATE, catalog=["gpt-5.6-sol"])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertFalse(receipt["ok"])
        self.assertFalse(receipt["checks"]["model_catalog"])
        self.assertIn("absent from the local catalog", receipt["facts"]["model_detail"])

    def test_sol_default_is_advisory_about_the_catalog(self) -> None:
        for profile in (None, INVESTIGATE_READONLY):
            with self.subTest(profile=profile):
                result, receipt = self.preflight(profile, catalog=[ASTRA_MODEL_RECEIPT])
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertTrue(receipt["ok"], receipt)
                self.assertEqual(receipt["model"], "gpt-5.6-sol")
                self.assertEqual(receipt["execution_profile"], profile or PACKET_REVIEW)
                self.assertNotIn("model_catalog", receipt["checks"], "advisory for Sol: a fact, not a check")
                self.assertIn("absent from the local catalog", receipt["facts"]["model_detail"])
                if profile == INVESTIGATE_READONLY:
                    self.assertEqual(receipt["features"]["investigate_readonly"], 1)

    def test_astra_requires_a_reading_mode(self) -> None:
        result, _ = self.preflight(ASTRA_INVESTIGATE, mode="implement")
        self.assertEqual(result.returncode, 65)
        self.assertIn(b"astra-investigate-v1 requires ask or review mode", result.stderr)

    def test_astra_apply_endpoint_selects_astra_and_advertises_write_support(self):
        result, receipt = self.preflight("astra-apply-v1", mode="implement", catalog=[ASTRA_MODEL_RECEIPT])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertTrue(receipt["ok"], receipt)
        self.assertEqual(receipt["model"], ASTRA_MODEL_RECEIPT)
        self.assertEqual(receipt["features"]["astra_apply"], 1)
        result, _ = self.preflight("astra-apply-v1", mode="review", catalog=[ASTRA_MODEL_RECEIPT])
        self.assertEqual(result.returncode, 65)

    def test_endpoint_contract_needles_are_all_present(self) -> None:
        verifier = _load_script("verify_endpoints_astra", ROOT / "ops/marshal/install/verify-endpoints.py")
        self.assertEqual(verifier.verify_codex_spark_contract(CODEX_ENDPOINT), [])


class ModelReportTests(unittest.TestCase):
    def test_reports_refuse_newer_projection_before_querying_events(self):
        import sqlite3
        import datetime as dt
        with sqlite3.connect(':memory:') as connection:
            connection.execute('PRAGMA user_version=99')
            for report in (self.report.collect, self.report.incident_report):
                with self.assertRaisesRegex(ValueError, 'unsupported control projection version'):
                    report(connection, dt.datetime.now(dt.timezone.utc))

    def setUp(self) -> None:
        import tempfile

        self.root = Path(tempfile.mkdtemp(prefix="model-report-"))
        self.addCleanup(__import__("shutil").rmtree, self.root, True)
        self.report = _load_script(
            "fleet_marshal_model_report", ROOT / "ops/marshal/install/ai-link-model-report",
            AI_LINK_STATE_ROOT=str(self.root),
        )

    def store(self, records) -> None:
        import json
        import sqlite3

        connection = sqlite3.connect(self.root / "control.sqlite3", isolation_level=None)
        connection.execute(
            "CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT, payload TEXT)"
        )
        for event, payload in records:
            connection.execute("INSERT INTO events (event, payload) VALUES (?, ?)", (event, json.dumps(payload)))
        connection.close()

    def test_report_groups_result_runs_by_model_and_lane(self) -> None:
        import datetime as dt

        now = dt.datetime.now(dt.timezone.utc)
        stamp = lambda value: value.isoformat().replace("+00:00", "Z")
        self.store([
            ("run_result_recorded", {"lane": MAC_CODEX, "model": "gpt-5.6-sol", "exit_code": 0,
                                     "started_at": stamp(now - dt.timedelta(minutes=5)), "finished_at": stamp(now)}),
            ("ledger_retained", {"record": {"event": "run_result_recorded", "payload": {
                "lane": MAC_CODEX, "model": "gpt-6-astra", "exit_code": 70,
                "started_at": stamp(now - dt.timedelta(minutes=9)), "finished_at": stamp(now),
            }}}),
            ("run_result_recorded", {"lane": MAC_CODEX, "model": "gpt-5.6-sol", "exit_code": 0,
                                     "started_at": stamp(now - dt.timedelta(days=30)),
                                     "finished_at": stamp(now - dt.timedelta(days=29))}),
            ("ledger_retained", {"event": "run_result_recorded", "seq": 123, "payload": {
                "lane": MAC_CODEX, "model": "compact-envelope", "exit_code": 0,
                "started_at": stamp(now), "finished_at": stamp(now),
            }}),
            ("task_completed", {"model": "ignored"}),
        ])
        self.assertEqual(self.report.main(), 0)
        files = sorted((self.root / "reports").glob("models-*.txt"))
        self.assertEqual(len(files), 1)
        body = files[0].read_text(encoding="utf-8")
        self.assertIn("всего запусков: 3", body)
        self.assertIn("compact-envelope: 1", body)
        self.assertIn("gpt-5.6-sol: 1 / 0 / 300 / 300", body)
        self.assertIn("gpt-6-astra: 1 / 1 / 540 / 540", body)
        self.assertIn(f"{MAC_CODEX} · gpt-6-astra: 1", body)
        self.assertEqual(oct(files[0].stat().st_mode & 0o777), oct(0o600))

    def test_daily_for_a_week_then_only_mondays(self) -> None:
        import datetime as dt

        first = dt.date(2026, 9, 14)  # a Monday
        existing = [self.root / f"models-{first.isoformat()}.txt"]
        self.assertTrue(self.report.should_write(first + dt.timedelta(days=3), existing))
        self.assertFalse(self.report.should_write(first + dt.timedelta(days=9), existing))
        self.assertTrue(self.report.should_write(first + dt.timedelta(days=14), existing))
        self.assertTrue(self.report.should_write(first, []))

    def test_incidents_count_repeats_and_distinguish_later_recovery(self):
        import datetime as dt
        import sqlite3
        import json
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        connection.execute("CREATE TABLE events(seq INTEGER,task_id TEXT,event TEXT,recorded_at TEXT,payload TEXT)")
        events = [("a", "task_failed"), ("a", "task_requeued"), ("a", "task_completed"),
                  ("a", "terminal_cleanup_deferred"), ("b", "provider_start_deferred"),
                  ("b", "provider_start_deferred"), ("b", "task_failed"),
                  ("c", "terminal_cleanup_deferred"), ("c", "terminal_cleanup_completed")]
        for seq, (task, event) in enumerate(events, 1):
            connection.execute("INSERT INTO events VALUES (?,?,?,?,?)", (seq, task, event,
                               "2026-10-11T09:00:00Z", json.dumps({"reason": "test"})))
        body = self.report.incident_report(connection, dt.datetime(2026, 10, 10, tzinfo=dt.timezone.utc))
        self.assertIn("provider_start_deferred: 2 событий, 1 задач", body)
        self.assertIn("a: завершилась после событий", body)
        self.assertIn("a: завершение очистки не зафиксировано", body)
        self.assertIn("b: последний исход: сбой", body)
        self.assertIn("c: очистка впоследствии завершилась", body)

    def test_missing_store_is_a_named_failure(self) -> None:
        self.assertEqual(self.report.main(), 69)

    def test_incidents_tolerate_bad_rows_and_do_not_confuse_cleanup_with_retry(self):
        import datetime as dt
        import sqlite3
        import json
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        connection.execute("CREATE TABLE events(seq INTEGER,task_id TEXT,event TEXT,recorded_at TEXT,payload TEXT)")
        rows = [
            (1, "a", "terminal_cleanup_deferred", "2026-10-11T09:00:00Z", json.dumps({"reason": "timeout after 30 seconds\u001b"})),
            (2, "a", "task_requeued", "2026-10-11T09:00:01Z", "{}"),
            (3, "b", "terminal_cleanup_deferred", "2026-10-11T09:00:02Z", json.dumps({"reason": "timeout after 60 seconds"})),
            (4, "bad", "task_failed", "2026-10-11T09:00:03Z", "[]"),
            (5, "bad", "task_failed", "2026-10-11T09:00:04Z", None),
            (6, "bad", "task_failed", "2026-10-11T09:00:05", "{}"),
        ]
        connection.executemany("INSERT INTO events VALUES (?,?,?,?,?)", rows)
        body = self.report.incident_report(connection, dt.datetime(2026, 10, 10, tzinfo=dt.timezone.utc))
        self.assertIn("terminal_cleanup_deferred: 2 событий, 2 задач", body)
        self.assertIn("a: завершение очистки не зафиксировано", body)
        self.assertNotIn("поставлена на повтор", body)
        self.assertNotIn("\u001b", body)
        self.assertNotIn("bad:", body)
