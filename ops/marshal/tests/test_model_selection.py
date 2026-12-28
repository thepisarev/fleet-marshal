"""Exact model choice keeps old tasks pinned and read grants read-only."""
import json
from contextlib import redirect_stderr
from hashlib import sha256
from io import StringIO
from unittest.mock import patch

from fleet_marshal.adapters.codex_pro import ASTRA_MODELS, CodexProAdapter, expected_model, _verify_model
from fleet_marshal.core_profile import CODEX_MAC
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.investigator import MODEL_PROFILES, READ_PROFILES, WRITE_PROFILES, profile_for
from fleet_marshal.remote_capability import execution_payload, expected_remote_request
from .harness import TempCase
from .test_astra_apply import AstraApplyTests
from .test_astra_investigate import ALINK, ROOT, _load_script, AstraEndpointPreflightTests
from . import test_inherited_delegation as inherited
from . import test_spark_apply as spark


class ModelSelectionTests(TempCase):
    make_root = inherited.InheritedAuthorityTests.make_root
    child = AstraApplyTests.child

    def test_legacy_model_and_new_receipts(self):
        self.assertEqual(profile_for({}), "packet-review")
        self.assertEqual(expected_model("packet-review"), "gpt-5.6-sol")
        self.assertEqual(expected_model("investigate-readonly"), "gpt-5.6-sol")
        for profile, model in MODEL_PROFILES.items():
            self.assertEqual(expected_model(profile), model)
            _verify_model({"model": model}, profile, "test")
            for wrong in (None, "gpt-5.6-sol", "unknown"):
                with self.assertRaises(AiLinkError):
                    _verify_model({"model": wrong}, profile, "test")

    def test_claude_selectors_match_the_exact_ids_on_both_command_surfaces(self):
        from fleet_marshal.cli import build_parser

        wrapper = _load_script("claude_model_wrapper", ALINK)
        for switch, model in (("--opus", "claude-opus-5-5"), ("--sonnet", "claude-sonnet-5-5"),
                              ("--haiku", "claude-haiku-5-5"), ("--fable", "claude-fable-5-2"),
                              ("--model=claude-opus-6-0", "claude-opus-6-0")):
            with self.subTest(switch=switch):
                args = build_parser().parse_args(["submit", "--mode", "ask", "--target-agent", "claude",
                                                   "--base-sha", "a" * 40, "--prompt", "Task", switch])
                self.assertEqual(args.model, model)
                with patch.object(wrapper, "submit_alias") as submit:
                    wrapper.dispatch(["claude", switch, "Task"])
                    submit.assert_called_once_with("claude", "Task", ["--model", model])
                for command in ("consult", "delegate"):
                    with patch.object(wrapper, "submit_named") as submit:
                        wrapper.dispatch([command, "claude", "Task", switch])
                        submit.assert_called_once_with(command, "claude", "Task", ["--model", model])
        for args, detail in (
            (["consult", "claude", "Task", "--sol"], "Codex model selectors"),
            (["delegate", "codex", "Task", "--opus"], "Claude model selectors"),
            (["claude", "Task", "--sonnet", "--fable"], "exactly one"),
        ):
            with redirect_stderr(StringIO()) as stderr, self.assertRaises(SystemExit):
                wrapper.dispatch(args)
            self.assertIn(detail, stderr.getvalue())

    def test_new_profiles_are_exact_and_legacy_profiles_stay_pinned(self):
        for family, model in (("astra63", "gpt-6.3-astra"), ("sol62", "gpt-6.2-sol"), ("astra62", "gpt-6.2-astra"),
                              ("sol61", "gpt-6.1-sol")):
            for suffix, profiles in (("investigate", READ_PROFILES), ("apply", WRITE_PROFILES)):
                profile = f"{family}-{suffix}-v1"
                with self.subTest(profile=profile):
                    self.assertEqual(MODEL_PROFILES.get(profile), model)
                    self.assertIn(profile, profiles)
                    self.assertEqual(expected_model(profile), model)
        self.assertEqual(expected_model("astra-investigate-v1"), "gpt-6-astra")
        self.assertEqual(expected_model("astra-apply-v1"), "gpt-6-astra")

    def test_remote_preflight_accepts_known_and_refuses_unknown_profiles(self):
        remote = _load_script("models_remote_preflight", ROOT / "ops/marshal/bin/ai-link-remote")
        common = ["demo", "task-12345678-1234-4123-8123-123456789abc", "1", "a" * 64,
                  "b" * 40, "review", "c" * 64, "github.com/owner/demo"]
        for family in ("sol62", "astra63", "astra62", "sol61", "astra"):
            for suffix in ("investigate", "apply"):
                with self.subTest(family=family, suffix=suffix):
                    remote.validate("codex", "preflight", [*common, f"{family}-{suffix}-v1"])
        errors = StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit) as refused:
            remote.validate("codex", "preflight", [*common, "unknown-investigate-v1"])
        self.assertEqual(refused.exception.code, 64)
        self.assertIn("unknown Codex execution profile", errors.getvalue())

    def test_read_root_never_gains_write_through_packet(self):
        for root_profile in ("investigate-readonly", "astra-investigate-v1", *sorted(READ_PROFILES & MODEL_PROFILES.keys())):
            engine = self.engine()
            root = self.make_root(engine, target_agent="codex", target_host=CODEX_MAC, execution_profile=root_profile)
            if root_profile == "investigate-readonly":
                with self.assertRaises(ForbiddenError):
                    self.child(engine, root, target_host=CODEX_MAC, target_agent="codex")
                parents = (root,)
            else:
                middle = self.child(engine, root, target_host=CODEX_MAC, target_agent="codex")
                parents = (root, middle)
            for index, profile in enumerate(sorted(WRITE_PROFILES), 2):
                for parent in parents:
                    with self.subTest(root=root_profile, child=profile), self.assertRaises(ForbiddenError):
                        self.child(engine, parent, index=index, mode="implement", execution_profile=profile)
            if root_profile in MODEL_PROFILES:
                for parent in parents:
                    with self.assertRaises(ForbiddenError):
                        self.child(engine, parent, index=20, mode="implement", execution_profile="packet-review")

    def test_full_legacy_root_model_parity_and_scope(self):
        engine = self.engine()
        root = self.make_root(engine)
        for index, profile in enumerate(MODEL_PROFILES, 1):
            mode = "implement" if profile in WRITE_PROFILES else "review"
            child = self.child(engine, root, index=index, mode=mode, execution_profile=profile)
            self.assertEqual(child.packet["delegation_authority"], root.packet["delegation_authority"])
            with self.assertRaises(ForbiddenError):
                self.child(engine, root, index=index + 20, mode=mode, execution_profile=profile, scope=["other"])

    def test_reading_descendant_of_write_authority_cannot_reexpand_via_packet(self):
        engine = self.engine()
        root = self.make_root(engine)
        read = self.child(engine, root, execution_profile="sol6-investigate-v1")
        with self.assertRaises(ForbiddenError):
            self.child(engine, read, index=2, mode="implement", execution_profile="packet-review")
        middle = self.child(engine, read, index=3, execution_profile="packet-review")
        for profile in ("packet-review", "sol6-apply-v1", "astra-apply-v1"):
            with self.subTest(profile=profile), self.assertRaises(ForbiddenError):
                self.child(engine, middle, index=4, mode="implement", execution_profile=profile)

    def test_flags_dedupe_and_transport(self):
        alink = _load_script("models_alink", ALINK)
        remote = _load_script("models_remote", ROOT / "ops/marshal/bin/ai-link-remote")
        keys = set()
        selectors = (
            ("--astra", "astra63"), ("--astra62", "astra62"), ("--astra6", "astra"),
            ("--sol", "sol62"), ("--sol61", "sol61"), ("--sol6", "sol6"),
            ("--terra", "terra61"), ("--terra56", "terra"), ("--luna", "luna6"),
        )
        for flag, family in selectors:
            for verb, suffix in (("consult", "investigate"), ("delegate", "apply")):
                profile = f"{family}-{suffix}-v1"
                with patch.object(alink, "submit_shape", return_value=0) as submit:
                    self.assertEqual(alink.main([verb, "codex", flag, "same prompt", "--scope", "ops"]), 0)
                    self.assertIn(profile, submit.call_args.args[3])
                extra = alink.descendant_dedupe(parent_id="task-parent", shape={"mode":"review","target_agent":"codex","target_host":CODEX_MAC}, text="same", extra=["--execution-profile",profile], repo="demo",base="a"*40)
                keys.add(extra[-1])
                start = ["demo", "task-12345678-1234-4123-8123-123456789abc", "1", "a"*64]
                tail = ["--write",profile] if suffix == "apply" else ["--read-only-base","b"*40,profile]
                remote.validate("codex","start",start+tail)
                wrong = ["--read-only-base","b"*40,profile] if suffix == "apply" else ["--write",profile]
                with self.assertRaises(SystemExit): remote.validate("codex","start",start+wrong)
        self.assertEqual(len(keys), 2 * len(selectors))
        with self.assertRaises(SystemExit): alink.main(["codex","--sol","--luna","prompt","--scope","ops"])

    def test_astra_read_cannot_launder_new_model_write_authority(self):
        for root_profile in ("packet-review", "sol6-apply-v1"):
            engine = self.engine()
            root = self.make_root(engine, target_agent="codex", target_host=CODEX_MAC, mode="implement", execution_profile=root_profile, provider_policy="wait", fallback_lanes=[])
            writer = self.child(engine, root, index=1, mode="implement", execution_profile="sol6-apply-v1")
            reader = self.child(engine, writer, index=2, target_agent="codex", target_host=CODEX_MAC, execution_profile="astra-investigate-v1")
            middle = self.child(engine, reader, index=3, target_agent="codex", target_host=CODEX_MAC, execution_profile="packet-review")
            for profile in ("packet-review", "luna6-apply-v1", "astra-apply-v1"):
                with self.subTest(root=root_profile, child=profile), self.assertRaises(ForbiddenError):
                    self.child(engine, middle, index=4, mode="implement", execution_profile=profile)

    def test_default_selection_respects_option_delimiter(self):
        alink = _load_script("models_delimiter_alink", ALINK)
        shape = {"mode":"review", "target_agent":"codex", "target_host":CODEX_MAC}
        literal = ["--", "--scope", "literal"]
        self.assertEqual(alink.reading_consultation(shape, literal), literal)
        options = ["--scope", "ops", "--", "--execution-profile", "literal"]
        self.assertEqual(alink.reading_consultation(shape, options),
            ["--scope", "ops", "--execution-profile", "sol62-investigate-v1", "--", "--execution-profile", "literal"])

    def test_signed_write_acceptance_and_preflight(self):
        engine = self.engine()
        for profile in sorted(WRITE_PROFILES & MODEL_PROFILES.keys()):
            task = spark.SparkApplyContractTests.spark(self, engine, execution_profile=profile)
            task.attempt = 1
            task.memory = {"policy":"clean","status":"disabled","provider":"none","reason":"test"}
            payload = execution_payload(task, "codex")
            expected = expected_remote_request(task, engine.registry, "start")
            command = CodexProAdapter().start("demo",task.task_id,payload,attempt=1,payload_sha256=sha256(payload).hexdigest(),write=True,execution_profile=profile)
            self.assertEqual(list(command.argv[-2:]),expected["operands"][-2:])
            inherited.load_agent_relay().registration("admit",endpoint_capability="signed.token",project="demo",task_id=task.task_id,attempt=1,payload_sha256=sha256(payload).hexdigest(),launch=payload,write=True,execution_profile=profile)
            task.attempt = 0
            receipt = spark.SparkApplyContractTests.receipt(self,engine,task,profile=profile,model=MODEL_PROFILES[profile])
            receipt["features"] = {"exact_base_import":1,"model_selection":1}
            if MODEL_PROFILES[profile] in ASTRA_MODELS:
                receipt["features"]["astra_apply"] = 1
            engine._validate_target_receipt(task,receipt,1,receipt["scope_sha256"])
            with self.assertRaises(AiLinkError):
                engine._validate_target_receipt(task,{**receipt,"model":"gpt-5.6-sol"},1,receipt["scope_sha256"])

    def test_signed_read_payload_and_relay_preserve_each_model(self):
        from fleet_marshal.prompts import build_investigation_packet

        engine = self.engine()
        root = self.make_root(engine)
        relay = inherited.load_agent_relay()
        for index, profile in enumerate(sorted(READ_PROFILES & MODEL_PROFILES.keys()), 1):
            task = self.child(engine, root, index=index, execution_profile=profile)
            task.attempt = 1
            payload = execution_payload(task, "codex")
            self.assertEqual(payload, build_investigation_packet(task.packet, task.packet_sha256))
            expected = expected_remote_request(task, engine.registry, "start")
            self.assertEqual(expected["operands"][-3:], ["--read-only-base", task.packet["base_sha"], profile])
            relay.registration("admit", endpoint_capability="signed.token", project="demo",
                task_id=task.task_id, attempt=1, payload_sha256=sha256(payload).hexdigest(),
                launch=payload, write=False, read_only_base=task.packet["base_sha"], execution_profile=profile)
            with self.assertRaises(AiLinkError):
                relay.registration("admit", endpoint_capability="signed.token", project="demo",
                    task_id=task.task_id, attempt=1, payload_sha256=sha256(payload).hexdigest(),
                    launch=payload, write=True, execution_profile=profile)


class ModelEndpointTests(AstraEndpointPreflightTests):
    def setUp(self):
        super().setUp()
        binary = self.home / ".local/bin/codex"
        binary.write_text('''#!/usr/bin/python3
import json, pathlib, sys
if "--version" in sys.argv:
    print("codex-cli fixture")
    raise SystemExit
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    result = {}
    if request["method"] == "model/list":
        models = json.loads((pathlib.Path.home()/"live-models.json").read_text())
        result = {"data": [{"model": m} for m in models], "nextCursor": None}
    print(json.dumps({"id": request["id"], "result": result}), flush=True)
''', encoding="utf-8")

    def install_catalog(self, models):
        # Each fixture catalog belongs to a newly installed CLI release.
        binary = self.home / ".local/bin/codex"
        replacement = binary.with_suffix(".new")
        replacement.write_bytes(binary.read_bytes())
        replacement.chmod(0o755)
        replacement.replace(binary)
        (self.home / "live-models.json").write_text(json.dumps(models))

    def preflight(self, profile=None, mode="review", task=None, catalog=None):
        self.install_catalog(catalog or [])
        return super().preflight(profile, mode, task, catalog)

    def test_new_models_ignore_another_cli_versions_shared_cache(self):
        self.install_catalog(["gpt-6-luna"])
        result, receipt = super().preflight("luna6-investigate-v1", catalog=["gpt-5.6-sol"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(receipt["ok"], receipt)
        self.install_catalog([])
        _, receipt = super().preflight("luna6-investigate-v1", catalog=["gpt-6-luna"])
        self.assertFalse(receipt["ok"])

    def test_every_new_profile_needs_its_exact_catalog_model(self):
        for profile, model in MODEL_PROFILES.items():
            mode = "implement" if profile in WRITE_PROFILES else "review"
            result, receipt = self.preflight(profile, mode=mode, catalog=[model])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue(receipt["ok"], receipt)
            self.assertEqual(receipt["model"], model)
            self.assertEqual(receipt["features"]["model_selection"], 1)
            result, receipt = self.preflight(profile, mode=mode, catalog=["gpt-5.6-sol"])
            self.assertEqual(result.returncode, 0, (profile, result.stderr.decode()))
            self.assertFalse(receipt["ok"])
