"""Rollout is an issuance decision. Stored model bindings survive rollback."""
import os
from unittest.mock import patch

from fleet_marshal.errors import AiLinkError, ConflictError
from fleet_marshal.events import _validate_prepared, validate_packet
from fleet_marshal.investigator import issue_profile, latest_model

from . import test_spark_apply as fixture
from .harness import BASE_SHA, TempCase
from .test_inherited_delegation import CODEX_PRINCIPAL, CODEX_MAC, load_controld
from .test_astra_investigate import ALINK, _load_script


class DynamicModels(TempCase):
    spark = fixture.SparkApplyContractTests.spark
    receipt = fixture.SparkApplyContractTests.receipt
    preflight = fixture.SparkApplyContractTests.preflight

    def setUp(self):
        super().setUp()
        flag = patch.dict(os.environ)
        flag.start()
        self.addCleanup(flag.stop)
        os.environ.pop("AI_LINK_DYNAMIC_MODELS", None)

    def test_legacy_preflight_supplies_snapshot_and_mixed_journal_replays(self):
        engine = self.engine()
        old = self.spark(engine, execution_profile="sol62-apply-v1")
        self.assertNotIn("model", old.packet)
        self.assertEqual(old.packet["execution_profile"], "sol62-apply-v1")
        with self.assertRaisesRegex(AiLinkError, "disabled"):
            self.spark(engine, execution_profile="codex-apply-v1", model="gpt-7.2-nova")
        self.preflight(engine, old, execution_profile="sol62-apply-v1", model="gpt-6.2-sol",
                       features={"model_selection": 1, "generic_codex_profiles": 1},
                       codex_models=["gpt-6.9-sol", "gpt-6.10-sol", "gpt-7.2-nova"])
        os.environ["AI_LINK_DYNAMIC_MODELS"] = "1"
        new = self.spark(engine, execution_profile="sol62-apply-v1", model="family:sol")
        pinned = self.spark(engine, execution_profile="sol62-apply-v1")
        self.assertEqual(pinned.packet["model"], "gpt-6.2-sol")
        self.assertEqual(new.packet["execution_profile"], "codex-apply-v1")
        self.assertEqual(new.packet["model"], "gpt-6.10-sol")
        self.preflight(engine, new, execution_profile="codex-apply-v1",
                       model="gpt-6.10-sol", features={"model_selection": 1, "generic_codex_profiles": 1},
                       codex_models=["gpt-6.10-sol", "gpt-7.2-nova"])
        self.assertTrue(engine.task(new.task_id).target_preflight["ok"])
        alink = _load_script("dynamic_alink", ALINK)
        with patch.object(alink, "submit_shape", return_value=0) as submit:
            alink.main(["delegate", "codex", "--nova", "task", "--scope", "src"])
            args = submit.call_args.args[3]
        nova = self.spark(engine, execution_profile=args[args.index("--execution-profile") + 1],
                          model=args[args.index("--model") + 1])
        self.assertEqual(nova.packet["model"], "gpt-7.2-nova")
        os.environ.pop("AI_LINK_DYNAMIC_MODELS")
        replayed = self.engine().snapshot()
        for task in (old, new, nova):
            self.assertEqual(replayed[task.task_id].packet, task.packet)
            self.assertEqual(replayed[task.task_id].packet_sha256, task.packet_sha256)

    def test_legacy_argv_and_descendant_keys(self):
        alink = _load_script("legacy_alink", ALINK)
        os.environ["AI_LINK_TASK_ID"] = "task-root"
        # Golden keys from 73ab073d96, before the dynamic model rollout.
        for family, pin, key in (
            ("sol", "sol62", "a8baae93653c3ef6aee5cf211e1f17a02a57e8b4c00e0ef9"),
            ("astra", "astra63", "57115c61e63af684c01eafa6eb0ee4019f9908cffeddf38d"),
            ("terra", "terra61", "07eb49861ee7cb49ef4a424ed0ef3daf5bfebb2edb384183"),
        ):
            with patch.object(alink, "submit_shape", return_value=0) as submit:
                alink.main(["delegate", "codex", "--" + family, "same", "--scope", "src"])
                args = submit.call_args.args[3]
            expected = ["--scope", "src", "--execution-profile", pin + "-apply-v1"]
            self.assertEqual(args, expected)
            actual = alink.descendant_dedupe(
                parent_id="task-parent", text="same", extra=args, repo="demo", base="a" * 40,
                shape=dict(mode="implement", target_agent="codex", target_host="mac-node"),
            )
            self.assertEqual(actual, expected + ["--dedupe-key", "alink-" + key])
            with patch.dict(os.environ, AI_LINK_DYNAMIC_MODELS="1"), patch.object(
                alink, "submit_shape", return_value=0
            ) as submit:
                alink.main(["delegate", "codex", "--" + family, "same", "--scope", "src"])
                self.assertEqual(submit.call_args.args[3], expected + ["--model", "family:" + family])

    def test_pin_survives_missing_snapshot_and_pro_rollback(self):
        os.environ["AI_LINK_DYNAMIC_MODELS"] = "1"
        engine = self.engine()
        profile = "astra62-apply-v1"
        model = "gpt-6.2-astra"
        first = self.spark(engine, execution_profile=profile)
        self.assertEqual(first.packet["execution_profile"], profile)
        self.assertNotIn("model", first.packet)
        features = {"model_selection": 1, "astra_apply": 1}
        self.preflight(engine, first, execution_profile=profile, model=model,
                       features={**features, "generic_codex_profiles": 1}, codex_models=[model])
        second = self.spark(engine, execution_profile=profile)
        self.assertEqual(second.packet["execution_profile"], "codex-apply-v1")
        self.assertEqual(second.packet["model"], model)
        self.preflight(engine, second, execution_profile="codex-apply-v1", model=model,
                       features=features, codex_models=[model])
        third = self.spark(engine, execution_profile=profile)
        self.assertEqual(third.packet["execution_profile"], profile)
        self.assertNotIn("model", third.packet)
        self.preflight(engine, third, execution_profile=profile, model=model, features=features)
        self.assertEqual(self.spark(engine, execution_profile=profile).packet["execution_profile"], profile)
        with self.assertRaisesRegex(AiLinkError, "generic profile"):
            self.spark(engine, execution_profile="codex-apply-v1", model="gpt-7-nova")

    def test_family_retry_keeps_packet_after_catalog_refresh(self):
        os.environ["AI_LINK_DYNAMIC_MODELS"] = "1"
        engine = self.engine()
        args = dict(execution_profile="codex-apply-v1", dedupe_key="family-retry")
        first = self.spark(engine, model="family:sol", **args)
        self.assertEqual(first.packet["execution_profile"], "sol62-apply-v1")
        self.assertNotIn("model", first.packet)
        self.preflight(engine, first, execution_profile="sol62-apply-v1",
                       model="gpt-6.2-sol", features={"model_selection": 1, "generic_codex_profiles": 1},
                       codex_models=["gpt-7-sol"])
        replay = self.spark(engine, model="family:sol", **args)
        self.assertEqual(replay.packet_sha256, first.packet_sha256)
        fresh = self.spark(engine, model="family:sol", execution_profile="codex-apply-v1")
        self.assertEqual(fresh.packet["model"], "gpt-7-sol")
        for other in ("gpt-7-sol", "family:terra"):
            with self.assertRaises(ConflictError):
                self.spark(engine, model=other, **args)

    def test_authority_reservation_uses_family_across_catalog_changes(self):
        os.environ["AI_LINK_DYNAMIC_MODELS"] = "1"
        engine = self.engine()
        engine.control = load_controld().ControlStore(self.root / "reserve.db", registry=engine.registry)
        self.addCleanup(engine.control.close)
        args = dict(execution_profile="codex-apply-v1", dedupe_key="authority-retry")
        with patch("fleet_marshal.engine.catalog_snapshot", return_value=["gpt-6-sol"]):
            first = self.spark(engine, model="family:sol", **args)
        with patch("fleet_marshal.engine.catalog_snapshot", return_value=[]):
            replay = self.spark(engine, model="family:sol", **args)
            self.assertEqual(first.packet_sha256, replay.packet_sha256)
            with self.assertRaisesRegex(ValueError, "different content"):
                self.spark(engine, model="gpt-7-sol", **args)

    def test_agent_retry_keeps_pending_and_admitted_family_binding(self):
        os.environ["AI_LINK_DYNAMIC_MODELS"] = "1"
        cases = ((False, "family:sol"), (True, "family:sol"), (True, "gpt-6-sol"))
        for index, (pending, initial) in enumerate(cases):
            module = load_controld(pending_admissions=pending)
            store = module.ControlStore(self.root / f"control-{index}.db", registry=self.engine().registry)
            self.addCleanup(store.close)

            def submit(idx, model="family:sol", prompt="Review the comparator."):
                intent = dict(mode="review", target_agent="codex", target_host=CODEX_MAC,
                              execution_profile="codex-investigate-v1", model=model,
                              prompt=prompt, scope=["src"], repo="demo",
                              base_sha=BASE_SHA, standing_root=True, dedupe_key="agent-retry")
                return store.agent_submit_prepared(
                    {"intent": intent, "request_id": "areq-" + str(idx) * 32},
                    peer_uid=1001, claims=None, key=b"l" * 32, source_principal=CODEX_PRINCIPAL,
                )

            with patch("fleet_marshal.investigator.catalog_snapshot", return_value=["gpt-6-sol"]):
                # An exact ID reproduces the hash stored by early family submissions.
                first = submit(1, initial)
            with patch("fleet_marshal.investigator.catalog_snapshot", return_value=["gpt-7-sol"]):
                replay = submit(2)
                self.assertFalse(replay["created"])
                self.assertEqual(first["task"]["task_id"], replay["task"]["task_id"])
                with self.assertRaises(AiLinkError):
                    submit(3, "gpt-7-sol")
                with self.assertRaises(AiLinkError):
                    submit(4, prompt="Review something else.")

    def test_exact_choice_and_dedupe(self):
        os.environ["AI_LINK_DYNAMIC_MODELS"] = "1"
        engine = self.engine()
        kwargs = dict(execution_profile="codex-apply-v1", dedupe_key="model-test")
        with patch("fleet_marshal.engine.catalog_snapshot", return_value=["gpt-7.2-nova"]):
            task = self.spark(engine, model="gpt-7.2-nova", **kwargs)
        with self.assertRaises(ConflictError):
            self.spark(engine, model="gpt-7.3-nova", **kwargs)
        with self.assertRaisesRegex(AiLinkError, "packet_sha256"):
            _validate_prepared({"packet": {**task.packet, "model": "gpt-7.3-nova"},
                                "packet_sha256": task.packet_sha256, "preflight": task.preflight})
        for model in (None, "", "bad id", "family:nova"):
            with self.assertRaises(AiLinkError):
                validate_packet({**task.packet, "model": model})
        with self.assertRaises(AiLinkError):
            validate_packet({**task.packet, "execution_profile": "astra63-apply-v1"})

    def test_fallback_and_pins(self):
        self.assertEqual(issue_profile("astra63-apply-v1", "family:astra", lambda: ["gpt-7.0-astra"]),
                         ("astra63-apply-v1", None))
        self.assertEqual(latest_model("astra", None), "gpt-6.3-astra")
        self.assertEqual(latest_model("nova", ["gpt-10.0-nova", "gpt-9.10-nova"]), "gpt-10.0-nova")
        with self.assertRaisesRegex(AiLinkError, "nova"):
            latest_model("nova", ["gpt-6.3-astra"])
        self.assertEqual(issue_profile("codex-apply-v1", "gpt-6.3-astra", list),
                         ("astra63-apply-v1", None))
        os.environ["AI_LINK_DYNAMIC_MODELS"] = "1"
        for name, model in (("sol61", "gpt-6.1-sol"), ("sol6", "gpt-6-sol"),
                            ("astra62", "gpt-6.2-astra"), ("astra", "gpt-6-astra"),
                            ("terra", "gpt-5.6-terra"), ("luna6", "gpt-6-luna")):
            self.assertEqual(issue_profile(name + "-investigate-v1", None, list),
                             ("codex-investigate-v1", model))
