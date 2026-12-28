"""Owner cleanup retry through the signed CLI and the compacted control store."""
import datetime as dt
import io
import json
import os
from contextlib import redirect_stdout
from functools import partial
from types import SimpleNamespace
from unittest.mock import patch

from fleet_marshal import cli
from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.blobstore import RequestReceiptStore
from fleet_marshal.broker import ControlLedger
from fleet_marshal.control_compaction import compact_control
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.owner_backend import OwnerBackend
from fleet_marshal.owner_client import OwnerClient, OwnerOutbox

from .harness import CODEX_RESULT_PURPOSES, terminal_reply
from .test_control_plane import load_controld
from .test_results import FakeCas
from .test_owner_cli import BackendLoopbackTransport, OWNER_E2E_KEY
from .test_pro_start_lifecycle import ProStartLifecycleCase


class CompactedCleanupCliTests(ProStartLifecycleCase):
    def test_owner_can_retry_completed_macos_cleanup_after_compaction(self):
        engine = self.engine()
        engine.results.blob_client = FakeCas()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def endpoint(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose in CODEX_RESULT_PURPOSES:
                acceptance = self.acceptance(engine, task)
                meta = {k: acceptance[k] for k in ("task_id", "attempt", "acceptance_token", "payload_sha256")}
                return terminal_reply(
                    command,
                    meta=dict(meta, state="done", exit_code=0),
                    final="completed review",
                )
            return None

        self.assertEqual(engine.execute(task.task_id, FakeExecutor(handler=endpoint)).status, "completed")
        reply = CommandOutcome(0, json.dumps({"state": "cleaned", "identity_retained": True,
            "branch_kept": f"ai-link/{task.task_id[5:]}/attempt-1"}).encode())
        outcome = engine.reconcile_terminal_cleanup(task.task_id, FakeExecutor(handler=lambda _: reply))
        self.assertEqual(outcome.exit_code, 0, engine.task(task.task_id).terminal_cleanup)

        store = load_controld().ControlStore(self.root / "control.sqlite3")
        self.addCleanup(store.close)
        for record in engine.ledger.read_verified():
            store.append(**{k: record[k] for k in ("event", "task_id", "payload", "idempotency_key")},
                         role="unrestricted", peer_uid=os.getuid())
        plan = compact_control(store.path, now=engine._clock() + dt.timedelta(days=9), execute=True)
        self.assertEqual(plan["compacted_tasks"], 1, plan["recovery_tasks"])
        engine.ledger = ControlLedger(SimpleNamespace(records=store.records,
            append=partial(store.append, role="owner", peer_uid=os.getuid())))
        before = engine.task(task.task_id)
        self.assertTrue(before.compacted)
        self.assertEqual(before.results, {})

        key = self.root / "owner.key"
        key.write_bytes(OWNER_E2E_KEY + b"\n")
        key.chmod(0o400)
        backend = OwnerBackend(engine, receipts=RequestReceiptStore(self.root / "owner-receipts"))
        client = OwnerClient(key_path=key, transport=BackendLoopbackTransport(backend),
                             outbox=OwnerOutbox(self.root / "outbox"))
        config = SimpleNamespace(agent=None, control={"backend": "local-ledger"})
        with patch.object(cli, "build_owner_client", return_value=client), \
                patch.object(cli, "load_config", return_value=config), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.run_cli(["cleanup-retry", task.task_id, "--json"]), 0)
        after = store.agent_state(task.task_id)
        self.assertEqual(after.terminal_cleanup["state"], "pending")
        self.assertGreater(after.last_seq, before.last_seq)
        engine.ledger.backend.append = partial(store.append, role="runner", peer_uid=os.getuid())
        outcome = engine.reconcile_terminal_cleanup(task.task_id, FakeExecutor(handler=lambda _: reply))
        self.assertEqual(outcome.exit_code, 0, store.agent_state(task.task_id).terminal_cleanup)
        self.assertEqual(store.agent_state(task.task_id).terminal_cleanup["state"], "completed")
