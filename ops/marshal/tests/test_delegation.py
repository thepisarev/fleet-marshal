"""Nested macOS Codex waits refuse promptly while the asynchronous child stays queued."""
import importlib.machinery
import importlib.util
import io
import json
import unittest
from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from fleet_marshal.core_profile import CODEX_LINUX
from fleet_marshal.delegation import (
    COORDINATOR_CLAUDE,
    LINUX_CODEX,
    MAC_CODEX,
    MAX_DELEGATION_DEPTH,
    wait_would_deadlock,
)
from fleet_marshal.errors import AiLinkError
from .harness import PACKAGE_ROOT


SLOT_REFUSAL = f"provider slot of lane {MAC_CODEX}"


class NestedMacCodexWaitTests(unittest.TestCase):
    def setUp(self):
        self.parent = dict(task_id="task-parent", status="running", lane=MAC_CODEX,
                           mode="review", scope=["src/one"])
        self.child = dict(task_id="task-child", parent_task_id="task-parent", status="queued",
                          lane=MAC_CODEX, mode="ask", scope=["src/two"])

    def test_same_pool_refuses_all_modes_and_disjoint_scopes(self):
        for parent_mode in ("ask", "review", "implement"):
            for child_mode in ("ask", "review", "implement"):
                with self.subTest(parent=parent_mode, child=child_mode):
                    self.assertTrue(wait_would_deadlock(
                        {**self.parent, "mode": parent_mode}, {**self.child, "mode": child_mode}))

    def test_terminal_children_other_pools_and_other_families_do_not_block(self):
        for status in ("completed", "failed", "cancelled"):
            self.assertFalse(wait_would_deadlock(self.parent, {**self.child, "status": status}))
        self.assertFalse(wait_would_deadlock(self.parent, {**self.child, "lane": COORDINATOR_CLAUDE}))
        self.assertFalse(wait_would_deadlock(self.parent, {**self.child, "parent_task_id": "task-other"}))
        self.assertFalse(wait_would_deadlock({**self.parent, "status": "completed"}, self.child))

    def test_original_write_scope_guard_still_applies_across_pools(self):
        parent = {**self.parent, "mode": "implement", "scope": ["src"]}
        child = {**self.child, "mode": "implement", "lane": LINUX_CODEX}
        self.assertTrue(wait_would_deadlock(parent, child))

    def test_actual_watch_commands_refuse_before_sleep_without_mutating_child(self):
        loader = importlib.machinery.SourceFileLoader("alink_nested_mac_test", str(PACKAGE_ROOT / "bin/alink"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        # Two active parents cannot block both slots while synchronously
        # waiting for their macOS Codex children; each watcher returns immediately.
        for index in (1, 2):
            parent = {**self.parent, "task_id": f"task-parent-{index}"}
            child = {**self.child, "parent_task_id": parent["task_id"], "task_id": f"task-child-{index}"}
            for multiple in (False, True):
                calls = []
                def capture(args):
                    calls.append(args)
                    return json.dumps({"task": child if args[1] == child["task_id"] else parent})
                with self.subTest(index=index, multiple=multiple), \
                     patch.dict(module.os.environ, {"AI_LINK_TASK_ID": parent["task_id"]}, clear=True), \
                     patch.object(module, "capture", side_effect=capture), \
                     patch.object(module.time, "sleep") as sleep, \
                     redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        if multiple:
                            module.watch_any_family([child["task_id"]])
                        else:
                            module.watch_family(child["task_id"], [])
                    self.assertEqual(error.exception.code, 69)
                    sleep.assert_not_called()
                    self.assertEqual(child["status"], "queued")
                    self.assertEqual(calls, [["agent-status", child["task_id"], "--json"],
                                             ["agent-status", parent["task_id"], "--json"]])


def task_chain(depth, **root_changes):
    """Broker summaries with real edges, ordered root to target."""
    root = dict(task_id="task-root", parent_task_id=None, status="running",
                lane=MAC_CODEX, mode="review", scope=["src/one"])
    root.update(root_changes)
    tasks = [root]
    for index in range(1, depth + 1):
        tasks.append(dict(task_id=f"task-{index}", parent_task_id=tasks[-1]["task_id"],
                          status="queued", lane=MAC_CODEX, mode="ask", scope=["src/two"]))
    return tasks


class AncestorChainPredicateTests(unittest.TestCase):
    def test_real_chain_ignores_intermediate_status_and_lane(self):
        for depth in (1, 2, 3, MAX_DELEGATION_DEPTH):
            for status in ("running", "completed", "failed", "cancelled"):
                tasks = task_chain(depth)
                for task in tasks[1:-1]:
                    task.update(status=status, lane=COORDINATOR_CLAUDE)
                before = deepcopy(tasks)
                for container in (list, tuple):
                    with self.subTest(depth=depth, status=status, container=container):
                        self.assertTrue(wait_would_deadlock(
                            tasks[0], tasks[-1], ancestor_chain=container(reversed(tasks[1:-1]))))
                self.assertEqual(tasks, before)

    def test_valid_chain_preserves_resource_and_terminal_rules(self):
        for parent_status in ("claimed", "running", "waiting", "needs_finalize", "completed"):
            for child_status in ("queued", "running", "completed", "failed", "cancelled"):
                tasks = task_chain(3, status=parent_status)
                tasks[-1]["status"] = child_status
                with self.subTest(parent_status=parent_status, child_status=child_status):
                    self.assertEqual(wait_would_deadlock(
                        tasks[0], tasks[-1], ancestor_chain=list(reversed(tasks[1:-1]))),
                        parent_status != "completed" and child_status in {"queued", "running"})
        tasks = task_chain(2, mode="implement", scope=["src"])
        tasks[-1].update(mode="implement", lane=COORDINATOR_CLAUDE)
        self.assertTrue(wait_would_deadlock(tasks[0], tasks[-1], ancestor_chain=[tasks[1]]))
        tasks[-1]["scope"] = ["docs"]
        self.assertFalse(wait_would_deadlock(tasks[0], tasks[-1], ancestor_chain=[tasks[1]]))

    def test_none_keeps_direct_legacy_but_empty_chain_must_prove_edge(self):
        root, middle, child = task_chain(2)
        self.assertTrue(wait_would_deadlock(root, middle))
        self.assertTrue(wait_would_deadlock(root, middle, ancestor_chain=[]))
        self.assertFalse(wait_would_deadlock(root, child, ancestor_chain=None))
        with self.assertRaises(AiLinkError):
            wait_would_deadlock(root, child, ancestor_chain=[])

    def test_invalid_chain_is_rejected_even_when_endpoint_is_terminal(self):
        root, middle, child = task_chain(2)
        too_deep = task_chain(MAX_DELEGATION_DEPTH + 1)
        invalid = [
            (root, child, "task-1"),
            (root, child, {"task_id": "task-1"}),
            (root, child, [None]),
            (root, child, [{}]),
            (root, child, [{**middle, "task_id": ""}]),
            (root, child, [{**middle, "task_id": []}]),
            (root, child, [{**middle, "parent_task_id": "task-other"}]),
            (root, child, [{**middle, "parent_task_id": child["task_id"]}]),
            (root, child, [middle, middle]),
            (root, child, [child, middle]),
            (root, child, [middle, root]),
            (root, child, []),
            ({**root, "task_id": ""}, child, [middle]),
            (root, {**child, "task_id": root["task_id"]}, [middle]),
            (root, {**child, "task_id": None}, [middle]),
            (root, {**child, "parent_task_id": None}, [middle]),
            (too_deep[0], too_deep[-1], list(reversed(too_deep[1:-1]))),
        ]
        for index, (parent, target, chain) in enumerate(invalid):
            for terminal in (False, True):
                if terminal:
                    parent = {**parent, "status": "completed"}
                    target = {**target, "status": "cancelled"}
                with self.subTest(case=index, terminal=terminal), self.assertRaises(AiLinkError):
                    wait_would_deadlock(parent, target, ancestor_chain=chain)


class DescendantWatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        loader = importlib.machinery.SourceFileLoader(
            "alink_descendant_test", str(PACKAGE_ROOT / "bin/alink"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        cls.module = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.module)

    def watch(self, tasks, *, multiple, targets=None, refusal=None, code=0,
              on_sleep=None, read_errors=None):
        """Exercise both real watchers, including broker-response parsing and guard."""
        summaries = {task["task_id"]: deepcopy(task) for task in tasks}
        before = deepcopy(tasks)
        calls, sleeps = [], []
        output, errors = io.StringIO(), io.StringIO()
        targets = targets or [tasks[-1]["task_id"]]

        def capture(arguments):
            self.assertEqual(arguments, ["agent-status", arguments[1], "--json"])
            task_id = arguments[1]
            calls.append(task_id)
            self.assertLessEqual(len(calls), 150, "watcher did not terminate")
            if read_errors and task_id in read_errors:
                raise SystemExit(read_errors[task_id])
            if task_id not in summaries:
                return json.dumps({"error": "task not found"})
            return json.dumps({"task": summaries[task_id]})

        def sleep(seconds):
            sleeps.append(seconds)
            self.assertIsNotNone(on_sleep, "watcher slept before refusing/returning")
            self.assertLessEqual(len(sleeps), 3, "watcher did not terminate")
            on_sleep(summaries, len(sleeps))

        with patch.dict(self.module.os.environ, {"AI_LINK_TASK_ID": "task-root"}, clear=True), \
             patch.object(self.module, "capture", side_effect=capture), \
             patch.object(self.module.time, "sleep", side_effect=sleep), \
             redirect_stdout(output), redirect_stderr(errors):
            def run():
                return (self.module.watch_any_family(targets) if multiple
                        else self.module.watch_family(targets[0], []))
            if refusal:
                with self.assertRaises(SystemExit) as error:
                    run()
                self.assertEqual(error.exception.code, 69)
                for phrase in refusal:
                    self.assertIn(phrase, errors.getvalue())
                self.assertNotIn("consult", errors.getvalue())
            else:
                self.assertEqual(run(), code)
        self.assertEqual(tasks, before, "watch must not alter supplied task records")
        return calls, sleeps, output.getvalue(), errors.getvalue()

    def test_mac_codex_slot_refusal_at_every_depth_and_mode_before_sleep(self):
        for multiple in (False, True):
            for depth in (1, 2, 3, MAX_DELEGATION_DEPTH):
                for parent_mode in ("ask", "review", "implement"):
                    for child_mode in ("ask", "review", "implement"):
                        tasks = task_chain(depth, mode=parent_mode)
                        tasks[-1]["mode"] = child_mode
                        for task in tasks[1:-1]:
                            task.update(status="completed", lane=COORDINATOR_CLAUDE)
                        with self.subTest(multiple=multiple, depth=depth,
                                          parent=parent_mode, child=child_mode):
                            calls, sleeps, _, errors = self.watch(
                                tasks, multiple=multiple, refusal=(SLOT_REFUSAL,))
                            self.assertEqual(calls, [task["task_id"] for task in reversed(tasks)])
                            self.assertEqual(sleeps, [])
                            self.assertNotIn("write scope", errors)

    def test_terminal_targets_and_questions_return_without_reading_ancestors(self):
        for multiple in (False, True):
            for status, code in (("completed", 0), ("failed", 1), ("cancelled", 1), ("waiting", 2)):
                tasks = task_chain(3)
                tasks[-1]["status"] = status
                if status == "waiting":
                    tasks[-1]["questions"] = [dict(question_id="q-one", kind="clarification",
                                                  text="Which file?", answer=None)]
                with self.subTest(multiple=multiple, status=status):
                    calls, sleeps, output, _ = self.watch(tasks, multiple=multiple, code=code)
                    self.assertEqual(calls, [tasks[-1]["task_id"]])
                    self.assertEqual(sleeps, [])
                    if status == "waiting":
                        self.assertIn("alink answer task-3 q-one 'ANSWER'", output)

    def test_scope_conflict_survives_completed_intermediate_on_other_lane(self):
        for multiple in (False, True):
            tasks = task_chain(3, mode="implement", scope=["src"])
            tasks[1].update(status="completed", lane=COORDINATOR_CLAUDE)
            tasks[-1].update(mode="implement", lane=LINUX_CODEX)
            with self.subTest(multiple=multiple):
                _, _, _, errors = self.watch(tasks, multiple=multiple, refusal=("write scope",))
                self.assertNotIn("provider slot", errors)

    def test_wait_refusal_reason_uses_recorded_lanes_with_a_different_client_default(self):
        for multiple in (False, True):
            for lane, reason, other_reason in (
                (MAC_CODEX, SLOT_REFUSAL, "write scope"),
                (LINUX_CODEX, "write scope", "provider slot"),
            ):
                tasks = task_chain(2, lane=lane, mode="implement", scope=["src"])
                tasks[-1].update(lane=lane, mode="implement")
                with self.subTest(multiple=multiple, lane=lane), \
                     patch.object(self.module, "CODEX_HOST", CODEX_LINUX):
                    _, sleeps, _, errors = self.watch(tasks, multiple=multiple, refusal=(reason,))
                    self.assertEqual(sleeps, [])
                    self.assertNotIn(other_reason, errors)

    def test_unrelated_and_disjoint_other_lane_tasks_may_wait(self):
        for multiple in (False, True):
            for unrelated in (False, True):
                tasks = task_chain(3, mode="implement")
                if unrelated:
                    tasks[0]["task_id"] = "task-unrelated"
                    tasks[1]["parent_task_id"] = "task-unrelated"
                else:
                    tasks[-1].update(lane=COORDINATOR_CLAUDE, mode="implement")
                target_id = tasks[-1]["task_id"]
                def finish(summaries, count):
                    summaries[target_id]["status"] = "completed"
                with self.subTest(multiple=multiple, unrelated=unrelated):
                    calls, sleeps, _, _ = self.watch(tasks, multiple=multiple, on_sleep=finish)
                    self.assertEqual(sleeps, [5])
                    self.assertEqual(calls[-1], target_id)
                    if unrelated:
                        self.assertNotIn("task-root", calls)

    def test_unprovable_ancestry_is_bounded_and_not_reported_as_deadlock(self):
        for multiple in (False, True):
            for kind in ("cycle", "missing", "denied", "too-deep", "bad-id",
                         "missing-target-link", "missing-ancestor-link"):
                tasks = task_chain(MAX_DELEGATION_DEPTH + 1 if kind == "too-deep" else 3)
                read_errors = None
                if kind == "cycle":
                    tasks[1]["parent_task_id"] = tasks[-1]["task_id"]
                elif kind == "missing":
                    tasks[1]["parent_task_id"] = "task-missing"
                elif kind == "denied":
                    read_errors = {tasks[1]["task_id"]: 77}
                elif kind == "bad-id":
                    tasks[1]["parent_task_id"] = []
                elif kind == "missing-target-link":
                    del tasks[-1]["parent_task_id"]
                elif kind == "missing-ancestor-link":
                    del tasks[1]["parent_task_id"]
                with self.subTest(multiple=multiple, kind=kind):
                    calls, sleeps, _, errors = self.watch(
                        tasks, multiple=multiple, read_errors=read_errors,
                        refusal=("ancestry", "not proven"))
                    self.assertEqual(sleeps, [])
                    self.assertLessEqual(len(calls), MAX_DELEGATION_DEPTH + 1)
                    self.assertEqual(len(calls), len(set(calls)))
                    self.assertNotIn("deadlock", errors)
                    self.assertNotIn("holds", errors)

    def test_watch_any_checks_later_target_and_shares_ancestor_reads(self):
        tasks = task_chain(3)
        tasks[-1]["lane"] = COORDINATOR_CLAUDE
        tasks.append({**tasks[-1], "task_id": "task-second", "lane": MAC_CODEX})
        calls, sleeps, _, _ = self.watch(
            tasks, multiple=True, targets=["task-3", "task-second"], refusal=(SLOT_REFUSAL,))
        self.assertEqual(calls, ["task-3", "task-2", "task-1", "task-root", "task-second"])
        self.assertEqual(sleeps, [])

    def test_single_watch_rechecks_resource_before_later_sleep(self):
        tasks = task_chain(2, status="prepared")
        def activate_parent(summaries, count):
            summaries["task-root"]["status"] = "running"
        calls, sleeps, _, _ = self.watch(
            tasks, multiple=False, on_sleep=activate_parent, refusal=(SLOT_REFUSAL,))
        self.assertEqual(sleeps, [5])
        self.assertEqual(calls.count("task-root"), 2)

    def test_watch_any_cache_is_refreshed_before_next_sleep(self):
        tasks = task_chain(3, status="prepared")
        tasks.append({**tasks[-1], "task_id": "task-second"})
        def activate_parent(summaries, count):
            summaries["task-root"]["status"] = "running"
        calls, sleeps, _, _ = self.watch(
            tasks, multiple=True, targets=["task-3", "task-second"],
            on_sleep=activate_parent, refusal=(SLOT_REFUSAL,))
        self.assertEqual(sleeps, [5])
        self.assertEqual(calls.count("task-root"), 2)
        self.assertEqual(calls.count("task-1"), 2)

    def test_ready_status_change_is_returned_before_wait_guard(self):
        tasks = task_chain(2, status="prepared")
        def progress(summaries, count):
            summaries["task-root"]["status"] = "running"
            summaries["task-2"]["status"] = "running"
        calls, sleeps, _, _ = self.watch(tasks, multiple=True, code=3, on_sleep=progress)
        self.assertEqual(sleeps, [5])
        self.assertEqual(calls.count("task-root"), 1)
