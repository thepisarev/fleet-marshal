"""Opt-in real Codex transport test, isolated files and simulated coordinator."""
import io
import contextlib
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from fleet_marshal import live_supervisor as live


class Coordinator:
    def __init__(self):
        self.questions = []
        self.acknowledged = []
        self.threads = set()
        self.turns = set()

    def call(self, method, value):
        assert method == "provider_live"
        self.threads.add(value["thread_id"])
        self.turns.add(value["turn_id"])
        self.questions.extend(q for q in value.get("questions", []) if q not in self.questions)
        self.acknowledged.extend(value.get("answer_ids", []))
        return {"inputs": [], "answers": [
            {"question_id": q["question_id"], "text": "Use BLUE. Finish the test, no further question."}
            for q in value.get("questions", [])]}


def run(model):
    task = "task-11111111-2222-4333-8444-555555555555"
    with tempfile.TemporaryDirectory(prefix="ai-link-two-way-") as directory:
        root = Path(directory)
        (root / "acceptance.json").write_text('{"attempt":1}')
        template = {"schema_version": 2, "task_id": task, "packet_sha256": "a"*64,
                    "generation": 1, "status": "question", "commit": None, "branch": None,
                    "diff_sha256": None, "report": "Need color", "questions": [
                        {"kind": "clarification", "text": "Which color?"}],
                    "worker_receipts": [], "exit_code": 0}
        prompt = (
            "Isolated protocol test, no repository, no network. First create draft.txt containing DRAFT. "
            "Then create .ai-link/result.json exactly as below and end this turn saying you need a color. "
            "Do not choose a color yet. When the next turn supplies a color, preserve draft.txt and "
            "create answer.txt with that color. Replace result.json with the same object but status completed, "
            "questions [], report Done. End without further tools.\n" + json.dumps(template))
        coordinator = Coordinator()
        with patch.object(live, "AgentClient", return_value=coordinator), \
             patch.object(live, "installed_advisor_policy", return_value=None), \
             patch.object(live.sys, "stdin", io.StringIO(prompt)), contextlib.redirect_stdout(io.StringIO()):
            rc = live.run(str(Path.home()/".local/bin/codex"), directory, "workspace-write",
                          model, str(root/"final.txt"), task, str(root/"relay.sock"), "false")
        assert rc == 0
        assert len(coordinator.threads) == 1 and len(coordinator.turns) == 2
        assert len(coordinator.questions) == 1 and coordinator.acknowledged
        assert "DRAFT" in (root/"draft.txt").read_text()
        assert "BLUE" in (root/"answer.txt").read_text()
        print(json.dumps({"model": model, "same_thread": True, "two_turns": True,
                          "question_returned": True, "answer_acknowledged": True,
                          "draft_preserved": True}), flush=True)


if __name__ == "__main__":
    run(sys.argv[1])
