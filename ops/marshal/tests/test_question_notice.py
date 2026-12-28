"""Operator guidance for clarification and immutable scope requests."""

import shlex
import unittest

from fleet_marshal.cli import build_parser
from fleet_marshal.question_notice import open_questions, question_notice


class QuestionNoticeTests(unittest.TestCase):
    task = {"task_id": "task-test", "status": "waiting"}
    question = {"question_id": "q-0123456789abcdef", "kind": "clarification", "text": "Какой отчёт нужен?"}

    def test_clarification_shows_a_parseable_answer_for_the_exact_question(self):
        for all_mine in (False, True):
            with self.subTest(all_mine=all_mine):
                prefix, command = question_notice(self.task, self.question, all_mine=all_mine).split(" — ", 1)
                self.assertEqual(prefix, "ждёт ответа: q-0123456789abcdef")
                cli, *args = shlex.split(command)
                self.assertEqual(cli, "alink")
                parsed = build_parser().parse_args(args)
                self.assertEqual((parsed.group, parsed.task_id, parsed.question, parsed.all_mine),
                                 ("answer", self.task["task_id"], self.question["question_id"], all_mine))

    def test_scope_request_points_to_a_new_task_with_its_own_scope(self):
        for question in (
            {**self.question, "kind": "expansion_request", "text": "May I also edit tools/check.py?"},
            {**self.question, "text": "Можно ли создать новую папку tools/demo вне текущего scope?"},
            {**self.question, "text": "Можно создать `$(id)` за пределами `--scope docs`?"},
            {**self.question, "text": "May I create a folder outside of the approved scope?"},
            {**self.question, "text": "Can we add tools/demo to the scope?"},
            {**self.question, "text": "Нужно расширить scope, можно?"},
        ):
            with self.subTest(question=question):
                notice = question_notice(self.task, question, all_mine=True)
                self.assertIn(self.question["question_id"], notice)
                self.assertIn("только новой задачей", notice)
                self.assertIn("новую задачу ставит владелец", notice)
                self.assertNotIn("alink answer", notice)
                _, command = notice.rsplit(" — ", 1)
                self.assertEqual(shlex.split(command), [
                    "alink", "delegate", "codex", "ОПИСАНИЕ ЗАДАЧИ", "--scope", "path/to/needed-directory",
                ])

    def test_an_incidental_mention_of_scope_preserves_the_answer_command(self):
        question = {**self.question, "text": "This report is outside scope. Which current report should I use?"}
        self.assertIn("alink answer", question_notice(self.task, question))

    def test_answered_and_historical_questions_are_excluded(self):
        pending = {**self.question, "answer": None}
        answered = {**self.question, "question_id": "q-answered", "answer": "Use report A"}
        task = {**self.task, "questions": [pending, answered]}
        self.assertEqual(open_questions(task), [pending])
        self.assertEqual(open_questions({**task, "status": "cancelled"}), [])
