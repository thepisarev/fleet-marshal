"""Dot worker tests with the message shape returned by ChatGPT."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from fleet_marshal import dot_worker as worker
from fleet_marshal.dot import send_payload


TASK = "task-11111111-1111-4111-8111-111111111111"
REQUEST = TASK.removeprefix("task-")
ROOM = "~room/+="
MESSAGE = "a" * 118 + "=/+~"
OWNER = "b" * 205 + "=/+~"
AGENT = "c" * 205 + "=/+~"
SENT_AT = "2026-12-10T17:09:20.123456Z"
REPLY_AT = "2026-12-10T17:09:20.123457Z"


def history_message(message_id, author, text, *, timestamp=SENT_AT, reply_to=None,
                    request_id=None, role="user"):
    return {
        "id": message_id,
        "created_at": timestamp,
        "updated_at": timestamp,
        "role": role,
        "account_user_id": author,
        "content": {"text": text},
        "message_metadata": {},
        "reactions": {},
        "reply_to": reply_to,
        "deleted_at": None,
        "inspector_url": None,
        "request_id": request_id,
        "preview": text[:100],
    }


def history(*items, next_cursor=None):
    return {"items": list(items), "prev_cursor": None, "next_cursor": next_cursor}


class DotWorkerTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "dot" / f"{REQUEST}.json"
        self.payload = send_payload({
            "task_id": TASK,
            "repo": "example-repo",
            "dot_session": "1234abcd",
            "prompt": "Запрос Маршала",
            "dot_approval_mode": "reference",
            "dot_reply_to": None,
        })
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.text = json.loads(self.payload)["text"]
        self.record = {
            "project": "example-repo", "payload_sha256": self.digest,
            "room": ROOM, "account_digest": "1" * 64,
        }
        self.client = Mock(spec=worker.Client)
        self.client.primary.return_value = (ROOM, self.record["account_digest"])

    def run_worker(self, verb):
        payload = self.payload if verb == "dot-send" else b""
        with patch.object(worker, "Client", return_value=self.client), patch.object(worker, "codex_version"):
            return worker.run(verb, self.root, "codex", self.record["project"], TASK,
                              self.digest, payload)

    def test_minimal_post_confirms_send_and_poll_resolves_author(self):
        def post(method, record, *, body, before_request):
            self.assertEqual(method, "POST")
            before_request()
            self.assertEqual(json.loads(self.path.read_bytes())["room"], ROOM)
            self.assertEqual(body["content"]["text"], self.text)
            return {"id": MESSAGE, "created_at": SENT_AT, "request_id": None}

        self.client.messages.side_effect = post
        self.assertEqual(self.run_worker("dot-send"), {"state": "sent"})
        sent = json.loads(self.path.read_bytes())["sent"]
        self.assertEqual(sent["id"], MESSAGE)

        self.client.messages.side_effect = [
            history(history_message(MESSAGE, OWNER, self.text)),
            history(history_message("agent=/+~", AGENT, "Ответ агента", timestamp=REPLY_AT)),
        ]
        self.assertEqual(self.run_worker("dot-poll"), {"state": "reply", "text": "Ответ агента"})
        self.assertEqual(json.loads(self.path.read_bytes())["sent"]["account_user_id"], OWNER)

    def test_legacy_journal_recovers_exact_text_and_picks_the_linked_reply(self):
        self.path.parent.mkdir(mode=0o700)
        worker.save_record(self.path, self.record)
        self.client.messages.side_effect = [
            history(
                history_message("other-request", OWNER, self.text, request_id="other"),
                history_message("no-author", "", self.text),
                history_message("different-text", OWNER, self.text.replace("Запрос", "Вопрос")),
                history_message(MESSAGE, OWNER, self.text),
            ),
            history(
                history_message("wrong-thread", AGENT, "Другой ответ", timestamp=REPLY_AT,
                                reply_to={"message_id": "another=/+~"}),
                history_message("owner", OWNER, "Следующий вопрос", timestamp=REPLY_AT),
                history_message("direct", AGENT, "Ответ агента", timestamp=REPLY_AT, role="assistant",
                                reply_to={"message_id": MESSAGE}),
            ),
        ]
        self.assertEqual(self.run_worker("dot-poll"), {"state": "reply", "text": "Ответ агента"})
        self.assertEqual(json.loads(self.path.read_bytes())["sent"]["id"], MESSAGE)
        self.assertEqual([call.args[0] for call in self.client.messages.call_args_list], ["GET", "GET"])
        self.assertEqual(self.client.messages.call_args.kwargs["after"], MESSAGE)

    def test_text_match_prefers_the_earliest_copy_over_a_later_verbatim_quote(self):
        self.path.parent.mkdir(mode=0o700)
        worker.save_record(self.path, self.record)
        # Newest first: Dot quoted the whole framed request after it arrived.
        self.client.messages.side_effect = [
            history(history_message("quote", AGENT, self.text, timestamp=REPLY_AT),
                    history_message(MESSAGE, OWNER, self.text)),
            history(),
        ]
        self.assertEqual(self.run_worker("dot-poll")["state"], "sent")
        sent = json.loads(self.path.read_bytes())["sent"]
        self.assertEqual((sent["id"], sent["account_user_id"]), (MESSAGE, OWNER))

    def test_ambiguous_post_recovers_without_posting_again(self):
        self.payload = json.dumps({"text": self.text, "reply_to": MESSAGE}).encode("utf-8")
        self.digest = hashlib.sha256(self.payload).hexdigest()

        def interrupted_post(method, record, *, body, before_request):
            self.assertEqual(body["reply_to"], {"message_id": MESSAGE})
            before_request()
            self.assertNotIn("text", json.loads(self.path.read_bytes()))
            self.client.messages.side_effect = None
            self.client.messages.return_value = history(history_message(MESSAGE, OWNER, self.text))
            raise worker.Retry()

        self.client.messages.side_effect = interrupted_post
        self.assertEqual(self.run_worker("dot-send"), {"state": "sent"})
        self.assertEqual(self.run_worker("dot-send"), {"state": "sent"})
        self.assertEqual([call.args[0] for call in self.client.messages.call_args_list], ["POST", "GET"])

    def test_post_requires_id_and_zoned_timestamp_and_rejects_a_foreign_request(self):
        valid = {"id": MESSAGE, "created_at": SENT_AT}
        self.assertEqual(worker.own_message(valid, REQUEST), valid)
        for invalid in (
            {"created_at": SENT_AT},
            {"id": MESSAGE},
            {**valid, "created_at": SENT_AT.removesuffix("Z")},
            {**valid, "request_id": "other"},
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(worker.DotError, worker.PROTOCOL_ERROR):
                worker.own_message(invalid, REQUEST)

    def test_opaque_ids_are_bounded_and_url_encoded(self):
        self.assertEqual(worker.identifier("~" * 1024), "~" * 1024)
        for invalid in ("", "x" * 1025, "a b", "a\nb", "a\x7fb", "a\u200bb"):
            with self.subTest(invalid=invalid), self.assertRaises(worker.DotError):
                worker.identifier(invalid)
        client = worker.Client(self.root / "unused-auth", "1.0")
        with patch.object(client, "request", return_value=(history(), "digest")) as request:
            client.messages("GET", self.record, after=MESSAGE)
        self.assertEqual(
            request.call_args.args[1],
            f"/messaging/rooms/~room%2F%2B%3D/messages?limit={worker.PAGE_SIZE}&after="
            + "a" * 118 + "%3D%2F%2B~",
        )
        with patch.object(client, "request", return_value=(history(), "digest")) as request:
            client.messages("GET", {**self.record, "room": ".."})
        self.assertIn("/rooms/%2E%2E/messages?", request.call_args.args[1])

    def test_unthreaded_reply_with_an_intervening_owner_message_is_ambiguous(self):
        self.path.parent.mkdir(mode=0o700)
        worker.save_record(self.path, {
            **self.record, "sent": {"id": MESSAGE, "created_at": SENT_AT, "account_user_id": OWNER},
        })
        self.client.messages.return_value = history(
            history_message("owner", OWNER, "Следующий вопрос", timestamp=REPLY_AT),
            history_message("other-agent", AGENT, "Неоднозначный ответ", timestamp=REPLY_AT),
        )
        self.assertEqual(self.run_worker("dot-poll"), {"state": "ambiguous"})

    def test_own_lookup_stays_bounded_and_resumes_from_saved_cursor(self):
        self.path.parent.mkdir(mode=0o700)
        worker.save_record(self.path, self.record)
        self.client.messages.side_effect = [
            history(next_cursor=f"page-{page}") for page in range(worker.MAX_PAGES)
        ] + [history()]
        self.assertEqual(self.run_worker("dot-poll"), {"state": "pending"})
        self.assertEqual(self.client.messages.call_count, worker.MAX_PAGES)
        self.assertEqual(self.run_worker("dot-poll"), {"state": "pending"})
        self.assertEqual(self.client.messages.call_args.kwargs["after"], f"page-{worker.MAX_PAGES - 1}")
