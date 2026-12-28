from __future__ import annotations

import datetime as dt
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.errors import AiLinkError, ForbiddenError
from fleet_marshal.owner_client import build_submit_request
from fleet_marshal.handoff import Bundle, Checkpoint, build_handoff_archive
from fleet_marshal.owner_protocol import (
    OwnerProtocolError,
    build_request,
    build_response,
    decode_request,
    decode_response,
    encode_request,
    encode_response,
    load_owner_key,
    read_request,
)
from fleet_marshal.util import canonical_json, sha256


KEY = b"owner-test-key-32-bytes-minimum-value"
TASK = "task-12345678-1234-4234-8234-123456789abc"
PACKET = "a" * 64


def source_report() -> dict:
    return {
        "ok": True,
        "host": "node-a",
        "checked_at": "2026-08-12T12:00:00Z",
        "checks": [],
        "facts": {
            "repo": "demo-repo",
            "base_sha": "1" * 40,
            "canonical_remote": "github.com/example-org/demo",
            "base_sha_present": True,
            "worktree_dirty": False,
        },
    }


def draft() -> dict:
    return {
        "repo": "demo-repo",
        "base_sha": "1" * 40,
        "source_host": "node-a",
        "target_host": COORDINATOR,
        "target_agent": "claude",
        "mode": "review",
        "prompt": "review this",
    }


class OwnerProtocolTests(unittest.TestCase):
    def test_accept_result_requires_exact_signed_binding(self):
        binding = {"task_id": TASK, "result_id": "r-12345678-123456789abcdef0"}
        request = build_request("accept_result", args=binding)
        self.assertEqual(decode_request(encode_request(request, KEY), KEY), request)
        for malformed in ({"task_id": TASK}, {**binding, "result_id": "latest"},
                          {**binding, "delete": True}):
            with self.assertRaises(AiLinkError):
                build_request("accept_result", args=malformed)

    def test_artifact_range_is_signed_and_pair_validated(self):
        args = {"task_id": TASK, "result_id": "r-12345678-123456789abcdef0",
                "path": "cover.png", "offset": 100 * 1024 * 1024, "length": 4 * 1024 * 1024}
        request = build_request("artifact", args=args)
        self.assertEqual(decode_request(encode_request(request, KEY), KEY), request)
        for changed in ({"offset": -1}, {"offset": True}, {"length": 0},
                        {"length": True}, {"length": 4 * 1024 * 1024 + 1}):
            with self.subTest(changed=changed), self.assertRaises(AiLinkError):
                build_request("artifact", args={**args, **changed})
        for missing in ("offset", "length"):
            with self.assertRaises(AiLinkError):
                build_request("artifact", args={k: v for k, v in args.items() if k != missing})

    def test_signed_request_and_response_round_trip(self) -> None:
        request = build_request("ping")
        self.assertEqual(decode_request(encode_request(request, KEY), KEY), request)
        response = build_response(request.request_id, ok=True, body=b'{"pong":true}')
        self.assertEqual(decode_response(encode_response(response, KEY), KEY), response)

    def test_key_loader_refuses_permissions_links_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "key"
            key.write_bytes(KEY)
            key.chmod(0o600)
            self.assertEqual(load_owner_key(key), KEY)
            key.chmod(0o640)
            with self.assertRaisesRegex(AiLinkError, "another user"):
                load_owner_key(key)
            key.chmod(0o600)
            alias = root / "alias"
            os.link(key, alias)
            with self.assertRaisesRegex(AiLinkError, "hard link"):
                load_owner_key(key)
            alias.unlink()
            key.write_bytes(b"x" * 4097)
            with self.assertRaisesRegex(AiLinkError, "size bound"):
                load_owner_key(key)

    def test_tampered_header_and_body_are_refused(self) -> None:
        request = build_submit_request(draft(), source_report(), dedupe_key="once")
        frame = encode_request(request, KEY)
        header, body = frame.split(b"\n", 1)
        value = json.loads(header)
        value["args"]["dedupe_key"] = "other"
        with self.assertRaises(ForbiddenError):
            decode_request(canonical_json(value) + b"\n" + body, KEY)
        with self.assertRaises(OwnerProtocolError):
            decode_request(header + b"\n" + body[:-1] + b"x", KEY)

    def test_noncanonical_truncated_and_trailing_frames_are_refused(self) -> None:
        request = build_request("ping")
        frame = encode_request(request, KEY)
        header, body = frame.split(b"\n", 1)
        with self.assertRaises(AiLinkError):
            decode_request(b" " + header + b"\n" + body, KEY)
        with self.assertRaises(AiLinkError):
            read_request(io.BytesIO(frame[:-1]), KEY)
        with self.assertRaises(AiLinkError):
            read_request(io.BytesIO(frame + b"x"), KEY)

    def test_expiry_is_enforced_but_receipt_decode_can_be_explicit(self) -> None:
        issued = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=10)).isoformat()
        request = build_request("ping", issued_at=issued, ttl_seconds=60)
        frame = encode_request(request, KEY)
        with self.assertRaisesRegex(AiLinkError, "expired"):
            decode_request(frame, KEY)
        self.assertEqual(decode_request(frame, KEY, allow_expired=True).request_id, request.request_id)

    def test_answer_is_bound_to_question_packet_and_cas_state(self) -> None:
        args = {
            "task_id": TASK,
            "packet_sha256": PACKET,
            "expected_seq": 7,
            "expected_status": "waiting",
            "question_id": "q-0123456789abcdef",
            "text": "Option B",
        }
        build_request("answer", args)
        for field in ("question_id", "packet_sha256", "expected_seq", "expected_status"):
            broken = dict(args)
            broken.pop(field)
            with self.assertRaises(AiLinkError, msg=field):
                build_request("answer", broken)

    def test_cancel_accepts_preserved_finalization_state(self) -> None:
        request = build_request(
            "cancel",
            {
                "task_id": TASK,
                "packet_sha256": PACKET,
                "expected_seq": 11,
                "expected_status": "needs_finalize",
                "reason": "owner stopped the preserved finalizer",
            },
        )
        self.assertEqual(request.args["expected_status"], "needs_finalize")

    def test_children_is_a_bounded_owner_read(self) -> None:
        request = build_request(
            "children", {"task_id": TASK, "recursive": True}
        )
        self.assertEqual(request.operation, "children")
        with self.assertRaisesRegex(AiLinkError, "recursive"):
            build_request("children", {"task_id": TASK, "recursive": "yes"})
        with self.assertRaises(AiLinkError):
            build_request(
                "children",
                {"task_id": TASK, "recursive": False, "global_mutation": True},
            )

    def test_handoff_archive_is_bound_to_task_packet_and_revisions(self) -> None:
        checkpoint = Checkpoint(
            goal="continue",
            done="prepared",
            remaining="implement",
            next_step="run tests",
            repo="demo-repo",
            base_sha="1" * 40,
            head_sha="2" * 40,
            branch="feature/local",
        )
        archive = build_handoff_archive(
            task_id=TASK, checkpoint=checkpoint, bundle=Bundle(base_sha="1" * 40)
        )
        body = archive.data
        args = {
            "task_id": TASK,
            "packet_sha256": PACKET,
            "expected_seq": 3,
            "expected_status": "prepared",
            "blob_sha256": sha256(body),
            "bundle_sha256": archive.bundle_sha256,
            "tree_sha256": archive.tree_sha256,
            "base_sha": "1" * 40,
            "checkpoint_sha256": archive.checkpoint_sha256,
            "source_head_sha": "2" * 40,
            "source_branch": "feature/local",
            "repository": "demo-repo",
        }
        build_request(
            "upload_handoff",
            args,
            body=body,
            content_type="application/vnd.ai-link.handoff+json",
        )
        wrong_repository = dict(args)
        wrong_repository["repository"] = "other-repo"
        with self.assertRaisesRegex(AiLinkError, "source identity"):
            build_request(
                "upload_handoff",
                wrong_repository,
                body=body,
                content_type="application/vnd.ai-link.handoff+json",
            )
        broken = dict(args)
        broken.pop("packet_sha256")
        with self.assertRaises(AiLinkError):
            build_request(
                "upload_handoff",
                broken,
                body=body,
                content_type="application/vnd.ai-link.handoff+json",
            )

    def test_source_preflight_cannot_claim_to_be_target_preflight(self) -> None:
        build_submit_request(draft(), source_report(), dedupe_key=None)
        wrong = source_report()
        wrong["host"] = COORDINATOR
        with self.assertRaisesRegex(AiLinkError, "source preflight host"):
            build_submit_request(draft(), wrong, dedupe_key=None)
        report = source_report()
        report["ok"] = False
        with self.assertRaisesRegex(AiLinkError, "not a successful"):
            build_submit_request(draft(), report, dedupe_key=None)

    def test_receiver_accepts_secret_shaped_fixture_in_handoff(self) -> None:
        secret = b"API_KEY=abcdefghijklmnop"
        checkpoint = Checkpoint(
            goal="continue",
            done="prepared",
            remaining="implement",
            next_step="work",
            repo="demo-repo",
            base_sha="1" * 40,
            head_sha="2" * 40,
            branch="feature/local",
        )
        archive = build_handoff_archive(
            task_id=TASK,
            checkpoint=checkpoint,
            bundle=Bundle(
                base_sha="1" * 40,
                untracked=[
                    {
                        "path": "notes.txt",
                        "sha256": sha256(secret),
                        "bytes": len(secret),
                        "data": secret,
                    }
                ],
            ),
        )
        with self.subTest(policy="owner-disabled-content-scanning"):
            build_request(
                "upload_handoff",
                {
                    "task_id": TASK,
                    "packet_sha256": PACKET,
                    "expected_seq": 3,
                    "expected_status": "prepared",
                    "blob_sha256": archive.blob_sha256,
                    "bundle_sha256": archive.bundle_sha256,
                    "tree_sha256": archive.tree_sha256,
                    "base_sha": "1" * 40,
                    "checkpoint_sha256": archive.checkpoint_sha256,
                    "source_head_sha": "2" * 40,
                    "source_branch": "feature/local",
                    "repository": "demo-repo",
                },
                body=archive.data,
                content_type="application/vnd.ai-link.handoff+json",
            )

    def test_submit_envelope_rejects_unhashed_evidence(self) -> None:
        report = source_report()
        envelope = {
            "schema_version": 1,
            "draft": draft(),
            "source_preflight": {
                "stage": "source",
                "report": report,
                "report_sha256": "0" * 64,
            },
        }
        body = canonical_json(envelope)
        with self.assertRaisesRegex(AiLinkError, "report hash"):
            build_request(
                "submit_draft",
                {
                    "draft_sha256": sha256(body),
                    "dedupe_key": None,
                    "run_when_preflight_passes": False,
                    "delegate_authorize": False,
                },
                body=body,
                content_type="application/json",
            )

    def test_submit_envelope_rejects_unknown_signed_draft_fields(self) -> None:
        value = draft()
        value["future_authority_bypass"] = True
        with self.assertRaisesRegex(AiLinkError, "unknown fields"):
            build_submit_request(value, source_report(), dedupe_key=None)

    def test_execution_profile_is_bounded_fixed_signed_vocabulary(self) -> None:
        explicit = draft()
        explicit["execution_profile"] = "packet-review"
        request = build_submit_request(explicit, source_report(), dedupe_key=None)
        self.assertEqual(
            json.loads(request.body)["draft"]["execution_profile"],
            "packet-review",
        )

        for invalid in ("raw", "future-profile", "x" * 65, 7):
            with self.subTest(profile=invalid):
                malformed = draft()
                malformed["execution_profile"] = invalid
                with self.assertRaises(AiLinkError):
                    build_submit_request(
                        malformed,
                        source_report(),
                        dedupe_key=None,
                    )

        wrong_mode = draft()
        wrong_mode["mode"] = "build"
        wrong_mode["execution_profile"] = "investigate-readonly"
        with self.assertRaisesRegex(AiLinkError, "requires ask or review"):
            build_submit_request(wrong_mode, source_report(), dedupe_key=None)

    def test_execution_profile_is_bound_by_body_hash_and_request_signature(self) -> None:
        request_id = "req-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        packet = draft()
        packet["execution_profile"] = "packet-review"
        investigate = draft()
        investigate["execution_profile"] = "investigate-readonly"
        with patch(
            "fleet_marshal.owner_protocol.now_iso",
            return_value="2026-08-22T00:00:00Z",
        ):
            first = build_submit_request(
                packet,
                source_report(),
                dedupe_key="same-intent",
                request_id=request_id,
            )
            second = build_submit_request(
                investigate,
                source_report(),
                dedupe_key="same-intent",
                request_id=request_id,
            )
        self.assertNotEqual(first.body_spec.sha256, second.body_spec.sha256)
        self.assertNotEqual(first.fingerprint(KEY), second.fingerprint(KEY))

        tampered = json.loads(first.body)
        tampered["draft"]["execution_profile"] = "investigate-readonly"
        with self.assertRaisesRegex(AiLinkError, "draft_sha256 does not match"):
            build_request(
                "submit_draft",
                first.args,
                body=canonical_json(tampered),
                content_type="application/json",
                request_id=first.request_id,
            )

    def test_exact_codex_model_is_bound_by_the_owner_signature(self):
        value = {**draft(), "target_agent": "codex", "target_host": CODEX_MAC,
                 "execution_profile": "codex-investigate-v1", "scope": ["src"],
                 "model": "gpt-6.10-nova"}
        request = build_submit_request(value, source_report(), dedupe_key=None)
        signed = encode_request(request, KEY)
        self.assertEqual(decode_request(signed, KEY), request)
        self.assertIn(b"gpt-6.10-nova", signed)
        with self.assertRaises(AiLinkError):
            decode_request(signed.replace(b"gpt-6.10-nova", b"gpt-6.11-nova"), KEY)

    def test_legacy_draft_without_execution_profile_keeps_packet_review_meaning(self) -> None:
        request = build_submit_request(draft(), source_report(), dedupe_key=None)
        self.assertNotIn("execution_profile", json.loads(request.body)["draft"])

    def test_optional_test_policy_is_bound_to_the_signed_implement_draft(self):
        value = {**draft(), "mode": "implement", "target_agent": "codex", "target_host": CODEX_MAC}
        request = build_submit_request(value, source_report(), dedupe_key=None)
        targeted = build_submit_request(
            {**value, "test_policy": "targeted-v1"}, source_report(),
            dedupe_key=None, request_id=request.request_id,
        )
        self.assertNotIn("test_policy", json.loads(request.body)["draft"])
        self.assertEqual(json.loads(targeted.body)["draft"]["test_policy"], "targeted-v1")
        self.assertNotEqual(targeted.body_spec.sha256, request.body_spec.sha256)
        self.assertNotEqual(targeted.fingerprint(KEY), request.fingerprint(KEY))
        self.assertEqual(decode_request(encode_request(targeted, KEY), KEY), targeted)

        for changed in (
            {"test_policy": None},
            {"test_policy": "targeted-v2"},
            {"mode": "ask"},
            {"mode": "review"},
            {"mode": "build"},
            {"execution_profile": "spark-apply-v1"},
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(AiLinkError, "test_policy"):
                build_submit_request(
                    {**value, "test_policy": "targeted-v1", **changed},
                    source_report(), dedupe_key=None,
                )

    def test_run_authorization_is_an_exact_signed_submit_field(self) -> None:
        plain = build_submit_request(
            draft(), source_report(), dedupe_key=None,
            request_id="req-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            run_when_preflight_passes=False,
        )
        authorized = build_submit_request(
            draft(), source_report(), dedupe_key=None,
            request_id=plain.request_id,
            run_when_preflight_passes=True,
        )
        self.assertNotEqual(plain.args, authorized.args)
        self.assertNotEqual(plain.fingerprint(KEY), authorized.fingerprint(KEY))
        self.assertFalse(plain.args["run_when_preflight_passes"])
        self.assertFalse(plain.args["delegate_authorize"])
        self.assertTrue(authorized.args["run_when_preflight_passes"])
        self.assertFalse(authorized.args["delegate_authorize"])

        malformed = dict(authorized.args)
        malformed["run_when_preflight_passes"] = 1
        with self.assertRaisesRegex(AiLinkError, "must be boolean"):
            build_request(
                "submit_draft",
                malformed,
                body=authorized.body,
                content_type="application/json",
                request_id=authorized.request_id,
            )

    def test_owner_protocol_knows_every_non_terminal_ledger_state(self) -> None:
        """Keep owner requests valid for every state the ledger can produce."""
        from fleet_marshal import events
        from fleet_marshal.owner_protocol import ACTIVE_STATUSES, KNOWN_STATUSES

        self.assertEqual(ACTIVE_STATUSES, events.ACTIVE_STATES)
        self.assertEqual(KNOWN_STATUSES, frozenset(events.STATES))
        for status in ("cancelling", "REMOTE_TERMINAL_TRANSFER_PENDING"):
            with self.subTest(status=status):
                self.assertIn(status, ACTIVE_STATUSES)

    def test_cancel_is_accepted_for_a_parked_or_cancelling_task(self) -> None:
        for status in ("cancelling", "REMOTE_TERMINAL_TRANSFER_PENDING"):
            with self.subTest(status=status):
                request = build_request(
                    "cancel",
                    {
                        "task_id": "task-11111111-1111-4111-8111-111111111111",
                        "packet_sha256": "a" * 64,
                        "expected_seq": 3207,
                        "expected_status": status,
                        "reason": "owner cancel of a stuck task",
                    },
                )
                self.assertEqual(request.args["expected_status"], status)

    def test_owner_can_close_a_task_whose_provider_never_confirms(self) -> None:
        """An owner can finish cancellation even when the provider is unreachable."""
        from fleet_marshal import events

        spec = events.EVENT_SPECS["task_cancelled"]
        self.assertIn("cancelling", spec.sources)
        self.assertIn("REMOTE_TERMINAL_TRANSFER_PENDING", spec.sources)
        for leased in ("claimed", "running", "needs_finalize"):
            with self.subTest(leased=leased):
                self.assertNotIn(leased, spec.sources)

    def test_legacy_submit_frame_without_delegate_field_remains_valid(self) -> None:
        request = build_submit_request(draft(), source_report(), dedupe_key=None)
        legacy_args = dict(request.args)
        legacy_args.pop("delegate_authorize")
        legacy = build_request(
            "submit_draft",
            legacy_args,
            body=request.body,
            content_type="application/json",
        )
        self.assertNotIn("delegate_authorize", legacy.args)


if __name__ == "__main__":
    unittest.main()
