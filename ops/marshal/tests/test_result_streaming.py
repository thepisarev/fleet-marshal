import hashlib
import errno
from contextlib import ExitStack
import io
import tempfile
import socket
import threading
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fleet_marshal import cli
from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.blobstore import BlobClient, BlobStore
from .test_owner_blobstore import load_blobd
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.result_transfer import MAX_CHUNK_BYTES, TransferFile, stream_file
from fleet_marshal.util import canonical_json
from .test_pro_start_lifecycle import ProStartLifecycleCase


class EngineSpoolTests(ProStartLifecycleCase):
    def test_live_executor_keeps_only_bounded_alternate_status_frames(self):
        from fleet_marshal.adapters.base import Command, FileOutput, LiveExecutor

        endpoint = self.root / "endpoint"
        endpoint.write_text('#!/bin/sh\nprintf "%s" "$1"\nexit "$2"\n')
        endpoint.chmod(0o700)
        executor = LiveExecutor(binaries={"ai-link-remote": str(endpoint)})
        status = '{"state":"running","poll_protocol_version":1}'
        for code, body, kept in ((69, status, True), (69, status * 4, False),
                                 (65, status, False)):
            with self.subTest(code=code, size=len(body)):
                path = self.root / f"frame-{code}-{len(body)}"
                command = Command("codex-get", ("ai-link-remote", body, str(code)),
                                  stdout_file=FileOutput(path, 1024, alternate_frame=(69, 64)),
                                  allow_nonzero=True)
                result = executor.run(command)
                if kept:
                    self.assertEqual(result.exit_code, 69)
                    self.assertEqual(result.stdout_file.path.read_bytes(), body.encode())
                else:
                    self.assertIsNone(result.stdout_file)
                    self.assertFalse(path.exists())

    def test_frame_receipt_never_deletes_an_external_path(self):
        from fleet_marshal.adapters.base import Command, FileInput
        engine = self.engine()
        external = self.root / "not-owned-by-transfer"
        external.write_bytes(b"verified")
        outcome = CommandOutcome(0, b"", b"", FileInput(external, 8, hashlib.sha256(b"verified").hexdigest()))
        with patch.object(engine, "_run", return_value=outcome):
            result = engine._run_result_frame(object(), Command("fixture", ("fixture",)), bytearray(), bytearray())
        self.assertEqual(result.stdout, b"verified")
        self.assertTrue(external.exists())

    def test_frame_cleanup_error_does_not_mask_executor_error(self):
        from fleet_marshal.adapters import Command
        engine = self.engine()
        with patch.object(engine, "_run", side_effect=ValueError("original error")), \
             patch.object(Path, "unlink", side_effect=OSError(errno.EIO, "cleanup")):
            with self.assertRaisesRegex(ValueError, "original error"):
                engine._run_result_frame(object(), Command("fixture", ("fixture",)), bytearray(), bytearray())

    def test_large_delivery_spool_is_anonymous_while_streaming(self):
        import os
        def anonymous(descriptor, fetch, destination):
            self.assertEqual(os.fstat(destination.fileno()).st_nlink, 0)
            return stream_file(descriptor, fetch, destination)
        with patch("fleet_marshal.engine.stream_file", side_effect=anonymous):
            self.exercise_large_patch(completed=True)

    def test_failed_frame_executor_removes_partial_file(self):
        from fleet_marshal.adapters import Command
        engine = self.engine()
        def partial(command):
            command.stdout_file.path.write_bytes(b"interrupted")
            raise OSError(errno.EIO, "interrupted frame")
        executor = Mock()
        executor.run.side_effect = partial
        with self.assertRaises(OSError):
            engine._run_result_frame(executor, Command("fixture", ("fixture",)), bytearray(), bytearray())
        self.assertEqual(list((engine.store.root / "transfer-spool").iterdir()), [])

    def test_cleanup_storage_failure_does_not_park_completed_result(self):
        engine = self.engine()
        state = SimpleNamespace(task_id="fixture", mode="ask")
        def fail_after_completion(state, plan, executor, memory, spools, receipt, delivery):
            receipt.extend(b"verified")
            raise OSError(errno.ENOSPC, "cleanup request")
        with patch.object(engine, "_drive_with_spools", side_effect=fail_after_completion), \
             patch.object(engine, "task", return_value=SimpleNamespace(status="completed", result={"result_id": "saved"})), \
             patch.object(engine, "_park_terminal_transfer") as park:
            result = engine._drive(state, None, None, None)
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.result_id, "saved")
        park.assert_not_called()

    def test_wrong_identity_is_rejected_before_patch_download(self):
        self.exercise_large_patch(completed=True, invalid_identity=True)

    def test_readonly_result_preserves_unexpected_patch_without_downloading(self):
        self.exercise_large_patch(completed=True, readonly=True)

    def test_insufficient_space_parks_before_reading_patch(self):
        self.exercise_large_patch(completed=True, storage_fault="space")

    def test_chunk_retries_identical_command_only_for_transport_outage(self):
        engine = self.engine()
        command, executor = object(), object()
        for code, diagnostic, retry in (
            (255, b"Connection reset by peer", True),
            (255, b"Permission denied", False),
            (65, b"remote capability refused", False),
            (0, b"", False),
        ):
            with self.subTest(code=code, diagnostic=diagnostic):
                first = CommandOutcome(code, b"bad", diagnostic)
                with patch.object(engine, "_run_result_frame", side_effect=[first, CommandOutcome(0, b"good")]) as run:
                    if retry or code == 0:
                        self.assertEqual(engine._fetch_result_chunk(executor, command, 4), b"good" if retry else b"bad")
                    else:
                        with self.assertRaises(AiLinkError):
                            engine._fetch_result_chunk(executor, command, 4)
                    self.assertEqual(run.call_count, 2 if retry else 1)
                    for call in run.call_args_list:
                        self.assertIs(call.args[1], command)

    def test_chunk_outage_retry_is_bounded(self):
        engine = self.engine()
        with patch.object(engine, "_run_result_frame", return_value=CommandOutcome(255, b"ignored", b"Connection reset")) as run:
            with self.assertRaises(AiLinkError):
                engine._fetch_result_chunk(object(), object(), 4)
            self.assertEqual(run.call_count, 3)

    def test_storage_retry_does_not_hide_permissions_or_unverified_results(self):
        engine = self.engine()
        for code, verified in ((errno.EACCES, True), (errno.ENOSPC, False)):
            with self.subTest(code=code, verified=verified):
                def fail(state, plan, executor, memory, spools, receipt, delivery):
                    if verified:
                        receipt.extend(b"verified")
                    raise OSError(code, "injected")
                with patch.object(engine, "_drive_with_spools", side_effect=fail), \
                     patch.object(engine, "_park_terminal_transfer") as park:
                    with self.assertRaises(OSError):
                        engine._drive(SimpleNamespace(mode="ask"), None, None, None)
                    park.assert_not_called()

    def test_disk_full_spool_retains_attempt_and_retries_only_delivery(self):
        self.exercise_large_patch(completed=True, storage_fault="spool")

    def test_disk_full_local_result_retains_attempt_and_retries_only_delivery(self):
        self.exercise_large_patch(completed=True, storage_fault="local")

    def test_disk_io_cas_retains_attempt_and_retries_only_delivery(self):
        self.exercise_large_patch(completed=True, storage_fault="cas")

    def test_disk_io_cas_artifact_retains_attempt_and_retries_only_delivery(self):
        self.exercise_large_patch(completed=True, storage_fault="cas-artifact")

    def test_large_rejected_patch_is_saved_without_whole_file_memory(self):
        self.exercise_large_patch(completed=False)

    def test_large_successful_patch_is_saved_without_whole_file_memory(self):
        self.exercise_large_patch(completed=True)

    def test_large_patch_ready_between_manifest_and_status_still_streams(self):
        self.exercise_large_patch(completed=True, manifest_race=True)

    def exercise_large_patch(self, *, completed, storage_fault=None, invalid_identity=False, readonly=False, manifest_race=False):
        engine = self.engine()
        if completed:
            cas_root = self.root / "cas"
            daemon = load_blobd().BlobDaemon(BlobStore(cas_root), owner_uid=1001, runner_uid=1002)
            socket_path = self.root / "cas.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(socket_path))
            listener.listen(1)
            listener.settimeout(0.1)
            stop = threading.Event()
            def serve():
                while not stop.is_set():
                    try:
                        connection, _ = listener.accept()
                    except socket.timeout:
                        continue
                    with connection:
                        connection.settimeout(5)
                        daemon.handle(connection, peer_uid=1002)
            worker = threading.Thread(target=serve)
            worker.start()
            def close_server():
                stop.set()
                worker.join(timeout=6)
                listener.close()
                self.assertFalse(worker.is_alive())
            self.addCleanup(close_server)
            engine.results.blob_client = BlobClient(socket_path, timeout=5)
        task = self.codex_task(engine, mode="review" if readonly else "implement")
        engine.claim(MAC_CODEX, task_id=task.task_id)
        block = b"x" * MAX_CHUNK_BYTES
        count = 2 if storage_fault else 17  # Still exceeds the old 64 MiB cap.
        checksum = hashlib.sha256()
        for _ in range(count):
            checksum.update(block)
        patch_size = len(block) * count
        files = {}
        starts = []
        patch_reads = []
        manifest_reads = []
        def handler(command):
            if command.purpose == "codex-health":
                return CommandOutcome(0, b'{"codex_rc":0,"busy":false}')
            if command.purpose == "codex-prepare":
                return CommandOutcome(0, b'{}')
            acceptance = self.acceptance(engine, task)
            if command.purpose == "codex-start":
                starts.append(command)
                return CommandOutcome(0, canonical_json(acceptance))
            if command.purpose == "codex-status":
                return CommandOutcome(0, canonical_json({**acceptance, "state": "done", "running": False}))
            if command.purpose == "codex-get":
                if manifest_race:
                    self.assertIn("manifest", command.argv)
                    manifest_reads.append(command)
                    if len(manifest_reads) == 1:
                        return CommandOutcome(255, b'{"schema_version":', b"connection lost")
                meta = {**acceptance, "state": "failed", "exit_code": 70}
                if completed:
                    current = engine.task(task.task_id)
                    meta.update(state="done", exit_code=0, base=current.packet["base_sha"],
                        base_is_ancestor=True, worktree_dirty=False, commit="b" * 40,
                        branch=current.packet["branch"], branch_matches=True, commit_count=1,
                        single_non_merge_commit=True, exact_base_parent=True, scope_ok=True,
                        scope_violations=[], changed_paths=["image.png"], changed_paths_complete=True,
                        changed_path_count=1, committed_generated_paths=[], recovery_patch_complete=True,
                        finalizer_preserved_patch=True, diff_sha256=checksum.hexdigest())
                if invalid_identity:
                    meta["task_id"] = "task-00000000-0000-4000-8000-000000000000"
                files.update(meta=canonical_json(meta), final=b"saved draft")
                descriptors = [{"name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                               for name, data in files.items()]
                descriptors.append({"name": "patch", "bytes": patch_size, "sha256": checksum.hexdigest()})
                return CommandOutcome(0, canonical_json({"schema_version": 1, "task_id": task.task_id,
                    "attempt": 1, "generation": 1, "packet_sha256": acceptance["payload_sha256"],
                    "remote_state": "done", "files": descriptors}))
            if command.purpose == "codex-result-chunk":
                name, offset, length = command.argv[-3:]
                if name == "patch":
                    patch_reads.append(int(offset))
                return CommandOutcome(0, block[:int(length)] if name == "patch" else files[name][int(offset):int(offset)+int(length)])
            raise AssertionError(command.purpose)
        tracemalloc.start()
        try:
            if storage_fault:
                with ExitStack() as faults:
                    original_park = engine._park_terminal_transfer
                    def park_after_releasing_spool(*args, **kwargs):
                        self.assertEqual(list((engine.store.root / "transfer-spool").glob("result-*")), [])
                        return original_park(*args, **kwargs)
                    faults.enter_context(patch.object(engine, "_park_terminal_transfer", side_effect=park_after_releasing_spool))
                    error = OSError(errno.EIO if storage_fault.startswith("cas") else errno.ENOSPC,
                                    "injected storage failure")
                    if storage_fault == "space":
                        faults.enter_context(patch("fleet_marshal.engine.require_storage_space", side_effect=error))
                    elif storage_fault == "spool":
                        faults.enter_context(patch("fleet_marshal.engine.stream_file", side_effect=error))
                    elif storage_fault == "local":
                        faults.enter_context(patch("fleet_marshal.results._artifact_file", side_effect=error))
                    else:
                        original = daemon.store.put_stream
                        def fail_storage(source, *, expected_sha256, size):
                            if storage_fault == "cas" or expected_sha256 == checksum.hexdigest():
                                raise error
                            return original(source, expected_sha256=expected_sha256, size=size)
                        faults.enter_context(patch.object(daemon.store, "put_stream", side_effect=fail_storage))
                    parked = engine.execute(task.task_id, FakeExecutor(handler=handler))
                self.assertEqual(parked.status, "REMOTE_TERMINAL_TRANSFER_PENDING")
                if storage_fault == "space":
                    self.assertEqual(patch_reads, [])
                self.assertEqual(engine.task(task.task_id).attempt, 1)
                self.assertIsNone(engine.task(task.task_id).failure)
                self.assertEqual(list((engine.store.root / "transfer-spool").glob("result-*")), [])
                outcome = engine.reconcile_terminal_transfer(task.task_id, FakeExecutor(handler=handler))
                self.assertEqual(len(starts), 1, "delivery retry must not restart the provider")
                self.assertEqual(engine.task(task.task_id).attempt, 1)
            else:
                outcome = engine.execute(task.task_id, FakeExecutor(handler=handler))
            if invalid_identity or readonly:
                self.assertEqual(outcome.status, "failed", outcome.detail)
                self.assertEqual(patch_reads, [])
                if invalid_identity:
                    self.assertIn("identity proof was rejected", outcome.detail)
                if readonly:
                    self.assertIn("read-only result unexpectedly carries a patch", outcome.detail)
                    self.assertEqual(engine.terminal_cleanup_pending(MAC_CODEX), [])
                return
            self.assertEqual(outcome.status, "completed" if completed else "failed", outcome.detail)
            result = engine.task(task.task_id).latest_result()
            artifact = next(item for item in result["artifacts"] if item["path"] == ("result.patch" if completed else "rejected-result.patch"))
            self.assertEqual(artifact["bytes"], patch_size)
            self.assertEqual(artifact["sha256"], checksum.hexdigest())
            if completed:
                # Cleanup must verify large artifacts through ranges, not the
                # legacy whole-body CAS get ceiling.
                engine.results.verify_artifact_in_cas(task.task_id, result, artifact["path"])
                target = self.root / "downloaded.patch"
                def fetch(offset, length):
                    response = engine.results.blob_client.get_range(artifact["sha256"], offset, length)
                    self.assertTrue(response.ok, response.error)
                    self.assertEqual(response.stored_bytes, patch_size)
                    return response.body
                with patch.object(cli, "emit"):
                    cli._download_artifact(SimpleNamespace(output=str(target), json=True), artifact, fetch)
                self.assertEqual(target.stat().st_size, patch_size)
            # Includes both in-process CAS server and client. Four-MiB ranges
            # use ~17 MiB peak; still bounded well below the 68-MiB artifact.
            self.assertLess(tracemalloc.get_traced_memory()[1], 24 * 1024 * 1024)
        finally:
            tracemalloc.stop()


class ResultStreamingTests(unittest.TestCase):
    def test_adapter_accepts_exact_chunk_bound_and_refuses_one_more(self):
        from fleet_marshal.adapters.codex_pro import CodexProAdapter
        adapter = CodexProAdapter()
        args = ("demo", "task-00000000-0000-4000-8000-000000000001", 1, "a" * 64, 1, "patch", 0)
        self.assertEqual(adapter.fetch_chunk(*args, MAX_CHUNK_BYTES).argv[-1], str(MAX_CHUNK_BYTES))
        with self.assertRaisesRegex(AiLinkError, "result chunk range is outside its bound"):
            adapter.fetch_chunk(*args, MAX_CHUNK_BYTES + 1)

    def test_image_batch_needs_five_remote_ranges_not_eighty(self):
        data = b"image" * (4 * 1024 * 1024)
        descriptor = TransferFile("patch", len(data), hashlib.sha256(data).hexdigest())
        requests = []
        def fetch(name, offset, length):
            requests.append((offset, length))
            return data[offset:offset + length]
        with tempfile.TemporaryFile() as target:
            self.assertEqual(stream_file(descriptor, fetch, target), len(data))
            target.seek(0)
            self.assertEqual(hashlib.sha256(target.read()).hexdigest(), descriptor.sha256)
        self.assertEqual(len(requests), 5)

    def test_closed_anonymous_artifact_cannot_read_reused_descriptor(self):
        from fleet_marshal.results import _artifact_file
        with tempfile.TemporaryFile() as source:
            with self.assertRaisesRegex(AiLinkError, "transfer binding"):
                _artifact_file(source)
        with tempfile.TemporaryFile() as unrelated:
            unrelated.write(b"other file")
            unrelated.flush()
            with self.assertRaises(ValueError):
                _artifact_file(source, expected=(hashlib.sha256(b"other file").hexdigest(), 10))

    def test_anonymous_artifact_copy_preserves_source_offset_and_lifetime(self):
        from fleet_marshal.results import _artifact_file
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryFile() as source:
            source.write(b"anonymous result")
            source.flush()
            offset = source.tell()
            expected = (hashlib.sha256(b"anonymous result").hexdigest(), offset)
            destination = Path(folder) / "saved.patch"
            self.assertEqual(_artifact_file(source, destination, expected), expected)
            self.assertEqual(source.tell(), offset)
            source.seek(0)
            self.assertEqual(source.read(), destination.read_bytes())

    def test_kernel_removes_anonymous_spool_after_sigkill(self):
        import subprocess, sys, signal
        with tempfile.TemporaryDirectory() as folder:
            child = subprocess.run([sys.executable, "-c",
                "import os,signal,sys,tempfile; f=tempfile.TemporaryFile(dir=sys.argv[1]); "
                "f.write(b'x'*1048576); f.flush(); os.kill(os.getpid(),signal.SIGKILL)", folder])
            self.assertEqual(child.returncode, -signal.SIGKILL)
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_duplicate_upload_needs_no_second_copy_but_still_checks_input(self):
        with tempfile.TemporaryDirectory() as folder:
            store = BlobStore(Path(folder))
            data = b"already durably saved"
            digest = hashlib.sha256(data).hexdigest()
            saved = store.put_stream(io.BytesIO(data), expected_sha256=digest, size=len(data))
            with patch("fleet_marshal.blobstore.require_storage_space", side_effect=AssertionError("duplicate needs no allocation")):
                duplicate = store.put_stream(io.BytesIO(data), expected_sha256=digest, size=len(data))
                self.assertTrue(duplicate.duplicate)
                for invalid in (data[:-1], data + b"extra", b"x" * len(data)):
                    with self.assertRaises(AiLinkError):
                        store.put_stream(io.BytesIO(invalid), expected_sha256=digest, size=len(data))
            self.assertEqual(saved.path.read_bytes(), data)
            self.assertEqual(list(saved.path.parent.glob(".*.tmp")), [])

    def test_complete_refusal_survives_linux_reset_but_success_does_not(self):
        from fleet_marshal.blobstore import _receive_blob_response, encode_blob_response
        import json
        for success in (False, True):
            header = encode_blob_response(ok=success, code=0 if success else 77,
                error=None if success else "role refused", digest="a" * 64).split(b"\n", 1)[0]
            connection = Mock()
            connection.recv.side_effect = ConnectionResetError()
            with patch("fleet_marshal.blobstore._socket_readline", return_value=header), \
                 patch("fleet_marshal.blobstore._socket_read_exact", return_value=b""):
                if success:
                    with self.assertRaises(ConnectionResetError):
                        _receive_blob_response(connection)
                else:
                    response = _receive_blob_response(connection)
                    self.assertFalse(response.ok)
                    self.assertEqual(response.code, 77)

    def test_stream_publication_hashes_new_bytes_once_and_verifies_existing_blob(self):
        with tempfile.TemporaryDirectory() as folder:
            store = BlobStore(Path(folder))
            data = b"same exact bytes"
            digest = hashlib.sha256(data).hexdigest()
            with patch.object(store, "_verify", wraps=store._verify) as verify:
                first = store.put_stream(io.BytesIO(data), expected_sha256=digest, size=len(data))
                self.assertFalse(first.duplicate)
                verify.assert_not_called()
                second = store.put_stream(io.BytesIO(data), expected_sha256=digest, size=len(data))
                self.assertTrue(second.duplicate)
                verify.assert_called_once()
            self.assertEqual(first.path.read_bytes(), data)

    def test_blob_socket_permission_refusal_is_not_retryable(self):
        from fleet_marshal.errors import ForbiddenError
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "artifact"
            path.write_bytes(b"data")
            for streamed in (False, True):
                connection = Mock()
                connection.connect.side_effect = PermissionError(errno.EACCES, "denied")
                with patch("fleet_marshal.blobstore.socket.socket", return_value=connection):
                    client = BlobClient(Path(folder) / "socket")
                    with self.assertRaises(ForbiddenError):
                        if streamed:
                            client.put_file(path, expected_sha256=hashlib.sha256(b"data").hexdigest())
                        else:
                            client.put("artifact", b"data", expected_sha256=hashlib.sha256(b"data").hexdigest())

    def test_blob_early_refusal_survives_broken_upload(self):
        from fleet_marshal.errors import ConflictError
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "artifact"
            path.write_bytes(b"data")
            for streamed in (False, True):
                for unexpected_success in (False, True):
                    connection = Mock()
                    connection.sendall.side_effect = [None, BrokenPipeError()] if streamed else BrokenPipeError()
                    refused = SimpleNamespace(ok=unexpected_success, code=77, error="runner may not publish")
                    with patch("fleet_marshal.blobstore.socket.socket", return_value=connection), \
                         patch("fleet_marshal.blobstore._receive_blob_response", return_value=refused):
                        client = BlobClient(Path(folder) / "socket")
                        def upload():
                            return client.put_file(path, expected_sha256=hashlib.sha256(b"data").hexdigest()) if streamed else client.put("artifact", b"data", expected_sha256=hashlib.sha256(b"data").hexdigest())
                        if unexpected_success:
                            with self.assertRaises(ConflictError):
                                upload()
                        else:
                            self.assertIs(upload(), refused)

    def test_space_admission_depends_on_free_space_not_file_size(self):
        from fleet_marshal.util import require_storage_space
        reserve = 64 * 1024 * 1024
        incoming = 2 * 1024 ** 4
        with patch("fleet_marshal.util.os.statvfs", return_value=SimpleNamespace(f_bavail=incoming + reserve, f_frsize=1)):
            require_storage_space(Path("/fixture"), incoming)
        with patch("fleet_marshal.util.os.statvfs", return_value=SimpleNamespace(f_bavail=incoming + reserve - 1, f_frsize=1)):
            with self.assertRaises(OSError) as failure:
                require_storage_space(Path("/fixture"), incoming)
            self.assertEqual(failure.exception.errno, errno.ENOSPC)

    def test_cas_space_refusal_creates_no_partial_file(self):
        with tempfile.TemporaryDirectory() as folder:
            store = BlobStore(Path(folder))
            with patch("fleet_marshal.blobstore.require_storage_space", side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(OSError):
                    store.put_stream(io.BytesIO(b"data"), expected_sha256=hashlib.sha256(b"data").hexdigest(), size=4)
            self.assertFalse(any(p.is_file() for p in Path(folder).rglob("*")))

    def test_download_never_replaces_a_file_created_during_transfer(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "result.png"
            args = SimpleNamespace(output=str(target), json=True)
            artifact = {"bytes": 1, "sha256": hashlib.sha256(b"x").hexdigest()}
            def fetch(offset, length):
                target.write_bytes(b"belongs to someone else")
                return b"x"
            from fleet_marshal.errors import ConflictError
            with self.assertRaises(ConflictError):
                cli._download_artifact(args, artifact, fetch)
            self.assertEqual(target.read_bytes(), b"belongs to someone else")
            self.assertEqual(list(Path(folder).iterdir()), [target])

    def test_empty_artifact_is_verified_without_a_range_request(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(cli, "emit"):
            target = Path(folder) / "empty.txt"
            fetch = Mock(side_effect=AssertionError("empty range"))
            cli._download_artifact(SimpleNamespace(output=str(target), json=True),
                {"bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()}, fetch)
            self.assertEqual(target.read_bytes(), b"")
            fetch.assert_not_called()

    def test_legacy_agent_download_pins_result_and_rejects_mismatched_result(self):
        data = b"image bytes"
        artifact = {"path": "image.png", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        manifest = {"result_id": "saved-result", "artifacts": [artifact]}
        import base64
        for wrong in (False, True):
            with tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "image.png"
                args = SimpleNamespace(task_id="task", result_id=None, path="image.png", output=str(target), json=True)
                client = Mock()
                client.call.return_value = {"task_id": "task", "result_id": "wrong" if wrong else "saved-result",
                    "path": "image.png", "bytes": len(data),
                    "sha256": artifact["sha256"], "body": base64.b64encode(data).decode("ascii")}
                with patch.object(cli, "_agent_family_call", return_value=manifest), \
                     patch.object(cli, "_agent_client", return_value=client), \
                     patch.object(cli, "_agent_capability", return_value="same-authority"), patch.object(cli, "emit"):
                    if wrong:
                        with self.assertRaises(AiLinkError):
                            cli.command_agent_artifact(args)
                        self.assertEqual(list(Path(folder).iterdir()), [])
                    else:
                        cli.command_agent_artifact(args)
                        self.assertEqual(target.read_bytes(), data)
                    client.call.assert_called_once_with("family_artifact", {
                        "task_id": "task", "result_id": "saved-result", "path": "image.png",
                        }, capability="same-authority")

    def test_remote_agent_download_always_ranges_even_small_artifacts(self):
        import base64
        data = b'remote image'
        artifact = dict(path='image.png', bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        client = Mock(server_bound=True)
        client.call.return_value = dict(ok=True, task_id='task', result_id='saved-result',
            **artifact, offset=0, total_bytes=len(data), body=base64.b64encode(data).decode())
        with tempfile.TemporaryDirectory() as folder:
            args = SimpleNamespace(task_id='task', result_id=None, path='image.png', output=folder+'/image.png', json=True)
            with patch.object(cli, '_agent_family_call', return_value=dict(result_id='saved-result', artifacts=[artifact])), \
                 patch.object(cli, '_agent_client', return_value=client), \
                 patch.object(cli, '_agent_capability', return_value=None), patch.object(cli, 'emit'):
                cli.command_agent_artifact(args)
            self.assertEqual(Path(args.output).read_bytes(), data)
            self.assertEqual(client.call.call_args.args[1]['length'], len(data))
            self.assertEqual(client.call.call_args.args[1]['offset'], 0)

    def test_small_owner_download_uses_legacy_request_once(self):
        data = b"x" * (2 * 1024 * 1024 + 3)
        artifact = {"path": "image.png", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "image.png"
            client = Mock()
            client.read.return_value = SimpleNamespace(ok=True, body=data)
            args = SimpleNamespace(task_id="task", result_id="result", path="image.png", output=str(target), json=True)
            with patch.object(cli, "build_owner_client", return_value=client), \
                 patch.object(cli, "_owner_json", return_value=[artifact]), patch.object(cli, "emit"):
                cli.command_artifact(args)
            self.assertEqual(target.read_bytes(), data)
            client.read.assert_called_once_with("artifact", {"task_id": "task", "result_id": "result", "path": "image.png"})

    def test_large_agent_download_uses_bound_ranges(self):
        import base64
        block = b"x" * (1024 * 1024)
        size = 9 * len(block)
        artifact = {"path": "large.png", "bytes": size, "sha256": hashlib.sha256(block * 9).hexdigest()}
        for wrong_offset in (False, True):
            with self.subTest(wrong_offset=wrong_offset), tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "large.png"
                args = SimpleNamespace(task_id="task", result_id=None, path="large.png", output=str(target), json=True)
                client = Mock()
                offsets = []
                def reply(operation, request, *, capability):
                    self.assertEqual(operation, "family_artifact")
                    self.assertEqual(capability, "same-authority")
                    self.assertEqual(request["result_id"], "saved-result")
                    offsets.append(request["offset"])
                    return {"task_id": "task", "result_id": "saved-result", "path": "large.png",
                        "offset": request["offset"] + int(wrong_offset), "total_bytes": size,
                        "bytes": request["length"], "sha256": artifact["sha256"],
                        "body": base64.b64encode(b"x" * request["length"]).decode("ascii")}
                client.call.side_effect = reply
                with patch.object(cli, "_agent_family_call", return_value={"result_id": "saved-result", "artifacts": [artifact]}), \
                     patch.object(cli, "_agent_client", return_value=client), \
                     patch.object(cli, "_agent_capability", return_value="same-authority"), patch.object(cli, "emit"):
                    if wrong_offset:
                        with self.assertRaises(AiLinkError):
                            cli.command_agent_artifact(args)
                        self.assertFalse(target.exists())
                    else:
                        cli.command_agent_artifact(args)
                        self.assertEqual(target.stat().st_size, size)
                        self.assertEqual(offsets, [0, 4 * len(block), 8 * len(block)])

    def test_owner_download_publishes_only_complete_verified_file(self):
        block = b"x" * (1024 * 1024)
        size = 9 * len(block)
        digest = hashlib.sha256(block * 9).hexdigest()
        metadata = [{"path": "cover.png", "bytes": size, "sha256": digest}]
        for failure in (None, "short", "corrupt", "disconnect"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "cover.png"
                client = Mock()
                def read(operation, args):
                    self.assertFalse(target.exists())
                    self.assertEqual(operation, "artifact")
                    if args["offset"] == 4 * len(block):
                        if failure == "disconnect":
                            raise AiLinkError("connection lost")
                        if failure == "short":
                            return SimpleNamespace(ok=True, body=b"x")
                    return SimpleNamespace(ok=True, body=(b"y" if failure == "corrupt" else b"x") * args["length"])
                client.read.side_effect = read
                args = SimpleNamespace(task_id="task", result_id="result", path="cover.png", output=str(target), json=True)
                with patch.object(cli, "build_owner_client", return_value=client), \
                     patch.object(cli, "_owner_json", return_value=metadata), patch.object(cli, "emit"):
                    if failure:
                        with self.assertRaises(AiLinkError):
                            cli.command_artifact(args)
                        self.assertEqual(list(Path(folder).iterdir()), [])
                    else:
                        self.assertEqual(cli.command_artifact(args), 0)
                        self.assertEqual(target.stat().st_size, size)
                        self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), digest)
                        self.assertEqual(client.read.call_count, 3)
                        self.assertEqual(list(Path(folder).iterdir()), [target])

    def test_file_larger_than_old_transfer_cap_uses_chunk_sized_memory(self):
        block = b"x" * MAX_CHUNK_BYTES
        count = 17  # Over the former 64 MiB whole-transfer ceiling.
        digest = hashlib.sha256()
        for _ in range(count):
            digest.update(block)
        size = count * len(block)
        descriptor = TransferFile("patch", size, digest.hexdigest())
        calls = 0
        def fetch(name, offset, length):
            nonlocal calls
            self.assertEqual((name, offset, length), ("patch", calls * len(block), len(block)))
            calls += 1
            return block
        with tempfile.TemporaryFile() as target:
            tracemalloc.start()
            try:
                self.assertEqual(stream_file(descriptor, fetch, target), size)
                self.assertLess(tracemalloc.get_traced_memory()[1], 4 * MAX_CHUNK_BYTES)
            finally:
                tracemalloc.stop()
            self.assertEqual(target.tell(), size)
        self.assertEqual(calls, count)

    def test_partial_writes_are_completed(self):
        class ShortWriter(io.BytesIO):
            def write(self, data):
                return super().write(data[:2])
        target = ShortWriter()
        data = b"image bytes"
        descriptor = TransferFile("patch", len(data), hashlib.sha256(data).hexdigest())
        self.assertEqual(stream_file(descriptor, lambda *_: data, target), len(data))
        self.assertEqual(target.getvalue(), data)

    def test_truncation_corruption_and_stalled_disk_never_acknowledged(self):
        descriptor = TransferFile("patch", 4, hashlib.sha256(b"good").hexdigest())
        for data in (b"", b"bad", b"bad!", b"extra"):
            with self.subTest(data=data), self.assertRaises(AiLinkError):
                stream_file(descriptor, lambda *_: data, io.BytesIO())
        class Stalled:
            def write(self, data):
                return 0
        with self.assertRaises(AiLinkError):
            stream_file(descriptor, lambda *_: b"good", Stalled())

    def test_empty_file_still_requires_correct_hash(self):
        def fetch(*args):
            self.fail("empty file must not make a network request")
        self.assertEqual(stream_file(TransferFile("patch", 0, hashlib.sha256(b"").hexdigest()), fetch, io.BytesIO()), 0)
        with self.assertRaises(AiLinkError):
            stream_file(TransferFile("patch", 0, "0" * 64), fetch, io.BytesIO())


class BlobStreamingTests(unittest.TestCase):
    def test_real_socket_streams_large_artifact_under_existing_runner_role(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "large.patch"
            block = b"a" * (1024 * 1024)
            digest = hashlib.sha256()
            with artifact.open("wb") as output:
                for _ in range(33):
                    output.write(block)
                    digest.update(block)
            store = BlobStore(root / "store")
            daemon = load_blobd().BlobDaemon(store, owner_uid=1001, runner_uid=1002)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(root / "blob.sock"))
            listener.listen(1)
            listener.settimeout(5)
            def serve():
                for _ in range(34):
                    with listener.accept()[0] as connection:
                        connection.settimeout(5)
                        daemon.handle(connection, peer_uid=1002)
            worker = threading.Thread(target=serve)
            worker.start()
            try:
                response = BlobClient(root / "blob.sock", timeout=5).put_file(
                    artifact, expected_sha256=digest.hexdigest())
                self.assertTrue(response.ok, response.error)
                self.assertEqual(response.stored_bytes, artifact.stat().st_size)
                self.assertEqual(response.body, b"")
                self.assertTrue(store.has_kind(digest.hexdigest(), "artifact"))
                self.assertEqual(store.stat(digest.hexdigest()).bytes, artifact.stat().st_size)
                received = hashlib.sha256()
                client = BlobClient(root / "blob.sock", timeout=5)
                for offset in range(0, artifact.stat().st_size, len(block)):
                    part = client.get_range(digest.hexdigest(), offset, len(block))
                    self.assertTrue(part.ok, part.error)
                    self.assertEqual(part.stored_bytes, artifact.stat().st_size)
                    received.update(part.body)
                self.assertEqual(received.hexdigest(), digest.hexdigest())
            finally:
                worker.join(timeout=6)
                listener.close()
            self.assertFalse(worker.is_alive())

    def test_ranges_reject_invalid_bounds_and_symlinks(self):
        data = b"artifact"
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            store = BlobStore(Path(directory) / "store")
            store.put(data, expected_sha256=digest)
            self.assertEqual(store.get_range(digest, 2, 3), (b"tif", len(data)))
            for offset, length in ((-1, 1), (0, 0), (0, 4 * 1024 * 1024 + 1),
                                   (len(data), 1), (True, 1), (0, True)):
                with self.subTest(offset=offset, length=length), self.assertRaises(AiLinkError):
                    store.get_range(digest, offset, length)
            target = store.path(digest)
            moved = target.with_name("preserved")
            target.rename(moved)
            target.symlink_to(moved)
            with self.assertRaises(OSError):
                store.get_range(digest, 0, 1)

    def test_large_blob_is_published_verified_and_deduplicated_without_whole_file_ram(self):
        block = b"z" * (1024 * 1024)
        count = 33
        hasher = hashlib.sha256()
        for _ in range(count):
            hasher.update(block)
        digest = hasher.hexdigest()
        class Source:
            def __init__(self):
                self.remaining = count * len(block)
            def read(self, size):
                amount = min(size, self.remaining)
                self.remaining -= amount
                return block[:amount]
        with tempfile.TemporaryDirectory() as directory:
            store = BlobStore(Path(directory) / "store")
            tracemalloc.start()
            try:
                receipt = store.put_stream(Source(), expected_sha256=digest, size=count * len(block))
                self.assertFalse(receipt.duplicate)
                self.assertEqual(store.stat(digest).bytes, count * len(block))
                self.assertTrue(store.put_stream(Source(), expected_sha256=digest, size=count * len(block)).duplicate)
                self.assertLess(tracemalloc.get_traced_memory()[1], 5 * len(block))
            finally:
                tracemalloc.stop()

    def test_failed_stream_never_publishes_or_leaves_temporary_bytes(self):
        digest = hashlib.sha256(b"good").hexdigest()
        class Broken:
            def read(self, size):
                raise OSError("disk or source failure")
        with tempfile.TemporaryDirectory() as directory:
            store = BlobStore(Path(directory) / "store")
            for source in (io.BytesIO(b"bad!"), io.BytesIO(b"goodextra"), io.BytesIO(b"goo"), Broken()):
                with self.subTest(source=type(source).__name__), self.assertRaises((AiLinkError, OSError)):
                    store.put_stream(source, expected_sha256=digest, size=4)
                self.assertFalse(store.path(digest).exists())
                self.assertEqual(list(store.path(digest).parent.iterdir()), [])
