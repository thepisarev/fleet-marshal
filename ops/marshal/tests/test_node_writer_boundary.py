"""The installed owner RPC cannot become a second lifecycle authority."""

from __future__ import annotations

import errno
import json
import os
import tempfile
import unittest
from pathlib import Path

from .harness import PACKAGE_ROOT
from fleet_marshal.broker import BrokerBackend, ControlLedger


INSTALL = PACKAGE_ROOT / "install"


def manifest_rows() -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in (INSTALL / "ai-link-control.manifest.tsv").read_text(
        encoding="utf-8"
    ).splitlines():
        if line and not line.startswith("#"):
            fields = line.split("\t")
            rows[fields[1]] = fields
    return rows


class InstalledNodeWriterContractTests(unittest.TestCase):
    def test_ownerd_has_broker_access_but_no_lifecycle_write_path(self):
        control = (INSTALL / "ai-link-control.service").read_text(encoding="utf-8")
        owner = (INSTALL / "ai-link-owner.service").read_text(encoding="utf-8")
        roles = json.loads((INSTALL / "ai-link-roles.json").read_text(encoding="utf-8"))
        rows = manifest_rows()

        self.assertIn('"owner": ["ai-link-owner"]', json.dumps(roles))
        self.assertIn("User=ai-link-owner", owner)
        self.assertIn("SupplementaryGroups=ai-link", owner)
        self.assertEqual(
            [line for line in owner.splitlines() if line.startswith("ReadWritePaths=")],
            ["ReadWritePaths=/var/lib/ai-link-owner"],
        )
        self.assertNotIn("ReadWritePaths=/var/lib/ai-link\n", owner)
        self.assertIn("User=ai-link-control", control)
        self.assertIn("ReadWritePaths=/var/lib/ai-link", control)
        self.assertEqual(
            rows["/var/lib/ai-link/nodes.jsonl"][2:5],
            ["ai-link-control", "ai-link-control-client", "0640"],
        )
        self.assertEqual(
            rows["/var/lib/ai-link/nodes.lock"][2:5],
            ["ai-link-control", "ai-link-control", "0600"],
        )

    def test_broker_runner_facade_has_no_client_side_claim_authority(self):
        """A production runner asks controld; it never opens nodes.lock."""
        ledger = ControlLedger(BrokerBackend("/run/ai-link/control.sock", role="runner"))
        self.assertFalse(hasattr(ledger, "claim_authority"))
        control_unit = (INSTALL / "ai-link-control.service").read_text(encoding="utf-8")
        runner_unit = (INSTALL / "ai-link-runner.service").read_text(encoding="utf-8")
        self.assertIn("--node-state-dir /var/lib/ai-link", control_unit)
        self.assertNotIn("ReadWritePaths=/var/lib/ai-link\n", runner_unit)

    @unittest.skipUnless(os.geteuid() == 0, "requires root to assume production UIDs")
    def test_distinct_owner_uid_can_read_log_but_cannot_append_or_open_lock(self):
        """Kernel permission proof, exercised by the privileged release check."""
        with tempfile.TemporaryDirectory(prefix="ail-node-uids-") as raw:
            root = Path(raw)
            control_uid, owner_uid, shared_gid, control_gid = 41000, 41001, 41002, 41003
            os.chown(root, control_uid, shared_gid)
            os.chmod(root, 0o750)
            log = root / "nodes.jsonl"
            lock = root / "nodes.lock"
            log.write_bytes(b"")
            lock.write_bytes(b"")
            os.chown(log, control_uid, shared_gid)
            os.chmod(log, 0o640)
            os.chown(lock, control_uid, control_gid)
            os.chmod(lock, 0o600)
            read_fd, write_fd = os.pipe()
            pid = os.fork()
            if pid == 0:  # pragma: no cover - exercised only in root release env
                try:
                    os.close(read_fd)
                    os.setgroups([shared_gid])
                    os.setgid(shared_gid)
                    os.setuid(owner_uid)
                    outcomes = []
                    with log.open("rb"):
                        outcomes.append("read-log")
                    for path in (log, lock):
                        try:
                            os.open(path, os.O_WRONLY | os.O_APPEND)
                        except OSError as error:
                            outcomes.append(error.errno)
                        else:
                            outcomes.append("wrote")
                    os.write(write_fd, json.dumps(outcomes).encode("ascii"))
                finally:
                    os._exit(0)
            os.close(write_fd)
            payload = os.read(read_fd, 4096)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(status, 0)
            self.assertEqual(
                json.loads(payload), ["read-log", errno.EACCES, errno.EACCES]
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
