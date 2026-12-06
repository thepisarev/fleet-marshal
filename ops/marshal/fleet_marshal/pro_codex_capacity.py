"""The Pro endpoint's capacity CLI, shared by its live supervisor."""
from __future__ import annotations

import os
import signal
from pathlib import Path
import subprocess
import time


class ProCapacity:
    def __init__(self):
        self.helper = os.environ.get("AI_LINK_PRO_CAPACITY_HELPER")
        self.owner = os.environ.get("AI_LINK_PRO_CAPACITY_OWNER", "")
        self.pid = os.environ.get("AI_LINK_PRO_CAPACITY_PID", "")
        self.record = Path(os.environ["AI_LINK_PRO_CAPACITY_RECORD"]) if self.helper else None

    def _call(self, *args, timeout=15):
        completed = subprocess.run([self.helper, *args], check=True, capture_output=True,
                                   text=True, timeout=timeout)
        return completed.stdout.strip()

    @staticmethod
    def _persist(path, text):
        temporary = path.with_suffix(".tmp")
        with temporary.open("w") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)

    def release(self):
        if self.helper:
            lease = self.record.read_text().strip()
            if lease:
                self._call("release", lease, self.owner, self.pid)
                self._persist(self.record, "")

    def cleanup_unleased(self):
        if self.helper:
            members = self.record.with_suffix(".members")
            if members.exists():
                self._call("cleanup", "--members", str(members))

    def claim(self, deadline):
        if not self.helper:
            return
        # A failed release before a coordinator question retains the same slot.
        if self.record.exists() and self.record.read_text().strip():
            lease = Path(self.record.read_text().strip())
            try:
                if ((lease / "owner").read_text().strip() == self.owner
                        and (lease / "pid").read_text().strip() == self.pid
                        and (lease / "boot").read_text().strip() == os.environ.get("AI_LINK_PRO_CAPACITY_BOOT")
                        and (lease / "start").read_text().strip() == os.environ.get("AI_LINK_PRO_CAPACITY_START")):
                    return
            except FileNotFoundError:
                pass
        remaining = min(86400, deadline - time.time())
        if remaining <= 0:
            raise RuntimeError("provider admission deadline expired")
        command = [self.helper, "claim", self.owner, self.pid, "--wait", str(remaining),
                   "--members", str(self.record.with_suffix(".members"))]
        # Claim can wait for hours. Forward cancellation to its queue owner and
        # let the helper remove its entry before this process leaves.
        handlers = {}
        process = None
        def interrupted(signum, frame):
            if process is not None:
                process.terminate()
            raise SystemExit(128 + signum)
        try:
            for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                handlers[signum] = signal.signal(signum, interrupted)
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            output, error = process.communicate(timeout=remaining + 15)
            if process.returncode:
                raise subprocess.CalledProcessError(process.returncode, command, output, error)
            lease = output.strip()
            if not lease:
                raise RuntimeError("provider capacity claim returned no lease")
        finally:
            try:
                if process is not None:
                    if process.poll() is None:
                        process.terminate()
                    try:
                        recovered, _ = process.communicate(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        recovered, _ = process.communicate()
                    # TERM can race the helper's successful lease publication.
                    # Keep its receipt visible to the endpoint EXIT cleanup.
                    if process.returncode == 0 and recovered.strip():
                        self._persist(self.record, recovered.strip() + "\n")
            finally:
                for signum, handler in handlers.items():
                    signal.signal(signum, handler)
