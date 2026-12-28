"""Durable records written by the Codex endpoint before and after execution."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile


# The endpoint allows 180 seconds for detached start. Include time for the
# admitting wrapper to persist the filtered prompt and start the detached job.
MANAGED_RESERVATION_SECONDS = 300


def expire_managed_reservations(connection, now):
    connection.execute(
        "DELETE FROM managed_bindings WHERE state='reserved' AND created_at <= ?",
        (now - MANAGED_RESERVATION_SECONDS,),
    )


def digest(path):
    with path.open("rb") as reader:
        checksum = hashlib.sha256()
        for block in iter(lambda: reader.read(131072), b""):
            checksum.update(block)
    return checksum.hexdigest()


def write_record(handle, value):
    json.dump(value, handle, sort_keys=True, separators=(",", ":"))
    handle.write("\n")
    handle.flush()
    os.fsync(handle.fileno())


def record_managed_launch(directory, task, attempt, payload, prompt):
    directory = Path(directory)
    marker = directory / "managed-launch.json"
    expected = {
        "schema_version": 1, "task_id": task, "attempt": int(attempt),
        "launch_sha256": payload, "prompt_sha256": digest(Path(prompt)),
    }
    with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=directory,
                                     prefix=".managed-launch.", suffix=".tmp") as handle:
        write_record(handle, expected)
        try:
            os.link(handle.name, marker)
        except FileExistsError:
            pass
        else:
            parent = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
    if not stat.S_ISREG(marker.lstat().st_mode):
        raise ValueError("corrupt managed launch marker")
    with marker.open(encoding="ascii") as reader:
        if json.load(reader) != expected:
            raise ValueError("managed launch retry differs from its immutable marker")


def readonly_meta(directory, target, task, project, attempt, payload, token, mode,
                  result_rc, started, finished, host, profile, model):
    directory = Path(directory)
    with (directory / "acceptance.json").open(encoding="ascii") as reader:
        acceptance = json.load(reader)
    record = dict(
        task_id=task, project=project, attempt=int(attempt), payload_sha256=payload,
        acceptance_token=token, mode=mode,
        acceptance=acceptance, state="done", exit_code=int(result_rc),
        started_at=started, finished_at=finished, host=host, commit="", base="",
        base_is_ancestor=False, worktree_dirty=False, diff_sha256="",
        stdout_sha256=digest(directory / "stdout.log"),
        stderr_sha256=digest(directory / "stderr.log"),
        final_sha256=digest(directory / "final.txt"),
    )
    if profile:
        record.update(execution_profile=profile, model=model)
    with open(target, "w", encoding="ascii") as handle:
        write_record(handle, record)


def collect_provider_output(directory, maximum):
    directory = Path(directory)
    for name in ("pgid", "child.pid", "child.boot", "child.start"):
        (directory / name).unlink(missing_ok=True)
    maximum = int(maximum)
    for stream in ("stdout", "stderr"):
        with (directory / f"{stream}.log").open("wb") as output:
            with (directory / f"{stream}.raw").open("rb") as raw:
                output.write(raw.read(maximum))
    for stream in ("stdout", "stderr"):
        (directory / f"{stream}.raw").unlink(missing_ok=True)


if __name__ == "__main__":
    if sys.argv[1] == "managed-launch":
        record_managed_launch(*sys.argv[2:])
    elif sys.argv[1] == "readonly-meta":
        readonly_meta(*sys.argv[2:])
    elif sys.argv[1] == "collect-output":
        collect_provider_output(*sys.argv[2:])
    else:
        raise SystemExit("unknown Codex record operation")
