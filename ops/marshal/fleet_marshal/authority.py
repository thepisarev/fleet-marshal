"""One control authority at a time, with restore fencing.

A control plane that can be restored somewhere else has a failure mode a
single-machine one does not: two of them.  The original coordinator comes back after the
disaster it was declared dead in, still holding its SSH identity, still able to
reach its nodes, still convinced it is the authority.  Both mint capabilities, both
believe they own the write resource, and the endpoint has no way to tell them
apart — they are, byte for byte, the same authority.

The authority carries a monotonic epoch and rotates its signing identity when a
restore fences the previous instance.

The other half is the store.  Restore never writes onto a live SQLite database:
the live file is a *different* authority's state, and overwriting it would
destroy exactly the history that would let anyone work out what happened.  A
restore either lands in an empty directory or is refused, and a rollback selects
an exact retained generation instead of reconstructing one.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import AiLinkError, ConflictError
from .util import canonical_json, now_iso


SCHEMA_VERSION = 1

#: Control-plane side: which authority this is and which epoch it is serving.
AUTHORITY_PATH = Path("/var/lib/ai-link/authority.json")
AUTHORITY_ID_RE = re.compile(r"^au-[0-9a-f]{32}$")
INSTANCE_RE = re.compile(r"^ai-[0-9a-f]{32}$")
#: The *signing identity generation*.  This is the field an epoch alone could
#: never be: a restored control plane rotates to a new control signing key and
#: therefore a new `key_id`, and the old copy — which still holds the old private
#: key and can still reach every endpoint — cannot produce this value no matter
#: what integer it writes into its own record.
KEY_ID_RE = re.compile(r"^ak-[0-9a-f]{32}$")
MAX_EPOCH = 2**31 - 1

AUTHORITY_FIELDS = {
    "schema_version",
    "authority_id",
    "epoch",
    "instance_id",
    "key_id",
    "established_at",
    "reason",
}


@dataclass(frozen=True)
class Authority:
    authority_id: str
    epoch: int
    instance_id: str
    established_at: str
    reason: str
    source: str
    #: `None` only for a record written before signing identities existed.  Such
    #: an authority may keep serving an un-pinned endpoint and may not complete a
    #: restore: `assert_fenced_for_restore` requires one.
    key_id: str | None = None

    def describe(self) -> dict[str, Any]:
        return {
            "authority_id": self.authority_id,
            "epoch": self.epoch,
            "instance_id": self.instance_id,
            "key_id": self.key_id,
            "established_at": self.established_at,
            "reason": self.reason,
            "source": self.source,
        }

    def to_document(self) -> dict[str, Any]:
        document = {
            "schema_version": SCHEMA_VERSION,
            "authority_id": self.authority_id,
            "epoch": self.epoch,
            "instance_id": self.instance_id,
            "established_at": self.established_at,
            "reason": self.reason,
        }
        if self.key_id is not None:
            document["key_id"] = self.key_id
        return document

    def claims(self) -> dict[str, Any]:
        """What every minted capability carries so an endpoint can decide."""
        return {
            "authority_id": self.authority_id,
            "authority_key_id": self.key_id,
            "authority_epoch": self.epoch,
        }


def new_authority_id() -> str:
    return f"au-{secrets.token_hex(16)}"


def new_authority_instance() -> str:
    return f"ai-{secrets.token_hex(16)}"


def new_key_id() -> str:
    return f"ak-{secrets.token_hex(16)}"


def parse_authority(value: Any, *, source: str) -> Authority:
    if not isinstance(value, dict):
        raise AiLinkError("the authority record must be a JSON object")
    unexpected = set(value) - AUTHORITY_FIELDS
    missing = AUTHORITY_FIELDS - {"reason"} - set(value)
    if unexpected or missing:
        raise AiLinkError(
            "malformed authority record"
            + (f"; missing {', '.join(sorted(missing))}" if missing else "")
            + (f"; unexpected {', '.join(sorted(unexpected))}" if unexpected else "")
        )
    if value.get("schema_version") != SCHEMA_VERSION:
        raise AiLinkError(f"the authority record must declare schema_version {SCHEMA_VERSION}")
    authority_id = value["authority_id"]
    if not isinstance(authority_id, str) or not AUTHORITY_ID_RE.fullmatch(authority_id):
        raise AiLinkError("malformed authority_id")
    instance_id = value["instance_id"]
    if not isinstance(instance_id, str) or not INSTANCE_RE.fullmatch(instance_id):
        raise AiLinkError("malformed authority instance_id")
    epoch = value["epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not 1 <= epoch <= MAX_EPOCH:
        raise AiLinkError("the authority epoch must be a bounded positive integer")
    established = value["established_at"]
    if not isinstance(established, str) or len(established) > 64:
        raise AiLinkError("malformed authority established_at")
    reason = value.get("reason", "")
    if not isinstance(reason, str) or len(reason) > 512:
        raise AiLinkError("malformed authority reason")
    key_id = value.get("key_id")
    if key_id is not None and (
        not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id)
    ):
        raise AiLinkError("malformed authority key_id")
    return Authority(
        authority_id, epoch, instance_id, established, reason, source, key_id
    )


def _assert_trustworthy(path: Path) -> None:
    if path.is_symlink():
        raise AiLinkError(f"refusing symlink authority record: {path}")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise AiLinkError(f"the authority record must be a regular file: {path}")
    if info.st_uid not in (os.getuid(), 0):
        raise AiLinkError(f"the authority record is owned by uid {info.st_uid}: {path}")
    if info.st_nlink != 1:
        raise AiLinkError(f"the authority record has more than one hard link: {path}")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AiLinkError(f"the authority record is group- or world-writable: {path}")


def load_authority(path: Path | str = AUTHORITY_PATH) -> Authority | None:
    """The current authority, or None when none has been established.

    None is a real state and not an error: an installation from before this
    existed has no record, mints capabilities without an epoch, and is admitted
    by a sink whose floor is also unset.  That is what makes the migration
    rolling rather than a flag day.
    """
    target = Path(path)
    try:
        if not target.exists():
            return None
    except OSError:
        return None
    _assert_trustworthy(target)
    try:
        value = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise AiLinkError(f"cannot read the authority record {target}: {error}") from error
    return parse_authority(value, source=str(target))


def write_authority(authority: Authority, path: Path | str = AUTHORITY_PATH) -> Authority:
    """Replace the record atomically, refusing to move an epoch backwards."""
    target = Path(path)
    current = load_authority(target)
    if current is not None:
        if current.authority_id != authority.authority_id:
            raise ConflictError(
                f"{target} already holds authority {current.authority_id}; a second "
                "authority must be established through a fenced restore, not by "
                "overwriting the record of the first"
            )
        if authority.epoch < current.epoch:
            raise ConflictError(
                f"refusing to lower the authority epoch {current.epoch} -> "
                f"{authority.epoch}; a fence that can be undone fences nothing"
            )
    _atomic_write(target, canonical_json(authority.to_document()) + b"\n", mode=0o600)
    return authority


def _atomic_write(target: Path, data: bytes, *, mode: int, group: int | None = None) -> None:
    """Write via a unique temporary file in the same directory, then rename.

    A fixed `.tmp` name is a collision between two concurrent writers, and a
    collision here means one of them observes a half-written authority record.
    `mkstemp` gives a name nothing else can be holding, the directory is fsynced
    so the rename itself survives a crash, and the caller holds the lock that
    makes the read-modify-write around it atomic.
    """
    directory = target.parent
    handle, temporary = tempfile.mkstemp(dir=str(directory), prefix=target.name + ".tmp.")
    try:
        try:
            if group is not None:
                os.fchown(handle, -1, group)
            os.fchmod(handle, mode)
            written = 0
            while written < len(data):
                count = os.write(handle, data[written:])
                if count <= 0:  # pragma: no cover - os.write raises instead
                    raise AiLinkError(f"short write to {target}")
                written += count
            os.fsync(handle)
        finally:
            os.close(handle)
        os.replace(temporary, target)
    except (AiLinkError, OSError):
        os.unlink(temporary)
        raise
    directory_handle = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(directory_handle)
    finally:
        os.close(directory_handle)


def establish(
    path: Path | str = AUTHORITY_PATH, *, reason: str = "initial installation"
) -> Authority:
    """Create the first record for a control plane that has none."""
    if load_authority(path) is not None:
        raise ConflictError(f"{path} already holds an authority record")
    return write_authority(
        Authority(
            authority_id=new_authority_id(),
            epoch=1,
            instance_id=new_authority_instance(),
            established_at=now_iso(),
            reason=reason,
            source=str(path),
            key_id=new_key_id(),
        ),
        path,
    )


def fence(path: Path | str = AUTHORITY_PATH, *, reason: str) -> Authority:
    """Rotate the signing identity, raise the epoch, take a new incarnation.

    The epoch alone was never a fence, and the reason is worth stating plainly:
    after a restore, the original control plane and the restored one are the same
    authority holding the same signing key.  Whatever number the restored copy
    writes, the original can write a larger one, sign it with the key both of
    them have, and be admitted by an endpoint that only compares integers.

    So the thing that moves here is the **key generation**.  The restored
    authority mints under a new `key_id`; the endpoint is pinned to that exact
    `(authority_id, key_id)` pair; and the original — which cannot produce the
    new key material, only a bigger integer — is refused before anything is
    executed.  The epoch stays and still orders the two, but it is no longer what
    the decision rests on.

    Rotating `key_id` here is the *record* half.  The private key itself is
    generated and installed by the restore runbook; a control plane that could
    mint its own trust anchor would defeat the boundary it is installing.
    """
    current = load_authority(path)
    if current is None:
        raise AiLinkError(
            f"{path} holds no authority record; establish one before fencing"
        )
    if current.epoch >= MAX_EPOCH:  # pragma: no cover - defensive
        raise AiLinkError("the authority epoch space is exhausted")
    return write_authority(
        Authority(
            authority_id=current.authority_id,
            epoch=current.epoch + 1,
            instance_id=new_authority_instance(),
            established_at=now_iso(),
            reason=reason,
            source=str(path),
            key_id=new_key_id(),
        ),
        path,
    )


# ---------------------------------------------------------------------------
# restore safety
# ---------------------------------------------------------------------------


def assert_restore_target(store_path: Path | str, *, allow_replace: bool = False) -> None:
    """Refuse to restore onto a live authority store.

    A snapshot is, by definition, older than whatever is running.  Copying it
    over a live SQLite database would destroy the only record of everything that
    happened since the snapshot was taken, including the events that would
    explain why a restore was needed.  So the destination must be absent, and an
    operator who genuinely means to replace one has to move the live file aside
    themselves — an act that leaves the old database on disk.
    """
    target = Path(store_path)
    if target.is_symlink():
        raise AiLinkError(f"refusing symlink restore target: {target}")
    if not target.exists():
        return
    if not allow_replace:
        raise ConflictError(
            f"{target} already exists; a restore never overwrites a live authority "
            "store. Move it aside first — the file is the only record of what "
            "happened after the snapshot was taken."
        )
    for sidecar in (f"{target}-wal", f"{target}-shm"):
        if Path(sidecar).exists():
            raise ConflictError(
                f"{sidecar} exists, so {target} was open when this ran; refusing to "
                "replace a database that may still have a writer"
            )


def assert_fenced_for_restore(
    authority_path: Path | str = AUTHORITY_PATH,
) -> Authority:
    """A restored authority must have been fenced before it may serve.

    Called by the restore tooling after the store is in place and before the
    scheduler is allowed to start.  It answers exactly one question: has the
    epoch moved past the one the snapshot was taken under?  If it has not, the
    original — which may be running, reachable and unaware — would still be
    admitted by every endpoint.
    """
    authority = load_authority(authority_path)
    if authority is None:
        raise AiLinkError(
            "the restored control plane has no authority record; establish and "
            "fence one before serving, or the original stays admitted everywhere"
        )
    if authority.epoch < 2:
        raise ConflictError(
            "the restored authority is still at epoch 1; fence it so its first "
            "capability retires the original at every endpoint"
        )
    if authority.key_id is None:
        raise ConflictError(
            "the restored authority has no rotated signing key identity; an epoch "
            "alone can also be minted by the stale original and is not a fence"
        )
    return authority
