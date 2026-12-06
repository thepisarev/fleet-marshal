"""Reading a curated `MEMORY.md` index, safely.

A real project memory can be hundreds of Markdown files and several MiB —
most of it `_archive/`. Copying the tree is both wasteful and wrong: the curated
`MEMORY.md` is the index the owner maintains, and its direct Markdown links
plus the index itself are the memory that is actually current.

So selection is *by reference*, and the rules are deliberately narrow:

* only real Markdown links count — `[title](notes/ordering.md)` and the
  reference form `[label]: notes/ordering.md`. A filename mentioned inside a
  code span or a fenced block is documentation about a repository file, not a
  memory reference, and is ignored;
* a target must be a relative, local `.md` path. A URL, a scheme, a query, a
  fragment, an absolute path, a `~`, or any `..` component fails the whole
  selection rather than being skipped;
* percent-escapes are decoded once, and only if the result is still a plain
  relative path;
* two different spellings that resolve to the same file are an ambiguity, not a
  convenience: the selection fails;
* a link to a file that does not exist fails the selection. A stale index is a
  problem to fix, not a silent gap in what an agent was told;
* every component is opened with `openat` + `O_NOFOLLOW` relative to the memory
  directory's own descriptor, so no symlink anywhere on the path can redirect a
  read outside it — not even one that appears between the check and the open.

A directory the index never references, such as an archive, is never walked
and never read. That is a consequence of selecting by reference, not a special case.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterator
from urllib.parse import unquote, urlsplit

from .errors import AiLinkError


INDEX_NAME = "MEMORY.md"

MAX_INDEX_BYTES = 1024 * 1024
MAX_MEMORY_FILE_BYTES = 512 * 1024
MAX_SELECTION_FILES = 512
MAX_SELECTION_BYTES = 8 * 1024 * 1024

#: ```fenced``` blocks and `inline code` are stripped before links are read.
FENCE_RE = re.compile(r"^[ \t]*(?:```|~~~).*?^[ \t]*(?:```|~~~)[ \t]*$", re.DOTALL | re.MULTILINE)
INLINE_CODE_RE = re.compile(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)", re.DOTALL)
INLINE_LINK_RE = re.compile(r"\[(?:[^\]\\]|\\.)*\]\(\s*<?([^)\s<>]+)>?(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
REFERENCE_LINK_RE = re.compile(r"^[ \t]{0,3}\[[^\]]+\]:[ \t]*<?([^\s<>]+)>?", re.MULTILINE)


def _mount_identity(descriptor: int) -> tuple[str, int]:
    """Return a mount identity, not merely a device number, on Linux."""
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/self/fdinfo/{descriptor}", "rb", buffering=0) as stream:
                raw = stream.read(4097)
        except OSError as error:
            raise AiLinkError(f"cannot read memory descriptor mount identity: {error}") from error
        if len(raw) > 4096:
            raise AiLinkError("memory descriptor mount identity is oversized")
        match = re.search(rb"(?m)^mnt_id:\s*([0-9]+)\s*$", raw)
        if match is None:
            raise AiLinkError("memory descriptor has no Linux mnt_id")
        return ("mnt_id", int(match.group(1)))
    return ("st_dev", int(os.fstat(descriptor).st_dev))


def _require_same_mount(parent: int, child: int, relative: str) -> None:
    if _mount_identity(parent) != _mount_identity(child):
        os.close(child)
        raise AiLinkError(f"memory entry crosses a mount boundary: {relative}")


@dataclass
class Selection:
    """What the index selected, and nothing more."""

    index_bytes: int
    index_sha256: str
    entries: list[tuple[str, bytes]] = field(default_factory=list)

    @property
    def file_count(self) -> int:
        return len(self.entries) + 1  # the index itself counts

    @property
    def total_bytes(self) -> int:
        return self.index_bytes + sum(len(data) for _, data in self.entries)


def strip_code(markdown: str) -> str:
    """Remove fenced blocks and inline code before looking for links."""
    without_fences = FENCE_RE.sub("", markdown)
    return INLINE_CODE_RE.sub("", without_fences)


def iter_link_targets(markdown: str) -> Iterator[str]:
    body = strip_code(markdown)
    for match in INLINE_LINK_RE.finditer(body):
        yield match.group(1)
    for match in REFERENCE_LINK_RE.finditer(body):
        yield match.group(1)


def normalise_target(raw: str) -> str:
    """Turn one link target into a safe relative POSIX path, or refuse.

    Every refusal is a hard failure for the whole selection. A memory index that
    points somewhere it should not is a bug in the index, and quietly dropping
    the entry would hand an agent a silently incomplete picture.
    """
    target = raw.strip()
    if not target:
        raise AiLinkError("empty link target in the memory index")
    if len(target) > 1024:
        raise AiLinkError("memory index link target is unreasonably long")

    split = urlsplit(target)
    if split.scheme or split.netloc:
        raise AiLinkError(f"memory index link is not local: {target!r}")
    if split.query or split.fragment:
        raise AiLinkError(f"memory index link carries a query or fragment: {target!r}")

    decoded = unquote(split.path)
    if decoded != unquote(decoded):
        raise AiLinkError(f"memory index link is doubly percent-encoded: {target!r}")
    if any(character in decoded for character in "\0\r\n\\"):
        raise AiLinkError(f"memory index link contains a control character: {target!r}")
    if decoded.startswith(("/", "~")):
        raise AiLinkError(f"memory index link is not relative: {target!r}")
    # NFC first: two spellings of the same name must not become two entries.
    decoded = unicodedata.normalize("NFC", decoded)

    path = PurePosixPath(decoded)
    if path.is_absolute() or any(part in ("..", "") for part in path.parts):
        raise AiLinkError(f"memory index link escapes the memory directory: {target!r}")
    if path.suffix.lower() != ".md":
        raise AiLinkError(f"memory index link is not a Markdown memory: {target!r}")
    if len(path.parts) > 8:
        raise AiLinkError(f"memory index link is nested too deeply: {target!r}")
    return str(path)


def open_confined(directory_fd: int, relative: str) -> int:
    """Open a file under `directory_fd`, refusing a symlink at every step.

    `openat` with `O_NOFOLLOW` on each component is what makes this safe against
    a symlink swapped in after any check: there is no check, only opens that
    refuse to follow.
    """
    parts = PurePosixPath(relative).parts
    current = os.dup(directory_fd)
    try:
        for part in parts[:-1]:
            nested = os.open(
                part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=current
            )
            _require_same_mount(current, nested, relative)
            previous, current = current, nested
            os.close(previous)
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=current)
        _require_same_mount(current, leaf, relative)
        return leaf
    finally:
        os.close(current)


def read_confined(directory_fd: int, relative: str, limit: int) -> bytes:
    descriptor = open_confined(directory_fd, relative)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise AiLinkError(f"memory entry is not a regular file: {relative}")
        if info.st_size > limit:
            raise AiLinkError(
                f"memory entry {relative} is {info.st_size} bytes, over the {limit} byte limit"
            )
        return os.read(descriptor, limit + 1)[:limit]
    finally:
        os.close(descriptor)


def select(memory_dir: Path) -> Selection:
    """Read `MEMORY.md` and exactly the Markdown files it links to."""
    directory_fd = os.open(str(memory_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        index = read_confined(directory_fd, INDEX_NAME, MAX_INDEX_BYTES)
        try:
            text = index.decode("utf-8")
        except UnicodeDecodeError as error:
            raise AiLinkError("the memory index is not valid UTF-8") from error

        claimed: dict[str, str] = {}
        for raw in iter_link_targets(text):
            relative = normalise_target(raw)
            previous = claimed.get(relative)
            if previous is not None and previous != raw.strip():
                raise AiLinkError(
                    f"the memory index reaches {relative} by two different spellings "
                    f"({previous!r} and {raw.strip()!r}); refusing an ambiguous selection"
                )
            claimed.setdefault(relative, raw.strip())
        if INDEX_NAME in claimed:
            del claimed[INDEX_NAME]
        if len(claimed) + 1 > MAX_SELECTION_FILES:
            raise AiLinkError(
                f"the memory index selects {len(claimed) + 1} files, over the "
                f"{MAX_SELECTION_FILES} file limit"
            )

        from .util import sha256

        selection = Selection(index_bytes=len(index), index_sha256=sha256(index))
        total = len(index)
        for relative in sorted(claimed):
            try:
                data = read_confined(directory_fd, relative, MAX_MEMORY_FILE_BYTES)
            except FileNotFoundError as error:
                raise AiLinkError(
                    f"the memory index links to {relative}, which does not exist"
                ) from error
            except OSError as error:
                # ELOOP from O_NOFOLLOW lands here: a symlinked component.
                raise AiLinkError(f"cannot read memory entry {relative}: {error}") from error
            total += len(data)
            if total > MAX_SELECTION_BYTES:
                raise AiLinkError(
                    f"the selected memory exceeds the {MAX_SELECTION_BYTES} byte limit"
                )
            selection.entries.append((relative, data))
        return selection
    finally:
        os.close(directory_fd)
