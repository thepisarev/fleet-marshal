"""Ownership and mode policy for shared macOS installation parents."""

import os
import stat
from collections.abc import Collection


def trusted_shared_parent(
    info: os.stat_result,
    *,
    root_uid: int,
    wheel_gid: int,
    executor_uid: int,
    executor_groups: Collection[int],
) -> bool:
    """Accept a shared directory owned by root:wheel or the executor's account."""
    return (
        stat.S_ISDIR(info.st_mode)
        and not info.st_mode & stat.S_IWOTH
        and (
            (info.st_uid == root_uid and info.st_gid == wheel_gid)
            or (info.st_uid == executor_uid and info.st_gid in executor_groups)
        )
    )
