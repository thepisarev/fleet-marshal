"""Shared coordinator operator switch for automatic seven-day retention."""
from pathlib import Path


DISABLE_FLAG = Path("/etc/ai-link/disable-retention")


def retention_enabled() -> bool:
    """Only a confirmed absent flag permits destructive automated work."""
    try:
        DISABLE_FLAG.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False
