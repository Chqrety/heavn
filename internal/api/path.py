from __future__ import annotations

import os
import re


class ErrForbiddenPath(ValueError):
    """Indicates a path inside virtual kernel filesystems (/proc, /sys, /dev)."""


class ErrNotAbsolutePath(ValueError):
    """Indicates a non-absolute filesystem path."""


forbiddenRoots: tuple[str, ...] = ("/proc", "/sys", "/dev")
_leading_slashes_re = re.compile(r"^/+")


def _cleanPath(p: str) -> str:
    if p == "":
        return "."
    collapsed = _leading_slashes_re.sub("/", p)
    return os.path.normpath(collapsed)


def IsForbiddenPath(p: str) -> bool:
    """Cleans p and reports whether it targets /proc, /sys, /dev, or any subpath."""
    cleaned = _cleanPath(p)
    for root in forbiddenRoots:
        if cleaned == root or cleaned.startswith(root + "/"):
            return True
    return False


def CleanBrowsePath(raw: str) -> str:
    """Normalizes the browse path (defaulting empty input to $HOME)
    and rejects non-absolute or forbidden virtual paths.
    """
    target = raw.strip()
    if target == "":
        home = os.path.expanduser("~")
        if not home or home == "~":
            target = "/"
        else:
            target = home

    cleaned = _cleanPath(target)
    if not os.path.isabs(cleaned):
        raise ErrNotAbsolutePath("path must be absolute")
    if IsForbiddenPath(cleaned):
        raise ErrForbiddenPath("forbidden virtual filesystem path")
    return cleaned
