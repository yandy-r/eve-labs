"""Small filesystem helpers shared by the evelab tools."""

from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
from pathlib import Path

__all__ = [
    "atomic_write",
    "fsync_dir",
    "is_root",
    "sha_bytes",
    "sha_file",
    "stage_write",
]


def is_root() -> bool:
    return os.geteuid() == 0


def fsync_dir(path: Path) -> None:
    """Flush directory metadata to disk, ignoring filesystems that reject it."""
    with contextlib.suppress(OSError):
        dfd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def sha_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str | None:
    """Return the hex SHA-256 digest of ``path``, or ``None`` if unreadable."""
    try:
        return sha_bytes(path.read_bytes())
    except OSError:
        return None


def stage_write(
    dest: Path,
    data: bytes,
    *,
    mode: int | None = None,
    owner: tuple[int, int] | None = None,
    tag: str = "evelab",
) -> Path:
    """Write ``data`` to a fsynced temp file next to ``dest``; return its path.

    The caller ``os.replace``-s it over ``dest`` (same filesystem) or unlinks it.
    ``mode=None`` leaves the umask-derived mode of a new file. ``owner`` is
    applied only when running as root.
    """
    tmp = dest.with_name(f".{dest.name}.{tag}-{secrets.token_hex(8)}.tmp")
    # Random name + O_EXCL never follows a planted symlink; mode and owner are
    # set on the descriptor, not by path. Private until then.
    fd = os.open(
        tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666 if mode is None else 0o600
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if mode is not None:
                os.fchmod(fh.fileno(), mode)
            if owner is not None and is_root():
                os.fchown(fh.fileno(), *owner)
            os.fsync(fh.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return tmp


def atomic_write(
    dest: Path, data: bytes, *, mode: int | None = None, tag: str = "evelab"
) -> None:
    """Replace ``dest`` with ``data`` atomically, keeping its mode and owner.

    The owner is copied only when running as root, so EVE (``www-data``) can
    still save the file afterwards. A new file gets the umask-derived mode.
    An explicit ``mode`` (``0o600`` for secrets) is for files private to the
    caller: it wins over the old mode, and the old owner is not copied.
    """
    owner = None
    if mode is None and dest.exists():
        st = dest.stat()
        mode, owner = st.st_mode & 0o7777, (st.st_uid, st.st_gid)
    tmp = stage_write(dest, data, mode=mode, owner=owner, tag=tag)
    try:
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    fsync_dir(dest.parent)
