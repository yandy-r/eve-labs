"""Small filesystem helpers shared by the evelab tools."""

from __future__ import annotations

import contextlib
import hashlib
import os
import tempfile
from pathlib import Path

__all__ = ["atomic_write", "fsync_dir", "is_root", "sha_bytes", "sha_file"]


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


def atomic_write(dest: Path, data: bytes, *, tag: str = "evelab") -> None:
    """Replace ``dest`` with ``data`` atomically, keeping its mode and owner.

    The temp file (random name, created exclusively) sits next to ``dest``
    (same filesystem), is fsynced and then
    ``os.replace``-d over it. The owner is copied only when running as root,
    so EVE (``www-data``) can still save the lab afterwards.
    """
    st = dest.stat() if dest.exists() else None
    # mkstemp: random name, O_EXCL, never follows a planted symlink; mode and
    # owner are set on the descriptor, not by path.
    fd, name = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.{tag}-")
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o644 if st is None else st.st_mode & 0o7777)
            if st is not None and is_root():
                os.fchown(fh.fileno(), st.st_uid, st.st_gid)
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    fsync_dir(dest.parent)
