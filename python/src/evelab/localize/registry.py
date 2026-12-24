"""Module discovery and duplicate checks for the dialect and scenario registries."""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Iterable

from .errors import LocalizeError


def discover_modules(path: Iterable[str], helpers: frozenset[str]) -> tuple[str, ...]:
    """The modules of the package at ``path`` that register themselves, sorted.

    Sub-packages, private modules (``_name``) and ``helpers`` are left out, so a
    new in-tree module needs no registry edit.
    """
    return tuple(
        sorted(
            m.name
            for m in pkgutil.iter_modules(path)
            if not m.ispkg and not m.name.startswith("_") and m.name not in helpers
        )
    )


def import_modules(package: str, names: Iterable[str]) -> None:
    """Import ``package.<name>`` for each of ``names``."""
    for name in names:
        importlib.import_module(f"{package}.{name}")


def check_duplicate(existing: object, new: object, label: str, code: str) -> None:
    """Raise ``code`` when ``existing`` holds ``label`` and is a different class
    from ``new``.  The same class again (module reload) is fine.
    """
    if existing is None:
        return
    old_cls = existing if isinstance(existing, type) else type(existing)
    new_cls = new if isinstance(new, type) else type(new)
    old = f"{old_cls.__module__}.{old_cls.__qualname__}"
    if old != f"{new_cls.__module__}.{new_cls.__qualname__}":
        raise LocalizeError(f"{label} is already registered by {old}", code=code)
