"""Scenario registry.

``SCENARIOS`` maps scenario id -> instance. Built-in scenario modules register
themselves with :func:`register_scenario` when :func:`load_builtin` imports them
(the planner and CLI call it; it is idempotent). ``PARAM_KINDS`` is the parameter
kind registry from :mod:`.base`.
"""

from __future__ import annotations

from typing import TypeVar

from ..registry import check_duplicate, discover_modules, import_modules
from .base import (
    PARAM_KINDS,
    Answers,
    Claim,
    ParamKind,
    PlanFragment,
    Question,
    Scenario,
    SubnetMap,
    ValueMaps,
    apply_answer,
    register_param_kind,
)

__all__ = [
    "BUILTIN_MODULES",
    "HELPER_MODULES",
    "PARAM_KINDS",
    "SCENARIOS",
    "Answers",
    "Claim",
    "ParamKind",
    "PlanFragment",
    "Question",
    "Scenario",
    "SubnetMap",
    "ValueMaps",
    "apply_answer",
    "load_builtin",
    "ordered",
    "register_param_kind",
    "register_scenario",
]

SCENARIOS: dict[str, Scenario] = {}

# Helper modules in this package that are not scenarios (never auto-imported).
HELPER_MODULES = frozenset({"base", "extra_common"})


# Import order does not matter: ``ordered`` sorts by ``order`` then id.
BUILTIN_MODULES: tuple[str, ...] = discover_modules(__path__, HELPER_MODULES)

T = TypeVar("T")


def register_scenario(obj: T) -> T:
    """Register a scenario class (instantiated with no arguments) or instance.

    Re-registering the same class (module reload) replaces the entry; a
    *different* class under an existing id raises ``SCENARIO_DUPLICATE``.
    """
    inst = obj() if isinstance(obj, type) else obj
    sid = getattr(inst, "id", None)
    if not sid:
        raise ValueError(f"scenario {obj!r} has no id")
    check_duplicate(SCENARIOS.get(sid), inst, f"scenario {sid!r}", "SCENARIO_DUPLICATE")
    SCENARIOS[sid] = inst  # type: ignore[assignment]
    return obj


_loaded = False


def load_builtin() -> dict[str, Scenario]:
    """Import every built-in scenario module, once."""
    global _loaded
    if not _loaded:
        import_modules(__name__, BUILTIN_MODULES)
        _loaded = True
    return SCENARIOS


def ordered() -> list[Scenario]:
    """Registered scenarios sorted by ``order`` then id."""
    load_builtin()
    return sorted(SCENARIOS.values(), key=lambda s: (s.order, s.id))
