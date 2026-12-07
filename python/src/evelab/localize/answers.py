"""JSON answer input, scan output, and answer validation."""

from __future__ import annotations

import copy
import difflib
from collections.abc import Collection, Iterable
from pathlib import Path
from typing import Any

from evelab.common import labfiles

from . import manifest
from .errors import LocalizeError
from .model import Analysis, Finding, Segment
from .profile import Answers
from .scenarios import SCENARIOS, Question
from .scenarios.base import current_bridge

_ANSWER_SOURCES = ("from ", "map.", "scenarios.", "site_routes.")


def _stringify(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list | tuple):
        return ", ".join(str(v) for v in value)
    if isinstance(value, dict):
        return ", ".join(f"{k}={v}" for k, v in value.items())
    return str(value)


def parse_json_answers(data: object, source: str) -> dict[str, str]:
    """``{"answers": {id: value}}``, a plain ``{id: value}`` or a filled scan --json."""
    out: dict[str, str] = {}
    if not isinstance(data, dict):
        raise LocalizeError(f"{source}: expected a JSON object", code="ANSWERS")
    if isinstance(data.get("labs"), list):
        for lab in data["labs"]:
            for q in lab.get("questions", []) if isinstance(lab, dict) else []:
                if not isinstance(q, dict) or "id" not in q:
                    continue
                for key in ("answer", "value"):
                    val = _stringify(q.get(key))
                    if val is not None:
                        out[str(q["id"])] = val
                        break
        return out
    table = data.get("answers", data)
    if not isinstance(table, dict):
        raise LocalizeError(f"{source}: 'answers' must be an object", code="ANSWERS")
    for k, v in table.items():
        if k == "schema":
            continue
        val = _stringify(v)
        if val is not None:
            out[str(k)] = val
    return out


def _repo_answer_prefixes(root: Path) -> set[str]:
    """Question-id prefixes valid somewhere in the repo: every committed
    manifest segment ``site_key`` and every registered scenario id."""
    out = set(SCENARIOS)
    for path in labfiles.all_labs(root):
        mpath = manifest.manifest_path_for(path)
        if not mpath.is_file():
            continue
        try:
            m = manifest.find_for(path)
        except LocalizeError:
            continue
        if m is not None:
            out.update(ms.site_key for ms in m.segments if ms.site_key)
    return out


def unused_answer_findings(
    root: Path,
    profile: Answers,
    json_answers: Collection[str],
    seen: set[str],
    site_keys: Iterable[str],
    *,
    all_labs: bool,
    strict: bool,
) -> list[Finding]:
    """Report JSON and TOML answer keys that matched no question or segment.

    ``seen``: the question ids of the labs processed; ``site_keys``: their
    segment site keys (for TOML profile ``[segments.KEY]`` tables).  An unused id whose
    prefix (``<site_key>/`` or ``<scenario>/``) belongs to a processed lab is
    "not a question of this lab" (typo, stale id, e.g. ``vlan`` of an untagged
    segment); with ``--all`` every unused id is unknown; on a subset run an id
    whose prefix is valid elsewhere in the repo belongs to another lab and is
    ignored (answers files are site-wide). Under ``--strict`` an unknown JSON id
    is an error; otherwise a warning.
    """
    findings: list[Finding] = []
    seen_prefixes = {q.split("/", 1)[0] for q in seen}
    repo: set[str] | None = None
    # TOML profile segment keys are site-wide: warn (never fail) only for a
    # key no processed lab and no committed manifest knows.
    known = set(site_keys) | seen_prefixes
    stray = [k for k in profile.segments if k not in known]
    if stray and known:
        repo = _repo_answer_prefixes(root)
        for key in sorted(k for k in stray if k not in repo):
            close = difflib.get_close_matches(key, sorted(repo), n=3, cutoff=0.6)
            hint = f" (did you mean {', '.join(close)}?)" if close else ""
            findings.append(
                Finding(
                    "UNUSED_SEGMENT",
                    "warn",
                    f"profile [segments.{key!r}] matches no segment of any lab{hint}",
                )
            )
    for key in sorted(set(json_answers) - seen):
        prefix, _, rest = key.partition("/")
        if not all_labs:
            if prefix in seen_prefixes:
                if ":" in rest:
                    continue  # per-value id (services/dns:X) of another lab
            else:
                if repo is None:
                    repo = _repo_answer_prefixes(root)
                if prefix in repo:
                    continue
        close = difflib.get_close_matches(key, sorted(seen), n=3, cutoff=0.6)
        hint = f" (did you mean {', '.join(close)}?)" if close else ""
        msg = f"answer {key!r} matches no question of the selected labs{hint}"
        findings.append(
            Finding(
                "BAD_ANSWER",
                "error" if strict else "warn",
                msg if strict else f"{msg}: ignored",
            )
        )
    return findings


def is_answered(q: Question, ans: Answers, lab_id: str) -> bool:
    """The profile/answers already decide this question (no prompt needed)."""
    if q.id.endswith("/enabled") and q.kind == "bool":
        sid = q.scenario or q.id.split("/", 1)[0]
        return ans.scenario_enabled(sid, lab_id) is not None
    return q.default_source.startswith(_ANSWER_SOURCES)


def question_dict(q: Question, ans: Answers, lab_id: str) -> dict[str, Any]:
    return {
        "id": q.id,
        "group": q.group,
        "kind": q.kind,
        "prompt": q.prompt,
        "current": q.current,
        "default": q.default,
        "default_source": q.default_source,
        "choices": q.choices,
        "depends_on": list(q.depends_on),
        "affects": q.affects,
        "segment": q.segment,
        "scenario": q.scenario,
        "notes": list(q.notes),
        "answered": is_answered(q, ans, lab_id),
        "answer": None,
    }


def segment_dict(a: Analysis, seg: Segment) -> dict[str, Any]:
    return {
        "key": seg.key,
        "site_key": seg.site_key,
        "role": seg.role,
        "status": seg.status,
        "networks": list(seg.network_ids),
        "bridge": current_bridge(a, seg),
        "labels": dict(seg.labels),
        "carries": list(seg.carries),
        "schemes": [
            {
                "tag": s.tag,
                "subnet": str(s.subnet) if s.subnet is not None else None,
                "gateway": str(s.gateway) if s.gateway is not None else None,
                "scopes": sorted(s.scopes),
                "members": len(s.members),
                "outliers": len(s.outliers),
            }
            for s in seg.schemes
        ],
    }


def finding_dict(f: Finding) -> dict[str, Any]:
    return {"code": f.code, "severity": f.severity, "msg": f.msg, "refs": f.refs}


def rescan_answers(ans: Answers) -> Answers:
    """``ans`` as seen by the post-write re-scan.

    ``[map.<kind>]`` entries are keyed by the *old* value. After a swap
    (``a = b``, ``b = a``) or a chain (``a = b``, ``c = a``) the written lab holds
    the targets, so re-planning with the same map would rewrite them again and
    fail ``VALIDATION_RESCAN``. Entries whose key is also a target of the same map
    are dropped; the others still catch a value the write left behind.
    """
    pruned = {
        kind: {o: n for o, n in table.items() if o not in set(table.values())}
        for kind, table in ans.maps.items()
    }
    if pruned == ans.maps:
        return ans
    out = copy.deepcopy(ans)
    out.maps = {kind: table for kind, table in pruned.items() if table}
    return out
