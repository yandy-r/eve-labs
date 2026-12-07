"""Run-state values and baselines used by apply, revert, and check."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any

from evelab.common.unl import RawLab

from . import apply, manifest, planner
from .discover import AnalyseOptions, analyse
from .errors import LocalizeError
from .manifest import Baseline, Manifest
from .model import Analysis, Finding, Plan, Segment
from .profile import Answers, LabOverride, Profile, SegmentAnswer
from .scenarios.base import ValueMaps, canonical_scheme, current_bridge, primary_label

# Manifest param key/kind -> services [map.<kind>].
_PARAM_MAP_KIND = {"dns": "dns", "ntp": "ntp", "domain": "domain", "sla": "probe"}


def _used_plugin_dialects(a: Analysis) -> dict[str, str]:
    """``{dialect: plugin source file}`` for the plugin dialects ``a`` parsed
    texts with (recorded in ``state.json`` by apply)."""
    from . import dialects

    return {
        ct.dialect: dialects.PLUGIN_SOURCES[ct.dialect]
        for ct in a.texts
        if ct.dialect in dialects.PLUGIN_SOURCES
    }


def _scheme_values(a: Analysis, seg: Segment) -> dict[str, Any]:
    sch = canonical_scheme(seg)
    return {
        "networks": list(seg.network_ids),
        "bridge": current_bridge(a, seg) or None,
        "vlan": sch.tag if sch is not None and isinstance(sch.tag, int) else None,
        "subnet": str(sch.subnet) if sch is not None and sch.subnet else None,
        "gateway": str(sch.gateway) if sch is not None and sch.gateway else None,
        "label": primary_label(seg) if seg.labels else None,
    }


def _service_maps(
    a: Analysis, ans: Answers, popts: planner.PlanOptions
) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for q in planner.collect_questions(a, ans, popts):
        if q.scenario != "services" or q.current is None:
            continue
        kind = q.id.split("/", 1)[1].split(":", 1)[0]
        new = ans.map_value(kind, q.current)
        if new is not None and new != q.current:
            out.setdefault(kind, {})[q.current] = new
    return out


def state_extra(
    a: Analysis,
    ans: Answers,
    popts: planner.PlanOptions,
    prev: Mapping[str, Any] | None,
    plan: Plan | None = None,
) -> dict[str, Any]:
    """``state.json`` entry fields: target values, original baseline, value maps."""
    prev = prev or {}
    vmaps, _ = planner.build_value_maps(a, ans, popts)
    values: dict[str, Any] = {}
    current: dict[str, Any] = {}
    for seg in a.segments:
        cur = _scheme_values(a, seg)
        current[seg.key] = cur
        sa = ans.segment_answer(seg.site_key, a.lab.lab_id, seg.key)
        tgt = dict(cur)
        if not sa.skip:
            for k in ("bridge", "vlan", "subnet", "gateway", "label"):
                v = getattr(sa, k)
                if v is not None and not (k == "vlan" and cur["vlan"] is None):
                    tgt[k] = v if isinstance(v, int | str) else str(v)
            if sa.label is None and seg.labels:
                # template-derived rename (label left unanswered)
                pl = primary_label(seg)
                pn = next((n for n in seg.network_ids if seg.labels.get(n) == pl), "")
                tgt["label"] = vmaps.labels.get(pn, tgt["label"])
        values[seg.key] = tgt
    maps = _service_maps(a, ans, popts)
    base_maps: dict[str, dict[str, str]] = {
        k: dict(v) for k, v in prev.get("baseline_maps", {}).items()
    }
    composed: dict[str, dict[str, str]] = {}
    for kind in set(base_maps) | set(maps):
        old = base_maps.get(kind, {})
        new = maps.get(kind, {})
        res = {o: new.get(c, c) for o, c in old.items()}
        for o, n in new.items():
            if o not in old.values():
                res.setdefault(o, n)
        res = {o: n for o, n in res.items() if o != n}
        if res:
            composed[kind] = res
    return {
        "site_keys": {s.key: s.site_key for s in a.segments},
        "values": values,
        "baseline": _baseline_of(prev, current),
        "baseline_maps": composed,
        "baseline_split": _baseline_split(a, ans, prev),
        "baseline_text_labels": _baseline_text_labels(vmaps, prev, plan),
        "plugin_dialects": {
            **(prev.get("plugin_dialects") or {}),
            **_used_plugin_dialects(a),
        },
    }


def _baseline_text_labels(
    vmaps: ValueMaps, prev: Mapping[str, Any], plan: Plan | None
) -> dict[str, str]:
    """``{label now written in device text: original label}``, composed over runs.

    ``revert`` (and any later apply) feeds the keys back as
    ``PlanOptions.written_labels``, so the references follow the label back
    even when the current label is not distinctive (``MGMTX``)."""
    old: dict[str, str] = {
        str(k): str(v)
        for k, v in (prev.get("baseline_text_labels") or {}).items()
        if isinstance(v, str)
    }
    written: list[str] | None = None
    if plan is not None:
        written = [
            e.text_edit.new
            for e in planner.enabled_edits(plan)
            if e.target != "xml_attr" and e.category in ("label", "cosmetic")
        ]
    res: dict[str, str] = {}
    for cur, orig in old.items():
        res[vmaps.text_labels.get(cur, cur)] = orig
    for o, n in vmaps.text_labels.items():
        if o in old:
            continue
        if written is not None and not any(n in w for w in written):
            continue
        res.setdefault(n, o)
    return {k: v for k, v in sorted(res.items()) if k != v}


def _baseline_of(prev: Mapping[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """The recorded original baseline; ``current`` only for a lab not yet
    localized - a localized lab without one (old state) stays unknown rather
    than recording localized values as the baseline (review fixes)."""
    if prev.get("baseline"):
        return dict(prev["baseline"])
    return {} if prev.get("localized") else current


def saved_plan_state(
    a: Analysis,
    m: Manifest | None,
    plan: Plan,
    opts: apply.ApplyOptions,
    prev: Mapping[str, Any] | None,
    *,
    analysis_options: AnalyseOptions,
) -> dict[str, Any] | None:
    """``state.json`` fields for ``apply --plan`` (a saved plan has no answers):
    the baseline from the file as it is now, the values from the bytes the plan
    writes. None when the planned changes cannot be analysed (apply reports why)."""
    try:
        changes = apply.build_changes(plan, replace(opts, out_dir=None), lab=a.lab)
        after = RawLab.from_bytes(changes.unl.after, Path(plan.lab))
        post = analyse(after, m, analysis_options)
    except LocalizeError:
        return None
    current = {seg.key: _scheme_values(a, seg) for seg in a.segments}
    return {
        "site_keys": {s.key: s.site_key for s in post.segments},
        "values": {seg.key: _scheme_values(post, seg) for seg in post.segments},
        "baseline": _baseline_of(prev or {}, current),
        "plugin_dialects": {
            **((prev or {}).get("plugin_dialects") or {}),
            **_used_plugin_dialects(a),
        },
    }


def _baseline_split(
    a: Analysis, ans: Answers, prev: Mapping[str, Any]
) -> dict[str, dict[str, str]]:
    """Per segment ``{current subnet: original subnet}`` for split maps, so
    ``revert`` can undo a split exactly."""
    out: dict[str, dict[str, str]] = {
        k: dict(v) for k, v in (prev.get("baseline_split") or {}).items()
    }
    for seg in a.segments:
        sa = ans.segment_answer(seg.site_key, a.lab.lab_id, seg.key)
        if sa.skip or not sa.split:
            continue
        nets = [sch.subnet for sch in seg.schemes if sch.subnet is not None]
        old = out.get(seg.key, {})
        res: dict[str, str] = {}
        for src, dst in sa.split.items():
            if src == dst or not any(src.overlaps(n) for n in nets):
                continue
            res[str(dst)] = old.get(str(src), str(src))
        if res:
            out[seg.key] = res
    return out


def param_map_kind(key: str, kind: str) -> str | None:
    for prefix, mk in _PARAM_MAP_KIND.items():
        if key.startswith(prefix):
            return mk
    return "domain" if kind == "domain" else None


def _localized_from_state(
    entry: Mapping[str, Any], m: Manifest | None
) -> tuple[dict[str, Baseline], dict[str, list[str]]]:
    seg_vals: dict[str, Baseline] = {}
    for key, v in (entry.get("values") or {}).items():
        try:
            seg_vals[key] = Baseline(
                bridge=v.get("bridge"),
                label=v.get("label"),
                vlan=v.get("vlan"),
                subnet=IPv4Network(v["subnet"]) if v.get("subnet") else None,
                gateway=IPv4Address(v["gateway"]) if v.get("gateway") else None,
            )
        except (ValueError, AttributeError, TypeError):
            continue
    params: dict[str, list[str]] = {}
    maps = entry.get("baseline_maps") or {}
    if m is not None and maps:
        flat: dict[str, str] = {}
        for table in maps.values():
            flat.update(table)
        for p in m.params:
            # The param's own map kind wins: dns 1.1.1.1 and probe 1.1.1.1 may go
            # to different values.
            mk = param_map_kind(p.key, p.kind)
            table = maps.get(mk, {}) if mk is not None else flat
            vals = [table.get(v, v) for v in p.baseline]
            if vals != p.baseline:
                params[p.key] = [v for v in vals if v != ""]
    return seg_vals, params


def revert_answers(
    a: Analysis, m: Manifest | None, entry: Mapping[str, Any] | None
) -> Answers | None:
    """Answers whose targets are the recorded / manifest baselines."""
    ans = Profile()
    lab = ans.labs.setdefault(a.lab.lab_id, LabOverride())
    known = False
    base = (entry or {}).get("baseline") or {}
    for seg in a.segments:
        rec = next(
            (
                v
                for v in base.values()
                if set(v.get("networks") or []) & set(seg.network_ids)
            ),
            None,
        )
        sa = SegmentAnswer()
        if rec is not None:
            known = True
            sa.bridge = rec.get("bridge")
            sa.vlan = rec.get("vlan")
            sa.subnet = IPv4Network(rec["subnet"]) if rec.get("subnet") else None
            sa.gateway = IPv4Address(rec["gateway"]) if rec.get("gateway") else None
            sa.label = rec.get("label")
        split = ((entry or {}).get("baseline_split") or {}).get(seg.key)
        if split:
            try:
                sa.split = {IPv4Network(k): IPv4Network(v) for k, v in split.items()}
                known = True
            except ValueError:
                pass
        ms = m.segment(seg.key) if m is not None else None
        if ms is not None:
            b = ms.baseline
            for k in ("bridge", "label", "vlan", "subnet", "gateway"):
                if getattr(b, k) is not None:
                    setattr(sa, k, getattr(b, k))
                    known = True
        lab.segments[seg.key] = sa
    for kind, table in ((entry or {}).get("baseline_maps") or {}).items():
        for orig, cur in table.items():
            if cur:
                ans.maps.setdefault(kind, {})[cur] = orig
                known = True
    return ans if known else None


def check_lab(
    an: Analysis, m: Manifest | None, entry: Mapping[str, Any], rel: str
) -> list[Finding]:
    """Check a lab with cloud networks against its manifest and recorded state."""
    localized = bool(entry.get("localized"))
    seg_vals, params = _localized_from_state(entry, m) if localized else ({}, {})
    findings = manifest.check(an, m, localized=seg_vals, localized_params=params)
    if not localized:
        return findings
    if m is not None:
        if any(f.code == "NOT_AT_BASELINE" for f in findings):
            plain = manifest.check(an, m, leaks=False)
            if not any(f.code == "NOT_AT_BASELINE" for f in plain):
                findings.append(_reverted(rel))
        return findings
    base = entry.get("baseline") or {}
    values = entry.get("values") or {}
    for seg in an.segments:
        cur = _scheme_values(an, seg)
        b, v = base.get(seg.key), values.get(seg.key)
        if not b or not v:
            continue
        keys = ("vlan", "subnet", "gateway", "label")
        if any(b.get(k) != v.get(k) for k in keys) and all(
            cur.get(k) == b.get(k) for k in keys
        ):
            findings.append(_reverted(rel))
            break
    return findings


def _reverted(rel: str) -> Finding:
    return Finding(
        "REVERTED_BY_EVE",
        "warn",
        f"{rel}: state.json says localized but the lab holds baseline values "
        "(reverted by EVE? the UI saves its own copy): re-run apply",
    )


def baseline_bridge(
    a: Analysis, seg: Segment, entry: Mapping[str, Any] | None
) -> str | None:
    """The segment's pre-localization bridge: the ``state.json`` baseline when
    the lab is localized (matched by segment key, else by network ids), else
    the lab's current bridge (a localized bridge must not
    leak into the committed example profile)."""
    base = (entry or {}).get("baseline") or {}
    if entry and entry.get("localized") and isinstance(base, Mapping):
        hit = base.get(seg.key)
        if not isinstance(hit, Mapping):
            nets = set(seg.network_ids)
            hit = next(
                (
                    v
                    for v in base.values()
                    if isinstance(v, Mapping) and nets & set(v.get("networks") or ())
                ),
                None,
            )
        if isinstance(hit, Mapping) and "bridge" in hit:
            return hit.get("bridge") or None
    return current_bridge(a, seg) or None
