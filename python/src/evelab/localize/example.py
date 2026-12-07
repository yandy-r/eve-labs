"""Build and check the example site profile from lab baselines."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from evelab.common import labfiles
from evelab.common.unl import RawLab

from . import manifest, profile
from .discover import analyse
from .errors import LocalizeError
from .manifest import Manifest
from .model import Analysis, Finding
from .profile import Profile, SegmentAnswer
from .state import baseline_bridge, param_map_kind

EXAMPLE_PROFILE = Path("localize") / "site.example.toml"


def check_example(
    root: Path,
    state: Mapping[str, Any],
    loaded: Mapping[Path, tuple[Manifest, Analysis]],
) -> Finding | None:
    """Compare the existing example profile to the lab baselines."""
    path = root / EXAMPLE_PROFILE
    try:
        want = example_profile_text(root, state, loaded)
    except LocalizeError as exc:
        return Finding("EXAMPLE_PROFILE", "error", f"{path}: {exc}")
    if path.read_text(encoding="utf-8") != want:
        return Finding(
            "STALE_EXAMPLE",
            "error",
            f"{labfiles.rel_path(root, path)} is stale: run "
            "'eve-localize profile --example'",
        )
    return None


def example_profile_text(
    root: Path,
    state: Mapping[str, Any],
    loaded: Mapping[Path, tuple[Manifest, Analysis]] | None = None,
) -> str:
    """``localize/site.example.toml``: author baselines from every manifest.

    Reuse any labs analysed with default options, keyed by resolved lab path.
    """
    prof = Profile(site="example")
    reuse = loaded or {}
    for path in labfiles.all_labs(root):
        cached = reuse.get(path.resolve())
        if cached is not None:
            m, a = cached
        else:
            try:
                m = manifest.find_for(path)
            except LocalizeError as exc:
                raise LocalizeError(f"{labfiles.rel_path(root, path)}: {exc}") from exc
            if m is None:
                continue
            a = analyse(RawLab.read(path), m)
        entry = state.get(a.lab.lab_id)
        segs = {s.key: s for s in a.segments}
        for ms in m.segments:
            seg = segs.get(ms.key)
            key = ms.site_key or (seg.site_key if seg is not None else None)
            if not key or key in prof.segments:
                continue
            b = ms.baseline
            # committed manifest baseline bridge first, then the state.json
            # baseline, then the lab (never a localized bridge)
            bridge = getattr(b, "bridge", None)
            if bridge is None and seg is not None:
                bridge = baseline_bridge(a, seg, entry)
            prof.segments[key] = SegmentAnswer(
                bridge=bridge,
                vlan=b.vlan,
                subnet=b.subnet,
                gateway=b.gateway,
                label=b.label,
            )
        for p in m.params:
            mk = param_map_kind(p.key, p.kind)
            if mk is None:
                continue
            for v in p.baseline:
                prof.maps.setdefault(mk, {}).setdefault(v, v)
    return profile.dumps(prof)
