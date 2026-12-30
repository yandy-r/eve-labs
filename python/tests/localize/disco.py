"""Cached discovery runs (read-only) and the plan helpers shared by the tests.

Discovery of the backbone lab takes a few seconds; each real lab and minilab is
analysed once per test process.  Results must not be mutated by tests.
"""

from __future__ import annotations

import unittest
from functools import cache
from pathlib import Path

from evelab.common.unl import RawLab
from evelab.localize import apply
from evelab.localize.discover import AnalyseOptions, Discovery, discover
from evelab.localize.model import Analysis, Plan
from evelab.localize.profile import LabOverride, Profile, ScenarioAnswer, SecretRef
from evelab.localize.scenarios.base import Question

from .labfiles import (
    minilab,
    no_cloud_lab_stems,
    read_real,
    real_lab_paths,
    temp_lab_copy,
)

SDWAN = "vxlan_evpn_multi-site_sdwan_only"
BACKBONE = "vxlan_evpn_multi-site_with_backbone"
JUNOS = "vxlan_evpn_multi-site_junos"
AZURE = "azure_asa_vpn"
LAB1 = "lab1-ei-v01"
NEXUS_VPC = "cisco_nexus_9000v_vpc_concept_lab"
CCIE_EI = "ccie_enterprise_infrastructure_practice_lab"
# derived from the tree (labs without cloud networks), not a hand-kept list
NO_CLOUD = no_cloud_lab_stems()


def real_path(stem: str):
    for path in real_lab_paths():
        if path.stem == stem:
            return path
    return None


@cache
def real(stem: str) -> Discovery | None:
    """Discovery of the real lab ``labs/**/<stem>.unl`` (None when absent)."""
    path = real_path(stem)
    if path is None:
        return None
    return discover(read_real(path))


@cache
def mini(stem: str, include_outliers: bool = False) -> Discovery:
    return discover(
        minilab(stem), None, AnalyseOptions(include_outliers=include_outliers)
    )


def real_analysis(stem: str) -> Analysis:
    """Analysis of a real lab; skips the test when the lab is absent."""
    d = real(stem)
    if d is None:
        raise unittest.SkipTest(f"{stem} lab not present")
    return d.analysis


def copy_real(stem: str) -> Path:
    """Writable temp copy of a real lab; skips the test when the lab is absent."""
    src = real_path(stem)
    if src is None:
        raise unittest.SkipTest(f"{stem} lab not present")
    return temp_lab_copy(src, stem)


def write_changes(plan: Plan, lab: RawLab) -> None:
    """Write the plan's changes over the files of ``lab`` (a temp copy)."""
    ch = apply.build_changes(plan, apply.ApplyOptions(), lab=lab)
    for fc in ch.files:
        fc.dest.write_bytes(fc.after)


def qmap(questions: list[Question]) -> dict[str, Question]:
    return {q.id: q for q in questions}


def azure_answers(lab: RawLab, psk: str | None = None, **options: object) -> Profile:
    """Profile that enables ``azure_s2s`` for ``lab`` with the given options."""
    ans = Profile()
    ans.labs[lab.lab_id] = LabOverride(
        scenarios={"azure_s2s": ScenarioAnswer(enabled=True, options=dict(options))}
    )
    if psk is not None:
        ans.secrets["azure_s2s.psk"] = SecretRef(value=psk)
    return ans
