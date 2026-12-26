"""Structural checks on the new bytes of a lab, shared by every tool that edits one.

These hold for any edit: the result parses, only the planned spans changed, and
ids and counts are what they were. Checks of *what* a tool edited (node
attributes, config blobs) stay with that tool.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from .checklabs import check_labs
from .findings import Finding
from .unl import RawEdit, RawLab, verify_outside_spans

__all__ = ["structural_problems"]


def _shape(lab: RawLab) -> dict[str, object]:
    """Everything an in-place edit must leave alone, by the name to report."""
    return {
        "networks": [e.id for e in lab.networks()],
        "nodes": [n.id for n in lab.nodes()],
        "interfaces": [(n.id, i.id) for n in lab.nodes() for i in n.ifaces],
        "configsets": lab.configsets(),
        "configs": sorted((b.scope, b.id) for b in lab.config_blobs()),
        "textobjects": [b.id for b in lab.textobjects()],
        "objects": lab.objects_count(),
    }


def _err(code: str, msg: str, refs: Sequence[str] = ()) -> Finding:
    return Finding(code, "error", msg, list(refs))


def structural_problems(
    before: RawLab,
    data: bytes,
    edits: Sequence[RawEdit],
    *,
    path: Path,
    peers: Sequence[Path] = (),
    expect_lab_id: str | None = None,
) -> tuple[RawLab | None, list[Finding]]:
    """Check ``data`` as ``before`` with exactly ``edits`` applied.

    ``path`` names the candidate; it is not read, and is left out of ``peers``
    for ``check-labs``. ``expect_lab_id`` defaults to the id of ``before``.
    Returns the re-parsed lab (``None`` when it does not parse) and the error
    findings (empty = valid), whose messages do not repeat ``path``.
    """
    try:
        after = RawLab.from_bytes(data, path)
    except Exception as exc:  # noqa: BLE001 - any parse failure is a finding
        return None, [_err("VALIDATION_XML", f"does not parse: {exc}")]
    out: list[Finding] = []
    expect = before.lab_id if expect_lab_id is None else expect_lab_id
    if after.lab_id != expect:
        out.append(_err("VALIDATION_ID", f"lab id {after.lab_id!r} != {expect!r}"))
    if after.read_only:
        out.append(
            _err(
                "VALIDATION_LAYOUT",
                "span index and ElementTree disagree after the edit",
                after.layout_issues,
            )
        )
    new_shape = _shape(after)
    for key, old in _shape(before).items():
        if new_shape[key] != old:
            out.append(_err("VALIDATION_COUNTS", f"{key} changed by the edit"))
    if not verify_outside_spans(before.raw, data, edits):
        out.append(
            _err(
                "VALIDATION_SPANS",
                "bytes differ from the original plus the planned edits",
            )
        )
    try:
        own = path.resolve()
        others = [p for p in peers if p.resolve() != own]
        lines = check_labs(others, candidate=(path, data))
    except Exception as exc:  # noqa: BLE001 - report, never crash validation
        out.append(_err("VALIDATION_CHECK_LABS", f"check-labs crashed: {exc}"))
    else:
        if lines:
            out.append(_err("VALIDATION_CHECK_LABS", "check-labs failed", lines))
    return after, out
