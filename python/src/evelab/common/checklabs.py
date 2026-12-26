"""Validate EVE-NG lab files.

Checks every tracked (or given) `.unl` file:
  - is well-formed XML with a `<lab>` root element
  - has a non-empty `id` attribute on `<lab>` (EVE 7 rejects labs without one)
  - that `id` is unique across all labs

Usage: scripts/check-labs.py [FILE ...]   (default: all `*.unl` tracked by git)
Exits non-zero on any failure.
"""

from __future__ import annotations

import io
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from pathlib import Path


def tracked_labs() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.unl"],
        check=True,
        capture_output=True,
    ).stdout
    return [Path(p) for p in out.decode().split("\0") if p]


def check_labs(
    paths: Sequence[Path], *, candidate: tuple[Path, bytes] | None = None
) -> list[str]:
    """Return diagnostics in input order, without writing to either stream.

    ``candidate`` is a lab not written yet, as the path to report and its bytes;
    it is checked after ``paths``.
    """
    errors: list[str] = []
    seen: dict[str, Path] = {}

    sources: list[tuple[Path, Path | io.BytesIO]] = [(p, p) for p in paths]
    if candidate is not None:
        sources.append((candidate[0], io.BytesIO(candidate[1])))

    for path, source in sources:
        try:
            root = ET.parse(source).getroot()
        except (ET.ParseError, OSError) as exc:
            errors.append(f"{path}: invalid XML: {exc}")
            continue
        if root.tag != "lab":
            errors.append(f"{path}: root element is <{root.tag}>, expected <lab>")
            continue
        lab_id = (root.get("id") or "").strip()
        if not lab_id:
            errors.append(f"{path}: <lab> is missing an id attribute")
        elif lab_id in seen:
            errors.append(f"{path}: duplicate lab id {lab_id} (also in {seen[lab_id]})")
        else:
            seen[lab_id] = path

    return [f"ERROR {err}" for err in errors]


def main(argv: list[str]) -> int:
    files = [Path(a) for a in argv if a.endswith(".unl")] if argv else tracked_labs()
    errors = check_labs(files)
    for err in errors:
        print(err, file=sys.stderr)
    print(f"check-labs: {len(files)} lab(s) checked, {len(errors)} error(s)")
    return 1 if errors else 0
