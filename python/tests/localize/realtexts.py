"""Decoded configs of the real labs, read through ``evelab.common.unl`` + ``evelab.common.codec``.

Two views, both read-only and cached per test process:

* :func:`sections` / :func:`text`: every embedded config blob (startup and
  configsets) of one lab stem as ``(header, text)`` sections, header
  ``----- [<scope>] <node id> <node name>``.
* :func:`real_texts` and friends: every decoded config and textobject of all labs.
"""

from __future__ import annotations

import unittest
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from evelab.common.codec import decode_blob
from evelab.localize.model import ConfigText, Node, Store

from .labfiles import read_real, real_lab_paths


@cache
def lab_sections(stem: str) -> tuple[tuple[str, str], ...]:
    """Decoded config blobs of ``labs/**/<stem>.unl`` (empty when absent)."""
    path = next((p for p in real_lab_paths() if p.stem == stem), None)
    if path is None:
        return ()
    lab = read_real(path)
    names = {n.id: n.name for n in lab.nodes()}
    out: list[tuple[str, str]] = []
    for blob in lab.config_blobs():
        decoded = decode_blob(blob.b64)
        if decoded is None or not decoded.text:
            continue
        node = blob.node_id or ""
        out.append((f"----- [{blob.scope}] {node} {names.get(node, '')}", decoded.text))
    return tuple(out)


def sections(stem: str) -> list[tuple[str, str]]:
    return list(lab_sections(stem))


def text(stem: str) -> str:
    """All sections of a lab joined; skips the test if the lab is absent."""
    parts = sections(stem)
    if not parts:
        raise unittest.SkipTest(f"real lab for {stem} not present")
    return "".join(f"{header}\n{body}\n" for header, body in parts)


@dataclass(frozen=True)
class RealText:
    lab: Path
    kind: str  # "config" | "textobject"
    ident: str  # node id or textobject id
    scope: str
    node: Node | None
    text: str

    def ct(self, dialect: str) -> ConfigText:
        store = (
            Store("textobject", self.ident, "-")
            if self.kind == "textobject"
            else Store("startup", "startup", self.scope)
        )
        return ConfigText(
            store=store,
            node_id=None if self.kind == "textobject" else self.ident,
            text=self.text,
            dialect=dialect,
            blob=None,
            path=None,
        )


@cache
def real_texts() -> tuple[RealText, ...]:
    out: list[RealText] = []
    for path in real_lab_paths():
        lab = read_real(path)
        nodes = lab.node_models()
        for b in lab.config_blobs():
            d = decode_blob(b.b64) if not b.self_closing else None
            if d is not None:
                out.append(
                    RealText(
                        path, "config", b.node_id, b.scope, nodes.get(b.node_id), d.text
                    )
                )
        for b in lab.textobjects():
            d = decode_blob(b.b64) if not b.self_closing else None
            if d is not None:
                out.append(RealText(path, "textobject", b.id, "-", None, d.text))
    return tuple(out)


def configs_with_template(*templates: str) -> Iterator[RealText]:
    for rt in real_texts():
        if (
            rt.kind == "config"
            and rt.node is not None
            and rt.node.template in templates
        ):
            yield rt


def textobjects() -> Iterator[RealText]:
    return (rt for rt in real_texts() if rt.kind == "textobject")
