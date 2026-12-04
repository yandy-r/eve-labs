"""Config stores: embedded startup/configset blobs, textobjects and sidecars (5.3).

``load_texts`` turns everything a lab carries as text into ``ConfigText`` objects:

* ``<configs>`` blobs -> ``Store("startup", "startup", "startup")``;
* ``<configset name=X>`` blobs -> ``Store("configset", X, X)``;
* ``<textobject id=N>`` data -> ``Store("textobject", N, "-")`` (``node_id=""``);
* sidecar files ``<dir>/NN_<node name>.txt`` -> ``Store("sidecar", <relpath>, scope)``
  where ``relpath`` is relative to the lab's directory (POSIX form) and ``scope`` is
  the scope of the blob it mirrors, else the node's active scope.

Sidecar directories are resolved in order: manifest ``sidecar_dirs``;
``<stem>_cfgs`` plus its per-set subdirectories; ``<stem>*_cfgs`` (directories that
are the exact ``_cfgs`` of another lab next to this one are excluded).  More than
one ``<stem>*_cfgs`` match without a manifest entry is ``blocker SIDECAR_AMBIGUOUS``
and no sidecar is loaded.
A file is accepted only when ``NN`` is a node id **and** the name equals that
node's name (``warn SIDECAR_MISMATCH`` otherwise); the manifest ``[sidecar_map]``
(``"file" = "node id"``, key = file name, set-relative ``<set>/<file>`` or
lab-relative path) forces a mapping.

Per-set sidecars: a subdirectory ``<stem>_cfgs/<set>/`` (only under the exact
``<stem>_cfgs``, never under a glob match) holds the sidecars of configset
``<set>``; they take that scope instead of mirror detection.  A manifest
``sidecar_dirs`` entry may name ``<stem>_cfgs/<set>`` directly; with manifest
entries, only the listed directories are loaded.  A set that matches no
``<configset>`` of the lab is ``blocker SIDECAR_SET_UNKNOWN`` and its files are not
loaded.  A node with a sidecar both at the top level and in a set (or twice in one
set) is ``warn SIDECAR_DUPLICATE``; one sidecar per set is normal.

Sidecars are read as bytes and decoded as UTF-8 with ``surrogateescape``; the
text is **not** newline-normalised, so spans are exact.

Mirror detection: a sidecar that is byte-identical to one of its node's decoded
blobs gets ``mirror_of = (store scope, node_id)`` (scope = ``"startup"`` or the
configset name).  When several scopes match, the node's active scope wins, then
the manifest ``canonical_scope``, then ``startup``, then document order.

Opaque texts (``ConfigText.opaque``) produce no facts: undecodable/binary blobs
(``text=""``, ``blob=None``) and decodable garbage such as the VPCS config ``ZmY=``
(``"ff"``; ``blob`` kept, ``text`` kept).  Empty blobs are opaque too.  Each gets an
``info`` finding.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Literal

from evelab.common.codec import DecodedBlob, decode_blob

from .errors import LocalizeError
from .model import ConfigText, Finding, Node, Store

if TYPE_CHECKING:
    from evelab.common.unl import RawBlob, RawLab

    from .manifest import Manifest

__all__ = [
    "SIDECAR_RE",
    "SidecarDirs",
    "active_scope",
    "blob_store",
    "find_sidecar_dirs",
    "is_garbage_text",
    "load_texts",
    "sidecar_set_dirs",
]

SIDECAR_RE = re.compile(r"^(\d+)_(.+)\.txt$")
SIDECAR_SUFFIX = "_cfgs"
TEXTOBJECT_DIALECT = "eve_html"
FALLBACK_DIALECT = "generic"
SIDECAR_ENCODING = "utf-8"
SIDECAR_ERRORS = "surrogateescape"


# A decodable blob whose stripped text is one short token with no dots (the VPCS
# config "ff") carries no configuration: it is treated as opaque.
_GARBAGE_MAX = 16


# ------------------------------------------------------------------ helpers


def active_scope(node: Node | None, configsets: Mapping[str, str]) -> str:
    """Scope a node boots from: its configset name, else ``"startup"``."""
    if node is not None and node.config_attr in configsets:
        return configsets[node.config_attr]
    return "startup"


def blob_store(blob: RawBlob) -> Store:
    """``Store`` of an embedded config or textobject blob."""
    if blob.kind == "textobject":
        return Store("textobject", blob.id, "-")
    if blob.scope == "startup":
        return Store("startup", "startup", "startup")
    name = blob.scope[3:] if blob.scope.startswith("cs:") else blob.scope
    return Store("configset", name, name)


def is_garbage_text(text: str) -> bool:
    """True for decodable text that cannot hold configuration (e.g. ``"ff"``)."""
    s = text.strip()
    if not s:
        return True
    return (
        len(s) <= _GARBAGE_MAX
        and not any(c.isspace() for c in s)
        and "." not in s
        and ":" not in s
    )


def _text_bytes(blob: DecodedBlob) -> bytes:
    return blob.text.encode(blob.encoding)


# ------------------------------------------------------------- dialect pick


def _dialect_name(
    node: Node | None,
    text: str,
    override: str | None,
    findings: list[Finding],
    ref: str,
) -> str:
    from . import dialects

    try:
        return dialects.pick(node, text, override).name
    except LocalizeError as exc:
        if override:
            findings.append(
                Finding(
                    "UNKNOWN_DIALECT",
                    "error",
                    f"{ref}: dialect override {override!r} is not registered "
                    f"({exc}); using content detection",
                    [ref],
                )
            )
            try:
                return dialects.pick(node, text).name
            except LocalizeError:
                pass
        return FALLBACK_DIALECT


def _textobject_dialect() -> str:
    from . import dialects

    try:
        return dialects.get(TEXTOBJECT_DIALECT).name
    except LocalizeError:
        return FALLBACK_DIALECT


def _override(manifest: Manifest | None, node_id: str) -> str | None:
    if manifest is None:
        return None
    ov = manifest.nodes.get(node_id)
    return ov.dialect if ov is not None and ov.dialect else None


# ------------------------------------------------------------ embedded blobs


def _embedded(
    lab: RawLab,
    nodes: Mapping[str, Node],
    manifest: Manifest | None,
    findings: list[Finding],
) -> list[ConfigText]:
    out: list[ConfigText] = []
    for blob in lab.config_blobs():
        store = blob_store(blob)
        node_id = blob.node_id or blob.id
        node = nodes.get(node_id)
        ref = f"{store.scope}:{node_id}"
        if node is None:
            findings.append(
                Finding(
                    "ORPHAN_CONFIG",
                    "info",
                    f"config {node_id} in {store.scope} has no matching node",
                    [ref],
                )
            )
        decoded = None if blob.self_closing else decode_blob(blob.b64)
        if decoded is None:
            why = "self-closing" if blob.self_closing else "undecodable or binary"
            if blob.self_closing or not blob.b64.strip():
                why = "empty"
            findings.append(
                Finding(
                    "OPAQUE_BLOB",
                    "info",
                    f"{ref}: config is {why}; no facts are read from it",
                    [ref],
                )
            )
            out.append(
                ConfigText(
                    store, node_id, "", FALLBACK_DIALECT, None, None, opaque=True
                )
            )
            continue
        if is_garbage_text(decoded.text):
            what = "empty" if not decoded.text.strip() else f"{decoded.text.strip()!r}"
            findings.append(
                Finding(
                    "OPAQUE_BLOB",
                    "info",
                    f"{ref}: config is {what}; no facts are read from it",
                    [ref],
                )
            )
            out.append(
                ConfigText(
                    store,
                    node_id,
                    decoded.text,
                    FALLBACK_DIALECT,
                    decoded,
                    None,
                    opaque=True,
                )
            )
            continue
        dialect = _dialect_name(
            node, decoded.text, _override(manifest, node_id), findings, ref
        )
        out.append(ConfigText(store, node_id, decoded.text, dialect, decoded, None))
    for node in nodes.values():
        if node.config_attr == "1" and not any(
            ct.node_id == node.id and ct.store.kind == "startup" for ct in out
        ):
            findings.append(
                Finding(
                    "MISSING_BLOB",
                    "info",
                    f'node {node.id} ({node.name}) has config="1" but no startup '
                    "config",
                    [f"node:{node.id}"],
                )
            )
    return out


def _textobjects(lab: RawLab, findings: list[Finding]) -> list[ConfigText]:
    out: list[ConfigText] = []
    for blob in lab.textobjects():
        store = blob_store(blob)
        ref = f"textobject:{blob.id}"
        decoded = None if blob.self_closing else decode_blob(blob.b64)
        if decoded is None or not decoded.text.strip():
            if blob.b64.strip():
                findings.append(
                    Finding(
                        "OPAQUE_BLOB",
                        "info",
                        f"{ref}: data is undecodable or binary; skipped",
                        [ref],
                    )
                )
            text = decoded.text if decoded is not None else ""
            out.append(
                ConfigText(
                    store, "", text, FALLBACK_DIALECT, decoded, None, opaque=True
                )
            )
            continue
        out.append(
            ConfigText(store, "", decoded.text, _textobject_dialect(), decoded, None)
        )
    return out


# ------------------------------------------------------------------ sidecars


@dataclass
class SidecarDirs:
    """Resolved sidecar directories (``source``: manifest | exact | glob | none).

    ``sets`` maps each per-set directory in ``dirs`` to its set (configset) name.
    """

    dirs: list[Path]
    source: Literal["manifest", "exact", "glob", "none", "ambiguous"]
    findings: list[Finding]
    sets: dict[Path, str] = field(default_factory=dict)


def sidecar_set_dirs(lab_path: Path) -> list[Path]:
    """Per-set subdirectories of the exact ``<stem>_cfgs`` of ``lab_path``, sorted."""
    lab_path = Path(lab_path)
    exact = lab_path.parent / f"{lab_path.stem}{SIDECAR_SUFFIX}"
    if not exact.is_dir():
        return []
    return sorted(d for d in exact.iterdir() if d.is_dir())


def _set_name(d: Path, exact: Path) -> str | None:
    """Set name of ``d`` when it is a direct subdirectory of ``exact``."""
    try:
        same = d.parent.resolve() == exact.resolve()
    except OSError:
        return None
    return d.name if same else None


def find_sidecar_dirs(lab_path: Path, manifest: Manifest | None) -> SidecarDirs:
    """Resolve the sidecar directories of ``lab_path`` (design 5.3)."""
    lab_path = Path(lab_path)
    parent = lab_path.parent
    stem = lab_path.stem
    exact = parent / f"{stem}{SIDECAR_SUFFIX}"
    findings: list[Finding] = []
    if manifest is not None and manifest.sidecar_dirs:
        dirs: list[Path] = []
        sets: dict[Path, str] = {}
        for entry in manifest.sidecar_dirs:
            d = parent / PurePosixPath(entry)
            if d.is_dir():
                dirs.append(d)
                name = _set_name(d, exact)
                if name is not None:
                    sets[d] = name
            else:
                findings.append(
                    Finding(
                        "SIDECAR_DIR_MISSING",
                        "warn",
                        f"manifest sidecar_dirs entry {entry!r} is not a directory",
                        [entry],
                    )
                )
        return SidecarDirs(dirs, "manifest", findings, sets)
    if exact.is_dir():
        set_dirs = sidecar_set_dirs(lab_path)
        return SidecarDirs(
            [exact, *set_dirs], "exact", findings, {d: d.name for d in set_dirs}
        )
    candidates = []
    if parent.is_dir():
        for d in sorted(parent.iterdir()):
            name = d.name
            if not (
                d.is_dir() and name.startswith(stem) and name.endswith(SIDECAR_SUFFIX)
            ):
                continue
            owner = name[: -len(SIDECAR_SUFFIX)]
            if owner != stem and (parent / f"{owner}.unl").is_file():
                continue  # the exact sidecar dir of another lab
            candidates.append(d)
    if not candidates:
        return SidecarDirs([], "none", findings)
    if len(candidates) == 1:
        return SidecarDirs(candidates, "glob", findings)
    names = [d.name for d in candidates]
    findings.append(
        Finding(
            "SIDECAR_AMBIGUOUS",
            "blocker",
            f"{len(names)} sidecar directories match {stem}*{SIDECAR_SUFFIX} "
            f"({', '.join(names)}); set sidecar_dirs in the manifest",
            names,
        )
    )
    return SidecarDirs([], "ambiguous", findings)


def _relpath(path: Path, base: Path) -> str:
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.as_posix()


def _map_lookup(
    sidecar_map: Mapping[str, str], rel: str, name: str, set_name: str | None = None
) -> str | None:
    if rel in sidecar_map:
        return sidecar_map[rel]
    if set_name is not None and f"{set_name}/{name}" in sidecar_map:
        return sidecar_map[f"{set_name}/{name}"]
    return sidecar_map.get(name)


def _candidate_files(
    dirs: list[Path],
    parent: Path,
    sidecar_map: Mapping[str, str],
    sets: Mapping[Path, str],
    exact: Path,
) -> list[tuple[Path, str | None]]:
    """``(file, set name or None)`` of every sidecar candidate, in load order.

    A lab-relative ``[sidecar_map]`` key adds its file even outside the loaded
    dirs, except a file inside a per-set dir that is not loaded (unlisted set).
    """
    files: dict[Path, str | None] = {}
    for d in dirs:
        for f in sorted(d.iterdir()):
            if f.is_file():
                files[f] = sets.get(d)
    for key in sidecar_map:
        if "/" in key:
            f = parent / PurePosixPath(key)
            if f.is_file() and f not in files and _set_name(f.parent, exact) is None:
                files[f] = None
    return list(files.items())


def _pick_mirror(
    raw: bytes,
    node: Node | None,
    embedded: list[ConfigText],
    configsets: Mapping[str, str],
    canonical: str | None,
) -> tuple[str | None, bool]:
    """(mirrored scope, node has decodable blobs)."""
    same = [ct for ct in embedded if ct.blob is not None and not ct.opaque]
    if not same:
        return None, False
    hits = [ct.store.scope for ct in same if _text_bytes(ct.blob) == raw]
    if not hits:
        return None, True
    order = [active_scope(node, configsets), canonical, "startup"]
    for pref in order:
        if pref in hits:
            return pref, True
    return hits[0], True


def _sidecars(
    lab: RawLab,
    nodes: Mapping[str, Node],
    manifest: Manifest | None,
    embedded: list[ConfigText],
    findings: list[Finding],
) -> list[ConfigText]:
    lab_path = Path(lab.path)
    parent = lab_path.parent
    resolved = find_sidecar_dirs(lab_path, manifest)
    findings.extend(resolved.findings)
    sidecar_map = dict(manifest.sidecar_map) if manifest is not None else {}
    configsets = lab.configsets()
    canonical = manifest.canonical_scope if manifest is not None else None
    by_node: dict[str, list[ConfigText]] = {}
    for ct in embedded:
        by_node.setdefault(ct.node_id, []).append(ct)

    out: list[ConfigText] = []
    set_scopes = set(configsets.values())
    unknown = sorted(
        {name for name in resolved.sets.values() if name not in set_scopes}
    )
    for name in unknown:
        dirs = [_relpath(d, parent) for d, s in resolved.sets.items() if s == name]
        findings.append(
            Finding(
                "SIDECAR_SET_UNKNOWN",
                "blocker",
                f"sidecar set {name!r} ({', '.join(dirs)}) matches no configset "
                "of the lab; its sidecars are not loaded",
                dirs,
            )
        )
    seen_top: dict[str, str] = {}
    seen_set: dict[tuple[str, str], str] = {}
    any_set: dict[str, str] = {}
    exact = parent / f"{lab_path.stem}{SIDECAR_SUFFIX}"
    candidates = _candidate_files(
        resolved.dirs, parent, sidecar_map, resolved.sets, exact
    )
    for f, set_name in candidates:
        if set_name in unknown:
            continue
        rel = _relpath(f, parent)
        forced = _map_lookup(sidecar_map, rel, f.name, set_name)
        m = SIDECAR_RE.match(f.name)
        if forced is not None:
            node_id = forced
            node = nodes.get(node_id)
            if node is None:
                findings.append(
                    Finding(
                        "SIDECAR_MISMATCH",
                        "warn",
                        f"{rel}: sidecar_map names node {node_id}, which does not "
                        "exist; skipped",
                        [rel],
                    )
                )
                continue
        elif m is None:
            continue  # not NN_name.txt: ignored silently
        else:
            node_id, name = m.group(1), m.group(2)
            node = nodes.get(node_id)
            if node is None or node.name != name:
                actual = "no such node" if node is None else f"node is {node.name!r}"
                findings.append(
                    Finding(
                        "SIDECAR_MISMATCH",
                        "warn",
                        f"{rel}: id {node_id} / name {name!r} does not match the lab "
                        f"({actual}); skipped",
                        [rel],
                    )
                )
                continue
        raw = f.read_bytes()
        text = raw.decode(SIDECAR_ENCODING, SIDECAR_ERRORS)
        if set_name is None:
            dup = seen_top.get(node_id) or any_set.get(node_id)
            seen_top.setdefault(node_id, rel)
        else:
            dup = seen_set.get((node_id, set_name)) or seen_top.get(node_id)
            seen_set.setdefault((node_id, set_name), rel)
            any_set.setdefault(node_id, rel)
        if dup is not None:
            findings.append(
                Finding(
                    "SIDECAR_DUPLICATE",
                    "warn",
                    f"node {node_id} has more than one sidecar "
                    f"({dup}, {rel}); both are kept",
                    [dup, rel],
                )
            )
        own = by_node.get(node_id, [])
        if set_name is not None:
            own = [ct for ct in own if ct.store.scope == set_name]
            mirror, has_blobs = _pick_mirror(raw, node, own, configsets, canonical)
            scope = set_name
        else:
            mirror, has_blobs = _pick_mirror(raw, node, own, configsets, canonical)
            scope = mirror if mirror is not None else active_scope(node, configsets)
        store = Store("sidecar", rel, scope)
        if b"\x00" in raw or is_garbage_text(text):
            findings.append(
                Finding(
                    "OPAQUE_BLOB",
                    "info",
                    f"{rel}: sidecar is empty or binary; no facts are read from it",
                    [rel],
                )
            )
            out.append(
                ConfigText(store, node_id, text, FALLBACK_DIALECT, None, f, opaque=True)
            )
            continue
        if mirror is None and has_blobs:
            findings.append(
                Finding(
                    "SIDECAR_INDEPENDENT",
                    "info",
                    f"{rel}: differs from every embedded config of node {node_id}; "
                    "edited as an independent store",
                    [rel],
                )
            )
        dialect = _dialect_name(node, text, _override(manifest, node_id), findings, rel)
        mirror_of = (mirror, node_id) if mirror is not None else None
        out.append(ConfigText(store, node_id, text, dialect, None, f, mirror_of))
    return out


# --------------------------------------------------------------------- entry


def load_texts(
    lab: RawLab,
    nodes: Mapping[str, Node] | None = None,
    manifest: Manifest | None = None,
    *,
    textobjects: bool = True,
) -> tuple[list[ConfigText], list[Finding]]:
    """All config texts of ``lab`` (embedded, textobjects, sidecars) + findings.

    Order: embedded blobs in document order, textobjects, sidecars sorted by path.
    ``nodes`` defaults to ``lab.node_models()``.
    """
    if nodes is None:
        nodes = lab.node_models()
    findings: list[Finding] = []
    embedded = _embedded(lab, nodes, manifest, findings)
    texts = list(embedded)
    if textobjects:
        texts.extend(_textobjects(lab, findings))
    texts.extend(_sidecars(lab, nodes, manifest, embedded, findings))
    return texts, findings
