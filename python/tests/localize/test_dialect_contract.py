"""Check each registered dialect against fixtures/snippets/<name>/*.txt.

Pair each snippet with a .facts.json file. Run this module with
``skeleton <dialect> <file>`` to draft expectations, then review them.
Dialect-specific tests can inherit DialectContractMixin and set
require_rule_coverage to check that snippets exercise every rule.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import AddressValueError, IPv4Address
from pathlib import Path

from evelab.common.textutil import (
    VlanList,
    mask_form_of,
    mask_prefix,
    mask_prefix_as,
    mask_render,
)
from evelab.localize import dialects
from evelab.localize.dialects import (
    REGISTRY,
    Dialect,
    ParsedConfig,
    PatternRule,
    RenderCtx,
    base,
    blocks,
    make_fact_id,
)
from evelab.localize.errors import LocalizeError
from evelab.localize.model import (
    CORE_FACT_KINDS,
    Confidence,
    ConfigText,
    Fact,
    Node,
    Store,
    TextEdit,
)

HERE = Path(__file__).resolve().parent
SNIPPET_ROOT = HERE / "fixtures" / "snippets"

STORE = Store("startup", "startup", "startup")
# Kinds whose value cannot be swapped for an arbitrary string and re-parsed.
NO_ROUNDTRIP_KINDS = frozenset({"dhcp", "ipv6_literal"})
SPAN_ONLY_KEYS = ("kind", "value", "line", "rule")
OPTIONAL_FACT_KEYS = (
    "iface",
    "parent",
    "orphan",
    "group",
    "confidence",
    "mask",
    "mask_form",
)


# --------------------------------------------------------------------------- #
# harness: helpers
# --------------------------------------------------------------------------- #


def make_ct(text: str, dialect_name: str, node_id: str = "1") -> ConfigText:
    """A ConfigText as the stores layer would build it for an embedded config."""
    return ConfigText(
        store=STORE,
        node_id=node_id,
        text=text,
        dialect=dialect_name,
        blob=None,
        path=None,
    )


def apply_edits(text: str, edits: Iterable[TextEdit]) -> str:
    """Splice edits (offsets into ``text``); raises ValueError on a bad edit."""
    ordered = sorted(edits, key=lambda e: (e.start, e.end))
    out: list[str] = []
    pos = 0
    for e in ordered:
        if not 0 <= e.start <= e.end <= len(text):
            raise ValueError(f"edit out of bounds: {e}")
        if e.start < pos:
            raise ValueError(f"overlapping edits at {e.start}")
        if text[e.start : e.end] != e.old:
            raise ValueError(
                f"edit.old {e.old!r} != text {text[e.start : e.end]!r} at {e.start}"
            )
        out.append(text[pos : e.start])
        out.append(e.new)
        pos = e.end
    out.append(text[pos:])
    return "".join(out)


@dataclass
class Snippet:
    name: str
    text: str
    expected: dict[str, object]
    path: Path


def load_snippets(dialect_name: str, root: Path | None = None) -> list[Snippet]:
    """All ``*.txt`` snippets (with their ``*.facts.json``) for a dialect."""
    folder = (root or SNIPPET_ROOT) / dialect_name
    out: list[Snippet] = []
    if not folder.is_dir():
        return out
    for txt in sorted(folder.glob("*.txt")):
        facts = txt.with_suffix(".facts.json")
        expected: dict[str, object] = {}
        if facts.exists():
            expected = json.loads(facts.read_text(encoding="utf-8"))
        out.append(Snippet(txt.stem, txt.read_bytes().decode("utf-8"), expected, txt))
    return out


def _key(f: Fact) -> tuple[int, str, str, str]:
    return (f.line, f.kind, f.value, f.rule)


def _sig(f: Fact) -> tuple[str, str, int, str | None]:
    return (f.kind, f.rule, f.line, f.iface)


# --------------------------------------------------------------------------- #
# harness: static checks (no fixtures needed)
# --------------------------------------------------------------------------- #


def check_static(dialect: Dialect) -> list[str]:
    """Declaration-level checks every dialect must pass."""
    p: list[str] = []
    name = getattr(dialect, "name", "")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", name):
        p.append(f"bad dialect name {name!r}")
    if not isinstance(dialect, Dialect):
        p.append("does not satisfy the Dialect protocol")
        return p
    for attr in ("templates", "sniff"):
        val = getattr(dialect, attr)
        if not isinstance(val, tuple) or not all(isinstance(v, str) for v in val):
            p.append(f"{attr} must be a tuple of str")
    for rx in dialect.sniff:
        try:
            re.compile(rx, re.MULTILINE)
        except re.error as exc:
            p.append(f"sniff regex {rx!r}: {exc}")
    if dialect.block_style not in blocks.STYLES:
        p.append(f"bad block_style {dialect.block_style!r}")
    if dialect.mask_form not in base.MASK_FORMS:
        p.append(f"bad mask_form {dialect.mask_form!r}")

    # robustness: never raise on empty / odd input
    for label, text in (("empty", ""), ("blank", "\r\n\r\n"), ("noeol", "x")):
        try:
            parsed = dialect.parse(make_ct(text, name))
        except Exception as exc:
            p.append(f"parse({label}) raised {type(exc).__name__}: {exc}")
            continue
        if parsed.dialect != name:
            p.append(f"ParsedConfig.dialect {parsed.dialect!r} != {name!r}")
        if label == "empty" and parsed.facts:
            p.append("parse('') produced facts")
    for node, text in ((None, ""), (None, "hostname x\n")):
        s = dialect.score(node, text)
        if not isinstance(s, int) or not 0 <= s <= 100:
            p.append(f"score out of range: {s!r}")

    rules: tuple[PatternRule, ...] = getattr(dialect, "rules", ())
    ids = Counter(r.id for r in rules)
    p.extend(f"duplicate rule id {i!r}" for i, n in ids.items() if n > 1)
    for rule in rules:
        if rule.kind and rule.kind not in CORE_FACT_KINDS:
            p.append(f"{rule.id}: unregistered fact kind {rule.kind!r}")
        for neg in rule.negative:
            if rule.regex().search(neg):
                p.append(f"{rule.id}: negative example matches: {neg!r}")
    return p


# --------------------------------------------------------------------------- #
# harness: per-snippet checks
# --------------------------------------------------------------------------- #


def _alt_value(f: Fact, override: str | None) -> tuple[str, bool]:
    """A different, valid value for ``f`` and whether the inverse is byte exact."""
    if override is not None:
        return override, True
    v = f.value
    if f.kind in ("subif_name", "svi_name"):
        m = re.search(r"\d+$", v)
        if m:
            return v[: m.start()] + str(int(m.group()) + 1000), True
    if f.kind in base.IPV4_KINDS:
        try:
            ip = IPv4Address(v)
        except AddressValueError:
            return "zz" + v, True
        parts = str(ip).split(".")
        parts[3] = "98" if parts[3] == "99" else "99"
        return ".".join(parts), True
    if f.kind in base.INT_KINDS or (
        v.isdigit() and f.kind not in ("vlan_def", "vlan_list")
    ):
        return ("3998" if v == "3999" else "3999"), True
    if f.kind == "mask":
        prefix = mask_prefix(v)
        form = mask_form_of(v)
        if prefix is not None and form != "none":
            return mask_render(form, 16 if prefix != 16 else 24), True
    if f.kind in ("vlan_list", "vlan_def") or f.list_value is not None:
        try:
            vl = f.list_value or VlanList.parse(v)
        except ValueError:
            return "zz" + v, True
        members = list(vl)
        single = [lo for lo, hi in vl.items if lo == hi]
        target = single[0] if single else members[0]
        new = next(n for n in range(3999, 3900, -1) if n not in members)
        replaced = vl.replace({target: new})
        return replaced.render(), not replaced.splits
    return "zz" + v, True


def _expected_facts(exp: dict[str, object]) -> list[dict[str, object]]:
    raw = exp.get("facts", [])
    return raw if isinstance(raw, list) else []


def check_snippet(dialect: Dialect, snippet: Snippet) -> list[str]:
    """Run every contract check on one snippet; returns problems."""
    p: list[str] = []
    name = dialect.name
    text = snippet.text
    exp = snippet.expected
    if not exp:
        return [f"{snippet.name}: missing {snippet.name}.facts.json"]
    try:
        parsed = dialect.parse(make_ct(text, name))
    except Exception as exc:
        return [f"{snippet.name}: parse raised {type(exc).__name__}: {exc}"]
    tag = snippet.name

    p += [f"{tag}: {m}" for m in _check_expected(parsed, exp, text)]
    p += [f"{tag}: {m}" for m in _check_integrity(text, parsed)]
    p += [f"{tag}: {m}" for m in _check_variants(dialect, text, parsed)]
    p += [f"{tag}: {m}" for m in _check_secrets(dialect, text, parsed, exp)]
    p += [f"{tag}: {m}" for m in _check_extras(dialect, exp)]
    p += [f"{tag}: {m}" for m in _check_render(dialect, text, parsed, exp)]
    return p


def _check_expected(
    parsed: ParsedConfig, exp: dict[str, object], text: str
) -> list[str]:
    p: list[str] = []
    want = _expected_facts(exp)
    for i, w in enumerate(want):
        missing = [k for k in SPAN_ONLY_KEYS if k not in w]
        if missing:
            p.append(f"expected fact #{i} lacks keys {missing}")
    if p:
        return p
    want_keys = Counter((int(w["line"]), str(w["kind"]), str(w["value"]), str(w["rule"])) for w in want)  # type: ignore[call-overload]
    got_keys = Counter(_key(f) for f in parsed.facts)
    for k in sorted((want_keys - got_keys).elements()):
        p.append(f"missing fact line {k[0]} {k[1]}={k[2]!r} ({k[3]})")
    if not exp.get("allow_extra_facts"):
        for k in sorted((got_keys - want_keys).elements()):
            p.append(f"unexpected fact line {k[0]} {k[1]}={k[2]!r} ({k[3]})")
    # optional attributes, matched on (line, kind, value, rule)
    by_key = {_key(f): f for f in parsed.facts}
    for w in want:
        f = by_key.get((int(w["line"]), str(w["kind"]), str(w["value"]), str(w["rule"])))  # type: ignore[call-overload]
        if f is None:
            continue
        tag = f"line {f.line} {f.kind}={f.value!r}"
        for key in OPTIONAL_FACT_KEYS:
            if key not in w:
                continue
            if key == "confidence":
                actual: object = f.confidence.name
            elif key == "mask":
                actual = (
                    None
                    if f.mask_span is None
                    else text[f.mask_span.start : f.mask_span.end]
                )
            else:
                actual = getattr(f, key)
            if actual != w[key]:
                p.append(f"{tag}: {key} is {actual!r}, expected {w[key]!r}")
        if "flags" in w and sorted(f.flags) != sorted(w["flags"]):  # type: ignore[arg-type]
            p.append(f"{tag}: flags {sorted(f.flags)} != {w['flags']}")

    ifaces = exp.get("ifaces")
    if isinstance(ifaces, dict):
        for key, fields in ifaces.items():
            info = parsed.ifaces.get(key)
            if info is None:
                p.append(f"missing iface {key!r}; have {sorted(parsed.ifaces)}")
                continue
            for field_name, value in dict(fields).items():
                if field_name == "trunk_vlans":
                    actual = (
                        "ALL" if info.trunk_vlans is None else info.trunk_vlans.render()
                    )
                else:
                    actual = getattr(info, field_name)
                if actual != value:
                    p.append(
                        f"iface {key}: {field_name} is {actual!r}, expected {value!r}"
                    )
    if "vlan_db" in exp and sorted(parsed.vlan_db) != sorted(exp["vlan_db"]):  # type: ignore[arg-type]
        p.append(f"vlan_db {sorted(parsed.vlan_db)} != {exp['vlan_db']}")
    if "is_switch" in exp and parsed.is_switch != exp["is_switch"]:
        p.append(f"is_switch {parsed.is_switch} != {exp['is_switch']}")
    for needle in exp.get("notes_contain", []):  # type: ignore[attr-defined]
        if not any(needle in n for n in parsed.notes):
            p.append(f"no note containing {needle!r}: {parsed.notes}")
    return p


def _check_integrity(text: str, parsed: ParsedConfig) -> list[str]:
    p: list[str] = []
    seen_ids: set[str] = set()
    seen_spans: set[tuple[str, int, int]] = set()
    prev: tuple[int, int] = (-1, -1)
    for f in parsed.facts:
        tag = f"{f.rule}@{f.line} {f.kind}={f.value!r}"
        s = f.span
        if not 0 <= s.start < s.end <= len(text):
            p.append(f"{tag}: span {s} out of range")
            continue
        if text[s.start : s.end] != f.value:
            p.append(f"{tag}: span text {text[s.start : s.end]!r} != value")
        if "\n" in f.value:
            p.append(f"{tag}: value spans lines")
        if f.line != text.count("\n", 0, s.start) + 1:
            p.append(f"{tag}: wrong line number {f.line}")
        if f.id != make_fact_id(f.store, f.node_id, s.start, f.kind):
            p.append(f"{tag}: id is not sha1(store,node,start,kind)[:12]")
        if f.id in seen_ids:
            p.append(f"{tag}: duplicate fact id")
        seen_ids.add(f.id)
        sk = (f.kind, s.start, s.end)
        if sk in seen_spans:
            p.append(f"{tag}: duplicate (kind, span)")
        seen_spans.add(sk)
        if (s.start, s.end) < prev:
            p.append(f"{tag}: facts not sorted by span")
        prev = (s.start, s.end)
        if f.kind not in CORE_FACT_KINDS:
            p.append(f"{tag}: unregistered kind")
        if f.orphan and (f.iface is not None or f.confidence > Confidence.CORRELATED):
            p.append(
                f"{tag}: orphan fact must have iface=None and confidence<=CORRELATED"
            )
        if f.mask_span is not None:
            m = f.mask_span
            mt = text[m.start : m.end]
            if not 0 <= m.start < m.end <= len(text) or "\n" in mt:
                p.append(f"{tag}: bad mask_span")
            elif mask_prefix_as(mt, f.mask_form) is None:
                p.append(f"{tag}: mask_span text {mt!r} is not a mask")
            elif m.start < s.end and s.start < m.end:
                p.append(f"{tag}: mask_span overlaps value span")
            elif f.mask_form == "none":
                p.append(f"{tag}: mask_span set but mask_form 'none'")
            elif f.mask_form in ("dotted", "prefix", "netmask") and (
                mask_form_of(mt, keyword_before=f.mask_form == "netmask") != f.mask_form
            ):
                p.append(f"{tag}: mask_form {f.mask_form!r} does not describe {mt!r}")
        elif f.mask_form != "none":
            p.append(f"{tag}: mask_form without mask_span")
        if f.list_value is not None:
            try:
                same = VlanList.parse(f.value).vlans() == f.list_value.vlans()
            except ValueError:
                same = False
            if not same:
                p.append(f"{tag}: list_value does not match value")
    return p


def _check_variants(dialect: Dialect, text: str, parsed: ParsedConfig) -> list[str]:
    """Same facts for CRLF text and for text without a final newline."""
    p: list[str] = []
    base_sigs = [_sig(f) for f in parsed.facts]
    base_vals = [f.value for f in parsed.facts]
    again = dialect.parse(make_ct(text, dialect.name))
    if again.facts != parsed.facts or again.ifaces != parsed.ifaces:
        p.append("parse is not deterministic")
    variants = {"CRLF": text.replace("\r\n", "\n").replace("\n", "\r\n")}
    if text.endswith("\n"):
        variants["no final newline"] = text.rstrip("\r\n")
    for label, vtext in variants.items():
        try:
            other = dialect.parse(make_ct(vtext, dialect.name))
        except Exception as exc:
            p.append(f"{label}: parse raised {type(exc).__name__}: {exc}")
            continue
        if [_sig(f) for f in other.facts] != base_sigs or [
            f.value for f in other.facts
        ] != base_vals:
            p.append(f"{label}: facts differ from the LF text")
        for f in other.facts:
            if vtext[f.span.start : f.span.end] != f.value:
                p.append(f"{label}: span of {f.rule}@{f.line} does not read back")
                break
    return p


def _check_secrets(
    dialect: Dialect, text: str, parsed: ParsedConfig, exp: dict[str, object]
) -> list[str]:
    p: list[str] = []
    spans = sorted(
        (f.span for f in parsed.facts if f.kind == "secret"), key=lambda s: s.start
    )
    last = -1
    for s in spans:
        if not 0 <= s.start < s.end <= len(text):
            p.append(f"secret span {s} out of range")
        elif s.start < last:
            p.append(f"secret spans overlap or are unsorted at {s}")
        last = s.end
    want = exp.get("secrets")
    if isinstance(want, list):
        got = [text[s.start : s.end] for s in spans]
        if got != want:
            p.append(f"secrets read {got}, expected {want}")
    for f in parsed.facts:
        if f.kind == "secret" and "secret" not in f.flags:
            p.append(f"secret fact {f.rule}@{f.line} lacks the 'secret' flag")
    return p


def _check_extras(dialect: Dialect, exp: dict[str, object]) -> list[str]:
    p: list[str] = []
    for src, want in dict(exp.get("iface_keys", {})).items():  # type: ignore[call-overload]
        got = dialect.iface_key(src)
        if got != want:
            p.append(f"iface_key({src!r}) = {got!r}, expected {want!r}")
        if dialect.iface_key(got) != got:
            p.append(f"iface_key is not idempotent for {src!r}")
    for src, want in dict(exp.get("eve_to_config", {})).items():  # type: ignore[call-overload]
        got = dialect.eve_to_config(src)
        if got != want:
            p.append(f"eve_to_config({src!r}) = {got!r}, expected {want!r}")
    node_spec = exp.get("node")
    if isinstance(node_spec, dict):
        node = Node(
            id="1",
            name="anything",
            type="qemu",
            template=str(node_spec.get("template", "")),
            image=str(node_spec.get("image", "")),
            config_attr="0",
            ifaces=[],
        )
        score = dialect.score(node, "")
        floor = int(exp.get("min_score", 1))  # type: ignore[call-overload]
        if score < floor:
            p.append(f"score {score} < min_score {floor} for node {node_spec}")
        other = Node("2", "ISP-RTR1", "qemu", node.template, node.image, "0", [])
        if dialect.score(other, "") != score:
            p.append("score depends on the node name")
    return p


def _check_render(
    dialect: Dialect, text: str, parsed: ParsedConfig, exp: dict[str, object]
) -> list[str]:
    p: list[str] = []
    overrides: dict[tuple[int, str, str, str], str] = {}
    for w in _expected_facts(exp):
        if "alt" in w:
            overrides[(int(w["line"]), str(w["kind"]), str(w["value"]), str(w["rule"]))] = str(w["alt"])  # type: ignore[call-overload]
    ctx = RenderCtx(text)
    stale_done = False
    for idx, f in enumerate(parsed.facts):
        tag = f"{f.rule}@{f.line} {f.kind}={f.value!r}"
        try:
            noop = dialect.render(f, f.value, ctx)
        except Exception as exc:
            p.append(f"{tag}: no-op render raised {type(exc).__name__}: {exc}")
            continue
        try:
            same = apply_edits(text, noop) == text
        except ValueError as exc:
            same = False
            p.append(f"{tag}: no-op render gave invalid edits: {exc}")
        if noop or not same:
            p.append(f"{tag}: no-op render is not byte identical ({noop})")

        if f.kind in NO_ROUNDTRIP_KINDS:
            continue
        alt, exact = _alt_value(f, overrides.get(_key(f)))

        if not stale_done:
            stale_done = True
            try:
                dialect.render(f, alt, RenderCtx("#" + text))
            except LocalizeError:
                pass
            except Exception as exc:
                p.append(
                    f"{tag}: stale fact raised {type(exc).__name__}, want LocalizeError"
                )
            else:
                p.append(f"{tag}: render accepted a stale fact (text shifted under it)")

        p += _roundtrip_value(dialect, text, parsed, idx, f, alt, exact, tag)
        if f.mask_span is not None:
            p += _roundtrip_mask(dialect, text, parsed, f, tag)
    return p


def _counterpart(parsed: ParsedConfig, f: Fact, other: ParsedConfig) -> Fact | None:
    """The fact of ``other`` that corresponds to ``f`` (same kind/rule/line/n-th)."""

    def occ(pc: ParsedConfig, target: Fact) -> int:
        n = 0
        for x in pc.facts:
            if x is target:
                return n
            if (x.kind, x.rule, x.line) == (target.kind, target.rule, target.line):
                n += 1
        return -1

    n = occ(parsed, f)
    seen = 0
    for x in other.facts:
        if (x.kind, x.rule, x.line) == (f.kind, f.rule, f.line):
            if seen == n:
                return x
            seen += 1
    return None


def _roundtrip_value(
    dialect: Dialect,
    text: str,
    parsed: ParsedConfig,
    idx: int,
    f: Fact,
    alt: str,
    exact: bool,
    tag: str,
) -> list[str]:
    p: list[str] = []
    try:
        edits = dialect.render(f, alt, RenderCtx(text))
        new_text = apply_edits(text, edits)
    except Exception as exc:
        return [f"{tag}: render({alt!r}) failed: {type(exc).__name__}: {exc}"]
    if not edits or not any(
        e.start == f.span.start and e.end == f.span.end and e.new == alt for e in edits
    ):
        p.append(f"{tag}: render({alt!r}) has no edit replacing the fact span: {edits}")
    new = dialect.parse(make_ct(new_text, dialect.name))
    g = _counterpart(parsed, f, new)
    if g is None:
        return [*p, f"{tag}: fact vanished after render({alt!r})"]
    if g.value != alt:
        p.append(f"{tag}: after render the fact reads {g.value!r}, expected {alt!r}")
    if len(new.facts) != len(parsed.facts):
        p.append(f"{tag}: render changed the number of facts")
    else:
        for a, b in zip(parsed.facts, new.facts, strict=True):
            if a is f:
                continue
            if _sig(a)[:3] != _sig(b)[:3] or a.value != b.value:
                p.append(f"{tag}: render disturbed other fact {a.rule}@{a.line}")
                break
    try:
        back_edits = dialect.render(g, f.value, RenderCtx(new_text))
        back = apply_edits(new_text, back_edits)
    except Exception as exc:
        return [*p, f"{tag}: inverse render failed: {type(exc).__name__}: {exc}"]
    if exact:
        if back != text:
            p.append(f"{tag}: inverse render does not restore the original bytes")
    else:
        again = dialect.parse(make_ct(back, dialect.name))
        h = _counterpart(parsed, f, again)
        if (
            h is None
            or VlanList.parse(h.value).vlans() != VlanList.parse(f.value).vlans()
        ):
            p.append(f"{tag}: inverse render does not restore the VLAN set")
    return p


def _roundtrip_mask(
    dialect: Dialect, text: str, parsed: ParsedConfig, f: Fact, tag: str
) -> list[str]:
    p: list[str] = []
    assert f.mask_span is not None
    old_mask = text[f.mask_span.start : f.mask_span.end]
    old_prefix = mask_prefix_as(old_mask, f.mask_form)
    assert old_prefix is not None
    new_prefix = 16 if old_prefix != 16 else 24
    try:
        edits = dialect.render(f, f.value, RenderCtx(text, new_prefix=new_prefix))
        new_text = apply_edits(text, edits)
    except Exception as exc:
        return [f"{tag}: mask render failed: {type(exc).__name__}: {exc}"]
    new = dialect.parse(make_ct(new_text, dialect.name))
    g = _counterpart(parsed, f, new)
    if g is None or g.mask_span is None:
        return [f"{tag}: mask lost after prefix change"]
    mt = new_text[g.mask_span.start : g.mask_span.end]
    if mask_prefix_as(mt, g.mask_form) != new_prefix:
        p.append(f"{tag}: mask reads {mt!r}, expected /{new_prefix}")
    if g.mask_form != f.mask_form:
        p.append(f"{tag}: mask form changed {f.mask_form} -> {g.mask_form}")
    if g.value != f.value:
        p.append(f"{tag}: value changed while rewriting only the mask")
    try:
        back = apply_edits(
            new_text,
            dialect.render(g, g.value, RenderCtx(new_text, new_prefix=old_prefix)),
        )
    except Exception as exc:
        return [*p, f"{tag}: inverse mask render failed: {type(exc).__name__}: {exc}"]
    if back != text:
        p.append(f"{tag}: inverse mask render does not restore the original bytes")
    # unchanged prefix => no edit
    if dialect.render(f, f.value, RenderCtx(text, new_prefix=old_prefix)):
        p.append(f"{tag}: unchanged prefix produced an edit")
    return p


def check_rule_coverage(dialect: Dialect, snippets: list[Snippet]) -> list[str]:
    """Rules that no snippet exercises (opt-in check)."""
    hit: set[str] = set()
    for sn in snippets:
        hit.update(str(w["rule"]) for w in _expected_facts(sn.expected))
    return [
        f"rule {r.id} is not covered by any snippet"
        for r in getattr(dialect, "rules", ())
        if r.kind and r.id not in hit
    ]


def skeleton(dialect: Dialect, text: str) -> dict[str, object]:
    """A starting point for ``<name>.facts.json`` (review before committing)."""
    parsed = dialect.parse(make_ct(text, dialect.name))
    facts: list[dict[str, object]] = []
    for f in parsed.facts:
        item: dict[str, object] = {
            "kind": f.kind,
            "value": f.value,
            "line": f.line,
            "rule": f.rule,
            "iface": f.iface,
        }
        if f.parent:
            item["parent"] = f.parent
        if f.mask_span:
            item["mask"] = text[f.mask_span.start : f.mask_span.end]
            item["mask_form"] = f.mask_form
        if f.orphan:
            item["orphan"] = True
        if f.group:
            item["group"] = f.group
        facts.append(item)
    ifaces: dict[str, object] = {}
    for key, info in parsed.ifaces.items():
        ifaces[key] = {
            "parent": info.parent,
            "mode": info.mode,
            "access_vlan": info.access_vlan,
            "trunk_vlans": (
                "ALL" if info.trunk_vlans is None else info.trunk_vlans.render()
            ),
            "native_vlan": info.native_vlan,
            "tag": info.tag,
            "dhcp": info.dhcp,
            "orphan": info.orphan,
        }
    return {
        "facts": facts,
        "ifaces": ifaces,
        "vlan_db": sorted(parsed.vlan_db),
        "is_switch": parsed.is_switch,
    }


# --------------------------------------------------------------------------- #
# harness: mixin and auto-generated per-dialect classes
# --------------------------------------------------------------------------- #


class DialectContractMixin:
    """Mix into a ``unittest.TestCase`` and set ``dialect_name``."""

    dialect_name: str = ""
    require_snippets: bool = False
    require_rule_coverage: bool = False

    def get_dialect(self) -> Dialect:
        return dialects.get(self.dialect_name)

    def test_declaration(self) -> None:
        problems = check_static(self.get_dialect())
        self.assertEqual(problems, [], "\n".join(problems))  # type: ignore[attr-defined]

    def test_snippets(self) -> None:
        snippets = load_snippets(self.dialect_name)
        if not snippets:
            if self.require_snippets:
                self.fail(f"no snippets under {SNIPPET_ROOT / self.dialect_name}")  # type: ignore[attr-defined]
            self.skipTest("no snippets for this dialect")  # type: ignore[attr-defined]
        d = self.get_dialect()
        for sn in snippets:
            with self.subTest(snippet=sn.name):  # type: ignore[attr-defined]
                problems = check_snippet(d, sn)
                self.assertEqual(problems, [], "\n".join(problems))  # type: ignore[attr-defined]

    def test_rule_coverage(self) -> None:
        if not self.require_rule_coverage:
            self.skipTest("rule coverage not required")  # type: ignore[attr-defined]
        problems = check_rule_coverage(
            self.get_dialect(), load_snippets(self.dialect_name)
        )
        self.assertEqual(problems, [], "\n".join(problems))  # type: ignore[attr-defined]


def _generate_contract_classes() -> None:
    """One ``Contract_<dialect>`` TestCase per registered dialect."""
    dialects.load_builtin()
    for name in sorted(REGISTRY):
        cls = type(
            f"Contract_{name}",
            (DialectContractMixin, unittest.TestCase),
            {"dialect_name": name, "__module__": __name__},
        )
        globals()[cls.__name__] = cls


_generate_contract_classes()


class TestBuiltinDialectsShipSnippets(unittest.TestCase):
    """Every built-in dialect must have snippet fixtures."""

    def test_snippets_exist(self) -> None:
        missing = [
            n
            for n in sorted(REGISTRY)
            if n in dialects.BUILTIN_MODULES and not load_snippets(n)
        ]
        self.assertEqual(missing, [], f"no fixtures/snippets/<dialect> for: {missing}")


class TestApplyEdits(unittest.TestCase):
    def test_apply_and_errors(self) -> None:
        self.assertEqual(
            apply_edits("abcdef", [TextEdit(1, 3, "bc", "X"), TextEdit(4, 4, "", "Y")]),
            "aXdYef",
        )
        with self.assertRaises(ValueError):
            apply_edits("abc", [TextEdit(0, 2, "ab", "x"), TextEdit(1, 3, "bc", "y")])
        with self.assertRaises(ValueError):
            apply_edits("abc", [TextEdit(0, 1, "z", "x")])
        with self.assertRaises(ValueError):
            apply_edits("abc", [TextEdit(2, 9, "c", "x")])


class TestLoadSnippets(unittest.TestCase):
    def test_loads_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "d").mkdir()
            (root / "d" / "a.txt").write_bytes(b"hostname x\r\n")
            (root / "d" / "a.facts.json").write_text('{"facts": []}')
            (root / "d" / "b.txt").write_bytes(b"y")
            got = load_snippets("d", root)
            self.assertEqual([s.name for s in got], ["a", "b"])
            self.assertEqual(got[0].text, "hostname x\r\n")  # bytes preserved
            self.assertEqual(got[1].expected, {})
            self.assertEqual(load_snippets("nope", root), [])


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "skeleton":
        _d = dialects.get(sys.argv[2])
        _text = Path(sys.argv[3]).read_bytes().decode("utf-8")
        print(json.dumps(skeleton(_d, _text), indent=2))
    else:
        unittest.main()
