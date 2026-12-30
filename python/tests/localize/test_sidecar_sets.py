"""Per-set sidecar directories ``<stem>_cfgs/<set>/`` (ITC-2021).

Covers the decisions recorded on ITC-2021: a set is a configset scope (unknown set =
blocker), mixed top-level + set layout (``SIDECAR_DUPLICATE`` when a node is in
both), set-relative ``[sidecar_map]`` keys, exact-stem-only discovery, per-set
``sidecar_dirs`` from ``discover --update`` and the two ``localize-check`` failures.
"""

from __future__ import annotations

import shutil
import tomllib
import unittest
from collections import Counter
from pathlib import Path

from evelab.common.codec import decode_blob, encode_blob
from evelab.common.unl import RawLab, splice
from evelab.localize import apply as ap
from evelab.localize import manifest as M
from evelab.localize.apply import Changes, FileChange, _mirror_findings
from evelab.localize.cli import _store_line
from evelab.localize.discover import analyse
from evelab.localize.manifest import Manifest
from evelab.localize.stores import find_sidecar_dirs, load_texts

from .labfiles import minilab_path
from .test_apply import Env

SET = "alt-scheme"  # the configset of the basic minilab (nodes 1 and 2)
BAD = ("warn", "conflict", "blocker", "error")


def _codes(findings, severities=BAD):
    return Counter(f.code for f in findings if f.severity in severities)


def _sidecars(texts):
    return {t.store.name: t for t in texts if t.store.kind == "sidecar"}


def _blob(lab: RawLab, node_id: str, scope: str) -> bytes:
    blob = next(
        b for b in lab.config_blobs() if b.node_id == node_id and b.scope == scope
    )
    dec = decode_blob(blob.b64)
    assert dec is not None
    return dec.text.encode(dec.encoding)


def _manifest(lab: RawLab, **kw) -> Manifest:
    return Manifest(lab=lab.path.name, lab_id=lab.lab_id, **kw)


def _with_set(set_name: str = SET, files: dict[str, bytes] | None = None) -> Path:
    """Temp copy of the basic minilab with ``basic_cfgs/<set_name>/`` files."""
    path = minilab_path("basic")
    d = path.parent / "basic_cfgs" / set_name
    d.mkdir()
    lab = RawLab.read(path)
    if files is None:
        files = {"1_rtr1.txt": _blob(lab, "1", f"cs:{SET}")}
    for name, data in files.items():
        (d / name).write_bytes(data)
    return path


def _add_configset(path: Path, name: str) -> None:
    """Give the lab a second (empty) configset called ``name``."""
    raw = path.read_bytes()
    tag = b"    </configsets>"
    assert raw.count(tag) == 1
    extra = f'      <configset id="3" name="{name}">\n      </configset>\n'.encode()
    path.write_bytes(raw.replace(tag, extra + tag))


class DiscoveryTests(unittest.TestCase):
    def test_exact_dir_finds_sets(self) -> None:
        path = _with_set()
        res = find_sidecar_dirs(path, None)
        self.assertEqual(res.source, "exact")
        names = [d.relative_to(path.parent).as_posix() for d in res.dirs]
        self.assertEqual(names, ["basic_cfgs", f"basic_cfgs/{SET}"])
        self.assertEqual(list(res.sets.values()), [SET])

    def test_glob_match_ignores_subdirs(self) -> None:
        path = _with_set()
        (path.parent / "basic_cfgs").rename(path.parent / "basic_other_cfgs")
        res = find_sidecar_dirs(path, None)
        self.assertEqual(res.source, "glob")
        self.assertEqual([d.name for d in res.dirs], ["basic_other_cfgs"])
        self.assertEqual(res.sets, {})
        texts, _ = load_texts(RawLab.read(path))
        self.assertFalse(any(SET in n for n in _sidecars(texts)))

    def test_manifest_entry_may_name_a_set_dir(self) -> None:
        path = _with_set()
        lab = RawLab.read(path)
        man = _manifest(lab, sidecar_dirs=[f"basic_cfgs/{SET}"])
        res = find_sidecar_dirs(path, man)
        self.assertEqual(res.source, "manifest")
        self.assertEqual(list(res.sets.values()), [SET])
        texts, _ = load_texts(lab, manifest=man)
        self.assertEqual(list(_sidecars(texts)), [f"basic_cfgs/{SET}/1_rtr1.txt"])

    def test_manifest_without_set_entry_does_not_load_it(self) -> None:
        path = _with_set()
        lab = RawLab.read(path)
        texts, _ = load_texts(lab, manifest=_manifest(lab, sidecar_dirs=["basic_cfgs"]))
        self.assertFalse(any(SET in n for n in _sidecars(texts)))


class ScopeTests(unittest.TestCase):
    def test_set_sidecar_takes_set_scope_and_mirrors(self) -> None:
        texts, findings = load_texts(RawLab.read(_with_set()))
        sc = _sidecars(texts)[f"basic_cfgs/{SET}/1_rtr1.txt"]
        self.assertEqual(sc.store.scope, SET)
        self.assertEqual(sc.mirror_of, (SET, "1"))
        self.assertFalse(_codes(findings))

    def test_set_scope_wins_over_mirror_detection(self) -> None:
        # byte-identical to the *startup* blob, but it lives in the alt-scheme set
        lab = RawLab.read(minilab_path("basic"))
        path = _with_set(files={"1_rtr1.txt": _blob(lab, "1", "startup")})
        texts, findings = load_texts(RawLab.read(path))
        sc = _sidecars(texts)[f"basic_cfgs/{SET}/1_rtr1.txt"]
        self.assertEqual(sc.store.scope, SET)
        self.assertIsNone(sc.mirror_of)
        self.assertIn("SIDECAR_INDEPENDENT", _codes(findings, ("info",)))

    def test_unknown_set_is_blocker_and_not_loaded(self) -> None:
        path = _with_set("no-such-set", {"1_rtr1.txt": b"hostname rtr1\n"})
        texts, findings = load_texts(RawLab.read(path))
        self.assertEqual(_codes(findings)["SIDECAR_SET_UNKNOWN"], 1)
        blocker = next(f for f in findings if f.code == "SIDECAR_SET_UNKNOWN")
        self.assertEqual(blocker.severity, "blocker")
        self.assertEqual(blocker.refs, ["basic_cfgs/no-such-set"])
        self.assertFalse(any("no-such-set" in n for n in _sidecars(texts)))
        # the top-level sidecars still load
        self.assertIn("basic_cfgs/3_fw1.txt", _sidecars(texts))


class DuplicateTests(unittest.TestCase):
    def test_top_level_and_set_is_duplicate(self) -> None:
        top = (minilab_path("basic").parent / "basic_cfgs" / "3_fw1.txt").read_bytes()
        path = _with_set(files={"3_fw1.txt": top})
        texts, findings = load_texts(RawLab.read(path))
        dup = [f for f in findings if f.code == "SIDECAR_DUPLICATE"]
        self.assertEqual(len(dup), 1)
        self.assertEqual(
            dup[0].refs, ["basic_cfgs/3_fw1.txt", f"basic_cfgs/{SET}/3_fw1.txt"]
        )
        sc = _sidecars(texts)
        self.assertEqual(sc["basic_cfgs/3_fw1.txt"].store.scope, "startup")
        self.assertEqual(sc[f"basic_cfgs/{SET}/3_fw1.txt"].store.scope, SET)

    def test_set_listed_before_top_level_is_still_duplicate(self) -> None:
        top = (minilab_path("basic").parent / "basic_cfgs" / "3_fw1.txt").read_bytes()
        path = _with_set(files={"3_fw1.txt": top})
        lab = RawLab.read(path)
        man = _manifest(lab, sidecar_dirs=[f"basic_cfgs/{SET}", "basic_cfgs"])
        _, findings = load_texts(lab, manifest=man)
        self.assertEqual(_codes(findings)["SIDECAR_DUPLICATE"], 1)

    def test_one_sidecar_per_set_is_not_duplicate(self) -> None:
        path = _with_set()
        _add_configset(path, "other")
        other = path.parent / "basic_cfgs" / "other"
        other.mkdir()
        (other / "1_rtr1.txt").write_bytes(b"hostname rtr1\n!\nend\n")
        texts, findings = load_texts(RawLab.read(path))
        self.assertNotIn("SIDECAR_DUPLICATE", _codes(findings))
        sc = _sidecars(texts)
        self.assertEqual(sc["basic_cfgs/other/1_rtr1.txt"].store.scope, "other")
        self.assertEqual(sc[f"basic_cfgs/{SET}/1_rtr1.txt"].store.scope, SET)


class SidecarMapTests(unittest.TestCase):
    def test_set_relative_path_key(self) -> None:
        path = _with_set(files={"router.txt": b"hostname rtr1\n!\nend\n"})
        lab = RawLab.read(path)
        texts, _ = load_texts(lab)
        self.assertNotIn(f"basic_cfgs/{SET}/router.txt", _sidecars(texts))
        man = _manifest(lab, sidecar_map={f"{SET}/router.txt": "1"})
        texts, findings = load_texts(lab, manifest=man)
        sc = _sidecars(texts)[f"basic_cfgs/{SET}/router.txt"]
        self.assertEqual((sc.node_id, sc.store.scope), ("1", SET))
        self.assertFalse(_codes(findings))

    def test_set_relative_key_parses_without_schema_bump(self) -> None:
        path = _with_set()
        lab = RawLab.read(path)
        text = M.dumps(_manifest(lab, sidecar_map={f"{SET}/router.txt": "1"}))
        m = M.parse(tomllib.loads(text), source="test")
        self.assertEqual(m.sidecar_map, {f"{SET}/router.txt": "1"})
        self.assertEqual(m.schema, M.SCHEMA)

    def test_set_key_does_not_match_another_set(self) -> None:
        path = _with_set(files={"router.txt": b"hostname rtr1\n!\nend\n"})
        lab = RawLab.read(path)
        man = _manifest(lab, sidecar_map={"other/router.txt": "1"})
        texts, _ = load_texts(lab, manifest=man)
        self.assertNotIn(f"basic_cfgs/{SET}/router.txt", _sidecars(texts))

    def test_lab_relative_key_cannot_pull_in_an_unlisted_set(self) -> None:
        path = _with_set(files={"router.txt": b"hostname rtr1\n!\nend\n"})
        lab = RawLab.read(path)
        key = f"basic_cfgs/{SET}/router.txt"
        man = _manifest(lab, sidecar_dirs=["basic_cfgs"], sidecar_map={key: "1"})
        texts, _ = load_texts(lab, manifest=man)
        self.assertNotIn(key, _sidecars(texts))
        man.sidecar_dirs.append(f"basic_cfgs/{SET}")
        texts, _ = load_texts(lab, manifest=man)
        self.assertEqual(_sidecars(texts)[key].store.scope, SET)


class UpdateAndReportTests(unittest.TestCase):
    def test_generate_writes_sidecar_dirs_per_set(self) -> None:
        path = _with_set()
        m = M.parse(tomllib.loads(M.generate(analyse(RawLab.read(path)))), source="t")
        self.assertEqual(m.sidecar_dirs, ["basic_cfgs", f"basic_cfgs/{SET}"])

    def test_update_pins_a_new_set(self) -> None:
        path = minilab_path("basic")
        lab = RawLab.read(path)
        prev = M.parse(tomllib.loads(M.generate(analyse(lab))), source="t")
        self.assertEqual(prev.sidecar_dirs, ["basic_cfgs"])
        d = path.parent / "basic_cfgs" / SET
        d.mkdir()
        (d / "1_rtr1.txt").write_bytes(_blob(lab, "1", f"cs:{SET}"))
        widened = M.with_set_dirs(prev, path)
        self.assertEqual(widened.sidecar_dirs, ["basic_cfgs", f"basic_cfgs/{SET}"])
        self.assertEqual(prev.sidecar_dirs, ["basic_cfgs"])  # not mutated
        an = analyse(lab, widened)
        self.assertIn(f"basic_cfgs/{SET}/1_rtr1.txt", _sidecars(an.texts))
        m = M.parse(tomllib.loads(M.generate(an, prev)), source="t")
        self.assertEqual(m.sidecar_dirs, ["basic_cfgs", f"basic_cfgs/{SET}"])

    def test_report_splits_counts_per_set(self) -> None:
        line = _store_line(analyse(RawLab.read(_with_set())))
        self.assertIn("sidecar basic_cfgs (2 files)", line)
        self.assertIn(f"sidecar basic_cfgs/{SET} (1 files)", line)


class CheckTests(unittest.TestCase):
    def _check(self, path: Path, **kw) -> list:
        lab = RawLab.read(path)
        m = M.parse(tomllib.loads(M.generate(analyse(lab))), source="t")
        m.path = M.manifest_path_for(path)
        for k, v in kw.items():
            setattr(m, k, v)
        return M.check(analyse(lab, m), m)

    def test_pinned_known_set_is_clean(self) -> None:
        codes = _codes(self._check(_with_set()), ("error", "blocker"))
        self.assertNotIn("SIDECAR_SET_UNKNOWN", codes)
        self.assertNotIn("SIDECAR_SET_UNPINNED", codes)

    def test_unknown_set_fails(self) -> None:
        path = _with_set("no-such-set", {"1_rtr1.txt": b"hostname rtr1\n"})
        codes = _codes(self._check(path), ("error",))
        self.assertEqual(codes["SIDECAR_SET_UNKNOWN"], 1)
        self.assertNotIn("SIDECAR_SET_UNPINNED", codes)

    def test_set_without_manifest_entry_fails(self) -> None:
        findings = self._check(_with_set(), sidecar_dirs=["basic_cfgs"])
        unpinned = [f for f in findings if f.code == "SIDECAR_SET_UNPINNED"]
        self.assertEqual(len(unpinned), 1)
        self.assertEqual(unpinned[0].severity, "error")
        self.assertEqual(unpinned[0].refs, [f"basic_cfgs/{SET}"])

    def test_stale_entries_are_not_set_failures(self) -> None:
        findings = self._check(
            minilab_path("basic"),
            sidecar_dirs=["basic_cfgs", "basic_cfgs/gone"],
            sidecar_map={"gone/1_rtr1.txt": "1"},
        )
        codes = _codes(findings, ("error", "blocker"))
        self.assertNotIn("SIDECAR_SET_UNKNOWN", codes)
        self.assertNotIn("SIDECAR_SET_UNPINNED", codes)


class WritePathTests(unittest.TestCase):
    def test_apply_dirs_include_sets(self) -> None:
        path = _with_set()
        out = path.parent / "out"
        dests = {
            dest.relative_to(out).as_posix() for _, dest in ap._copy_targets(path, out)
        }
        self.assertLessEqual({"basic_cfgs", f"basic_cfgs/{SET}"}, dests)

    def _mirror_codes(self, set_file: str, node_id: str, scope: str) -> list[str]:
        """Edit node ``node_id``'s ``scope`` blob; a set sidecar holds its old bytes."""
        path = minilab_path("basic")
        (path.parent / "basic_cfgs" / "4_srv1.txt").unlink()  # top-level mirror
        lab = RawLab.read(path)
        d = path.parent / "basic_cfgs" / SET
        d.mkdir()
        (d / set_file).write_bytes(_blob(lab, node_id, scope))
        blob = next(
            b for b in lab.config_blobs() if b.node_id == node_id and b.scope == scope
        )
        dec = decode_blob(blob.b64)
        assert dec is not None
        new = encode_blob(dec.text + "! edited\n", dec)
        after = splice(lab.raw, [lab.blob_edit(blob, new)])
        unl = FileChange(path, path, "unl", lab.raw, after)
        return [f.code for f in _mirror_findings(Changes(lab, [unl], []))]

    def test_set_sidecar_mirrors_only_its_own_configset(self) -> None:
        # same bytes as node 4's *startup* blob, but it lives in the alt-scheme set
        self.assertEqual(self._mirror_codes("4_srv1.txt", "4", "startup"), [])

    def test_set_sidecar_mirror_of_its_configset_is_validated(self) -> None:
        codes = self._mirror_codes("1_rtr1.txt", "1", f"cs:{SET}")
        self.assertEqual(codes, ["VALIDATION_MIRROR"])


class ApplyResolutionTests(unittest.TestCase):
    """apply resolves sidecar dirs like discovery (YAN-3835)."""

    def _pin(self, env: Env, *dirs: str) -> None:
        man = _manifest(env.raw, sidecar_dirs=list(dirs))
        M.manifest_path_for(env.lab).write_text(M.dumps(man), encoding="utf-8")

    def _copy(self, env: Env) -> tuple[set[str], set[str]]:
        """Files written by an ``--out`` run, and files in its staged tree."""
        env.blob("startup", "1", "dot1Q 1240", "dot1Q 1250")
        out = env.tmp / "out"
        staged: set[str] = set()

        def names(root: Path) -> set[str]:
            return {
                p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()
            }

        def rescan(lab: Path, _plan: object) -> list[object]:
            staged.update(names(lab.parent))
            return []

        rec = ap.apply_plans([env.plan()], env.opts(out_dir=out, rescan=rescan))
        self.assertTrue(rec.ok, rec.findings)
        return names(out), staged

    def test_other_labs_exact_dir_is_not_copied(self) -> None:
        env = Env(self)
        shutil.copyfile(env.lab, env.dir / "basic-dmz.unl")
        (env.dir / "basic_cfgs").rename(env.dir / "basic-dmz_cfgs")
        self.assertEqual(find_sidecar_dirs(env.lab, None).dirs, [])
        self.assertEqual(self._copy(env), ({"basic.unl"}, {"basic.unl"}))

    def test_manifest_dirs_are_copied(self) -> None:
        env = Env(self)
        (env.dir / "basic_cfgs").rename(env.dir / "saved")
        self._pin(env, "saved")
        want = {"basic.unl"} | {
            f"saved/{p.name}" for p in (env.dir / "saved").iterdir()
        }
        self.assertGreater(len(want), 1)
        self.assertEqual(self._copy(env), (want, want))

    def test_lab_dir_as_manifest_dir_keeps_the_staged_lab(self) -> None:
        env = Env(self)
        self._pin(env, ".")
        written, _ = self._copy(env)
        self.assertIn("basic.unl", written)

    def test_mirror_in_manifest_dir_is_validated(self) -> None:
        env = Env(self)
        (env.dir / "basic_cfgs").rename(env.dir / "saved")
        self._pin(env, "saved")
        (env.dir / "saved" / "1_rtr1.txt").write_bytes(_blob(env.raw, "1", "startup"))
        env.blob("startup", "1", "dot1Q 1240", "dot1Q 1250")
        rec = ap.apply_plans([env.plan()], env.opts())
        self.assertEqual(rec.exit_code, 5)
        self.assertIn("VALIDATION_MIRROR", [f.code for f in rec.findings])

    def test_invalid_manifest_blocks_before_writing(self) -> None:
        for copy in (False, True):
            with self.subTest(copy=copy):
                env = Env(self)
                env.blob("startup", "1", "dot1Q 1240", "dot1Q 1250")
                M.manifest_path_for(env.lab).write_text("schema = 99\n")
                before = env.lab.read_bytes()
                out = env.tmp / "out"
                opts = env.opts(out_dir=out if copy else None)
                pf = ap.preflight([env.plan()], opts)
                self.assertIn("MANIFEST_INVALID", [f.code for f in pf])
                rec = ap.apply_plans([env.plan()], opts)
                self.assertEqual(rec.labs[0].status, "skipped")
                self.assertEqual(rec.exit_code, 4)
                self.assertEqual(env.lab.read_bytes(), before)
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
