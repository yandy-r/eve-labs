import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from evelab.common.checklabs import check_labs
from evelab.common.errors import EveLabError
from evelab.common.fsutil import (
    atomic_write,
    fsync_dir,
    is_root,
    sha_bytes,
    sha_file,
)
from evelab.common.labfiles import resolve_lab_names


class FsutilTest(unittest.TestCase):
    def test_keeps_mode_and_leaves_no_temp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "a.unl"
            f.write_bytes(b"old")
            os.chmod(f, 0o664)
            atomic_write(f, b"new")
            self.assertEqual(f.read_bytes(), b"new")
            self.assertEqual(f.stat().st_mode & 0o777, 0o664)
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["a.unl"])

    def test_is_root_checks_geteuid(self) -> None:
        with mock.patch("evelab.common.fsutil.os.geteuid", return_value=0):
            self.assertTrue(is_root())
        with mock.patch("evelab.common.fsutil.os.geteuid", return_value=1000):
            self.assertFalse(is_root())

    def test_fsync_dir_syncs_and_ignores_oserror(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch("evelab.common.fsutil.os.fsync", wraps=os.fsync) as spy_fsync,
        ):
            fsync_dir(Path(tmp))
            self.assertEqual(spy_fsync.call_count, 1)
            fsync_dir(Path(tmp) / "missing")
            self.assertEqual(spy_fsync.call_count, 1)

    def test_sha_bytes_and_sha_file(self) -> None:
        payload = b"eve-labs\n"
        want = hashlib.sha256(payload).hexdigest()
        self.assertEqual(sha_bytes(payload), want)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "sample.txt"
            f.write_bytes(payload)
            self.assertEqual(sha_file(f), want)
            self.assertIsNone(sha_file(root / "missing.txt"))
            self.assertIsNone(sha_file(root))


class ResolveLabNamesTest(unittest.TestCase):
    def test_substring_exact_stem_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for rel in ("labs/a/sdwan.unl", "labs/b/sdwan_only.unl", "labs/c/x.unl"):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("<lab/>")
            self.assertEqual(
                resolve_lab_names(root, ["sdwan"]), [root / "labs/a/sdwan.unl"]
            )
            self.assertEqual(
                resolve_lab_names(root, ["labs/c/x.unl", "x"]), [root / "labs/c/x.unl"]
            )
            for name, code in (("nope", "NO_LAB"), ("labs", "AMBIGUOUS_LAB")):
                with self.assertRaises(EveLabError) as cm:
                    resolve_lab_names(root, [name])
                self.assertEqual(cm.exception.code, code)


class CheckLabsTest(unittest.TestCase):
    def test_duplicate_ids_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a.unl", Path(tmp) / "b.unl"
            a.write_text('<lab id="1"/>')
            b.write_text('<lab id="1"/>')
            self.assertEqual(check_labs([a]), [])
            self.assertEqual(
                check_labs([a, b]), [f"ERROR {b}: duplicate lab id 1 (also in {a})"]
            )


if __name__ == "__main__":
    unittest.main()
