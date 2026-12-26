import tempfile
import unittest
from pathlib import Path

from evelab.common.labvalidate import structural_problems
from evelab.common.unl import RawEdit, RawLab, splice

LAB = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<lab name="t" id="lab-1" version="1">
  <topology>
    <nodes>
      <node id="1" name="r1" type="qemu" template="x" image="img-1">
        <interface id="0" name="e0" type="ethernet" network_id="1"/>
      </node>
    </nodes>
    <networks>
      <network id="1" type="bridge" name="n1"/>
    </networks>
  </topology>
  <objects>
    <configs>
      <config id="1">Zm9v</config>
    </configs>
    <configsets>
      <configset id="7" name="set-a">
        <config id="1">Zm9v</config>
      </configset>
    </configsets>
    <textobjects>
      <textobject id="1" name="t1" type="text"><data>Zm9v</data></textobject>
    </textobjects>
  </objects>
  <objects/>
</lab>
"""


class StructuralProblemsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "lab.unl"
        self.path.write_bytes(LAB)
        self.lab = RawLab.read(self.path)
        self.assertFalse(self.lab.read_only, self.lab.layout_issues)

    def swap(self, old: bytes, new: bytes) -> tuple[bytes, list[RawEdit]]:
        start = LAB.index(old)
        edits = [RawEdit(start, start + len(old), old, new)]
        return splice(LAB, edits), edits

    def codes(self, old: bytes, new: bytes, **kw: object) -> list[tuple[str, str]]:
        """(code, first word) of the findings for a *planned* swap."""
        data, edits = self.swap(old, new)
        _, found = structural_problems(
            self.lab, data, edits, path=self.path, **kw  # type: ignore[arg-type]
        )
        return [(f.code, f.msg.split()[0]) for f in found]

    def test_planned_edit_is_valid(self) -> None:
        data, edits = self.swap(b"img-1", b"img-22")
        after, found = structural_problems(self.lab, data, edits, path=self.path)
        self.assertEqual(found, [])
        assert after is not None
        self.assertEqual(after.node_models()["1"].image, "img-22")

    def test_unplanned_byte(self) -> None:
        data, _ = self.swap(b"img-1", b"img-2")
        _, found = structural_problems(self.lab, data, [], path=self.path)
        self.assertEqual([f.code for f in found], ["VALIDATION_SPANS"])

    def test_does_not_parse(self) -> None:
        for data in (LAB[:-8], b"<other/>"):
            with self.subTest(data=data[:10]):
                after, found = structural_problems(self.lab, data, [], path=self.path)
                self.assertIsNone(after)
                self.assertEqual([f.code for f in found], ["VALIDATION_XML"])

    def test_every_shape_key_is_compared(self) -> None:
        cases = {
            "networks": (b'<network id="1"', b'<network id="2"'),
            "interfaces": (b'<interface id="0"', b'<interface id="3"'),
            "configsets": (b'name="set-a"', b'name="set-b"'),
            "configs": (b'<config id="1"', b'<config id="2"'),
            "textobjects": (b'<textobject id="1"', b'<textobject id="2"'),
            "objects": (b"  <objects/>\n", b""),
        }
        for key, (old, new) in cases.items():
            with self.subTest(key=key):
                self.assertIn(("VALIDATION_COUNTS", key), self.codes(old, new))
        self.assertIn(
            ("VALIDATION_COUNTS", "nodes"), self.codes(b'<node id="1"', b'<node id="2"')
        )

    def test_lab_id(self) -> None:
        swap = (b'id="lab-1"', b'id="lab-2"')
        self.assertEqual(self.codes(*swap), [("VALIDATION_ID", "lab")])
        self.assertEqual(self.codes(*swap, expect_lab_id="lab-2"), [])

    def test_layout_issues_are_refs(self) -> None:
        data, edits = self.swap(
            b"</configsets>", b'<configset id="7" name="set-c"/></configsets>'
        )
        _, found = structural_problems(self.lab, data, edits, path=self.path)
        layout = next(f for f in found if f.code == "VALIDATION_LAYOUT")
        self.assertIn("duplicate configset id 7", layout.refs)

    def test_check_labs_uses_the_bytes_and_skips_itself(self) -> None:
        twin = self.path.with_name("twin.unl")
        twin.write_bytes(LAB)
        data, edits = self.swap(b"img-1", b"img-2")
        _, found = structural_problems(
            self.lab, data, edits, path=self.path, peers=[self.path]
        )
        self.assertEqual(found, [])
        self.path.unlink()  # the candidate is never read from disk
        _, found = structural_problems(
            self.lab, data, edits, path=self.path, peers=[self.path, twin]
        )
        self.assertEqual([f.code for f in found], ["VALIDATION_CHECK_LABS"])
        self.assertEqual(
            found[0].refs,
            [f"ERROR {self.path}: duplicate lab id lab-1 (also in {twin})"],
        )


if __name__ == "__main__":
    unittest.main()
