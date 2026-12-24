import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from evelab.common.paths import SCRIPTS_DIR


class CheckLabsCliTest(unittest.TestCase):
    def run_cli(self, cwd: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPTS_DIR / "check-labs.py"), *args],
            cwd=cwd,
            capture_output=True,
            text=True,
        )

    def test_explicit_files_and_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {
                "a.unl": '<lab id="1"/>',
                "b.unl": '<lab id=" 1 "/>',
                "empty.unl": '<lab id=" "/>',
                "root.unl": "<other/>",
                "bad.unl": "<lab>",
            }
            for name, xml in files.items():
                (root / name).write_text(xml)
            result = self.run_cli(tmp, *files, "ignored.txt")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(
                result.stdout, "check-labs: 5 lab(s) checked, 4 error(s)\n"
            )
            self.assertEqual(
                result.stderr,
                "ERROR b.unl: duplicate lab id 1 (also in a.unl)\n"
                "ERROR empty.unl: <lab> is missing an id attribute\n"
                "ERROR root.unl: root element is <other>, expected <lab>\n"
                "ERROR bad.unl: invalid XML: no element found: line 1, column 5\n",
            )

    def test_default_checks_only_tracked_labs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a lab.unl").write_text('<lab id="1"/>')
            (Path(tmp) / "untracked.unl").write_text("<lab/>")
            subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
            subprocess.run(["git", "add", "a lab.unl"], cwd=tmp, check=True)
            result = self.run_cli(tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                result.stdout, "check-labs: 1 lab(s) checked, 0 error(s)\n"
            )
            self.assertEqual(result.stderr, "")
