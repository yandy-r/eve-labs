import os
import pwd
import subprocess
import tempfile
import unittest
from pathlib import Path

from evelab.common.paths import SCRIPTS_DIR


class FixLabPermissionsTest(unittest.TestCase):
    def test_exec_bit_decides_file_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # The script insists on root; report uid 0 and chown to ourselves instead.
            stub = Path(tmp) / "bin" / "id"
            stub.parent.mkdir()
            stub.write_text("#!/bin/sh\necho 0\n")
            stub.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{stub.parent}{os.pathsep}{os.environ['PATH']}",
                "EVE_LAB_OWNER": f"{pwd.getpwuid(os.getuid()).pw_name}:{os.getgid()}",
            }

            labs = Path(tmp) / "labs"
            # name: (mode before, mode after)
            files = {
                "scripts/eve-localize": (0o755, 0o775),
                "scripts/tool.sh": (0o700, 0o775),
                "scripts/module.py": (0o644, 0o664),
                "a.unl": (0o600, 0o664),
                ".git/hook": (0o700, 0o700),
                "node_modules/x": (0o600, 0o600),
            }
            for name, (before, _after) in files.items():
                path = labs / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
                path.chmod(before)

            # Twice: modes must survive repeated runs.
            for _ in range(2):
                res = subprocess.run(
                    ["bash", str(SCRIPTS_DIR / "fix-lab-permissions.sh"), str(labs)],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                modes = {n: oct((labs / n).stat().st_mode & 0o7777) for n in files}
                self.assertEqual(modes, {n: oct(a) for n, (_b, a) in files.items()})


if __name__ == "__main__":
    unittest.main()
