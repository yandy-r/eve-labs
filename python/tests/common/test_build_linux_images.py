import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from evelab.common.paths import SCRIPTS_DIR

BUILD_SH = SCRIPTS_DIR.parent / "images" / "linux" / "build.sh"

# curl [options] [-o FILE] URL, for the cloud image and its SHA256SUMS. $CURL_IMAGE picks how the
# image download goes: complete (default), interrupted, or corrupt. $CURL_NO_SUM leaves the image out
# of SHA256SUMS. Like the real one, --time-cond skips the download when FILE already exists.
CURL_STUB = r"""
url="${*: -1}" out=/dev/stdout cond=
while (($# > 1)); do
  case $1 in -o) out=$2 ;; --time-cond) cond=$2 ;; esac
  shift
done
echo "$url" >>"$CURL_LOG"
case $url in
  */SHA256SUMS)
    name="$(basename "$(dirname "$(dirname "$url")")")-server-cloudimg-amd64.img"
    echo "$(echo other | sha256sum | cut -d' ' -f1) *$name.other" >"$out"
    [[ -n ${CURL_NO_SUM:-} ]] ||
      echo "$(echo "base ${url%/*}/$name" | sha256sum | cut -d' ' -f1) *$name" >"$out"
    ;;
  *)
    [[ -z $cond || ! -e $cond ]] || exit 0
    case ${CURL_IMAGE:-complete} in
      complete) echo "base $url" >"$out" ;;
      interrupted) printf 'base' >"$out"; exit 18 ;;
      corrupt) echo "bad $url" >"$out" ;;
    esac
    ;;
esac
"""

# Fake image tools: an "image" is a text file recording its base URL and each step run on it.
STUBS = {
    "curl": CURL_STUB,
    # qemu-img convert -O qcow2 SRC DEST | resize ... | info ...
    "qemu-img": 'case $1 in convert) cp "$4" "$5" ;; info) echo "virtual size: 40G" ;; esac',
    # virt-customize -a IMAGE ... --run-command COMMAND
    "virt-customize": 'echo "run ${*: -1}" >>"$2"',
    # virt-copy-out -a IMAGE FILE DEST_DIR
    "virt-copy-out": 'cp "$2" "$4/lab-image-release"',
    # virt-sysprep -a IMAGE ...
    "virt-sysprep": 'echo sysprep >>"$2"',
    # virt-sparsify --compress SRC DEST
    "virt-sparsify": 'cp "$2" "$3"',
}


def expected_image(codename: str, *flavors: str) -> list[str]:
    url = f"https://cloud-images.ubuntu.com/{codename}/current/{codename}-server-cloudimg-amd64.img"
    return [
        f"base {url}",
        "run growpart /dev/sda 1 && resize2fs /dev/sda1",
        *(f"run bash /root/provision/{f}.sh ubuntu-{f}" for f in flavors),
        "run bash /root/provision/cleanup.sh",
        "sysprep",
    ]


class BuildLinuxImagesTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        for name, body in STUBS.items():
            stub = bin_dir / name
            stub.write_text(f"#!/usr/bin/env bash\n{body}\n")
            stub.chmod(0o755)

        # Run a copy that skips the root check and never calls a real EVE wrapper.
        text = BUILD_SH.read_text()
        for old, new in {
            "$EUID": "0",
            "/opt/unetlab/wrappers": str(self.tmp / "none"),
        }.items():
            self.assertIn(old, text)
            text = text.replace(old, new)
        self.script = self.tmp / "build.sh"
        self.script.write_text(text)

    def run_build(
        self,
        target: str,
        version: str | None = None,
        codename: str | None = None,
        **curl_env: str,
    ) -> subprocess.CompletedProcess[str]:
        """Run the script; None leaves that variable unset."""
        release = {"UBUNTU_VERSION": version, "UBUNTU_CODENAME": codename}
        env = {
            **{k: v for k, v in os.environ.items() if k not in release},
            "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "BUILD_DIR": str(self.tmp / "build"),
            "EVE_QEMU_DIR": str(self.tmp / "qemu"),
            "CURL_LOG": str(self.tmp / "curl.log"),
            **curl_env,
            **{k: v for k, v in release.items() if v is not None},
        }
        return subprocess.run(
            ["bash", str(self.script), target], env=env, capture_output=True, text=True
        )

    def build(
        self, target: str, version: str | None = None, codename: str | None = None
    ) -> None:
        res = self.run_build(target, version, codename)
        self.assertEqual(res.returncode, 0, res.stderr)

    def installed(self, version: str, flavor: str) -> list[str]:
        image = self.tmp / "qemu" / f"linux-ubuntu-{version}-{flavor}" / "virtioa.qcow2"
        return image.read_text().splitlines()

    def image_downloads(self) -> int:
        return (self.tmp / "curl.log").read_text().count(".img\n")

    def test_interrupted_download_is_not_reused(self) -> None:
        res = self.run_build("server", CURL_IMAGE="interrupted")
        self.assertEqual(res.returncode, 18, res.stderr)
        self.assertFalse((self.tmp / "build" / "noble-cloudimg.img").exists())
        self.assertFalse((self.tmp / "qemu").exists())
        self.build("server")
        self.assertEqual(
            self.installed("24.04", "server"), expected_image("noble", "server")
        )

    def test_partial_image_already_in_the_cache_is_replaced(self) -> None:
        (self.tmp / "build").mkdir()
        (self.tmp / "build" / "noble-cloudimg.img").write_text("base")
        self.build("server")
        self.assertEqual(
            self.installed("24.04", "server"), expected_image("noble", "server")
        )

    def test_download_with_wrong_checksum_is_rejected(self) -> None:
        res = self.run_build("server", CURL_IMAGE="corrupt")
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("checksum mismatch", res.stderr)
        self.assertEqual(list((self.tmp / "build").iterdir()), [])
        self.assertFalse((self.tmp / "qemu").exists())

    def test_stops_when_the_checksum_is_not_published(self) -> None:
        res = self.run_build("server", CURL_NO_SUM="1")
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("no checksum for noble-server-cloudimg-amd64.img", res.stderr)
        self.assertEqual(self.image_downloads(), 0)

    def test_verified_cached_image_is_not_downloaded_again(self) -> None:
        self.build("server")
        self.build("server")
        self.assertEqual(self.image_downloads(), 1)
        self.assertEqual(
            self.installed("24.04", "server"), expected_image("noble", "server")
        )

    def test_desktop_ignores_server_image_of_another_version(self) -> None:
        self.build("server", "24.04", "noble")
        self.build("desktop", "26.04", "resolute")
        self.assertEqual(
            self.installed("26.04", "desktop"),
            expected_image("resolute", "server", "desktop"),
        )

    def test_desktop_ignores_finalized_server_image_of_same_version(self) -> None:
        self.build("server", "24.04", "noble")
        self.build("desktop", "24.04", "noble")
        self.assertEqual(
            self.installed("24.04", "desktop"),
            expected_image("noble", "server", "desktop"),
        )

    def test_all_builds_both_images(self) -> None:
        self.build("all", "24.04", "noble")
        self.assertEqual(
            self.installed("24.04", "server"), expected_image("noble", "server")
        )
        self.assertEqual(
            self.installed("24.04", "desktop"),
            expected_image("noble", "server", "desktop"),
        )

    def test_codename_comes_from_the_version(self) -> None:
        for version, codename in (("24.04", "noble"), ("26.04", "resolute")):
            with self.subTest(version=version):
                self.build("server", version)
                self.assertEqual(
                    self.installed(version, "server"),
                    expected_image(codename, "server"),
                )

    def test_defaults_to_noble(self) -> None:
        self.build("server")
        self.assertEqual(
            self.installed("24.04", "server"), expected_image("noble", "server")
        )

    def test_other_release_builds_with_an_explicit_codename(self) -> None:
        self.build("server", "22.04", "jammy")
        self.assertEqual(
            self.installed("22.04", "server"), expected_image("jammy", "server")
        )

    def test_rejects_version_and_codename_that_do_not_agree(self) -> None:
        for version, codename, error in (
            ("26.04", "noble", "UBUNTU_VERSION=26.04 is resolute, not noble"),
            ("24.04", "jammy", "UBUNTU_VERSION=24.04 is noble, not jammy"),
            (None, "resolute", "UBUNTU_VERSION=24.04 is noble, not resolute"),
            ("22.04", "noble", "UBUNTU_CODENAME=noble is 24.04, not 22.04"),
            ("22.04", None, "set UBUNTU_CODENAME for UBUNTU_VERSION=22.04"),
        ):
            with self.subTest(version=version, codename=codename):
                res = self.run_build("server", version, codename)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn(error, res.stderr)
                self.assertFalse((self.tmp / "build").exists())
                self.assertFalse((self.tmp / "qemu").exists())


if __name__ == "__main__":
    unittest.main()
