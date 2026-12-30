#!/usr/bin/env bash
# Build EVE-NG Ubuntu lab images (server + desktop) from the official cloud image.
#
#   sudo images/linux/build.sh [server|desktop|all]
#
# The server image is built first; the desktop image is the server image plus
# the desktop layer. Results land in $EVE_QEMU_DIR/linux-ubuntu-<ver>-{server,desktop}.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly PROVISION_DIR="$SCRIPT_DIR/provision"

# Known releases. Any other version needs an explicit UBUNTU_CODENAME.
declare -rA CODENAMES=([24.04]=noble [26.04]=resolute)

# Print the codename for a version, or fail when the given codename is another release's.
resolve_codename() {
  local version="$1" codename="$2" known
  local expected="${CODENAMES[$version]:-}"
  if [[ -n "$expected" ]]; then
    if [[ "${codename:-$expected}" != "$expected" ]]; then
      echo "UBUNTU_VERSION=$version is $expected, not $codename" >&2
      return 2
    fi
    echo "$expected"
    return
  fi
  if [[ -z "$codename" ]]; then
    echo "set UBUNTU_CODENAME for UBUNTU_VERSION=$version (known versions: ${!CODENAMES[*]})" >&2
    return 2
  fi
  for known in "${!CODENAMES[@]}"; do
    if [[ "${CODENAMES[$known]}" == "$codename" ]]; then
      echo "UBUNTU_CODENAME=$codename is $known, not $version" >&2
      return 2
    fi
  done
  echo "$codename"
}

readonly UBUNTU_VERSION="${UBUNTU_VERSION:-24.04}"
# Not `readonly X=$(...)`: that would hide a failed resolve_codename from set -e.
UBUNTU_CODENAME="$(resolve_codename "$UBUNTU_VERSION" "${UBUNTU_CODENAME:-}")"
readonly UBUNTU_CODENAME
readonly DISK_SIZE="${DISK_SIZE:-40G}"
readonly BUILD_DIR="${BUILD_DIR:-/var/tmp/eve-image-build}"
readonly EVE_QEMU_DIR="${EVE_QEMU_DIR:-/opt/unetlab/addons/qemu}"
readonly CLOUD_IMG_NAME="${UBUNTU_CODENAME}-server-cloudimg-amd64.img"
readonly CLOUD_IMG_DIR_URL="https://cloud-images.ubuntu.com/${UBUNTU_CODENAME}/current"

# libguestfs appliance sizing: package installs are much faster with more RAM/CPUs.
export LIBGUESTFS_BACKEND="${LIBGUESTFS_BACKEND:-direct}"
export LIBGUESTFS_MEMSIZE="${LIBGUESTFS_MEMSIZE:-8192}"
readonly APPLIANCE_SMP="${APPLIANCE_SMP:-8}"

log() { printf '\n==> %s\n' "$*"; }

customize() {
  local image="$1"
  shift
  virt-customize -a "$image" --smp "$APPLIANCE_SMP" --network \
    --copy-in "$PROVISION_DIR:/root" "$@"
}

copy_manifest() {
  virt-copy-out -a "$BUILD_DIR/$1.qcow2" /etc/lab-image-release "$BUILD_DIR"
  mv "$BUILD_DIR/lab-image-release" "$BUILD_DIR/$1.manifest"
}

has_sha256() {
  [[ -f "$1" ]] && sha256sum --check --status <<<"$2  $1"
}

# Put the current cloud image at the given path. An interrupted download stays in the .part file,
# so that path only ever gets a complete image; a cached one is reused only if it still matches.
fetch_cloud_image() {
  local cloud_img="$1" part="$1.part" sums sha256
  log "Checking $CLOUD_IMG_DIR_URL/SHA256SUMS"
  sums="$(curl -fsSL "$CLOUD_IMG_DIR_URL/SHA256SUMS")"
  sha256="$(awk -v name="$CLOUD_IMG_NAME" '$2 == name || $2 == "*" name { print $1 }' <<<"$sums")"
  if [[ -z "$sha256" ]]; then
    echo "no checksum for $CLOUD_IMG_NAME in $CLOUD_IMG_DIR_URL/SHA256SUMS" >&2
    return 1
  fi
  if has_sha256 "$cloud_img" "$sha256"; then
    log "Using the verified cached $cloud_img"
    return
  fi

  log "Downloading $CLOUD_IMG_DIR_URL/$CLOUD_IMG_NAME"
  curl -fL -o "$part" "$CLOUD_IMG_DIR_URL/$CLOUD_IMG_NAME"
  if ! has_sha256 "$part" "$sha256"; then
    rm -f "$part"
    echo "checksum mismatch for $CLOUD_IMG_NAME; run the build again" >&2
    return 1
  fi
  mv "$part" "$cloud_img"
}

fetch_base() {
  mkdir -p "$BUILD_DIR"
  local cloud_img="$BUILD_DIR/${UBUNTU_CODENAME}-cloudimg.img"
  fetch_cloud_image "$cloud_img"

  # Grow root in place: virt-resize renumbers the partitions (/boot is sda16 on noble), and the
  # GRUB core image in the BIOS boot partition still points at the old number, so it won't boot.
  log "Expanding root filesystem to $DISK_SIZE"
  qemu-img convert -O qcow2 "$cloud_img" "$BUILD_DIR/base.qcow2"
  qemu-img resize "$BUILD_DIR/base.qcow2" "$DISK_SIZE"
  virt-customize -a "$BUILD_DIR/base.qcow2" --no-network \
    --run-command 'growpart /dev/sda 1 && resize2fs /dev/sda1'
}

build_server() {
  fetch_base
  cp --sparse=always "$BUILD_DIR/base.qcow2" "$BUILD_DIR/server.qcow2"
  log "Provisioning server image"
  customize "$BUILD_DIR/server.qcow2" \
    --run-command "bash /root/provision/server.sh ubuntu-server"
  copy_manifest server
}

# Needs the server.qcow2 from a build_server in the same run: finalize syspreps that file in
# place, and its name doesn't carry the Ubuntu version.
build_desktop() {
  cp --sparse=always "$BUILD_DIR/server.qcow2" "$BUILD_DIR/desktop.qcow2"
  log "Provisioning desktop image"
  customize "$BUILD_DIR/desktop.qcow2" \
    --run-command "bash /root/provision/desktop.sh ubuntu-desktop"
  copy_manifest desktop
}

# Strip per-instance state, compress, and install into EVE's image folder.
finalize() {
  local flavor="$1"
  local src="$BUILD_DIR/${flavor}.qcow2"
  local dest_dir="$EVE_QEMU_DIR/linux-ubuntu-${UBUNTU_VERSION}-${flavor}"

  log "Sysprep + sparsify ($flavor)"
  customize "$src" --run-command "bash /root/provision/cleanup.sh"
  virt-sysprep -a "$src" \
    --operations machine-id,ssh-hostkeys,logfiles,bash-history,tmp-files,dhcp-client-state,package-manager-cache,net-hwaddr
  virt-sparsify --compress "$src" "$BUILD_DIR/${flavor}-final.qcow2"

  log "Installing to $dest_dir"
  mkdir -p "$dest_dir"
  mv "$BUILD_DIR/${flavor}-final.qcow2" "$dest_dir/virtioa.qcow2"
  cp "$BUILD_DIR/${flavor}.manifest" "$dest_dir/MANIFEST.txt"
  if [[ -x /opt/unetlab/wrappers/unl_wrapper ]]; then
    /opt/unetlab/wrappers/unl_wrapper -a fixpermissions
  fi
  qemu-img info "$dest_dir/virtioa.qcow2" | grep -E 'virtual size|disk size'
}

main() {
  [[ $EUID -eq 0 ]] || {
    echo "run as root" >&2
    exit 1
  }
  local target="${1:-all}"
  case "$target" in
    # One command per line: `a && b` would disable set -e inside a and b.
    server)
      build_server
      finalize server
      ;;
    desktop)
      build_server
      build_desktop
      finalize desktop
      ;;
    all)
      build_server
      build_desktop
      finalize server
      finalize desktop
      ;;
    *)
      echo "usage: $0 [server|desktop|all]" >&2
      exit 2
      ;;
  esac
}

main "$@"
