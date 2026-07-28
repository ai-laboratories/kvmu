#!/bin/bash
# Assemble a redistributable kvmu bundle: binaries only, no source.
#
# Produces  dist/kvmu-<ver>-x86_64.tar.gz  containing everything an end user
# needs and nothing they do not:
#
#   firecracker-kvmu      Firecracker, unmodified, linked against kvmu
#   vmlinux               the low-half guest kernel
#   initramfs.cpio.gz     a minimal Alpine guest
#   bin/kvmu              launcher
#   install.sh            installer
#   LICENSE-*, NOTICE     see "Licensing" below -- this part is not optional
#
# ---------------------------------------------------------------- portability
#
# A build on this host needs glibc >= 2.38, which rules out Debian 12 and Mint
# 21. One symbol causes it (`__isoc23_sscanf`), pulled in by compiling against
# new glibc headers, so building in an old-glibc container fixes it outright.
#
#   KVMU_PORTABLE=1 scripts/make-release.sh     # build in ubuntu:20.04 (glibc 2.31)
#
# That covers Debian 11+, Ubuntu 20.04+, Mint 20+. A *static* build is not an
# option: kvmu's VM-exit path uses getcontext/setcontext, which musl does not
# implement at all.
#
# ----------------------------------------------------------------- licensing
#
# Keeping kvmu's own source private is fine -- it is your work. Two components
# in this bundle are not yours, and one of them has teeth:
#
#   * Firecracker is Apache-2.0. Shipping the binary is allowed; you must
#     include its LICENSE and NOTICE.
#   * **The guest kernel is GPL-2.0.** `vmlinux` here is a *modified* Linux, so
#     distributing it obliges you to offer the corresponding source -- the
#     upstream tarball plus this repo's `kernel/` patches. That obligation
#     covers the kernel only. It does not reach kvmu, which is a separate
#     program that neither links against nor derives from the kernel.
#
# `kernel/` is therefore published as the written offer. It is a handful of
# layout patches and reveals nothing about how kvmu executes guest code.
set -euo pipefail

VER="${KVMU_VERSION:-0.1.0}"
# Who ships this bundle. Baked into the installer, the launcher and the README
# so a user always knows what they installed and who to ask about it.
VENDOR_AUTHOR="${KVMU_AUTHOR:-Vasile Alecu}"
VENDOR_ORG="${KVMU_ORG:-AI Laboratories}"
VENDOR_URL="${KVMU_URL:-www.ailaboratories.ai}"
: "${KVMU_DIR:=$HOME/.cache/kvmu-kernel}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$REPO/dist/kvmu-$VER-x86_64"
FC_SRC="$KVMU_DIR/firecracker-1.13.1"

rm -rf "$STAGE"; mkdir -p "$STAGE/bin"

# ---------------------------------------------------------------- the binary
if [[ "${KVMU_PORTABLE:-0}" == 1 ]]; then
  echo "==> building against glibc 2.31 (ubuntu:20.04) for wide compatibility"
  # The repo is mounted at its *own* absolute path, not /repo: Firecracker's
  # Cargo.toml [patch] names the kvm-ioctls facade by absolute host path, so any
  # other mount point makes cargo fail with "failed to load source for
  # dependency `kvm-ioctls`".
  docker run --rm \
    -v "$FC_SRC":/fc -v "$REPO":"$REPO" \
    -v "$HOME/.cargo/registry":/root/.cargo/registry \
    -v "$HOME/.cargo/git":/root/.cargo/git \
    -w /fc ubuntu:20.04 bash -eux -c '
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      # git is not optional: Firecracker pulls micro_http from GitHub, and
      # without it cargo fails with "Unable to update https://github.com/...".
      apt-get install -y -qq curl git build-essential pkg-config libclang-dev clang \
                            cmake libseccomp-dev ca-certificates >/dev/null
      curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable >/dev/null
      . "$HOME/.cargo/env"
      cargo build --release -p firecracker
    '
  cp "$FC_SRC/build/cargo_target/release/firecracker" "$STAGE/firecracker-kvmu"
else
  echo "==> using the host build (glibc floor will match this machine)"
  cp "$KVMU_DIR/firecracker-kvmu" "$STAGE/firecracker-kvmu"
fi
chmod +x "$STAGE/firecracker-kvmu"

FLOOR=$(objdump -T "$STAGE/firecracker-kvmu" | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1)
echo "==> glibc floor: $FLOOR"

# ------------------------------------------------------------- guest payload
cp "$KVMU_DIR/vmlinux-pvirq"       "$STAGE/vmlinux"
cp "$KVMU_DIR/initramfs.cpio.gz"   "$STAGE/initramfs.cpio.gz"
echo "${FLOOR#GLIBC_}" > "$STAGE/GLIBC_FLOOR"
echo "$VER"            > "$STAGE/VERSION"
cat > "$STAGE/VENDOR" <<EOF
$VENDOR_AUTHOR
$VENDOR_ORG
$VENDOR_URL
EOF

# ------------------------------------------------------------------ licences
if [[ -f "$FC_SRC/LICENSE" ]]; then cp "$FC_SRC/LICENSE" "$STAGE/LICENSE-firecracker"; fi
if [[ -f "$FC_SRC/NOTICE"  ]]; then cp "$FC_SRC/NOTICE"  "$STAGE/NOTICE-firecracker";  fi
ALPINE_REL=$(cat "$KVMU_DIR/initrd/etc/alpine-release" 2>/dev/null || echo "3.x")
cat > "$STAGE/README" <<EOF
kvmu $VER -- run a Firecracker microVM without /dev/kvm

  $VENDOR_ORG
  $VENDOR_AUTHOR
  $VENDOR_URL

Install:   sudo ./install.sh
Run:       kvmu
Container: see Dockerfile

Requires an x86_64 Linux host with glibc >= ${FLOOR#GLIBC_}.

kvmu itself is proprietary. Copyright (c) $(date +%Y) $VENDOR_AUTHOR, $VENDOR_ORG.


THIRD-PARTY COMPONENTS
======================

This bundle redistributes three components that are not ours. Two of them are
GPL-2.0, which obliges us to make their complete corresponding source available
to anyone who receives these binaries.

1. vmlinux -- Linux 6.1, MODIFIED, GPL-2.0
   Relocated below 2^47 for kvmu. Complete corresponding source is the upstream
   linux-6.1 tarball plus our patches and config, published at:
       $VENDOR_URL/kvmu/source/kernel
   That is the whole of the modification. It says nothing about how kvmu
   executes guest code, which is a separate program.

2. initramfs.cpio.gz -- Alpine Linux $ALPINE_REL userland
   Contains busybox and apk-tools (both GPL-2.0) and musl (MIT), among others.
   Unmodified; taken from the official alpine image. Source for every package:
       https://gitlab.alpinelinux.org/alpine/aports
   and per-package sources are fetched by APKBUILD from the upstream projects.

3. firecracker-kvmu -- Firecracker, Apache-2.0, plus its Rust dependencies
   Firecracker's own terms are in LICENSE-firecracker and NOTICE-firecracker.
   The statically linked Rust crates are predominantly MIT and Apache-2.0;
   their notices are aggregated in THIRD-PARTY-LICENSES.

If you received this bundle without the sources above being reachable, that is a
distribution mistake -- contact $VENDOR_URL and they will be provided.
EOF

cp "$REPO/scripts/dist/Dockerfile"  "$STAGE/Dockerfile"
cp "$REPO/scripts/dist/install.sh" "$STAGE/install.sh"
cp "$REPO/scripts/dist/kvmu"       "$STAGE/bin/kvmu"
chmod +x "$STAGE/install.sh" "$STAGE/bin/kvmu"

# -------------------------------------------------------------------- tarball
cd "$REPO/dist"
tar czf "kvmu-$VER-x86_64.tar.gz" "kvmu-$VER-x86_64"
echo "==> $REPO/dist/kvmu-$VER-x86_64.tar.gz"
ls -lh "kvmu-$VER-x86_64.tar.gz" | awk '{print "    "$5}'
