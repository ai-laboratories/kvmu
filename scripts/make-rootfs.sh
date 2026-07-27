#!/bin/bash
# Build an ext4 rootfs for a virtio-blk boot, from the same userspace the
# initramfs uses.
#
# This exists to exercise `irqfd`/`ioeventfd` against a real device: the
# initramfs path touches neither, so until a guest boots off a disk those two
# are only covered by unit tests.
#
# No root required. `mke2fs -d` populates the image through libext2fs rather
# than a loop mount, and the guest kernel has CONFIG_DEVTMPFS_MOUNT=y so /dev is
# populated by the kernel and need not exist in the image.
set -euo pipefail

KVMU_DIR="${KVMU_DIR:-$HOME/.cache/kvmu-kernel}"
SRC="${SRC:-$KVMU_DIR/initramfs.cpio.gz}"
OUT="${OUT:-$KVMU_DIR/rootfs.ext4}"
SIZE_MB="${SIZE_MB:-64}"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

[ -r "$SRC" ] || { echo "no initramfs at $SRC" >&2; exit 1; }

echo "==> unpacking $SRC"
# --no-preserve-owner: we are not root, and ownership is irrelevant for a
# single-user bring-up image.
#
# cpio fails on the device nodes (`mknod: Operation not permitted`) and that is
# expected and harmless: the guest kernel has CONFIG_DEVTMPFS_MOUNT=y, so it
# mounts devtmpfs over /dev and creates console, null, tty and kmsg itself. The
# failures are reported rather than hidden, but they are not fatal.
( cd "$STAGE" && zcat "$SRC" | cpio -idm --no-preserve-owner --quiet ) || {
    echo "    (device-node warnings above are expected: devtmpfs provides them)"
}

# Mount points the guest's own /init and the kernel expect to exist.
mkdir -p "$STAGE"/{dev,proc,sys,tmp,run}
chmod 1777 "$STAGE/tmp"

echo "==> building $OUT (${SIZE_MB}MB)"
rm -f "$OUT"
# -F: the target is a regular file, not a block device.
# -d: populate from a directory, no loop mount and no privileges.
mke2fs -q -F -t ext4 -b 4096 -d "$STAGE" -L kvmu-root "$OUT" "${SIZE_MB}m"

echo "==> $(ls -lh "$OUT" | awk '{print $5}')  $OUT"
echo "    boot it with root=/dev/vda rw, and a drive entry in the FC config"
