#!/bin/bash
# Boot a vmlinux under Firecracker with an initramfs and capture the serial log.
#
# Unlike fc-tryboot.sh (which stops at the mount_block_root panic and only
# proves the kernel image is sane), this runs real userspace. That is what
# actually exercises the low-half port's user/kernel split: KERNEL_PGD_BOUNDARY,
# the mmap_min_addr floor that keeps guest userspace out of the shared PGD slot,
# and the PIE-only requirement.
#
# usage: fc-tryboot-initrd.sh <vmlinux> <initramfs.cpio.gz> [tag]
KERNEL="${1:?usage: fc-tryboot-initrd.sh <vmlinux> <initramfs> [tag]}"
INITRD="${2:?usage: fc-tryboot-initrd.sh <vmlinux> <initramfs> [tag]}"
TAG="${3:-initrd}"
# Kernel sources and images are hundreds of MB and live outside the repo.
# NOT in /tmp: a reboot wiped them once already.
: "${KVMU_DIR:=$HOME/.cache/kvmu-kernel}"
cd $KVMU_DIR || exit 1
SOCK="./fc-$TAG.sock"
LOG="./serial-$TAG.log"
rm -f "$SOCK" "$LOG"

./firecracker --api-sock "$SOCK" --no-api \
  --config-file <(cat <<EOF
{
  "boot-source": {
    "kernel_image_path": "$KERNEL",
    "initrd_path": "$INITRD",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux i8042.nomux rdinit=/init"
  },
  "drives": [],
  "machine-config": { "vcpu_count": 1, "mem_size_mib": 1024 }
}
EOF
) > "$LOG" 2>&1 &
FC=$!
for _ in $(seq 1 30); do
  sleep 1
  kill -0 $FC 2>/dev/null || break
done
kill -9 $FC 2>/dev/null
wait $FC 2>/dev/null
echo "=== serial log ($LOG) ==="
cat "$LOG"
