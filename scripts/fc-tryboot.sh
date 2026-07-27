#!/bin/bash
# Boot a vmlinux under Firecracker with no rootfs and capture the serial log.
# The kernel is expected to panic at "No working init found" -- reaching that
# point proves the image boots, which is all we need to validate the build.
KERNEL="${1:?usage: tryboot.sh <vmlinux> [tag]}"
TAG="${2:-boot}"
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
    "boot_args": "earlyprintk=ttyS0,keep console=ttyS0 reboot=k panic=1 pci=off i8042.noaux i8042.nomux"
  },
  "drives": [],
  "machine-config": { "vcpu_count": 1, "mem_size_mib": 512 }
}
EOF
) > "$LOG" 2>&1 &
FC=$!
sleep 12
kill -9 $FC 2>/dev/null
wait $FC 2>/dev/null
echo "=== serial log ($LOG) ==="
cat "$LOG"
