#!/bin/bash
# Build an unmodified Firecracker against kvmu, and boot the low-half kernel
# with it.
#
# "Unmodified" means exactly that: Firecracker's source is not edited. Only its
# `kvm-ioctls` dependency is redirected with a Cargo `[patch]`, which the
# project's constraints explicitly allow ("recompiling it against a compatible
# crate is acceptable; patching its source is not").
#
# Host build dependencies, beyond a Rust toolchain matching Firecracker's
# rust-toolchain.toml (1.87.0):
#
#   libclang-dev clang   (bindgen, for kvm-bindings)
#   cmake                (aws-lc-sys)
#   libseccomp-dev       (seccompiler)
#
# And one runtime requirement, because a guest begins execution identity-mapped
# and Firecracker's boot layout puts the zero page at 0x7000 and the boot stack
# at 0x8ff0 -- both below the usual 64KB floor:
#
#   sudo sysctl -w vm.mmap_min_addr=4096
#
set -euo pipefail

: "${KVMU_DIR:=$HOME/.cache/kvmu-kernel}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
FC_SRC="${FC_SRC:-$KVMU_DIR/firecracker-1.13.1}"

if [ ! -d "$FC_SRC" ]; then
  echo "Fetching Firecracker source to $FC_SRC"
  curl -sSL -o "$KVMU_DIR/fc-src.tar.gz" \
    https://github.com/firecracker-microvm/firecracker/archive/refs/tags/v1.13.1.tar.gz
  tar xf "$KVMU_DIR/fc-src.tar.gz" -C "$KVMU_DIR"
fi

# Redirect the kvm-ioctls dependency at the workspace root.
if ! grep -q "patch.crates-io" "$FC_SRC/Cargo.toml"; then
  cat >> "$FC_SRC/Cargo.toml" <<EOF

[patch.crates-io]
kvm-ioctls = { path = "$REPO/crates/kvm-ioctls-kvmu" }
EOF
  echo "added [patch.crates-io] -> crates/kvm-ioctls-kvmu"
fi

( cd "$FC_SRC" && cargo build --release -p firecracker )
cp "$FC_SRC/build/cargo_target/release/firecracker" "$KVMU_DIR/firecracker-kvmu"
echo "built: $KVMU_DIR/firecracker-kvmu"

# Sanity: the binary should be carrying kvmu, not opening /dev/kvm.
echo "kvmu symbols in the binary: $(strings "$KVMU_DIR/firecracker-kvmu" | grep -ci kvmu)"

# The engine and the guest kernel evolve together: kernel/pvirq.py is a *guest*
# patch, so an image older than it will not run under the current kvmu. Booting
# a stale one panics in start_kernel with a direct-map CR2, which looks exactly
# like an engine regression and is not one. Refuse rather than mislead.
# `sysctl -w` does not survive a reboot, and without this the shadow window
# cannot be reserved -- which surfaces inside Firecracker as an opaque
# `VcpuFd(Error(1))` panic.
FLOOR=$(cat /proc/sys/vm/mmap_min_addr)
if [ "$FLOOR" -gt 4096 ]; then
  echo "error: vm.mmap_min_addr is $FLOOR; a guest's boot addresses are below it." >&2
  echo "       fix with: sudo sysctl -w vm.mmap_min_addr=4096" >&2
  exit 1
fi

KERNEL="$KVMU_DIR/vmlinux-pvirq"
if [ ! -f "$KERNEL" ]; then
  echo "error: $KERNEL is missing. Build it with kernel/lowhalf.sh + kernel/pvirq.py." >&2
  exit 1
fi
for patch in "$REPO"/kernel/*.sh "$REPO"/kernel/*.py "$REPO"/kernel/lowhalf.config; do
  if [ "$patch" -nt "$KERNEL" ]; then
    echo "error: $KERNEL is older than $(basename "$patch") -- rebuild the guest kernel." >&2
    exit 1
  fi
done

cat > "$KVMU_DIR/fc-kvmu.json" <<'EOF'
{
  "boot-source": {
    "kernel_image_path": "vmlinux-pvirq",
    "initrd_path": "initramfs.cpio.gz",
    "boot_args": "earlyprintk=ttyS0,keep console=ttyS0 reboot=k panic=1 pci=off rdinit=/init"
  },
  "drives": [],
  "machine-config": { "vcpu_count": 1, "mem_size_mib": 1024 }
}
EOF

echo
echo "=== booting ==="
cd "$KVMU_DIR"
rm -f fc-kvmu.sock
# KVMU_DEBUG traces every serviced fault, injected vector and exit. Without it
# kvmu is silent, which is what you want once this boots.
KVMU_DEBUG="${KVMU_DEBUG:-}" timeout "${TIMEOUT:-60}" \
  ./firecracker-kvmu --no-seccomp --api-sock ./fc-kvmu.sock --no-api \
  --config-file ./fc-kvmu.json 2>&1 | tail -40
