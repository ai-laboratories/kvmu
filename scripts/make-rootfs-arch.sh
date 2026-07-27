#!/bin/bash
# Build an ext4 rootfs from the real archlinux:latest container image.
#
# This is the actual distro target, not a stand-in: Arch is glibc, x86_64-only,
# and its binaries are PIE -- which matters, because the low-half guest confines
# userspace above 512GB and cannot load a non-relocatable ET_EXEC at all.
#
# No root required: `docker export` gives a tar, and `mke2fs -d` populates the
# image through libext2fs rather than a loop mount. Ownership is lost (everything
# ends up owned by the invoking user) which is fine for a single-user bring-up
# image booted as uid 0.
set -euo pipefail

KVMU_DIR="${KVMU_DIR:-$HOME/.cache/kvmu-kernel}"
IMAGE="${IMAGE:-archlinux:latest}"
OUT="${OUT:-$KVMU_DIR/rootfs-arch.ext4}"
SIZE_MB="${SIZE_MB:-2048}"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

echo "==> exporting $IMAGE"
cid=$(docker create "$IMAGE" /bin/true)
trap 'docker rm -f "$cid" >/dev/null 2>&1; rm -rf "$STAGE"' EXIT
# --no-same-owner: we are not root. --exclude dev: device nodes need mknod, and
# the guest kernel has CONFIG_DEVTMPFS_MOUNT=y so it creates them itself.
docker export "$cid" | tar -x -C "$STAGE" --no-same-owner --exclude='dev/*' 2>/dev/null || true
mkdir -p "$STAGE"/{dev,proc,sys,run,tmp}
chmod 1777 "$STAGE/tmp"
echo "    $(du -sh "$STAGE" | cut -f1) unpacked"

# A plain init, rather than systemd: the point is to prove Arch *userspace* runs
# under kvmu. systemd wants cgroups, mount namespaces and a writable /etc before
# it will even reach a shell, which would test systemd rather than kvmu.
cat > "$STAGE/init.kvmu" <<'INIT'
#!/bin/bash
log() { echo "kvmu-arch: $*" > /dev/kmsg 2>/dev/null; echo "kvmu-arch: $*"; }

mount -t proc  proc  /proc 2>/dev/null
mount -t sysfs sysfs /sys  2>/dev/null
mount -t tmpfs tmpfs /tmp  2>/dev/null

log "======== ARCH LINUX USERSPACE ========"
log "os      : $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
log "kernel  : $(uname -srm)"
log "libc    : $(/usr/lib/ld-linux-x86-64.so.2 --version 2>&1 | head -1)"
log "bash    : ${BASH_VERSION}"
log "id      : $(id -u):$(id -g)"
log "coreutils: $(ls --version | head -1)"

# Something with real work in it: pipelines, forks, a compressor, a hash.
n=$(ls -R /usr/bin 2>/dev/null | wc -l)
log "fork/pipe: /usr/bin has $n entries"
log "gzip    : $(echo kvmu | gzip -c | gzip -dc)"
log "sha256  : $(echo kvmu | sha256sum | cut -c1-16)"
# Sweep by dependency count: does a large dynamic link fail, or only pacman?
for prog in "tar --version" "gzip --version" "openssl version" "curl --version" "gpg --version" "pacman --version"; do
    set -- $prog
    deps=$(ldd "$(command -v "$1" 2>/dev/null)" 2>/dev/null | wc -l)
    out=$($prog 2>&1 | grep -viE '^ *$|^ *\.|^ *[/|\\]' | head -1)
    log "$(printf '%-8s' "$1") deps=$(printf '%-3s' "$deps") : ${out:0:64}"
done

log "======== DONE ========"
sync
sleep 2
echo o > /proc/sysrq-trigger 2>/dev/null   # clean poweroff without systemd
sleep 5
INIT
chmod +x "$STAGE/init.kvmu"

echo "==> building $OUT (${SIZE_MB}MB)"
rm -f "$OUT"
mke2fs -q -F -t ext4 -b 4096 -d "$STAGE" -L kvmu-arch "$OUT" "${SIZE_MB}m"
echo "==> $(ls -lh "$OUT" | awk '{print $5}')  $OUT   (boot with init=/init.kvmu)"
