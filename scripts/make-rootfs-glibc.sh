#!/bin/bash
# Build a rootfs that carries **glibc** userspace alongside the musl one.
#
# Everything kvmu has run in userspace so far is musl/busybox. A real distro
# rootfs (Arch, Debian, ...) is glibc, which is a materially different exercise:
# a much larger dynamic loader, heavier TLS use, more syscalls, and IFUNC
# resolvers that run before `main`. This borrows the *host's* glibc rather than
# needing a distro image or a network.
#
# The guest is PIE-only (CONFIG_DEFAULT_MMAP_MIN_ADDR pushes userspace above the
# kernel's PGD slot), so every binary copied in must be a PIE. The script checks.
set -euo pipefail

KVMU_DIR="${KVMU_DIR:-$HOME/.cache/kvmu-kernel}"
SRC="${SRC:-$KVMU_DIR/initramfs.cpio.gz}"
OUT="${OUT:-$KVMU_DIR/rootfs-glibc.ext4}"
SIZE_MB="${SIZE_MB:-96}"
BINS="${BINS:-/bin/ls /bin/cat /bin/uname /bin/id}"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

echo "==> unpacking the musl base"
( cd "$STAGE" && zcat "$SRC" | cpio -idm --no-preserve-owner --quiet ) || true
mkdir -p "$STAGE"/{dev,proc,sys,tmp,run}
chmod 1777 "$STAGE/tmp"

echo "==> adding the host's glibc"
copied=0
for b in $BINS; do
    [ -x "$b" ] || { echo "    skip $b (absent)"; continue; }
    if ! file -L "$b" | grep -q "pie executable"; then
        echo "    SKIP $b: not a PIE, the guest's mmap floor would refuse it"
        continue
    fi
    # Always land in /glibc/bin/<name>, whatever the host path was -- the
    # init script iterates that directory.
    install -D "$b" "$STAGE/glibc/bin/$(basename "$b")"
    # Copy every shared object the loader will want, at its original path so
    # the recorded interpreter and DT_NEEDED entries resolve unchanged.
    ldd "$b" | grep -oE '/[^ ]+\.so[^ ]*' | while read -r lib; do
        [ -e "$STAGE$lib" ] || install -D "$lib" "$STAGE$lib"
    done
    copied=$((copied + 1))
done
echo "    $copied glibc binaries under /glibc"

cat > "$STAGE/init.glibc" <<'INIT'
#!/bin/sh
# Prove glibc userspace works under kvmu. Run by busybox sh (musl) -- the two
# libcs coexist fine because they are separate processes.
log() { echo "kvmu-glibc: $*" > /dev/kmsg 2>/dev/null; echo "kvmu-glibc: $*"; }

mount -t proc  proc  /proc 2>/dev/null
mount -t sysfs sysfs /sys  2>/dev/null

log "======== GLIBC USERSPACE ========"
log "loader: $(ls -l /lib64/ld-linux-x86-64.so.2 2>/dev/null | tr -s ' ' | cut -d' ' -f9-)"

ok=0; fail=0
for b in /glibc/bin/*; do
    [ -x "$b" ] || continue
    if out=$("$b" --version 2>&1) || out=$("$b" 2>&1); then
        # Every line, not just the first: a test binary's later lines are
        # exactly the ones worth seeing.
        echo "$out" | while read -r l; do [ -n "$l" ] && log "  OK   $(basename "$b"): $l"; done
        ok=$((ok + 1))
    else
        log "  FAIL $(basename "$b")"
        fail=$((fail + 1))
    fi
done
log "glibc binaries: $ok ok, $fail failed"

log "======== DONE ========"
sync
sleep 2
poweroff -f
INIT
chmod +x "$STAGE/init.glibc"

echo "==> building $OUT (${SIZE_MB}MB)"
rm -f "$OUT"
mke2fs -q -F -t ext4 -b 4096 -d "$STAGE" -L kvmu-glibc "$OUT" "${SIZE_MB}m"
echo "==> $(ls -lh "$OUT" | awk '{print $5}')  $OUT     (boot with init=/init.glibc)"
