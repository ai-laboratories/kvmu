#!/bin/bash
# Build an initramfs for validating the low-half guest kernel in userspace.
#
# Alpine is used because its entire userland is built PIE, which the low-half
# layout requires: guest userspace starts at 512GB, so a non-relocatable ET_EXEC
# linked at 0x400000 cannot be loaded at all.
#
# The payload reports through /dev/kmsg rather than stdout. printk reaches the
# 8250 by polling LSR, but the tty layer uses interrupt-driven TX, which never
# drains in this microVM -- writing to the console silently loses everything.
#
# usage: make-initramfs.sh [output.cpio.gz]
set -euo pipefail

# Kernel sources and images are hundreds of MB and live outside the repo.
# NOT in /tmp: a reboot wiped them once already.
: "${KVMU_DIR:=$HOME/.cache/kvmu-kernel}"
OUT="${1:-$KVMU_DIR/initramfs.cpio.gz}"
WORK=$KVMU_DIR/initrd

rm -rf "$WORK"; mkdir -p "$WORK"
CID=$(docker create alpine:latest)
docker export "$CID" | tar -x -C "$WORK"
docker rm "$CID" >/dev/null

cat > "$WORK/init" <<'INIT'
#!/bin/sh
mount -t proc  proc /proc
mount -t sysfs sys  /sys
mount -t devtmpfs dev /dev 2>/dev/null

log()  { echo "kvmu-init: $*" > /dev/kmsg; }
logf() { while IFS= read -r l; do echo "kvmu-init:   $l" > /dev/kmsg; done < "$1"; }

log "======== LOW-HALF GUEST USERSPACE IS ALIVE ========"
log "uname: $(uname -a)"
log "init pid=$$ uid=$(id -u)"

log "--- /proc/self/maps: every user VA must be >= 512GB and < 2^47 ---"
logf /proc/self/maps

log "--- kernel text location ---"
log "_stext = $(grep -m1 ' _stext$' /proc/kallsyms)"
log "_etext = $(grep -m1 ' _etext$' /proc/kallsyms)"

log "--- fork/exec ---"
for i in 1 2 3; do log "  child $i: $(busybox echo forked-ok-$i)"; done

log "--- filesystem write ---"
dd if=/dev/zero of=/tmp/x bs=1k count=64 2>/dev/null && log "  tmpfs wrote $(wc -c < /tmp/x) bytes"

log "--- non-PIE ET_EXEC must be refused (the mmap floor is absolute) ---"
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\076\000' > /tmp/notpie
chmod +x /tmp/notpie
/tmp/notpie 2>/dev/null && log "  UNEXPECTED: it ran" || log "  refused, as designed"

log "======== DONE ========"
sync
sleep 2     # let printk drain before the CPU stops
poweroff -f
INIT
chmod +x "$WORK/init"

# Device nodes and the cpio must be built as root; Alpine's exported /dev has a
# zero-length regular file where console belongs.
docker run --rm -v $KVMU_DIR:/work kvmu-kbuild bash -c '
  cd /work/initrd
  mkdir -p dev proc sys tmp
  rm -f dev/console
  mknod -m 622 dev/console c 5 1
  mknod -m 666 dev/null    c 1 3
  mknod -m 666 dev/kmsg    c 1 11
  mknod -m 666 dev/tty     c 5 0
  find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -9 > /work/initramfs.cpio.gz
'
[ "$OUT" != $KVMU_DIR/initramfs.cpio.gz ] && cp $KVMU_DIR/initramfs.cpio.gz "$OUT"
ls -l "$OUT"
