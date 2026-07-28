#!/bin/bash
# Build an initramfs that gives an **interactive console** in the microVM.
#
# Why this is not just `rdinit=/bin/sh`: that starts and exits immediately
# ("Attempted to kill init! exitcode=0x0"), because the tty layer cannot be used
# here in either direction by default.
#
# The constraint, measured rather than assumed:
#
#   * console *output* through the tty layer is lost. printk reaches the 8250 by
#     polling LSR, but the tty driver uses interrupt-driven TX, which never
#     drains in this microVM -- see make-initramfs.sh. Anything written to
#     /dev/console disappears.
#   * console *output* through /dev/kmsg works, because that is the printk path.
#
# So this init is a read-eval-print loop that takes commands from the serial
# port and echoes every line of output through /dev/kmsg. The result behaves
# like a shell: you type, you see output. It is not a tty -- no job control, no
# line editing, no curses -- but it is a real shell evaluating real commands
# inside the microVM.
#
# usage: make-initramfs-console.sh [output.cpio.gz]
set -euo pipefail

# NOT in /tmp: a reboot wiped the working set once already.
: "${KVMU_DIR:=$HOME/.cache/kvmu-kernel}"
OUT="${1:-$KVMU_DIR/initramfs-console.cpio.gz}"
WORK=$KVMU_DIR/initrd-console

rm -rf "$WORK"; mkdir -p "$WORK"
CID=$(docker create alpine:latest)
docker export "$CID" | tar -x -C "$WORK"
docker rm "$CID" >/dev/null

cat > "$WORK/init" <<'INIT'
#!/bin/sh
mount -t proc  proc /proc
mount -t sysfs sys  /sys
mount -t devtmpfs dev /dev 2>/dev/null

out() { echo "$*" > /dev/kmsg; }

out ""
out "==================== kvmu microVM console ===================="
out "  $(uname -srm)"
out "  no /dev/kvm on this machine: $(ls /dev/kvm 2>&1 | tail -1)"
out "  type a command and press enter; 'exit' powers off"
out "============================================================="

out "--- serial state ---"
dmesg 2>/dev/null | grep -iE "ttyS|8250|serial" | while IFS= read -r l; do out "  $l"; done
out "--- /proc/interrupts ---"
cat /proc/interrupts 2>/dev/null | while IFS= read -r l; do out "  $l"; done

# Read from the serial port directly. /dev/console is write-only in practice
# here, but the raw port still delivers RX.
exec < /dev/ttyS0

while IFS= read -r cmd; do
    case "$cmd" in
        "") continue ;;
        exit|poweroff|halt) out "-> powering off"; sync; poweroff -f ;;
    esac
    out "\$ $cmd"
    # Every line of output goes back through kmsg, which is the only path out.
    eval "$cmd" 2>&1 | while IFS= read -r line; do out "$line"; done
done

out "-> console closed (EOF on ttyS0)"
sync
poweroff -f
INIT
chmod +x "$WORK/init"

docker run --rm -v "$KVMU_DIR":/work kvmu-kbuild bash -c '
  cd /work/initrd-console
  mkdir -p dev proc sys tmp
  rm -f dev/console dev/ttyS0
  mknod -m 622 dev/console c 5 1
  mknod -m 666 dev/null    c 1 3
  mknod -m 666 dev/kmsg    c 1 11
  mknod -m 666 dev/tty     c 5 0
  mknod -m 666 dev/ttyS0   c 4 64
  find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -9 > /work/initramfs-console.cpio.gz
'
[ "$OUT" != "$KVMU_DIR/initramfs-console.cpio.gz" ] && cp "$KVMU_DIR/initramfs-console.cpio.gz" "$OUT"
ls -l "$OUT"
