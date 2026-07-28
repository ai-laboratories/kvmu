#!/bin/bash
# Build an initramfs that exercises **virtio-net** under kvmu.
#
# Kept separate from make-initramfs.sh so the Definition-of-Done image stays
# exactly what it was when the DoD was demonstrated.
#
# This is the one device class virtio-blk does not already prove, and it was
# blocked on the environment rather than the code: it needs a host TAP, which
# needs CAP_NET_ADMIN. Create one with:
#
#   sudo ip tuntap add dev kvmu0 mode tap user $USER
#   sudo ip addr add 172.30.0.1/24 dev kvmu0
#   sudo ip link set kvmu0 up
#
# The guest gets 172.30.0.2 and talks to the host at 172.30.0.1. Nothing here
# needs the outside world, so no NAT or forwarding is required -- which keeps
# the test about virtio-net rather than about the host's routing table.
#
# usage: make-initramfs-net.sh [output.cpio.gz]
set -euo pipefail

: "${KVMU_DIR:=$HOME/.cache/kvmu-kernel}"
OUT="${1:-$KVMU_DIR/initramfs-net.cpio.gz}"
WORK=$KVMU_DIR/initrd-net

rm -rf "$WORK"; mkdir -p "$WORK"
CID=$(docker create alpine:latest)
docker export "$CID" | tar -x -C "$WORK"
docker rm "$CID" >/dev/null

cat > "$WORK/init" <<'INIT'
#!/bin/sh
mount -t proc  proc /proc
mount -t sysfs sys  /sys
mount -t devtmpfs dev /dev 2>/dev/null

log() { echo "kvmu-net: $*" > /dev/kmsg; }

log "======== VIRTIO-NET UNDER KVMU ========"

# The driver has to have bound before there is an interface to configure.
log "--- interfaces the guest can see ---"
for i in $(ls /sys/class/net); do
    log "  $i  $(cat /sys/class/net/$i/address 2>/dev/null)"
done

if [ ! -d /sys/class/net/eth0 ]; then
    log "FAIL: no eth0 -- virtio-net did not probe"
    log "======== DONE ========"
    sync; sleep 2; poweroff -f
fi

ip addr add 172.30.0.2/24 dev eth0
ip link set eth0 up
ip route add default via 172.30.0.1 2>/dev/null
log "--- configured ---"
log "  $(ip -o -4 addr show eth0)"

# ARP + ICMP: proves frames go out and come back, i.e. both the TX and RX
# virtqueues and the interrupt path all work.
log "--- ping the host ---"
if ping -c 3 -W 2 172.30.0.1 > /tmp/ping.out 2>&1; then
    log "  OK: $(grep -E 'packets transmitted' /tmp/ping.out)"
    log "  $(grep -E 'round-trip|rtt' /tmp/ping.out)"
else
    log "  FAIL:"
    while IFS= read -r l; do log "    $l"; done < /tmp/ping.out
fi

log "--- arp table (did the host answer?) ---"
while IFS= read -r l; do log "  $l"; done < /proc/net/arp

# A TCP connection is a stronger claim than ICMP: it needs bidirectional
# streaming, not just one packet each way.
log "--- TCP to the host ---"
if echo "hello-from-kvmu-guest" | timeout 5 nc 172.30.0.1 9000 2>/dev/null; then
    log "  TCP send OK"
else
    log "  TCP: no listener on 172.30.0.1:9000 (start one to test)"
fi

log "--- interface counters ---"
log "  rx_bytes=$(cat /sys/class/net/eth0/statistics/rx_bytes)"
log "  tx_bytes=$(cat /sys/class/net/eth0/statistics/tx_bytes)"
log "  rx_packets=$(cat /sys/class/net/eth0/statistics/rx_packets)"
log "  tx_packets=$(cat /sys/class/net/eth0/statistics/tx_packets)"

log "======== DONE ========"
sync
sleep 2
poweroff -f
INIT
chmod +x "$WORK/init"

docker run --rm -v "$KVMU_DIR":/work kvmu-kbuild bash -c '
  cd /work/initrd-net
  mkdir -p dev proc sys tmp
  rm -f dev/console
  mknod -m 622 dev/console c 5 1
  mknod -m 666 dev/null    c 1 3
  mknod -m 666 dev/kmsg    c 1 11
  mknod -m 666 dev/tty     c 5 0
  find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -9 > /work/initramfs-net.cpio.gz
'
[ "$OUT" != "$KVMU_DIR/initramfs-net.cpio.gz" ] && cp "$KVMU_DIR/initramfs-net.cpio.gz" "$OUT"
ls -l "$OUT"
