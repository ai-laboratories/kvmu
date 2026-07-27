#!/bin/bash
# Measure kvmu against real KVM on the *same* guest.
#
# The comparison is honest because it is literally the same vmlinux and the same
# initramfs in both runs: the paravirt patches are gated on kvmu's CPUID
# signature, so under real KVM the guest takes the native cli/sti/pushfq path and
# never knows kvmu exists.
#
#   A: stock firecracker + /dev/kvm      (the target to approach)
#   B: firecracker-kvmu                  (no /dev/kvm used at all)
#
# **Host wall-clock is the metric.** The guest's own printk timestamps are not
# comparable across the two: under kvmu the guest derives its timebase
# differently and marks its TSC unstable mid-boot, so a guest that believes it
# booted faster may simply have a slower clock. Wall time to the same marker,
# measured from outside, cannot lie in that way.
set -uo pipefail

KVMU_DIR="${KVMU_DIR:-$HOME/.cache/kvmu-kernel}"
CONFIG="${CONFIG:-$KVMU_DIR/fc-pvirq.json}"
MARKER='======== DONE ========'
DEADLINE="${DEADLINE:-90}"   # seconds
RUNS="${RUNS:-3}"

cd "$KVMU_DIR" || exit 1
# Results from a previous invocation must not leak into this one's summary.
rm -f /tmp/.bench-kvm /tmp/.bench-kvmu

# One run. Prints "wall cpu rss guest" or nothing on failure.
run_one() {
    local bin="$1" log="$2"
    rm -f "$log" ./fc-bench.sock

    local t0 t1 pid
    t0=$(date +%s.%N)
    "$bin" --no-seccomp --api-sock ./fc-bench.sock --no-api \
        --config-file "$CONFIG" > "$log" 2>&1 &
    pid=$!

    # Poll for the guest to finish its work, not for the VMM to exit: a halted
    # microVM does not necessarily terminate its VMM.
    # `SECONDS`, not awk's systime(): the latter is a gawk extension and the
    # deadline silently never fired under mawk.
    local started=$SECONDS
    until grep -q "$MARKER" "$log" 2>/dev/null; do
        sleep 0.02
        kill -0 "$pid" 2>/dev/null || break
        [ $(( SECONDS - started )) -ge "$DEADLINE" ] && break
    done
    t1=$(date +%s.%N)

    # Read the accounting out of /proc while the process is still alive;
    # /usr/bin/time would need it to exit cleanly, and we are about to kill it.
    local cpu=0 rss=0 ticks
    ticks=$(getconf CLK_TCK)
    if [ -r "/proc/$pid/stat" ]; then
        cpu=$(awk -v t="$ticks" '{u=$14; s=$15; c=$16; d=$17; printf "%.2f", (u+s+c+d)/t}' \
              "/proc/$pid/stat" 2>/dev/null)
        rss=$(awk '/VmHWM/{printf "%.0f", $2/1024}' "/proc/$pid/status" 2>/dev/null)
    fi

    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null

    grep -q "$MARKER" "$log" || return 1
    local guest
    guest=$(grep -m1 "$MARKER" "$log" | grep -oE '^\[ *[0-9]+\.[0-9]+\]' | tr -d '[] ')
    echo "$t0 $t1" | awk -v c="$cpu" -v r="$rss" -v g="$guest" \
        '{printf "%.2f %s %s %s", $2-$1, c, r, g}'
}

bench() {
    local label="$1" bin="$2" tag="$3"
    local best= sum=0 n=0 cpu= rss= guest=
    for i in $(seq 1 "$RUNS"); do
        out=$(run_one "$bin" "bench-$tag-$i.log") || { echo "$label: DID NOT REACH DONE"; return 1; }
        set -- $out
        sum=$(awk -v a="$sum" -v b="$1" 'BEGIN{printf "%.4f", a+b}')
        n=$((n+1))
        if [ -z "$best" ] || awk -v a="$1" -v b="$best" 'BEGIN{exit !(a<b)}'; then best=$1; fi
        cpu=$2; rss=$3; guest=$4
    done
    local avg
    avg=$(awk -v s="$sum" -v n="$n" 'BEGIN{printf "%.2f", s/n}')
    printf '%-14s %10s s %10s s %10s s %8s MB %12s s\n' \
        "$label" "$best" "$avg" "$cpu" "$rss" "$guest"
    echo "$best" > "/tmp/.bench-$tag"
}

echo "config: $(basename "$CONFIG"), $RUNS runs each, best-of and mean of host wall time"
echo "note: killing the VMM mid-write leaves a read-write rootfs dirty, which costs"
echo "      the first run of each batch an fsck. Benchmark a read-only image."
echo
printf '%-14s %12s %12s %12s %11s %14s\n' \
    "" "wall best" "wall mean" "host cpu" "peak rss" "(guest clock)"
bench "kvm (real)" ./firecracker      kvm
bench "kvmu"       ./firecracker-kvmu kvmu

a=$(cat /tmp/.bench-kvm 2>/dev/null); b=$(cat /tmp/.bench-kvmu 2>/dev/null)
[ -n "$a" ] && [ -n "$b" ] && echo &&
    echo "$a $b" | awk '{printf "kvmu takes %.1fx the wall time of real KVM to boot to the same point\n", $2/$1}'
