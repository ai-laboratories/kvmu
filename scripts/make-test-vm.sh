#!/bin/bash
# Build and boot the target environment: a KVM VM with nested virtualisation
# explicitly disabled, so it has no /dev/kvm -- exactly like a standard
# non-nested cloud instance.
#
# Usage: scripts/make-test-vm.sh [workdir]
#   then: ssh -i <workdir>/id_vm -p 2222 dev@127.0.0.1
set -euo pipefail

WORK="${1:-/tmp/kvmu-vm}"
IMG_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"

mkdir -p "$WORK"
cd "$WORK"

if [[ ! -f noble.img ]]; then
  echo "==> downloading Ubuntu cloud image"
  wget -q --show-progress -O noble.img "$IMG_URL"
fi

if [[ ! -f disk.qcow2 ]]; then
  echo "==> creating overlay disk"
  qemu-img create -f qcow2 -F qcow2 -b noble.img disk.qcow2 20G >/dev/null
fi

if [[ ! -f id_vm ]]; then
  echo "==> generating ssh key"
  ssh-keygen -t ed25519 -N '' -f id_vm -q
fi

if [[ ! -f seed.iso ]]; then
  echo "==> building cloud-init seed"
  mkdir -p ci
  cat > ci/user-data <<EOF
#cloud-config
users:
  - name: dev
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat id_vm.pub)
ssh_pwauth: false
EOF
  printf 'instance-id: kvmu-test\nlocal-hostname: kvmu-test\n' > ci/meta-data
  genisoimage -output seed.iso -volid cidata -joliet -rock \
    ci/user-data ci/meta-data >/dev/null 2>&1
fi

echo "==> booting VM (nested virt disabled: -cpu host,-vmx,-svm)"
# -vmx/-svm is the whole point: without it, `-cpu host` would pass nested
# virtualisation through on a host where kvm_intel.nested=Y, and the guest would
# get a working /dev/kvm -- which is the situation we are trying NOT to have.
qemu-system-x86_64 \
  -enable-kvm -cpu host,-vmx,-svm -smp 4 -m 4096 \
  -drive file=disk.qcow2,if=virtio,format=qcow2 \
  -drive file=seed.iso,if=virtio,format=raw \
  -netdev user,id=n0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=n0 \
  -nographic -serial file:console.log -monitor none -display none &

echo "    qemu pid $!  (console -> $WORK/console.log)"
echo -n "==> waiting for ssh"
SSH_OPTS="-i $WORK/id_vm -p 2222 -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
for _ in $(seq 1 60); do
  if ssh $SSH_OPTS dev@127.0.0.1 true 2>/dev/null; then
    echo " up"
    ssh $SSH_OPTS dev@127.0.0.1 '
      echo "--- target environment ---"
      . /etc/os-release; echo "$PRETTY_NAME  kernel $(uname -r)"
      echo "virt          : $(systemd-detect-virt)"
      echo "vmx/svm       : $(grep -oE "vmx|svm" /proc/cpuinfo | sort -u | tr "\n" " " || true)(none)"
      echo "/dev/kvm      : $(ls /dev/kvm 2>&1 || echo ABSENT)"
      echo "kvm modules   : $(lsmod | grep -c kvm)"'
    echo
    echo "ssh -i $WORK/id_vm -p 2222 -o StrictHostKeyChecking=no dev@127.0.0.1"
    exit 0
  fi
  echo -n .
  sleep 5
done

echo " TIMED OUT"
tail -20 console.log
exit 1
