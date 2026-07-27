#!/bin/bash
# Drive a Firecracker microVM boot via its HTTP API over the unix socket.
cd "$HOME" || exit 1
rm -f fc.sock fc.log
: > fc.log

./firecracker --api-sock ./fc.sock --log-path ./fc.log --level Info &
FCPID=$!
sleep 1

api() {
  curl -s --unix-socket ./fc.sock -X PUT "http://localhost/$1" \
       -H 'Content-Type: application/json' -d "$2"
}

echo "--- configuring ---"
api boot-source '{"kernel_image_path":"/home/dev/vmlinux","boot_args":"console=ttyS0 reboot=k panic=1 pci=off"}'
api drives/rootfs '{"drive_id":"rootfs","path_on_host":"/home/dev/rootfs.ext4","is_root_device":true,"is_read_only":false}'
api machine-config '{"vcpu_count":1,"mem_size_mib":256}'

echo "--- InstanceStart ---"
api actions '{"action_type":"InstanceStart"}'
echo

sleep 3
echo "--- firecracker log ---"
cat fc.log
kill $FCPID 2>/dev/null
wait $FCPID 2>/dev/null
