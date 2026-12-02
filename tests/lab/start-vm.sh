#!/usr/bin/env bash
set -euo pipefail
umask 077

base=$(realpath "$1")
port=$2
lab=$(mktemp -d)
ssh-keygen -q -t ed25519 -N '' -f "$lab/id_ed25519"
{
  printf '#cloud-config\nhostname: vps-ops-isolated\ndisable_root: false\nssh_pwauth: false\nusers:\n  - name: root\n    ssh_authorized_keys:\n      - '
  cat "$lab/id_ed25519.pub"
} >"$lab/user-data"
printf 'instance-id: vps-ops-isolation\nlocal-hostname: vps-ops-isolated\n' >"$lab/meta-data"
cloud-localds "$lab/seed.img" "$lab/user-data" "$lab/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$lab/root.qcow2" 12G
qemu-system-x86_64 -accel kvm -accel tcg -m 1024 -smp 1 -display none \
  -serial "file:$lab/serial.log" -monitor none -daemonize -pidfile "$lab/qemu.pid" \
  -drive "file=$lab/root.qcow2,if=virtio" -drive "file=$lab/seed.img,if=virtio,format=raw,readonly=on" \
  -netdev "user,id=wire,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" \
  -device virtio-net-pci,netdev=wire
printf 'Isolated lab %s\n' "$lab"
