#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

disk=$(realpath "${1:?Usage: candidate-vm-smoke.sh DISK TARGET DIGEST RESULT_JSON}")
target=${2:?Expected bootc update target}
digest=${3:?Expected OCI manifest digest}
result=${4:?Output JSON}
[[ "$target" =~ ^ghcr\.io/joakimbrandstrom/wazuh-bootc:candidate-[0-9a-f]{40}$ ]]
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
tmp=$(mktemp -d)
pid=
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT
accel=(-accel tcg -cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  accel=(-accel kvm -cpu host)
else
  echo "KVM unavailable; running the same UEFI checks through TCG."
fi
code=/usr/share/OVMF/OVMF_CODE_4M.fd
vars=/usr/share/OVMF/OVMF_VARS_4M.fd
test -r "$code"
test -r "$vars"
launch_guest() {
  local guest=$1
  rm -f -- "$guest/qga.sock"
  qemu-system-x86_64 "${accel[@]}" -machine q35 -m 4096 -smp 2 \
    -display none -serial "file:$guest/serial.log" -no-reboot \
    -drive "if=pflash,format=raw,readonly=on,file=$code" \
    -drive "if=pflash,format=raw,file=$guest/vars.fd" \
    -drive "file=$guest/overlay.qcow2,if=virtio,format=qcow2" \
    -drive "file=$guest/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22 \
    -device virtio-net-pci,netdev=net0 \
    -device virtio-serial-pci \
    -chardev socket,id=qga,path="$guest/qga.sock",server=on,wait=off \
    -device virtserialport,chardev=qga,name=org.qemu.guest_agent.0 &
  pid=$!
}

wait_for_ssh() {
  local guest=$1 name=$2
  shift 2
  local opts=("$@")
  local ready=false i
  for ((i=0; i<180; i++)); do
    kill -0 "$pid" || return 1
    if ssh "${opts[@]}" ci@127.0.0.1 true >/dev/null 2>&1; then
      ready=true
      break
    fi
    sleep 5
  done
  if [[ "$ready" != true ]]; then
    echo "Disposable guest SSH did not become ready: $name" >&2
    # Never print a guest console after sensitive initialization has begun.
    if [[ ! -e "$guest/initialization.json" ]]; then
      tail -n 50 "$guest/serial.log" >&2
    fi
    return 1
  fi
}

boot_one() {
  local name=$1
  local guest="$tmp/$name"
  mkdir -m 0700 "$guest"
  qemu-img create -f qcow2 -F qcow2 -b "$disk" "$guest/overlay.qcow2"
  cp "$vars" "$guest/vars.fd"
  ssh-keygen -q -t ed25519 -N '' -f "$guest/key"
  cat > "$guest/user-data" <<CLOUD
#cloud-config
users:
  - name: ci
    groups: [wheel]
    shell: /bin/bash
    lock_passwd: true
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    ssh_authorized_keys:
      - $(cat "$guest/key.pub")
ssh_pwauth: false
CLOUD
  printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" > "$guest/meta-data"
  cloud-localds "$guest/seed.iso" "$guest/user-data" "$guest/meta-data"
  launch_guest "$guest"
  local opts=(-F /dev/null -i "$guest/key" -p 2222 -o BatchMode=yes
    -o IdentitiesOnly=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new
    -o UserKnownHostsFile="$guest/known_hosts")
  wait_for_ssh "$guest" "$name" "${opts[@]}"
  # The test user/key are ephemeral, the only host forward is loopback SSH,
  # and the pristine QCOW2 is never modified. The guest has no external route.
  if ! timeout 240s ssh "${opts[@]}" ci@127.0.0.1 sudo bash -s -- "$target" "$digest" "$name" \
    < tests/candidate-guest-smoke.sh > "$guest/validation.json"; then
    echo "Disposable guest validation failed: $name" >&2
    return 1
  fi
  jq -e '.machine_id_hash and .ssh_host_key_hash and .uefi and .booted_digest' "$guest/validation.json" >/dev/null
  python3 - "$guest/qga.sock" <<'PY'
import json
import socket
import sys
with socket.socket(socket.AF_UNIX) as sock:
    sock.settimeout(10)
    sock.connect(sys.argv[1])
    sock.sendall(b'{"execute":"guest-ping"}\n')
    with sock.makefile("rb") as stream:
        result = json.loads(stream.readline())
    if result.get("return") != {}:
        raise SystemExit("QEMU guest-agent ping failed")
PY
  # Exercise the real first-boot initializer, not mocks. No services are
  # activated and no outside network access is needed for certificate generation.
  timeout 480s ssh "${opts[@]}" ci@127.0.0.1 sudo bash -s -- initialize "$name" \
    < tests/candidate-guest-initialization.sh > "$guest/initialization.json"

  if [[ "$name" == wazuh-ci-a ]]; then
    local i
    # -no-reboot causes QEMU to exit on the guest's reboot request. Wait for
    # that clean exit, then start exactly the same writable overlay and EFI vars.
    local reboot_rc=0
    timeout 30s ssh "${opts[@]}" ci@127.0.0.1 sudo systemctl --no-block reboot || reboot_rc=$?
    # SSH may disconnect before returning the command status. Accept only that
    # transport interruption, and still require QEMU exit and a changed boot ID.
    if [[ "$reboot_rc" != 0 && "$reboot_rc" != 255 ]]; then
      echo "Guest reboot request failed: $name" >&2
      return 1
    fi
    for ((i=0; i<120; i++)); do
      if ! kill -0 "$pid" 2>/dev/null; then break; fi
      sleep 2
    done
    if kill -0 "$pid" 2>/dev/null; then
      echo "Guest did not reboot within the deadline: $name" >&2
      return 1
    fi
    wait "$pid"
    pid=
    launch_guest "$guest"
    # The previously trusted test SSH host key must still match.
    opts=(-o StrictHostKeyChecking=yes "${opts[@]}")
    wait_for_ssh "$guest" "$name" "${opts[@]}"
    timeout 480s ssh "${opts[@]}" ci@127.0.0.1 sudo bash -s -- verify "$name" \
      < tests/candidate-guest-initialization.sh > "$guest/reboot.json"
  fi
  kill "$pid"
  wait "$pid" || true
  pid=
}
boot_one wazuh-ci-a
boot_one wazuh-ci-b
jq -es 'length == 2 and
  (.[0].machine_id_hash != .[1].machine_id_hash) and
  (.[0].ssh_host_key_hash != .[1].ssh_host_key_hash) and
  (.[0].booted_digest == .[1].booted_digest)' \
  "$tmp/wazuh-ci-a/validation.json" "$tmp/wazuh-ci-b/validation.json" >/dev/null
jq -es -f tests/candidate-initialization-report.jq \
  "$tmp/wazuh-ci-a/initialization.json" "$tmp/wazuh-ci-b/initialization.json" \
  "$tmp/wazuh-ci-a/reboot.json" > "$tmp/initialization-result.json"
jq -s --slurpfile initialization "$tmp/initialization-result.json" \
  '{schema:2, isolated_boots:2, unique_machine_ids:true, unique_ssh_host_keys:true,
  initialization: $initialization[0],
  qemu_guest_agent_ping:true, guest_checks:map(del(.machine_id_hash,.ssh_host_key_hash))}' \
  "$tmp/wazuh-ci-a/validation.json" "$tmp/wazuh-ci-b/validation.json" > "$result"
