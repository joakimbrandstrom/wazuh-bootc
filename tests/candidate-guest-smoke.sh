#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
target=${1:?Missing expected bootc target}
digest=${2:?Missing expected image digest}
name=${3:?Missing expected hostname}
test -d /sys/firmware/efi
test "$(getenforce)" = Enforcing
test "$(sysctl -n vm.max_map_count)" -ge 262144
cloud-init status --wait >&2
test "$(cat /proc/sys/kernel/hostname)" = "$name"
cloud-init status --format json | jq -e '.status == "done" and (.errors == []) and (.detail | startswith("DataSourceNoCloud"))' >/dev/null
systemctl is-active --quiet qemu-guest-agent.service
systemctl is-active --quiet sshd.service
test "$(systemctl is-enabled bootc-fetch-apply-updates.timer 2>/dev/null || true)" = masked
test ! -e /var/lib/wazuh-appliance/.initialized
if systemctl is-active --quiet wazuh-appliance.target; then exit 1; fi
# A pristine candidate cannot have Wazuh host listeners.
if ss -H -ltn | awk '$4 ~ /:(443|1517|9200|55000)$/ {found=1} END {exit !found}'; then
  echo "Unexpected Wazuh listener on pristine VM" >&2
  exit 1
fi
status=$(bootc status --json --format-version=1)
jq -e --arg target "$target" --arg digest "$digest" '.spec.image.image == $target and .status.booted.image.imageDigest == $digest' <<< "$status" >/dev/null
test -s /etc/machine-id && test -s /etc/ssh/ssh_host_ed25519_key.pub
grep -Eq '^[0-9a-f]{32}$' /etc/machine-id
machine_hash=$(sha256sum /etc/machine-id)
# Ignore the hostname/comment when comparing the actual public key material.
host_hash=$(awk '{print $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub | sha256sum)
jq -n --arg digest "$digest" --arg machine "${machine_hash%% *}" --arg key "${host_hash%% *}" \
  --argjson layout "$(lsblk --json --bytes -o NAME,TYPE,SIZE,FSTYPE,PARTTYPE)" \
  '{uefi:true, selinux_enforcing:true, nocloud:true, booted_digest:$digest,
    machine_id_hash:$machine, ssh_host_key_hash:$key, storage_layout:$layout}'
