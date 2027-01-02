#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# The same strict validator is exercised by host-side fixtures without a VM.
validate_cloud_init_status() {
  local wait_rc=$1 report_rc=$2
  if [[ "$wait_rc" != 0 || "$report_rc" != 0 ]]; then
    echo "cloud-init did not finish cleanly (wait=$wait_rc, report=$report_rc)" >&2
    return 1
  fi
  jq -es 'length == 1 and (.[0] |
    .status == "done" and .extended_status == "done" and
    .errors == [] and (.detail | type == "string" and startswith("DataSourceNoCloud")) and
    (.recoverable_errors | type == "object" and all(.[]; . == [])))' >/dev/null
}

if [[ "${1:-}" == --validate-cloud-init-status ]]; then
  shift
  validate_cloud_init_status "$@"
  exit
fi
# Keep stdout reserved for the machine-readable result. Surface the failed stage
# in CI without printing the disposable seed, SSH credentials or full guest logs.
trap 'printf "Guest validation failed at line %s (exit %s)\n" "$LINENO" "$?" >&2' ERR
target=${1:?Missing expected bootc target}
digest=${2:?Missing expected image digest}
name=${3:?Missing expected hostname}
test -d /sys/firmware/efi
test "$(getenforce)" = Enforcing
test "$(sysctl -n vm.max_map_count)" -ge 262144
# Recent cloud-init returns 2 for recoverable failures, even with status "done".
# Capture the structured report before rejecting either nonzero return code.
wait_rc=0
cloud-init status --wait >&2 || wait_rc=$?
report_rc=0
cloud_report=$(cloud-init status --format json) || report_rc=$?
printf 'cloud-init exit codes: wait=%s report=%s\n' "$wait_rc" "$report_rc" >&2
jq '{status, extended_status, detail, errors, recoverable_errors}' <<< "$cloud_report" >&2
validate_cloud_init_status "$wait_rc" "$report_rc" <<< "$cloud_report"
test "$(cat /proc/sys/kernel/hostname)" = "$name"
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
test -s /etc/machine-id
test -s /etc/ssh/ssh_host_ed25519_key.pub
grep -Eq '^[0-9a-f]{32}$' /etc/machine-id
machine_hash=$(sha256sum /etc/machine-id)
# Ignore the hostname/comment when comparing the actual public key material.
host_hash=$(awk '{print $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub | sha256sum)
jq -n --arg digest "$digest" --arg machine "${machine_hash%% *}" --arg key "${host_hash%% *}" \
  --argjson layout "$(lsblk --json --bytes -o NAME,TYPE,SIZE,FSTYPE,PARTTYPE)" \
  '{uefi:true, selinux_enforcing:true, nocloud:true, booted_digest:$digest,
    machine_id_hash:$machine, ssh_host_key_hash:$key, storage_layout:$layout}'
