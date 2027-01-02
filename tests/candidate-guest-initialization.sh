#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run only through the disposable candidate VM harness; no service activation.
set -Eeuo pipefail
umask 077
trap 'printf "Initialization guest check failed at line %s (exit %s)\n" "$LINENO" "$?" >&2' ERR

phase=${1:?Expected initialize or verify}
name=${2:?Expected disposable VM hostname}
[[ "$name" =~ ^wazuh-ci-[ab]$ ]]
dns="$name.test"
state=/var/lib/wazuh-appliance
proof=/var/lib/wazuh-ci-initialization-proof
ca="$state/config/root-ca/certs/root-ca.pem"
dashboard="$state/config/wazuh_dashboard/certs/wazuh.dashboard.pem"
dashboard_key="$state/config/wazuh_dashboard/certs/wazuh.dashboard-key.pem"
agent="$state/config/wazuh_manager/certs/wazuh.manager-remoted.pem"
agent_key="$state/config/wazuh_manager/certs/wazuh.manager-remoted-key.pem"

test "$(id -u)" = 0
test "$(cat /proc/sys/kernel/hostname)" = "$name"
test "$(getenforce)" = Enforcing
# A restricted QEMU user network gives this disposable guest one LAN address.
address=$(ip -j -4 address show scope global | jq -er '
  [.[].addr_info[] | select(.family == "inet") | .local] |
  if length == 1 then .[0] else error("Expected exactly one guest IPv4 address") end')
test -n "$address"

assert_inactive() {
  test "$(systemctl is-enabled wazuh-appliance.target 2>/dev/null || true)" = disabled
  for unit in wazuh-appliance.target wazuh-manager.service wazuh-indexer.service wazuh-dashboard.service; do
    if systemctl is-active --quiet "$unit"; then
      echo "Unexpected active Wazuh unit: $unit" >&2
      return 1
    fi
  done
  local listeners
  listeners=$(ss -H -ltn)
  if awk '$4 ~ /:(443|1514|1515|1517|9200|9300|55000)$/ {found=1} END {exit !found}' <<< "$listeners"; then
    echo "Unexpected Wazuh listener before explicit activation" >&2
    return 1
  fi
}

assert_initialized() {
  test "$(wazuh-appliance-init status)" = initialized
  test "$(stat -c '%u:%a' "$state")" = 0:700
  for protected in "$state/wazuh-ca/root-ca.key" "$state"/config/credentials/{indexer,manager,dashboard}.env; do
    test -s "$protected"
    test "$(stat -c '%u:%a' "$protected")" = 0:600
  done
  jq -e --arg address "$address" --arg dns "$dns" \
    '. == {schema:1,bind_address:$address,dns_name:$dns}' "$state/identity.json" >/dev/null

  # Verify the generated leaf chain and name (including the IP for agent TLS).
  # Output only successful check indicators, never private material.
  openssl verify -CAfile "$ca" -verify_hostname "$dns" "$dashboard" "$agent" >&2
  openssl verify -CAfile "$ca" -verify_ip "$address" "$agent" >&2
  if openssl verify -CAfile "$ca" -verify_hostname "wrong-host.test" "$dashboard" >/dev/null 2>&1; then
    echo "Unexpected certificate hostname match" >&2
    return 1
  fi
  local cert key pair cert_public key_public
  for pair in dashboard agent; do
    if [[ "$pair" == dashboard ]]; then
      cert=$dashboard; key=$dashboard_key
    else
      cert=$agent; key=$agent_key
    fi
    # Compare public key material, not secrets. Keep command failures fatal.
    cert_public=$(openssl x509 -in "$cert" -noout -pubkey)
    key_public=$(openssl pkey -in "$key" -pubout)
    test "$cert_public" = "$key_public"
  done

  local bindings=/etc/containers/systemd
  printf '[Container]\nPublishPort=%s:1517:1517/tcp\n' "$address" |
    cmp -s - "$bindings/wazuh-manager.container.d/10-publish.conf"
  printf '[Container]\nPublishPort=%s:443:443/tcp\n' "$address" |
    cmp -s - "$bindings/wazuh-dashboard.container.d/10-publish.conf"
  for unit in wazuh-manager.service wazuh-indexer.service wazuh-dashboard.service; do
    test "$(systemctl show --property=LoadState --value "$unit")" = loaded
  done
  assert_inactive
}

assert_inactive
case "$phase" in
  initialize)
    # No proof or appliance state may have been injected into the disk.
    test ! -e "$proof"
    test ! -L "$proof"
    test "$(wazuh-appliance-init status)" = uninitialized
    wazuh-appliance-init preflight "$address" "$dns" >&2
    test "$(wazuh-appliance-init status)" = uninitialized
    wazuh-appliance-init initialize "$address" "$dns" >&2
    assert_initialized

    # Compare real state before and after repeated initialization and reboot.
    # Fingerprints of credential files remain root-only INSIDE the throwaway VM.
    mkdir -m 0700 "$proof"
    sha256sum -- "$state/identity.json" "$state/.initialized" "$ca" "$dashboard" \
      "$dashboard_key" "$agent" "$agent_key" "$state/wazuh-ca/root-ca.key" \
      "$state"/config/credentials/{indexer,manager,dashboard}.env \
      /etc/machine-id /etc/ssh/ssh_host_ed25519_key.pub \
      /etc/containers/systemd/wazuh-manager.container.d/10-publish.conf \
      /etc/containers/systemd/wazuh-dashboard.container.d/10-publish.conf > "$proof/state.sha256"
    cat /proc/sys/kernel/random/boot_id > "$proof/boot-id"
    wazuh-appliance-init initialize "$address" "$dns" >&2
    sha256sum --check --status "$proof/state.sha256"
    assert_initialized
    ;;
  verify)
    # Confirm cloud-init completed again on the reboot before checking state.
    cloud-init status --wait >&2
    test "$(stat -c '%u:%a' "$proof")" = 0:700
    test "$(stat -c '%u:%a' "$proof/state.sha256")" = 0:600
    test -s "$proof/state.sha256"
    test "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat "$proof/boot-id")"
    assert_initialized
    sha256sum --check --status "$proof/state.sha256"
    wazuh-appliance-init initialize "$address" "$dns" >&2
    sha256sum --check --status "$proof/state.sha256"
    assert_initialized
    ;;
  *)
    exit 2
    ;;
esac
# A CA certificate fingerprint is public. The host compares it in temporary
# reports and drops it before publishing the artifact. No secret hashes leave.
fingerprint=$(openssl x509 -in "$ca" -noout -fingerprint -sha256)
jq -n --arg phase "$phase" --arg ca "$fingerprint" \
  '{phase:$phase,initialized:true,certificate_chain_valid:true,key_pairs_match:true,
    address_bound:true,explicit_activation_required:true,idempotent:true,ca_fingerprint:$ca}'
