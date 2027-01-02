# SPDX-License-Identifier: GPL-2.0-only
# Exactly two fresh initializations plus one successful reboot verification.
def valid:
  .initialized == true and .certificate_chain_valid == true and
  .key_pairs_match == true and .address_bound == true and
  .explicit_activation_required == true and .idempotent == true and
  (.ca_fingerprint | type == "string" and test("^sha256 Fingerprint=([A-F0-9]{2}:){31}[A-F0-9]{2}$"; "i"));
if length == 3 and all(.[]; valid) and
  .[0].phase == "initialize" and .[1].phase == "initialize" and .[2].phase == "verify" and
  .[0].ca_fingerprint != .[1].ca_fingerprint and .[0].ca_fingerprint == .[2].ca_fingerprint
then {
  tested_instances:2, distinct_cas:true, certificates_valid:true, key_pairs_match:true,
  address_bound:true, initialization_idempotent:true, reboot_persistence:true,
  explicit_activation_required:true, wazuh_services_tested:false
}
else error("Incomplete or inconsistent first-boot initialization evidence")
end
