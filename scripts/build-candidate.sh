#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# Run only on an isolated, disposable x86_64 builder. No credentials or
# registry publication is needed. A separate release workflow must promote
# the identical tested candidate under the policy in #14.
revision=${1:?Usage: build-candidate.sh SOURCE_COMMIT}
if [[ ! "$revision" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Source commit must be a full Git SHA." >&2
  exit 2
fi
if [[ "$(uname -m)" != x86_64 ]]; then
  echo "The candidate profile currently supports only x86_64." >&2
  exit 2
fi
if [[ -e test-artifact || -L test-artifact ]]; then
  echo "Move the existing test-artifact directory before another build." >&2
  exit 2
fi
python3 scripts/verify-dependencies.py
builder=$(jq -er '.image_builder | .image + "@" + .digest' dependencies.lock.json)
build_image=localhost/wazuh-bootc:build
candidate=localhost/wazuh-bootc:candidate
# This immutable-per-commit name is deliberately NOT published. It is
# recorded as the update target, and automatic bootc updates are disabled.
target="ghcr.io/joakimbrandstrom/wazuh-bootc:candidate-$revision"
mkdir -p .build
work=$(mktemp -d "$PWD/.build/candidate.XXXXXX")
mkdir "$work/disk" "$work/artifacts"
artifacts="$work/artifacts"

sudo podman build --format oci --label "org.opencontainers.image.revision=$revision" \
  --tag "$build_image" --file Containerfile .
# Canonicalize to the OCI archive first, then import the exact archived
# manifest. Disk construction must use the same digest, not a second build.
sudo skopeo copy --format oci "containers-storage:$build_image" "oci-archive:$artifacts/wazuh-bootc.oci.tar:candidate"
sudo skopeo copy --preserve-digests "oci-archive:$artifacts/wazuh-bootc.oci.tar:candidate" "containers-storage:$candidate"
sudo chown "$(id -u):$(id -g)" "$artifacts/wazuh-bootc.oci.tar"
digest_of() {
  local sum
  sum=$(sudo skopeo inspect --raw "$1" | sha256sum)
  printf 'sha256:%s\n' "${sum%% *}"
}
digest=$(digest_of "oci-archive:$artifacts/wazuh-bootc.oci.tar:candidate")
test "$digest" = "$(digest_of "containers-storage:$candidate")"
sudo podman run --rm --entrypoint /usr/bin/id "$candidate" -u | grep -qx 65534
sudo podman run --rm --user 0:0 --entrypoint /usr/bin/bootc "$candidate" install print-configuration \
  | jq -e '(.filesystem.root.type // ."root-fs-type") == "xfs"' >/dev/null
# The upstream image-builder CLI requires a privileged container to create
# filesystems. It consumes only the disposable runner's rootful Podman store
# and the dedicated output directory. Its immutable source appears in the lock.
sudo podman run --rm --privileged --user 0:0 --pull=missing \
  -v "$work/disk:/output" \
  -v /var/lib/containers/storage:/var/lib/containers/storage \
  "$builder" build qcow2 --bootc-ref "$candidate" --bootc-target-ref "$target" --output-dir /output
test "$digest" = "$(digest_of "containers-storage:$candidate")"
mapfile -d '' -t disks < <(find "$work/disk" -type f -name '*.qcow2' -print0)
if [[ "${#disks[@]}" -ne 1 ]]; then
  echo "Expected exactly one QCOW2 disk." >&2
  exit 1
fi
raw_disk="${disks[0]}"
sudo chown "$(id -u):$(id -g)" "$raw_disk"
qemu-img check -f qcow2 "$raw_disk"
qemu-img info --output=json "$raw_disk" | jq -e '.format == "qcow2" and (has("backing-filename") | not)' >/dev/null
qemu-img info --output=json "$raw_disk" > "$artifacts/disk-info.json"
raw_hash=$(sha256sum "$raw_disk")
raw_hash=${raw_hash%% *}
# Boot two isolated copy-on-write overlays; neither test writes the artifact.
bash tests/candidate-vm-smoke.sh "$raw_disk" "$target" "$digest" "$artifacts/vm-validation.json"
after_boot=$(sha256sum "$raw_disk")
test "$raw_hash" = "${after_boot%% *}"
zstd -T0 -8 --no-progress "$raw_disk" -o "$artifacts/wazuh-bootc-x86_64.qcow2.zst"
zstd --test "$artifacts/wazuh-bootc-x86_64.qcow2.zst"
cp dependencies.lock.json "$artifacts/dependencies.lock.json"
jq -n --arg revision "$revision" --arg digest "$digest" --arg target "$target" --arg builder "$builder" --arg disk_hash "$raw_hash" \
  '{schema:1, status:"TEST-ONLY-UNRELEASED", architecture:"x86_64", source_commit:$revision,
    oci_manifest_digest:$digest, update_target:$target, update_target_published:false,
    builder:$builder, uncompressed_disk_sha256:$disk_hash, disk:"wazuh-bootc-x86_64.qcow2.zst", oci_archive:"wazuh-bootc.oci.tar"}' \
  > "$artifacts/manifest.json"
(
  cd "$artifacts"
  sha256sum dependencies.lock.json disk-info.json manifest.json vm-validation.json wazuh-bootc.oci.tar wazuh-bootc-x86_64.qcow2.zst > SHA256SUMS
  sha256sum -c SHA256SUMS
)
# Expose only explicit artifacts, never the temporary guest seeds, logs or keys.
test ! -e test-artifact && test ! -L test-artifact
mv "$artifacts" test-artifact
echo "TEST-ONLY candidate generated and boot-checked; nothing was published."
