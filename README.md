# wazuh-bootc

Experimental single-node Wazuh 5.0 appliance on CentOS Stream 10 bootc.
The host operating system and application definitions are rebuilt in CI.
The Wazuh manager, indexer and dashboard use the official Wazuh OCI images,
orchestrated with rootful Podman Quadlet and systemd rather than Kubernetes.

**Status:** implementation baseline, not a released or production-tested
appliance. OCI build, Quadlet generation, first boot and a real agent enrollment
must pass before use. No vendor support for the Quadlet adaptation is implied.

## Architecture

- Immutable image: CentOS Stream 10, Podman, cloud-init, QEMU guest agent,
  Quadlet configuration, Wazuh initialization helper and indexer sysctl.
- Persistent state: root-owned `/var/lib/wazuh-appliance` for generated
  credentials and certificates plus named Podman volumes for Wazuh data.
  Host-specific port bindings live in `/etc/containers/systemd` drop-ins.
- Dedicated Podman bridge with internal DNS aliases. The manager API
  (55000) and indexer (9200) are not published. Only dashboard 443/TCP
  and Wazuh 5.x agent 1517/TCP are published at initialization, bound to
  the chosen VM IPv4 address. Legacy agent and syslog support are deferred.
- Health-based systemd startup order: indexer, manager, dashboard.
- No default password, embedded keys, public port forwarding, privileged
  container, host network, or disabled SELinux. Podman is rootful so that
  privileged host ports and upstream container permissions can work as tested.

The bootc base and application containers use immutable OCI digests recorded in
`dependencies.lock.json`. The Wazuh certificate utility is checked against a
locally recorded SHA-256 at build time. That checksum was obtained from the
download itself, not independently authenticated against an upstream signature
or checksum; it detects subsequent changes but does not establish authenticity.
GitHub Actions and upstream helper sources are pinned by full commit revisions.
Signed releases, SBOMs and controlled application updates remain planned.
CentOS Stream RPM repositories are rolling, so builds are not byte-reproducible.
Do not enable unattended app upgrades.

For dependency updates, review the upstream release and independently verify
its published digests or signatures, update the lock and corresponding image,
helper and checksum references together, then run the checks below and submit
the changes for review. The offline checks do not prove that the locked
application digests correspond to the declared version; compare each digest
with trusted release evidence when updating. Run
`python3 scripts/verify-dependencies.py --check-registry` to compare the
Wazuh version tags with Docker Hub over HTTPS. This check is not a signature
verification; mutable tags can move or disappear, so it is an update-time
check rather than a prerequisite for rebuilding a previously locked image.
In particular, do not treat a
checksum calculated from the downloaded certificate utility as independent
proof of authenticity. CI's Podman package and runner are not pinned. The
image contains the dependency lock, RPM inventory and architecture under
`/usr/share/wazuh-appliance/build-metadata`; CI also labels the image with
its source revision. These records are not a signed build provenance
attestation. Review and attest them before release.

## Build and validate

Minimum lab recommendation: 4 vCPU, 8 GiB RAM and an SSD-backed VM disk sized
for retention (start with 150 GiB). No live infrastructure is created by CI.

~~~bash
python3 tests/validate.py
python3 scripts/verify-dependencies.py
python3 tests/test_dependency_lock.py
bash -n scripts/wazuh-appliance-init
python3 tests/test_initialization.py
sudo podman build -t localhost/wazuh-bootc:dev -f Containerfile .
~~~

The OCI image defaults to the unprivileged UID/GID 65534 when run directly as
a container. The OCI `USER` setting does not change the installed bootc OS's
systemd boot or its service users. For intentional privileged OCI operations
(e.g. running a bootc installer in a container), explicitly select
`--user 0:0` in addition to the documented installer options. CI explicitly
selects root for the system-level Quadlet generator test and independently
checks the default OCI UID and GID.

CI builds the bootc OCI image locally and checks the actual Quadlet generator.
A separate **Test-only bootc disk candidate** workflow proposes an x86_64
OCI archive and compressed QCOW2 for isolated testing. No stable image or
registry update target is published. SBOMs, vulnerability scanning, signatures,
deployment acceptance and actual Wazuh agent ingestion are still required.

### Test-only QCOW2 candidate

Run on a disposable x86_64 Linux builder with rootful Podman, Skopeo, QEMU,
OVMF, cloud-image-utils, zstd and jq:

~~~bash
bash scripts/build-candidate.sh "$(git rev-parse HEAD)"
~~~

The workflow canonicalizes the OCI archive, imports it without changing the
manifest digest and feeds that exact image to the unified upstream Image
Builder CLI (pinned in `dependencies.lock.json`, with the upstream CentOS
Stream 10 documentation as evidence). This privileged disk-build job is
restricted to same-repository PRs or manual dispatch on GitHub-hosted runners;
checkout does not persist credentials and the workflow has no publishing
permissions. The builder is isolated from live infrastructure.

Two prepared UEFI VM overlays receive disposable NoCloud SSH public keys,
boot with external networking restricted, and check the exact bootc digest
and unpublished target, SELinux, SSH, guest agent, sysctl and absent Wazuh
listeners. The original QCOW2 is not booted or modified. The test verifies
distinct machine IDs and SSH host keys, retains only hashed/check results
(without identity hashes in the final report), and fails if a VM cannot boot.
Cloud-init must complete without critical or recoverable errors using the
NoCloud datasource. The smoke test logs structured status information before
rejecting a degraded boot, and the status checks have offline regression tests.
The candidate check also exercises the installed first-boot initializer on
both disposable VM overlays. It validates the deployment CA, dashboard and
agent certificate names, matching leaf key pairs, protected credentials, exact
address-bound publication drop-ins, and idempotent initialization. One
initialized overlay reboots and must preserve its state and SSH identity.
Neither guest enables the Wazuh target or opens a Wazuh listener. The pristine
QCOW2 remains unchanged; no credentials, key hashes or CA fingerprints are
included in the artifact. The validation report explicitly records that Wazuh
services have not been tested.

A passing candidate pipeline is not proof of working Wazuh services or a
release. Actual service startup, authenticated agent ingestion and event
persistence remain required under #6. The candidate update target is an
unpublished per-commit name and automatic bootc updates are masked.

Only after the checks pass, the run retains the `TEST-ONLY-UNRELEASED`
artifact for seven days. It contains the OCI archive, compressed disk,
dependency lock, disk/VM metadata, source commit, OCI manifest digest and
SHA256SUMS. No SSH keys, seeds, or guest logs are included. Verify the
downloaded files before inspection, then decompress the disk:

~~~bash
sha256sum -c SHA256SUMS
zstd -d wazuh-bootc-x86_64.qcow2.zst
printf '%s  %s\n' "$(jq -r .uncompressed_disk_sha256 manifest.json)" wazuh-bootc-x86_64.qcow2 | sha256sum -c -
~~~

For an isolated Proxmox test VM, select x86_64, OVMF (UEFI), VirtIO disk/NIC,
cloud-init NoCloud and QEMU guest agent, add your own SSH public key and
use a restricted test network. Initialize and enable Wazuh only as part of
isolated acceptance testing; do not use this candidate for real monitoring. The exact disk layout is
recorded in the artifact. Automatic partition/filesystem expansion is
intentionally disabled until the bootc backing filesystem growth procedure
is validated; increasing the virtual disk size alone is not a storage
acceptance test. Proxmox import, storage expansion and real Wazuh enrollment
remain open under #4, #6 and #10.

Builder reference: [upstream CentOS Stream 10 image descriptions](https://osbuild.org/docs/user-guide/image-descriptions/centos-10/)
and [bootc image-builder usage](https://osbuild.org/docs/developer-guide/projects/image-builder/usage/).

## First boot (development VM only)

Install the built bootc image in an isolated VM using a trusted bootc
installer. Supply the administrator SSH public key and static network settings
via the installer/cloud-init, not in this repo or image. Use a single workload
NIC. Keep the network firewall deny-by-default; allow 1517/TCP only for
approved agents and 443/TCP only for approved administrators. A local host
firewall alone does not establish that Podman's forwarded ports are isolated.
Permit outbound HTTPS and approved DNS/NTP only. Verify these policies from
real sources before starting any services.

With the VM already configured and SELinux enforcing:

~~~bash
sudo sysctl vm.max_map_count
sudo wazuh-appliance-init preflight <VM_IPV4> <WAZUH_DNS_NAME>
sudo wazuh-appliance-init initialize <VM_IPV4> <WAZUH_DNS_NAME>
sudo wazuh-appliance-init status
sudo systemctl enable --now wazuh-appliance.target
sudo systemctl status wazuh-{indexer,manager,dashboard}.service
sudo podman ps
sudo podman port wazuh-manager
sudo podman port wazuh-dashboard
sudo podman port wazuh-indexer
~~~

The init helper uses the upstream Wazuh 5.0 certificate and credential
utilities to generate a unique CA, service certificate pairs, and random
passwords. It verifies the dashboard and agent hostname and agent IPv4
certificate SANs. It never
starts or enables services itself.

### Initialization contract and recovery

The noninteractive CLI accepts a configured LAN IPv4 address and DNS hostname
(no secrets or shell fragments). Use `preflight`, then `initialize`; the
old two-argument form remains supported. The same calls may be made from
cloud-init after networking is ready, with the security firewall reviewed
before service activation. Do not put credentials in the cloud-init seed.

The root-only state directory contains `identity.json` (schema 1, normalized
`bind_address` and `dns_name`). Generated certificates and credentials are
staged in a private directory on the same filesystem and validated before the
state directory is committed. A lock serializes initialization and resume.
The manager and dashboard publication drop-ins are created only after the
identity is committed. SELinux relabel and systemd daemon reload must succeed
before the final `.initialized` marker is created. That marker gates the
Quadlet services; it is **not** an application health check.

| State from `sudo wazuh-appliance-init status` | Action |
| --- | --- |
| `uninitialized` | Run preflight and initialize. No published bindings should exist. |
| `pending` | Run `sudo wazuh-appliance-init resume` after fixing the reported problem. Resume uses the saved identity, not newly generated credentials. |
| `initialized` | No changes needed; repeating initialization with the same identity is a no-op. |
| `legacy-initialized` | Existing pre-schema deployment: leave it unchanged. Migration requires a separate reviewed procedure. |
| Error/inconsistent state | Stop and review state and bindings without displaying credentials. No automatic overwrite, reset, or regeneration. |

If a helper fails before commit, the private staging tree is discarded; no
bindings or marker have been published. An abrupt termination before commit
may leave a root-only `/var/lib/wazuh-appliance.init.*` scratch directory:
it is not live state and is never imported automatically. Review any orphan
as sensitive material; remove it only once confirmed unused. After commit,
resume recreates only missing managed bindings and refuses changed bindings,
missing identity files, symlinks or incompatible requested identity. Never
delete live CA, credentials, or volumes to recover a deployment. Resume does
not repair a completed deployment with missing or changed files. Back up
before performing any manual repair. Do not enable the target unless status
reports `initialized`, host networking has been reviewed and the acceptance
tests have passed.

The offline failure-injection suite uses temporary directories and simulated
upstream commands. The candidate VM checks additionally exercise real
certificate generation, ownership, SELinux, cloud-init and reboot persistence
of initialized state. Application-container SELinux behavior, service startup
and real agent ingestion still require further isolated VM tests (#6, #7).

The deployment must report all three components healthy, and only the
two approved ports must be published. Import the generated public CA on the
authorized test client and verify HTTPS with the selected DNS hostname
without bypassing TLS verification. The dashboard username is `admin`; read
the generated password locally as root from
`/var/lib/wazuh-appliance/config/credentials/indexer.env`.
Do not capture this file in console logs, CI output, Git, or images.

For a real Wazuh 5.x agent acceptance test, create a short-lived single-use
enrollment token in the manager container using the configured DNS name:

~~~bash
sudo podman exec wazuh-manager /var/wazuh-manager/bin/wazuh-manager-authd \
  --create-enrollment-token --address <WAZUH_DNS_NAME> --max-uses 1 --ttl 1h
~~~

Enroll an isolated test agent using the official Wazuh instructions, then
confirm it connects and generates observable events. Verify unapproved
sources and unpublished backend ports are blocked. Reboot the VM and check
that service health, agent identity and an indexed event persist.

## Backup and updates

Protect and back up the runtime CA, credentials, component configuration
and named volumes separately from the OS. Use Wazuh-supported indexer
snapshots for indexed data; verify the backup and restore on an isolated
VM. A bootc rollback does **not** roll back the database or persistent
configuration. Validate compatible Wazuh migrations and restore paths before
changing application versions or enabling appliance upgrades. The initial
implementation has no automated upgrade or rollback workflow.

## References and licensing

The Quadlet files adapt the upstream [Wazuh Docker single-node stack,
v5.0.0](https://github.com/wazuh/wazuh-docker/blob/v5.0.0/single-node/docker-compose.yml).
Wazuh Docker is Copyright (C) Wazuh Inc. and licensed under GPLv2.
See [LICENSE](LICENSE), [official deployment documentation](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html),
and [Podman Quadlet documentation](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html).
This is an independent community adaptation.
