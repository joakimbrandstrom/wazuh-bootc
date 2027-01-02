FROM quay.io/centos-bootc/centos-bootc:stream10

LABEL org.opencontainers.image.title="wazuh-bootc" \
      org.opencontainers.image.description="Single-node Wazuh appliance on CentOS Stream bootc" \
      org.opencontainers.image.source="https://github.com/joakimbrandstrom/wazuh-bootc" \
      org.opencontainers.image.licenses="GPL-2.0-only"

# The central components run as OCI containers; no Wazuh RPMs in the OS layer.
# Carry only pinned upstream utilities; they run against mutable per-VM state
# during initialization, never during the image build.
RUN dnf install -y podman cloud-init qemu-guest-agent openssl git-core python3 \
    iproute util-linux policycoreutils \
    && (command -v curl >/dev/null || dnf install -y curl-minimal) \
    && dnf clean all \
    && git clone --depth 1 --branch v5.0.0 https://github.com/wazuh/wazuh-docker.git /tmp/wazuh-docker \
    && test "$(git -C /tmp/wazuh-docker rev-parse HEAD)" = "c52c319e18519f680576519608d8de30558aaf7b" \
    && install -d /usr/share/wazuh-appliance/upstream/tools/utils/deployment \
      /usr/share/wazuh-appliance/upstream/build-docker-images/shared \
    && install -m 0644 /tmp/wazuh-docker/tools/utils/deployment/certificates-conf.sh \
      /tmp/wazuh-docker/tools/utils/deployment/credentials-conf.sh \
      /usr/share/wazuh-appliance/upstream/tools/utils/deployment/ \
    && install -m 0644 /tmp/wazuh-docker/build-docker-images/shared/password-policy.sh \
      /usr/share/wazuh-appliance/upstream/build-docker-images/shared/ \
    && install -m 0644 /tmp/wazuh-docker/LICENSE /usr/share/wazuh-appliance/upstream/LICENSE \
    && rm -rf /tmp/wazuh-docker \
    && curl --fail --silent --show-error --location \
      --proto '=https' --proto-redir '=https' \
      https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-5.0.0.sh \
      --output /usr/share/wazuh-appliance/wazuh-certs-tool.sh

COPY quadlets/ /usr/share/containers/systemd/
COPY systemd/wazuh-appliance.target /usr/lib/systemd/system/
COPY scripts/wazuh-appliance-init.py /usr/libexec/wazuh-appliance-init.py
COPY sysctl/99-wazuh.conf /usr/lib/sysctl.d/
COPY scripts/wazuh-appliance-init /usr/sbin/wazuh-appliance-init

# Never enable Wazuh at image build time. Host identity, secrets and port
# bindings are created after installation.
RUN chmod 0755 /usr/sbin/wazuh-appliance-init \
    && systemctl enable qemu-guest-agent.service \
    && bootc container lint

# OCI processes default to an unprivileged user. The installed bootc OS
# boots systemd as usual; its services retain their own runtime identities.
USER 65534:65534
