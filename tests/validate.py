#!/usr/bin/env python3
"""Offline contract checks; these do not substitute for running the appliance."""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
state = "/var/lib/wazuh-appliance"
components = ["indexer", "manager", "dashboard"]
expected_volumes = {"indexer": 1, "manager": 6, "dashboard": 2}
for name in components:
    text = (root / f"quadlets/wazuh-{name}.container").read_text()
    assert f"Image=docker.io/wazuh/wazuh-{name}@" in text
    assert "Network=wazuh.network" in text and f"NetworkAlias=wazuh.{name}" in text
    assert f"ConditionPathExists={state}/.initialized" in text
    assert f"Volume={state}/config/credentials/{name}.env:/run/secrets/wazuh-credentials:ro,Z" in text
    assert "Notify=healthy" in text and "HealthCmd=" in text
    assert "PublishPort=" not in text, "Ports must be selected by initialization"
    assert "Privileged=true" not in text and "SecurityLabelDisable=true" not in text
    assert "Network=host" not in text and "AutoUpdate=" not in text
    assert "root-ca.key" not in text, "Never mount the CA private key"
    assert len(re.findall(r"^Volume=wazuh-", text, re.M)) == expected_volumes[name]

assert "Requires=wazuh-indexer.service" in (root / "quadlets/wazuh-manager.container").read_text()
assert "Requires=wazuh-indexer.service wazuh-manager.service" in (root / "quadlets/wazuh-dashboard.container").read_text()
script = (root / "scripts/wazuh-appliance-init.py").read_text()
assert 'PORTS = {"manager": 1517, "dashboard": 443}' in script
assert "getenforce" in script and "refusing to overwrite" in script
assert "credentials-conf.sh" in script and "--force" not in script
assert "systemctl enable" not in script
assert "vm.max_map_count = 262144" in (root / "sysctl/99-wazuh.conf").read_text()
containerfile = (root / "Containerfile").read_text()
assert "systemctl enable wazuh-appliance.target" not in containerfile
assert "--proto '=https' --proto-redir '=https'" in containerfile
assert re.findall(r"^USER\s+(.+)$", containerfile, re.M)[-1] == "65534:65534"
workflow = (root / ".github/workflows/ci.yml").read_text()
assert "actions/checkout@v" not in workflow
assert "--user 0:0 --entrypoint /bin/bash" in workflow
assert "--entrypoint /usr/bin/id" in workflow
print("Wazuh appliance static contract checks passed")
