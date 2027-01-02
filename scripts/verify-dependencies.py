#!/usr/bin/env python3
"""Check that the build and Quadlets use the reviewed dependency lock."""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

root = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify():
    lock = json.loads((root / "dependencies.lock.json").read_text())
    require(lock["schema"] == 1, "unsupported lock schema")
    digest_pattern = r"sha256:[0-9a-f]{64}"
    containerfile = (root / "Containerfile").read_text()
    base = lock["base"]
    require(re.fullmatch(digest_pattern, base["digest"]), "invalid base digest")
    require(
        re.findall(r"^FROM\s+(\S+)", containerfile, re.M)
        == [f"{base['image']}@{base['digest']}"],
        "Containerfile base does not match lock",
    )

    wazuh = lock["wazuh"]
    require(set(wazuh) == {"version", "indexer", "manager", "dashboard"},
            "unexpected Wazuh components in lock")
    version = wazuh["version"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "invalid Wazuh version")
    for name in ("indexer", "manager", "dashboard"):
        entry = wazuh[name]
        require(entry["image"] == f"docker.io/wazuh/wazuh-{name}", f"invalid {name} image")
        require(re.fullmatch(digest_pattern, entry["digest"]), f"invalid {name} digest")
        text = (root / f"quadlets/wazuh-{name}.container").read_text()
        require(re.findall(r"^Image=(.*)$", text, re.M)
                == [f"{entry['image']}@{entry['digest']}"],
                f"{name} image does not match lock")

    source = lock["wazuh_docker"]
    require(source["repository"] == "https://github.com/wazuh/wazuh-docker.git",
            "unexpected helper repository")
    require(re.fullmatch(r"[0-9a-f]{40}", source["revision"]), "invalid helper revision")
    require(f"--branch v{version} {source['repository']}" in containerfile
            and f'= "{source["revision"]}"' in containerfile,
            "helper source does not match lock")
    cert = lock["certificate_tool"]
    require(cert["url"] == f"https://packages.wazuh.com/production/{version.split('.')[0]}.x/"
            f"installation-assistant/wazuh-certs-tool-{version}.sh",
            "certificate tool version does not match lock")
    require(re.fullmatch(r"[0-9a-f]{64}", cert["sha256"]), "invalid certificate checksum")
    require(cert["url"] in containerfile and f'= "{cert["sha256"]}"' in containerfile,
            "certificate tool does not match lock")

    builder = lock["image_builder"]
    require(builder["image"] == "ghcr.io/osbuild/image-builder-cli",
            "unexpected disk builder image")
    require(re.fullmatch(digest_pattern, builder["digest"]), "invalid disk builder digest")
    require(builder["evidence"].startswith("https://osbuild.org/"),
            "missing upstream disk builder evidence")

    actions = lock["github_actions"]
    require(actions and all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in actions.values()),
            "invalid action lock")
    for workflow in (root / ".github/workflows").glob("*.y*ml"):
        if workflow.name.startswith("."):
            continue
        for reference in re.findall(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", workflow.read_text(), re.M):
            parts = reference.split("@")
            require(len(parts) == 2 and parts[0] in actions and actions[parts[0]] == parts[1],
                    f"unlocked action {reference} in {workflow.name}")
    return lock


def verify_registry(lock):
    """Compare release tags with locked digests, without changing build inputs."""
    version = lock["wazuh"]["version"]
    accept = ", ".join((
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ))
    for name in ("indexer", "manager", "dashboard"):
        repository = f"wazuh/wazuh-{name}"
        params = urlencode({"service": "registry.docker.io", "scope": f"repository:{repository}:pull"})
        with urlopen(f"https://auth.docker.io/token?{params}", timeout=30) as response:
            token = json.load(response)["token"]
        request = Request(
            f"https://registry-1.docker.io/v2/{repository}/manifests/{version}",
            headers={"Authorization": f"Bearer {token}", "Accept": accept},
            method="HEAD",
        )
        with urlopen(request, timeout=30) as response:
            digest = response.headers.get("Docker-Content-Digest")
        require(digest == lock["wazuh"][name]["digest"],
                f"{name} {version} registry digest does not match lock")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-registry", action="store_true",
                        help="also compare version tags with Docker Hub (requires network)")
    args = parser.parse_args()
    try:
        locked = verify()
        if args.check_registry:
            verify_registry(locked)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        sys.exit(f"Dependency lock validation failed: {exc}")
    print("Dependency lock references verified")
