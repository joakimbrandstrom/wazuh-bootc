#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Provision a Wazuh appliance without activating it."""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


class ProvisionError(Exception):
    """A safe, operator-facing initialization error."""


@dataclass(frozen=True)
class Identity:
    bind_address: str
    dns_name: str

    @classmethod
    def validate(cls, address, name):
        try:
            ip = ipaddress.IPv4Address(address)
        except (ValueError, TypeError) as exc:
            raise ProvisionError("A numeric IPv4 address is required.") from exc
        if (not isinstance(address, str) or ip.is_unspecified or ip.is_loopback
                or ip.is_multicast or ip.is_link_local or ip.is_reserved):
            raise ProvisionError("Choose the dedicated VM's unicast LAN IPv4 address.")
        if not isinstance(name, str) or len(name) > 253:
            raise ProvisionError("Use a valid DNS hostname with at least two labels.")
        labels = name.split(".")
        if len(labels) < 2 or any(
            not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in labels
        ):
            raise ProvisionError("Use a valid DNS hostname with at least two labels.")
        return cls(str(ip), name.lower())

    def manifest(self):
        return {"schema": 1, "bind_address": self.bind_address, "dns_name": self.dns_name}


@dataclass(frozen=True)
class Paths:
    state: Path = Path("/var/lib/wazuh-appliance")
    dropins: Path = Path("/etc/containers/systemd")
    runtime: Path = Path("/run/wazuh-appliance")
    upstream: Path = Path("/usr/share/wazuh-appliance/upstream")
    cert_tool: Path = Path("/usr/share/wazuh-appliance/wazuh-certs-tool.sh")

    @property
    def cert_helper(self):
        return self.upstream / "tools/utils/deployment/certificates-conf.sh"

    @property
    def credential_helper(self):
        return self.upstream / "tools/utils/deployment/credentials-conf.sh"


CREDENTIALS = tuple(f"config/credentials/{component}.env" for component in ("indexer", "manager", "dashboard"))
CA_KEY = "wazuh-ca/root-ca.key"
CA_CERT = "config/root-ca/certs/root-ca.pem"
DASH_CERT = "config/wazuh_dashboard/certs/wazuh.dashboard.pem"
AGENT_CERT = "config/wazuh_manager/certs/wazuh.manager-remoted.pem"
REQUIRED_FILES = (
    *CREDENTIALS, CA_KEY, CA_CERT,
    "config/wazuh_indexer/certs/wazuh.indexer.pem",
    "config/wazuh_indexer/certs/wazuh.indexer-key.pem",
    "config/wazuh_indexer/certs/admin.pem",
    "config/wazuh_indexer/certs/admin-key.pem",
    AGENT_CERT,
    "config/wazuh_manager/certs/wazuh.manager-remoted-key.pem",
    "config/wazuh_manager/certs/wazuh.manager-apid.pem",
    "config/wazuh_manager/certs/wazuh.manager-apid-key.pem",
    DASH_CERT,
    "config/wazuh_dashboard/certs/wazuh.dashboard-key.pem",
)
PORTS = {"manager": 1517, "dashboard": 443}
MANIFEST = "identity.json"
MARKER = ".initialized"


def exists(path):
    # Treat a dangling symlink as existing, not as permission to recreate it.
    return os.path.lexists(path)


def run_command(argv, *, cwd=None, env=None, capture=False, label):
    """Never include helper output or command arguments in error diagnostics."""
    try:
        result = subprocess.run(
            argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=True, text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ProvisionError(f"{label} failed; see the documented recovery procedure.") from exc
    return result.stdout if capture else None


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_create(path, data):
    """Publish a complete mode-0600 file, without replacing an existing path."""
    fd, filename = tempfile.mkstemp(prefix=".wazuh-init-", dir=path.parent)
    temp = Path(filename)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # All managed parent directories are protected by ownership and the
        # appliance lock. Refuse existing paths before the atomic rename.
        if exists(path):
            raise ProvisionError("Existing initialization file; refusing to overwrite.")
        temp.rename(path)
        sync_directory(path.parent)
    finally:
        temp.unlink(missing_ok=True)
        sync_directory(path.parent)


class Appliance:
    def __init__(self, paths=None, *, command=run_command, owner=0, available=shutil.which):
        self.paths = paths or Paths()
        self.command = command
        self.owner = owner
        self.available = available

    def safe_dir(self, path, *, private=False):
        info = path.lstat()
        forbidden = 0o077 if private else 0o022
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner or info.st_mode & forbidden:
            raise ProvisionError("Unsafe initialization directory; manual review required.")

    def ensure_dir(self, path, *, private=False):
        self.safe_dir(path.parent)
        if not exists(path):
            path.mkdir(mode=0o700 if private else 0o755)
            sync_directory(path.parent)
        self.safe_dir(path, private=private)

    def regular_file(self, path, *, private=False, nonempty=True):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (nonempty and info.st_size == 0):
            raise ProvisionError("Missing or unsafe initialization file; manual review required.")
        if private and (info.st_uid != self.owner or info.st_mode & 0o077):
            raise ProvisionError("Unsafe state file permissions; manual review required.")

    @contextmanager
    def lock(self):
        self.ensure_dir(self.paths.runtime, private=True)
        path = self.paths.runtime / "init.lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o077 or info.st_nlink != 1:
                raise ProvisionError("Unsafe initialization lock.")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ProvisionError("Another initialization is in progress.") from exc
            yield
        finally:
            os.close(fd)

    def preflight(self, identity):
        for command in ("ip", "getenforce", "sysctl", "bash", "openssl", "restorecon", "systemctl"):
            if not self.available(command):
                raise ProvisionError(f"Missing required command: {command}.")
        for path in (self.paths.cert_tool, self.paths.cert_helper, self.paths.credential_helper):
            if not path.is_file():
                raise ProvisionError("Required upstream initialization helper is missing.")
        interfaces = json.loads(self.command(["ip", "-j", "-4", "address", "show"],
                                             capture=True, label="Network preflight"))
        local = {item["local"] for interface in interfaces for item in interface.get("addr_info", [])}
        if identity.bind_address not in local:
            raise ProvisionError("Bind address must already be configured on this VM.")
        if self.command(["getenforce"], capture=True, label="SELinux preflight").strip() != "Enforcing":
            raise ProvisionError("SELinux must be enforcing; do not bypass labels.")
        count = self.command(["sysctl", "-n", "vm.max_map_count"], capture=True, label="Sysctl preflight")
        if int(count) < 262144:
            raise ProvisionError("Set vm.max_map_count >= 262144 before initializing.")
        self.safe_dir(self.paths.state.parent)
        self.safe_dir(self.paths.dropins.parent)
        if exists(self.paths.dropins):
            self.safe_dir(self.paths.dropins)

    def binding(self, component):
        return self.paths.dropins / f"wazuh-{component}.container.d" / "10-publish.conf"

    def binding_data(self, identity, component):
        port = PORTS[component]
        return f"[Container]\nPublishPort={identity.bind_address}:{port}:{port}/tcp\n".encode()

    def state_file(self, root, relative, *, private=False, nonempty=True):
        file = root / relative
        if not exists(file):
            raise ProvisionError("Required initialization state is missing; manual review required.")
        parent = file.parent
        while parent != root:
            if not stat.S_ISDIR(parent.lstat().st_mode):
                raise ProvisionError("Unsafe state path; manual review required.")
            parent = parent.parent
        self.regular_file(file, private=private, nonempty=nonempty)
        return file

    def verify_identity_files(self, root, identity, *, verify_tls=False):
        for relative in REQUIRED_FILES:
            self.state_file(root, relative, private=relative in (*CREDENTIALS, CA_KEY))
        if verify_tls:
            for relative, option, expected in (
                (DASH_CERT, "-verify_hostname", identity.dns_name),
                (AGENT_CERT, "-verify_hostname", identity.dns_name),
                (AGENT_CERT, "-verify_ip", identity.bind_address),
            ):
                self.command(["openssl", "verify", "-CAfile", CA_CERT, option, expected, relative],
                             cwd=root, label="Deployment certificate validation")

    def read_identity(self):
        state = self.paths.state
        self.safe_dir(state, private=True)
        if not exists(state / MANIFEST):
            raise ProvisionError("Existing state has no managed identity; refusing to overwrite. Manual review required.")
        manifest = self.state_file(state, MANIFEST, private=True)
        data = json.loads(manifest.read_text())
        if (not isinstance(data, dict) or set(data) != {"schema", "bind_address", "dns_name"}
                or type(data["schema"]) is not int or data["schema"] != 1):
            raise ProvisionError("Unsupported or malformed initialization identity.")
        return Identity.validate(data["bind_address"], data["dns_name"])

    def check_bindings(self, identity=None, *, require_all=False):
        if exists(self.paths.dropins):
            self.safe_dir(self.paths.dropins)
        for component in PORTS:
            path = self.binding(component)
            if exists(path.parent):
                self.safe_dir(path.parent)
            if not exists(path):
                if require_all:
                    raise ProvisionError("An existing initialized deployment is missing a binding; manual review required.")
                continue
            if identity is None:
                raise ProvisionError("Existing binding without managed state; manual review required.")
            self.regular_file(path, private=True)
            if path.read_bytes() != self.binding_data(identity, component):
                raise ProvisionError("Existing binding differs from the saved identity; refusing to overwrite.")

    def ready(self):
        marker = self.paths.state / MARKER
        if not exists(marker):
            return False
        self.regular_file(marker, private=True, nonempty=False)
        return True

    def check_complete(self, identity):
        self.verify_identity_files(self.paths.state, identity)
        self.check_bindings(identity, require_all=True)

    def status(self):
        state = self.paths.state
        if not exists(state):
            self.check_bindings()
            return "uninitialized"
        self.safe_dir(state, private=True)
        if not exists(state / MANIFEST):
            if exists(state / MARKER):
                return "legacy-initialized"
            raise ProvisionError("Existing state without a managed identity; manual review required.")
        identity = self.read_identity()
        self.verify_identity_files(state, identity)
        if self.ready():
            self.check_bindings(identity, require_all=True)
            return "initialized"
        self.check_bindings(identity)
        return "pending"

    def generate(self, stage, identity):
        tool = stage / "wazuh-certs-tool.sh"
        shutil.copyfile(self.paths.cert_tool, tool)
        tool.chmod(0o600)
        (stage / "config.yml").write_text(
            'nodes:\n  indexer:\n    - name: wazuh.indexer\n      dns: "wazuh.indexer"\n'
            '  manager:\n    - name: wazuh.manager\n      dns: "wazuh.manager"\n'
            f'  dashboard:\n    - name: wazuh.dashboard\n      dns: "{identity.dns_name}"\n'
            f'      ip: "{identity.bind_address}"\n'
        )
        env = {key: value for key, value in os.environ.items() if key not in {"SUDO_UID", "SUDO_GID", "SUDO_USER"}}
        env["WAZUH_CA_DIR"] = str(stage / "wazuh-ca")
        self.command(["bash", str(self.paths.cert_helper), "--cert", "--copy", "--priv",
                      "--agent-san", identity.dns_name, "--agent-san", identity.bind_address],
                     cwd=stage, env=env, label="Certificate generation")
        self.command(["bash", str(self.paths.credential_helper)], cwd=stage, env=env, label="Credential generation")
        for relative in (*CREDENTIALS, CA_KEY):
            file = self.state_file(stage, relative)
            file.chmod(0o600)
            if os.geteuid() == 0:
                os.chown(file, 0, 0)
        self.verify_identity_files(stage, identity, verify_tls=True)
        tool.unlink()
        atomic_create(stage / MANIFEST, (json.dumps(identity.manifest(), sort_keys=True) + "\n").encode())
        atomic_create(stage / "bind-address", (identity.bind_address + "\n").encode())
        atomic_create(stage / "dns-name", (identity.dns_name + "\n").encode())

    def promote(self, stage):
        # The root-owned parent and exclusive lock protect this rename. Never
        # replace an existing state directory, including an empty one.
        if exists(self.paths.state):
            raise ProvisionError("Existing state; refusing to overwrite.")
        # Persist generated state before publishing any network bindings.
        for directory, _, filenames in os.walk(stage, topdown=False, followlinks=False):
            for name in filenames:
                path = Path(directory) / name
                if stat.S_ISREG(path.lstat().st_mode):
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
            sync_directory(directory)
        stage.rename(self.paths.state)
        sync_directory(self.paths.state.parent)

    def complete(self, identity):
        state = self.paths.state
        self.verify_identity_files(state, identity, verify_tls=True)
        self.check_bindings(identity)
        self.ensure_dir(self.paths.dropins)
        for component in PORTS:
            path = self.binding(component)
            self.ensure_dir(path.parent)
            if not exists(path):
                atomic_create(path, self.binding_data(identity, component))
        self.check_bindings(identity, require_all=True)
        self.command(["restorecon", "-RF", str(state),
                      *(str(self.binding(component).parent) for component in PORTS)],
                     label="SELinux relabel")
        self.command(["systemctl", "daemon-reload"], label="systemd daemon reload")
        # This is the final commit; every Quadlet and the target are gated on
        # this marker. No command after the marker is needed to activate it.
        atomic_create(state / MARKER, b"")

    def initialize(self, identity):
        with self.lock():
            self.preflight(identity)
            if exists(self.paths.state):
                saved = self.read_identity()
                if saved != identity:
                    raise ProvisionError("Existing identity differs; refusing to overwrite.")
                if not self.ready():
                    raise ProvisionError("Initialization is pending; use resume to preserve the saved identity.")
                self.check_complete(saved)
                return "already initialized"
            self.check_bindings()
            # This private scratch tree is not live state. If SIGKILL leaves an
            # orphan, it cannot have bindings or a readiness marker.
            with tempfile.TemporaryDirectory(prefix="wazuh-appliance.init.", dir=self.paths.state.parent) as temp:
                stage = Path(temp)
                self.generate(stage, identity)
                self.promote(stage)
            self.complete(identity)
            return "initialized"

    def resume(self):
        with self.lock():
            if not exists(self.paths.state):
                raise ProvisionError("No committed identity to resume; run initialize after reviewing any orphan staging directories.")
            identity = self.read_identity()
            self.preflight(identity)
            if self.ready():
                self.check_complete(identity)
                return "already initialized"
            self.complete(identity)
            return "initialized"


def parser():
    cli = argparse.ArgumentParser(description=__doc__, prog="wazuh-appliance-init")
    sub = cli.add_subparsers(dest="action", required=True)
    for name in ("preflight", "initialize"):
        command = sub.add_parser(name)
        command.add_argument("bind_address")
        command.add_argument("dns_name")
    sub.add_parser("status", help="report state without changing it")
    sub.add_parser("resume", help="finish a committed but incomplete initialization")
    return cli


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    # Backward compatibility with the earlier two-positional-argument CLI.
    if len(args) == 2 and args[0] not in {"preflight", "initialize", "status", "resume"} and not args[0].startswith("-"):
        args.insert(0, "initialize")
    options = parser().parse_args(args)
    if os.geteuid() != 0:
        print("Run as root.", file=sys.stderr)
        return 1
    os.umask(0o077)
    appliance = Appliance()
    try:
        if options.action == "status":
            print(appliance.status())
            return 0
        if options.action == "resume":
            print(appliance.resume())
        else:
            identity = Identity.validate(options.bind_address, options.dns_name)
            if options.action == "preflight":
                appliance.preflight(identity)
                print("Preflight passed; no state changed.")
                return 0
            print(appliance.initialize(identity))
        print("Review network policy before explicitly enabling the appliance target.")
        return 0
    except ProvisionError as exc:
        print(f"Initialization error: {exc}", file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError):
        print("Initialization state or system operation failed. Run status and review the recovery procedure.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
