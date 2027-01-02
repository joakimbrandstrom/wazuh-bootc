#!/usr/bin/env python3
"""Offline behavior and failure-injection tests for first-boot initialization."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import secrets
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("appliance_init", ROOT / "scripts/wazuh-appliance-init.py")
INIT = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = INIT
SPEC.loader.exec_module(INIT)


class TestInitialization(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.paths = INIT.Paths(
            state=self.root / "var/lib/wazuh-appliance",
            dropins=self.root / "etc/containers/systemd",
            runtime=self.root / "run/wazuh-appliance",
            upstream=self.root / "usr/share/upstream",
            cert_tool=self.root / "usr/share/wazuh-certs-tool.sh",
        )
        for path in (self.paths.state.parent, self.paths.dropins.parent,
                     self.paths.runtime.parent, self.paths.cert_helper.parent):
            path.mkdir(parents=True, mode=0o700, exist_ok=True)
        for file in (self.paths.cert_tool, self.paths.cert_helper, self.paths.credential_helper):
            file.write_text("test-only helper")
        self.identity = INIT.Identity.validate("192.0.2.10", "siem.example.test")
        self.trace = []
        self.generated = 0
        self.fail_label = None
        self.fake_identity = secrets.token_hex(16)
        self.appliance = INIT.Appliance(self.paths, command=self.command, owner=os.geteuid(),
                                        available=lambda _: True)

    def command(self, argv, *, cwd=None, env=None, capture=False, label):
        self.trace.append((label, tuple(argv)))
        if label == self.fail_label:
            raise INIT.ProvisionError("Injected failure.")
        if argv[0] == "ip":
            return json.dumps([{"addr_info": [{"local": self.identity.bind_address}]}])
        if argv[0] == "getenforce":
            return "Enforcing\n"
        if argv[0] == "sysctl":
            return "262144\n"
        if label == "Certificate generation":
            self.generated += 1
            self.assertNotIn("SUDO_UID", env)
            self.assertNotIn("SUDO_GID", env)
            self.assertNotIn("SUDO_USER", env)
            self.assertEqual(env["WAZUH_CA_DIR"], str(cwd / "wazuh-ca"))
            self.assertNotIn("password", " ".join(argv))
            for file in INIT.REQUIRED_FILES:
                if file in INIT.CREDENTIALS:
                    continue
                path = cwd / file
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"unique-test-certificate-{self.fake_identity}-{self.generated}")
        if label == "Credential generation":
            for file in INIT.CREDENTIALS:
                path = cwd / file
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"unique-test-password-{self.fake_identity}-{self.generated}")
        if label in {"SELinux relabel", "systemd daemon reload"}:
            self.assertFalse((self.paths.state / INIT.MARKER).exists())
            for component in INIT.PORTS:
                path = self.appliance.binding(component)
                self.assertEqual(path.read_bytes(), self.appliance.binding_data(self.identity, component))

    def assert_pending(self):
        self.assertEqual(self.appliance.status(), "pending")
        self.assertFalse((self.paths.state / INIT.MARKER).exists())

    def assert_initialized(self):
        self.assertEqual(self.appliance.status(), "initialized")
        self.assertTrue((self.paths.state / INIT.MARKER).is_file())
        for component in INIT.PORTS:
            path = self.appliance.binding(component)
            self.assertEqual(path.read_bytes(), self.appliance.binding_data(self.identity, component))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        for file in (*INIT.CREDENTIALS, INIT.CA_KEY):
            self.assertEqual((self.paths.state / file).stat().st_mode & 0o777, 0o600)
        self.assertFalse(any(argv[0] == "systemctl" and argv[1] != "daemon-reload" for _, argv in self.trace))

    def test_preflight_is_read_only(self):
        self.appliance.preflight(self.identity)
        self.assertEqual(self.appliance.status(), "uninitialized")
        self.assertFalse(self.paths.state.exists())
        self.assertFalse(self.paths.runtime.exists())
        self.assertFalse(self.paths.dropins.exists())

    def test_invalid_identity_rejected(self):
        for address, name in (("bad", "valid.example"), ("127.0.0.1", "valid.example"),
                              ("0.0.0.0", "valid.example"), ("255.255.255.255", "valid.example"),
                              ("224.1.1.1", "valid.example"), ("169.254.1.1", "valid.example"),
                              ("192.0.2.10", "bad"), ("192.0.2.10", "bad.example\n[Container]"),
                              ("192.0.2.10", "bad.-example"), ("192.0.2.10", "bad..example")):
            with self.subTest(address=address, name=name), self.assertRaises(INIT.ProvisionError):
                INIT.Identity.validate(address, name)

    def test_nonlocal_address_and_missing_dependency_rejected(self):
        with self.assertRaisesRegex(INIT.ProvisionError, "already be configured"):
            self.appliance.initialize(INIT.Identity.validate("192.0.2.11", "siem.example.test"))
        self.appliance.available = lambda command: command != "openssl"
        with self.assertRaisesRegex(INIT.ProvisionError, "Missing required command"):
            self.appliance.initialize(self.identity)
        self.assertEqual(self.generated, 0)
        self.assertFalse(self.paths.state.exists())

    def test_enforcing_and_sysctl_preconditions(self):
        for command, output, message in (("getenforce", "Permissive", "SELinux"),
                                         ("sysctl", "1", "vm.max_map_count")):
            def failed(argv, **kwargs):
                return output if argv[0] == command else self.command(argv, **kwargs)
            with self.subTest(command=command), patch.object(self.appliance, "command", failed):
                with self.assertRaisesRegex(INIT.ProvisionError, message):
                    self.appliance.initialize(self.identity)
        self.assertEqual(self.generated, 0)

    def test_initialization_and_idempotent_repeat(self):
        self.assertEqual(self.appliance.initialize(self.identity), "initialized")
        self.assert_initialized()
        manifest = self.paths.state / INIT.MANIFEST
        content = manifest.read_bytes()
        self.assertEqual(json.loads(content), self.identity.manifest())
        self.assertEqual(self.appliance.initialize(self.identity), "already initialized")
        self.assertEqual(self.appliance.resume(), "already initialized")
        self.assertEqual(self.generated, 1)
        self.assertEqual(manifest.read_bytes(), content)
        other = INIT.Identity.validate(self.identity.bind_address, "other.example.test")
        with self.assertRaisesRegex(INIT.ProvisionError, "differs"):
            self.appliance.initialize(other)

    def test_precommit_generation_failure_does_not_publish(self):
        self.fail_label = "Credential generation"
        with self.assertRaises(INIT.ProvisionError):
            self.appliance.initialize(self.identity)
        self.assertEqual(self.appliance.status(), "uninitialized")
        self.assertFalse(self.paths.dropins.exists())
        self.assertEqual(list(self.paths.state.parent.glob("wazuh-appliance.init.*")), [])
        self.fail_label = None
        self.appliance.initialize(self.identity)
        self.assert_initialized()

    def test_failures_after_commit_can_resume_original_identity(self):
        # Exercise failures after the first binding write, during relabel,
        # during reload, and just before publication of the final marker.
        original = INIT.atomic_create
        for failure in ("second_binding", "SELinux relabel", "systemd daemon reload", "marker"):
            with self.subTest(failure=failure):
                # Isolated temporary appliance for each injection.
                self.setUp()
                def injected(path, data):
                    if failure == "second_binding" and path == self.appliance.binding("dashboard"):
                        raise INIT.ProvisionError("Injected binding failure.")
                    if failure == "marker" and path.name == INIT.MARKER:
                        raise INIT.ProvisionError("Injected marker failure.")
                    original(path, data)
                self.fail_label = failure
                with patch.object(INIT, "atomic_create", injected), self.assertRaises(INIT.ProvisionError):
                    self.appliance.initialize(self.identity)
                self.assert_pending()
                credential = self.paths.state / INIT.CREDENTIALS[0]
                before = credential.read_bytes()
                with self.assertRaisesRegex(INIT.ProvisionError, "pending"):
                    self.appliance.initialize(self.identity)
                self.fail_label = None
                self.assertEqual(self.appliance.resume(), "initialized")
                self.assert_initialized()
                self.assertEqual(credential.read_bytes(), before)
                self.assertEqual(self.generated, 1)

    def test_failure_after_state_rename_before_bindings_can_resume(self):
        original = self.appliance.promote
        def interrupt_after_rename(stage):
            original(stage)
            raise INIT.ProvisionError("Injected interruption.")
        with patch.object(self.appliance, "promote", interrupt_after_rename):
            with self.assertRaises(INIT.ProvisionError):
                self.appliance.initialize(self.identity)
        self.assert_pending()
        self.assertFalse(self.paths.dropins.exists())
        self.appliance.resume()
        self.assert_initialized()
        self.assertEqual(self.generated, 1)

    def test_manifest_write_failure_leaves_no_committed_state(self):
        original = INIT.atomic_create
        def fail_manifest(path, data):
            if path.name == INIT.MANIFEST:
                raise INIT.ProvisionError("Injected manifest write failure.")
            original(path, data)
        with patch.object(INIT, "atomic_create", fail_manifest), self.assertRaises(INIT.ProvisionError):
            self.appliance.initialize(self.identity)
        self.assertEqual(self.appliance.status(), "uninitialized")
        self.assertFalse(self.paths.dropins.exists())
        self.appliance.initialize(self.identity)
        self.assert_initialized()

    def test_completed_deployment_is_not_repaired_implicitly(self):
        self.appliance.initialize(self.identity)
        path = self.appliance.binding("manager")
        path.unlink()
        with self.assertRaisesRegex(INIT.ProvisionError, "missing a binding"):
            self.appliance.resume()
        self.assertFalse(path.exists())
        self.assertEqual(self.generated, 1)

    def test_existing_unmanaged_binding_is_not_overwritten(self):
        path = self.appliance.binding("manager")
        path.parent.mkdir(parents=True)
        path.write_text("operator file")
        with self.assertRaisesRegex(INIT.ProvisionError, "Existing binding"):
            self.appliance.initialize(self.identity)
        self.assertEqual(path.read_text(), "operator file")
        self.assertFalse(self.paths.state.exists())

    def test_conflicting_pending_binding_requires_manual_review(self):
        self.fail_label = "systemd daemon reload"
        with self.assertRaises(INIT.ProvisionError):
            self.appliance.initialize(self.identity)
        path = self.appliance.binding("manager")
        path.write_text("unexpected binding")
        self.fail_label = None
        with self.assertRaisesRegex(INIT.ProvisionError, "differs"):
            self.appliance.resume()
        self.assertFalse((self.paths.state / INIT.MARKER).exists())
        self.assertEqual(path.read_text(), "unexpected binding")
        self.assertEqual(self.generated, 1)

    def test_symlink_state_and_binding_refused(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        self.paths.state.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(INIT.ProvisionError):
            self.appliance.initialize(self.identity)
        self.paths.state.unlink()
        self.paths.dropins.mkdir()
        self.appliance.binding("manager").parent.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(INIT.ProvisionError):
            self.appliance.initialize(self.identity)
        self.assertEqual(list(outside.iterdir()), [])

    def test_legacy_state_is_not_regenerated(self):
        self.paths.state.mkdir(mode=0o700)
        (self.paths.state / INIT.MARKER).touch()
        self.assertEqual(self.appliance.status(), "legacy-initialized")
        with self.assertRaisesRegex(INIT.ProvisionError, "refusing to overwrite"):
            self.appliance.initialize(self.identity)
        self.assertEqual(self.generated, 0)

    def test_exclusive_lock(self):
        with self.appliance.lock(), self.assertRaisesRegex(INIT.ProvisionError, "in progress"):
            self.appliance.initialize(self.identity)
        self.assertEqual(self.generated, 0)

    def test_two_independent_appliances_get_distinct_generated_identity(self):
        self.appliance.initialize(self.identity)
        first = (self.paths.state / INIT.CREDENTIALS[0]).read_bytes()
        # Preserve the first appliance, set up a separate filesystem and
        # model a second invocation of the upstream generator.
        self.setUp()
        self.appliance.initialize(self.identity)
        second = (self.paths.state / INIT.CREDENTIALS[0]).read_bytes()
        self.assertNotEqual(first, second)
        self.assert_initialized()

    def test_command_error_does_not_include_secret(self):
        with patch.object(subprocess, "run", side_effect=subprocess.CalledProcessError(
                1, ["test"], output="test secret", stderr="test secret")):
            with self.assertRaises(INIT.ProvisionError) as raised:
                INIT.run_command(["test"], label="Test upstream")
            self.assertNotIn("test secret", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
