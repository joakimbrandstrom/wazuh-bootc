#!/usr/bin/env python3
"""Exercise dependency validation against modified copies of repository inputs."""
import io
import json
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
VERIFY_REGISTRY = runpy.run_path(str(ROOT / "scripts/verify-dependencies.py"))["verify_registry"]


class DependencyLockTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for path in ("dependencies.lock.json", "Containerfile", "scripts/verify-dependencies.py",
                     ".github/workflows/ci.yml", ".github/workflows/candidate.yml"):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, target)
        shutil.copytree(ROOT / "quadlets", self.root / "quadlets",
                        ignore=shutil.ignore_patterns("._*"))

    def verify(self):
        return subprocess.run(
            [sys.executable, str(self.root / "scripts/verify-dependencies.py")],
            capture_output=True, text=True, check=False,
        )

    def replace(self, path, old, new):
        file = self.root / path
        content = file.read_text()
        self.assertIn(old, content)
        file.write_text(content.replace(old, new))

    def test_locked_inputs_pass(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_mutable_and_mismatched_images_fail(self):
        path = self.root / "quadlets/wazuh-dashboard.container"
        original = path.read_text()
        image = next(line for line in original.splitlines() if line.startswith("Image="))
        for replacement in ("Image=docker.io/wazuh/wazuh-dashboard:5.0.0",
                            image[:-1] + ("0" if image[-1] != "0" else "1")):
            with self.subTest(replacement=replacement):
                path.write_text(original.replace(image, replacement))
                self.assertNotEqual(self.verify().returncode, 0)

    def test_missing_component_and_version_mismatch_fail(self):
        path = self.root / "dependencies.lock.json"
        original = json.loads(path.read_text())
        missing = json.loads(json.dumps(original))
        del missing["wazuh"]["manager"]
        path.write_text(json.dumps(missing))
        self.assertNotEqual(self.verify().returncode, 0)
        original["wazuh"]["version"] = "5.0.1"
        path.write_text(json.dumps(original))
        self.assertNotEqual(self.verify().returncode, 0)

    def test_modified_checksum_and_floating_action_fail(self):
        lock = json.loads((self.root / "dependencies.lock.json").read_text())
        self.replace("Containerfile", lock["certificate_tool"]["sha256"], "0" * 64)
        self.assertNotEqual(self.verify().returncode, 0)
        shutil.copyfile(ROOT / "Containerfile", self.root / "Containerfile")
        self.replace(".github/workflows/ci.yml", lock["github_actions"]["actions/checkout"], "v4")
        self.assertNotEqual(self.verify().returncode, 0)

    def test_disk_builder_pin_and_artifact_action_are_required(self):
        path = self.root / "dependencies.lock.json"
        original = json.loads(path.read_text())
        for entry in ("image", "digest"):
            changed = json.loads(json.dumps(original))
            changed["image_builder"][entry] = "latest"
            path.write_text(json.dumps(changed))
            self.assertNotEqual(self.verify().returncode, 0)
        changed = json.loads(json.dumps(original))
        del changed["image_builder"]
        path.write_text(json.dumps(changed))
        self.assertNotEqual(self.verify().returncode, 0)
        path.write_text(json.dumps(original))
        self.replace(".github/workflows/candidate.yml",
                     original["github_actions"]["actions/upload-artifact"], "v4")
        self.assertNotEqual(self.verify().returncode, 0)

    def test_registry_check_rejects_mixed_version_and_missing_digest(self):
        lock = json.loads((self.root / "dependencies.lock.json").read_text())

        def registry_response(request, timeout):
            self.assertEqual(timeout, 30)
            if isinstance(request, str):
                self.assertTrue(request.startswith("https://auth.docker.io/token?"))
                return io.BytesIO(b'{"token": "test-token"}')
            self.assertEqual(request.method, "HEAD")
            self.assertEqual(request.get_header("Authorization"), "Bearer test-token")
            name = request.full_url.split("/manifests/")[0].rsplit("wazuh-", 1)[1]
            tag = request.full_url.rsplit("/", 1)[1]
            response = io.BytesIO()
            response.headers = {
                "Docker-Content-Digest": lock["wazuh"][name]["digest"]
                if tag == "5.0.0" else "sha256:" + "0" * 64,
            }
            return response

        with patch.dict(VERIFY_REGISTRY.__globals__, {"urlopen": registry_response}):
            VERIFY_REGISTRY(lock)
            lock["wazuh"]["version"] = "5.0.1"
            with self.assertRaisesRegex(ValueError, "registry digest does not match"):
                VERIFY_REGISTRY(lock)

        def missing_digest(request, timeout):
            if isinstance(request, str):
                return io.BytesIO(b'{"token": "test-token"}')
            response = io.BytesIO()
            response.headers = {}
            return response

        with patch.dict(VERIFY_REGISTRY.__globals__, {"urlopen": missing_digest}):
            with self.assertRaisesRegex(ValueError, "registry digest does not match"):
                VERIFY_REGISTRY(lock)


if __name__ == "__main__":
    unittest.main()
