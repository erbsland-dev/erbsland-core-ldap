# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0
"""Exercise selection and cloning against a local release repository."""

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("ldap_setup", Path(__file__).resolve().parents[2] / "setup.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)


class SetupTest(unittest.TestCase):
    def test_release_selection_and_sibling_precedence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            remote = root / "release"
            subprocess.run(["git", "init", "-q", str(remote)], check=True)
            subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=remote, check=True)
            subprocess.run(["git", "config", "tag.gpgsign", "false"], cwd=remote, check=True)
            marker = remote / "CMakeLists.txt"
            for tag in ("v0.9.9", "v0.10.0", "v1.0.0-rc1"):
                marker.write_text(f"project(erbsland-core)\n# {tag}\n")
                subprocess.run(["git", "add", marker.name], cwd=remote, check=True)
                subprocess.run(
                    ["git", "-c", "user.name=Fixture", "-c", "user.email=test@example.org", "commit", "-qm", tag],
                    cwd=remote,
                    check=True,
                )
                subprocess.run(["git", "tag", tag], check=True, cwd=remote)
            ldap = root / "ldap"
            local = bootstrap.select_core(ldap, remote.as_uri())
            self.assertEqual(local, ldap / "test/erbsland-core")
            self.assertEqual((local / marker.name).read_text(), "project(erbsland-core)\n# v0.10.0\n")
            self.assertEqual(bootstrap.select_core(ldap, "unused"), local)
            sibling = root / "erbsland-core"
            sibling.mkdir()
            (sibling / marker.name).touch()
            self.assertEqual(bootstrap.select_core(ldap, "unused"), sibling)
