"""First-party distribution metadata must agree with the project license."""

import json
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class License(unittest.TestCase):
    def test_project_license(self):
        def document(path):
            return json.loads((ROOT / path).read_bytes())

        project = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(project.strip().startswith("Apache License"))
        self.assertIn("Version 2.0, January 2004", project)
        with (ROOT / "desktop/src-tauri/Cargo.toml").open("rb") as f:
            self.assertEqual(tomllib.load(f)["package"]["license"], "Apache-2.0")
        self.assertEqual(document("ui/package.json")["license"], "Apache-2.0")
        self.assertEqual(document("ui/package-lock.json")["packages"][""]["license"], "Apache-2.0")
        api = document("internal/admin/openapi.json")
        self.assertEqual(api["info"]["license"]["identifier"], "Apache-2.0")
        self.assertIn("license: Apache-2.0", (ROOT / "packaging/nfpm.yaml").read_text().splitlines())
