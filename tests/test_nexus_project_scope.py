import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class NexusProjectScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(
            (ROOT / "config" / "nexus-project-scope.json").read_text(encoding="utf-8")
        )
        cls.workflow = (
            ROOT / ".github" / "workflows" / "nexus-mesh.yml"
        ).read_text(encoding="utf-8")

    def test_manifest_identity_and_protocol(self):
        self.assertEqual(self.manifest["schema"], "gaia-project-scope/v1")
        self.assertEqual(self.manifest["protocol"], "nexus-mesh/2")
        self.assertEqual(
            self.manifest["source"]["repository"], "Azazeleous/CRYPTIC"
        )

    def test_public_targets_are_valid_and_unique(self):
        targets = [item["repository"] for item in self.manifest["targets"]]
        self.assertEqual(len(targets), 11)
        self.assertEqual(len(targets), len(set(targets)))
        for repository in targets:
            self.assertRegex(
                repository, re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
            )

    def test_private_targets_are_owner_scoped_and_opaque(self):
        targets = self.manifest["private_targets"]
        self.assertEqual(len(targets), 6)
        self.assertEqual(
            len({item["repository_id"] for item in targets}), len(targets)
        )
        for item in targets:
            self.assertIn(item["owner"], {"machackabook", "NexusCryptic"})
            self.assertIsInstance(item["repository_id"], int)
            self.assertGreater(item["repository_id"], 0)
            self.assertNotIn("repository", item)

    def test_total_project_recipient_count(self):
        total = len(self.manifest["targets"]) + len(
            self.manifest["private_targets"]
        )
        self.assertEqual(total, 17)

    def test_sender_uses_manifest_and_resolves_private_targets_without_names(self):
        self.assertIn("config/nexus-project-scope.json", self.workflow)
        self.assertIn("manifest.private_targets", self.workflow)
        self.assertIn("https://api.github.com/repositories/", self.workflow)
        self.assertIn("private-target-", self.workflow)
        self.assertIn("failed-private-target-resolution", self.workflow)
        self.assertNotIn("machackabook/Project-NexusCryptic", self.workflow)
        self.assertNotIn("machackabook/NEXUS-SENTINEL-LEDGER", self.workflow)


if __name__ == "__main__":
    unittest.main()
