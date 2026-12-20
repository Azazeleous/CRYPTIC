import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from scripts.audit_golden_atlas_archives import ArchiveAuditError, audit_archives, validate_member_path


class GoldenAtlasArchiveAuditTests(unittest.TestCase):
    def test_rejects_traversal_absolute_drive_and_backslash_paths(self):
        for name in ("../escape.txt", "/absolute.txt", "C:/drive.txt", "folder\\escape.txt"):
            with self.assertRaises(ArchiveAuditError):
                validate_member_path(name)

    def test_audits_archives_and_finds_duplicate_content(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = root / "pearl.zip"
            second = root / "graphing.zip"
            with zipfile.ZipFile(first, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("docs/one.txt", "same payload")
                archive.writestr("docs/two.txt", "different payload")
            with zipfile.ZipFile(second, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("mirror/one.txt", "same payload")
            report = audit_archives((first, second))
            self.assertEqual(report["summary"]["archive_count"], 2)
            self.assertEqual(report["summary"]["file_entry_count"], 3)
            self.assertEqual(report["summary"]["duplicate_content_group_count"], 1)
            self.assertEqual(report["summary"]["repeated_path_group_count"], 0)
            self.assertEqual(len(report["manifest_sha256"]), 64)

    def test_rejects_traversal_directory_entries(self):
        with tempfile.TemporaryDirectory() as temp:
            archive_path = Path(temp) / "unsafe-directory.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("../", b"")
            with self.assertRaisesRegex(ArchiveAuditError, "traversal"):
                audit_archives((archive_path,))

    def test_rejects_symlink_members_without_extracting(self):
        with tempfile.TemporaryDirectory() as temp:
            archive_path = Path(temp) / "unsafe.zip"
            info = zipfile.ZipInfo("link.txt")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr(info, "../target")
            with self.assertRaisesRegex(ArchiveAuditError, "symbolic-link"):
                audit_archives((archive_path,))

    def test_identical_file_manifests_are_detected_even_when_zip_bytes_differ(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stored = root / "pearl.zip"
            compressed = root / "graphing.zip"
            with zipfile.ZipFile(stored, "w", compression=zipfile.ZIP_STORED) as archive:
                archive.writestr("src/main.ts", "same source")
            with zipfile.ZipFile(compressed, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("src/main.ts", "same source")
            report = audit_archives((stored, compressed))
            self.assertNotEqual(
                report["archives"][0]["archive_sha256"],
                report["archives"][1]["archive_sha256"],
            )
            self.assertEqual(report["summary"]["identical_content_manifest_group_count"], 1)
            self.assertEqual(report["identical_content_manifest_groups"][0]["archives"], ["graphing.zip", "pearl.zip"])

    def test_sensitive_looking_paths_are_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            archive_path = Path(temp) / "sensitive.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("config/.env.example", "placeholder")
            report = audit_archives((archive_path,))
            self.assertEqual(report["summary"]["sensitive_name_entry_count"], 1)


if __name__ == "__main__":
    unittest.main()
