import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        override = patch.object(release, "ROOT", root)
        override.start()
        self.addCleanup(override.stop)
        self.files = {
            "VERSION": "1.2.9\n",
            "install.sh": "#!/bin/bash\nrelease=v1.2.9\n",
            "README.md": (
                f"# RIVPN · v1.2.9\n\ncurl {release.DOWNLOAD}v1.2.9/rivpn-install.sh | bash\n"
                f"base={release.DOWNLOAD}v1.2.9\n"
            ),
            "CHANGELOG.md": "# 更新记录\n\n## v1.2.9 · 2026-01-01\n\nEarlier notes.\n",
        }
        for name, text in self.files.items():
            (root / name).write_text(text, encoding="utf-8")
        (root / "install.sh").chmod(0o755)

    def test_patch_bump_preserves_history_and_requires_fresh_notes(self):
        with patch("builtins.print"):
            release.bump()
        updated = release.metadata()
        self.assertEqual(updated["VERSION"], "1.2.10\n")
        self.assertEqual(updated["README.md"], self.files["README.md"].replace("v1.2.9", "v1.2.10"))
        self.assertTrue(updated["CHANGELOG.md"].endswith("## v1.2.9 · 2026-01-01\n\nEarlier notes.\n"))
        self.assertTrue(os.access(release.ROOT / "install.sh", os.X_OK))
        with self.assertRaisesRegex(ValueError, "Complete"):
            release.bump()
        self.assertEqual(release.metadata(), updated)
        updated["CHANGELOG.md"] = updated["CHANGELOG.md"].replace(release.PLACEHOLDER, "- New fix.")
        self.assertEqual(release.check_version(updated), "v1.2.10")

    def test_rejects_drift_in_each_version_reference(self):
        for name, value in (
            ("VERSION", "1.02.9\n"),
            ("install.sh", "release=v1.2.9\nrelease=v1.2.10\n"),
            ("README.md", self.files["README.md"].replace("v1.2.9", "v1.2.90", 1)),
            ("README.md", self.files["README.md"].replace("v1.2.9/", "v1.2.90/")),
            ("README.md", self.files["README.md"].replace("base=" + release.DOWNLOAD + "v1.2.9",
                                                          "base=" + release.DOWNLOAD + "v1.2.90")),
            ("CHANGELOG.md", "## v1.2.10 · 2026-02-01\n\nNew.\n" + self.files["CHANGELOG.md"]),
            ("CHANGELOG.md", self.files["CHANGELOG.md"] + release.DOWNLOAD + "v1.2.8/rivpn-install.sh"),
        ):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                release.check_version(self.files | {name: value})

    def test_tag_is_strict_but_branch_and_pr_are_allowed(self):
        with patch.dict(os.environ, GITHUB_REF_TYPE="tag", GITHUB_REF_NAME="v1.2.90"):
            with self.assertRaisesRegex(ValueError, "Git tag"):
                release.checked_tag()
            os.environ["GITHUB_REF_NAME"] = "v1.2.9"
            self.assertEqual(release.checked_tag(), "v1.2.9")
        with patch.dict(os.environ, GITHUB_REF_TYPE="branch", GITHUB_REF_NAME="123/merge"):
            self.assertEqual(release.checked_tag(), "v1.2.9")

    def test_invalid_inputs_leave_originals_intact(self):
        (release.ROOT / "install.sh").write_text("release=v1.2.8\n")
        original = release.metadata()
        with self.assertRaises(ValueError):
            release.bump()
        self.assertEqual(release.metadata(), original)

    def test_partial_bump_restores_previous_contents(self):
        replace = Path.replace

        def fail_on_readme(source, target):
            if target.name == "README.md":
                raise OSError("read-only target")
            return replace(source, target)

        with patch.object(Path, "replace", fail_on_readme), self.assertRaises(OSError):
            release.bump()
        self.assertEqual(release.metadata(), self.files)
