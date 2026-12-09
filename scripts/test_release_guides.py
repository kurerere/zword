import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_guides import GUIDES, stage_guides, verify_links  # noqa: E402


class ReleaseGuideTests(unittest.TestCase):
    def test_evidence_pages_remain_offline_in_staged_archive(self):
        checkout = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            install = Path(directory)
            (install / "LICENSE").write_bytes((checkout / "LICENSE").read_bytes())
            stage_guides(checkout, install, "sai2fast/zword", "a" * 40)
            members = [path for path in install.rglob("*") if path.is_file()]
            verify_links(install, members)

            for name in (
                "benchmarks/README.md",
                "benchmarks/corpus-policy.md",
                "benchmarks/evidence-status.md",
            ):
                with self.subTest(name=name):
                    self.assertIn(name, GUIDES)
                    self.assertTrue((install / name).is_file())
            policy = (install / "benchmarks/corpus-policy.md").read_text(encoding="utf-8")
            self.assertIn("](evidence-status.md)", policy)
            self.assertNotIn("github.com/sai2fast/zword", policy)
            readme = (install / "README.md").read_text(encoding="utf-8")
            self.assertIn("[Benchmarks](benchmarks/README.md)", readme)
            self.assertFalse((install / "benchmarks/competition-leaderboard.md").exists())


if __name__ == "__main__":
    unittest.main()
