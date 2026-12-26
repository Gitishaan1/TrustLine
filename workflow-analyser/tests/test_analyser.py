import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1])
)

from analyser import analyse_workflow


class TestWorkflowAnalyser(unittest.TestCase):

    def analyse(self, content):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "test.yml"
            file_path.write_text(content, encoding="utf-8")
            return analyse_workflow(file_path)

    def test_detects_write_all_permissions(self):
        findings = self.analyse("""
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps: []
""")
        self.assertIn(
            "EXCESSIVE_PERMISSIONS",
            [item["rule"] for item in findings]
        )

    def test_detects_mutable_action_reference(self):
        findings = self.analyse("""
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@main
""")
        self.assertIn(
            "MUTABLE_ACTION_REFERENCE",
            [item["rule"] for item in findings]
        )

    def test_detects_missing_timeout(self):
        findings = self.analyse("""
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps: []
""")
        self.assertIn(
            "MISSING_TIMEOUT",
            [item["rule"] for item in findings]
        )

    def test_detects_missing_permissions(self):
        findings = self.analyse("""
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps: []
""")
        self.assertIn(
            "MISSING_PERMISSIONS",
            [item["rule"] for item in findings]
        )

    def test_secure_workflow_has_no_findings(self):
        findings = self.analyse("""
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
""")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
