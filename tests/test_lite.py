import unittest
from pathlib import Path
from mcp_guard_lite.scanner import scan_path, main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestMCPGuardLite(unittest.TestCase):
    def test_detects_sample_vulnerabilities(self) -> None:
        findings = scan_path(EXAMPLES / "sample_mcp_config.json")
        ids = {f["rule_id"] for f in findings}
        self.assertTrue({"LITE-002", "LITE-003", "LITE-004", "LITE-005"}.issubset(ids))
        self.assertEqual(main([str(EXAMPLES / "sample_mcp_config.json")]), 1)


if __name__ == "__main__":
    unittest.main()
