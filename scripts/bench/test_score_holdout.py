"""Regression checks for the full-corpus scoring gate."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from score_holdout import require_complete_scan, validate_comparison_tool


class CoverageTests(unittest.TestCase):
    def test_require_complete_evidence(self):
        invocation = {"executionSuccessful": True}
        coverage = {"effectiveScope": "full", "totalUnits": 1}
        run = {"invocations": [invocation], "properties": {"hibouCoverage": coverage}, "results": []}
        require_complete_scan({"runs": [run]})
        for invalid in (
            {},
            {"runs": []},
            {"runs": [run, run]},
            {"runs": [dict(run, properties={})]},
            {"runs": [dict(run, invocations=[{"executionSuccessful": False}])]},
            {"runs": [dict(run, invocations=[dict(invocation, toolExecutionNotifications=[{}])])]},
            {"runs": [dict(run, properties={"hibouCoverage": dict(coverage, excludedPaths=["a.rb"])})]},
            {"runs": [dict(run, properties={"hibouCoverage": dict(coverage, effectiveScope="diff")})]},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                require_complete_scan(invalid)

    def test_comparison_tool_allowlist_and_blocks(self):
        validate_comparison_tool("trivy")
        validate_comparison_tool("TRIVY")
        for blocked in ("tflint", "gosec", "flawfinder", "grype", "osv-scanner", "unknown-tool"):
            with self.subTest(tool=blocked), self.assertRaises(ValueError):
                validate_comparison_tool(blocked)
