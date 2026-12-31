"""Unit and schema-compliance tests for agent-fence output formatters."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from agent_fence import __version__
from agent_fence.formatters import (
    format_json,
    format_markdown,
    format_result,
    format_sarif,
    format_text,
)
from agent_fence.models import Finding, ScanResult, Severity
from agent_fence.scanner import scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestJsonFormatter(unittest.TestCase):
    """Validate JSON output schema and keys."""

    def test_json_schema_and_finding_keys(self) -> None:
        result = scan_path(FIXTURES_DIR)
        raw = format_json(result)
        data = json.loads(raw)

        expected_top_keys = {
            "tool",
            "version",
            "target",
            "files_scanned",
            "files_scanned_count",
            "findings_count",
            "summary",
            "duration_ms",
            "findings",
            "errors",
        }
        self.assertEqual(set(data.keys()), expected_top_keys)
        self.assertEqual(data["tool"], "agent-fence")
        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["files_scanned_count"], len(data["files_scanned"]))
        self.assertEqual(data["findings_count"], len(data["findings"]))
        self.assertEqual(set(data["summary"].keys()), {"critical", "high", "medium", "low"})
        self.assertEqual(sum(data["summary"].values()), data["findings_count"])

        expected_finding_keys = {
            "rule_id",
            "title",
            "severity",
            "cwe",
            "file_path",
            "line",
            "column",
            "message",
            "snippet",
            "remediation",
        }
        self.assertGreater(len(data["findings"]), 0)
        for item in data["findings"]:
            self.assertEqual(set(item.keys()), expected_finding_keys)
            self.assertGreaterEqual(item["line"], 1)
            self.assertGreaterEqual(item["column"], 1)


class TestMarkdownFormatter(unittest.TestCase):
    """Validate Markdown report formatting and table escaping."""

    def test_markdown_table_structure_on_fixtures(self) -> None:
        result = scan_path(FIXTURES_DIR)
        md = format_markdown(result)
        lines = md.splitlines()

        self.assertTrue(lines[0].startswith("## agent-fence Security Report"))
        self.assertIn("| Severity | Rule | Location | Message | Remediation |", lines)
        self.assertIn("| :--- | :--- | :--- | :--- | :--- |", lines)

        table_rows = [l for l in lines if l.startswith("| **")]
        self.assertEqual(len(table_rows), len(result.findings))

    def test_markdown_pipe_escaping_in_message_and_path(self) -> None:
        finding = Finding(
            rule_id="AF004",
            title="Shell metachar",
            severity=Severity.HIGH,
            cwe="CWE-78",
            file_path="weird|file.json",
            line=3,
            column=1,
            message="Contains pipe '|' and '||' in args\nsecond line",
            snippet="cmd | sh",
            remediation="Avoid | pipes",
        )
        res = ScanResult(
            target=".",
            files_scanned=["weird|file.json"],
            findings=[finding],
            duration_ms=1.2,
        )
        md = format_markdown(res)
        row = [l for l in md.splitlines() if l.startswith("| **HIGH**")][0]
        # Escaped pipes must be present in message & remediation
        self.assertIn("Contains pipe '\\|' and '\\|\\|' in args second line", row)
        self.assertIn("Avoid \\| pipes", row)
        # Unescaped pipe count: 5 columns => exactly 6 unescaped '|' characters
        unescaped_pipes = row.replace("\\|", "").count("|")
        self.assertEqual(
            unescaped_pipes,
            6,
            f"Markdown table row has broken column count due to unescaped pipe: {row}",
        )

    def test_markdown_clean_result(self) -> None:
        res = ScanResult(target="clean", files_scanned=["mcp.json"], findings=[], duration_ms=0.5)
        md = format_markdown(res)
        self.assertIn("No security findings detected.", md)


class TestSarifFormatter(unittest.TestCase):
    """Validate strict SARIF 2.1.0 schema compliance."""

    def test_sarif_2_1_0_structure_and_level_mapping(self) -> None:
        result = scan_path(FIXTURES_DIR)
        raw = format_sarif(result)
        doc = json.loads(raw)

        self.assertIn("sarif-schema-2.1.0.json", doc["$schema"])
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIsInstance(doc["runs"], list)
        self.assertEqual(len(doc["runs"]), 1)

        run = doc["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "agent-fence")
        self.assertEqual(driver["version"], __version__)
        self.assertIn("informationUri", driver)

        rules = driver["rules"]
        self.assertEqual(len(rules), 12)
        rule_ids = {r["id"] for r in rules}
        self.assertEqual(rule_ids, {f"AF{i:03d}" for i in range(1, 13)})
        for r in rules:
            self.assertIn("shortDescription", r)
            self.assertIn("fullDescription", r)
            self.assertIn("help", r)
            self.assertIn(r["defaultConfiguration"]["level"], ("error", "warning", "note"))

        results = run["results"]
        self.assertEqual(len(results), len(result.findings))
        for res_item in results:
            self.assertIn(res_item["ruleId"], rule_ids)
            self.assertIn(res_item["level"], ("error", "warning", "note"))
            self.assertIn("text", res_item["message"])
            loc = res_item["locations"][0]["physicalLocation"]
            self.assertIn("uri", loc["artifactLocation"])
            self.assertNotIn("\\", loc["artifactLocation"]["uri"])
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertGreaterEqual(loc["region"]["startColumn"], 1)
            self.assertIn("text", loc["region"]["snippet"])

    def test_sarif_severity_to_level_mapping_all_levels(self) -> None:
        findings = [
            Finding("AF001", "Crit", Severity.CRITICAL, "CWE-116", "a.md", 1, 1, "m", "s", "r"),
            Finding("AF003", "High", Severity.HIGH, "CWE-829", "a.json", 2, 1, "m", "s", "r"),
            Finding("AF008", "Med", Severity.MEDIUM, "CWE-319", "a.json", 3, 1, "m", "s", "r"),
            Finding("AF012", "Low", Severity.LOW, "CWE-74", "a.md", 4, 1, "m", "s", "r"),
        ]
        res = ScanResult(target=".", files_scanned=["a.md", "a.json"], findings=findings)
        doc = json.loads(format_sarif(res))
        levels = [r["level"] for r in doc["runs"][0]["results"]]
        self.assertEqual(levels, ["error", "error", "warning", "note"])

    def test_sarif_includes_parse_errors_in_invocations(self) -> None:
        """P1.2 (K-002): SARIF must record parse errors in invocations."""
        res = ScanResult(
            target=".",
            files_scanned=["mcp.json"],
            findings=[],
            errors=["mcp.json: invalid JSON (Expecting value at line 1)"],
        )
        doc = json.loads(format_sarif(res))
        run = doc["runs"][0]
        self.assertIn("invocations", run)
        inv = run["invocations"][0]
        self.assertFalse(inv["executionSuccessful"])
        notifications = inv["toolExecutionNotifications"]
        self.assertEqual(len(notifications), 1)
        self.assertEqual(notifications[0]["level"], "error")
        self.assertIn("invalid JSON", notifications[0]["message"]["text"])

    def test_sarif_heuristic_rules_report_medium_precision(self) -> None:
        """Heuristic text rules (AF006, AF007, AF012) must report medium precision in SARIF."""
        res = ScanResult(target=".")
        doc = json.loads(format_sarif(res))
        rules_by_id = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        for heuristic_id in ("AF006", "AF007", "AF012"):
            self.assertEqual(rules_by_id[heuristic_id]["properties"]["precision"], "medium")
        for deterministic_id in ("AF001", "AF002", "AF003", "AF005", "AF008"):
            self.assertEqual(rules_by_id[deterministic_id]["properties"]["precision"], "high")


class TestTextFormatterAndDispatch(unittest.TestCase):
    """Validate text formatter ANSI handling and format_result dispatch."""

    def test_text_color_toggle_and_errors(self) -> None:
        res = ScanResult(
            target="demo",
            files_scanned=["mcp.json"],
            findings=[],
            errors=["mcp.json: invalid JSON"],
            duration_ms=1.0,
        )
        plain = format_text(res, use_color=False)
        colored = format_text(res, use_color=True)

        self.assertNotIn("\033[", plain)
        self.assertIn("\033[", colored)
        self.assertIn("mcp.json: invalid JSON", plain)
        self.assertIn("No security findings detected.", plain)

    def test_invalid_format_raises_value_error(self) -> None:
        res = ScanResult(target=".")
        with self.assertRaises(ValueError):
            format_result(res, "yaml")


if __name__ == "__main__":
    unittest.main()
