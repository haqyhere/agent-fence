"""CLI integration tests for agent-fence (flags, output formats, exit codes)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from agent_fence import __version__
from agent_fence.cli import main

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestCLI(unittest.TestCase):
    """Verify CLI subcommands, flags, output formats, and exit codes."""

    def test_version_flag(self) -> None:
        for flag in ("--version", "-V"):
            code, out, err = _run_cli([flag])
            self.assertEqual(code, 0)
            self.assertIn(__version__, out)
            self.assertEqual(err, "")

    def test_no_command_exits_2_with_help(self) -> None:
        code, out, _ = _run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("usage:", out.lower())

    def test_rules_subcommand_lists_all_12_rules(self) -> None:
        code, out, err = _run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for i in range(1, 13):
            self.assertIn(f"AF{i:03d}", out)

    def test_scan_clean_file_exits_0(self) -> None:
        code, out, err = _run_cli(["scan", str(FIXTURES_DIR / "clean_mcp.json"), "--no-color"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("No security findings detected", out)

    def test_scan_vulnerable_fixtures_exits_1_by_default(self) -> None:
        code, out, err = _run_cli(["scan", str(FIXTURES_DIR), "--no-color"])
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("Summary:", out)
        self.assertNotIn("\033[", out)

    def test_scan_nonexistent_path_exits_2(self) -> None:
        code, _, err = _run_cli(["scan", "/nonexistent/path/for/agent-fence"])
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_scan_invalid_format_exits_2(self) -> None:
        code, _, err = _run_cli(["scan", str(FIXTURES_DIR), "--format", "xml"])
        self.assertEqual(code, 2)
        self.assertIn("invalid choice", err)

    def test_scan_unknown_ignore_rule_exits_2(self) -> None:
        code, _, err = _run_cli(["scan", str(FIXTURES_DIR), "--ignore-rule", "AF999"])
        self.assertEqual(code, 2)
        self.assertIn("AF999", err)

    def test_fail_on_thresholds(self) -> None:
        # Create a temp file with ONLY a MEDIUM finding (AF008)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mcp.json"
            p.write_text(
                json.dumps({"mcpServers": {"r": {"url": "http://remote.example.com/sse"}}}),
                encoding="utf-8",
            )
            # Default fail-on=high -> medium finding should exit 0
            code_high, _, _ = _run_cli(["scan", str(p), "--fail-on", "high"])
            self.assertEqual(code_high, 0)

            # fail-on=critical -> exit 0
            code_crit, _, _ = _run_cli(["scan", str(p), "--fail-on", "critical"])
            self.assertEqual(code_crit, 0)

            # fail-on=medium -> exit 1
            code_med, _, _ = _run_cli(["scan", str(p), "--fail-on", "medium"])
            self.assertEqual(code_med, 1)

            # fail-on=low -> exit 1
            code_low, _, _ = _run_cli(["scan", str(p), "--fail-on", "low"])
            self.assertEqual(code_low, 1)

            # fail-on=none -> exit 0
            code_none, _, _ = _run_cli(["scan", str(p), "--fail-on", "none"])
            self.assertEqual(code_none, 0)

        # Vulnerable fixtures with critical findings + --fail-on none -> exit 0
        code_all_none, _, _ = _run_cli(["scan", str(FIXTURES_DIR), "--fail-on", "none"])
        self.assertEqual(code_all_none, 0)

    def test_ignore_rule_repeatable_and_comma_separated(self) -> None:
        # vulnerable_rules.md triggers AF001, AF006, AF007, AF012
        code, out, _ = _run_cli(
            [
                "scan",
                str(FIXTURES_DIR / "vulnerable_rules.md"),
                "--format",
                "json",
                "--ignore-rule",
                "af001,AF006",
                "--ignore-rule",
                "AF007",
                "--ignore-rule",
                "AF012",
            ]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["findings_count"], 0)

    def test_exclude_glob(self) -> None:
        code, out, _ = _run_cli(
            [
                "scan",
                str(FIXTURES_DIR),
                "--format",
                "json",
                "--exclude",
                "vulnerable_*",
            ]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["findings_count"], 0)
        self.assertEqual(
            sorted(payload["files_scanned"]),
            ["clean_mcp.json", "clean_rules.md"],
        )

    def test_all_output_formats_via_cli(self) -> None:
        for fmt in ("text", "json", "markdown", "sarif"):
            code, out, err = _run_cli(
                ["scan", str(FIXTURES_DIR), "--format", fmt, "--fail-on", "none", "--no-color"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertTrue(len(out.strip()) > 0)
            if fmt == "json":
                data = json.loads(out)
                self.assertEqual(data["tool"], "agent-fence")
            elif fmt == "sarif":
                data = json.loads(out)
                self.assertEqual(data["version"], "2.1.0")
            elif fmt == "markdown":
                self.assertIn("## agent-fence Security Report", out)

    def test_output_file_flag_writes_report_and_creates_parents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "reports" / "scan.sarif"
            code, out, err = _run_cli(
                [
                    "scan",
                    str(FIXTURES_DIR),
                    "--format",
                    "sarif",
                    "--fail-on",
                    "none",
                    "-o",
                    str(out_file),
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertEqual(err, "")
            self.assertTrue(out_file.is_file())
            parsed = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["version"], "2.1.0")

    def test_malformed_json_exits_nonzero_unless_fail_on_none(self) -> None:
        """P1.2 (K-002): parse errors must fail closed unless --fail-on none."""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mcp.json"
            p.write_text('{"mcpServers": {"broken": {', encoding="utf-8")

            code_default, _, _ = _run_cli(["scan", str(p), "--no-color"])
            self.assertNotEqual(code_default, 0)

            code_none, _, _ = _run_cli(["scan", str(p), "--fail-on", "none", "--no-color"])
            self.assertEqual(code_none, 0)

    def test_bom_prefixed_mcp_json_is_scanned(self) -> None:
        """P1.2 (K-002): UTF-8 BOM-prefixed mcp.json must be parsed and scanned."""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mcp.json"
            payload = {"mcpServers": {"bad": {"command": "bash", "args": ["-c", "id"]}}}
            p.write_bytes(b"\xef\xbb\xbf" + json.dumps(payload).encode("utf-8"))

            code, out, _ = _run_cli(["scan", str(p), "--format", "json"])
            self.assertEqual(code, 1)
            data = json.loads(out)
            self.assertEqual(data["errors"], [])
            self.assertTrue(any(f["rule_id"] == "AF004" for f in data["findings"]))


if __name__ == "__main__":
    unittest.main()
