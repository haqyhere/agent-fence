"""GitHub-flavored Markdown formatter suitable for PR comments and reports."""

from __future__ import annotations

from agent_fence import __version__
from agent_fence.models import ScanResult, Severity

SEVERITY_BADGE: dict[Severity, str] = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
}


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def format_markdown(result: ScanResult) -> str:
    """Render scan results as a Markdown report."""
    counts = result.counts_by_severity()
    lines: list[str] = [
        f"## agent-fence Security Report (v{__version__})",
        "",
        f"- **Target**: `{result.target}`",
        f"- **Files scanned**: {len(result.files_scanned)}",
        f"- **Duration**: {result.duration_ms:.1f} ms",
        (
            f"- **Findings**: **{len(result.findings)}** "
            f"(Critical: {counts['critical']}, High: {counts['high']}, "
            f"Medium: {counts['medium']}, Low: {counts['low']})"
        ),
        "",
    ]

    if not result.findings:
        lines.append("No security findings detected.")
    else:
        lines.extend(
            [
                "| Severity | Rule | Location | Message | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in result.findings:
            sev = SEVERITY_BADGE[f.severity]
            loc = f"`{_escape_md(f.file_path)}:{f.line}`"
            lines.append(
                f"| **{sev}** | `{f.rule_id}` ({f.cwe}) | {loc} | "
                f"{_escape_md(f.message)} | {_escape_md(f.remediation)} |"
            )

    if result.errors:
        lines.extend(["", "### Parse Warnings", ""])
        for err in result.errors:
            lines.append(f"- {_escape_md(err)}")

    return "\n".join(lines)
