"""Rich terminal text formatter (zero dependencies, ANSI color optional)."""

from __future__ import annotations

from agent_fence import __version__
from agent_fence.models import ScanResult, Severity

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "\033[1;91m",  # bright red bold
    Severity.HIGH: "\033[31m",        # red
    Severity.MEDIUM: "\033[33m",      # yellow
    Severity.LOW: "\033[36m",         # cyan
}

GREEN = "\033[32m"
CYAN = "\033[36m"


def _style(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{code}{text}{RESET}"


def format_text(result: ScanResult, *, use_color: bool = True) -> str:
    """Render scan results for terminal display."""
    lines: list[str] = []
    header = f"agent-fence v{__version__} — AI Agent, MCP & Repository Security Scanner"
    lines.append(_style(header, BOLD, use_color))
    lines.append(
        _style(
            f"Target: {result.target} | Files scanned: {len(result.files_scanned)} | "
            f"Duration: {result.duration_ms:.1f}ms",
            DIM,
            use_color,
        )
    )
    lines.append("")

    if not result.findings:
        lines.append(_style("✓ No security findings detected.", GREEN, use_color))
    else:
        for finding in result.findings:
            sev_badge = f"[{finding.severity.value.upper():8}]"
            sev_styled = _style(
                sev_badge, SEVERITY_COLORS[finding.severity], use_color
            )
            loc = f"{finding.file_path}:{finding.line}:{finding.column}"
            rule_tag = _style(f"{finding.rule_id} ({finding.cwe})", BOLD, use_color)
            lines.append(f"{sev_styled} {rule_tag} {finding.title}")
            lines.append(f"  Location : {_style(loc, CYAN, use_color)}")
            lines.append(f"  Detail   : {finding.message}")
            if finding.snippet:
                lines.append(f"  Snippet  : {_style(finding.snippet, DIM, use_color)}")
            lines.append(f"  Fix      : {finding.remediation}")
            lines.append("")

    if result.errors:
        lines.append(_style("Warnings / Parse Errors:", BOLD, use_color))
        for err in result.errors:
            lines.append(f"  ! {err}")
        lines.append("")

    counts = result.counts_by_severity()
    summary = (
        f"Summary: {len(result.findings)} finding(s) — "
        f"critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']}"
    )
    lines.append(_style(summary, BOLD, use_color))
    return "\n".join(lines)
