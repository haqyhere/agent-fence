"""Core scan orchestrator for agent-fence."""

from __future__ import annotations

from dataclasses import replace
import time
from pathlib import Path

from agent_fence.discovery import discover_files
from agent_fence.models import Finding, ScanResult
from agent_fence.rules.mcp_rules import scan_mcp_json
from agent_fence.rules.repo_rules import redact_repo_secrets_in_text, scan_repo_file
from agent_fence.rules.text_rules import scan_text_file


def scan_path(
    target: str | Path,
    *,
    ignore_rules: set[str] | frozenset[str] = frozenset(),
    exclude_globs: tuple[str, ...] = (),
) -> ScanResult:
    """Scan a directory or single file and return a `ScanResult`."""
    start = time.perf_counter()
    target_path = Path(target)
    normalized_ignore = {r.strip().upper() for r in ignore_rules if r.strip()}

    result = ScanResult(target=str(target))
    discovered = discover_files(target_path, exclude_globs=exclude_globs)

    all_findings: list[Finding] = []
    for item in discovered:
        result.files_scanned.append(item.relative_path)
        try:
            content = item.path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            result.errors.append(f"{item.relative_path}: unable to read file ({exc})")
            continue

        if item.kind == "mcp_config":
            file_findings, err = scan_mcp_json(item.relative_path, content)
            if err:
                result.errors.append(err)
        elif item.kind == "instruction":
            file_findings = scan_text_file(item.relative_path, content)
        else:
            file_findings = scan_repo_file(
                item.relative_path,
                content,
                kind=item.kind,
            )

        for finding in file_findings:
            if finding.rule_id.upper() not in normalized_ignore:
                safe_finding = replace(
                    finding,
                    message=redact_repo_secrets_in_text(finding.message),
                    snippet=redact_repo_secrets_in_text(finding.snippet),
                )
                all_findings.append(safe_finding)

    # Sort deterministically: highest severity first, then file/line/col/rule
    all_findings.sort(
        key=lambda f: (-f.severity.rank, f.file_path, f.line, f.column, f.rule_id)
    )
    result.findings = all_findings
    result.duration_ms = (time.perf_counter() - start) * 1000.0
    return result
