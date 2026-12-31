"""Command-line interface for agent-fence."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from agent_fence import __version__
from agent_fence.formatters import VALID_FORMATS, format_result
from agent_fence.models import Severity
from agent_fence.rules import RULES, list_rules
from agent_fence.scanner import scan_path

FAIL_ON_CHOICES: tuple[str, ...] = ("low", "medium", "high", "critical", "none")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-fence",
        description=(
            "Zero-dependency static security scanner for AI coding agent configs, "
            "MCP servers, CI workflows, Docker, and application code."
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a repository, directory, or single file for security issues.",
    )
    scan_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target directory or file to scan (default: current directory).",
    )
    scan_parser.add_argument(
        "--format",
        dest="output_format",
        choices=VALID_FORMATS,
        default="text",
        help="Output format (default: text).",
    )
    scan_parser.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help=(
            "Exit with code 1 if any finding meets or exceeds this severity, "
            "or 'none' to always exit 0 on completed scans (default: high)."
        ),
    )
    scan_parser.add_argument(
        "--ignore-rule",
        dest="ignore_rules",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Rule ID to suppress (repeatable or comma-separated, e.g. AF008).",
    )
    scan_parser.add_argument(
        "--exclude",
        dest="excludes",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob pattern of paths or filenames to exclude (repeatable).",
    )
    scan_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal text output.",
    )
    scan_parser.add_argument(
        "-o",
        "--output",
        dest="output_file",
        default=None,
        metavar="FILE",
        help="Write formatted report to FILE instead of stdout.",
    )

    subparsers.add_parser(
        "rules",
        help="List all built-in security rules (AF001-AF016).",
    )

    return parser


def _parse_ignore_rules(raw_items: list[str]) -> set[str]:
    parsed: set[str] = set()
    for item in raw_items:
        for part in item.split(","):
            rule_id = part.strip().upper()
            if rule_id:
                parsed.add(rule_id)
    return parsed


def _should_use_color(no_color_flag: bool, writing_to_file: bool) -> bool:
    if no_color_flag or writing_to_file:
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


def _cmd_rules() -> int:
    for rule in list_rules():
        print(
            f"{rule.rule_id}  [{rule.severity.value.upper():8}]  ({rule.cwe})  {rule.title}"
        )
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"error: target path does not exist: {args.path}", file=sys.stderr)
        return 2

    ignore_rules = _parse_ignore_rules(args.ignore_rules)
    unknown_rules = sorted(r for r in ignore_rules if r not in RULES)
    if unknown_rules:
        print(
            f"error: unknown rule ID(s) in --ignore-rule: {', '.join(unknown_rules)}",
            file=sys.stderr,
        )
        return 2

    result = scan_path(
        target,
        ignore_rules=ignore_rules,
        exclude_globs=tuple(args.excludes),
    )

    use_color = _should_use_color(args.no_color, bool(args.output_file))
    rendered = format_result(result, args.output_format, use_color=use_color)

    if args.output_file:
        try:
            out_path = Path(args.output_file)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: failed to write output file: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    if args.fail_on == "none":
        return 0

    threshold = Severity(args.fail_on)
    if result.has_findings_at_or_above(threshold):
        return 1
    if result.errors:
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning exit status 0, 1, or 2."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 2

    if args.command == "rules":
        return _cmd_rules()

    if args.command == "scan":
        return _cmd_scan(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
