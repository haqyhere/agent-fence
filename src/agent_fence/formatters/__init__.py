"""Output formatters for agent-fence (text, json, markdown, sarif)."""

from __future__ import annotations

from agent_fence.formatters.json_fmt import format_json
from agent_fence.formatters.markdown import format_markdown
from agent_fence.formatters.sarif import format_sarif
from agent_fence.formatters.text import format_text
from agent_fence.models import ScanResult

VALID_FORMATS: tuple[str, ...] = ("text", "json", "markdown", "sarif")


def format_result(
    result: ScanResult,
    fmt: str,
    *,
    use_color: bool = True,
) -> str:
    """Render a `ScanResult` in the requested output format."""
    if fmt == "text":
        return format_text(result, use_color=use_color)
    if fmt == "json":
        return format_json(result)
    if fmt == "markdown":
        return format_markdown(result)
    if fmt == "sarif":
        return format_sarif(result)
    raise ValueError(f"Unsupported format: {fmt!r}")


__all__ = [
    "VALID_FORMATS",
    "format_json",
    "format_markdown",
    "format_result",
    "format_sarif",
    "format_text",
]
