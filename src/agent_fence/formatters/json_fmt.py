"""Structured JSON output formatter."""

from __future__ import annotations

import json

from agent_fence import __version__
from agent_fence.models import ScanResult


def format_json(result: ScanResult) -> str:
    """Render scan results as indented JSON."""
    payload = {
        "tool": "agent-fence",
        "version": __version__,
        **result.to_dict(),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
