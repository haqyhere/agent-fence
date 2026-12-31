"""SARIF 2.1.0 output formatter for GitHub Code Scanning and CI/CD integrations."""

from __future__ import annotations

import json
from typing import Any

from agent_fence import __version__
from agent_fence.models import ScanResult
from agent_fence.rules import list_rules

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)
INFO_URI = "https://github.com/haqyhere/agent-fence"


def format_sarif(result: ScanResult) -> str:
    """Render scan results as a valid SARIF 2.1.0 document."""
    sarif_rules: list[dict[str, Any]] = []
    for rule in list_rules():
        sarif_rules.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {
                    "text": rule.remediation,
                    "markdown": f"**Remediation:** {rule.remediation}",
                },
                "defaultConfiguration": {"level": rule.severity.sarif_level},
                "properties": {
                    "tags": ["security", rule.cwe, *rule.tags],
                    "security-severity": rule.severity.sarif_score,
                    "precision": rule.precision,
                },
            }
        )

    sarif_results: list[dict[str, Any]] = []
    for finding in result.findings:
        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.severity.sarif_level,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.file_path.replace("\\", "/"),
                            },
                            "region": {
                                "startLine": max(1, finding.line),
                                "startColumn": max(1, finding.column),
                                "snippet": {"text": finding.snippet},
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity.value,
                    "cwe": finding.cwe,
                },
            }
        )

    invocations: list[dict[str, Any]] = [
        {
            "executionSuccessful": len(result.errors) == 0,
            "toolExecutionNotifications": [
                {
                    "level": "error",
                    "message": {"text": err},
                }
                for err in result.errors
            ],
        }
    ]

    document: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-fence",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "invocations": invocations,
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)
