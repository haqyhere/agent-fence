# Contributing to `agent-fence`

Contributions, false-positive reports, and new detection rules are always welcome.

## Design Principles

- **Zero runtime dependencies**: `agent-fence` runs on the Python 3.10+ standard library only. Please do not add third-party packages to `[project.dependencies]`.
- **Low false positives over raw rule count**: Every rule should include clear heuristics (for example, ignoring `${ENV_VAR}` placeholders, `localhost` endpoints, or negated security policies) so teams can keep the scanner enabled in CI without alert fatigue.
- **Never echo raw secrets**: Any snippet or message that could touch credentials must pass through `redact_secrets_in_text()` / `mask_secret()`.
- **Fast local runs**: Keep regexes linear-time (no catastrophic backtracking) and avoid network calls.

## Local Development

```bash
git clone https://github.com/haqyhere/agent-fence.git
cd agent-fence
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Adding or Updating a Rule

1. Register the rule metadata (`AF0XX`, severity, CWE, title, remediation) in `src/agent_fence/rules/__init__.py`.
2. Implement detection in `src/agent_fence/rules/mcp_rules.py`, `src/agent_fence/rules/text_rules.py`, or `src/agent_fence/rules/repo_rules.py`.
3. Add both a **positive** test case (triggers on vulnerable input with exact line number) and a **negative** test case (0 false positives on safe input) in `tests/test_rules.py`.
4. Update the Rules Reference table in `README.md`.

## Reporting False Positives

If `agent-fence` flags a safe file, open an issue with the minimal redacted snippet and rule ID so we can tighten the heuristic.
