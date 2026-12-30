# Changelog

All notable changes to `agent-fence` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added
- Zero-dependency static security scanner for MCP server manifests, AI coding agent settings, and instruction/skill files (`AF001`–`AF012`).
- Built-in output formatters for ANSI terminal (`text`), machine-readable `json`, PR-ready `markdown`, and GitHub Code Scanning `sarif` (SARIF 2.1.0).
- Central credential redaction across all rules and output formats, plus symlink-escape boundary protection during file discovery.
- Pre-commit hook manifest (`.pre-commit-hooks.yaml`) for local commit-time checks.
- Comprehensive 54-test `unittest` suite covering detection accuracy, zero-false-positive heuristics, CLI flags, and security boundaries.
