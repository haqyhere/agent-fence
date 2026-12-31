# Changelog

All notable changes to `agent-fence` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-31

### Added
- Repository security rules (`AF013`–`AF016`) in `src/agent_fence/rules/repo_rules.py`:
  - `AF013`: Hardcoded API tokens, PEM private keys, and non-placeholder database URL passwords across code, config, `.env`, and Dockerfiles (ignoring `.env.example` templates and `localhost` dev defaults).
  - `AF014`: GitHub Actions mutable refs (`@main`, `@master`, `@HEAD`, `@latest`, `@dev`) and inline `${{ github.event.* }}` / `${{ github.head_ref }}` script injection (allowing safe `env:` handoffs and `if:` expressions).
  - `AF015`: Unpinned Dockerfile `FROM` tags, `RUN curl|wget ... | sh` pipes, and Docker Compose `privileged: true`, `docker.sock` mounts, and `network_mode: host`.
  - `AF016`: Language-scoped disabled TLS verification (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `curl -k` / `--insecure`).
- Discovery and scanning support for `.claude.json`, GitHub Actions workflows, Dockerfiles, Docker Compose files, `.env`, and application source files.
- Per-rule SARIF `precision` metadata (`medium` for heuristic text rules `AF006`, `AF007`, `AF012`; `high` for deterministic rules).

### Fixed
- Prevent embedded `${...}` substrings from bypassing `AF002` placeholder checks.
- Require emoji characters on both sides of `U+200D` ZWJ in `AF001`.
- Tighten `mask_secret()` prefix length for 12–19 character secrets.

## [0.1.1] - 2026-12-31

### Fixed
- **Secret redaction**: Collect detected key-named secrets, URL `user:password@` credentials, and known tokens and mask them before truncating 160-character snippets across all output formats.
- **Fail-closed parsing**: Read files with `utf-8-sig`, support JSONC comments, exit with status `2` on parse/read errors (unless `--fail-on none`), and emit parse errors in SARIF `invocations`.
- **Negation scoping**: Scope AF006 and AF012 negation checks to individual clauses so unrelated earlier negations cannot bypass detection.
- **Claude Code settings (`AF005`)**: Detect `permissions.defaultMode: "bypassPermissions"`, bare `"Bash"` in `permissions.allow`, and `hooks` (including `settings.json` files that only define `hooks`).
- **Rule accuracy**: Stop treating plain URLs and `.env.example` as AF006 exfiltration; detect `U+E0100`–`U+E01EF` in AF001 while allowing subdivision flag emojis; detect embedded `DATABASE_URL` and server `url` passwords in AF002 while ignoring `~/` and Windows paths; detect `pnpm dlx`, `yarn dlx`, `npx.cmd`, `cmd /c npx`, and minor-only tags in AF003; recognize Windows shells and ignore connection string semicolons in AF004; tighten AF007 host label matching and extensionless image handling; detect `/home/<user>`, `/Users/<user>`, and Windows backslash paths in AF009; add Indonesian prompt-injection phrases to AF012.

### Added
- GitHub Actions CI workflow running the `unittest` suite across Python 3.10–3.13.

## [0.1.0] - 2026-12-30

### Added
- Zero-dependency static security scanner for MCP server manifests, AI coding agent settings, and instruction/skill files (`AF001`–`AF012`).
- Built-in output formatters for ANSI terminal (`text`), machine-readable `json`, PR-ready `markdown`, and GitHub Code Scanning `sarif` (SARIF 2.1.0).
- Central credential redaction across all rules and output formats, plus symlink-escape boundary protection during file discovery.
- Pre-commit hook manifest (`.pre-commit-hooks.yaml`) for local commit-time checks.
- Initial 54-test `unittest` suite covering detection accuracy, low-false-positive heuristics, CLI flags, and security boundaries.
