# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security issue in `agent-fence` itself (such as a secret-redaction bypass, path/symlink traversal, parser crash, or ReDoS vector), please report it responsibly:

1. Use **GitHub Private Vulnerability Reporting** under the **Security** tab of this repository if enabled, or open a minimal issue without disclosing an active exploit payload.
2. Include the affected version, a minimal reproduction input, and the expected vs. actual behavior.
3. Please allow reasonable time for a fix before public disclosure.

## Scope & Defensive Use

`agent-fence` is strictly a static defensive auditing tool. It never executes scanned MCP servers, never makes outbound network requests, and is intended only for repositories and configurations you own or are authorized to audit.
