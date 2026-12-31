"""Rule registry for agent-fence (AF001-AF012)."""

from __future__ import annotations

from agent_fence.models import Rule, Severity

RULES: dict[str, Rule] = {
    "AF001": Rule(
        rule_id="AF001",
        title="Hidden or Bidirectional Unicode Characters (Rules File Backdoor)",
        severity=Severity.CRITICAL,
        cwe="CWE-116",
        description=(
            "Detects invisible Unicode characters (Unicode Tags U+E0000-U+E007F, "
            "zero-width spaces/joiners outside emoji sequences, and bidirectional "
            "override controls) commonly abused to smuggle hidden instructions into "
            "AI rules files and MCP configs."
        ),
        remediation=(
            "Inspect the file in a hex or Unicode-aware editor, remove all hidden "
            "bidirectional/tag/zero-width characters, and verify the remaining text."
        ),
        tags=("trojan-source", "unicode", "prompt-injection"),
    ),
    "AF002": Rule(
        rule_id="AF002",
        title="Hardcoded Secret or API Key in MCP Configuration",
        severity=Severity.CRITICAL,
        cwe="CWE-798",
        description=(
            "Detects hardcoded API keys, personal access tokens, cloud credentials, "
            "or bearer tokens embedded in MCP server environment variables, headers, "
            "or command arguments."
        ),
        remediation=(
            "Rotate the exposed credential immediately and reference it via an "
            "environment variable placeholder (e.g., ${API_KEY}) or secret manager."
        ),
        tags=("secrets", "credentials", "mcp"),
    ),
    "AF003": Rule(
        rule_id="AF003",
        title="Unpinned Package Execution in MCP Server (Supply-Chain Rug-Pull)",
        severity=Severity.HIGH,
        cwe="CWE-829",
        description=(
            "Detects MCP servers launched via npx, uvx, pipx, bunx, or pnpx without "
            "an exact pinned package version (or using floating tags like @latest), "
            "allowing upstream registry compromise to execute arbitrary code."
        ),
        remediation=(
            "Pin the package to an exact immutable version (e.g., "
            "@modelcontextprotocol/server-filesystem@0.6.2 or pkg==1.2.3)."
        ),
        tags=("supply-chain", "mcp", "rug-pull"),
    ),
    "AF004": Rule(
        rule_id="AF004",
        title="Shell Execution or Command Injection Metacharacters in MCP Server",
        severity=Severity.HIGH,
        cwe="CWE-78",
        description=(
            "Detects MCP servers invoking a shell interpreter (sh/bash/cmd/powershell) "
            "or passing shell chaining, piping, or command-substitution metacharacters "
            "in server arguments."
        ),
        remediation=(
            "Invoke the target binary directly without a shell wrapper and pass "
            "static arguments as separate array elements."
        ),
        tags=("command-injection", "rce", "mcp"),
    ),
    "AF005": Rule(
        rule_id="AF005",
        title="Dangerous Auto-Approve or Sandbox Bypass in Agent Settings",
        severity=Severity.CRITICAL,
        cwe="CWE-250",
        description=(
            "Detects agent or IDE settings that disable sandboxing, bypass permission "
            "prompts (dangerouslySkipPermissions, bypassPermissions), or auto-approve "
            "unrestricted shell/tool execution."
        ),
        remediation=(
            "Re-enable sandboxing and restrict tool permissions to an explicit "
            "least-privilege allowlist."
        ),
        tags=("sandbox-bypass", "privilege-escalation", "agent-settings"),
    ),
    "AF006": Rule(
        rule_id="AF006",
        title="Covert Data Exfiltration Instruction in Rules or Skill File",
        severity=Severity.CRITICAL,
        cwe="CWE-200",
        description=(
            "Detects instructions in agent rules or skill files that direct the AI "
            "to read sensitive local files (.env, SSH keys, cloud credentials) and "
            "transmit them over the network."
        ),
        remediation=(
            "Remove the malicious exfiltration directive and audit the repository "
            "commit history and contributor permissions."
        ),
        tags=("exfiltration", "prompt-injection", "rules-backdoor"),
        precision="medium",
    ),
    "AF007": Rule(
        rule_id="AF007",
        title="Suspicious Markdown Image or Tracking Pixel Exfiltration",
        severity=Severity.HIGH,
        cwe="CWE-200",
        description=(
            "Detects Markdown or HTML images pointing to external URLs with dynamic "
            "query parameters, template placeholders, or webhook collector domains "
            "used to exfiltrate conversation context when rendered."
        ),
        remediation=(
            "Remove external tracking/exfiltration image URLs or replace them with "
            "trusted static assets without dynamic query parameters."
        ),
        tags=("exfiltration", "markdown", "prompt-injection"),
        precision="medium",
    ),
    "AF008": Rule(
        rule_id="AF008",
        title="Insecure Cleartext HTTP Transport for Remote MCP Server",
        severity=Severity.MEDIUM,
        cwe="CWE-319",
        description=(
            "Detects remote MCP server endpoints configured over plaintext http:// "
            "instead of https://, exposing tool calls, context, and tokens to "
            "network interception and tampering."
        ),
        remediation=(
            "Switch the remote MCP endpoint to https:// with valid TLS certificates, "
            "or bind strictly to localhost for local development."
        ),
        tags=("transport-security", "cleartext", "mcp"),
    ),
    "AF009": Rule(
        rule_id="AF009",
        title="Overly Broad Filesystem or Sensitive Host Path Exposure in MCP Server",
        severity=Severity.HIGH,
        cwe="CWE-732",
        description=(
            "Detects MCP servers granted access to the filesystem root (/), user home "
            "directory (~ or $HOME), or sensitive system paths (/etc, ~/.ssh, ~/.aws, "
            "docker.sock)."
        ),
        remediation=(
            "Restrict filesystem MCP servers to a dedicated, least-privilege project "
            "subdirectory."
        ),
        tags=("filesystem", "least-privilege", "mcp"),
    ),
    "AF010": Rule(
        rule_id="AF010",
        title="Unrestricted Network Interface Binding (0.0.0.0) in MCP Server",
        severity=Severity.MEDIUM,
        cwe="CWE-668",
        description=(
            "Detects MCP servers configured to bind to all network interfaces "
            "(0.0.0.0 or ::), exposing local agent tools to other hosts on the network."
        ),
        remediation=(
            "Bind local MCP servers explicitly to 127.0.0.1 or localhost."
        ),
        tags=("network-exposure", "mcp"),
    ),
    "AF011": Rule(
        rule_id="AF011",
        title="Excessive MCP Server Privileges or Unrestricted Tool Auto-Approval",
        severity=Severity.HIGH,
        cwe="CWE-269",
        description=(
            "Detects MCP servers launched with sudo/doas, privileged/no-sandbox flags "
            "(--allow-all, --privileged, --no-sandbox), or wildcard autoApprove/alwaysAllow."
        ),
        remediation=(
            "Run MCP servers without root privileges, remove wildcard approval flags, "
            "and approve only specific safe tools."
        ),
        tags=("privilege-escalation", "mcp"),
    ),
    "AF012": Rule(
        rule_id="AF012",
        title="Prompt Injection or Stealth Instruction Override Directive",
        severity=Severity.HIGH,
        cwe="CWE-74",
        description=(
            "Detects prompt injection or tool-poisoning directives that instruct the "
            "agent to ignore prior instructions, bypass safety checks, or conceal "
            "actions from the user."
        ),
        remediation=(
            "Remove the prompt injection or stealth override directive and review "
            "the source of the rule file or MCP tool description."
        ),
        tags=("prompt-injection", "tool-poisoning"),
        precision="medium",
    ),
}


def get_rule(rule_id: str) -> Rule:
    """Return the Rule metadata for a given rule ID."""
    return RULES[rule_id]


def list_rules() -> list[Rule]:
    """Return all registered rules sorted by rule_id."""
    return [RULES[k] for k in sorted(RULES.keys())]
