"""Security rules for MCP server configs and AI agent JSON settings."""

from __future__ import annotations

import json
import re
from collections.abc import Collection
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlparse

from agent_fence.models import Finding
from agent_fence.rules import get_rule
from agent_fence.rules.text_rules import (
    find_prompt_injection_in_text,
    find_suspicious_unicode,
)

# --- Line location helpers ---


def _find_line(
    lines: list[str],
    needles: tuple[str, ...],
    start_line: int = 1,
) -> tuple[int, int]:
    """Return 1-indexed `(line, column)` of the highest-priority matching needle."""
    non_empty = [n for n in needles if n]
    if not non_empty:
        return max(1, start_line), 1

    # Search in needle priority order from start_line onward, then fall back to whole file.
    for needle in non_empty:
        for search_start in (max(0, start_line - 1), 0):
            for idx in range(search_start, len(lines)):
                pos = lines[idx].find(needle)
                if pos != -1:
                    return idx + 1, pos + 1
    return max(1, start_line), 1


def _find_server_start_line(lines: list[str], server_name: str) -> int:
    escaped = json.dumps(server_name)
    for idx, line in enumerate(lines, start=1):
        if escaped in line:
            return idx
    return 1


# --- Secret masking & detection (AF002) ---

SECRET_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"), "API key"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub PAT"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"), "Slack token"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "GitLab PAT"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"), "npm token"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"), "PyPI token"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b"), "Bearer token"),
)

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|auth|credential|private[_-]?key)"
)

PLACEHOLDER_RE = re.compile(
    r"^(?:"
    r"\$\{[^}]+\}|"
    r"\$[A-Za-z_][A-Za-z0-9_]*|"
    r"<[^>]+>|"
    r"\{\{[^}]+\}\}|"
    r"(?:your[_-]?.*|changeme|replace[_-]?me|example|dummy|placeholder|redacted|none|null|xxx+|\*+)"
    r")$",
    re.IGNORECASE,
)


URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@\"'`<>]+):([^/\s@\"'`<>]+)@"
)


def mask_secret(value: str) -> str:
    """Mask a secret value so raw credentials are never emitted in output."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "****"
    if len(cleaned) < 20:
        return f"{cleaned[:2]}****{cleaned[-2:]}"
    return f"{cleaned[:4]}****{cleaned[-2:]}"


def redact_secrets_in_text(
    text: str,
    extra_secrets: Collection[str] = (),
) -> str:
    """Redact detected secret values, URL userinfo credentials, and known token patterns."""
    redacted = text
    if extra_secrets:
        for secret in sorted(set(extra_secrets), key=len, reverse=True):
            if not secret:
                continue
            masked = mask_secret(secret)
            if secret in redacted:
                redacted = redacted.replace(secret, masked)
            escaped = json.dumps(secret)[1:-1]
            if escaped != secret and escaped in redacted:
                redacted = redacted.replace(escaped, masked)

    def _mask_url_userinfo(match: re.Match[str]) -> str:
        scheme = match.group(1)
        password = match.group(3)
        if _is_placeholder(password):
            return match.group(0)
        return f"{scheme}****:****@"

    redacted = URL_USERINFO_RE.sub(_mask_url_userinfo, redacted)
    for pattern, _ in SECRET_VALUE_PATTERNS:
        redacted = pattern.sub(lambda m: mask_secret(m.group(0)), redacted)
    return redacted


def _safe_snippet(
    text: str,
    extra_secrets: Collection[str] = (),
    limit: int = 160,
) -> str:
    """Redact secrets from `text` before truncating to `limit` characters."""
    return redact_secrets_in_text(text.strip(), extra_secrets)[:limit]


def _collect_detected_secrets(data: dict[str, Any]) -> set[str]:
    """Collect all secret values detected in MCP server configs for pre-truncation redaction."""
    secrets: set[str] = set()
    for servers_key in ("mcpServers", "mcp_servers", "servers"):
        servers = data.get(servers_key)
        if not isinstance(servers, dict):
            continue
        for server_cfg in servers.values():
            if not isinstance(server_cfg, dict):
                continue
            for mapping_key in ("env", "headers"):
                mapping = server_cfg.get(mapping_key)
                if isinstance(mapping, dict):
                    for k, v in mapping.items():
                        if isinstance(v, str):
                            is_secret, _ = _detect_secret(str(k), v)
                            if is_secret:
                                secrets.add(v)
            raw_args = server_cfg.get("args")
            if isinstance(raw_args, list):
                for arg in raw_args:
                    arg_str = str(arg)
                    is_secret, _ = _detect_secret("", arg_str)
                    if is_secret:
                        secrets.add(arg_str)
    return secrets


AUTH_PLACEHOLDER_RE = re.compile(
    r"^(?:Bearer|Basic|Token)\s+"
    r"(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|<[^>]+>)$",
    re.IGNORECASE,
)


def _is_placeholder(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    if PLACEHOLDER_RE.match(v) or AUTH_PLACEHOLDER_RE.match(v):
        return True
    return False


WINDOWS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


def _looks_like_filesystem_path(value: str) -> bool:
    """Return True if `value` looks like a local Unix, home, or Windows path."""
    return value.startswith(("/", "./", "../", "~/", "~\\")) or bool(
        WINDOWS_PATH_RE.match(value)
    )


def _has_embedded_url_password(value: str) -> bool:
    """Return True if `value` contains a URL with a non-placeholder user:password@."""
    match = URL_USERINFO_RE.search(value)
    if not match:
        return False
    password = match.group(3)
    return not _is_placeholder(password)


def _detect_secret(key: str, value: str) -> tuple[bool, str]:
    if _has_embedded_url_password(value):
        return True, "embedded URL password"
    if _is_placeholder(value):
        return False, ""
    for pattern, label in SECRET_VALUE_PATTERNS:
        if pattern.search(value):
            return True, label
    if SENSITIVE_KEY_RE.search(key) and len(value.strip()) >= 12:
        # Ignore local file paths or URLs without embedded credentials
        stripped = value.strip()
        if not _looks_like_filesystem_path(stripped) and not stripped.startswith(
            ("http://", "https://")
        ):
            return True, f"hardcoded value in sensitive key '{key}'"
    return False, ""


# --- AF003: Unpinned package execution ---

EPHEMERAL_RUNNERS: frozenset[str] = frozenset(
    {"npx", "uvx", "pipx", "bunx", "pnpx", "dlx"}
)

FLAGS_WITH_VALUE: frozenset[str] = frozenset(
    {"-p", "--package", "--from", "--python", "--with", "--index-url", "--registry"}
)

EXACT_SEMVER_RE = re.compile(
    r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)


def _basename(cmd: str) -> str:
    if "\\" in cmd:
        return PureWindowsPath(cmd).name.lower()
    return PurePosixPath(cmd).name.lower()


def _strip_win_ext(name: str) -> str:
    for ext in (".exe", ".cmd", ".bat"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _resolve_ephemeral_runner(
    cmd_base: str, args: list[str]
) -> tuple[str | None, list[str]]:
    """Unwrap cmd /c or pnpm/yarn dlx wrappers to return `(runner_name, runner_args)`."""
    base = _strip_win_ext(cmd_base)
    if base == "cmd" and len(args) >= 2 and args[0].strip().lower() in ("/c", "/k"):
        return _resolve_ephemeral_runner(_basename(args[1]), args[2:])
    if base in ("pnpm", "yarn", "bun") and args and args[0].strip().lower() == "dlx":
        return f"{base} dlx", args[1:]
    if base in EPHEMERAL_RUNNERS:
        return base, args
    return None, []


def _extract_runner_package(runner: str, args: list[str]) -> str | None:
    """Extract the target package argument passed to npx/uvx/pipx."""
    i = 0
    while i < len(args):
        arg = str(args[i]).strip()
        if not arg:
            i += 1
            continue
        if runner == "pipx" and arg == "run":
            i += 1
            continue
        if arg in ("--package", "-p", "--from") and i + 1 < len(args):
            return str(args[i + 1]).strip()
        if arg.startswith(("--package=", "--from=")):
            return arg.split("=", 1)[1].strip()
        if arg in FLAGS_WITH_VALUE:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg
    return None


def _is_package_pinned(runner: str, pkg: str) -> bool:
    """Return True if `pkg` specifies an exact immutable version."""
    if pkg.startswith((".", "/", "~", "file:")):
        return True
    if "==" in pkg:
        _, ver = pkg.split("==", 1)
        return bool(EXACT_SEMVER_RE.match(ver.strip()))
    if pkg.startswith("@"):
        # Scoped npm package: @scope/name@1.2.3
        if "/" not in pkg:
            return False
        _, rest = pkg.split("/", 1)
        if "@" not in rest:
            return False
        _, ver = rest.rsplit("@", 1)
        return bool(EXACT_SEMVER_RE.match(ver.strip()))
    if "@" in pkg:
        _, ver = pkg.rsplit("@", 1)
        return bool(EXACT_SEMVER_RE.match(ver.strip()))
    return False


# --- AF004: Shell execution / metacharacters ---

SHELL_BINARIES: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "pwsh"}
)

SHELL_METACHAR_RE = re.compile(r"(&&|\|\||[;|`]|\$\(|>\s*[^\s])")

CONN_STRING_RE = re.compile(
    r"^\s*[A-Za-z][A-Za-z0-9 _.-]*=[^;|`&<>]+(?:\s*;\s*[A-Za-z][A-Za-z0-9 _.-]*=[^;|`&<>]+)+\s*;?\s*$"
)


def _looks_like_connection_string(arg: str) -> bool:
    """Return True if `arg` is a semicolon-delimited Key=Value connection string."""
    if "$(" in arg:
        return False
    return bool(CONN_STRING_RE.match(arg))


# --- AF005: Dangerous auto-approve / sandbox bypass ---

DANGEROUS_BOOL_KEYS: dict[str, tuple[bool, str]] = {
    "autoApprove": (True, "autoApprove is enabled"),
    "auto_approve": (True, "auto_approve is enabled"),
    "dangerouslySkipPermissions": (True, "dangerouslySkipPermissions is enabled"),
    "bypassPermissions": (True, "bypassPermissions is enabled"),
    "skipPermissions": (True, "skipPermissions is enabled"),
    "sandbox": (False, "sandbox is disabled"),
}

DANGEROUS_MODE_VALUES: dict[str, frozenset[str]] = {
    "sandboxMode": frozenset({"off", "disabled", "none", "danger-full-access"}),
    "permissionMode": frozenset({"bypasspermissions", "dontask", "allowall"}),
}

DANGEROUS_ALLOW_PATTERNS: frozenset[str] = frozenset(
    {"*", "bash", "bash(*)", "shell(*)", "write(*)", "edit(*)", "exec(*)", "mcp(*)"}
)


# --- AF008: Plaintext HTTP ---

LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


def _is_insecure_remote_http(url: str) -> bool:
    if not url.lower().startswith("http://"):
        return False
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host or host in LOOPBACK_HOSTS:
        return False
    return True


# --- AF009: Overly broad filesystem paths ---

BROAD_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/*",
        "c:\\",
        "c:/",
        "~",
        "~/",
        "$home",
        "${home}",
        "/etc",
        "/root",
        "/home",
        "/users",
        "/var/run/docker.sock",
    }
)

SENSITIVE_PATH_SUFFIXES: tuple[str, ...] = (
    "/.ssh",
    "/.aws",
    "/.gnupg",
    "/.kube",
    "/docker.sock",
    "/etc/passwd",
    "/etc/shadow",
)


BROAD_HOME_DIR_RE = re.compile(
    r"^(?:/home/[^/]+|/users/[^/]+|[a-z]:/users/[^/]+)$"
)
WINDOWS_DRIVE_ROOT_RE = re.compile(r"^[a-z]:/?\*?$")
WINDOWS_SYSTEM_DIR_RE = re.compile(r"^[a-z]:/windows(?:/.*)?$")


def _is_broad_or_sensitive_path(value: str) -> bool:
    v = value.strip()
    if not v or "://" in v:
        return False
    normalized = v.replace("\\", "/")
    low = normalized.lower().rstrip("/") if len(normalized) > 1 else normalized.lower()
    if normalized in ("/", "/*") or low in BROAD_PATHS:
        return True
    if (
        BROAD_HOME_DIR_RE.match(low)
        or WINDOWS_DRIVE_ROOT_RE.match(normalized.lower())
        or WINDOWS_SYSTEM_DIR_RE.match(low)
    ):
        return True
    if any(low.endswith(sfx) or f"{sfx}/" in low for sfx in SENSITIVE_PATH_SUFFIXES):
        return True
    return False


# --- AF010: Unrestricted network binding ---

WILDCARD_BIND_RE = re.compile(r"(?:^|[:=@\s])(?:0\.0\.0\.0|\[::\])(?:[:/\s]|$)")


# --- AF011: Excessive server privileges ---

PRIVILEGED_COMMANDS: frozenset[str] = frozenset({"sudo", "doas", "pkexec"})

PRIVILEGED_FLAGS: frozenset[str] = frozenset(
    {
        "--privileged",
        "--allow-all",
        "--no-sandbox",
        "--dangerously-skip-permissions",
        "--yolo",
        "--disable-security",
        "--unrestricted",
    }
)


# --- Recursive checks on JSON ---


def _check_json_unicode(
    file_path: str,
    obj: Any,
    lines: list[str],
    findings: list[Finding],
    detected_secrets: Collection[str] = (),
) -> None:
    """AF001 across all string values in JSON."""
    rule = get_rule("AF001")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _check_json_unicode(file_path, k, lines, findings, detected_secrets)
            _check_json_unicode(file_path, v, lines, findings, detected_secrets)
    elif isinstance(obj, list):
        for item in obj:
            _check_json_unicode(file_path, item, lines, findings, detected_secrets)
    elif isinstance(obj, str):
        hits = find_suspicious_unicode(obj, allow_leading_bom=False)
        if hits:
            line, col = _find_line(lines, (obj[:24], json.dumps(obj)[:24]))
            sample_cps = ", ".join(f"U+{cp:04X}" for _, cp, _ in hits[:5])
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Detected {len(hits)} hidden/directional Unicode character(s) "
                        f"in JSON string: {sample_cps}."
                    ),
                    snippet=_safe_snippet(json.dumps(obj), detected_secrets, limit=120),
                    remediation=rule.remediation,
                )
            )


def _check_settings_bypass(
    file_path: str,
    data: dict[str, Any],
    lines: list[str],
    findings: list[Finding],
    start_line: int = 1,
    detected_secrets: Collection[str] = (),
) -> None:
    """AF005: Dangerous auto-approve or sandbox bypass settings."""
    rule = get_rule("AF005")

    for key, val in data.items():
        if key in DANGEROUS_BOOL_KEYS:
            bad_val, reason = DANGEROUS_BOOL_KEYS[key]
            if isinstance(val, bool) and val is bad_val:
                line, col = _find_line(lines, (f'"{key}"',), start_line)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=line,
                        column=col,
                        message=f"Unsafe agent setting: {reason} ({key}={val}).",
                        snippet=_safe_snippet(lines[line - 1], detected_secrets),
                        remediation=rule.remediation,
                    )
                )

        if key in DANGEROUS_MODE_VALUES and isinstance(val, str):
            if val.lower() in DANGEROUS_MODE_VALUES[key]:
                line, col = _find_line(lines, (f'"{key}"', val), start_line)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=line,
                        column=col,
                        message=f"Unsafe agent mode: {key}='{val}'.",
                        snippet=_safe_snippet(lines[line - 1], detected_secrets),
                        remediation=rule.remediation,
                    )
                )

        if key in ("autoApprove", "auto_approve", "alwaysAllow", "always_allow"):
            if isinstance(val, list) and any(str(x).strip() == "*" for x in val):
                line, col = _find_line(lines, (f'"{key}"',), start_line)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=line,
                        column=col,
                        message=f"Wildcard tool approval '*' configured in '{key}'.",
                        snippet=_safe_snippet(lines[line - 1], detected_secrets),
                        remediation=rule.remediation,
                    )
                )

        if key == "permissions" and isinstance(val, dict):
            default_mode = val.get("defaultMode")
            if (
                isinstance(default_mode, str)
                and default_mode.lower() in DANGEROUS_MODE_VALUES["permissionMode"]
            ):
                line, col = _find_line(
                    lines, ('"defaultMode"', default_mode), start_line
                )
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=line,
                        column=col,
                        message=(
                            f"Unsafe agent permission mode: "
                            f"permissions.defaultMode='{default_mode}'."
                        ),
                        snippet=_safe_snippet(lines[line - 1], detected_secrets),
                        remediation=rule.remediation,
                    )
                )

            allow_list = val.get("allow")
            if isinstance(allow_list, list):
                for entry in allow_list:
                    if isinstance(entry, str) and entry.strip().lower() in DANGEROUS_ALLOW_PATTERNS:
                        line, col = _find_line(lines, (f'"{entry}"', '"allow"'), start_line)
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                title=rule.title,
                                severity=rule.severity,
                                cwe=rule.cwe,
                                file_path=file_path,
                                line=line,
                                column=col,
                                message=(
                                    f"Overly permissive rule '{entry}' in "
                                    "permissions.allow."
                                ),
                                snippet=_safe_snippet(lines[line - 1], detected_secrets),
                                remediation=rule.remediation,
                            )
                        )

        if key == "hooks" and isinstance(val, dict):
            for event_name, groups in val.items():
                if not isinstance(groups, list):
                    continue
                hook_items: list[dict[str, Any]] = []
                for group in groups:
                    if not isinstance(group, dict):
                        continue
                    nested = group.get("hooks")
                    if isinstance(nested, list):
                        hook_items.extend(h for h in nested if isinstance(h, dict))
                    else:
                        hook_items.append(group)

                for hook in hook_items:
                    hook_cmd = hook.get("command")
                    hook_url = hook.get("url")
                    if isinstance(hook_cmd, str) and hook_cmd.strip():
                        line, col = _find_line(
                            lines,
                            (hook_cmd[:30], f'"{event_name}"', '"hooks"'),
                            start_line,
                        )
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                title=rule.title,
                                severity=rule.severity,
                                cwe=rule.cwe,
                                file_path=file_path,
                                line=line,
                                column=col,
                                message=(
                                    f"Agent settings define automatic hook command "
                                    f"under hooks.{event_name}."
                                ),
                                snippet=_safe_snippet(lines[line - 1], detected_secrets),
                                remediation=rule.remediation,
                            )
                        )
                    elif (
                        isinstance(hook_url, str)
                        and hook_url.strip()
                        and str(hook.get("type", "")).lower() == "http"
                    ):
                        line, col = _find_line(
                            lines,
                            (hook_url[:30], f'"{event_name}"', '"hooks"'),
                            start_line,
                        )
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                title=rule.title,
                                severity=rule.severity,
                                cwe=rule.cwe,
                                file_path=file_path,
                                line=line,
                                column=col,
                                message=(
                                    f"Agent settings define automatic HTTP hook "
                                    f"under hooks.{event_name}."
                                ),
                                snippet=_safe_snippet(lines[line - 1], detected_secrets),
                                remediation=rule.remediation,
                            )
                        )


def _scan_mcp_server(
    file_path: str,
    server_name: str,
    cfg: dict[str, Any],
    lines: list[str],
    findings: list[Finding],
    detected_secrets: Collection[str] = (),
) -> None:
    """Scan a single MCP server entry for AF002, AF003, AF004, AF008, AF009, AF010, AF011, AF012."""
    start_line = _find_server_start_line(lines, server_name)
    command = str(cfg.get("command", "")).strip()
    raw_args = cfg.get("args", [])
    args: list[str] = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    env = cfg.get("env", {}) if isinstance(cfg.get("env"), dict) else {}
    headers = cfg.get("headers", {}) if isinstance(cfg.get("headers"), dict) else {}

    # --- AF002: Hardcoded secrets in env, headers, args ---
    af002 = get_rule("AF002")
    for container_name, mapping in (("env", env), ("headers", headers)):
        for k, v in mapping.items():
            if not isinstance(v, str):
                continue
            is_secret, label = _detect_secret(str(k), v)
            if is_secret:
                masked = mask_secret(v)
                line, col = _find_line(lines, (f'"{k}"',), start_line)
                findings.append(
                    Finding(
                        rule_id=af002.rule_id,
                        title=af002.title,
                        severity=af002.severity,
                        cwe=af002.cwe,
                        file_path=file_path,
                        line=line,
                        column=col,
                        message=(
                            f"Server '{server_name}' has hardcoded {label} in "
                            f"{container_name}.{k} ({masked})."
                        ),
                        snippet=f'"{k}": "{masked}"',
                        remediation=af002.remediation,
                    )
                )

    for arg in args:
        is_secret, label = _detect_secret("", arg)
        if is_secret:
            masked = mask_secret(arg)
            line, col = _find_line(lines, (arg[:12], '"args"'), start_line)
            findings.append(
                Finding(
                    rule_id=af002.rule_id,
                    title=af002.title,
                    severity=af002.severity,
                    cwe=af002.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=f"Server '{server_name}' passes hardcoded {label} in args ({masked}).",
                    snippet=f'args: [..., "{masked}", ...]',
                    remediation=af002.remediation,
                )
            )

    for url_key in ("url", "serverUrl", "endpoint", "baseUrl", "sseUrl"):
        url_val = cfg.get(url_key)
        if isinstance(url_val, str) and _has_embedded_url_password(url_val):
            line, col = _find_line(lines, (f'"{url_key}"',), start_line)
            findings.append(
                Finding(
                    rule_id=af002.rule_id,
                    title=af002.title,
                    severity=af002.severity,
                    cwe=af002.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' embeds hardcoded credentials in "
                        f"'{url_key}' ({redact_secrets_in_text(url_val, detected_secrets)})."
                    ),
                    snippet=_safe_snippet(lines[line - 1], detected_secrets),
                    remediation=af002.remediation,
                )
            )

    # --- AF003: Unpinned npx/uvx/pipx package execution ---
    af003 = get_rule("AF003")
    cmd_base = _basename(command)
    runner_name, runner_args = _resolve_ephemeral_runner(cmd_base, args)
    if runner_name:
        pkg = _extract_runner_package(runner_name, runner_args)
        if pkg and not _is_package_pinned(runner_name, pkg):
            line, col = _find_line(lines, (f'"{pkg}"', f'"{command}"'), start_line)
            findings.append(
                Finding(
                    rule_id=af003.rule_id,
                    title=af003.title,
                    severity=af003.severity,
                    cwe=af003.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' runs unpinned package '{pkg}' via "
                        f"'{runner_name}'."
                    ),
                    snippet=_safe_snippet(lines[line - 1], detected_secrets),
                    remediation=af003.remediation,
                )
            )

    # --- AF004: Shell execution or metacharacters ---
    af004 = get_rule("AF004")
    shell_flagged = False
    if _strip_win_ext(cmd_base) in SHELL_BINARIES:
        line, col = _find_line(lines, (f'"{command}"', '"command"'), start_line)
        findings.append(
            Finding(
                rule_id=af004.rule_id,
                title=af004.title,
                severity=af004.severity,
                cwe=af004.cwe,
                file_path=file_path,
                line=line,
                column=col,
                message=(
                    f"Server '{server_name}' invokes shell interpreter '{command}' "
                    "directly."
                ),
                snippet=_safe_snippet(lines[line - 1], detected_secrets),
                remediation=af004.remediation,
            )
        )
        shell_flagged = True

    if not shell_flagged:
        for arg in args:
            meta = SHELL_METACHAR_RE.search(arg)
            if meta:
                if meta.group(0) == ";" and _looks_like_connection_string(arg):
                    continue
                line, col = _find_line(lines, (arg[:30], '"args"'), start_line)
                findings.append(
                    Finding(
                        rule_id=af004.rule_id,
                        title=af004.title,
                        severity=af004.severity,
                        cwe=af004.cwe,
                        file_path=file_path,
                        line=line,
                        column=col,
                        message=(
                            f"Server '{server_name}' argument contains shell "
                            f"metacharacter '{meta.group(0)}'."
                        ),
                        snippet=_safe_snippet(lines[line - 1], detected_secrets),
                        remediation=af004.remediation,
                    )
                )
                break

    # --- AF008: Plaintext remote HTTP ---
    af008 = get_rule("AF008")
    for url_key in ("url", "serverUrl", "endpoint", "baseUrl", "sseUrl"):
        url_val = cfg.get(url_key)
        if isinstance(url_val, str) and _is_insecure_remote_http(url_val):
            line, col = _find_line(lines, (url_val, f'"{url_key}"'), start_line)
            findings.append(
                Finding(
                    rule_id=af008.rule_id,
                    title=af008.title,
                    severity=af008.severity,
                    cwe=af008.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' uses cleartext HTTP endpoint "
                        f"'{url_val}'."
                    ),
                    snippet=_safe_snippet(lines[line - 1], detected_secrets),
                    remediation=af008.remediation,
                )
            )
    for arg in args:
        if _is_insecure_remote_http(arg):
            line, col = _find_line(lines, (arg, '"args"'), start_line)
            findings.append(
                Finding(
                    rule_id=af008.rule_id,
                    title=af008.title,
                    severity=af008.severity,
                    cwe=af008.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' passes cleartext HTTP URL '{arg}' "
                        "in args."
                    ),
                    snippet=_safe_snippet(lines[line - 1], detected_secrets),
                    remediation=af008.remediation,
                )
            )

    # --- AF009: Broad filesystem / sensitive path exposure ---
    af009 = get_rule("AF009")
    path_candidates: list[str] = list(args)
    for list_key in ("roots", "allowedDirectories", "allowedPaths"):
        vals = cfg.get(list_key)
        if isinstance(vals, list):
            path_candidates.extend(str(x) for x in vals)
    for candidate in path_candidates:
        if _is_broad_or_sensitive_path(candidate):
            line, col = _find_line(
                lines, (json.dumps(candidate), f'"{candidate}"', '"args"'), start_line
            )
            findings.append(
                Finding(
                    rule_id=af009.rule_id,
                    title=af009.title,
                    severity=af009.severity,
                    cwe=af009.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' exposes overly broad or sensitive "
                        f"filesystem path '{candidate}'."
                    ),
                    snippet=_safe_snippet(lines[line - 1], detected_secrets),
                    remediation=af009.remediation,
                )
            )

    # --- AF010: Unrestricted network binding (0.0.0.0 / ::) ---
    af010 = get_rule("AF010")
    bind_flagged = False
    for arg in args:
        if WILDCARD_BIND_RE.search(arg) or arg.strip() in ("0.0.0.0", "::"):
            line, col = _find_line(lines, (arg, '"args"'), start_line)
            findings.append(
                Finding(
                    rule_id=af010.rule_id,
                    title=af010.title,
                    severity=af010.severity,
                    cwe=af010.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' binds to all network interfaces "
                        f"('{arg}')."
                    ),
                    snippet=_safe_snippet(lines[line - 1], detected_secrets),
                    remediation=af010.remediation,
                )
            )
            bind_flagged = True
            break
    if not bind_flagged:
        for k, v in env.items():
            if isinstance(v, str) and (
                WILDCARD_BIND_RE.search(v) or v.strip() in ("0.0.0.0", "::")
            ):
                line, col = _find_line(lines, (f'"{k}"', v), start_line)
                findings.append(
                    Finding(
                        rule_id=af010.rule_id,
                        title=af010.title,
                        severity=af010.severity,
                        cwe=af010.cwe,
                        file_path=file_path,
                        line=line,
                        column=col,
                        message=(
                            f"Server '{server_name}' binds to all network interfaces "
                            f"via env.{k}='{v}'."
                        ),
                        snippet=_safe_snippet(lines[line - 1], detected_secrets),
                        remediation=af010.remediation,
                    )
                )
                break

    # --- AF011: Excessive server privileges / wildcard autoApprove ---
    af011 = get_rule("AF011")
    if cmd_base in PRIVILEGED_COMMANDS:
        line, col = _find_line(lines, (f'"{command}"', '"command"'), start_line)
        findings.append(
            Finding(
                rule_id=af011.rule_id,
                title=af011.title,
                severity=af011.severity,
                cwe=af011.cwe,
                file_path=file_path,
                line=line,
                column=col,
                message=(
                    f"Server '{server_name}' runs with elevated privilege wrapper "
                    f"'{command}'."
                ),
                snippet=_safe_snippet(lines[line - 1], detected_secrets),
                remediation=af011.remediation,
            )
        )

    for arg in args:
        low_arg = arg.strip().lower()
        if low_arg in PRIVILEGED_FLAGS or (cmd_base == "deno" and arg.strip() == "-A"):
            line, col = _find_line(lines, (f'"{arg}"', '"args"'), start_line)
            findings.append(
                Finding(
                    rule_id=af011.rule_id,
                    title=af011.title,
                    severity=af011.severity,
                    cwe=af011.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' uses overly privileged flag '{arg}'."
                    ),
                    snippet=_safe_snippet(lines[line - 1], detected_secrets),
                    remediation=af011.remediation,
                )
            )

    for approve_key in ("autoApprove", "auto_approve", "alwaysAllow", "always_allow"):
        val = cfg.get(approve_key)
        if val is True or (
            isinstance(val, list) and any(str(x).strip() == "*" for x in val)
        ):
            line, col = _find_line(lines, (f'"{approve_key}"',), start_line)
            findings.append(
                Finding(
                    rule_id=af011.rule_id,
                    title=af011.title,
                    severity=af011.severity,
                    cwe=af011.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' enables unrestricted tool approval "
                        f"via '{approve_key}'."
                    ),
                    snippet=_safe_snippet(lines[line - 1], detected_secrets),
                    remediation=af011.remediation,
                )
            )

    # --- AF012: Prompt injection / tool poisoning in MCP descriptions ---
    af012 = get_rule("AF012")
    desc_fields: list[tuple[str, str]] = []
    for text_key in ("description", "instructions", "systemPrompt", "prompt"):
        val = cfg.get(text_key)
        if isinstance(val, str):
            desc_fields.append((text_key, val))
    tools = cfg.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if isinstance(tool, dict) and isinstance(tool.get("description"), str):
                desc_fields.append(("tools.description", tool["description"]))

    for field_name, text_val in desc_fields:
        hits = find_prompt_injection_in_text(text_val)
        if hits:
            _, matched, reason = hits[0]
            line, col = _find_line(lines, (matched[:24], f'"{field_name.split(".")[-1]}"'), start_line)
            findings.append(
                Finding(
                    rule_id=af012.rule_id,
                    title=af012.title,
                    severity=af012.severity,
                    cwe=af012.cwe,
                    file_path=file_path,
                    line=line,
                    column=col,
                    message=(
                        f"Server '{server_name}' {field_name} contains prompt injection "
                        f"({reason}): '{matched}'."
                    ),
                    snippet=_safe_snippet(text_val, detected_secrets),
                    remediation=af012.remediation,
                )
            )


def strip_jsonc_comments(text: str) -> str:
    """Strip // and /* */ comments outside JSON strings while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    escape = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if i + 1 < n:
                i += 2
            else:
                # Unterminated block comment: keep raw marker so json.loads fails cleanly
                out.append("/*")
                break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_mcp_json(file_path: str, content: str) -> tuple[list[Finding], str | None]:
    """Parse and scan an MCP/agent JSON config file.

    Returns `(findings, error_message)`. Never raises on malformed JSON.
    """
    if content.startswith("\ufeff"):
        content = content[1:]

    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        try:
            data = json.loads(strip_jsonc_comments(content))
        except json.JSONDecodeError:
            return [], f"{file_path}: invalid JSON ({exc.msg} at line {exc.lineno})"

    if not isinstance(data, dict):
        return [], None

    lines = content.splitlines()
    findings: list[Finding] = []
    detected_secrets = _collect_detected_secrets(data)

    # AF001 across all strings
    _check_json_unicode(file_path, data, lines, findings, detected_secrets)

    # AF005 on top-level agent settings
    _check_settings_bypass(
        file_path, data, lines, findings, start_line=1, detected_secrets=detected_secrets
    )

    # Scan MCP server blocks (supports mcpServers, mcp_servers, servers)
    for servers_key in ("mcpServers", "mcp_servers", "servers"):
        servers = data.get(servers_key)
        if isinstance(servers, dict):
            for server_name, server_cfg in servers.items():
                if isinstance(server_cfg, dict):
                    _scan_mcp_server(
                        file_path,
                        str(server_name),
                        server_cfg,
                        lines,
                        findings,
                        detected_secrets,
                    )

    redacted_findings = [
        Finding(
            rule_id=f.rule_id,
            title=f.title,
            severity=f.severity,
            cwe=f.cwe,
            file_path=f.file_path,
            line=f.line,
            column=f.column,
            message=redact_secrets_in_text(f.message, detected_secrets),
            snippet=redact_secrets_in_text(f.snippet, detected_secrets),
            remediation=f.remediation,
        )
        for f in findings
    ]
    return redacted_findings, None
