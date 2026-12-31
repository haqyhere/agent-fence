"""Everyday DevSecOps & AppSec rules for repositories (AF013-AF016)."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from agent_fence.models import Finding
from agent_fence.rules import get_rule
from agent_fence.rules.mcp_rules import (
    SECRET_VALUE_PATTERNS,
    mask_secret,
    redact_secrets_in_text,
)

# --- File scope helpers ---

ENV_TEMPLATE_SUFFIXES: tuple[str, ...] = (
    ".example",
    ".sample",
    ".template",
    ".dist",
)

AF013_EXTENSIONS: tuple[str, ...] = (
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".conf",
    ".py",
    ".js",
    ".ts",
    ".go",
    ".sh",
)

AF016_EXTENSIONS: tuple[str, ...] = (
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".sh",
)


def _filename_lower(file_path: str) -> str:
    return PurePosixPath(file_path.replace("\\", "/")).name.lower()


def is_ignored_env_template(name_lower: str) -> bool:
    """Return True for .env.example, .env.sample, .env.template, .env.dist."""
    if name_lower in (".env.example", ".env.sample", ".env.template", ".env.dist"):
        return True
    if name_lower.startswith(".env.") and name_lower.endswith(ENV_TEMPLATE_SUFFIXES):
        return True
    return False


def is_af013_target(file_path: str) -> bool:
    """Return True if `file_path` falls within AF013 secret-scanning scope."""
    name_lower = _filename_lower(file_path)
    if is_ignored_env_template(name_lower):
        return False
    if name_lower == ".env" or name_lower.startswith(".env."):
        return True
    if is_dockerfile_path(file_path):
        return True
    return name_lower.endswith(AF013_EXTENSIONS)


def is_af016_target(file_path: str) -> bool:
    """Return True if `file_path` falls within AF016 TLS-verification scope."""
    return _filename_lower(file_path).endswith(AF016_EXTENSIONS)


def is_dockerfile_path(file_path: str) -> bool:
    """Return True if `file_path` is a Dockerfile."""
    name_lower = _filename_lower(file_path)
    return (
        name_lower == "dockerfile"
        or name_lower.startswith("dockerfile.")
        or name_lower.endswith(".dockerfile")
    )


def is_compose_path(file_path: str) -> bool:
    """Return True if `file_path` is a Docker Compose YAML file."""
    name_lower = _filename_lower(file_path)
    return name_lower.endswith((".yml", ".yaml")) and (
        "docker-compose" in name_lower or name_lower.startswith("compose")
    )


def is_workflow_path(file_path: str) -> bool:
    """Return True if `file_path` is a GitHub Actions workflow YAML file."""
    norm = file_path.replace("\\", "/")
    parts_lower = tuple(p.lower() for p in PurePosixPath(norm).parts)
    name_lower = parts_lower[-1] if parts_lower else ""
    if not name_lower.endswith((".yml", ".yaml")):
        return False
    if "workflow" in name_lower:
        return True
    for idx in range(len(parts_lower) - 2):
        if parts_lower[idx : idx + 2] == (".github", "workflows"):
            return True
    return False


# --- AF013: Hardcoded Secrets, Private Keys & Database Credentials ---

PEM_PRIVATE_KEY_RE: re.Pattern[str] = re.compile(
    r"-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA |PRIVATE )?PRIVATE KEY-----"
)

DB_URL_RE: re.Pattern[str] = re.compile(
    r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://"
    r"([^:\s/\"'`<>]*):([^@\s$\"'`]+)@([^\s/:\"'`?]+))",
    re.IGNORECASE,
)

DUMMY_DB_PASSWORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "changeme",
        "replace_me",
        "replaceme",
        "example",
        "dummy",
        "placeholder",
        "redacted",
        "none",
        "null",
        "secret",
        "your_password",
        "your-password",
        "db_password",
    }
)

LOCALHOST_DB_HOSTS: frozenset[str] = frozenset(
    {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
)

LOCALHOST_DUMMY_PASSWORDS: frozenset[str] = frozenset(
    {
        "postgres",
        "mysql",
        "redis",
        "mongo",
        "mongodb",
        "root",
        "admin",
        "test",
        "dev",
        "local",
        "guest",
        "1234",
        "123456",
    }
)


def _is_dummy_db_credential(user: str, password: str, host: str) -> bool:
    pw = password.strip()
    if not pw or "****" in pw:
        return True
    if (
        "${" in pw
        or "$" in pw
        or "{" in pw
        or "}" in pw
        or "<" in pw
        or ">" in pw
        or "%(" in pw
        or pw == "%s"
    ):
        return True
    pw_low = pw.lower()
    if pw_low in DUMMY_DB_PASSWORDS:
        return True
    if set(pw_low) <= {"*"} or (len(pw_low) >= 3 and set(pw_low) <= {"x"}):
        return True
    host_low = host.strip().strip("[]").lower()
    if host_low in LOCALHOST_DB_HOSTS:
        if pw_low == user.strip().lower() or pw_low in LOCALHOST_DUMMY_PASSWORDS:
            return True
    return False


def redact_repo_secrets_in_text(text: str) -> str:
    """Mask known tokens, PEM headers, and non-placeholder DB URL passwords in text."""
    redacted = redact_secrets_in_text(text)

    def _mask_pem(match: re.Match[str]) -> str:
        return "-----BEGIN [REDACTED PRIVATE KEY]-----"

    redacted = PEM_PRIVATE_KEY_RE.sub(_mask_pem, redacted)

    def _mask_db(match: re.Match[str]) -> str:
        full_match = match.group(1)
        user = match.group(2)
        password = match.group(3)
        host = match.group(4)
        if _is_dummy_db_credential(user, password, host):
            return full_match
        scheme = full_match.split("://", 1)[0]
        return f"{scheme}://{user}:{mask_secret(password)}@{host}"

    redacted = DB_URL_RE.sub(_mask_db, redacted)
    return redacted


def _check_af013_lines(file_path: str, lines: list[str]) -> list[Finding]:
    if not is_af013_target(file_path):
        return []

    rule = get_rule("AF013")
    findings: list[Finding] = []

    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue

        # 1. PEM private key headers
        pem_match = PEM_PRIVATE_KEY_RE.search(line)
        if pem_match:
            prefix = line[: pem_match.start()].lstrip()
            safe_snippet = f"{prefix}-----BEGIN [REDACTED PRIVATE KEY]-----"[:160]
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    file_path=file_path,
                    line=line_no,
                    column=pem_match.start() + 1,
                    message="Detected hardcoded PEM private key header.",
                    snippet=redact_repo_secrets_in_text(safe_snippet),
                    remediation=rule.remediation,
                )
            )
            continue

        # 2. Known secret token patterns
        matched_spans: list[tuple[int, int]] = []
        for pattern, label in SECRET_VALUE_PATTERNS:
            for token_match in pattern.finditer(line):
                span = token_match.span()
                if any(
                    not (span[1] <= prev_s or span[0] >= prev_e)
                    for prev_s, prev_e in matched_spans
                ):
                    continue
                raw_token = token_match.group(0)
                if label == "Bearer token":
                    parts = raw_token.split(None, 1)
                    if len(parts) != 2:
                        continue
                    bearer_word, token_body = parts
                    # Avoid prose comments such as "# bearer authentication_handler"
                    if bearer_word != "Bearer" and not token_body.startswith("eyJ"):
                        continue
                    if re.fullmatch(r"[a-z_]+", token_body) or re.fullmatch(
                        r"[A-Z_]+", token_body
                    ):
                        continue
                    if set(token_body.lower()) <= {"x", "*", "-", "_"}:
                        continue
                    masked_val = f"Bearer {mask_secret(token_body)}"
                else:
                    token_tail = raw_token.split("-", 1)[-1].split("_", 1)[-1]
                    if token_tail and set(token_tail.lower()) <= {"x", "*"}:
                        continue
                    masked_val = mask_secret(raw_token)

                matched_spans.append(span)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=line_no,
                        column=token_match.start() + 1,
                        message=f"Detected hardcoded {label} ({masked_val}).",
                        snippet=redact_repo_secrets_in_text(line.strip())[:160],
                        remediation=rule.remediation,
                    )
                )

        # 3. Database connection URLs with hardcoded passwords
        for db_match in DB_URL_RE.finditer(line):
            full_url = db_match.group(1)
            user = db_match.group(2)
            password = db_match.group(3)
            host = db_match.group(4)
            if _is_dummy_db_credential(user, password, host):
                continue
            scheme = full_url.split("://", 1)[0]
            masked_pw = mask_secret(password)
            display_user = user or "default"
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    file_path=file_path,
                    line=line_no,
                    column=db_match.start() + 1,
                    message=(
                        f"Detected hardcoded database password in {scheme}:// URL "
                        f"for user '{display_user}' on '{host}' ({masked_pw})."
                    ),
                    snippet=redact_repo_secrets_in_text(line.strip())[:160],
                    remediation=rule.remediation,
                )
            )

    return findings


# --- AF014: GitHub Actions Supply-Chain & Script Injection ---

MUTABLE_ACTION_REF_RE: re.Pattern[str] = re.compile(
    r"\buses:\s*[\"']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s@\"'#]+)?)@"
    r"(main|master|HEAD|latest|dev|develop|nightly|canary)\b[\"']?"
)

UNTRUSTED_GH_EVENT_RE: re.Pattern[str] = re.compile(
    r"\$\{\{\s*github\.(?:"
    r"head_ref\b|"
    r"event\.(?:"
    r"issue\.title|"
    r"issue\.body|"
    r"pull_request\.title|"
    r"pull_request\.body|"
    r"pull_request\.head\.ref|"
    r"pull_request\.head\.label|"
    r"discussion\.title|"
    r"discussion\.body|"
    r"comment\.body|"
    r"review\.body|"
    r"head_commit\.message|"
    r"commits\[[^\]]+\]\.message"
    r"))"
)

YAML_ENV_BLOCK_RE: re.Pattern[str] = re.compile(r"^(\s*)env:\s*(?:#.*)?$")
YAML_ENV_ENTRY_RE: re.Pattern[str] = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*:")
YAML_IF_KEY_RE: re.Pattern[str] = re.compile(r"^\s*(?:-\s*)?if\s*:")
YAML_RUN_OR_SCRIPT_KEY_RE: re.Pattern[str] = re.compile(
    r"^\s*(?:-\s*)?(?:run|script)\s*:"
)


def _check_af014_lines(file_path: str, lines: list[str]) -> list[Finding]:
    rule = get_rule("AF014")
    findings: list[Finding] = []
    env_indent: int | None = None

    for line_no, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue

        cur_indent = len(line) - len(stripped)
        env_header = YAML_ENV_BLOCK_RE.match(line)
        if env_header:
            env_indent = len(env_header.group(1))
            continue

        if env_indent is not None and cur_indent <= env_indent:
            env_indent = None

        # 1. Mutable action refs (@main, @master, @HEAD, @latest)
        uses_match = MUTABLE_ACTION_REF_RE.search(line)
        if uses_match:
            action_slug = uses_match.group(1)
            ref_name = uses_match.group(2)
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    file_path=file_path,
                    line=line_no,
                    column=uses_match.start() + 1,
                    message=(
                        f"GitHub Action '{action_slug}' uses mutable reference "
                        f"'@{ref_name}' instead of an immutable commit SHA or release tag."
                    ),
                    snippet=redact_repo_secrets_in_text(stripped)[:160],
                    remediation=rule.remediation,
                )
            )

        # 2. Untrusted GitHub event expression injection
        in_safe_env_mapping = (
            env_indent is not None
            and cur_indent > env_indent
            and bool(YAML_ENV_ENTRY_RE.match(line))
            and not bool(YAML_RUN_OR_SCRIPT_KEY_RE.match(line))
        )
        is_if_condition = bool(YAML_IF_KEY_RE.match(line))
        if not in_safe_env_mapping and not is_if_condition:
            expr_match = UNTRUSTED_GH_EVENT_RE.search(line)
            if expr_match:
                matched_expr = expr_match.group(0).lstrip("${").strip()
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=line_no,
                        column=expr_match.start() + 1,
                        message=(
                            f"Untrusted GitHub event field '{matched_expr}' interpolated "
                            "directly into workflow line/script (command injection risk)."
                        ),
                        snippet=redact_repo_secrets_in_text(stripped)[:160],
                        remediation=rule.remediation,
                    )
                )

    return findings


# --- AF015: Insecure Dockerfile & Docker Compose Configuration ---

DOCKERFILE_FROM_RE: re.Pattern[str] = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+?)(?:\s+AS\s+([A-Za-z0-9._-]+))?\s*$",
    re.IGNORECASE,
)

DOCKERFILE_PIPE_SHELL_RE: re.Pattern[str] = re.compile(
    r"\b(curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:/usr/bin/|/bin/|env\s+)?(bash|sh|zsh|dash|ksh)\b",
    re.IGNORECASE,
)

COMPOSE_PRIVILEGED_RE: re.Pattern[str] = re.compile(
    r"\bprivileged\s*:\s*true\b", re.IGNORECASE
)
COMPOSE_DOCKER_SOCK_RE: re.Pattern[str] = re.compile(r"/var/run/docker\.sock\b")
COMPOSE_HOST_NETWORK_RE: re.Pattern[str] = re.compile(
    r"\bnetwork_mode\s*:\s*[\"']?host[\"']?(?:\s|$)", re.IGNORECASE
)


def _strip_inline_comment(line: str) -> str:
    """Strip unquoted `# ...` comments from a Dockerfile or YAML line."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _check_dockerfile_lines(file_path: str, lines: list[str]) -> list[Finding]:
    rule = get_rule("AF015")
    findings: list[Finding] = []
    defined_stages: set[str] = set()

    # Group continuation lines (`\`) into logical instructions while tracking line numbers
    idx = 0
    total = len(lines)
    while idx < total:
        raw_line = lines[idx]
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        start_line = idx + 1
        sublines: list[tuple[int, str]] = []
        while idx < total:
            cur = lines[idx]
            cur_stripped = cur.lstrip()
            if cur_stripped.startswith("#"):
                idx += 1
                continue
            no_comment = _strip_inline_comment(cur)
            if no_comment.endswith("\\"):
                sublines.append((idx + 1, no_comment[:-1]))
                idx += 1
            else:
                sublines.append((idx + 1, no_comment))
                idx += 1
                break

        logical = " ".join(part.strip() for _, part in sublines if part.strip())
        if not logical:
            continue

        # 1. Unpinned FROM image (:latest or missing tag)
        from_match = DOCKERFILE_FROM_RE.match(logical)
        if from_match:
            image_ref = from_match.group(1)
            stage_alias = from_match.group(2)
            img_lower = image_ref.lower()

            if (
                img_lower != "scratch"
                and img_lower not in defined_stages
                and not image_ref.startswith("$")
                and "@" not in image_ref
            ):
                last_segment = image_ref.rsplit("/", 1)[-1]
                col = raw_line.find(image_ref)
                col_1based = (col + 1) if col != -1 else 1
                if ":" not in last_segment:
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            file_path=file_path,
                            line=start_line,
                            column=col_1based,
                            message=(
                                f"Dockerfile base image '{image_ref}' omits an explicit "
                                "version tag (implicitly pulls mutable ':latest')."
                            ),
                            snippet=redact_repo_secrets_in_text(raw_line.strip())[:160],
                            remediation=rule.remediation,
                        )
                    )
                else:
                    _, tag = last_segment.split(":", 1)
                    if not tag or tag.lower() == "latest":
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                title=rule.title,
                                severity=rule.severity,
                                cwe=rule.cwe,
                                file_path=file_path,
                                line=start_line,
                                column=col_1based,
                                message=(
                                    f"Dockerfile base image '{image_ref}' uses floating "
                                    "':latest' tag instead of a pinned version or digest."
                                ),
                                snippet=redact_repo_secrets_in_text(raw_line.strip())[:160],
                                remediation=rule.remediation,
                            )
                        )

            if stage_alias:
                defined_stages.add(stage_alias.lower())
            continue

        # 2. RUN instruction piping curl/wget directly into sh/bash
        if re.match(r"^RUN\b", logical, re.IGNORECASE):
            pipe_match = DOCKERFILE_PIPE_SHELL_RE.search(logical)
            if pipe_match:
                fetcher = pipe_match.group(1)
                shell_bin = pipe_match.group(2)
                report_line = start_line
                report_snippet = raw_line.strip()
                for sub_ln, sub_txt in sublines:
                    if "|" in sub_txt:
                        report_line = sub_ln
                        report_snippet = lines[sub_ln - 1].strip()
                        break
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=report_line,
                        column=1,
                        message=(
                            f"Dockerfile RUN instruction pipes remote '{fetcher}' output "
                            f"directly into '{shell_bin}' without integrity verification."
                        ),
                        snippet=redact_repo_secrets_in_text(report_snippet)[:160],
                        remediation=rule.remediation,
                    )
                )

    return findings


def _check_compose_lines(file_path: str, lines: list[str]) -> list[Finding]:
    rule = get_rule("AF015")
    findings: list[Finding] = []

    checks: tuple[tuple[re.Pattern[str], str], ...] = (
        (
            COMPOSE_PRIVILEGED_RE,
            "Docker Compose service enables 'privileged: true' container mode.",
        ),
        (
            COMPOSE_DOCKER_SOCK_RE,
            "Docker Compose service mounts sensitive host '/var/run/docker.sock' socket.",
        ),
        (
            COMPOSE_HOST_NETWORK_RE,
            "Docker Compose service uses 'network_mode: host', bypassing container network isolation.",
        ),
    )

    for line_no, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        active = _strip_inline_comment(line)
        for pattern, msg in checks:
            match = pattern.search(active)
            if match:
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=line_no,
                        column=match.start() + 1,
                        message=msg,
                        snippet=redact_repo_secrets_in_text(stripped)[:160],
                        remediation=rule.remediation,
                    )
                )

    return findings


def _check_af015_lines(file_path: str, lines: list[str]) -> list[Finding]:
    if is_dockerfile_path(file_path):
        return _check_dockerfile_lines(file_path, lines)
    if is_compose_path(file_path):
        return _check_compose_lines(file_path, lines)
    return []


# --- AF016: Disabled TLS / SSL Certificate Verification ---

TLS_DISABLED_PATTERNS: tuple[
    tuple[re.Pattern[str], tuple[str, ...], str], ...
] = (
    (
        re.compile(r"(?:[(,.]\s*|^\s*)(verify\s*=\s*False)\b"),
        (".py",),
        "TLS certificate verification disabled in Python HTTP configuration ('verify=False').",
    ),
    (
        re.compile(
            r"(?:^|[\s;(&|]|env\.|environ\[[\"']?)(NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*[:=]\s*(?:[\"']0[\"']|0(?=\s|$|[;,}])))"
        ),
        (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".sh", ".py"),
        "TLS certificate verification disabled globally via 'NODE_TLS_REJECT_UNAUTHORIZED=0'.",
    ),
    (
        re.compile(r"\b(rejectUnauthorized\s*:\s*false)\b"),
        (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"),
        "TLS certificate verification disabled in Node.js TLS option ('rejectUnauthorized: false').",
    ),
    (
        re.compile(r"\b(InsecureSkipVerify\s*:\s*true)\b"),
        (".go",),
        "TLS certificate verification disabled in Go tls.Config ('InsecureSkipVerify: true').",
    ),
    (
        re.compile(r"(\bcurl\b[^\n]*(?:\s-(?!-)[A-Za-z]*k[A-Za-z]*\b|\s--insecure\b))"),
        AF016_EXTENSIONS,
        "cURL invoked with insecure flag ('-k' / '--insecure'), bypassing TLS certificate validation.",
    ),
)


def _check_af016_lines(file_path: str, lines: list[str]) -> list[Finding]:
    if not is_af016_target(file_path):
        return []

    name_lower = _filename_lower(file_path)
    rule = get_rule("AF016")
    findings: list[Finding] = []

    for line_no, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(("#", "//")):
            continue

        for pattern, allowed_exts, msg in TLS_DISABLED_PATTERNS:
            if not name_lower.endswith(allowed_exts):
                continue
            match = pattern.search(line)
            if match:
                col_offset = match.start(1) if match.lastindex else match.start()
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        file_path=file_path,
                        line=line_no,
                        column=col_offset + 1,
                        message=msg,
                        snippet=redact_repo_secrets_in_text(stripped)[:160],
                        remediation=rule.remediation,
                    )
                )

    return findings


# --- Entry point ---


def scan_repo_file(
    file_path: str,
    content: str,
    *,
    kind: str | None = None,
) -> list[Finding]:
    """Run DevSecOps & AppSec repository security rules (AF013-AF016) on `content`."""
    lines = content.splitlines()
    findings: list[Finding] = []

    effective_kind = kind
    if effective_kind is None:
        if is_workflow_path(file_path):
            effective_kind = "workflow"
        elif is_dockerfile_path(file_path) or is_compose_path(file_path):
            effective_kind = "docker"
        else:
            effective_kind = "repo_code"

    if effective_kind == "workflow":
        findings.extend(_check_af014_lines(file_path, lines))
        findings.extend(_check_af013_lines(file_path, lines))
    elif effective_kind == "docker":
        findings.extend(_check_af015_lines(file_path, lines))
        if is_af013_target(file_path):
            findings.extend(_check_af013_lines(file_path, lines))
    else:
        findings.extend(_check_af013_lines(file_path, lines))
        findings.extend(_check_af016_lines(file_path, lines))

    return findings
