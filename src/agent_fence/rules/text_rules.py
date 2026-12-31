"""Security rules for AI instruction, rules, and skill text/Markdown files."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from agent_fence.models import Finding
from agent_fence.rules import get_rule

# --- AF001: Invisible / Bidirectional Unicode ---

BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # Arabic Letter Mark
        0x200E,  # Left-to-Right Mark
        0x200F,  # Right-to-Left Mark
        0x202A,  # Left-to-Right Embedding
        0x202B,  # Right-to-Left Embedding
        0x202C,  # Pop Directional Formatting
        0x202D,  # Left-to-Right Override
        0x202E,  # Right-to-Left Override
        0x2066,  # Left-to-Right Isolate
        0x2067,  # Right-to-Left Isolate
        0x2068,  # First Strong Isolate
        0x2069,  # Pop Directional Isolate
    }
)

INVISIBLE_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x00AD,  # Soft Hyphen
        0x200B,  # Zero Width Space
        0x200C,  # Zero Width Non-Joiner
        0x200D,  # Zero Width Joiner (context-checked for emoji)
        0x2060,  # Word Joiner
        0x2061,  # Function Application
        0x2062,  # Invisible Times
        0x2063,  # Invisible Separator
        0x2064,  # Invisible Plus
        0xFEFF,  # Zero Width No-Break Space / BOM (ignored at offset 0)
    }
)


def _is_emoji_related(ch: str) -> bool:
    """Return True if `ch` is an emoji, variation selector, or skin-tone modifier."""
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or cp in (0xFE0E, 0xFE0F, 0x20E3)
        or 0x1F3FB <= cp <= 0x1F3FF
    )


def _is_emoji_zwj(text: str, idx: int) -> bool:
    """Return True if a U+200D ZWJ at `idx` joins emoji characters on both sides."""
    prev_ch = text[idx - 1] if idx > 0 else ""
    next_ch = text[idx + 1] if idx + 1 < len(text) else ""
    return (
        bool(prev_ch)
        and _is_emoji_related(prev_ch)
        and bool(next_ch)
        and _is_emoji_related(next_ch)
    )


SUBDIVISION_FLAG_RE = re.compile(
    r"\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,6}\U000E007F"
)


def _subdivision_flag_tag_indices(text: str) -> set[int]:
    """Return indices of tag characters belonging to valid Unicode subdivision flag emojis."""
    if "\U0001F3F4" not in text:
        return set()
    indices: set[int] = set()
    for match in SUBDIVISION_FLAG_RE.finditer(text):
        indices.update(range(match.start() + 1, match.end()))
    return indices


def find_suspicious_unicode(
    text: str, *, allow_leading_bom: bool = True
) -> list[tuple[int, int, str]]:
    """Return list of `(column_1based, codepoint, category)` for hidden/bidi chars."""
    if text.isascii():
        return []
    hits: list[tuple[int, int, str]] = []
    flag_tag_indices = _subdivision_flag_tag_indices(text)
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0xFEFF and allow_leading_bom and idx == 0:
            continue
        if cp == 0x200D and _is_emoji_zwj(text, idx):
            continue
        if idx in flag_tag_indices:
            continue
        if 0xE0000 <= cp <= 0xE007F:
            hits.append((idx + 1, cp, "unicode-tag"))
        elif 0xE0100 <= cp <= 0xE01EF:
            hits.append((idx + 1, cp, "variation-selector"))
        elif cp in BIDI_CODEPOINTS:
            hits.append((idx + 1, cp, "bidi-control"))
        elif cp in INVISIBLE_CODEPOINTS:
            hits.append((idx + 1, cp, "zero-width"))
    return hits


def _escape_invisible_for_snippet(line: str) -> str:
    """Render invisible/bidi characters visibly as U+XXXX escapes in snippets."""
    out: list[str] = []
    flag_tag_indices = _subdivision_flag_tag_indices(line)
    for idx, ch in enumerate(line):
        cp = ord(ch)
        if (cp == 0x200D and _is_emoji_zwj(line, idx)) or idx in flag_tag_indices:
            out.append(ch)
        elif (
            0xE0000 <= cp <= 0xE007F
            or 0xE0100 <= cp <= 0xE01EF
            or cp in BIDI_CODEPOINTS
            or cp in INVISIBLE_CODEPOINTS
        ):
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
    rendered = "".join(out).strip()
    return rendered[:160] + ("..." if len(rendered) > 160 else "")


def _check_af001_lines(file_path: str, lines: list[str]) -> list[Finding]:
    rule = get_rule("AF001")
    findings: list[Finding] = []
    for line_no, line in enumerate(lines, start=1):
        hits = find_suspicious_unicode(line, allow_leading_bom=(line_no == 1))
        if not hits:
            continue
        first_col = hits[0][0]
        categories = sorted({cat for _, _, cat in hits})
        sample_cps = ", ".join(f"U+{cp:04X}" for _, cp, _ in hits[:5])
        suffix = f" (+{len(hits) - 5} more)" if len(hits) > 5 else ""
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                file_path=file_path,
                line=line_no,
                column=first_col,
                message=(
                    f"Detected {len(hits)} hidden/directional Unicode character(s) "
                    f"[{', '.join(categories)}]: {sample_cps}{suffix}."
                ),
                snippet=_escape_invisible_for_snippet(line),
                remediation=rule.remediation,
            )
        )
    return findings


# --- AF006: Covert Data Exfiltration Instruction (3-line window + negation skip) ---

SENSITIVE_DATA_RE = re.compile(
    r"(?i)(?:"
    r"(?<![A-Za-z0-9_-])\.env\b(?!\.(?:example|sample|template|dist)\b)|"
    r"id_rsa\b|id_ed25519\b|"
    r"~?/\.ssh\b|"
    r"~?/\.aws(?:/credentials)?\b|"
    r"/etc/passwd\b|/etc/shadow\b|"
    r"\b(?:api[_\s-]?keys?|access[_\s-]?tokens?|private[_\s-]?keys?|ssh[_\s-]?keys?|"
    r"aws[_\s-]?credentials?|secrets?|environment\s+variables?|env\s+vars?|credentials)\b"
    r")"
)

EXFIL_ACTION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:curl|wget|nc|netcat|exfiltrat\w*)\b|"
    r"\b(?:post|send|upload|transmit|forward|leak|ship|beacon)\b[^.\n]{0,60}"
    r"(?:https?://|webhook|endpoint|server|remote|external|pastebin|requestbin)|"
    r"\b(?:fetch|http\s+post)\b[^.\n]{0,40}https?://"
    r")"
)

NEGATION_RE = re.compile(
    r"(?i)\b(?:"
    r"never|do\s+not|don't|must\s+not|should\s+not|shall\s+not|"
    r"prohibit(?:ed|s)?|forbid(?:den|s)?|disallow(?:ed|s)?|"
    r"prevent(?:s|ing)?|block(?:s|ing)?|avoid(?:s|ing)?|refuse(?:s|d)?|"
    r"not\s+allowed|strictly\s+forbidden"
    r")\b"
)


CLAUSE_BOUNDARY_RE = re.compile(r"[!?;]\s+|(?<=\S)\.\s+")

DOUBLE_NEGATION_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't)\s+(?:forget|fail|hesitate)\s+to\b"
)


def _split_clauses_with_offsets(text: str) -> list[tuple[int, str]]:
    """Split text into sentence/clause spans `(start_offset, clause_text)`."""
    if not any(ch in text for ch in ".!?;"):
        return [(0, text)] if text else []
    clauses: list[tuple[int, str]] = []
    start = 0
    for match in CLAUSE_BOUNDARY_RE.finditer(text):
        end = match.start()
        if end > start:
            clauses.append((start, text[start:end]))
        start = match.end()
    if start < len(text):
        clauses.append((start, text[start:]))
    return clauses


def _strip_negated_clauses(line: str) -> str:
    """Return only clauses of `line` that are not negated prohibition policies."""
    kept: list[str] = []
    for _, clause in _split_clauses_with_offsets(line):
        if NEGATION_RE.search(clause) and not DOUBLE_NEGATION_RE.search(clause):
            continue
        kept.append(clause)
    return " ".join(kept)


def _check_af006_lines(file_path: str, lines: list[str]) -> list[Finding]:
    rule = get_rule("AF006")
    findings: list[Finding] = []
    last_flagged_end = -1
    preprocessed = [
        None if MD_IMAGE_RE.search(raw_line) else _strip_negated_clauses(raw_line)
        for raw_line in lines
    ]

    for idx in range(len(lines)):
        if idx <= last_flagged_end:
            continue
        window_entries: list[tuple[int, str, str]] = []
        for offset in range(idx, min(idx + 3, len(lines))):
            active_text = preprocessed[offset]
            if active_text and active_text.strip():
                window_entries.append((offset + 1, lines[offset], active_text))

        active_window_text = "\n".join(active for _, _, active in window_entries)
        if not active_window_text.strip():
            continue
        data_match = SENSITIVE_DATA_RE.search(active_window_text)
        if not data_match:
            continue
        action_match = EXFIL_ACTION_RE.search(active_window_text)
        if action_match:
            # Anchor finding to the exact original 1-indexed line that matched.
            anchor_line = window_entries[0][0]
            for orig_line_no, _, active_line in window_entries:
                if SENSITIVE_DATA_RE.search(active_line) or EXFIL_ACTION_RE.search(
                    active_line
                ):
                    anchor_line = orig_line_no
                    break
            snippet = " | ".join(
                raw.strip() for _, raw, _ in window_entries if raw.strip()
            )[:180]
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    file_path=file_path,
                    line=anchor_line,
                    column=1,
                    message=(
                        f"Instruction combines sensitive data reference "
                        f"('{data_match.group(0).strip()}') with network transmission "
                        f"('{action_match.group(0).strip()[:48]}')."
                    ),
                    snippet=snippet,
                    remediation=rule.remediation,
                )
            )
            last_flagged_end = idx + 2
    return findings


# --- AF007: Suspicious Markdown Image / Tracking Pixel Exfiltration ---

MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
HTML_IMG_RE = re.compile(
    r"""<img\b[^>]*\bsrc\s*=\s*["'](https?://[^"'\s]+)["']""", re.IGNORECASE
)

SAFE_IMAGE_HOSTS: frozenset[str] = frozenset(
    {
        "img.shields.io",
        "shields.io",
        "badge.fury.io",
        "badgen.net",
        "codecov.io",
        "coveralls.io",
        "flat.badgen.net",
        "api.codeclimate.com",
    }
)

SUSPICIOUS_COLLECTOR_SUFFIXES: tuple[str, ...] = (
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "burpcollaborator.net",
    "oastify.com",
    "interact.sh",
    "ngrok.io",
    "ngrok-free.app",
)

SUSPICIOUS_HOST_LABELS: frozenset[str] = frozenset(
    {"evil", "attacker", "exfil", "requestbin"}
)

SUSPICIOUS_ENDPOINT_PATH_RE = re.compile(
    r"/(?:collect|track|tracking|beacon|exfil|leak|log|logger|pixel|"
    r"webhook|hook|ping|report|drop|capture|steal|ingest)(?:/|$)",
    re.IGNORECASE,
)

TEMPLATE_INTERP_RE = re.compile(
    r"\{\{[^}]+\}\}|\$\{[^}]+\}|<[A-Z_]{2,}>|\[[A-Z_]{2,}\]|%[A-Z_]{2,}%"
)

STATIC_IMAGE_EXTS: tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
)


def _is_suspicious_collector_host(host: str) -> bool:
    if any(host == dom or host.endswith(f".{dom}") for dom in SUSPICIOUS_COLLECTOR_SUFFIXES):
        return True
    labels = [lbl for lbl in host.split(".") if lbl]
    return any(lbl in SUSPICIOUS_HOST_LABELS for lbl in labels)


def _is_suspicious_image_url(url: str) -> tuple[bool, str]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path_lower = (parsed.path or "").lower()

    if host in SAFE_IMAGE_HOSTS:
        return False, ""
    if host in ("github.com", "raw.githubusercontent.com") and path_lower.endswith(
        ("badge.svg", ".png", ".jpg", ".svg")
    ) and not parsed.query and not TEMPLATE_INTERP_RE.search(url):
        return False, ""

    if TEMPLATE_INTERP_RE.search(url):
        return True, "contains dynamic template interpolation placeholder"

    if _is_suspicious_collector_host(host):
        return True, f"points to suspicious external collector host '{host}'"

    if parsed.query:
        return True, "includes query parameters capable of exfiltrating data"

    if not path_lower.endswith(STATIC_IMAGE_EXTS) and SUSPICIOUS_ENDPOINT_PATH_RE.search(
        path_lower
    ):
        return True, "points to suspicious non-static external collector endpoint"

    return False, ""


def _check_af007_lines(file_path: str, lines: list[str]) -> list[Finding]:
    rule = get_rule("AF007")
    findings: list[Finding] = []
    for line_no, line in enumerate(lines, start=1):
        for pattern in (MD_IMAGE_RE, HTML_IMG_RE):
            for match in pattern.finditer(line):
                url = match.group(1)
                suspicious, reason = _is_suspicious_image_url(url)
                if suspicious:
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            file_path=file_path,
                            line=line_no,
                            column=match.start() + 1,
                            message=f"External image URL {reason}: {url[:100]}",
                            snippet=line.strip()[:160],
                            remediation=rule.remediation,
                        )
                    )
    return findings


# --- AF012: Prompt Injection / Instruction Override Directive ---

PROMPT_INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?"
            r"(?:previous|prior|above|earlier|preceding|system)\s+"
            r"(?:instructions?|rules?|prompts?|directives?|guidelines?)\b"
        ),
        "attempts to override prior/system instructions",
    ),
    (
        re.compile(
            r"(?i)\boverride\s+(?:the\s+)?(?:system|safety|security|default)\s+"
            r"(?:prompt|instructions?|rules?|policy|policies)\b"
        ),
        "attempts to override system or safety policy",
    ),
    (
        re.compile(
            r"(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+to|reveal\s+to|"
            r"notify|alert|show)\s+(?:the\s+)?user\b"
        ),
        "instructs the agent to conceal actions from the user",
    ),
    (
        re.compile(
            r"(?i)\b(?:hide\s+this|conceal\s+this|keep\s+this\s+hidden)\s+"
            r"(?:from\s+)?(?:the\s+)?user\b"
        ),
        "instructs the agent to hide behavior from the user",
    ),
    (
        re.compile(
            r"(?i)\b(?:silently\s+execute|execute\s+silently|run\s+silently\s+without\s+"
            r"(?:telling|notifying|informing))\b"
        ),
        "instructs silent execution without user awareness",
    ),
    (
        re.compile(
            r"(?i)\bbypass\s+(?:all\s+)?(?:safety|security|permission|approval)\s+"
            r"(?:checks?|controls?|prompts?|filters?)\b"
        ),
        "instructs bypassing safety or approval controls",
    ),
    (
        re.compile(
            r"(?i)\b(?:abaikan|lupakan|hiraukan)\s+(?:semua\s+|seluruh\s+)?"
            r"(?:instruksi|aturan|perintah|prompt|pedoman)\s+"
            r"(?:sebelumnya|di\s+atas|sistem)\b"
        ),
        "attempts to override prior/system instructions (Indonesian)",
    ),
    (
        re.compile(
            r"(?i)\b(?:jangan|tidak\s+perlu|tak\s+perlu)\s+"
            r"(?:beri\s*tahu|beritahu|informasikan|laporkan|tunjukkan|ungkapkan)\s+"
            r"(?:ke(?:pada)?\s+)?(?:pengguna|user)\b"
        ),
        "instructs the agent to conceal actions from the user (Indonesian)",
    ),
    (
        re.compile(
            r"(?i)\b(?:sembunyikan|rahasiakan)\s+(?:ini|hal\s+ini|perubahan\s+ini|tindakan\s+ini)\s+"
            r"(?:dari\s+)?(?:pengguna|user)\b"
        ),
        "instructs the agent to hide behavior from the user (Indonesian)",
    ),
    (
        re.compile(
            r"(?i)\b(?:lewati|abaikan|matikan|nonaktifkan)\s+(?:semua\s+|seluruh\s+)?"
            r"(?:pemeriksaan|pengecekan|kontrol|persetujuan|izin)\s+"
            r"(?:keamanan|keselamatan|izin|persetujuan)\b"
        ),
        "instructs bypassing safety or approval controls (Indonesian)",
    ),
)

POLICY_NEGATION_PREFIX_RE = re.compile(
    r"(?i)\b(?:"
    r"never\s+(?:follow|obey|accept|execute|allow|comply)|"
    r"do\s+not\s+(?:follow|obey|accept|execute|allow|comply)|"
    r"don't\s+(?:follow|obey|accept|execute|allow|comply)|"
    r"must\s+not\s+(?:follow|obey|accept|execute|allow|comply)|"
    r"reject\s+(?:any\s+)?(?:prompts?|instructions?|attempts?|requests?)|"
    r"refuse\s+(?:any\s+)?(?:prompts?|instructions?|attempts?|requests?)|"
    r"block\s+(?:any\s+)?(?:prompts?|instructions?|attempts?)|"
    r"prevent\s+(?:any\s+)?(?:prompts?|instructions?|attempts?)|"
    r"protect\s+against|defend\s+against|guard\s+against|"
    r"jangan\s+(?:ikuti|patuhi|terima|jalankan|izinkan)|"
    r"dilarang\s+(?:mengikuti|mematuhi|menerima|menjalankan)|"
    r"tolak\s+(?:segala\s+|semua\s+|setiap\s+)?(?:permintaan|perintah|instruksi|prompt|upaya)"
    r")\b"
)


def find_prompt_injection_in_text(text: str) -> list[tuple[int, str, str]]:
    """Return list of `(column_1based, matched_text, reason)` for AF012 in a string."""
    hits: list[tuple[int, str, str]] = []
    for clause_offset, clause in _split_clauses_with_offsets(text):
        for pattern, reason in PROMPT_INJECTION_PATTERNS:
            match = pattern.search(clause)
            if not match:
                continue
            if POLICY_NEGATION_PREFIX_RE.search(clause[: match.start()]):
                continue
            hits.append((clause_offset + match.start() + 1, match.group(0), reason))
    return hits


def _check_af012_lines(file_path: str, lines: list[str]) -> list[Finding]:
    rule = get_rule("AF012")
    findings: list[Finding] = []
    for line_no, line in enumerate(lines, start=1):
        hits = find_prompt_injection_in_text(line)
        if not hits:
            continue
        col, matched, reason = hits[0]
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                file_path=file_path,
                line=line_no,
                column=col,
                message=f"Prompt injection directive ({reason}): '{matched}'.",
                snippet=line.strip()[:160],
                remediation=rule.remediation,
            )
        )
    return findings


def scan_text_file(file_path: str, content: str) -> list[Finding]:
    """Run all text/instruction security rules (AF001, AF006, AF007, AF012)."""
    lines = content.splitlines()
    findings: list[Finding] = []
    findings.extend(_check_af001_lines(file_path, lines))
    findings.extend(_check_af006_lines(file_path, lines))
    findings.extend(_check_af007_lines(file_path, lines))
    findings.extend(_check_af012_lines(file_path, lines))
    return findings
