"""Target file discovery for AI agent configs, MCP servers, CI, Docker, and app code."""

from __future__ import annotations

import fnmatch
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from agent_fence.rules.mcp_rules import strip_jsonc_comments
from agent_fence.rules.repo_rules import (
    is_af013_target,
    is_af016_target,
    is_compose_path,
    is_dockerfile_path,
    is_workflow_path,
)

FileKind = Literal["mcp_config", "instruction", "workflow", "docker", "repo_code"]

MAX_REPO_FILE_BYTES: int = 2 * 1024 * 1024

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        "htmlcov",
        ".eggs",
    }
)

EXACT_MCP_FILENAMES: frozenset[str] = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        ".claude.json",
        "mcp_config.json",
        "mcpservers.json",
        "claude_desktop_config.json",
        "cline_mcp_settings.json",
        "claude_settings.json",
        "settings.json",
        "settings.local.json",
    }
)

EXACT_INSTRUCTION_FILENAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".aiderules",
        ".roorules",
        "claude.md",
        "agents.md",
        "gemini.md",
        "skill.md",
        "copilot.md",
        "copilot-instructions.md",
    }
)

INSTRUCTION_DIR_MARKERS: tuple[tuple[str, ...], ...] = (
    (".cursor", "rules"),
    (".github", "instructions"),
    (".claude", "commands"),
    (".claude", "rules"),
    (".agents", "skills"),
    (".windsurf", "rules"),
)

AGENT_JSON_KEYS: frozenset[str] = frozenset(
    {
        "mcpServers",
        "mcp_servers",
        "servers",
        "autoApprove",
        "auto_approve",
        "alwaysAllow",
        "always_allow",
        "dangerouslySkipPermissions",
        "bypassPermissions",
        "skipPermissions",
        "permissionMode",
        "permissions",
        "sandbox",
        "sandboxMode",
        "allowedTools",
        "hooks",
    }
)


@dataclass(frozen=True)
class DiscoveredFile:
    """A discovered file paired with its classified scanner kind."""

    path: Path
    relative_path: str
    kind: FileKind


def _is_excluded(rel_posix: str, filename: str, exclude_globs: tuple[str, ...]) -> bool:
    for pattern in exclude_globs:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(filename, pattern):
            return True
    return False


def _json_looks_like_agent_config(path: Path) -> bool:
    """Inspect a JSON file's top-level keys to avoid false-scanning unrelated JSON."""
    try:
        if path.stat().st_size > 2 * 1024 * 1024:
            return False
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        try:
            data = json.loads(raw)
        except ValueError:
            data = json.loads(strip_jsonc_comments(raw))
    except (OSError, ValueError):
        # If it is explicitly named *mcp*.json or *settings*.json and malformed,
        # still return True so scanner can record a graceful parse error.
        lower = path.name.lower()
        return "mcp" in lower or lower in EXACT_MCP_FILENAMES
    if not isinstance(data, dict):
        return False
    return bool(AGENT_JSON_KEYS.intersection(data.keys()))


def _in_instruction_dir(rel_parts: tuple[str, ...]) -> bool:
    lower_parts = tuple(p.lower() for p in rel_parts[:-1])
    for marker in INSTRUCTION_DIR_MARKERS:
        marker_len = len(marker)
        for i in range(len(lower_parts) - marker_len + 1):
            if lower_parts[i : i + marker_len] == marker:
                return True
    return False


def _within_size_limit(path: Path) -> bool:
    try:
        return path.stat().st_size <= MAX_REPO_FILE_BYTES
    except OSError:
        return False


def classify_file(path: Path, rel_parts: tuple[str, ...]) -> FileKind | None:
    """Classify a file during directory traversal, or return None if irrelevant."""
    name_lower = path.name.lower()
    rel_posix = "/".join(rel_parts)

    if name_lower.endswith(".json"):
        if name_lower in EXACT_MCP_FILENAMES or "mcp" in name_lower:
            if name_lower in ("settings.json", "settings.local.json") or "settings" in name_lower:
                return "mcp_config" if _json_looks_like_agent_config(path) else None
            return "mcp_config"
        if "settings" in name_lower and _json_looks_like_agent_config(path):
            return "mcp_config"
        return None

    if name_lower in EXACT_INSTRUCTION_FILENAMES:
        return "instruction"

    if name_lower.endswith(".mdc"):
        return "instruction"

    if "rules" in name_lower and name_lower.endswith((".md", ".txt")):
        return "instruction"

    if _in_instruction_dir(rel_parts) and name_lower.endswith((".md", ".txt", ".mdc")):
        return "instruction"

    if is_dockerfile_path(rel_posix) or is_compose_path(rel_posix):
        return "docker" if _within_size_limit(path) else None

    if is_workflow_path(rel_posix):
        return "workflow" if _within_size_limit(path) else None

    if is_af013_target(rel_posix) or is_af016_target(rel_posix):
        return "repo_code" if _within_size_limit(path) else None

    return None


def discover_files(
    target: Path,
    exclude_globs: tuple[str, ...] = (),
) -> list[DiscoveredFile]:
    """Discover scannable agent/MCP, CI workflow, Docker, and app files under `target`.

    If `target` is a single file, it is always included regardless of filename.
    """
    resolved = target.resolve()

    if resolved.is_file():
        if resolved.suffix.lower() == ".json":
            kind: FileKind = "mcp_config"
        else:
            classified = classify_file(resolved, target.parts)
            kind = classified if classified is not None else "instruction"
        return [DiscoveredFile(path=resolved, relative_path=target.as_posix(), kind=kind)]

    discovered: list[DiscoveredFile] = []
    for root, dirs, files in os.walk(resolved):
        # Prune skipped directories in-place for performance.
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in SKIP_DIRS
            and not _is_excluded(
                (Path(root) / d).relative_to(resolved).as_posix(),
                d,
                exclude_globs,
            )
        )
        for filename in sorted(files):
            full_path = Path(root) / filename
            if full_path.is_symlink():
                try:
                    symlink_target = full_path.resolve(strict=True)
                except OSError:
                    continue
                if not symlink_target.is_relative_to(resolved):
                    continue

            rel_path = full_path.relative_to(resolved)
            rel_posix = rel_path.as_posix()

            if _is_excluded(rel_posix, filename, exclude_globs):
                continue

            kind = classify_file(full_path, rel_path.parts)
            if kind is not None:
                discovered.append(
                    DiscoveredFile(path=full_path, relative_path=rel_posix, kind=kind)
                )

    return discovered
