#!/usr/bin/env python3
"""Cluster large rotated logs into a <400-token forensic summary inside the sandbox."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
import sys

MAX_LOG_BYTES = 50 * 1024 * 1024

CORR_RE = re.compile(r"corr=([A-Za-z0-9_-]+)")
PATH_RE = re.compile(r"\s(?:POST|GET|PUT|DELETE)\s+([^\s]+)\s+(\d{3})")
FILE_RE = re.compile(r'File "([^"]+)", line (\d+), in ([A-Za-z0-9_]+)')
EXC_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)):\s*(.+)$")


def summarize_log_file(log_path: Path) -> dict[str, object]:
    """Parse large log files (JSON-wrapped MCP output or plain text) into compact clusters."""
    if log_path.is_symlink():
        raise ValueError(f"Symlink log path rejected: {log_path}")
    if not log_path.is_file():
        raise FileNotFoundError(f"Log file not found: {log_path}")
    if log_path.stat().st_size > MAX_LOG_BYTES:
        raise ValueError(f"Log file exceeds {MAX_LOG_BYTES} bytes limit")
    raw = log_path.read_text(encoding="utf-8", errors="replace")

    # Handle TrueForge large-tool-response wrapping (JSON envelope or plain text)
    if raw.lstrip().startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and isinstance(parsed.get("text"), str):
                raw = parsed["text"]
            elif isinstance(parsed, dict) and isinstance(parsed.get("content"), list):
                chunks = [
                    item.get("text", "")
                    for item in parsed["content"]
                    if isinstance(item, dict) and item.get("type") == "text"
                ]
                if chunks:
                    raw = "\n".join(chunks)
        except json.JSONDecodeError:
            pass

    lines = raw.splitlines()
    level_counts: Counter[str] = Counter()
    endpoint_500s: Counter[str] = Counter()
    exceptions: Counter[str] = Counter()
    frames: Counter[str] = Counter()
    corr_ids: list[str] = []
    seen_corr: set[str] = set()
    fallback_corr_ids: list[str] = []
    seen_fallback: set[str] = set()
    sample_error_line = ""

    for line in lines:
        if " ERROR " in line:
            level_counts["ERROR"] += 1
            if not sample_error_line and "status=" not in line and "POST " in line:
                sample_error_line = line[:200]
        elif " WARN " in line:
            level_counts["WARN"] += 1
        elif " INFO " in line:
            level_counts["INFO"] += 1

        path_m = PATH_RE.search(line)
        if path_m and path_m.group(2).startswith("5"):
            endpoint_500s[f"{path_m.group(1)} ({path_m.group(2)})"] += 1

        file_m = FILE_RE.search(line)
        if file_m:
            frames[f"{file_m.group(1)}:{file_m.group(2)} in {file_m.group(3)}"] += 1

        exc_m = EXC_RE.search(line)
        if exc_m:
            exceptions[f"{exc_m.group(1)}: {exc_m.group(2)}"] += 1

        corr_m = CORR_RE.search(line)
        if corr_m:
            cid = corr_m.group(1)
            if cid.startswith("corr-b2b") and cid not in seen_corr and len(corr_ids) < 5:
                seen_corr.add(cid)
                corr_ids.append(cid)
            elif cid not in seen_fallback and len(fallback_corr_ids) < 5:
                seen_fallback.add(cid)
                fallback_corr_ids.append(cid)

    if not corr_ids:
        corr_ids = fallback_corr_ids

    return {
        "total_lines": len(lines),
        "levels": dict(level_counts),
        "top_5xx_endpoints": endpoint_500s.most_common(3),
        "top_exceptions": exceptions.most_common(3),
        "top_stack_frames": frames.most_common(4),
        "sample_correlation_ids": corr_ids,
        "sample_error": sample_error_line,
    }


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: cluster_logs.py <offloaded_log_path>", file=sys.stderr)
        sys.exit(2)
    summary = summarize_log_file(Path(sys.argv[1]))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
