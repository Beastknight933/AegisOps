"""Tests for the 6,800-line log generator and log-forensics clustering skill."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from services.observability.log_generator import generate_rotated_logs

_CLUSTER_PATH = Path(__file__).resolve().parents[1] / "skills" / "log-forensics" / "scripts" / "cluster_logs.py"
_SPEC = importlib.util.spec_from_file_location("cluster_logs", _CLUSTER_PATH)
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)
summarize_log_file = _MOD.summarize_log_file


def test_log_generator_and_cluster_skill(tmp_path: Path) -> None:
    log_file = tmp_path / "payment-service-rotated.log"
    meta = generate_rotated_logs(log_file, line_count=6800, seed=42)

    assert meta["lines"] == 6800
    assert int(meta["byte_size"]) >= 400_000
    assert int(meta["error_events"]) > 50

    summary = summarize_log_file(log_file)
    assert summary["total_lines"] == 6800
    assert summary["levels"]["ERROR"] > 0
    assert any("tax_calculator.py" in frame for frame, _ in summary["top_stack_frames"])
    assert any("ZeroDivisionError" in exc for exc, _ in summary["top_exceptions"])
    assert len(summary["sample_correlation_ids"]) >= 1
    # Verify summary stays compact (<400 tokens -> well under 1,600 chars).
    assert len(json.dumps(summary)) < 1500


def test_cluster_skill_handles_json_wrapped_offloaded_output(tmp_path: Path) -> None:
    raw_log = tmp_path / "raw.log"
    generate_rotated_logs(raw_log, line_count=1000, seed=7)
    wrapped = tmp_path / "offloaded-tool-output.json"
    wrapped.write_text(json.dumps({"text": raw_log.read_text(encoding="utf-8")}), encoding="utf-8")

    summary = summarize_log_file(wrapped)
    assert summary["total_lines"] == 1000
    assert any("ZeroDivisionError" in exc for exc, _ in summary["top_exceptions"])
