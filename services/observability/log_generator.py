"""Deterministic 6,800-line (~430 KB) synthetic log archive generator for AegisOps."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random

DEFAULT_LINE_COUNT = 6800

_OK_ENDPOINTS = [
    ("POST", "/api/v1/invoices/calculate-tax", 200, "B2C", "US-CA"),
    ("POST", "/api/v1/invoices/calculate-tax", 200, "B2C", "US-NY"),
    ("POST", "/api/v1/invoices/calculate-tax", 200, "B2B", "EU-DE"),
    ("GET", "/api/v1/invoices/status", 200, "B2C", "US-TX"),
    ("GET", "/healthz", 200, "SYS", "US-CA"),
]

_WARN_MESSAGES = [
    "Redis rate-limiter latency=142ms threshold=120ms",
    "Webhook retry scheduled attempt=2 inv=INV-88412",
    "FX cache near TTL currency=EUR ttl=18s",
]

_CORRELATION_IDS = [
    "corr-b2b-9f12a1",
    "corr-b2b-9f12b4",
    "corr-b2b-9f12c9",
    "corr-b2b-9f12d2",
    "corr-b2b-9f12e8",
    "corr-b2b-9f12f0",
]


def generate_rotated_logs(
    output_path: Path,
    *,
    line_count: int = DEFAULT_LINE_COUNT,
    seed: int = 42,
    incident_start_utc: datetime | None = None,
) -> dict[str, int | str]:
    """Generate a structured 6,800-line log file (~430-520 KB) with B2B 500 bursts."""
    rng = random.Random(seed)
    base_ts = incident_start_utc or datetime(2026, 12, 4, 2, 40, 0, tzinfo=timezone.utc)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = []
    error_events = 0
    idx = 0

    while len(lines) < line_count:
        ts = (base_ts + timedelta(milliseconds=idx * 180)).strftime("%Y-%m-%dT%H:%M:%SZ")
        progress = len(lines) / max(1, line_count)

        is_error_burst = (
            progress > 0.62 and rng.random() < 0.085 and (line_count - len(lines)) >= 5
        )
        if is_error_burst:
            corr_id = rng.choice(_CORRELATION_IDS)
            inv_id = f"INV-B2B-{7000 + error_events}"
            lines.append(
                f"{ts} ERROR corr={corr_id} POST /api/v1/invoices/calculate-tax 500 "
                f"tier=B2B tax_exempt=true inv={inv_id} err=ZeroDivisionError"
            )
            lines.append(f"{ts} ERROR corr={corr_id} Traceback (most recent call last):")
            lines.append(
                f'{ts} ERROR corr={corr_id}   File "src/payment_service/invoice_api.py", line 18, in handle_calculate_tax'
            )
            lines.append(
                f'{ts} ERROR corr={corr_id}   File "src/payment_service/tax_calculator.py", line 49, in calculate_invoice_tax'
            )
            lines.append(
                f"{ts} ERROR corr={corr_id} ZeroDivisionError: float division by zero (taxable_subtotal=0.0, is_tax_exempt=True)"
            )
            error_events += 1
        elif rng.random() < 0.02:
            lines.append(f"{ts} WARN  [w2] {rng.choice(_WARN_MESSAGES)}")
        else:
            method, path, status, tier, region = rng.choice(_OK_ENDPOINTS)
            latency = rng.randint(6, 38)
            lines.append(
                f"{ts} INFO  {method} {path} {status} {latency}ms tier={tier} region={region}"
            )
        idx += 1

    payload = "\n".join(lines[:line_count]) + "\n"
    output_path.write_text(payload, encoding="utf-8")
    return {
        "path": str(output_path),
        "lines": len(lines[:line_count]),
        "byte_size": len(payload.encode("utf-8")),
        "error_events": error_events,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic payment-service rotated logs")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(".aegisops/runtime/logs/payment-service-rotated.log"),
        help="Destination log file path",
    )
    parser.add_argument("--lines", type=int, default=DEFAULT_LINE_COUNT)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    meta = generate_rotated_logs(args.output, line_count=args.lines, seed=args.seed)
    print(f"Generated {meta['lines']} lines ({meta['byte_size']} bytes, {meta['error_events']} 500 bursts) -> {meta['path']}")


if __name__ == "__main__":
    main()
