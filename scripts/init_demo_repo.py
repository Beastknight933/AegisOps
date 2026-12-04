"""Initialize or reset the mutable AegisOps demo runtime environment.

Creates:
  - .aegisops/runtime/payment-service : standalone 4-commit Git repo where Commit 4 introduces
    the B2B tax-exempt ZeroDivisionError bug.
  - .aegisops/runtime/logs/payment-service-rotated.log : 6,800-line (~420+ KB) log archive.
  - .aegisops/runtime/state.json : live fault switches, active alerts, and deploy audit log.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

ROOT_DIR = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = ROOT_DIR / "services" / "payment-service"
RUNTIME_DIR = ROOT_DIR / ".aegisops" / "runtime"
REPO_DIR = RUNTIME_DIR / "payment-service"
LOG_PATH = RUNTIME_DIR / "logs" / "payment-service-rotated.log"
STATE_PATH = RUNTIME_DIR / "state.json"

sys.path.insert(0, str(ROOT_DIR))
from services.observability.log_generator import generate_rotated_logs  # noqa: E402


def _remove_readonly(func, path, _exc_info) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "AegisOps Release Bot")
    env.setdefault("GIT_AUTHOR_EMAIL", "release@aegisops.local")
    env.setdefault("GIT_COMMITTER_NAME", "AegisOps Release Bot")
    env.setdefault("GIT_COMMITTER_EMAIL", "release@aegisops.local")
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _write_tax_calc_v2_clean(dest: Path) -> None:
    """Commit 2/3 version of tax_calculator.py without effective_tax_share regression."""
    content = '''"""Invoice tax calculation engine for payment-service."""

from .models import CustomerTier, InvoiceRequest, InvoiceTaxSummary

REGION_TAX_RATES: dict[str, float] = {
    "US-CA": 0.0825,
    "US-NY": 0.08875,
    "US-TX": 0.0625,
    "US-OR": 0.0,
    "EU-DE": 0.19,
    "IN-KA": 0.18,
}


def get_region_tax_rate(region: str) -> float:
    """Return configured regional tax rate, defaulting to 0.07 for unknown regions."""
    return REGION_TAX_RATES.get(region.upper(), 0.07)


def calculate_invoice_tax(request: InvoiceRequest) -> InvoiceTaxSummary:
    """Compute subtotal, discounts, and regional tax for an invoice."""
    gross_subtotal = round(
        sum(item.unit_price * item.quantity for item in request.items),
        2,
    )
    discount_amount = round(gross_subtotal * (request.discount_pct / 100.0), 2)
    net_subtotal = max(0.0, round(gross_subtotal - discount_amount, 2))

    if request.is_tax_exempt and request.customer_tier in (
        CustomerTier.B2B,
        CustomerTier.ENTERPRISE,
    ):
        taxable_subtotal = 0.0
        tax_rate = 0.0
    else:
        raw_taxable = sum(
            item.unit_price * item.quantity for item in request.items if item.taxable
        )
        discount_factor = 1.0 - (request.discount_pct / 100.0)
        taxable_subtotal = round(raw_taxable * discount_factor, 2)
        tax_rate = get_region_tax_rate(request.region)

    tax_amount = round(taxable_subtotal * tax_rate, 2)
    effective_tax_share = tax_rate
    total_due = round(net_subtotal + tax_amount, 2)

    return InvoiceTaxSummary(
        invoice_id=request.invoice_id,
        currency=request.currency.upper(),
        customer_tier=request.customer_tier,
        gross_subtotal=gross_subtotal,
        discount_amount=discount_amount,
        taxable_subtotal=taxable_subtotal,
        tax_rate=tax_rate,
        tax_amount=tax_amount,
        effective_tax_share=effective_tax_share,
        total_due=total_due,
        is_tax_exempt=request.is_tax_exempt,
    )
'''
    (dest / "src" / "payment_service" / "tax_calculator.py").write_text(
        content, encoding="utf-8"
    )


def init_demo_repo(reset: bool = True) -> dict[str, object]:
    """Build the 4-commit demo git repo, 6,800-line log archive, and initial fault state."""
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    if reset and REPO_DIR.exists():
        shutil.rmtree(REPO_DIR, onerror=_remove_readonly)

    if not REPO_DIR.exists():
        REPO_DIR.mkdir(parents=True, exist_ok=True)
        _git(REPO_DIR, "init", "-b", "main")
        _git(REPO_DIR, "config", "user.name", "AegisOps Release Bot")
        _git(REPO_DIR, "config", "user.email", "release@aegisops.local")

        # Commit 1: base scaffold + models
        (REPO_DIR / "pyproject.toml").write_text(
            (TEMPLATE_DIR / "pyproject.toml").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        src_pkg = REPO_DIR / "src" / "payment_service"
        src_pkg.mkdir(parents=True, exist_ok=True)
        for fname in ("__init__.py", "models.py"):
            (src_pkg / fname).write_text(
                (TEMPLATE_DIR / "src" / "payment_service" / fname).read_text(
                    encoding="utf-8"
                ),
                encoding="utf-8",
            )
        _git(REPO_DIR, "add", ".")
        _git(
            REPO_DIR,
            "commit",
            "-m",
            "chore: scaffold payment-service domain models",
            env_extra={
                "GIT_AUTHOR_DATE": "2026-12-03T18:00:00Z",
                "GIT_COMMITTER_DATE": "2026-12-03T18:00:00Z",
            },
        )

        # Commit 2: clean regional tax engine + API handler
        _write_tax_calc_v2_clean(REPO_DIR)
        (src_pkg / "invoice_api.py").write_text(
            (TEMPLATE_DIR / "src" / "payment_service" / "invoice_api.py").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        _git(REPO_DIR, "add", ".")
        _git(
            REPO_DIR,
            "commit",
            "-m",
            "feat(tax): implement regional tax engine and invoice API",
            env_extra={
                "GIT_AUTHOR_DATE": "2026-12-03T20:15:00Z",
                "GIT_COMMITTER_DATE": "2026-12-03T20:15:00Z",
            },
        )

        # Commit 3: regression test suite (last known good baseline)
        tests_dir = REPO_DIR / "tests"
        tests_dir.mkdir(parents=True, exist_ok=True)
        (tests_dir / "test_tax_calculator.py").write_text(
            (TEMPLATE_DIR / "tests" / "test_tax_calculator.py").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        _git(REPO_DIR, "add", ".")
        _git(
            REPO_DIR,
            "commit",
            "-m",
            "test: add B2C and discount regression test suite (v1.3.2)",
            env_extra={
                "GIT_AUTHOR_DATE": "2026-12-03T22:30:00Z",
                "GIT_COMMITTER_DATE": "2026-12-03T22:30:00Z",
            },
        )
        good_baseline_sha = _git(REPO_DIR, "rev-parse", "HEAD")

        # Commit 4: telemetry change introducing unguarded ZeroDivisionError on B2B tax-exempt
        (src_pkg / "tax_calculator.py").write_text(
            (TEMPLATE_DIR / "src" / "payment_service" / "tax_calculator.py").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        _git(REPO_DIR, "add", ".")
        _git(
            REPO_DIR,
            "commit",
            "-m",
            "feat(b2b): compute effective_tax_share telemetry on invoices",
            env_extra={
                "GIT_AUTHOR_NAME": "Dev Billing Team",
                "GIT_AUTHOR_EMAIL": "billing-dev@aegisops.local",
                "GIT_AUTHOR_DATE": "2026-12-04T02:18:00Z",
                "GIT_COMMITTER_DATE": "2026-12-04T02:18:00Z",
            },
        )
        buggy_head_sha = _git(REPO_DIR, "rev-parse", "HEAD")
    else:
        log_shas = _git(REPO_DIR, "log", "--format=%H").splitlines()
        buggy_head_sha = log_shas[0]
        good_baseline_sha = log_shas[1] if len(log_shas) > 1 else log_shas[0]

    log_meta = generate_rotated_logs(LOG_PATH)

    state = {
        "service": "payment-service",
        "metrics_503_fault": True,
        "good_baseline_sha": good_baseline_sha,
        "buggy_head_sha": buggy_head_sha,
        "active_alert": {
            "alert_id": "ALT-PAY-500-0302",
            "severity": "CRITICAL",
            "service": "payment-service",
            "metric": "http_500_error_rate_pct",
            "current_value": 14.8,
            "threshold": 10.0,
            "impacted_endpoint": "/api/v1/invoices/calculate-tax",
            "summary": "HTTP 500 spike (14.8% > 10% SLO) on payment-service B2B invoice traffic",
        },
        "deployments": [],
    }
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return {
        "repo_dir": str(REPO_DIR),
        "good_baseline_sha": good_baseline_sha,
        "buggy_head_sha": buggy_head_sha,
        "log_meta": log_meta,
        "state_path": str(STATE_PATH),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize AegisOps demo repo & logs")
    parser.add_argument("--no-reset", action="store_true", help="Keep existing runtime repo if present")
    args = parser.parse_args()
    result = init_demo_repo(reset=not args.no_reset)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
