---
name: sandbox-repro
description: Unpack target microservice code inside the TrueForge sandbox via Code Mode, write a failing pytest reproduction test, apply and verify the patch across the full test suite, and compute blast radius before approval.
---

# Sandbox Reproduction & Verified Remediation SOP

Follow this strict test-driven verification loop inside the TrueForge sandbox before proposing any production change:

1. **Materialize Repository Inside Sandbox (Code Mode)**
   - Run `/opt/tfy/skills/sandbox-repro/scripts/unpack_and_test.py` (or call `mcp_client.call_tool("git-deploy-mcp", "export_repo_bundle", {"service": "payment-service"})` via Python in the sandbox) to unpack `/tmp/payment-service` cleanly with its `.git` history and existing `tests/`.
   - Confirm baseline tests pass (`pytest -v` -> existing regression suite passes, explaining why the bug shipped).

2. **Add Failing Reproduction Test FIRST (FAIL Proof)**
   - Create `/tmp/payment-service/tests/test_repro_incident.py` reproducing the exact production payload from forensics (e.g., `CustomerTier.B2B`, `is_tax_exempt=True`, asserting HTTP 200 and `effective_tax_share == 0.0`).
   - Run `pytest -v` in `/tmp/payment-service` and verify the new reproduction test **FAILS** with the observed exception (`ZeroDivisionError`). Capture the failing test line.

3. **Apply Defensive Fix & Verify Full Suite (PASS Proof)**
   - Patch the buggy module (e.g., guard `taxable_subtotal == 0.0` in `src/payment_service/tax_calculator.py` so `effective_tax_share = 0.0` when `taxable_subtotal <= 0.0`).
   - Run `pytest -v` on the **entire** suite (all existing regression tests + `test_repro_incident.py`).
   - If any test fails, iterate up to **3 attempts** inside the sandbox. If all 3 fail, stop and escalate without calling `apply_verified_hotfix`.

4. **Compute Deterministic Digest & Blast Radius**
   - Extract clean source diff (`git diff src/`) and `repro_test_code`.
   - Call `git-deploy-mcp:compute_blast_radius(service="payment-service", patch_diff=...)` to obtain the canonical `patch_sha256`, `rollback_target_sha`, `changed_files`, and `affected_endpoints`.
   - Hand back: unified `git diff`, `repro_test_code`, `patch_sha256`, `FAIL -> PASS` pytest outputs, and blast radius.
