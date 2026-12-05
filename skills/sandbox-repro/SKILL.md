---
name: sandbox-repro
description: Unpack an isolated repository copy inside the verification sandbox, prove failing bug reproduction before editing, verify the candidate hotfix passes the full pytest suite, and compute deterministic patch_sha256 + blast radius prior to human approval.
---

# Sandbox Reproduction & Verified Remediation SOP

## 1. Input Requirements
- `service` (required): Allowlisted microservice identifier (`payment-service`).
- `incident_id` (required): Incident key used to isolate the regression test file (`tests/test_repro_<slug>.py`).
- `forensics_report` (required): Validated output from `log-forensics` containing `failing_location`, `top_exception`, `impacted_endpoint`, and `blame_commit_sha`.

## 2. Actionable Procedure
1. **Materialize Isolated Repository Copy**
   - Unpack the exported bundle using `/opt/tfy/skills/sandbox-repro/scripts/unpack_and_test.py` (which calls `git-deploy-mcp:export_repo_bundle` and extracts safely without `.git/hooks`, symlinks, or traversal paths).
   - Run baseline tests (`pytest -v`) to confirm existing regression tests pass on the broken commit and record why CI missed the production failure.
2. **Prove Bug Reproduction BEFORE Patching (`FAIL` Gate)**
   - Write `tests/test_repro_<slug>.py` inside the sandbox directory reproducing the production payload (`CustomerTier.B2B`, `is_tax_exempt=True`, asserting expected `200` / `effective_tax_share == 0.0`).
   - Run `pytest -v tests/test_repro_<slug>.py` BEFORE touching source files.
   - Verify the test **FAILS** with the exact production exception (`repro_failed_pre_fix = true`). Never proceed with a trivial test that passes pre-fix.
3. **Apply Minimal Defensive Fix & Verify Full Suite (`PASS` Gate)**
   - Edit only the target source module under `src/payment_service/*.py` (for example guarding `taxable_subtotal <= 0.0` before computing `effective_tax_share`).
   - Run the complete suite (`pytest -v`) in the isolated sandbox with sensitive host environment variables stripped.
   - Confirm `failed_tests == 0` and all baseline + new repro tests pass (`full_suite_passed_post_fix = true`).
4. **Compute Blast Radius & Canonical Digest**
   - Generate canonical `git diff src/`.
   - Call `git-deploy-mcp:compute_blast_radius(service=service, patch_diff=patch_diff)` to compute `patch_sha256`, `rollback_target_sha`, `changed_files`, `affected_endpoints`, and `risk_level`.
   - Submit the verified candidate for **human approval**; never self-approve or invoke mutating deployment tools without a server-minted `X-AegisOps-Approval-Token`.

## 3. Output Contract
Return a structured JSON verification package containing only observed sandbox evidence:
```json
{
  "service": "payment-service",
  "incident_id": "ALT-PAY-500-0302",
  "patch_diff": "unified diff restricted to src/payment_service/*.py",
  "patch_sha256": "64-char lowercase sha256",
  "repro_test_path": "tests/test_repro_alt_pay_500_0302.py",
  "repro_test_code": "python test source",
  "baseline_passed": true,
  "repro_failed_pre_fix": true,
  "full_suite_passed_post_fix": true,
  "total_tests": 7,
  "passed_tests": 7,
  "failed_tests": 0,
  "changed_files": ["src/payment_service/tax_calculator.py"],
  "rollback_target_sha": "verified ancestor sha",
  "risk_level": "LOW | MEDIUM"
}
```

## 4. Error Handling & Retry Limits
- **Bounded Repair Loop:** Allow at most **3 patch/test iterations** in the sandbox. If attempt 3 still fails any pytest case, stop, leave production untouched, and escalate with a recommended `execute_service_rollback` to `rollback_target_sha`.
- **Trivial Repro Rejection:** If `repro_test_code` passes before patching, reject the repro test as invalid and reconstruct a faithful failing case.
- **Unpack / Git Apply Failure:** Report malformed diffs or corrupt bundles cleanly; never fall back to host working-tree mutation.

## 5. Security Rules
- **Container / Subprocess Isolation:** Execute untrusted patches and pytest runs strictly inside an isolated sandbox (`--network=none`, `--read-only` rootfs, dropped capabilities, non-root user, stripped secrets). Never run candidate patches inside the host backend process.
- **Strict Diff Allowlist & AST Inspection:** Patches may modify only `src/payment_service/*.py`. Reject `..` traversal, symlinks (`mode 120000`), binary patches, `.git/hooks`, `pyproject.toml`, test tampering in `patch_diff`, and dangerous AST nodes (`subprocess`, `socket`, `os.system`, `eval`, `exec`, `open`).
- **Tar Extraction Safety:** Enforce `filter="data"`, reject symlinks/device nodes, and bound archive member count and uncompressed byte size before unpacking.
- **Cryptographic Human Gate:** `apply_verified_hotfix` and `execute_service_rollback` require a server-signed, single-use `X-AegisOps-Approval-Token` bound to `patch_sha256` or `target_commit`.
