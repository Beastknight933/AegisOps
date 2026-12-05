---
name: incident-brief
description: Compile the sub-2-minute AegisOps SRE Executive Brief combining telemetry failover evidence, git blame, sandbox FAIL->PASS proof, human approval decision, post-remediation health check, and persistent Supabase cross-run memory signature.
---

# Sub-2-Minute SRE Incident Brief Template

## 1. Input Requirements
- `incident_metadata` (required): `incident_id`, `service`, `severity`, `correlation_id`, `status`, `detected_at`, `resolved_at`.
- `forensics_evidence` (required): `telemetry_status`, `blame_commit_sha`, `blame_author`, `failing_location`, `exception_type`, `sample_correlation_ids`.
- `memory_matches` (required): Response from `observability-mcp:search_incident_memory` (`cache_hit`, prior matches, `occurrence_count`).
- `verification_evidence` (required): `repro_failed_pre_fix`, `full_suite_passed_post_fix`, `passed_tests`, `failed_tests`, `patch_sha256`, `unified_diff`.
- `approval_and_outcome` (required): Human `decision` (`ALLOW` / `DENY`), `operator_id`, `action` (`apply_verified_hotfix` or `execute_service_rollback`), `remediation_status`, and post-action `get_service_health` output.

## 2. Actionable Procedure
1. **Verify Post-Remediation Service Health**
   - Call `observability-mcp:get_service_health(service)` (or `git-deploy-mcp:get_service_health(service)`) after remediation or rollback completes.
2. **Persist Cross-Run Memory Signature**
   - Persist verified root cause and fix summary using `observability-mcp:save_incident_memory(...)` linking `source_incident_id`, normalized stack trace, `root_cause_summary`, `verified_fix_summary`, and `resolution_outcome` (`HOTFIX_APPLIED`, `ROLLED_BACK`, or `ESCALATED`).
3. **Compile Scannable Sub-2-Minute Executive Brief**
   - Render Markdown using the exact Output Contract below while keeping total length concise (`<= 320 words`, `estimated_read_seconds <= 120` at 200 WPM reading speed).
   - Include concrete SHA hashes, test counts, approval actor IDs, and timelines observed directly from persisted DB/MCP outputs.

## 3. Output Contract

```markdown
## AegisOps SRE Incident Brief — `<INCIDENT_ID>`

| Field | Value |
| :--- | :--- |
| **Service & Final Status** | `<service>` (`<severity>`) — `<HEALTHY / ROLLED_BACK / ESCALATED>` |
| **Correlation & Timeline** | `<correlation_id>` · Detected `<detected_at>` -> Resolved `<resolved_at>` |
| **Memory Match (Advisory)** | `<Hit: occurrence_count=N (...) | Miss: New signature persisted>` |
| **Root Cause & Blame** | `<short_sha>` by `<author>` at `<file:line>` (`<exception>`) |
| **Telemetry Failover** | `<LIVE | DEGRADED_503_FAILOVER -> rotated archive clustered>` |
| **Sandbox Verification** | `<FAIL pre-fix -> passed/total PASS post-fix>` (`patch_sha256: <short_sha256>`) |
| **Human Approval Gate** | `<ALLOW/DENY> by <operator_id> -> <action>` |
| **Post-Deploy Health** | `<HEALTHY/DEGRADED>` (`B2C=200`, `B2B_exempt=200/500`) |

### 1. Root Cause & Failover Summary
Explain the trigger condition, telemetry recovery path, and why prior tests missed the fault (2–3 sentences).

### 2. Verified Remediation & Patch Reference
Reference the unified diff digest or rollback target commit SHA, plus blast radius (`changed_files`, `affected_endpoints`).

### 3. Cross-Run Memory Signature
State the `fingerprint_sha256` stored via `observability-mcp:save_incident_memory` (`advisory_only=true`) for accelerated triage on recurrence.
```

## 4. Error Handling
- **Rejected Hotfix -> Rollback Outcome:** Clearly document `DENY` on hotfix approval followed by `ALLOW` on `execute_service_rollback`, specifying `target_commit_sha` and post-rollback health probe status.
- **Escalated / Unresolved Incident:** If sandbox verification failed after 3 attempts or service remains `DEGRADED`, state `ESCALATED`, preserve failing stdout summary, and omit green remediation claims.
- **Missing Field Handling:** Explicitly mark unavailable fields as `UNAVAILABLE` (for instance `No prior memory match`) — never synthesize timestamps, commits, or test counts.

## 5. Security Rules
- **Evidence-Bound Reporting:** Only cite file paths, SHAs, test counts, health results, and approver IDs observed in tool/DB outputs.
- **No Secret Leakage:** Redact Bearer JWTs, HMAC approval tokens, webhook secrets, database URLs, and passwords (`[REDACTED]`).
- **Advisory Boundary:** Explicitly label recalled `incident_memory` items as `advisory_only=true`; memory matches never authorize skipping verification or approval.
