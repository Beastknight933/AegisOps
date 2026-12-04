---
name: incident-brief
description: Produce the sub-2-minute AegisOps SRE Executive Brief summarizing root cause, failure recovery, sandbox pytest proof, approval decision, and cross-run memory signature.
---

# Sub-2-Minute SRE Incident Brief Template

Always conclude every incident workflow with this concise, scannable executive report so an on-call SRE can verify and act in under 2 minutes:

## AegisOps SRE Incident Brief — `<INCIDENT_ID>`

| Field | Value |
| :--- | :--- |
| **Service & Status** | `<service>` — `<HEALTHY / ROLLED BACK / ESCALATED>` |
| **Memory Match** | `<Hit: Prior Incident ... (Accelerated Triage) | Miss: New Signature Recorded>` |
| **Root Cause & Blame** | `<short_sha>` by `<author>` in `<file:line>` (`<exception>`) |
| **Telemetry Failover** | `<e.g. query_live_metrics returned 503 -> failed over to rotated log archive + sandbox clustering>` |
| **Sandbox Verification** | `<FAIL before fix -> N/N pytest PASSED after fix>` (`patch_sha256: <short_hash>`) |
| **Human Approval Gate** | `<Approved apply_verified_hotfix | Rejected hotfix -> Approved execute_service_rollback | Escalated>` |
| **Blast Radius** | `<changed_files>`, `<affected_endpoints>`, `<rollback_target_sha>` |

### 1. Root Cause Summary (2–3 sentences)
Explain the trigger condition, failing line, and why existing CI regression tests missed it.

### 2. Verified Patch / Action Taken
Show the concise unified `git diff` (or rollback target commit) and the post-action `get_service_health` probe result.

### 3. Cross-Run Memory Signature
State the exact incident fingerprint stored via `memory_add` (or recalled via `memory_search`) so repeat occurrences resolve faster.
