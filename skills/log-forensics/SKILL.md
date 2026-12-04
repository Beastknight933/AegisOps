---
name: log-forensics
description: Investigate high-severity service alerts when live metrics fail (HTTP 503 failover) and aggregate large offloaded log archives inside the TrueForge sandbox in under 400 tokens.
---

# Log Forensics & Telemetry Failover SOP

Follow this runbook whenever investigating an active service alert (`list_active_alerts` / `query_live_metrics`):

1. **Check Live Alerts & Metrics First**
   - Call `observability-mcp:list_active_alerts(service)` and `observability-mcp:query_live_metrics(service)`.
   - If `query_live_metrics` fails with **HTTP 503 Upstream Timeout** (or any 5xx/timeout error):
     - Record `telemetry_status = "DEGRADED (503 Upstream Timeout)"` in your reasoning.
     - **Do not retry live metrics indefinitely.** Immediately fail over to `observability-mcp:get_log_archive_info(service)`.

2. **Pull Rotated Archive (Large Tool Response Offloading)**
   - Call `observability-mcp:get_rotated_log_archive(service, archive_id="latest")`.
   - Because the rotated archive has ~6,800 lines (>400 KB), TrueForge will write the output to a sandbox file and return a preview with the file path (e.g., `/tmp/tool-...`).

3. **Aggregate Inside Sandbox (<400 Tokens Returned)**
   - Never print raw log lines or `cat` the whole file into chat context.
   - Run the bundled Python parser on the offloaded sandbox file:
     ```bash
     python3 /opt/tfy/skills/log-forensics/scripts/cluster_logs.py /path/to/offloaded_log_file
     ```
   - Inspect the JSON/text cluster output (error count, exception types, top stack frames, impacted endpoint, correlation IDs).

4. **Correlate with Recent Git History**
   - Call `git-deploy-mcp:git_recent_commits(service, limit=10)`.
   - Inspect suspect recent commits touching the failing file/function from the stack trace with `git-deploy-mcp:git_commit_diff(service, commit_sha)`.
   - Return a concise **Root Cause & Blame Hypothesis** (<400 tokens) containing:
     - Telemetry recovery trace (`503` -> rotated archive failover)
     - Top exception & exact file/line/function
     - Sample correlation IDs
     - Blame commit SHA, author, and diff summary
