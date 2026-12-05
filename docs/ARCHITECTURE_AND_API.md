# AegisOps Architecture & API Reference

**Version:** `0.2.0` | **Schema:** `aegisops` (Supabase PostgreSQL 17, Alembic rev `f8b965a8800e`)

## 1. System Architecture

AegisOps is a modular monolithic FastAPI backend paired with two hardened Streamable HTTP MCP servers (`observability-mcp` and `git-deploy-mcp`), a synthetic `payment-service` target, custom SOP `SKILL.md` modules, an isolated patch verification sandbox, and a TrueForge (`@truefoundry/trueforge-sdk@0.188.0`) adapter.

```
Webhook / Operator ─▶ FastAPI Control Plane (:8000) ─▶ Supabase PostgreSQL (`aegisops` schema, 15 tables)
                             │
                             ├─▶ TrueForge Adapter (:8790) [Orchestrator -> create_sub_agent]
                             │      ├─▶ observability-mcp (:8792, Bearer + Host Guard)
                             │      └─▶ git-deploy-mcp (:8793, Bearer + Host Guard + X-AegisOps-Approval-Token)
                             │
                             └─▶ Isolated Verification Sandbox (Dockerfile.verifier / IsolatedSubprocessVerifierRunner)
```

### Core Modules (`src/aegisops/`)
- `core/`: Pydantic v2 `Settings`, structured JSON logging with secret/JWT/DSN redaction (`redact_sensitive_text`), RBAC JWT auth (`VIEWER`, `OPERATOR`, `APPROVER`, `ADMIN`, `MCP_SERVICE`), webhook HMAC verification, and `ApprovalTokenSigner`.
- `database/` & `models/`: Async SQLAlchemy 2.x engine + 15 normalized tables isolated in `aegisops` (`incidents`, `incident_events`, `agent_runs`, `agent_steps`, `stack_trace_fingerprints`, `incident_memory`, `git_commits`, `patch_candidates`, `patch_verifications`, `approval_requests`, `approval_decisions`, `remediation_executions`, `service_health_checks`, `incident_reports`, `audit_logs`).
- `services/`: `IncidentService` (SLO severity classification + two-layer dedup + state machine), `ApprovalService` (`PENDING -> APPROVED/DENIED/EXPIRED` + single-use HMAC minting).
- `sandbox/`: `validator.py` (diff allowlist `src/payment_service/*.py`, Python AST safety, tar member filter), `artifacts.py` (bounded artifact bundles), `runner.py` (`DockerVerifierRunner`, `IsolatedSubprocessVerifierRunner`, `SandboxVerifierService`, `cluster_logs_sandboxed`).
- `memory/`: `StackTraceNormalizer` + `IncidentMemoryService` (PostgreSQL `to_tsvector`/`plainto_tsquery` GIN FTS + batched `PatchVerification` evidence joining, strictly `advisory_only=True`).
- `reporting/`: `IncidentBriefCompiler` (compiles 12-section JSON + concise Markdown SRE brief bounded `estimated_read_seconds <= 120` with redaction).
- `integrations/` & `agents/` & `orchestration/`: `TrueForgeAdapter`, `select_model_route`, role contracts, and `AgentRunTracker` (SSE step streaming).

## 2. FastAPI HTTP API Endpoints

| Method & Path | Auth / Role | Purpose |
| :--- | :--- | :--- |
| `GET /healthz` | Public | Liveness probe |
| `GET /readyz` | Public | Live Supabase PostgreSQL & `aegisops` schema check (`503` on DB failure) |
| `POST /api/v1/incidents/alerts` | Webhook HMAC (`X-AegisOps-Signature`) or `OPERATOR`/`ADMIN` | Ingest alert, classify `http_500_error_rate_pct > 10%` as `CRITICAL`, deduplicate |
| `GET /api/v1/incidents` | `VIEWER`+ | List/filter incidents |
| `GET /api/v1/incidents/{id}` | `VIEWER`+ | Incident details + ordered `incident_events` |
| `PATCH /api/v1/incidents/{id}` | `OPERATOR`/`ADMIN` | Enforced state machine transition |
| `POST /api/v1/incidents/{id}/investigate` | `OPERATOR`/`ADMIN` | Start tracked `AgentRun` + TrueForge session/turn |
| `GET /api/v1/runs/{run_id}` | `VIEWER`+ | Inspect `AgentRun` & `AgentStep`s |
| `GET /api/v1/runs/{run_id}/events` | `VIEWER`+ | SSE (`text/event-stream`) execution timeline |
| `POST /api/v1/approvals` | `OPERATOR`/`ADMIN` | Create `PENDING` approval bound to `patch_sha256` or `target_commit_sha` |
| `GET /api/v1/approvals/{approval_id}` | `VIEWER`+ | Inspect approval state (`PENDING`/`APPROVED`/`DENIED`/`EXPIRED`) |
| `POST /api/v1/approvals/{approval_id}/decision` | `APPROVER`/`ADMIN` only | Record `ALLOW`/`DENY` under `FOR UPDATE` lock; mint single-use HMAC token on `ALLOW` |
| `GET /api/v1/memory/search` | `VIEWER`+ | PostgreSQL FTS search (`advisory_only=True`, `auto_deploy_authorized=False`) |
| `POST /api/v1/memory` | `OPERATOR`/`ADMIN` | Persist stack-trace fingerprint recurrence & verified resolution |
| `GET /api/v1/memory/fingerprints` | `VIEWER`+ | List normalized fingerprints by recurrence |
| `GET /api/v1/memory/fingerprints/{sha256}` | `VIEWER`+ | Inspect fingerprint recurrence history & test evidence |
| `GET /api/v1/incidents/{id}/report` | `VIEWER`+ | Fetch/compile 12-section sub-2-minute SRE incident brief |
| `POST /api/v1/incidents/{id}/report` | `OPERATOR`/`ADMIN` | Regenerate persisted incident brief |

## 3. Competition Demonstration Instructions

1. **Configure Environment:** Copy `.env.example` to `.env` with live `DATABASE_URL` (Supabase PostgreSQL 17), 32+ char secrets (`AEGISOPS_JWT_SECRET`, `AEGISOPS_APPROVAL_HMAC_SECRET`, `AEGISOPS_WEBHOOK_SECRET`, `MCP_SERVICE_TOKEN`), `GEMINI_API_KEY` (and optional `GROQ_API_KEY` / `DAYTONA_API_KEY`).
2. **Verify Schema:** Run `python -B -m alembic upgrade head && python -B -m alembic check`.
3. **Start Services:**
   - Start synthetic MCP servers (`observability-mcp` on `:8792`, `git-deploy-mcp` on `:8793`) and `local_zep_memory` (`:8794`).
   - Start FastAPI backend: `uvicorn aegisops.main:app --host 127.0.0.1 --port 8000`.
   - Start TrueForge server (`:8790`) and bootstrap via `node scripts/bootstrap_trueforge.mjs`.
4. **Run Demo:** Trigger the synthetic `payment-service` B2B tax-exempt 500 spike (`> 10%`), observe 503 failover -> 6,800-line log clustering -> `FAIL->PASS` sandbox verification, approve or deny via `POST /api/v1/approvals/{id}/decision`, and fetch the final sub-2-minute brief via `GET /api/v1/incidents/{id}/report`.
