# AegisOps — Autonomous SRE Incident Response & Verified Remediation Agent

Built on **TrueForge** (TrueFoundry's MIT-licensed open-source agent harness) for **Code Relay 5.0 (IIT Bhubaneswar · Web2 Track)**.

AegisOps eliminates 3:00 AM alert fatigue by correlating noisy observability logs and Git commit history autonomously, reproducing and verifying code patches with `pytest` inside an isolated sandbox, and pausing at a deterministic **Tool Approval** gate before mutating production—ending with an SRE Incident Brief actionable in under 2 minutes.

---

## Architecture & Plan Corrections Implemented

While preserving the full 7-step workflow and all **6/6 TrueForge capabilities** from the project blueprint, this prototype fixes several architectural traps in the initial draft so everything runs cleanly against real TrueForge (`0.188.0`):

1. **Streamable HTTP MCPs instead of `stdio`:** TrueForge connects natively to remote HTTP/SSE MCP endpoints (`type: "remote"`). Both `observability-mcp` (`:8792/mcp`) and `git-deploy-mcp` (`:8793/mcp`) run as stateless **Streamable HTTP** MCP servers with explicit `readOnlyHint` / `destructiveHint` tool annotations and `OUTBOUND_URL_ALLOWED_HOSTS` configuration.
2. **Real Sandbox Boundary & Large Tool Result Offloading:**
   - `get_rotated_log_archive` returns the full **6,800-line (~460 KB)** rotated log file so TrueForge's native `large_tool_response` context engineering automatically offloads it to a sandbox file (instead of faking metadata without giving the sandbox access to host files).
   - `export_repo_bundle` ships the `payment-service` git repository into the sandbox via **Code Mode** (`mcp_client.call_tool`), working identically on both Linux `LocalSandboxProvider` and remote **Daytona** sandboxes.
3. **TrueForge Native Memory (`Zep` v4) instead of custom MCP JSON:** Memory tools live in TrueForge's built-in `Memory` capability (`memory_search`, `memory_add`, and session-start user memory injection) rather than inside `observability-mcp`, backed by either Zep Cloud (`ZEP_API_KEY`) or the included zero-cost SQLite **Local Zep v4 Memory Server** (`:8794`).
4. **Logical MCP Tool Ownership & Atomic Pre-Apply Verification:**
   - `get_service_health` moved from `git-deploy-mcp` to `observability-mcp`, running live synthetic B2C + B2B tax-exempt probes against the active service code.
   - `compute_blast_radius` deterministically computes `changed_files`, `affected_endpoints`, `rollback_target_sha`, and `patch_sha256`.
   - `apply_verified_hotfix` verifies `patch_sha256` and runs the **full `pytest` regression + reproduction suite** in an isolated temporary clone *before* touching `main`.
5. **Double-Gated Rejection Safety & Improved Sub-Agent Split:**
   - `forensics-investigator` owns metrics (`503` failover) + log clustering + Git commit blame; `sandbox-patch-verifier` owns sandbox reproduction (`FAIL`), patching, and full regression verification (`PASS`).
   - Both `apply_verified_hotfix` and `execute_service_rollback` are gated by `require_approval_for_tools`, so rejecting a hotfix proposes rollback behind an explicit second approval gate.

---

## Project Layout

```text
AegisOps/
├── apps/
│   ├── cli/                 # @truefoundry/trueforge-sdk incident runner & approval CLI
│   └── web/                 # React + Vite + @truefoundry/trueforge-ui SRE Command Center
├── mcp_servers/
│   ├── common.py            # Shared state, SHA-256 verification, live service probes
│   ├── observability_mcp/   # Streamable HTTP MCP (:8792) — alerts, 503 fault, 6,800-line logs, health
│   └── git_deploy_mcp/      # Streamable HTTP MCP (:8793) — git blame, bundle export, blast radius, gated deploy/rollback
├── services/
│   ├── payment-service/     # Synthetic target microservice + 6 passing regression tests
│   ├── observability/       # Deterministic 6,800-line rotated log archive generator
│   └── local_zep_memory/    # Zero-cost SQLite Zep v4-compatible memory server (:8794)
├── skills/
│   ├── log-forensics/       # SKILL.md + cluster_logs.py (<400-token log clustering)
│   ├── sandbox-repro/       # SKILL.md + unpack_and_test.py (Code Mode repo unpack)
│   └── incident-brief/      # SKILL.md (<2-minute SRE Executive Brief template)
├── scripts/
│   ├── init_demo_repo.py    # Creates/resets 4-commit runtime repo & 6,800-line logs
│   ├── bootstrap_trueforge.mjs # Configures TrueForge models, MCPs, memory, skills & agent
│   └── start_aegisops.ps1   # One-command Windows launcher
└── tests/                   # Automated pytest suite for service, MCPs, gates & memory
```

---

## Quickstart (Zero-Cost Round 1 Setup)

### 1. Install Dependencies
```bash
pip install -r <(python -c "import tomllib, pathlib; print('\n'.join(tomllib.loads(pathlib.Path('pyproject.toml').read_text())['project']['dependencies']))")
# or simply:
pip install fastapi mcp pydantic pytest uvicorn httpx

npm install
```

### 2. Configure Environment (`.env`)
Copy `.env.example` to `.env` and add at least one free-tier or local LLM key (`GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENAI_API_KEY`, or run Ollama locally).
- **Sandbox note:** On Linux/WSL/macOS, TrueForge automatically enables its built-in `LocalSandboxProvider` with zero keys (`bwrap`, `socat`, `rg`, `python3`). On native Windows without WSL, supply a free `DAYTONA_API_KEY` from [daytona.io](https://www.daytona.io).

### 3. Launch Stack & Run Demo
```powershell
powershell -ExecutionPolicy Bypass -File scripts/start_aegisops.ps1
```
Then open:
- **AegisOps Command Center (`@truefoundry/trueforge-ui`)**: `http://localhost:5173`
- **TrueForge Bundled Chat UI**: `http://localhost:8790`
- **CLI Runner (`@truefoundry/trueforge-sdk`)**:
  - Initial incident: `npm run demo`
  - Repeat incident (Memory recall demo): `npm run demo:repeat`
  - Hotfix rejection -> Rollback gate test: `npm --workspace=apps/cli run demo -- --deny-hotfix`

---

## Running Automated Tests

```bash
python -m pytest -v
npm --workspace=apps/cli run typecheck
npm run web:build
```
