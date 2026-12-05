#!/usr/bin/env node
/**
 * Bootstrap TrueForge server with AegisOps models, Streamable HTTP MCP servers,
 * Zep v4 memory (cloud or local sidecar), git-backed SKILL.md runbooks, optional
 * Daytona sandbox provider, and the `aegisops-sre` orchestrator agent.
 */

import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TrueForge } from '@truefoundry/trueforge-sdk';

const ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function loadDotEnv(envPath) {
  if (!existsSync(envPath)) return;
  const lines = readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined || process.env[key] === '') {
      process.env[key] = val;
    }
  }
}

loadDotEnv(resolve(ROOT_DIR, '.env'));

const BASE_URL = (process.env.TRUEFORGE_BASE_URL || 'http://127.0.0.1:8790').replace(/\/+$/, '');
const OBS_MCP_URL = process.env.OBSERVABILITY_MCP_URL || `http://127.0.0.1:${process.env.OBSERVABILITY_MCP_PORT || '8792'}/mcp`;
const GIT_MCP_URL = process.env.GIT_DEPLOY_MCP_URL || `http://127.0.0.1:${process.env.GIT_DEPLOY_MCP_PORT || '8793'}/mcp`;
const LOCAL_ZEP_URL = process.env.ZEP_SERVER_URL || `http://127.0.0.1:${process.env.LOCAL_ZEP_PORT || '8794'}`;
const SKILLS_REPO = process.env.AEGISOPS_SKILLS_REPO_URL || 'https://github.com/Beastknight933/AegisOps';
const SKILLS_REF = process.env.AEGISOPS_SKILLS_REF || 'main';
const REQUIRE_SANDBOX = process.argv.includes('--require-sandbox');

async function apiFetch(path, options = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(process.env.TRUEFORGE_TOKEN ? { Authorization: `Bearer ${process.env.TRUEFORGE_TOKEN}` } : {}),
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  let json;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    json = { raw: text };
  }
  return { ok: res.ok, status: res.status, data: json };
}

async function waitForTrueForge() {
  for (let i = 0; i < 120; i += 1) {
    try {
      const res = await fetch(`${BASE_URL}/healthz`);
      if (res.ok) return true;
    } catch {
      // retry
    }
    await new Promise(r => setTimeout(r, 1000));
  }
  throw new Error(`TrueForge server not reachable at ${BASE_URL}`);
}

async function checkOllamaModelAvailable(tagsUrl, desiredModel) {
  try {
    const res = await fetch(tagsUrl, { signal: AbortSignal.timeout(2500) });
    if (!res.ok) return false;
    const data = await res.json();
    const models = Array.isArray(data?.models) ? data.models : [];
    return models.some(m => typeof m?.name === 'string' && (m.name === desiredModel || m.name.startsWith(`${desiredModel}:`)));
  } catch {
    return false;
  }
}

async function configureModelProviders() {
  const configuredModels = [];

  if (process.env.GEMINI_API_KEY) {
    const r = await apiFetch('/api/v1/settings/model-providers', {
      method: 'PUT',
      body: JSON.stringify({
        manifest: {
          type: 'google-gemini',
          auth: { api_key: process.env.GEMINI_API_KEY },
          models: [
            {
              model_id: 'gemini-2.5-flash',
              name: 'gemini-2-5-flash',
              properties: {
                context_length: 1048576,
                max_output_tokens: 65536,
                reasoning_efforts: ['low', 'medium', 'high'],
              },
            },
            {
              model_id: 'gemini-flash-latest',
              name: 'gemini-flash-latest',
              properties: {
                context_length: 1048576,
                max_output_tokens: 65536,
                reasoning_efforts: ['low', 'medium', 'high'],
              },
            },
          ],
        },
      }),
    });
    if (r.ok) {
      configuredModels.push('google-gemini/gemini-2-5-flash');
      console.log('✓ Configured model provider: google-gemini (gemini-2-5-flash)');
    } else {
      console.warn('! Failed to configure google-gemini:', r.status, JSON.stringify(r.data));
    }
  }

  if (process.env.GROQ_API_KEY) {
    const r = await apiFetch('/api/v1/settings/model-providers', {
      method: 'PUT',
      body: JSON.stringify({
        manifest: {
          type: 'custom',
          name: 'groq',
          base_url: 'https://api.groq.com/openai/v1',
          auth: { api_key: process.env.GROQ_API_KEY },
          models: [
            {
              model_id: 'llama-3.3-70b-versatile',
              name: 'llama-3-3-70b-versatile',
              properties: {
                context_length: 131072,
                max_output_tokens: 32768,
              },
            },
          ],
        },
      }),
    });
    if (r.ok) {
      configuredModels.push('groq/llama-3-3-70b-versatile');
      console.log('✓ Configured model provider: groq (llama-3-3-70b-versatile)');
    } else {
      console.warn('! Failed to configure groq (check OUTBOUND_URL_ALLOWED_HOSTS if local):', r.status, JSON.stringify(r.data));
    }
  }

  if (process.env.OPENAI_API_KEY) {
    const r = await apiFetch('/api/v1/settings/model-providers', {
      method: 'PUT',
      body: JSON.stringify({
        manifest: {
          type: 'openai',
          auth: { api_key: process.env.OPENAI_API_KEY },
          models: [
            {
              model_id: 'gpt-4o-mini',
              name: 'gpt-4o-mini',
              properties: {
                context_length: 128000,
                max_output_tokens: 16384,
              },
            },
            {
              model_id: 'gpt-5-mini',
              name: 'gpt-5-mini',
              properties: {
                context_length: 400000,
                max_output_tokens: 128000,
                reasoning_efforts: ['low', 'medium', 'high'],
              },
            },
          ],
        },
      }),
    });
    if (r.ok) {
      configuredModels.push('openai/gpt-4o-mini');
      console.log('✓ Configured model provider: openai (gpt-4o-mini, gpt-5-mini)');
    } else {
      console.warn('! Failed to configure openai:', r.status, JSON.stringify(r.data));
    }
  }

  const ollamaBase = process.env.OLLAMA_BASE_URL || 'http://127.0.0.1:11434/v1';
  const ollamaModel = process.env.OLLAMA_MODEL || 'qwen2.5-coder:7b';
  if (await checkOllamaModelAvailable(ollamaBase.replace(/\/v1$/, '/api/tags'), ollamaModel)) {
    const r = await apiFetch('/api/v1/settings/model-providers', {
      method: 'PUT',
      body: JSON.stringify({
        manifest: {
          type: 'custom',
          name: 'ollama',
          base_url: ollamaBase,
          models: [
            {
              model_id: ollamaModel,
              name: 'ollama-local',
              properties: { context_length: 32768, max_output_tokens: 8192 },
            },
          ],
        },
      }),
    });
    if (r.ok) {
      configuredModels.push('ollama/ollama-local');
      console.log(`✓ Configured local Ollama provider (${ollamaModel})`);
    }
  }

  const existing = await apiFetch('/api/v1/models');
  const availableNames = (existing.data?.data || []).map(m => m.name);
  const preferred = process.env.AEGISOPS_PRIMARY_MODEL;
  if (preferred && availableNames.includes(preferred)) {
    return preferred;
  }
  return configuredModels[0] || availableNames[0];
}

async function configureMcpServers() {
  const servers = [
    {
      name: 'observability-mcp',
      url: OBS_MCP_URL,
      description: 'Live alerts, metrics (with simulated 503 failover), 6,800-line rotated log archives, and payment-service health probes.',
    },
    {
      name: 'git-deploy-mcp',
      url: GIT_MCP_URL,
      description: 'Git commit forensics, portable repo bundle export, deterministic blast-radius analysis, and human-gated hotfix/rollback.',
    },
  ];
  const mcpToken = process.env.MCP_SERVICE_TOKEN || process.env.AEGISOPS_MCP_SERVICE_SECRET || '';
  for (const s of servers) {
    const manifest = {
      type: 'remote',
      name: s.name,
      url: s.url,
      description: s.description,
      ...(mcpToken
        ? {
            auth: {
              type: 'header',
              headers: { Authorization: `Bearer ${mcpToken}` },
            },
          }
        : {}),
    };
    const r = await apiFetch('/api/v1/settings/mcp-servers', {
      method: 'PUT',
      body: JSON.stringify({ manifest }),
    });
    if (!r.ok) {
      throw new Error(`Failed registering MCP server ${s.name} (${r.status}): ${JSON.stringify(r.data)}`);
    }
    console.log(`✓ Configured Streamable HTTP MCP server: ${s.name} -> ${s.url}`);
  }
}

async function configureMemory() {
  const zepKey = process.env.ZEP_API_KEY || 'local-aegisops-zep-key';
  const isCloud = Boolean(process.env.ZEP_API_KEY);
  const manifest = isCloud
    ? { type: 'zep', auth: { api_key: zepKey } }
    : { type: 'zep', server_url: LOCAL_ZEP_URL, auth: { api_key: zepKey } };

  const r = await apiFetch('/api/v1/settings/memory-providers', {
    method: 'PUT',
    body: JSON.stringify({ manifest }),
  });
  if (!r.ok) {
    console.warn('! Memory provider setup failed:', r.status, JSON.stringify(r.data));
    return false;
  }
  const cfg = await apiFetch('/api/v1/settings/configuration', {
    method: 'PATCH',
    body: JSON.stringify({ manifest: { memory: { enabled: true } } }),
  });
  if (!cfg.ok) {
    console.warn('! Failed enabling tenant memory:', cfg.status, JSON.stringify(cfg.data));
    return false;
  }
  console.log(`✓ Configured TrueForge Memory (${isCloud ? 'Zep Cloud' : `Local Zep v4 @ ${LOCAL_ZEP_URL}`})`);
  return true;
}

async function configureSandboxAndSkills() {
  if (process.env.DAYTONA_API_KEY) {
    const r = await apiFetch('/api/v1/settings/sandbox-providers', {
      method: 'PUT',
      body: JSON.stringify({
        manifest: {
          type: 'daytona',
          auth: { api_key: process.env.DAYTONA_API_KEY },
          exec_timeout_ms: 60000,
          auto_stop_interval_in_minutes: 5,
          auto_archive_interval_in_minutes: 60,
          auto_delete_interval_in_minutes: 7200,
        },
      }),
    });
    if (r.ok) {
      console.log('✓ Configured Daytona sandbox provider');
    } else {
      console.warn('! Failed configuring Daytona sandbox provider:', r.status, JSON.stringify(r.data));
    }
  }

  const skills = [
    {
      name: 'log-forensics',
      path: 'skills/log-forensics',
      description: 'Handle 503 metrics timeout failover, inspect offloaded 6,800-line logs in sandbox, and emit <400-token error clusters.',
    },
    {
      name: 'sandbox-repro',
      path: 'skills/sandbox-repro',
      description: 'Unpack payment-service via Code Mode, write failing pytest repro (FAIL), apply fix, verify full suite (PASS), and compute blast radius.',
    },
    {
      name: 'incident-brief',
      path: 'skills/incident-brief',
      description: 'Generate the sub-2-minute AegisOps SRE Executive Brief with root cause, recovery trace, pytest proof, approval status, and memory signature.',
    },
  ];
  for (const sk of skills) {
    const r = await apiFetch('/api/v1/settings/skills', {
      method: 'PUT',
      body: JSON.stringify({
        manifest: {
          type: 'git',
          name: sk.name,
          url: SKILLS_REPO,
          path: sk.path,
          ref: SKILLS_REF,
          description: sk.description,
        },
      }),
    });
    if (r.ok) {
      console.log(`✓ Configured git skill: ${sk.name} (${SKILLS_REPO}#${sk.path})`);
    } else {
      console.warn(`! Skill ${sk.name} skipped:`, r.status, JSON.stringify(r.data));
    }
  }
}

async function remoteSkillsReachable() {
  if (process.env.AEGISOPS_ATTACH_SKILLS === 'true') return true;
  if (process.env.AEGISOPS_ATTACH_SKILLS === 'false') return false;
  try {
    const match = SKILLS_REPO.match(/^https:\/\/github\.com\/([^/]+)\/([^/.]+)(?:\.git)?$/);
    if (!match) return false;
    const rawUrl = `https://raw.githubusercontent.com/${match[1]}/${match[2]}/${SKILLS_REF}/skills/log-forensics/SKILL.md`;
    const res = await fetch(rawUrl, { method: 'HEAD', signal: AbortSignal.timeout(3000) });
    return res.ok;
  } catch {
    return false;
  }
}

function buildAgentInstructions() {
  return `You are **AegisOps**, an Autonomous SRE Incident Response & Verified Remediation Agent running on TrueForge.

Follow this disciplined, memory-aware, safety-first workflow:

1. **Step 01 — Alert Check & Cross-Run Memory Recall**
   - Call \`memory_search\` (when Memory is enabled) for prior incident signatures matching the service or alert.
   - Call \`observability-mcp:list_active_alerts\` and \`observability-mcp:get_service_health\`.
   - **Memory Adaptation Rule:** If a matching prior root cause/fix signature is recalled from memory, note \`Memory Match: HIT\` and pass that prior hypothesis directly to your sub-agents to accelerate triage instead of blind exploration.

2. **Step 02–04 — Forensics & Blame Sub-Agent (\`forensics-investigator\`)**
   - Delegate investigation using \`create_sub_agent\` (name: \`forensics-investigator\`).
   - Instruct the sub-agent to follow \`log-forensics/SKILL.md\`:
     1) Call \`observability-mcp:query_live_metrics\`. If it returns **HTTP 503 Upstream Timeout**, log the degraded telemetry state and fail over to \`get_log_archive_info\` -> \`get_rotated_log_archive\`.
     2) Process the TrueForge-offloaded 6,800-line archive inside the sandbox with Python (never dump raw log lines into context) to extract top exceptions, stack frames, impacted endpoint, and correlation IDs in <400 tokens.
     3) Call \`git-deploy-mcp:git_recent_commits\` and \`git-deploy-mcp:git_commit_diff\` to pinpoint the exact blame commit SHA, author, file, and line.

3. **Step 05 — Sandbox Reproduction & Patch Sub-Agent (\`sandbox-patch-verifier\`)**
   - Delegate reproduction & verification using \`create_sub_agent\` (name: \`sandbox-patch-verifier\`).
   - Instruct the sub-agent to follow \`sandbox-repro/SKILL.md\`:
     1) Unpack \`payment-service\` inside the sandbox via Code Mode (\`git-deploy-mcp:export_repo_bundle\`).
     2) Write a failing reproduction test \`tests/test_repro_incident.py\` and run \`pytest -v\` to prove it **FAILS** on the buggy commit.
     3) Patch the defective code minimally and run the full \`pytest -v\` regression + reproduction suite (retrying up to 3 times if tests fail; escalate if still failing).
     4) Produce the clean unified \`git diff\` (\`git diff src/\`) and \`repro_test_code\`.

4. **Step 06 — Blast Radius & Mandatory Human Approval Gate**
   - Back in the root orchestrator, call \`git-deploy-mcp:compute_blast_radius(service, patch_diff)\` to compute \`patch_sha256\`, \`rollback_target_sha\`, \`changed_files\`, and \`affected_endpoints\`.
   - Present the unified diff, \`pytest\` FAIL -> PASS proof, and blast radius, then call \`git-deploy-mcp:apply_verified_hotfix\` (which **pauses for human Tool Approval**).
   - **Rejection Safety Rule:** If the human operator **DENIES** \`apply_verified_hotfix\`, DO NOT apply any code edits or auto-execute rollback. Immediately propose \`git-deploy-mcp:execute_service_rollback\` to \`rollback_target_sha\` so the operator gets an explicit **2nd Tool Approval gate** for safe rollback.

5. **Step 07 — Post-Action Health Verification, Memory Persistence & <2-Min Brief**
   - Verify \`observability-mcp:get_service_health\` returns \`HEALTHY\`.
   - When the user prompt asks to remember/persist the incident signature (or upon verified resolution), call \`memory_add\` with a compact signature: service, exception, blame module, verified fix, and outcome.
   - Render the final **<2-minute SRE Incident Brief** following \`incident-brief/SKILL.md\`.`;
}

async function main() {
  await waitForTrueForge();
  console.log(`Connected to TrueForge at ${BASE_URL}`);

  const primaryModel = await configureModelProviders();
  if (!primaryModel) {
    throw new Error(
      'No LLM model configured. Set GEMINI_API_KEY, GROQ_API_KEY, OPENAI_API_KEY, or run Ollama locally before bootstrapping.',
    );
  }
  console.log(`Primary model selected: ${primaryModel}`);

  await configureMcpServers();
  await configureMemory();
  await configureSandboxAndSkills();

  const capsRes = await apiFetch('/api/v1/capabilities');
  const caps = capsRes.data?.data ?? capsRes.data ?? {};
  const sandboxReady = Boolean(caps.sandbox?.enabled);
  const memoryReady = Boolean(caps.memory?.enabled);
  const skillReady = Boolean(caps.skill?.enabled);

  console.log(
    `Capabilities -> sandbox=${sandboxReady ? 'enabled' : `disabled (${caps.sandbox?.reason || 'win32 requires Daytona or WSL/Linux'})`}, ` +
      `memory=${memoryReady ? 'enabled' : `disabled (${caps.memory?.reason || 'missing provider'})`}, ` +
      `skill=${skillReady ? 'enabled' : `disabled (${caps.skill?.reason || 'requires sandbox'})`}`,
  );

  if (REQUIRE_SANDBOX && !sandboxReady) {
    throw new Error(
      `Sandbox capability is disabled (${caps.sandbox?.reason}). Provide DAYTONA_API_KEY on Windows or run TrueForge inside WSL2/Linux.`,
    );
  }

  let sandboxEnvName;
  if (sandboxReady && process.env.DAYTONA_API_KEY) {
    sandboxEnvName = process.env.AEGISOPS_SANDBOX_ENV || 'trueforge-sandbox-env';
  }

  const attachSkills = sandboxReady && (await remoteSkillsReachable());
  if (sandboxReady && !attachSkills) {
    console.log(
      'ℹ Remote skills not yet pushed to GitHub; registered in catalog, skipping agent mount until pushed (or set AEGISOPS_ATTACH_SKILLS=true).',
    );
  }

  const manifest = {
    model: {
      type: 'fixed',
      name: primaryModel,
      params: { temperature: 0.1, max_tokens: 4096 },
    },
    instructions: buildAgentInstructions(),
    mcp_servers: [
      {
        name: 'observability-mcp',
        enable_tools: ['@all'],
        preload: false,
      },
      {
        name: 'git-deploy-mcp',
        enable_tools: ['@all'],
        require_approval_for_tools: ['apply_verified_hotfix', 'execute_service_rollback'],
        preload: false,
      },
    ],
    ...(attachSkills
      ? {
          skills: [
            { name: 'log-forensics' },
            { name: 'sandbox-repro' },
            { name: 'incident-brief' },
          ],
        }
      : {}),
    config: {
      sandbox: sandboxReady
        ? {
            enabled: true,
            ...(sandboxEnvName ? { environment_name: sandboxEnvName } : {}),
            file_downloads: true,
          }
        : { enabled: false },
      memory: { enabled: memoryReady },
      dynamic_sub_agents: { enabled: true },
      generative_ui: { enabled: true },
      ask_user_questions: { enabled: true },
      context_management: {
        compaction: { enabled: true },
        large_tool_response: { enabled: sandboxReady },
      },
      iteration_limit: 80,
    },
  };

  const client = new TrueForge({ baseUrl: BASE_URL });
  const existingAgents = await apiFetch('/api/v1/agents');
  const match = (existingAgents.data?.data || []).find(a => a.name === 'aegisops-sre');

  if (match) {
    await client.agents.update(match.id, {
      description: 'Autonomous SRE Incident Response & Verified Remediation Agent (Code Relay 5.0)',
      manifest,
    });
    console.log(`✓ Updated existing TrueForge agent: aegisops-sre (${match.id})`);
  } else {
    const { data: created } = await client.agents.create({
      name: 'aegisops-sre',
      description: 'Autonomous SRE Incident Response & Verified Remediation Agent (Code Relay 5.0)',
      manifest,
    });
    console.log(`✓ Created TrueForge agent: aegisops-sre (${created.id})`);
  }
}

main().catch(err => {
  console.error('Bootstrap error:', err instanceof Error ? err.message : err);
  process.exit(1);
});
