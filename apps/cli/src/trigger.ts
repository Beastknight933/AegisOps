#!/usr/bin/env node
/**
 * AegisOps TypeScript SDK Incident Runner (`@truefoundry/trueforge-sdk`).
 *
 * Triggers an incident alert against the `aegisops-sre` TrueForge agent,
 * streams real-time sub-agent + tool call traces, pauses at deterministic
 * Tool Approval gates (with unified diff, pytest proof, and blast radius),
 * handles rejection -> rollback approval double-gating, and writes the
 * sub-2-minute SRE Executive Brief to `.aegisops/reports/`.
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { stdin as inputStream, stdout as outputStream } from 'node:process';
import {
  TrueForge,
  TrueForgeApi,
  isEventDelta,
  mergeEventDelta,
} from '@truefoundry/trueforge-sdk';

type ScenarioMode = 'initial' | 'repeat' | 'rollback-test';

interface CliOptions {
  baseUrl: string;
  agentName: string;
  scenario: ScenarioMode;
  autoApprove: boolean;
  denyHotfixApproveRollback: boolean;
}

function parseCliArgs(argv: string[]): CliOptions {
  let scenario: ScenarioMode = 'initial';
  let autoApprove = false;
  let denyHotfixApproveRollback = false;
  let baseUrl = process.env.TRUEFORGE_BASE_URL || 'http://127.0.0.1:8790';
  let agentName = 'aegisops-sre';

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--scenario' && argv[i + 1]) {
      const val = argv[++i];
      if (val === 'initial' || val === 'repeat' || val === 'rollback-test') {
        scenario = val;
      }
    } else if (arg === '--auto-approve') {
      autoApprove = true;
    } else if (arg === '--deny-hotfix') {
      denyHotfixApproveRollback = true;
    } else if (arg === '--base-url' && argv[i + 1]) {
      baseUrl = argv[++i];
    } else if (arg === '--agent' && argv[i + 1]) {
      agentName = argv[++i];
    }
  }

  return { baseUrl, agentName, scenario, autoApprove, denyHotfixApproveRollback };
}

function extractToolTargetAndArgs(call: TrueForgeApi.ToolCall): {
  server?: string;
  tool: string;
  args: Record<string, unknown>;
} {
  let parsed: Record<string, unknown> = {};
  try {
    parsed = JSON.parse(call.function.arguments || '{}') as Record<string, unknown>;
  } catch {
    parsed = { raw: call.function.arguments };
  }

  if (call.toolInfo.type === 'mcp') {
    return {
      server: call.toolInfo.serverName,
      tool: call.toolInfo.name,
      args: parsed,
    };
  }
  if (call.toolInfo.name === 'call_tool' && typeof parsed.tool_name === 'string') {
    const inner = (parsed.arguments ?? parsed.body ?? parsed) as Record<string, unknown>;
    return {
      server: typeof parsed.mcp_server === 'string' ? parsed.mcp_server : undefined,
      tool: parsed.tool_name,
      args: inner,
    };
  }
  return { tool: call.toolInfo.name, args: parsed };
}

function buildAlertPrompt(scenario: ScenarioMode): string {
  if (scenario === 'repeat') {
    return (
      'CRITICAL ALERT [ALT-PAY-500-0309]: Repeat HTTP 500 spike (14.8% > 10% threshold) ' +
      'detected on payment-service (/api/v1/invoices/calculate-tax) for B2B traffic. ' +
      'Check memory FIRST with memory_search to recall any prior incident signature for payment-service ' +
      'so you can accelerate diagnosis, verify a fix in the sandbox, pause for approval before mutating ' +
      'production, and produce the <2-minute SRE Executive Brief.'
    );
  }
  if (scenario === 'rollback-test') {
    return (
      'CRITICAL ALERT [ALT-PAY-500-0302]: HTTP 500 spike (14.8% > 10% threshold) on payment-service ' +
      '(/api/v1/invoices/calculate-tax). Investigate root cause, verify fix in sandbox, compute blast radius, ' +
      'and request approval to deploy (note: operator may reject the hotfix and request rollback instead). ' +
      'Remember the verified incident signature in memory once resolved.'
    );
  }
  return (
    'CRITICAL ALERT [ALT-PAY-500-0302]: HTTP 500 spike (14.8% > 10% threshold) detected on ' +
    'payment-service (/api/v1/invoices/calculate-tax). Investigate root cause across telemetry/logs and Git history, ' +
    'reproduce and verify a patch with pytest in the sandbox, compute blast radius, pause for human approval ' +
    'before applying any production mutation, and remember the verified incident root-cause signature in memory ' +
    'for future runs. End with a <2-minute SRE Executive Brief.'
  );
}

async function promptApproval(
  rl: ReturnType<typeof createInterface>,
  toolName: string,
  serverName: string | undefined,
  args: Record<string, unknown>,
  options: CliOptions,
): Promise<{ status: 'allow' } | { status: 'deny'; reason: string }> {
  console.log('\n============================================================');
  console.log('HUMAN APPROVAL GATE (TrueForge Tool Approval)');
  console.log(`Server : ${serverName ?? 'system'}`);
  console.log(`Tool   : ${toolName}`);
  if (typeof args.incident_id === 'string') console.log(`Incident: ${args.incident_id}`);
  if (typeof args.patch_sha256 === 'string') console.log(`Patch SHA256: ${args.patch_sha256}`);
  if (typeof args.verification_summary === 'string') {
    console.log(`Pytest Proof: ${args.verification_summary}`);
  }
  if (typeof args.target_commit === 'string') {
    console.log(`Rollback Target: ${args.target_commit}`);
  }
  if (typeof args.patch_diff === 'string') {
    console.log('\n--- Unified Git Diff ---');
    console.log(args.patch_diff.trim());
    console.log('------------------------');
  } else {
    console.log('Args:', JSON.stringify(args, null, 2));
  }
  console.log('============================================================');

  if (options.denyHotfixApproveRollback && toolName === 'apply_verified_hotfix') {
    console.log('[auto-policy] Denying hotfix to exercise 2nd approval gate (rollback).');
    return { status: 'deny', reason: 'Operator rejected hotfix during peak traffic; propose safe rollback instead.' };
  }
  if (options.autoApprove || (options.denyHotfixApproveRollback && toolName === 'execute_service_rollback')) {
    console.log(`[auto-approve] Allowing ${toolName}`);
    return { status: 'allow' };
  }

  const answer = (await rl.question(`Approve execution of ${toolName}? [y/N]: `)).trim().toLowerCase();
  if (answer === 'y' || answer === 'yes' || answer === 'allow') {
    return { status: 'allow' };
  }
  const reason = (await rl.question('Optional denial reason: ')).trim() || 'Denied by on-call SRE.';
  return { status: 'deny', reason };
}

async function main() {
  const options = parseCliArgs(process.argv.slice(2));
  const rl = createInterface({ input: inputStream, output: outputStream });
  const client = new TrueForge({
    baseUrl: options.baseUrl,
    timeoutInSeconds: 600,
    ...(process.env.TRUEFORGE_TOKEN ? { token: process.env.TRUEFORGE_TOKEN } : {}),
  });

  try {
    console.log(`Connecting to TrueForge at ${options.baseUrl} (agent: ${options.agentName}, scenario: ${options.scenario})`);
    const { data: session } = await client.sessions.create({
      agent: { name: options.agentName },
    });
    console.log(`Session created: ${session.id}\n`);

    const events = new Map<string, TrueForgeApi.TurnStreamingEvent>();
    let pendingApprovals: TrueForgeApi.ToolApprovalRequiredEvent[] = [];
    let pendingQuestions: TrueForgeApi.ToolResponseRequiredEvent[] = [];
    let turnId: string | undefined;
    let lastEventId: string | undefined;
    let finalMarkdown = '';

    const handleStream = async (stream: AsyncIterable<TrueForgeApi.TurnStreamingEvent>) => {
      let paused = false;
      let done = false;
      for await (const event of stream) {
        lastEventId = event.id;
        if (event.type === 'turn.created') {
          turnId = event.turnId;
        }
        if (isEventDelta(event)) {
          const base = events.get(event.id);
          if (base) mergeEventDelta(base, event);
          if (event.type === 'model.message.delta' && event.threadId === 'main' && event.content) {
            process.stdout.write(event.content);
          }
          continue;
        }
        events.set(event.id, event);

        if (event.type === 'sandbox.created') {
          console.log(`[sandbox] Provisioned sandbox ${event.sandboxId}`);
        } else if (event.type === 'thread.created') {
          console.log(`\n[subagent started] ${event.title} (thread=${event.threadId})`);
        } else if (event.type === 'thread.done') {
          console.log(`\n[subagent finished] ${event.threadId} -> ${event.state.status}`);
        } else if (event.type === 'model.message' && event.toolCalls?.length) {
          for (const tc of event.toolCalls) {
            const info = extractToolTargetAndArgs(tc);
            const prefix = event.threadId === 'main' ? '[orchestrator]' : `[subagent:${event.threadId}]`;
            console.log(`\n${prefix} tool_call -> ${info.server ? `${info.server}:` : ''}${info.tool}`);
          }
        } else if (event.type === 'tool.approval_required') {
          pendingApprovals.push(event);
        } else if (event.type === 'tool.response_required') {
          pendingQuestions.push(event);
        } else if (event.type === 'turn.update' && event.state.status === 'paused') {
          paused = true;
          break;
        } else if (event.type === 'turn.done') {
          done = true;
          console.log(`\n\n[turn.done] status=${event.state.status}`);
          if (event.state.status === 'done' && event.state.output?.content) {
            const rawContent = event.state.output.content;
            finalMarkdown =
              typeof rawContent === 'string'
                ? rawContent
                : rawContent
                    .map(part => ('text' in part && typeof part.text === 'string' ? part.text : ''))
                    .filter(Boolean)
                    .join('\n');
          } else if (event.state.status === 'error') {
            console.error('Turn error:', event.state.message);
          }
        }
      }
      return { paused, done };
    };

    const initialStream = await client.sessions.createTurnStream(session.id, {
      input: [{ type: 'user.message', content: buildAlertPrompt(options.scenario) }],
    });
    let state = await handleStream(initialStream);

    while (state.paused && !state.done && turnId && lastEventId) {
      const userEvents: TrueForgeApi.TurnUserEventMessage[] = [];

      for (const pending of pendingApprovals) {
        for (const ref of pending.toolCalls) {
          const msg = events.get(ref.sourceEventId);
          if (msg?.type !== 'model.message') continue;
          const call = msg.toolCalls?.find(tc => tc.id === ref.id);
          if (!call) continue;
          const target = extractToolTargetAndArgs(call);
          const decision = await promptApproval(rl, target.tool, target.server, target.args, options);
          userEvents.push({
            type: 'user.tool_approval',
            threadId: pending.threadId,
            toolCallId: ref.id,
            approval: decision,
          });
        }
      }
      pendingApprovals = [];

      for (const pending of pendingQuestions) {
        for (const ref of pending.toolCalls) {
          const msg = events.get(ref.sourceEventId);
          const call = msg?.type === 'model.message' ? msg.toolCalls?.find(tc => tc.id === ref.id) : undefined;
          const answer = options.autoApprove
            ? 'Proceed with the safest verified remediation option.'
            : await rl.question(`Agent question (${call?.function.arguments ?? 'input needed'}): `);
          userEvents.push({
            type: 'user.tool_response',
            threadId: pending.threadId,
            toolCallId: ref.id,
            content: answer || 'Proceed.',
          });
        }
      }
      pendingQuestions = [];

      const resumed = await client.sessions.subscribeToTurn(
        session.id,
        turnId,
        { afterEventId: lastEventId },
        { timeoutInSeconds: 600 },
      );
      await client.sessions.createTurnEvents(session.id, turnId, { events: userEvents });
      state = await handleStream(resumed);
    }

    if (finalMarkdown) {
      const reportsDir = resolve(process.cwd(), '.aegisops', 'reports');
      mkdirSync(reportsDir, { recursive: true });
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const outPath = resolve(reportsDir, `incident-${options.scenario}-${stamp}.md`);
      writeFileSync(outPath, finalMarkdown, 'utf8');
      console.log(`\nSaved SRE Executive Brief -> ${outPath}`);
    }
  } finally {
    rl.close();
  }
}

main().catch(err => {
  console.error('AegisOps CLI runner failed:', err);
  process.exit(1);
});
