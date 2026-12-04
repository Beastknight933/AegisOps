import { useCallback, useEffect, useState } from 'react';
import { TrueForgeUI } from '@truefoundry/trueforge-ui';
import {
  Activity,
  AlertTriangle,
  Brain,
  CheckCircle2,
  Copy,
  GitCommit,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';

interface ProbeStatus {
  status: number;
  body: Record<string, unknown>;
}

interface ObsStateResponse {
  state: {
    metrics_503_fault: boolean;
    good_baseline_sha: string;
    buggy_head_sha: string;
    active_alert: {
      alert_id: string;
      severity: string;
      summary: string;
    };
    deployments: Array<{
      action: string;
      incident_id: string;
      commit_sha?: string;
      target_commit?: string;
      post_deploy_status: string;
      applied_at: string;
    }>;
  };
  health: {
    status: string;
    http_500_error_rate_pct: number;
    probes?: {
      b2c?: ProbeStatus;
      b2b_tax_exempt?: ProbeStatus;
    };
  };
  current_commit: string;
  log_bytes: number;
}

interface CommitEntry {
  sha: string;
  short_sha: string;
  author: string;
  message: string;
}

interface MemoryFact {
  uuid: string;
  fact: string;
  created_at: string;
}

const INITIAL_ALERT_PROMPT =
  'CRITICAL ALERT [ALT-PAY-500-0302]: HTTP 500 spike (14.8% > 10% threshold) on payment-service (/api/v1/invoices/calculate-tax). Investigate root cause across telemetry/logs and Git history, reproduce and verify a fix with pytest in the sandbox, compute blast radius, pause for human approval before applying any production mutation, and remember the verified incident root-cause signature in memory. End with a <2-minute SRE Executive Brief.';

const REPEAT_ALERT_PROMPT =
  'CRITICAL ALERT [ALT-PAY-500-0309]: Repeat HTTP 500 spike (14.8% > 10% threshold) on payment-service (/api/v1/invoices/calculate-tax). Check memory FIRST via memory_search to accelerate diagnosis, verify fix in sandbox, pause for approval before mutating production, and produce the <2-minute SRE Executive Brief.';

export default function App() {
  const [obsState, setObsState] = useState<ObsStateResponse | null>(null);
  const [commits, setCommits] = useState<CommitEntry[]>([]);
  const [memories, setMemories] = useState<MemoryFact[]>([]);
  const [agentMode, setAgentMode] = useState<'single' | 'library'>('single');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [copiedLabel, setCopiedLabel] = useState<string | null>(null);
  const [railOpen, setRailOpen] = useState(true);

  const refreshAll = useCallback(async () => {
    try {
      const [obsRes, gitRes, zepRes] = await Promise.all([
        fetch('/obs-api/api/state'),
        fetch('/git-api/api/commits'),
        fetch('/zep-api/api/memories'),
      ]);
      if (obsRes.ok) {
        setObsState((await obsRes.json()) as ObsStateResponse);
      }
      if (gitRes.ok) {
        const data = (await gitRes.json()) as { commits?: CommitEntry[] };
        setCommits(data.commits ?? []);
      }
      if (zepRes.ok) {
        const data = (await zepRes.json()) as { facts?: MemoryFact[] };
        setMemories(data.facts ?? []);
      }
    } catch {
      // ignore transient startup polling errors
    }
  }, []);

  useEffect(() => {
    void refreshAll();
    const timer = setInterval(() => {
      void refreshAll();
    }, 4000);
    return () => clearInterval(timer);
  }, [refreshAll]);

  const toggleMetrics503 = async () => {
    if (!obsState) return;
    setBusyAction('fault');
    try {
      await fetch('/obs-api/api/fault', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ metrics_503_fault: !obsState.state.metrics_503_fault }),
      });
      await refreshAll();
    } finally {
      setBusyAction(null);
    }
  };

  const resetDemoRepo = async () => {
    setBusyAction('reset');
    try {
      await fetch('/git-api/api/reset', { method: 'POST' });
      await refreshAll();
    } finally {
      setBusyAction(null);
    }
  };

  const clearMemories = async () => {
    setBusyAction('memory');
    try {
      await fetch('/zep-api/api/memories', { method: 'DELETE' });
      await refreshAll();
    } finally {
      setBusyAction(null);
    }
  };

  const copyPrompt = async (label: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedLabel(label);
    setTimeout(() => setCopiedLabel(null), 2000);
  };

  const healthy = obsState?.health?.status === 'HEALTHY';
  const b2bStatus = obsState?.health?.probes?.b2b_tax_exempt?.status;

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-slate-950 text-slate-100">
      {/* Top Bar */}
      <header className="flex h-12 shrink-0 items-center justify-between border-b border-slate-800 bg-slate-900/90 px-4">
        <div className="flex items-center gap-3">
          <ShieldAlert className="h-5 w-5 text-rose-400" />
          <span className="text-sm font-semibold tracking-wide text-white">
            AegisOps Command Center
          </span>
          <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
            Code Relay 5.0 · TrueForge UI SDK
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setAgentMode(m => (m === 'single' ? 'library' : 'single'))}
            className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            {agentMode === 'single' ? 'Switch to Full TrueForge Studio' : 'Pin aegisops-sre'}
          </button>
          <button
            type="button"
            onClick={() => setRailOpen(v => !v)}
            className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            {railOpen ? 'Hide Telemetry Rail' : 'Show Telemetry Rail'}
          </button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1 overflow-hidden">
        {/* Left SRE Telemetry & Demo Control Rail */}
        {railOpen && (
          <aside className="flex w-88 shrink-0 flex-col gap-3 overflow-y-auto border-r border-slate-800 bg-slate-900/60 p-3 text-xs">
            {/* Live Health Card */}
            <section className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="mb-2 flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-semibold text-slate-200">
                  <Activity className="h-4 w-4 text-sky-400" />
                  payment-service Live Probe
                </span>
                <button
                  type="button"
                  onClick={() => void refreshAll()}
                  className="text-slate-400 hover:text-white"
                  title="Refresh live state"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                </button>
              </div>

              {obsState ? (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span
                      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                        healthy
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {healthy ? (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      ) : (
                        <AlertTriangle className="h-3.5 w-3.5" />
                      )}
                      {obsState.health.status}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      HEAD: {obsState.current_commit}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 rounded bg-slate-900 p-2 text-[11px]">
                    <div>
                      <div className="text-slate-400">HTTP 500 Rate</div>
                      <div className={healthy ? 'font-semibold text-emerald-300' : 'font-semibold text-rose-300'}>
                        {obsState.health.http_500_error_rate_pct}%
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-400">B2B Exempt Probe</div>
                      <div className={b2bStatus === 200 ? 'font-semibold text-emerald-300' : 'font-semibold text-rose-300'}>
                        HTTP {b2bStatus ?? '—'}
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-slate-500">Connecting to observability-mcp (:8792)...</div>
              )}
            </section>

            {/* Fault & Sandbox Demo Controls */}
            <section className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 space-y-2">
              <div className="font-semibold text-slate-200">Demo Controls & Fault Injection</div>

              <button
                type="button"
                disabled={busyAction !== null || !obsState}
                onClick={() => void toggleMetrics503()}
                className={`flex w-full items-center justify-between rounded-md px-2.5 py-1.5 font-medium transition ${
                  obsState?.state.metrics_503_fault
                    ? 'border border-amber-500/40 bg-amber-500/15 text-amber-200'
                    : 'border border-slate-700 bg-slate-900 text-slate-300'
                }`}
              >
                <span>Metrics 503 Timeout Fault</span>
                <span>{obsState?.state.metrics_503_fault ? 'ON' : 'OFF'}</span>
              </button>

              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => void resetDemoRepo()}
                className="flex w-full items-center justify-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-medium text-slate-200 hover:bg-slate-800"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Reset Demo Repo to Buggy Commit 4
              </button>

              <div className="grid grid-cols-1 gap-1.5 pt-1">
                <button
                  type="button"
                  onClick={() => void copyPrompt('initial', INITIAL_ALERT_PROMPT)}
                  className="flex items-center justify-between rounded-md border border-sky-500/40 bg-sky-500/15 px-2.5 py-1.5 font-medium text-sky-200 hover:bg-sky-500/25"
                >
                  <span>Copy Initial 500 Alert Prompt</span>
                  <Copy className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => void copyPrompt('repeat', REPEAT_ALERT_PROMPT)}
                  className="flex items-center justify-between rounded-md border border-purple-500/40 bg-purple-500/15 px-2.5 py-1.5 font-medium text-purple-200 hover:bg-purple-500/25"
                >
                  <span>Copy Repeat Alert (Memory Demo)</span>
                  <Copy className="h-3.5 w-3.5" />
                </button>
                {copiedLabel && (
                  <div className="text-[11px] text-emerald-300">
                    Copied {copiedLabel} alert — paste into TrueForge chat!
                  </div>
                )}
              </div>
            </section>

            {/* Git Commit History */}
            <section className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="mb-2 flex items-center gap-1.5 font-semibold text-slate-200">
                <GitCommit className="h-4 w-4 text-emerald-400" />
                payment-service Git Log ({commits.length})
              </div>
              <div className="space-y-1.5">
                {commits.slice(0, 6).map(c => (
                  <div key={c.sha} className="rounded bg-slate-900/90 px-2 py-1.5">
                    <div className="flex items-center justify-between text-[10px] text-slate-400">
                      <span className="font-mono text-sky-300">{c.short_sha}</span>
                      <span>{c.author}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-200">{c.message}</div>
                  </div>
                ))}
              </div>
            </section>

            {/* Cross-Run Zep Memory */}
            <section className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="mb-2 flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-semibold text-slate-200">
                  <Brain className="h-4 w-4 text-purple-400" />
                  Cross-Run Memory ({memories.length})
                </span>
                <button
                  type="button"
                  disabled={busyAction !== null}
                  onClick={() => void clearMemories()}
                  className="text-slate-400 hover:text-rose-300"
                  title="Clear local Zep memory"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
              {memories.length === 0 ? (
                <div className="text-[11px] text-slate-500">
                  No stored incident signatures yet. Resolve Run 1 to persist memory.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {memories.map(m => (
                    <div key={m.uuid} className="rounded bg-slate-900/90 px-2 py-1.5 text-[11px] text-slate-200">
                      {m.fact}
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Deployment Audit Log */}
            {obsState?.state.deployments && obsState.state.deployments.length > 0 && (
              <section className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3">
                <div className="mb-2 font-semibold text-emerald-200">
                  Verified Deployments ({obsState.state.deployments.length})
                </div>
                <div className="space-y-1.5">
                  {obsState.state.deployments.map((d, idx) => (
                    <div key={`${d.incident_id}-${idx}`} className="rounded bg-slate-900/90 px-2 py-1.5 text-[11px]">
                      <div className="font-mono text-emerald-300">{d.action}</div>
                      <div className="text-slate-300">
                        {d.incident_id} · {(d.commit_sha || d.target_commit || '').slice(0, 8)} → {d.post_deploy_status}
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </aside>
        )}

        {/* Right Main Stage: Embedded @truefoundry/trueforge-ui */}
        <main className="min-w-0 flex-1 bg-slate-950">
          <TrueForgeUI
            key={agentMode}
            server={{
              type: 'trueforge',
              baseUrl: window.location.origin,
            }}
            layout="sidebar"
            agentConfig={
              agentMode === 'single'
                ? { mode: 'SingleAgent', name: 'aegisops-sre' }
                : { mode: 'AgentLibraryWithComposer' }
            }
            theme={{
              preset: 'trueforge',
              mode: 'dark',
              brand: {
                mode: 'icon-title',
                name: 'AegisOps SRE',
              },
            }}
          />
        </main>
      </div>
    </div>
  );
}
