import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bot,
  FileCheck2,
  KeyRound,
  Lock,
  LockOpen,
  Power,
  RefreshCw,
  Server,
  ShieldAlert,
} from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type { StatusResponse } from "../api/types.ts";
import { ConfirmDialog } from "../components/ConfirmDialog.tsx";
import { CopyButton } from "../components/CopyButton.tsx";
import { HowtoSearchPanel } from "../components/HowtoSearchPanel.tsx";

export interface DashboardViewProps {
  client: SealMuxClient;
  status?: StatusResponse | null;
  loading?: boolean;
  error?: string | null;
  onStatusRefresh?: () => Promise<void>;
  onKillSwitchChanged?: (active: boolean) => void;
}

const POLL_INTERVAL_MS = 5000;

export function DashboardView({
  client,
  status: controlledStatus,
  loading: controlledLoading,
  error: controlledError,
  onStatusRefresh,
  onKillSwitchChanged,
}: DashboardViewProps) {
  const isControlled = controlledStatus !== undefined;

  const [internalStatus, setInternalStatus] = useState<StatusResponse | null>(null);
  const [internalLoading, setInternalLoading] = useState<boolean>(!isControlled);
  const [internalError, setInternalError] = useState<string | null>(null);

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [killSwitchBusy, setKillSwitchBusy] = useState(false);
  const [killSwitchError, setKillSwitchError] = useState<string | null>(null);

  const fetchStatus = useCallback(async () => {
    try {
      const next = await client.getStatus();
      setInternalStatus(next);
      setInternalError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setInternalError(`${err.code}: ${err.message}`);
      } else {
        setInternalError("Failed to fetch daemon status.");
      }
    } finally {
      setInternalLoading(false);
    }
  }, [client]);

  useEffect(() => {
    if (isControlled) {
      return;
    }
    let mounted = true;
    const run = async () => {
      if (!mounted) {
        return;
      }
      await fetchStatus();
    };
    void run();
    const timer = window.setInterval(() => {
      void run();
    }, POLL_INTERVAL_MS);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, [isControlled, fetchStatus]);

  const status = isControlled ? controlledStatus : internalStatus;
  const loading = isControlled ? (controlledLoading ?? false) : internalLoading;
  const error = isControlled ? (controlledError ?? null) : internalError;

  const handleRefresh = async () => {
    if (onStatusRefresh) {
      await onStatusRefresh();
    } else {
      await fetchStatus();
    }
  };

  const handleConfirmKillSwitch = async () => {
    if (!status) {
      return;
    }
    const targetActive = !status.kill_switch.active;
    setKillSwitchBusy(true);
    setKillSwitchError(null);
    try {
      const res = await client.setKillSwitch(targetActive);
      if (isControlled) {
        onKillSwitchChanged?.(res.active);
      } else {
        setInternalStatus((prev) =>
          prev ? { ...prev, kill_switch: { active: res.active } } : prev,
        );
      }
      setConfirmOpen(false);
    } catch (err) {
      if (err instanceof ApiError) {
        setKillSwitchError(`${err.code}: ${err.message}`);
      } else {
        setKillSwitchError("Unable to update kill-switch state.");
      }
    } finally {
      setKillSwitchBusy(false);
    }
  };

  if (loading && !status) {
    return (
      <section aria-label="Dashboard loading" className="space-y-6">
        <div className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel p-5">
          <p className="text-sm text-vault-muted">
            Reading vault telemetry from SealMux daemon...
          </p>
          <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4" aria-hidden="true">
            <div className="h-24 animate-pulse rounded-md border border-vault-hairline bg-vault-recess" />
            <div className="h-24 animate-pulse rounded-md border border-vault-hairline bg-vault-recess" />
            <div className="h-24 animate-pulse rounded-md border border-vault-hairline bg-vault-recess" />
            <div className="h-24 animate-pulse rounded-md border border-vault-hairline bg-vault-recess" />
          </div>
        </div>
      </section>
    );
  }

  if (error && !status) {
    return (
      <section aria-label="Dashboard error" className="space-y-4">
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-signal-amber/45 bg-amber-950/30 p-5 text-sm text-vault-ink"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => void handleRefresh()}
            className="tactile-btn rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60"
          >
            Retry
          </button>
        </div>
      </section>
    );
  }

  if (!status) {
    return null;
  }

  const killSwitchActive = status.kill_switch.active;
  const agentRatio =
    status.agents.total > 0
      ? Math.round((status.agents.connected / status.agents.total) * 100)
      : 0;
  const sessionRatio =
    status.sessions.total > 0
      ? Math.round((status.sessions.healthy / status.sessions.total) * 100)
      : 100;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-vault-ink sm:text-2xl">
            Control Room Overview
          </h1>
          <p className="mt-1 max-w-[65ch] text-sm text-vault-muted">
            Local broker status, cryptographic vault telemetry, and emergency cutoff. Polling every 5s.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <span className="rounded border border-vault-hairline bg-vault-recess px-2.5 py-1 font-mono text-xs tabular-nums text-vault-muted">
            v{status.version}
          </span>
          <button
            type="button"
            onClick={() => void handleRefresh()}
            className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded-md border border-signal-amber/45 bg-amber-950/30 px-4 py-2.5 text-xs text-signal-amber"
        >
          Status poll warning: {error}
        </div>
      ) : null}

      {/* Emergency Kill-Switch Console */}
      <section
        aria-label="Emergency Kill-Switch"
        className={`surface-panel rounded-lg border border-l-4 p-5 transition-colors ${
          killSwitchActive
            ? "hazard-rail border-signal-deny border-l-signal-deny bg-red-950/40"
            : "border-vault-hairline-strong border-l-signal-ok bg-vault-panel"
        }`}
      >
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3.5">
            <div
              className={`mt-0.5 rounded-md border p-2.5 ${
                killSwitchActive
                  ? "border-signal-deny/60 bg-red-950/80 text-signal-deny-text"
                  : "border-vault-hairline-strong bg-vault-recess text-signal-ok"
              }`}
            >
              {killSwitchActive ? (
                <ShieldAlert className="h-5 w-5" aria-hidden="true" />
              ) : (
                <Power className="h-5 w-5" aria-hidden="true" />
              )}
            </div>
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="text-base font-semibold tracking-tight text-vault-ink">
                  Emergency Kill-Switch
                </h2>
                <span
                  className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-xs font-semibold ${
                    killSwitchActive
                      ? "border-signal-deny/70 bg-signal-deny-solid text-white"
                      : "border-signal-ok/40 bg-emerald-950/45 text-signal-ok"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      killSwitchActive ? "animate-pulse bg-white" : "bg-signal-ok"
                    }`}
                    aria-hidden="true"
                  />
                  {killSwitchActive ? "ENGAGED" : "STANDBY"}
                </span>
              </div>
              <p className="max-w-[65ch] text-sm text-vault-muted">
                {killSwitchActive
                  ? "All credential injections via MCP and HTTP proxy are immediately blocked until you resume vault access."
                  : "Broker is currently serving scoped credential handles within Domain-Lock policies."}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => {
              setKillSwitchError(null);
              setConfirmOpen(true);
            }}
            className={`tactile-btn shrink-0 rounded-md border px-4 py-2.5 text-sm font-semibold ${
              killSwitchActive
                ? "border-signal-amber bg-signal-amber text-vault-recess hover:bg-signal-amber-hover"
                : "border-red-500/70 bg-signal-deny-solid text-white hover:bg-red-600"
            }`}
          >
            {killSwitchActive ? "Resume Vault Access" : "Engage Kill-Switch"}
          </button>
        </div>
      </section>

      {/* Core Telemetry Cards (Asymmetric Cockpit Grid) */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-12">
        <article className="surface-panel flex flex-col justify-between rounded-lg border border-vault-hairline border-t-2 border-t-signal-ok/55 bg-vault-panel p-4 xl:col-span-4">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-vault-muted">Vault State</span>
              {status.vault.unlocked ? (
                <LockOpen className="h-4 w-4 text-signal-ok" aria-hidden="true" />
              ) : (
                <Lock className="h-4 w-4 text-signal-amber" aria-hidden="true" />
              )}
            </div>
            <p className="mt-2 text-lg font-semibold tracking-tight text-vault-ink">
              {status.vault.unlocked ? "Unlocked" : "Sealed"}
            </p>
            <dl className="mt-3 space-y-1.5 border-t border-vault-hairline pt-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-vault-dim">Cipher</dt>
                <dd className="font-mono text-vault-ink">{status.vault.cipher_mode}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-vault-dim">Unsealer</dt>
                <dd className="font-mono text-vault-ink">{status.vault.unsealer}</dd>
              </div>
            </dl>
          </div>
          <p className="surface-recess mt-3 truncate rounded border border-vault-hairline bg-vault-recess px-2.5 py-1.5 font-mono text-[11px] text-vault-muted" title={status.vault.path}>
            {status.vault.path}
          </p>
        </article>

        <article className="surface-panel flex flex-col justify-between rounded-lg border border-vault-hairline border-t-2 border-t-signal-amber/55 bg-vault-panel p-4 xl:col-span-2">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-vault-muted">Credentials</span>
              <KeyRound className="h-4 w-4 text-signal-amber" aria-hidden="true" />
            </div>
            <p className="mt-2 font-mono text-3xl font-semibold tabular-nums text-vault-ink">
              {status.vault.credentials_count}
            </p>
          </div>
          <p className="mt-3 border-t border-vault-hairline pt-3 text-xs text-vault-dim">
            Zero-exposure handles sealed in vault
          </p>
        </article>

        <article className="surface-panel flex flex-col justify-between rounded-lg border border-vault-hairline border-t-2 border-t-signal-amber/55 bg-vault-panel p-4 xl:col-span-3">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-vault-muted">AI Agents</span>
              <Bot className="h-4 w-4 text-signal-amber" aria-hidden="true" />
            </div>
            <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-vault-ink">
              {status.agents.connected}
              <span className="text-sm font-normal text-vault-muted">
                {" "}
                / {status.agents.total} connected
              </span>
            </p>
            <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-vault-recess" aria-hidden="true">
              <div
                className="h-full rounded-full bg-signal-amber transition-all"
                style={{ width: `${agentRatio}%` }}
              />
            </div>
          </div>
          <dl className="mt-3 space-y-1.5 border-t border-vault-hairline pt-3 text-xs">
            <div className="flex items-center justify-between">
              <dt className="text-vault-dim">Detected on host</dt>
              <dd className="font-mono tabular-nums text-vault-ink">
                {status.agents.detected}
              </dd>
            </div>
          </dl>
        </article>

        <article className="surface-panel flex flex-col justify-between rounded-lg border border-vault-hairline border-t-2 border-t-signal-ok/55 bg-vault-panel p-4 xl:col-span-3">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-vault-muted">Sessions & Audit</span>
              <Activity className="h-4 w-4 text-signal-ok" aria-hidden="true" />
            </div>
            <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-vault-ink">
              {status.sessions.healthy}
              <span className="text-sm font-normal text-vault-muted">
                {" "}
                / {status.sessions.total} healthy
              </span>
            </p>
            <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-vault-recess" aria-hidden="true">
              <div
                className="h-full rounded-full bg-signal-ok transition-all"
                style={{ width: `${sessionRatio}%` }}
              />
            </div>
          </div>
          <dl className="mt-3 space-y-1.5 border-t border-vault-hairline pt-3 text-xs">
            <div className="flex items-center justify-between">
              <dt className="text-vault-dim">Expiring / Needs human</dt>
              <dd className="font-mono tabular-nums text-signal-amber">
                {status.sessions.expiring} / {status.sessions.needs_human}
              </dd>
            </div>
            <div className="flex items-center justify-between">
              <dt className="text-vault-dim">Audit chain</dt>
              <dd
                className={`inline-flex items-center gap-1 font-mono tabular-nums ${
                  status.audit.chain_valid ? "text-signal-ok" : "text-signal-deny-text"
                }`}
              >
                <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
                {status.audit.chain_valid
                  ? `Valid (${status.audit.entries})`
                  : `Invalid (${status.audit.entries})`}
              </dd>
            </div>
          </dl>
        </article>
      </div>

      {/* Local Endpoints */}
      <section
        aria-label="Local Broker Endpoints"
        className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel p-5"
      >
        <div className="mb-4 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-signal-amber" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-vault-ink">
              Broker Endpoints & Trust Material
            </h2>
          </div>
          <span className="rounded border border-vault-hairline bg-vault-recess px-2 py-0.5 font-mono text-[11px] text-vault-dim">
            127.0.0.1 loopback only
          </span>
        </div>

        <dl className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          <div className="surface-recess rounded-md border border-vault-hairline bg-vault-recess p-3.5">
            <dt className="text-xs font-medium text-vault-muted">MCP Server URL</dt>
            <dd className="mt-2 flex items-center justify-between gap-2">
              <code className="min-w-0 break-all font-mono text-xs text-vault-ink">
                {status.endpoints.mcp_url}
              </code>
              <CopyButton value={status.endpoints.mcp_url} ariaLabel="Copy MCP URL" />
            </dd>
          </div>

          <div className="surface-recess rounded-md border border-vault-hairline bg-vault-recess p-3.5">
            <dt className="text-xs font-medium text-vault-muted">HTTP Proxy URL</dt>
            <dd className="mt-2 flex items-center justify-between gap-2">
              <code className="min-w-0 break-all font-mono text-xs text-vault-ink">
                {status.endpoints.proxy_url}
              </code>
              <CopyButton value={status.endpoints.proxy_url} ariaLabel="Copy Proxy URL" />
            </dd>
          </div>

          <div className="surface-recess rounded-md border border-vault-hairline bg-vault-recess p-3.5">
            <dt className="text-xs font-medium text-vault-muted">Root CA Path</dt>
            <dd className="mt-2 flex items-center justify-between gap-2">
              <code className="min-w-0 break-all font-mono text-xs text-vault-ink">
                {status.endpoints.ca_path}
              </code>
              <CopyButton value={status.endpoints.ca_path} ariaLabel="Copy CA Path" />
            </dd>
          </div>
        </dl>
      </section>

      <HowtoSearchPanel client={client} />

      <ConfirmDialog
        open={confirmOpen}
        onClose={() => {
          if (!killSwitchBusy) {
            setConfirmOpen(false);
          }
        }}
        onConfirm={handleConfirmKillSwitch}
        title={
          killSwitchActive
            ? "Confirm Vault Access Resume"
            : "Confirm Emergency Kill-Switch"
        }
        description={
          killSwitchActive
            ? "Resuming vault access re-enables scoped credential injection for connected AI agents and proxy sessions."
            : "Engaging the Emergency Kill-Switch immediately cuts off all credential injection across MCP tools and the HTTP proxy."
        }
        confirmLabel={killSwitchActive ? "Confirm Resume" : "Confirm Kill-Switch"}
        tone={killSwitchActive ? "amber" : "critical"}
        busy={killSwitchBusy}
        error={killSwitchError}
      />
    </div>
  );
}
