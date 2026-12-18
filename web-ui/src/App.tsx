import { useCallback, useEffect, useRef, useState } from "react";
import {
  Bot,
  Clock,
  Inbox,
  KeyRound,
  LayoutDashboard,
  Lock,
  RefreshCw,
  ScrollText,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { ApiError, SealMuxClient } from "./api/client.ts";
import type { SessionResponse, StatusResponse } from "./api/types.ts";
import { CopyButton } from "./components/CopyButton.tsx";
import { AgentsView } from "./views/AgentsView.tsx";
import { AuditView } from "./views/AuditView.tsx";
import { CredentialsView } from "./views/CredentialsView.tsx";
import { DashboardView } from "./views/DashboardView.tsx";
import { RequestsView } from "./views/RequestsView.tsx";
import { SessionsView } from "./views/SessionsView.tsx";

export type NavTab =
  | "dashboard"
  | "credentials"
  | "requests"
  | "agents"
  | "sessions"
  | "audit";
type AuthState = "bootstrapping" | "authenticated" | "locked";

export interface AppProps {
  client?: SealMuxClient;
  initialTab?: NavTab;
}

const NAV_ITEMS: { id: NavTab; label: string; icon: typeof LayoutDashboard }[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "credentials", label: "Credentials", icon: KeyRound },
  { id: "requests", label: "Requests", icon: Inbox },
  { id: "agents", label: "AI Agents", icon: Bot },
  { id: "sessions", label: "Sessions", icon: Clock },
  { id: "audit", label: "Audit Log", icon: ScrollText },
];

const STATUS_POLL_MS = 5000;

export function App({ client: injectedClient, initialTab = "dashboard" }: AppProps) {
  const [authState, setAuthState] = useState<AuthState>("bootstrapping");
  const [authError, setAuthError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>(initialTab);

  const [defaultClient] = useState(
    () =>
      new SealMuxClient({
        onUnauthorized: (err) => {
          setAuthError(err.message);
          setAuthState("locked");
        },
      }),
  );
  const client = injectedClient ?? defaultClient;

  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [statusError, setStatusError] = useState<string | null>(null);

  const bootstrapPromiseRef = useRef<Promise<SessionResponse> | null>(null);

  const runBootstrap = useCallback(async () => {
    if (!bootstrapPromiseRef.current) {
      bootstrapPromiseRef.current = client.bootstrapOrCheckSession();
    }
    try {
      await bootstrapPromiseRef.current;
      setAuthError(null);
      setAuthState("authenticated");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthError(err.message);
        setAuthState("locked");
      } else if (err instanceof ApiError) {
        setAuthError(`${err.code}: ${err.message}`);
        setAuthState("locked");
      } else {
        setAuthError("Unable to reach SealMux daemon.");
        setAuthState("locked");
      }
    }
  }, [client]);

  useEffect(() => {
    let active = true;
    const init = async () => {
      if (!active) {
        return;
      }
      await runBootstrap();
    };
    void init();
    return () => {
      active = false;
    };
  }, [runBootstrap]);

  const refreshStatus = useCallback(async () => {
    try {
      const next = await client.getStatus();
      setStatus(next);
      setStatusError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthError(err.message);
        setAuthState("locked");
        return;
      }
      setStatusError(
        err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : "Failed to poll daemon status.",
      );
    } finally {
      setStatusLoading(false);
    }
  }, [client]);

  useEffect(() => {
    if (authState !== "authenticated") {
      return;
    }
    setStatusLoading(true);
    void refreshStatus();
    const pollIfVisible = () => {
      if (!document.hidden) {
        void refreshStatus();
      }
    };
    const timer = window.setInterval(pollIfVisible, STATUS_POLL_MS);
    document.addEventListener("visibilitychange", pollIfVisible);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", pollIfVisible);
    };
  }, [authState, refreshStatus]);

  const handleRetrySessionCheck = async () => {
    setAuthState("bootstrapping");
    setAuthError(null);
    bootstrapPromiseRef.current = client.getSession();
    await runBootstrap();
  };

  if (authState === "bootstrapping") {
    return (
      <main className="bg-vault-grid flex min-h-[100dvh] items-center justify-center p-4">
        <div className="surface-panel w-full max-w-md rounded-lg border border-vault-hairline-strong border-t-2 border-t-signal-amber/60 bg-vault-panel p-6">
          <div className="flex items-center gap-3">
            <div className="rounded-md border border-signal-amber/40 bg-signal-amber/10 p-2.5 text-signal-amber">
              <Shield className="h-6 w-6" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-base font-semibold tracking-tight text-vault-ink">
                SealMux Control Center
              </h1>
              <p className="mt-0.5 text-sm text-vault-muted">
                Authenticating operator session...
              </p>
            </div>
          </div>
          <div className="mt-5 space-y-2.5" aria-hidden="true">
            <div className="h-2.5 w-3/4 animate-pulse rounded bg-vault-elevated" />
            <div className="h-2.5 w-1/2 animate-pulse rounded bg-vault-elevated" />
          </div>
        </div>
      </main>
    );
  }

  if (authState === "locked") {
    return (
      <main className="bg-vault-grid flex min-h-[100dvh] items-center justify-center p-4">
        <section
          aria-label="Session Locked"
          className="surface-panel w-full max-w-lg rounded-lg border border-vault-hairline-strong border-t-2 border-t-signal-amber/70 bg-vault-panel p-6"
        >
          <div className="flex items-start gap-3.5">
            <div className="rounded-md border border-signal-amber/40 bg-amber-950/35 p-2.5 text-signal-amber">
              <Lock className="h-6 w-6" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-vault-ink">
                Control Center Locked
              </h1>
              <p className="mt-1 text-sm leading-relaxed text-vault-muted">
                No valid local session cookie is active. Run <code className="font-mono text-signal-amber">sealmux ui</code> in your terminal to mint a fresh one-time bootstrap URL.
              </p>
            </div>
          </div>

          {authError ? (
            <div
              role="alert"
              className="surface-recess mt-4 rounded-md border border-vault-hairline-strong bg-vault-recess px-3.5 py-2.5 font-mono text-xs text-vault-muted"
            >
              {authError}
            </div>
          ) : null}

          <div className="surface-recess mt-4 flex items-center justify-between gap-2 rounded-md border border-vault-hairline bg-vault-recess px-3.5 py-2.5">
            <div className="flex items-center gap-2 font-mono text-sm text-vault-ink">
              <Terminal className="h-4 w-4 text-signal-amber" aria-hidden="true" />
              <code>sealmux ui</code>
            </div>
            <CopyButton value="sealmux ui" ariaLabel="Copy sealmux ui command" />
          </div>

          <div className="mt-5 flex justify-end">
            <button
              type="button"
              onClick={() => void handleRetrySessionCheck()}
              className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-4 py-2 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Check Existing Session
            </button>
          </div>
        </section>
      </main>
    );
  }

  const killSwitchEngaged = status?.kill_switch.active ?? false;
  const agentTotal = status?.agents.total ?? 8;
  const agentConnected = status?.agents.connected ?? 0;
  const agentPct = agentTotal > 0 ? Math.round((agentConnected / agentTotal) * 100) : 0;

  return (
    <div className="bg-vault-grid min-h-[100dvh] text-vault-ink">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-signal-amber focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-vault-recess"
      >
        Skip to main content
      </a>

      {killSwitchEngaged ? (
        <div
          role="alert"
          className="hazard-rail border-b border-red-500/80 bg-signal-deny-solid px-4 py-2.5 text-white"
        >
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 text-xs font-semibold">
            <span className="inline-flex items-center gap-2">
              <span className="h-2 w-2 animate-pulse rounded-full bg-white" aria-hidden="true" />
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
              EMERGENCY KILL-SWITCH ENGAGED — All agent credential injections are suspended.
            </span>
            {activeTab !== "dashboard" ? (
              <button
                type="button"
                onClick={() => setActiveTab("dashboard")}
                className="tactile-btn rounded border border-white/40 bg-red-950/60 px-2.5 py-1 text-xs font-medium text-white hover:bg-red-950/90"
              >
                Open Kill-Switch
              </button>
            ) : null}
          </div>
        </div>
      ) : null}

      <div className="mx-auto flex max-w-7xl flex-col lg:flex-row">
        {/* Sidebar / Mobile Header */}
        <aside className="border-b border-vault-hairline bg-vault-panel/95 backdrop-blur-xs lg:sticky lg:top-0 lg:flex lg:min-h-[100dvh] lg:w-68 lg:shrink-0 lg:flex-col lg:justify-between lg:border-r lg:border-b-0">
          <div className="p-4">
            <div className="flex items-center justify-between gap-3 border-b border-vault-hairline pb-4">
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-md border border-signal-amber/45 bg-signal-amber/12 text-signal-amber">
                  <Shield className="h-5 w-5" aria-hidden="true" />
                </div>
                <div>
                  <span className="block text-sm font-semibold tracking-tight text-vault-ink">
                    SealMux
                  </span>
                  <span className="block font-mono text-[11px] text-vault-muted">
                    Zero-Exposure Broker
                  </span>
                </div>
              </div>
              {status ? (
                <span className="rounded border border-vault-hairline-strong bg-vault-recess px-2 py-0.5 font-mono text-[11px] text-vault-muted lg:hidden">
                  v{status.version}
                </span>
              ) : null}
            </div>

            <nav aria-label="Control Room Navigation" className="mt-4">
              <ul className="flex flex-wrap gap-1.5 lg:flex-col lg:gap-1">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        aria-current={active ? "page" : undefined}
                        onClick={() => setActiveTab(item.id)}
                        className={`tactile-btn flex w-full items-center gap-2.5 rounded-md border px-3 py-2 text-left text-xs font-medium sm:text-sm ${
                          active
                            ? "border-signal-amber/45 border-l-2 border-l-signal-amber bg-signal-amber/12 text-signal-amber"
                            : "border-transparent text-vault-muted hover:border-vault-hairline hover:bg-vault-elevated hover:text-vault-ink"
                        }`}
                      >
                        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span>{item.label}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </nav>
          </div>

          {status ? (
            <div className="hidden p-4 lg:block">
              <div className="surface-recess space-y-2.5 rounded-md border border-vault-hairline bg-vault-recess p-3.5 text-xs">
                <div className="flex items-center justify-between border-b border-vault-hairline pb-2">
                  <span className="font-mono text-[11px] text-vault-muted">
                    v{status.version}
                  </span>
                  <span className="truncate font-mono text-[11px] text-vault-dim" title={status.vault.cipher_mode}>
                    {status.vault.cipher_mode}
                  </span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-vault-dim">Vault</span>
                  <span
                    className={`inline-flex items-center gap-1.5 font-mono ${
                      status.vault.unlocked ? "text-signal-ok" : "text-signal-amber"
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        status.vault.unlocked ? "bg-signal-ok" : "bg-signal-amber"
                      }`}
                      aria-hidden="true"
                    />
                    {status.vault.unlocked ? "unlocked" : "sealed"}
                  </span>
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-vault-dim">Agents</span>
                    <span className="font-mono tabular-nums text-vault-ink">
                      {agentConnected}/{agentTotal}
                    </span>
                  </div>
                  <div className="h-1 w-full overflow-hidden rounded-full bg-vault-hairline">
                    <div
                      className="h-full rounded-full bg-signal-amber transition-all"
                      style={{ width: `${agentPct}%` }}
                    />
                  </div>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-vault-dim">Audit Chain</span>
                  <span
                    className={`inline-flex items-center gap-1 font-mono ${
                      status.audit.chain_valid ? "text-signal-ok" : "text-signal-deny-text"
                    }`}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    {status.audit.chain_valid ? "valid" : "invalid"}
                  </span>
                </div>
              </div>
            </div>
          ) : null}
        </aside>

        {/* Main Workspace */}
        <main id="main-content" className="min-w-0 flex-1 p-4 sm:p-6 lg:p-8">
          {activeTab === "dashboard" ? (
            <DashboardView
              client={client}
              status={status}
              loading={statusLoading}
              error={statusError}
              onStatusRefresh={refreshStatus}
              onKillSwitchChanged={(active) => {
                setStatus((prev) =>
                  prev ? { ...prev, kill_switch: { active } } : prev,
                );
                void refreshStatus();
              }}
            />
          ) : null}

          {activeTab === "credentials" ? (
            <CredentialsView
              client={client}
              onCredentialsChanged={() => void refreshStatus()}
            />
          ) : null}

          {activeTab === "requests" ? (
            <RequestsView
              client={client}
              onRequestsChanged={() => void refreshStatus()}
            />
          ) : null}

          {activeTab === "agents" ? (
            <AgentsView
              client={client}
              onAgentsChanged={() => void refreshStatus()}
            />
          ) : null}

          {activeTab === "sessions" ? (
            <SessionsView
              client={client}
              onSessionsChanged={() => void refreshStatus()}
            />
          ) : null}

          {activeTab === "audit" ? (
            <AuditView
              client={client}
              onAuditVerified={() => void refreshStatus()}
            />
          ) : null}
        </main>
      </div>
    </div>
  );
}

export default App;
