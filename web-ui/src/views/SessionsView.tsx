import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Camera,
  Clock,
  HeartPulse,
  RefreshCw,
  Wrench,
} from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type { SessionInfo } from "../api/types.ts";
import { DomainLockEditor } from "../components/DomainLockEditor.tsx";
import { KindBadge, SessionStatusBadge } from "../components/StatusBadge.tsx";
import { validateDomainPattern } from "../lib/domain.ts";
import {
  formatRelativeTime,
  formatTimestamp,
  formatTtlCountdown,
} from "../lib/time.ts";

export interface SessionsViewProps {
  client: SealMuxClient;
  onSessionsChanged?: () => void;
}

export function SessionsView({ client, onSessionsChanged }: SessionsViewProps) {
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const [busyHandle, setBusyHandle] = useState<string | null>(null);
  const [heartbeatDrafts, setHeartbeatDrafts] = useState<Record<string, string>>({});

  // Capture form state
  const [captureHandle, setCaptureHandle] = useState("");
  const [captureUrl, setCaptureUrl] = useState("");
  const [captureRecipe, setCaptureRecipe] = useState("");
  const [captureDomains, setCaptureDomains] = useState<string[]>([]);
  const [capturePendingDomain, setCapturePendingDomain] = useState("");
  const [captureDomainError, setCaptureDomainError] = useState<string | null>(null);
  const [captureBusy, setCaptureBusy] = useState(false);
  const [captureStatus, setCaptureStatus] = useState<string | null>(null);
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [sidecarUnavailableMsg, setSidecarUnavailableMsg] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    try {
      const list = await client.listSessions();
      setSessions(list);
      setHeartbeatDrafts((prev) => {
        const next: Record<string, string> = { ...prev };
        for (const item of list) {
          if (next[item.handle] === undefined) {
            next[item.handle] = String(item.heartbeat_interval_secs);
          }
        }
        return next;
      });
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Failed to fetch sessions.");
      }
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  // 1-second TTL ticker
  useEffect(() => {
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const handleRefreshSession = async (handle: string) => {
    setBusyHandle(handle);
    setError(null);
    try {
      const updated = await client.refreshSession(handle);
      setSessions((prev) =>
        prev.map((item) => (item.handle === handle ? updated : item)),
      );
      onSessionsChanged?.();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : `Failed to refresh session "${handle}".`,
      );
    } finally {
      setBusyHandle(null);
    }
  };

  const handleSaveHeartbeat = async (handle: string, currentInterval: number) => {
    const raw = heartbeatDrafts[handle] ?? String(currentInterval);
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed < 0) {
      setError("Keep-Alive interval must be a non-negative integer (seconds).");
      return;
    }

    setBusyHandle(handle);
    setError(null);
    try {
      const updated = await client.setSessionHeartbeat(handle, parsed);
      setSessions((prev) =>
        prev.map((item) => (item.handle === handle ? updated : item)),
      );
      setHeartbeatDrafts((prev) => ({
        ...prev,
        [handle]: String(updated.heartbeat_interval_secs),
      }));
      onSessionsChanged?.();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : `Failed to update Keep-Alive for "${handle}".`,
      );
    } finally {
      setBusyHandle(null);
    }
  };

  const handleCaptureSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setCaptureStatus(null);
    setCaptureError(null);
    setSidecarUnavailableMsg(null);
    setCaptureDomainError(null);

    const handle = captureHandle.trim();
    const url = captureUrl.trim();
    if (!handle || !url) {
      setCaptureError("Handle and target login URL are required.");
      return;
    }

    let finalDomains = captureDomains;
    if (capturePendingDomain.trim().length > 0) {
      const check = validateDomainPattern(capturePendingDomain);
      if (!check.valid) {
        setCaptureDomainError(check.error);
        return;
      }
      if (!finalDomains.includes(check.normalized)) {
        finalDomains = [...finalDomains, check.normalized];
        setCaptureDomains(finalDomains);
        setCapturePendingDomain("");
      }
    }

    setCaptureBusy(true);
    try {
      const res = await client.captureSession({
        handle,
        url,
        ...(captureRecipe.trim() ? { recipe: captureRecipe.trim() } : {}),
        ...(finalDomains.length > 0 ? { allowed_domains: finalDomains } : {}),
      });
      setCaptureStatus(
        res.started
          ? `Browser capture session started for "${res.handle}". Complete login in the Chromium window.`
          : `Capture request acknowledged for "${res.handle}".`,
      );
      await loadSessions();
      onSessionsChanged?.();
    } catch (err) {
      if (
        err instanceof ApiError &&
        (err.status === 424 || err.code === "sidecar_unavailable")
      ) {
        setSidecarUnavailableMsg(err.message);
      } else if (err instanceof ApiError) {
        setCaptureError(`${err.code}: ${err.message}`);
      } else {
        setCaptureError("Failed to start browser session capture.");
      }
    } finally {
      setCaptureBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-vault-ink sm:text-2xl">
            Sessions & Browser Vault
          </h1>
          <p className="mt-1 max-w-[65ch] text-sm text-vault-muted">
            Monitor live OAuth & web session TTLs, keep-alive heartbeats, and automated self-healer state.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadSessions()}
          className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-2 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded-md border border-signal-amber/50 bg-amber-950/35 px-4 py-2.5 text-xs text-signal-amber"
        >
          {error}
        </div>
      ) : null}

      {/* Sessions List */}
      <section aria-label="Managed Sessions" className="space-y-3">
        {loading ? (
          <div className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel p-6">
            <p className="text-sm text-vault-muted">Loading active vault sessions...</p>
            <div className="mt-3 h-20 animate-pulse rounded bg-vault-recess" aria-hidden="true" />
          </div>
        ) : sessions.length === 0 ? (
          <div className="surface-panel flex flex-col items-center justify-center rounded-lg border border-vault-hairline bg-vault-panel px-6 py-10 text-center">
            <div className="rounded-md border border-vault-hairline-strong bg-vault-recess p-3 text-signal-amber">
              <Clock className="h-5 w-5" aria-hidden="true" />
            </div>
            <p className="mt-3 text-sm text-vault-muted">
              No renewable OAuth or browser sessions registered yet.
            </p>
          </div>
        ) : (
          sessions.map((session) => {
            const ttl = formatTtlCountdown(session.expires_at, nowMs);
            const isBusy = busyHandle === session.handle;
            const intervalDraft =
              heartbeatDrafts[session.handle] ??
              String(session.heartbeat_interval_secs);

            const ttlClass =
              ttl.state === "expired" || ttl.state === "expiring"
                ? "text-signal-amber"
                : ttl.state === "healthy"
                  ? "text-signal-ok"
                  : "text-vault-muted";

            const cardBorder =
              session.needs_human || session.status === "needs_human"
                ? "border-signal-amber border-l-4 border-l-signal-amber"
                : session.status === "active"
                  ? "border-vault-hairline border-t-2 border-t-signal-ok/60"
                  : "border-vault-hairline";

            return (
              <article
                key={session.handle}
                aria-label={`Session ${session.handle}`}
                className={`surface-panel rounded-lg border bg-vault-panel p-5 ${cardBorder}`}
              >
                <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                  <div className="space-y-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-mono text-base font-semibold text-vault-ink">
                        {session.handle}
                      </h2>
                      <KindBadge kind={session.kind} />
                      <SessionStatusBadge status={session.status} />
                      {session.recipe_name ? (
                        <span className="inline-flex items-center gap-1 rounded border border-vault-hairline bg-vault-recess px-2 py-0.5 font-mono text-xs text-vault-muted">
                          <Wrench className="h-3 w-3 text-signal-amber" aria-hidden="true" />
                          recipe: {session.recipe_name}
                        </span>
                      ) : null}
                    </div>

                    <dl className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3 sm:gap-4">
                      <div className="surface-recess rounded border border-vault-hairline bg-vault-recess px-3 py-2">
                        <dt className="flex items-center gap-1 text-vault-dim">
                          <Clock className="h-3 w-3" aria-hidden="true" />
                          TTL Countdown
                        </dt>
                        <dd
                          className={`mt-1 font-mono text-sm font-semibold tabular-nums ${ttlClass}`}
                        >
                          {ttl.label}
                        </dd>
                      </div>

                      <div className="surface-recess rounded border border-vault-hairline bg-vault-recess px-3 py-2">
                        <dt className="text-vault-dim">Last Refreshed</dt>
                        <dd className="mt-1 font-mono text-vault-ink">
                          {formatRelativeTime(session.last_refreshed_at, nowMs)}
                        </dd>
                        <dd className="font-mono text-[11px] text-vault-dim">
                          {formatTimestamp(session.last_refreshed_at)}
                        </dd>
                      </div>

                      <div className="surface-recess rounded border border-vault-hairline bg-vault-recess px-3 py-2">
                        <dt className="flex items-center gap-1 text-vault-dim">
                          <HeartPulse className="h-3 w-3" aria-hidden="true" />
                          Last Heartbeat
                        </dt>
                        <dd className="mt-1 font-mono text-vault-ink">
                          {formatRelativeTime(session.last_heartbeat_at, nowMs)}
                        </dd>
                        <dd className="font-mono text-[11px] text-vault-dim">
                          interval: {session.heartbeat_interval_secs}s
                        </dd>
                      </div>
                    </dl>

                    {session.status === "healing" ? (
                      <div className="flex items-center gap-2 rounded-md border border-signal-amber/40 bg-amber-950/30 px-3 py-2 text-xs text-signal-amber">
                        <Wrench className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>
                          Self-healer active — replaying deterministic login recipe without LLM exposure.
                        </span>
                      </div>
                    ) : null}

                    {session.needs_human || session.last_error ? (
                      <div
                        role="alert"
                        className="rounded-md border border-signal-amber/55 bg-amber-950/35 px-3.5 py-2.5 text-xs text-signal-amber"
                      >
                        <div className="flex items-center gap-1.5 font-semibold">
                          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span>
                            {session.needs_human
                              ? "Human intervention required — re-capture this web session or update credentials."
                              : "Self-healer reported an error"}
                          </span>
                        </div>
                        {session.last_error ? (
                          <p className="mt-1 font-mono text-vault-ink">{session.last_error}</p>
                        ) : null}
                      </div>
                    ) : null}
                  </div>

                  {/* Actions */}
                  <div className="flex shrink-0 flex-col gap-3 border-t border-vault-hairline pt-3 lg:w-64 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-5">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleRefreshSession(session.handle)}
                      className="tactile-btn inline-flex items-center justify-center gap-1.5 rounded-md border border-signal-amber bg-signal-amber px-3.5 py-2 text-xs font-semibold text-vault-recess transition-colors hover:bg-signal-amber-hover disabled:opacity-50"
                    >
                      <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                      {isBusy ? "Working..." : "Refresh Now"}
                    </button>

                    <div className="space-y-1.5">
                      <label
                        htmlFor={`hb-${session.handle}`}
                        className="block text-xs font-medium text-vault-muted"
                      >
                        Keep-Alive Interval (secs)
                      </label>
                      <div className="flex gap-2">
                        <input
                          id={`hb-${session.handle}`}
                          type="number"
                          min={0}
                          step={30}
                          value={intervalDraft}
                          onChange={(e) =>
                            setHeartbeatDrafts((prev) => ({
                              ...prev,
                              [session.handle]: e.target.value,
                            }))
                          }
                          className="surface-recess w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-2.5 py-1.5 font-mono text-xs text-vault-ink tabular-nums focus:border-signal-amber focus:outline-none"
                        />
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            void handleSaveHeartbeat(
                              session.handle,
                              session.heartbeat_interval_secs,
                            )
                          }
                          className="tactile-btn shrink-0 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber disabled:opacity-50"
                        >
                          Save
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              </article>
            );
          })
        )}
      </section>

      {/* Capture Web Session Form */}
      <section
        aria-label="Capture Web Session"
        className="surface-panel rounded-lg border border-vault-hairline border-t-2 border-t-signal-amber/55 bg-vault-panel p-5"
      >
        <div className="flex items-center gap-2">
          <div className="flex h-7 w-7 items-center justify-center rounded-md border border-signal-amber/30 bg-signal-amber/10 text-signal-amber">
            <Camera className="h-4 w-4" aria-hidden="true" />
          </div>
          <h2 className="text-base font-semibold text-vault-ink">Capture Web Session</h2>
        </div>
        <p className="mt-1.5 text-sm text-vault-muted">
          Launch an isolated Chromium capture window via the browser sidecar to record cookies and storage state for a domain-locked handle.
        </p>

        <form onSubmit={(e) => void handleCaptureSubmit(e)} className="mt-4 space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label htmlFor="capture-handle" className="block text-xs font-medium text-vault-ink">
                Credential Handle *
              </label>
              <input
                id="capture-handle"
                type="text"
                required
                autoComplete="off"
                placeholder="portal_prod"
                value={captureHandle}
                onChange={(e) => setCaptureHandle(e.target.value)}
                className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="capture-url" className="block text-xs font-medium text-vault-ink">
                Login URL *
              </label>
              <input
                id="capture-url"
                type="url"
                required
                autoComplete="off"
                placeholder="https://portal.example.com/login"
                value={captureUrl}
                onChange={(e) => setCaptureUrl(e.target.value)}
                className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="capture-recipe" className="block text-xs font-medium text-vault-ink">
                Self-Heal Recipe (optional)
              </label>
              <input
                id="capture-recipe"
                type="text"
                autoComplete="off"
                placeholder="generic-form-totp"
                value={captureRecipe}
                onChange={(e) => setCaptureRecipe(e.target.value)}
                className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
              />
            </div>
          </div>

          <DomainLockEditor
            domains={captureDomains}
            onChange={setCaptureDomains}
            pendingInput={capturePendingDomain}
            onPendingInputChange={(val) => {
              setCapturePendingDomain(val);
              if (captureDomainError) {
                setCaptureDomainError(null);
              }
            }}
            label="Allowed Domains (optional)"
            externalError={captureDomainError}
          />

          {sidecarUnavailableMsg ? (
            <div
              role="alert"
              className="rounded-md border border-signal-amber/60 bg-amber-950/40 p-4 text-xs text-vault-ink"
            >
              <div className="flex items-center gap-2 font-semibold text-signal-amber">
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Browser Sidecar Unavailable (424 sidecar_unavailable)</span>
              </div>
              <p className="mt-1.5 text-vault-muted">{sidecarUnavailableMsg}</p>
              <p className="mt-1 text-vault-dim">
                Ensure Node.js, <code className="font-mono">sidecar-browser</code>, and Playwright Chromium are built and installed on this host, then retry capture.
              </p>
            </div>
          ) : null}

          {captureError ? (
            <div
              role="alert"
              className="rounded-md border border-signal-amber/50 bg-amber-950/35 px-3.5 py-2.5 text-xs text-signal-amber"
            >
              {captureError}
            </div>
          ) : null}

          {captureStatus ? (
            <div
              role="status"
              className="rounded-md border border-signal-ok/40 bg-emerald-950/35 px-3.5 py-2.5 text-xs text-signal-ok"
            >
              {captureStatus}
            </div>
          ) : null}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={captureBusy}
              className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-signal-amber bg-signal-amber px-4 py-2 text-xs font-semibold text-vault-recess transition-colors hover:bg-signal-amber-hover disabled:opacity-50"
            >
              <Camera className="h-3.5 w-3.5" aria-hidden="true" />
              {captureBusy ? "Launching Sidecar..." : "Start Capture"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
