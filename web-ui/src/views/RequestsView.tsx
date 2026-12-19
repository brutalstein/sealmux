import { useCallback, useEffect, useState } from "react";
import { Check, Inbox, RefreshCw, X } from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type { CredentialRequestRecord } from "../api/types.ts";
import { PasteBox } from "../components/PasteBox.tsx";
import { formatTimestamp } from "../lib/time.ts";

export interface RequestsViewProps {
  client: SealMuxClient;
  highlightRequestId?: string | null;
  onRequestsChanged?: () => void;
}

const ACCESS_PROVIDER = "sealmux-access";

interface DraftState {
  handle: string;
  domainsText: string;
  secret: string;
  allowBodyInjection: boolean;
}

export function RequestsView({
  client,
  highlightRequestId = null,
  onRequestsChanged,
}: RequestsViewProps) {
  const [requests, setRequests] = useState<CredentialRequestRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [drafts, setDrafts] = useState<Record<string, DraftState>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const loadRequests = useCallback(async () => {
    try {
      const res = await client.listRequests();
      setRequests(res.requests);
      setDrafts((prev) => {
        const next = { ...prev };
        for (const req of res.requests) {
          if (!next[req.id]) {
            next[req.id] = {
              handle: req.requested_handle ?? `${req.provider}_personal`,
              domainsText: req.requested_domains.join(", "),
              secret: "",
              allowBodyInjection: false,
            };
          }
        }
        return next;
      });
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Failed to load credential requests.");
      }
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadRequests();
  }, [loadRequests]);

  const updateDraft = (id: string, patch: Partial<DraftState>) => {
    setDrafts((prev) => ({
      ...prev,
      [id]: {
        handle: prev[id]?.handle ?? "",
        domainsText: prev[id]?.domainsText ?? "",
        secret: prev[id]?.secret ?? "",
        allowBodyInjection: prev[id]?.allowBodyInjection ?? false,
        ...patch,
      },
    }));
  };

  const handleApprove = async (req: CredentialRequestRecord) => {
    const draft = drafts[req.id] ?? {
      handle: req.requested_handle ?? `${req.provider}_personal`,
      domainsText: req.requested_domains.join(", "),
      secret: "",
      allowBodyInjection: false,
    };
    const trimmedSecret = draft.secret.trim();
    if (!trimmedSecret && req.provider !== ACCESS_PROVIDER) {
      setError(`Enter a secret before approving request ${req.id}.`);
      return;
    }

    setBusyId(req.id);
    setError(null);
    setActionMsg(null);
    try {
      const domains = draft.domainsText
        .split(",")
        .map((d) => d.trim())
        .filter((d) => d.length > 0);
      const res = await client.approveRequest(req.id, {
        handle: draft.handle.trim() || undefined,
        domains,
        secret: trimmedSecret,
        allow_body_injection: draft.allowBodyInjection,
      });
      // Immediately scrub the plaintext secret from local React component state
      updateDraft(req.id, { secret: "" });
      setRequests((prev) =>
        prev.map((item) => (item.id === req.id ? res.request : item)),
      );
      setActionMsg(
        req.provider === ACCESS_PROVIDER
          ? `Approved ${req.id}: "${res.credential.handle}" can be used as requested.`
          : `Approved ${req.id}: handle "${res.credential.handle}" sealed for ${res.credential.allowed_domains.join(", ")}.`,
      );
      onRequestsChanged?.();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Failed to approve request.");
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleDecline = async (req: CredentialRequestRecord) => {
    setBusyId(req.id);
    setError(null);
    setActionMsg(null);
    try {
      const res = await client.declineRequest(req.id);
      updateDraft(req.id, { secret: "" });
      setRequests((prev) =>
        prev.map((item) => (item.id === req.id ? res.request : item)),
      );
      setActionMsg(`Declined request ${req.id}.`);
      onRequestsChanged?.();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Failed to decline request.");
      }
    } finally {
      setBusyId(null);
    }
  };

  const pending = requests.filter((r) => r.status === "pending");
  const resolved = requests.filter((r) => r.status !== "pending");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-vault-ink sm:text-2xl">
            Agent Credential Requests
          </h1>
          <p className="mt-1 max-w-[65ch] text-sm text-vault-muted">
            AI agents can request missing credentials safely here without ever touching raw secrets. Edit handle or narrow domains before sealing.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadRequests()}
          className="tactile-btn inline-flex items-center gap-2 rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 text-xs font-medium text-vault-ink hover:border-signal-amber/60"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded-md border border-signal-amber/50 bg-amber-950/35 px-4 py-3 text-sm text-signal-amber"
        >
          {error}
        </div>
      ) : null}

      {actionMsg ? (
        <div
          role="status"
          className="rounded-md border border-signal-ok/40 bg-emerald-950/25 px-4 py-3 text-sm text-signal-ok"
        >
          {actionMsg}
        </div>
      ) : null}

      {loading ? (
        <div className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel p-6 text-sm text-vault-muted">
          Loading credential requests...
        </div>
      ) : null}

      {!loading && pending.length === 0 ? (
        <div className="surface-panel flex items-center gap-3 rounded-lg border border-vault-hairline bg-vault-panel p-6 text-sm text-vault-muted">
          <Inbox className="h-5 w-5 text-vault-dim" aria-hidden="true" />
          <span>No pending agent credential requests.</span>
        </div>
      ) : null}

      <div className="space-y-4">
        {pending.map((req) => {
          const draft = drafts[req.id] ?? {
            handle: req.requested_handle ?? `${req.provider}_personal`,
            domainsText: req.requested_domains.join(", "),
            secret: "",
            allowBodyInjection: false,
          };
          const isHighlighted = highlightRequestId === req.id;
          const isAccess = req.provider === ACCESS_PROVIDER;
          const isPaste = req.provider === "ssh" || req.provider === "record";
          const servers = req.requested_scopes
            .filter((s) => s.startsWith("server:"))
            .map((s) => s.slice("server:".length));
          return (
            <section
              key={req.id}
              className={`surface-panel space-y-4 rounded-lg border p-5 ${
                isHighlighted
                  ? "border-signal-amber bg-vault-panel"
                  : "border-vault-hairline bg-vault-panel"
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-signal-amber">
                      {req.id}
                    </span>
                    <span className="rounded border border-vault-hairline bg-vault-recess px-2 py-0.5 text-xs text-vault-muted">
                      agent: {req.agent_name}
                    </span>
                    <span className="rounded border border-vault-hairline bg-vault-recess px-2 py-0.5 text-xs text-vault-ink">
                      provider: {req.provider}
                    </span>
                  </div>
                  <p className="mt-1.5 text-sm text-vault-ink">{req.purpose}</p>
                </div>
                <span className="font-mono text-xs text-vault-dim">
                  Expires {formatTimestamp(req.expires_at)}
                </span>
              </div>

              {isAccess || (isPaste && (servers.length > 0 || req.requested_domains.length > 0)) ? (
                <div className="space-y-1 text-xs text-vault-ink">
                  {isAccess ? (
                    <p>
                      Entry: <span className="font-mono">{req.requested_handle}</span>
                    </p>
                  ) : null}
                  {req.requested_domains.length > 0 ? (
                    <p>
                      Agents can send its values to{" "}
                      <span className="font-mono">{req.requested_domains.join(", ")}</span> (in
                      headers and in the request body).
                    </p>
                  ) : null}
                  {servers.length > 0 ? (
                    <p>
                      Commands on <span className="font-mono">{servers.join(", ")}</span> can use its
                      values. An agent that controls a server could read a value there.
                    </p>
                  ) : null}
                </div>
              ) : null}

              {isPaste ? (
                <PasteBox
                  client={client}
                  requestId={req.id}
                  serverRequired={req.provider === "ssh"}
                  onStored={(stored) => {
                    setActionMsg(`Approved ${req.id}: stored as "${stored.handle}".`);
                    void loadRequests();
                    onRequestsChanged?.();
                  }}
                />
              ) : null}

              {isAccess || isPaste ? null : (
                <>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label
                        htmlFor={`req-handle-${req.id}`}
                        className="block text-xs font-medium text-vault-ink"
                      >
                        Handle
                      </label>
                      <input
                        id={`req-handle-${req.id}`}
                        type="text"
                        value={draft.handle}
                        onChange={(e) => updateDraft(req.id, { handle: e.target.value })}
                        className="surface-recess mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor={`req-domains-${req.id}`}
                        className="block text-xs font-medium text-vault-ink"
                      >
                        Allowed Domains (comma-separated)
                      </label>
                      <input
                        id={`req-domains-${req.id}`}
                        type="text"
                        value={draft.domainsText}
                        onChange={(e) => updateDraft(req.id, { domainsText: e.target.value })}
                        className="surface-recess mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                      />
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor={`req-secret-${req.id}`}
                      className="block text-xs font-medium text-vault-ink"
                    >
                      Paste Secret Value (Masked Write-Only) *
                    </label>
                    <input
                      id={`req-secret-${req.id}`}
                      type="password"
                      autoComplete="off"
                      placeholder="Secret is encrypted locally and never returned to the agent"
                      value={draft.secret}
                      onChange={(e) => updateDraft(req.id, { secret: e.target.value })}
                      className="surface-recess mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                    />
                  </div>

                </>
              )}

              <div className="flex flex-wrap items-center justify-end gap-2">
                <button
                  type="button"
                  disabled={busyId === req.id}
                  onClick={() => void handleDecline(req)}
                  className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3.5 py-2 text-xs font-medium text-vault-muted hover:text-vault-ink disabled:opacity-50"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                  Decline
                </button>
                {isPaste ? null : (
                  <button
                    type="button"
                    disabled={busyId === req.id}
                    onClick={() => void handleApprove(req)}
                    className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-signal-amber bg-signal-amber px-4 py-2 text-xs font-semibold text-vault-recess hover:bg-signal-amber-hover disabled:opacity-50"
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    {isAccess ? "Allow" : busyId === req.id ? "Sealing..." : "Approve & Seal"}
                  </button>
                )}
              </div>
            </section>
          );
        })}
      </div>

      {resolved.length > 0 ? (
        <div className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel p-4">
          <h2 className="text-sm font-medium text-vault-ink">Recent Resolved Requests</h2>
          <ul className="mt-2 divide-y divide-vault-hairline text-xs">
            {resolved.map((req) => (
              <li
                key={req.id}
                className="flex flex-wrap items-center justify-between gap-2 py-2"
              >
                <div className="flex items-center gap-2">
                  <span className="font-mono text-vault-ink">{req.id}</span>
                  <span className="text-vault-muted">
                    {req.agent_name} · {req.provider}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  {req.fulfilled_handle ? (
                    <span className="font-mono text-signal-ok">
                      → {req.fulfilled_handle}
                    </span>
                  ) : null}
                  <span className="rounded border border-vault-hairline px-2 py-0.5 uppercase text-vault-muted">
                    {req.status}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
