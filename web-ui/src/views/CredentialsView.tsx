import { useCallback, useEffect, useMemo, useState } from "react";
import { KeyRound, Plus, RefreshCw, Search, Trash2 } from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type { CredentialSummary } from "../api/types.ts";
import { ConfirmDialog } from "../components/ConfirmDialog.tsx";
import { PasteBox } from "../components/PasteBox.tsx";
import {
  KindBadge,
  SessionStatusBadge,
  TierBadge,
} from "../components/StatusBadge.tsx";
import { formatTimestamp } from "../lib/time.ts";
import { AddCredentialModal } from "./AddCredentialModal.tsx";
import { ImporterPanel } from "./ImporterPanel.tsx";

export interface CredentialsViewProps {
  client: SealMuxClient;
  onCredentialsChanged?: () => void;
}

export function CredentialsView({ client, onCredentialsChanged }: CredentialsViewProps) {
  const [credentials, setCredentials] = useState<CredentialSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [addOpen, setAddOpen] = useState(false);
  const [pasted, setPasted] = useState<string | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<CredentialSummary | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const loadCredentials = useCallback(async () => {
    try {
      const items = await client.listCredentials();
      setCredentials(items);
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Failed to load credentials.");
      }
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadCredentials();
  }, [loadCredentials]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) {
      return credentials;
    }
    return credentials.filter(
      (item) =>
        item.handle.toLowerCase().includes(q) ||
        item.kind.toLowerCase().includes(q) ||
        item.approval_tier.toLowerCase().includes(q) ||
        item.allowed_domains.some((d) => d.toLowerCase().includes(q)) ||
        item.tags.some((t) => t.toLowerCase().includes(q)),
    );
  }, [credentials, search]);

  const handleConfirmDelete = async () => {
    if (!deleteTarget) {
      return;
    }
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await client.deleteCredential(deleteTarget.handle);
      setCredentials((prev) => prev.filter((item) => item.handle !== deleteTarget.handle));
      setDeleteTarget(null);
      onCredentialsChanged?.();
    } catch (err) {
      if (err instanceof ApiError) {
        setDeleteError(`${err.code}: ${err.message}`);
      } else {
        setDeleteError("Failed to delete credential.");
      }
    } finally {
      setDeleteBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-vault-ink sm:text-2xl">
            Sealed Credentials & Importer
          </h1>
          <p className="mt-1 max-w-[65ch] text-sm text-vault-muted">
            Manage handle metadata, Domain-Lock rules, and approval tiers. Secret payloads remain sealed.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => void loadCredentials()}
            className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-2 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setAddOpen(true)}
            className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-signal-amber bg-signal-amber px-3.5 py-2 text-xs font-semibold text-vault-recess hover:bg-signal-amber-hover"
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            Add Credential
          </button>
        </div>
      </div>

      <section
        aria-label="Paste anything"
        className="surface-panel space-y-3 rounded-lg border border-vault-hairline bg-vault-panel p-4"
      >
        <PasteBox
          client={client}
          onStored={(stored) => {
            const fields = stored.fields.length > 0 ? ` with ${stored.fields.join(", ")}` : "";
            setPasted(`Stored as "${stored.handle}"${fields}.`);
            void loadCredentials();
            onCredentialsChanged?.();
          }}
        />
        {pasted ? (
          <p role="status" className="text-xs text-signal-ok">
            {pasted}
          </p>
        ) : null}
      </section>

      {/* Search & Handles List */}
      <section
        aria-label="Vault Handles"
        className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel"
      >
        <div className="flex flex-col gap-3 border-b border-vault-hairline p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="relative flex-1 sm:max-w-sm">
            <Search
              className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-vault-dim"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Search credentials"
              placeholder="Filter handles, domains, tags..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="surface-recess w-full rounded-md border border-vault-hairline-strong bg-vault-recess py-1.5 pr-3 pl-9 text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
            />
          </div>
          <span className="font-mono text-xs tabular-nums text-vault-muted">
            {filtered.length} of {credentials.length} handles
          </span>
        </div>

        {error ? (
          <div role="alert" className="m-4 rounded-md border border-signal-amber/45 bg-amber-950/30 p-3 text-xs text-signal-amber">
            {error}
          </div>
        ) : null}

        {loading ? (
          <div className="space-y-2.5 p-6">
            <p className="text-sm text-vault-muted">Loading handles...</p>
            <div className="h-8 animate-pulse rounded bg-vault-recess" aria-hidden="true" />
            <div className="h-8 animate-pulse rounded bg-vault-recess" aria-hidden="true" />
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-10 text-center">
            <div className="rounded-md border border-vault-hairline-strong bg-vault-recess p-3 text-signal-amber">
              <KeyRound className="h-5 w-5" aria-hidden="true" />
            </div>
            <p className="mt-3 max-w-[48ch] text-sm text-vault-muted">
              {credentials.length === 0
                ? "Vault has no credentials yet. Use Add Credential or the Importer below."
                : "No credentials match the current filter."}
            </p>
          </div>
        ) : (
          <>
            {/* Desktop table */}
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-vault-hairline bg-vault-recess text-vault-muted">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Handle</th>
                    <th className="px-4 py-2.5 font-medium">Kind</th>
                    <th className="px-4 py-2.5 font-medium">Domains</th>
                    <th className="px-4 py-2.5 font-medium">Tags</th>
                    <th className="px-4 py-2.5 font-medium">Tier</th>
                    <th className="px-4 py-2.5 font-medium">Session</th>
                    <th className="px-4 py-2.5 font-medium">Updated</th>
                    <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vault-hairline">
                  {filtered.map((cred) => (
                    <tr key={cred.id} className="hover:bg-vault-elevated/40">
                      <td className="px-4 py-3 font-mono font-medium text-vault-ink">
                        {cred.handle}
                      </td>
                      <td className="px-4 py-3">
                        <KindBadge kind={cred.kind} />
                      </td>
                      <td className="px-4 py-3">
                        {cred.allowed_domains.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {cred.allowed_domains.map((domain) => (
                              <span
                                key={domain}
                                className="rounded border border-vault-hairline bg-vault-recess px-1.5 py-0.5 font-mono text-[11px] text-vault-ink"
                              >
                                {domain}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-vault-dim">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-vault-muted">
                        {cred.tags.length > 0 ? cred.tags.join(", ") : "—"}
                      </td>
                      <td className="px-4 py-3">
                        <TierBadge tier={cred.approval_tier} />
                      </td>
                      <td className="px-4 py-3">
                        <SessionStatusBadge status={cred.session_status} />
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-vault-muted">
                        {formatTimestamp(cred.updated_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => {
                            setDeleteError(null);
                            setDeleteTarget(cred);
                          }}
                          aria-label={`Delete ${cred.handle}`}
                          className="inline-flex items-center gap-1 rounded border border-vault-hairline-strong bg-vault-recess px-2.5 py-1 text-xs text-vault-muted transition-colors hover:border-signal-deny/60 hover:text-signal-deny-text"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Mobile stacked cards (prevents horizontal page scroll at 320px-767px) */}
            <ul className="divide-y divide-vault-hairline md:hidden">
              {filtered.map((cred) => (
                <li key={cred.id} className="space-y-2.5 p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate font-mono text-sm font-semibold text-vault-ink">
                        {cred.handle}
                      </p>
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        <KindBadge kind={cred.kind} />
                        <TierBadge tier={cred.approval_tier} />
                        <SessionStatusBadge status={cred.session_status} />
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setDeleteError(null);
                        setDeleteTarget(cred);
                      }}
                      aria-label={`Delete ${cred.handle}`}
                      className="shrink-0 rounded border border-vault-hairline-strong bg-vault-recess p-2 text-vault-muted hover:border-signal-deny/60 hover:text-signal-deny-text"
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>
                  <div className="text-xs text-vault-muted">
                    <span className="text-vault-dim">Domains: </span>
                    <span className="font-mono">
                      {cred.allowed_domains.length > 0
                        ? cred.allowed_domains.join(", ")
                        : "—"}
                    </span>
                  </div>
                  {cred.tags.length > 0 ? (
                    <div className="text-xs text-vault-muted">
                      <span className="text-vault-dim">Tags: </span>
                      {cred.tags.join(", ")}
                    </div>
                  ) : null}
                  <div className="font-mono text-[11px] text-vault-dim">
                    Updated {formatTimestamp(cred.updated_at)}
                  </div>
                </li>
              ))}
            </ul>
          </>
        )}
      </section>

      <ImporterPanel
        client={client}
        onApplied={() => {
          void loadCredentials();
          onCredentialsChanged?.();
        }}
      />

      <AddCredentialModal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        client={client}
        onCreated={(created) => {
          setCredentials((prev) => [created, ...prev]);
          onCredentialsChanged?.();
        }}
      />

      <ConfirmDialog
        open={deleteTarget !== null}
        onClose={() => {
          if (!deleteBusy) {
            setDeleteTarget(null);
          }
        }}
        onConfirm={handleConfirmDelete}
        title="Delete Credential Handle"
        description={
          deleteTarget
            ? `Permanently remove "${deleteTarget.handle}" from the sealed vault? Connected agents referencing this handle will fail policy checks.`
            : ""
        }
        confirmLabel="Delete Credential"
        tone="critical"
        busy={deleteBusy}
        error={deleteError}
      />
    </div>
  );
}
