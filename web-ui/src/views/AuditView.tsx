import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  ChevronLeft,
  ChevronRight,
  FileCheck2,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type {
  AuditDecision,
  AuditEntry,
  AuditVerifyResponse,
} from "../api/types.ts";
import { DecisionBadge } from "../components/StatusBadge.tsx";
import { formatTimestamp } from "../lib/time.ts";

export interface AuditViewProps {
  client: SealMuxClient;
  onAuditVerified?: () => void;
}

const DEFAULT_LIMIT = 100;
const AUTO_REFRESH_MS = 3000;

export function AuditView({ client, onAuditVerified }: AuditViewProps) {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [decisionFilter, setDecisionFilter] = useState<"ALL" | AuditDecision>("ALL");
  const [searchInput, setSearchInput] = useState("");
  const [appliedQuery, setAppliedQuery] = useState("");
  const [beforeSeq, setBeforeSeq] = useState<number | undefined>(undefined);
  const [cursorHistory, setCursorHistory] = useState<(number | undefined)[]>([]);
  const [autoRefresh, setAutoRefresh] = useState(false);

  const [verifying, setVerifying] = useState(false);
  const [verifyReport, setVerifyReport] = useState<AuditVerifyResponse | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const loadAudit = useCallback(async () => {
    try {
      const res = await client.listAudit({
        limit: DEFAULT_LIMIT,
        before_seq: beforeSeq,
        decision: decisionFilter === "ALL" ? undefined : decisionFilter,
        q: appliedQuery || undefined,
      });
      setEntries(res.entries);
      setTotal(res.total);
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Failed to fetch audit log.");
      }
    } finally {
      setLoading(false);
    }
  }, [client, beforeSeq, decisionFilter, appliedQuery]);

  useEffect(() => {
    void loadAudit();
  }, [loadAudit]);

  useEffect(() => {
    if (!autoRefresh) {
      return;
    }
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        void loadAudit();
      }
    }, AUTO_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadAudit]);

  const handleSearchSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setCursorHistory([]);
    setBeforeSeq(undefined);
    setAppliedQuery(searchInput.trim());
  };

  const handleDecisionChange = (next: "ALL" | AuditDecision) => {
    setCursorHistory([]);
    setBeforeSeq(undefined);
    setDecisionFilter(next);
  };

  const minSeq =
    entries.length > 0 ? entries[entries.length - 1]?.seq ?? undefined : undefined;
  const hasOlder =
    minSeq !== undefined &&
    minSeq > 1 &&
    (beforeSeq !== undefined || entries.length < total);

  const handleOlder = () => {
    if (minSeq === undefined || !hasOlder) {
      return;
    }
    setCursorHistory((prev) => [...prev, beforeSeq]);
    setBeforeSeq(minSeq);
  };

  const handleNewer = () => {
    if (cursorHistory.length === 0) {
      return;
    }
    const nextCursor = cursorHistory[cursorHistory.length - 1];
    setCursorHistory((prev) => prev.slice(0, -1));
    setBeforeSeq(nextCursor);
  };

  const handleVerifyChain = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const report = await client.verifyAuditChain();
      setVerifyReport(report);
      onAuditVerified?.();
    } catch (err) {
      if (err instanceof ApiError) {
        setVerifyError(`${err.code}: ${err.message}`);
      } else {
        setVerifyError("Failed to verify cryptographic audit chain.");
      }
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-vault-ink sm:text-2xl">
            Audit Log & DLP Alerts
          </h1>
          <p className="mt-1 max-w-[65ch] text-sm text-vault-muted">
            Tamper-evident hash-chained access log. Highlighted rows mark DLP-scrubbed responses and denied attempts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className="tactile-btn inline-flex cursor-pointer items-center gap-2 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-2 text-xs font-medium text-vault-ink">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-vault-hairline-strong bg-vault-recess accent-signal-amber"
            />
            <span>Auto-refresh (3s)</span>
          </label>

          <button
            type="button"
            onClick={() => void loadAudit()}
            className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-2 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>

          <button
            type="button"
            disabled={verifying}
            onClick={() => void handleVerifyChain()}
            className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-signal-amber bg-signal-amber px-3.5 py-2 text-xs font-semibold text-vault-recess hover:bg-signal-amber-hover disabled:opacity-50"
          >
            <FileCheck2 className="h-4 w-4" aria-hidden="true" />
            {verifying ? "Verifying..." : "Verify Cryptographic Chain"}
          </button>
        </div>
      </div>

      {/* Verification Report */}
      {verifyError ? (
        <div
          role="alert"
          className="rounded-md border border-signal-amber/50 bg-amber-950/35 px-4 py-3 text-xs text-signal-amber"
        >
          {verifyError}
        </div>
      ) : null}

      {verifyReport ? (
        <section
          aria-label="Chain Verification Report"
          className={`surface-panel rounded-lg border border-l-4 p-4 ${
            verifyReport.valid
              ? "border-signal-ok/50 border-l-signal-ok bg-emerald-950/30"
              : "border-signal-deny border-l-signal-deny bg-red-950/40"
          }`}
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              {verifyReport.valid ? (
                <ShieldCheck className="mt-0.5 h-5 w-5 text-signal-ok" aria-hidden="true" />
              ) : (
                <ShieldAlert className="mt-0.5 h-5 w-5 text-signal-deny-text" aria-hidden="true" />
              )}
              <div>
                <h2 className="text-sm font-semibold text-vault-ink">
                  {verifyReport.valid
                    ? "Cryptographic Chain Verified"
                    : "Cryptographic Chain Verification Failed"}
                </h2>
                <p className="mt-0.5 font-mono text-xs tabular-nums text-vault-muted">
                  entries: {verifyReport.total_entries}
                  {verifyReport.head_hash ? ` · head: ${verifyReport.head_hash}` : ""}
                  {verifyReport.first_invalid_seq !== null
                    ? ` · first_invalid_seq: #${verifyReport.first_invalid_seq}`
                    : ""}
                </p>
              </div>
            </div>
          </div>

          {verifyReport.issues.length > 0 ? (
            <ul className="mt-3 list-disc space-y-1 pl-6 font-mono text-xs text-signal-deny-text">
              {verifyReport.issues.map((issue, idx) => (
                <li key={`${idx}-${issue}`}>{issue}</li>
              ))}
            </ul>
          ) : null}
        </section>
      ) : null}

      {/* Filter Toolbar */}
      <section className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel">
        <div className="flex flex-col gap-3 border-b border-vault-hairline p-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Decision filter">
            {(["ALL", "ALLOW", "DENY", "SCRUBBED", "ERROR"] as const).map((dec) => {
              const active = decisionFilter === dec;
              return (
                <button
                  key={dec}
                  type="button"
                  aria-pressed={active}
                  onClick={() => handleDecisionChange(dec)}
                  className={`tactile-btn rounded-md border px-2.5 py-1.5 font-mono text-xs ${
                    active
                      ? dec === "DENY"
                        ? "border-signal-deny bg-signal-deny-solid font-semibold text-white"
                        : "border-signal-amber bg-signal-amber font-semibold text-vault-recess"
                      : "border-vault-hairline-strong bg-vault-recess text-vault-muted hover:text-vault-ink"
                  }`}
                >
                  {dec}
                </button>
              );
            })}
          </div>

          <form onSubmit={handleSearchSubmit} className="flex flex-1 gap-2 lg:max-w-md">
            <div className="relative flex-1">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-vault-dim"
                aria-hidden="true"
              />
              <input
                type="search"
                aria-label="Search audit entries"
                placeholder="Search agent, handle, host, reason..."
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                className="surface-recess w-full rounded-md border border-vault-hairline-strong bg-vault-recess py-1.5 pr-3 pl-9 text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="tactile-btn rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60"
            >
              Filter
            </button>
          </form>
        </div>

        {error ? (
          <div role="alert" className="m-4 rounded-md border border-signal-amber/50 bg-amber-950/35 p-3 text-xs text-signal-amber">
            {error}
          </div>
        ) : null}

        {loading ? (
          <div className="space-y-2.5 p-6">
            <p className="text-sm text-vault-muted">Loading audit stream...</p>
            <div className="h-8 animate-pulse rounded bg-vault-recess" aria-hidden="true" />
            <div className="h-8 animate-pulse rounded bg-vault-recess" aria-hidden="true" />
            <div className="h-8 animate-pulse rounded bg-vault-recess" aria-hidden="true" />
          </div>
        ) : entries.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-10 text-center">
            <div className="rounded-md border border-vault-hairline-strong bg-vault-recess p-3 text-signal-amber">
              <ScrollText className="h-5 w-5" aria-hidden="true" />
            </div>
            <p className="mt-3 text-sm text-vault-muted">
              No audit entries match the current filters.
            </p>
          </div>
        ) : (
          <>
            {/* Desktop table */}
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-vault-hairline bg-vault-recess text-vault-muted">
                  <tr>
                    <th className="px-3 py-2.5 font-medium">Seq</th>
                    <th className="px-3 py-2.5 font-medium">Time</th>
                    <th className="px-3 py-2.5 font-medium">Agent</th>
                    <th className="px-3 py-2.5 font-medium">Action</th>
                    <th className="px-3 py-2.5 font-medium">Handle</th>
                    <th className="px-3 py-2.5 font-medium">Target Host</th>
                    <th className="px-3 py-2.5 font-medium">Decision</th>
                    <th className="px-3 py-2.5 font-medium">Reason</th>
                    <th className="px-3 py-2.5 font-medium">Hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vault-hairline">
                  {entries.map((entry) => {
                    const rowHighlight =
                      entry.decision === "DENY"
                        ? "bg-red-950/35 border-l-2 border-l-signal-deny"
                        : entry.decision === "SCRUBBED"
                          ? "bg-amber-950/30 border-l-2 border-l-signal-amber"
                          : "hover:bg-vault-elevated/40";

                    return (
                      <tr
                        key={entry.seq}
                        data-decision={entry.decision}
                        className={rowHighlight}
                      >
                        <td className="px-3 py-2.5 font-mono tabular-nums text-vault-muted">
                          #{entry.seq}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[11px] tabular-nums text-vault-muted">
                          {formatTimestamp(entry.timestamp)}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-vault-ink">
                          {entry.agent_name}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-vault-muted">
                          {entry.action}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-vault-ink">
                          {entry.handle ?? "—"}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-vault-ink">
                          {entry.target_host ?? "—"}
                        </td>
                        <td className="px-3 py-2.5">
                          <DecisionBadge decision={entry.decision} />
                        </td>
                        <td className="px-3 py-2.5 font-mono text-vault-muted">
                          {entry.reason}
                        </td>
                        <td
                          className="max-w-28 truncate px-3 py-2.5 font-mono text-[11px] text-vault-dim"
                          title={entry.entry_hash}
                        >
                          {entry.entry_hash}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Mobile stacked cards */}
            <ul className="divide-y divide-vault-hairline md:hidden">
              {entries.map((entry) => {
                const cardBorder =
                  entry.decision === "DENY"
                    ? "bg-red-950/30 border-l-2 border-l-signal-deny"
                    : entry.decision === "SCRUBBED"
                      ? "bg-amber-950/25 border-l-2 border-l-signal-amber"
                      : "";

                return (
                  <li
                    key={entry.seq}
                    data-decision={entry.decision}
                    className={`space-y-1.5 p-4 text-xs ${cardBorder}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-vault-muted">
                        #{entry.seq} · {entry.agent_name}
                      </span>
                      <DecisionBadge decision={entry.decision} />
                    </div>
                    <div className="font-mono text-vault-ink">
                      {entry.action} → {entry.handle ?? "—"} ({entry.target_host ?? "—"})
                    </div>
                    <div className="font-mono text-vault-muted">reason: {entry.reason}</div>
                    <div className="truncate font-mono text-[11px] text-vault-dim">
                      {formatTimestamp(entry.timestamp)} · {entry.entry_hash}
                    </div>
                  </li>
                );
              })}
            </ul>
          </>
        )}

        {/* Pagination footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-vault-hairline px-4 py-3 text-xs text-vault-muted">
          <span className="font-mono tabular-nums">
            Showing {entries.length} of {total} entries
            {beforeSeq !== undefined ? ` (before #${beforeSeq})` : ""}
          </span>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={cursorHistory.length === 0}
              onClick={handleNewer}
              className="tactile-btn inline-flex items-center gap-1 rounded-md border border-vault-hairline-strong bg-vault-recess px-2.5 py-1 text-xs font-medium text-vault-ink hover:border-signal-amber/60 disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Newer
            </button>
            <button
              type="button"
              disabled={!hasOlder}
              onClick={handleOlder}
              className="tactile-btn inline-flex items-center gap-1 rounded-md border border-vault-hairline-strong bg-vault-recess px-2.5 py-1 text-xs font-medium text-vault-ink hover:border-signal-amber/60 disabled:opacity-40"
            >
              Older
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
