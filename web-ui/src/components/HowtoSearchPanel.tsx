import { useState } from "react";
import { Compass, ExternalLink, Search, Terminal } from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type { HowtoResponse, ShellKind } from "../api/types.ts";
import { CopyButton } from "./CopyButton.tsx";

export interface HowtoSearchPanelProps {
  client: SealMuxClient;
}

const SHELL_OPTIONS: { value: ShellKind; label: string }[] = [
  { value: "powershell", label: "PowerShell" },
  { value: "bash", label: "bash" },
  { value: "zsh", label: "zsh" },
  { value: "fish", label: "fish" },
];

function detectDefaultShell(): ShellKind {
  if (typeof navigator !== "undefined") {
    const plat = `${navigator.platform ?? ""} ${navigator.userAgent ?? ""}`.toLowerCase();
    if (plat.includes("win")) {
      return "powershell";
    }
    if (plat.includes("mac")) {
      return "zsh";
    }
  }
  return "bash";
}

export function HowtoSearchPanel({ client }: HowtoSearchPanelProps) {
  const [query, setQuery] = useState("");
  const [shell, setShell] = useState<ShellKind>(detectDefaultShell);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<HowtoResponse | null>(null);

  const runSearch = async (targetQuery: string, targetShell: ShellKind) => {
    const trimmed = targetQuery.trim();
    if (!trimmed) {
      setError("Enter a provider or task (e.g. Stripe API key, GitHub, connect Cursor).");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await client.howto(trimmed, targetShell);
      setResult(res);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Unable to resolve setup instructions right now.");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runSearch(query, shell);
  };

  const handleShellChange = (nextShell: ShellKind) => {
    setShell(nextShell);
    if (result && query.trim().length > 0) {
      void runSearch(query, nextShell);
    }
  };

  return (
    <section
      aria-label="How do I add a credential"
      className="surface-panel rounded-lg border border-vault-hairline-strong bg-vault-panel p-5"
    >
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Compass className="h-4 w-4 text-signal-amber" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-vault-ink">
            How do I add...
          </h2>
        </div>
        <div
          className="inline-flex items-center rounded-md border border-vault-hairline bg-vault-recess p-0.5"
          role="group"
          aria-label="Target shell"
        >
          {SHELL_OPTIONS.map((opt) => (
            <button
              key={opt.value}
              type="button"
              onClick={() => handleShellChange(opt.value)}
              aria-pressed={shell === opt.value}
              className={`rounded px-2 py-1 font-mono text-[11px] transition-colors ${
                shell === opt.value
                  ? "bg-vault-elevated font-semibold text-signal-amber"
                  : "text-vault-muted hover:text-vault-ink"
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      <form onSubmit={handleSubmit} className="flex flex-col gap-2.5 sm:flex-row">
        <label htmlFor="howto-search-input" className="sr-only">
          Ask how to add an API key, OAuth login, or connect an AI agent
        </label>
        <div className="relative flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-vault-dim"
            aria-hidden="true"
          />
          <input
            id="howto-search-input"
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="How do I add Stripe, OpenAI, Supabase, Google OAuth, or connect Cursor?"
            className="w-full rounded-md border border-vault-hairline-strong bg-vault-recess py-2 pl-9 pr-3 text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
          />
        </div>
        <button
          type="submit"
          disabled={loading}
          className="tactile-btn inline-flex items-center justify-center gap-1.5 rounded-md border border-signal-amber/60 bg-signal-amber/15 px-4 py-2 text-xs font-semibold text-signal-amber hover:bg-signal-amber/25 disabled:opacity-60"
        >
          <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
          {loading ? "Resolving..." : "Get Safe Commands"}
        </button>
      </form>

      {error ? (
        <div
          role="alert"
          className="mt-3 rounded-md border border-signal-amber/45 bg-amber-950/30 px-3.5 py-2 text-xs text-signal-amber"
        >
          {error}
        </div>
      ) : null}

      {result ? (
        <div className="mt-4 space-y-3 rounded-md border border-vault-hairline bg-vault-recess p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-vault-ink">
                {result.display_name ?? result.kind}
              </span>
              <span className="rounded border border-vault-hairline bg-vault-panel px-2 py-0.5 font-mono text-[11px] text-vault-muted">
                {result.confidence}
              </span>
              {result.recommended_handle ? (
                <span className="rounded border border-signal-ok/40 bg-emerald-950/35 px-2 py-0.5 font-mono text-[11px] text-signal-ok">
                  handle: {result.recommended_handle}
                </span>
              ) : null}
            </div>
            {result.create_key_url ? (
              <a
                href={result.create_key_url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-xs font-medium text-signal-amber hover:underline"
              >
                Official Key Page
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            ) : null}
          </div>

          {result.allowed_domains.length > 0 ? (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-vault-muted">Domain-Lock:</span>
              {result.allowed_domains.map((dom) => (
                <code
                  key={dom}
                  className="rounded border border-vault-hairline bg-vault-panel px-1.5 py-0.5 font-mono text-[11px] text-vault-ink"
                >
                  {dom}
                </code>
              ))}
            </div>
          ) : null}

          {result.warnings.length > 0 ? (
            <ul className="space-y-1 text-xs text-signal-amber">
              {result.warnings.map((w, idx) => (
                <li key={idx}>• {w}</li>
              ))}
            </ul>
          ) : null}

          {result.commands.length > 0 ? (
            <div className="space-y-2">
              {result.commands.map((step, idx) => (
                <div
                  key={idx}
                  className="rounded-md border border-vault-hairline bg-vault-panel p-3"
                >
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-vault-muted">{step.label}</span>
                    <CopyButton
                      value={step.command}
                      ariaLabel={`Copy ${step.label}`}
                    />
                  </div>
                  <code className="block break-all font-mono text-xs text-vault-ink">
                    {step.command}
                  </code>
                </div>
              ))}
            </div>
          ) : null}

          {result.verify_command ? (
            <div className="flex items-center justify-between gap-2 rounded-md border border-vault-hairline bg-vault-panel px-3 py-2">
              <div className="min-w-0">
                <span className="mr-2 text-xs text-vault-muted">Verify:</span>
                <code className="break-all font-mono text-xs text-signal-ok">
                  {result.verify_command}
                </code>
              </div>
              <CopyButton value={result.verify_command} ariaLabel="Copy verify command" />
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
