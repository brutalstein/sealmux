import { useCallback, useEffect, useState } from "react";
import {
  Bot,
  Code2,
  KeyRound,
  Plug,
  RefreshCw,
  RotateCw,
  Unplug,
} from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type { AgentName, AgentSnippetResponse, AgentStatus } from "../api/types.ts";
import { CopyButton } from "../components/CopyButton.tsx";
import { Modal } from "../components/Modal.tsx";

export interface AgentsViewProps {
  client: SealMuxClient;
  onAgentsChanged?: () => void;
}

const EXPECTED_AGENT_ORDER: AgentName[] = [
  "claude-code",
  "opencode",
  "codex",
  "cursor",
  "windsurf",
  "claude-desktop",
  "vscode",
  "generic",
];

function sortAgents(list: AgentStatus[]): AgentStatus[] {
  const rank = new Map<string, number>(
    EXPECTED_AGENT_ORDER.map((name, idx) => [name, idx]),
  );
  return [...list].sort(
    (a, b) => (rank.get(a.name) ?? 99) - (rank.get(b.name) ?? 99),
  );
}

export function AgentsView({ client, onAgentsChanged }: AgentsViewProps) {
  const [agents, setAgents] = useState<AgentStatus[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [busyAgent, setBusyAgent] = useState<string | null>(null);

  const [restoreFlags, setRestoreFlags] = useState<Record<string, boolean>>({});
  const [stdioFlags, setStdioFlags] = useState<Record<string, boolean>>({});

  const [snippetModal, setSnippetModal] = useState<AgentSnippetResponse | null>(null);

  const loadAgents = useCallback(async () => {
    try {
      const list = await client.listAgents();
      setAgents(sortAgents(list));
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Failed to fetch AI agent statuses.");
      }
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadAgents();
  }, [loadAgents]);

  const handleConnect = async (agent: AgentStatus) => {
    const useStdio = Boolean(stdioFlags[agent.name]);
    setBusyAgent(agent.name);
    setError(null);
    try {
      const res = await client.connectAgent(
        agent.name,
        useStdio ? { stdio: true } : {},
      );
      setActionMessage(
        `Connected ${agent.display_name} (${res.token_prefix})${
          res.backup_path ? ` — backup saved at ${res.backup_path}` : ""
        }.`,
      );
      await loadAgents();
      onAgentsChanged?.();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : `Failed to connect ${agent.display_name}.`,
      );
    } finally {
      setBusyAgent(null);
    }
  };

  const handleDisconnect = async (agent: AgentStatus) => {
    const restore = Boolean(restoreFlags[agent.name]);
    setBusyAgent(agent.name);
    setError(null);
    try {
      const res = await client.disconnectAgent(agent.name, { restore });
      setActionMessage(
        `Disconnected ${agent.display_name}${
          res.restored_from ? ` — restored from ${res.restored_from}` : ""
        }.`,
      );
      await loadAgents();
      onAgentsChanged?.();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : `Failed to disconnect ${agent.display_name}.`,
      );
    } finally {
      setBusyAgent(null);
    }
  };

  const handleRotate = async (agent: AgentStatus) => {
    setBusyAgent(agent.name);
    setError(null);
    try {
      const res = await client.rotateAgentToken(agent.name);
      setActionMessage(
        `Rotated capability token for ${agent.display_name} → ${res.token_prefix}.`,
      );
      await loadAgents();
      onAgentsChanged?.();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : `Failed to rotate token for ${agent.display_name}.`,
      );
    } finally {
      setBusyAgent(null);
    }
  };

  const handleCopyConfig = async (agent: AgentStatus) => {
    setBusyAgent(agent.name);
    setError(null);
    try {
      const res = await client.getAgentSnippet(agent.name);
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(res.snippet);
        }
      } catch {
        // Clipboard permission can fail outside secure gesture; modal still displays snippet
      }
      setSnippetModal(res);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : `Failed to generate snippet for ${agent.display_name}.`,
      );
    } finally {
      setBusyAgent(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-vault-ink sm:text-2xl">
            AI Agents Multiplexer
          </h1>
          <p className="mt-1 max-w-[65ch] text-sm text-vault-muted">
            Inject SealMux capability tokens into local agent configurations without exposing raw vault secrets.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAgents()}
          className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-2 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {actionMessage ? (
        <div
          role="status"
          className="rounded-md border border-signal-ok/40 bg-emerald-950/35 px-4 py-2.5 text-xs text-signal-ok"
        >
          {actionMessage}
        </div>
      ) : null}

      {error ? (
        <div
          role="alert"
          className="rounded-md border border-signal-amber/50 bg-amber-950/35 px-4 py-2.5 text-xs text-signal-amber"
        >
          {error}
        </div>
      ) : null}

      {loading ? (
        <div className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel p-5">
          <p className="text-sm text-vault-muted">Detecting installed AI agents...</p>
          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2" aria-hidden="true">
            <div className="h-44 animate-pulse rounded-md border border-vault-hairline bg-vault-recess" />
            <div className="h-44 animate-pulse rounded-md border border-vault-hairline bg-vault-recess" />
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {agents.map((agent) => {
            const isBusy = busyAgent === agent.name;
            const restoreChecked = Boolean(restoreFlags[agent.name]);
            const stdioChecked = Boolean(stdioFlags[agent.name]);

            return (
              <article
                key={agent.name}
                aria-label={agent.display_name}
                className={`surface-panel flex flex-col justify-between rounded-lg border bg-vault-panel p-5 ${
                  agent.connected
                    ? "border-vault-hairline border-t-2 border-t-signal-ok/65"
                    : "border-vault-hairline"
                }`}
              >
                <div className="space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div
                        className={`rounded-md border p-2 ${
                          agent.connected
                            ? "border-signal-ok/40 bg-emerald-950/35 text-signal-ok"
                            : "border-vault-hairline-strong bg-vault-recess text-signal-amber"
                        }`}
                      >
                        <Bot className="h-4 w-4" aria-hidden="true" />
                      </div>
                      <div>
                        <h2 className="text-base font-semibold tracking-tight text-vault-ink">
                          {agent.display_name}
                        </h2>
                        <p className="font-mono text-xs text-vault-dim">{agent.name}</p>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-xs ${
                          agent.detected
                            ? "border-vault-hairline-strong bg-vault-elevated text-vault-ink"
                            : "border-vault-hairline bg-vault-recess text-vault-dim"
                        }`}
                      >
                        {agent.detected ? "detected" : "not detected"}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-xs ${
                          agent.connected
                            ? "border-signal-ok/40 bg-emerald-950/40 text-signal-ok"
                            : "border-vault-hairline bg-vault-recess text-vault-muted"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            agent.connected ? "bg-signal-ok" : "bg-vault-dim"
                          }`}
                          aria-hidden="true"
                        />
                        {agent.connected ? "connected" : "disconnected"}
                      </span>
                    </div>
                  </div>

                  <dl className="surface-recess space-y-1.5 rounded-md border border-vault-hairline bg-vault-recess p-3 text-xs">
                    <div className="flex flex-col gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-2">
                      <dt className="shrink-0 text-vault-dim">Config Path</dt>
                      <dd className="min-w-0 break-all font-mono text-vault-ink">
                        {agent.config_path}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-vault-dim">Format / Transport</dt>
                      <dd className="font-mono text-vault-muted">
                        {agent.format} · {agent.transport}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-vault-dim">Token Prefix</dt>
                      <dd className="inline-flex items-center gap-1 font-mono text-vault-ink">
                        <KeyRound className="h-3 w-3 text-signal-amber" aria-hidden="true" />
                        {agent.token_prefix ?? "None"}
                      </dd>
                    </div>
                  </dl>

                  <div className="flex flex-wrap items-center gap-4 text-xs text-vault-muted">
                    <label className="inline-flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={stdioChecked}
                        onChange={(e) =>
                          setStdioFlags((prev) => ({
                            ...prev,
                            [agent.name]: e.target.checked,
                          }))
                        }
                        className="h-3.5 w-3.5 rounded border-vault-hairline-strong bg-vault-recess accent-signal-amber"
                      />
                      <span>Use stdio on connect</span>
                    </label>

                    <label className="inline-flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={restoreChecked}
                        onChange={(e) =>
                          setRestoreFlags((prev) => ({
                            ...prev,
                            [agent.name]: e.target.checked,
                          }))
                        }
                        className="h-3.5 w-3.5 rounded border-vault-hairline-strong bg-vault-recess accent-signal-amber"
                      />
                      <span>Restore original backup</span>
                    </label>
                  </div>
                </div>

                <div className="mt-4 flex flex-wrap gap-2 border-t border-vault-hairline pt-4">
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleConnect(agent)}
                    className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-signal-amber bg-signal-amber px-3 py-1.5 text-xs font-semibold text-vault-recess hover:bg-signal-amber-hover disabled:opacity-50"
                  >
                    <Plug className="h-3.5 w-3.5" aria-hidden="true" />
                    Connect
                  </button>

                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleDisconnect(agent)}
                    className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60 disabled:opacity-50"
                  >
                    <Unplug className="h-3.5 w-3.5" aria-hidden="true" />
                    Disconnect
                  </button>

                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleRotate(agent)}
                    className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber disabled:opacity-50"
                  >
                    <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                    Rotate Token
                  </button>

                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleCopyConfig(agent)}
                    className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber disabled:opacity-50"
                  >
                    <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
                    Copy Config
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}

      <Modal
        open={snippetModal !== null}
        onClose={() => setSnippetModal(null)}
        title={snippetModal ? `Config Snippet — ${snippetModal.agent}` : "Config Snippet"}
        description="Scoped SealMux capability token snippet (not a vault secret). Copied to clipboard when permitted."
        maxWidthClass="max-w-xl"
      >
        {snippetModal ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2">
                <span className="rounded border border-vault-hairline-strong bg-vault-recess px-2 py-0.5 font-mono text-vault-ink">
                  {snippetModal.format}
                </span>
                <span className="font-mono text-vault-muted">
                  prefix: {snippetModal.token_prefix}
                </span>
              </div>
              <CopyButton value={snippetModal.snippet} label="Copy Snippet" />
            </div>

            <pre className="max-h-80 overflow-auto rounded-md border border-vault-hairline-strong bg-vault-recess p-3.5 font-mono text-xs text-vault-ink">
              <code>{snippetModal.snippet}</code>
            </pre>

            <div className="flex justify-end">
              <button
                type="button"
                data-autofocus
                onClick={() => setSnippetModal(null)}
                className="rounded-md border border-vault-hairline-strong bg-vault-elevated px-4 py-2 text-xs font-medium text-vault-ink hover:bg-vault-hairline"
              >
                Close
              </button>
            </div>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
