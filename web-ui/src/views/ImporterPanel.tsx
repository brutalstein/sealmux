import { useRef, useState, type ChangeEvent, type DragEvent } from "react";
import { AlertTriangle, CheckCircle2, FileUp, Play, RefreshCw, Upload } from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type { ImportFormat, ImportResponse } from "../api/types.ts";
import { DomainLockEditor } from "../components/DomainLockEditor.tsx";
import { ImportActionBadge, KindBadge } from "../components/StatusBadge.tsx";
import { detectImportFormat, IMPORT_FORMAT_LABELS } from "../lib/importFormat.ts";

export interface ImporterPanelProps {
  client: SealMuxClient;
  onApplied: () => void;
}

async function readFileAsText(file: File): Promise<string> {
  if (typeof file.text === "function") {
    return file.text();
  }
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
    reader.onerror = () => reject(reader.error ?? new Error("Unable to read file"));
    reader.readAsText(file);
  });
}

export function ImporterPanel({ client, onApplied }: ImporterPanelProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [dragging, setDragging] = useState(false);
  const [fileMeta, setFileMeta] = useState<{ name: string; bytes: number } | null>(null);
  const [stagedContent, setStagedContent] = useState<string | null>(null);
  const [detectedFormat, setDetectedFormat] = useState<ImportFormat>("dotenv");
  const [format, setFormat] = useState<ImportFormat>("dotenv");
  const [defaultDomains, setDefaultDomains] = useState<string[]>([]);

  const [preview, setPreview] = useState<ImportResponse | null>(null);
  const [appliedReport, setAppliedReport] = useState<ImportResponse | null>(null);
  const [busyMode, setBusyMode] = useState<"dry_run" | "apply" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runImport = async (
    content: string,
    selectedFormat: ImportFormat,
    dryRun: boolean,
    domains: string[],
  ) => {
    setBusyMode(dryRun ? "dry_run" : "apply");
    setError(null);
    if (dryRun) {
      setAppliedReport(null);
    }
    try {
      const result = await client.importCredentials({
        format: selectedFormat,
        content,
        dry_run: dryRun,
        ...(domains.length > 0 ? { domains } : {}),
      });
      if (dryRun) {
        setPreview(result);
      } else {
        setAppliedReport(result);
        setPreview(null);
        setStagedContent(null);
        setFileMeta(null);
        onApplied();
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Import request failed.");
      }
    } finally {
      setBusyMode(null);
    }
  };

  const handleSelectedFile = async (file: File) => {
    try {
      const content = await readFileAsText(file);
      const detected = detectImportFormat(file.name, content);
      setFileMeta({ name: file.name, bytes: file.size });
      setStagedContent(content);
      setDetectedFormat(detected);
      setFormat(detected);
      await runImport(content, detected, true, defaultDomains);
    } catch {
      setError("Could not read selected file.");
    }
  };

  const handleFileInputChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) {
      void handleSelectedFile(file);
    }
    event.target.value = "";
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files[0];
    if (file) {
      void handleSelectedFile(file);
    }
  };

  return (
    <section
      id="credential-importer"
      aria-label="Credential Importer"
      className="surface-panel rounded-lg border border-vault-hairline bg-vault-panel p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold tracking-tight text-vault-ink">
            Credential Importer (Dry-Run First)
          </h2>
          <p className="mt-1 max-w-[65ch] text-sm text-vault-muted">
            Drop or choose Bitwarden JSON, <code className="font-mono text-xs">.env</code>, browser CSV, or SealMux JSON. Raw secrets stay masked and are previewed before sealing.
          </p>
        </div>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-[1.2fr_1fr]">
        {/* Dropzone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          className={`surface-recess flex flex-col items-center justify-center rounded-md border border-dashed p-6 text-center transition-colors ${
            dragging
              ? "border-signal-amber bg-signal-amber/10"
              : "border-vault-hairline-strong bg-vault-recess"
          }`}
        >
          <div className="rounded-md border border-vault-hairline-strong bg-vault-panel p-2.5 text-signal-amber">
            <Upload className="h-5 w-5" aria-hidden="true" />
          </div>
          <p className="mt-3 text-sm font-medium text-vault-ink">
            Drag and drop export file here
          </p>
          <p className="mt-1 text-xs text-vault-dim">
            Supports <code className="font-mono">.json</code>, <code className="font-mono">.env</code>, and <code className="font-mono">.csv</code>
          </p>
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.env,.csv,.txt"
            aria-label="Import credentials file"
            onChange={handleFileInputChange}
            className="sr-only"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="tactile-btn mt-3 inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3.5 py-2 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
          >
            <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
            Choose File
          </button>

          {fileMeta ? (
            <div className="mt-3 rounded border border-vault-hairline bg-vault-panel px-3 py-1.5 font-mono text-xs text-vault-muted">
              Staged: <span className="text-vault-ink">{fileMeta.name}</span> ({fileMeta.bytes} B · auto:{" "}
              {detectedFormat})
            </div>
          ) : null}
        </div>

        {/* Format override & optional Domain-Lock */}
        <div className="surface-recess space-y-4 rounded-md border border-vault-hairline bg-vault-recess p-4">
          <div>
            <label htmlFor="import-format" className="block text-sm font-medium text-vault-ink">
              Format Override
            </label>
            <select
              id="import-format"
              value={format}
              onChange={(e) => {
                const nextFormat = e.target.value as ImportFormat;
                setFormat(nextFormat);
                if (stagedContent !== null) {
                  void runImport(stagedContent, nextFormat, true, defaultDomains);
                }
              }}
              className="mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
            >
              {(Object.keys(IMPORT_FORMAT_LABELS) as ImportFormat[]).map((key) => (
                <option key={key} value={key}>
                  {IMPORT_FORMAT_LABELS[key]} ({key})
                </option>
              ))}
            </select>
          </div>

          <DomainLockEditor
            domains={defaultDomains}
            onChange={setDefaultDomains}
            label="Default Domain-Lock (optional)"
            helperText="Applied to imported entries that lack domain bindings."
          />

          {stagedContent !== null ? (
            <button
              type="button"
              disabled={busyMode !== null}
              onClick={() => void runImport(stagedContent, format, true, defaultDomains)}
              className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber disabled:opacity-50"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              {busyMode === "dry_run" ? "Running Dry-Run..." : "Re-run Dry-Run"}
            </button>
          ) : null}
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          className="mt-4 rounded-md border border-signal-amber/50 bg-amber-950/35 px-4 py-2.5 text-xs text-signal-amber"
        >
          {error}
        </div>
      ) : null}

      {appliedReport ? (
        <div
          role="status"
          className="mt-4 flex flex-wrap items-center gap-2 rounded-md border border-signal-ok/40 bg-emerald-950/35 px-4 py-3 text-sm text-signal-ok"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            Import applied: {appliedReport.created} created, {appliedReport.updated} updated,{" "}
            {appliedReport.unchanged} unchanged.
          </span>
        </div>
      ) : null}

      {preview ? (
        <div className="mt-5 space-y-4 border-t border-vault-hairline pt-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-vault-ink">Dry-Run Diff Preview</span>
              <span className="rounded border border-signal-ok/35 bg-emerald-950/40 px-2 py-0.5 font-mono text-xs text-signal-ok">
                create: {preview.created}
              </span>
              <span className="rounded border border-signal-amber/40 bg-amber-950/40 px-2 py-0.5 font-mono text-xs text-signal-amber">
                update: {preview.updated}
              </span>
              <span className="rounded border border-vault-hairline bg-vault-recess px-2 py-0.5 font-mono text-xs text-vault-muted">
                unchanged: {preview.unchanged}
              </span>
            </div>

            <button
              type="button"
              disabled={busyMode !== null || stagedContent === null}
              onClick={() => {
                if (stagedContent !== null) {
                  void runImport(stagedContent, format, false, defaultDomains);
                }
              }}
              className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-signal-amber bg-signal-amber px-4 py-2 text-xs font-semibold text-vault-recess hover:bg-signal-amber-hover disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              {busyMode === "apply" ? "Applying..." : "Apply Import"}
            </button>
          </div>

          {preview.warnings.length > 0 ? (
            <div className="rounded-md border border-signal-amber/45 bg-amber-950/30 p-3 text-xs text-signal-amber">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Warnings ({preview.warnings.length})</span>
              </div>
              <ul className="mt-1.5 list-disc space-y-0.5 pl-5 font-mono">
                {preview.warnings.map((warning, index) => (
                  <li key={`${index}-${warning}`}>{warning}</li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="overflow-x-auto rounded-md border border-vault-hairline">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-vault-hairline bg-vault-recess text-vault-muted">
                <tr>
                  <th className="px-3 py-2 font-medium">Handle</th>
                  <th className="px-3 py-2 font-medium">Kind</th>
                  <th className="px-3 py-2 font-medium">Allowed Domains</th>
                  <th className="px-3 py-2 font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-vault-hairline">
                {preview.items.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-3 py-4 text-center text-vault-dim">
                      No credentials parsed from this file.
                    </td>
                  </tr>
                ) : (
                  preview.items.map((item) => (
                    <tr key={`${item.handle}-${item.action}`} className="hover:bg-vault-elevated/40">
                      <td className="px-3 py-2 font-mono text-vault-ink">{item.handle}</td>
                      <td className="px-3 py-2">
                        <KindBadge kind={item.kind} />
                      </td>
                      <td className="px-3 py-2 font-mono text-vault-muted">
                        {item.allowed_domains.length > 0
                          ? item.allowed_domains.join(", ")
                          : "—"}
                      </td>
                      <td className="px-3 py-2">
                        <ImportActionBadge action={item.action} />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </section>
  );
}
