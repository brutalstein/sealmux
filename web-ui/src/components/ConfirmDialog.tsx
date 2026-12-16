import { AlertTriangle } from "lucide-react";
import { Modal } from "./Modal.tsx";

export interface ConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
  title: string;
  description: string;
  confirmLabel: string;
  cancelLabel?: string;
  tone?: "critical" | "amber";
  busy?: boolean;
  error?: string | null;
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel,
  cancelLabel = "Cancel",
  tone = "critical",
  busy = false,
  error = null,
}: ConfirmDialogProps) {
  const confirmButtonClass =
    tone === "critical"
      ? "bg-signal-deny-solid text-white hover:bg-red-600 border-red-500/60"
      : "bg-signal-amber text-vault-recess hover:bg-signal-amber-hover border-signal-amber";

  return (
    <Modal open={open} onClose={onClose} title={title} maxWidthClass="max-w-md">
      <div className="space-y-4">
        <div className="flex items-start gap-3">
          <div
            className={`mt-0.5 rounded-md border p-2 ${
              tone === "critical"
                ? "border-signal-deny/40 bg-red-950/50 text-signal-deny-text"
                : "border-signal-amber/40 bg-amber-950/40 text-signal-amber"
            }`}
          >
            <AlertTriangle className="h-4 w-4" aria-hidden="true" />
          </div>
          <p className="text-sm leading-relaxed text-vault-muted">{description}</p>
        </div>

        {error ? (
          <div
            role="alert"
            className="rounded-md border border-signal-deny/40 bg-red-950/40 px-3 py-2 text-xs text-signal-deny-text"
          >
            {error}
          </div>
        ) : null}

        <div className="flex flex-wrap justify-end gap-2.5 pt-2">
          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            className="rounded-md border border-vault-hairline-strong bg-vault-elevated px-3.5 py-2 text-sm font-medium text-vault-ink transition-colors hover:bg-vault-hairline disabled:opacity-50"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            data-autofocus
            onClick={() => void onConfirm()}
            disabled={busy}
            className={`rounded-md border px-3.5 py-2 text-sm font-semibold transition-colors disabled:opacity-50 ${confirmButtonClass}`}
          >
            {busy ? "Working..." : confirmLabel}
          </button>
        </div>
      </div>
    </Modal>
  );
}
