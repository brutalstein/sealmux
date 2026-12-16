import { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";

export interface CopyButtonProps {
  value: string;
  label?: string;
  copiedLabel?: string;
  ariaLabel?: string;
  className?: string;
}

export function CopyButton({
  value,
  label = "Copy",
  copiedLabel = "Copied",
  ariaLabel,
  className = "",
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) {
      return;
    }
    const timer = window.setTimeout(() => setCopied(false), 1800);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const handleCopy = async () => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(value);
      }
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      aria-label={ariaLabel ?? label}
      className={`inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-2.5 py-1.5 text-xs font-medium text-vault-ink transition-colors hover:border-signal-amber/60 hover:text-signal-amber ${className}`}
    >
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 text-signal-ok" aria-hidden="true" />
          <span>{copiedLabel}</span>
        </>
      ) : (
        <>
          <Copy className="h-3.5 w-3.5 text-vault-muted" aria-hidden="true" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}
