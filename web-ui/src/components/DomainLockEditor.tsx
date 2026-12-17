import { useId, useState, type KeyboardEvent } from "react";
import { Globe, Plus, X } from "lucide-react";
import { validateDomainPattern } from "../lib/domain.ts";

export interface DomainLockEditorProps {
  domains: string[];
  onChange: (domains: string[]) => void;
  pendingInput?: string;
  onPendingInputChange?: (value: string) => void;
  label?: string;
  helperText?: string;
  placeholder?: string;
  externalError?: string | null;
}

export function DomainLockEditor({
  domains,
  onChange,
  pendingInput,
  onPendingInputChange,
  label = "Domain-Lock patterns",
  helperText = "Allow exact hosts (api.openai.com) or subdomain wildcards (*.openai.com). Rejects bare *, IPs, schemes, and paths.",
  placeholder = "api.openai.com or *.example.com",
  externalError = null,
}: DomainLockEditorProps) {
  const inputId = useId();
  const errorId = useId();
  const [internalInput, setInternalInput] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  const inputValue = pendingInput !== undefined ? pendingInput : internalInput;
  const setInputValue = (next: string) => {
    if (onPendingInputChange) {
      onPendingInputChange(next);
    } else {
      setInternalInput(next);
    }
  };

  const commitDomain = () => {
    const result = validateDomainPattern(inputValue);
    if (!result.valid) {
      setLocalError(result.error);
      return;
    }
    if (domains.includes(result.normalized)) {
      setLocalError(`"${result.normalized}" is already in the Domain-Lock list.`);
      return;
    }
    onChange([...domains, result.normalized]);
    setInputValue("");
    setLocalError(null);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Enter" || event.key === ",") {
      event.preventDefault();
      commitDomain();
    }
  };

  const removeDomain = (domainToRemove: string) => {
    onChange(domains.filter((item) => item !== domainToRemove));
  };

  const activeError = localError ?? externalError;

  return (
    <div className="space-y-2">
      <label htmlFor={inputId} className="block text-sm font-medium text-vault-ink">
        {label}
      </label>

      <div className="flex flex-col gap-2 sm:flex-row">
        <div className="relative flex-1">
          <Globe
            className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-vault-dim"
            aria-hidden="true"
          />
          <input
            id={inputId}
            type="text"
            value={inputValue}
            autoComplete="off"
            spellCheck={false}
            placeholder={placeholder}
            aria-invalid={activeError ? "true" : undefined}
            aria-describedby={activeError ? errorId : undefined}
            onChange={(event) => {
              setInputValue(event.target.value);
              if (localError) {
                setLocalError(null);
              }
            }}
            onKeyDown={handleKeyDown}
            className="surface-recess w-full rounded-md border border-vault-hairline-strong bg-vault-recess py-2 pr-3 pl-9 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
          />
        </div>
        <button
          type="button"
          onClick={commitDomain}
          className="tactile-btn inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3.5 py-2 text-sm font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
        >
          <Plus className="h-4 w-4" aria-hidden="true" />
          Add Domain
        </button>
      </div>

      {activeError ? (
        <p id={errorId} role="alert" className="text-xs text-signal-amber">
          {activeError}
        </p>
      ) : (
        <p className="text-xs text-vault-dim">{helperText}</p>
      )}

      {domains.length > 0 ? (
        <ul className="flex flex-wrap gap-1.5 pt-1" aria-label="Allowed domain patterns">
          {domains.map((domain) => (
            <li
              key={domain}
              className="inline-flex items-center gap-1.5 rounded border border-signal-amber/35 bg-signal-amber/10 px-2.5 py-1 font-mono text-xs text-vault-ink"
            >
              <span>{domain}</span>
              <button
                type="button"
                onClick={() => removeDomain(domain)}
                aria-label={`Remove ${domain}`}
                className="rounded p-0.5 text-vault-muted transition-colors hover:bg-vault-elevated hover:text-vault-ink"
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
