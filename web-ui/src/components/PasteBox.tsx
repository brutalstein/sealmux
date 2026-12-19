import { type CSSProperties, type FormEvent, useId, useState } from "react";
import { ClipboardPaste } from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type { PasteStored } from "../api/types.ts";

export interface PasteBoxProps {
  client: SealMuxClient;
  /** Answer this agent request with what is pasted. */
  requestId?: string;
  /** The entry must be an SSH server. */
  serverRequired?: boolean;
  onStored: (stored: PasteStored) => void;
}

const FIELD =
  "surface-recess mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none";

/** A textarea has no password type, and pasted keys have several lines. */
const MASKED = { WebkitTextSecurity: "disc" } as CSSProperties;

/** Stores any pasted text. SealMux recognises it and picks a free name. */
export function PasteBox({
  client,
  requestId,
  serverRequired = false,
  onStored,
}: PasteBoxProps) {
  const id = useId();
  const [text, setText] = useState("");
  const [server, setServer] = useState("");
  const [confirm, setConfirm] = useState<{ fingerprint: string; differs: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (fingerprint?: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await client.paste({
        text,
        server: server.trim() || undefined,
        fingerprint,
        request_id: requestId,
      });
      if (res.status === "confirm_server") {
        setConfirm({ fingerprint: res.fingerprint, differs: res.differs });
        return;
      }
      setText("");
      setServer("");
      setConfirm(null);
      onStored(res);
    } catch (err) {
      setConfirm(null);
      setError(err instanceof ApiError ? err.message : "Could not store the text.");
    } finally {
      setBusy(false);
    }
  };

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    void submit();
  };

  return (
    <form onSubmit={onSubmit} className="space-y-3">
      <div>
        <label htmlFor={`${id}-text`} className="block text-xs font-medium text-vault-ink">
          {serverRequired ? "SSH key or password" : "Paste anything"}
        </label>
        <textarea
          id={`${id}-text`}
          rows={4}
          autoComplete="off"
          spellCheck={false}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            setConfirm(null);
          }}
          placeholder={
            serverRequired
              ? "Private key text, or the login password"
              : "An API key, an address, a list of passwords, an SSH key"
          }
          className={FIELD}
          style={MASKED}
        />
      </div>
      <div>
        <label htmlFor={`${id}-server`} className="block text-xs font-medium text-vault-ink">
          {serverRequired ? "Server" : "Server (only for an SSH login)"}
        </label>
        <input
          id={`${id}-server`}
          type="text"
          autoComplete="off"
          spellCheck={false}
          required={serverRequired}
          value={server}
          onChange={(e) => {
            setServer(e.target.value);
            setConfirm(null);
          }}
          placeholder="user@host, or a name from ~/.ssh/config"
          className={FIELD}
        />
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded-md border border-signal-amber/45 bg-amber-950/30 p-3 text-xs text-signal-amber"
        >
          {error}
        </div>
      ) : null}

      {confirm ? (
        <div
          role="alert"
          className="space-y-2 rounded-md border border-signal-amber/45 bg-amber-950/30 p-3 text-xs text-vault-ink"
        >
          {confirm.differs ? (
            <p className="text-signal-amber">
              known_hosts has a different key for this server. Someone may be intercepting the
              connection.
            </p>
          ) : null}
          <p>Is this the identity of your server? Nothing secret was sent yet.</p>
          <p className="font-mono break-all">{confirm.fingerprint}</p>
          <button
            type="button"
            disabled={busy}
            onClick={() => void submit(confirm.fingerprint)}
            className="tactile-btn rounded-md border border-signal-amber bg-signal-amber px-3 py-1.5 font-semibold text-vault-recess hover:bg-signal-amber-hover disabled:opacity-50"
          >
            Yes, this is my server
          </button>
        </div>
      ) : (
        <button
          type="submit"
          disabled={busy || text.trim() === ""}
          className="tactile-btn inline-flex items-center gap-2 rounded-md border border-signal-amber bg-signal-amber px-3.5 py-2 text-xs font-semibold text-vault-recess hover:bg-signal-amber-hover disabled:opacity-50"
        >
          <ClipboardPaste className="h-3.5 w-3.5" aria-hidden="true" />
          {busy ? "Storing..." : "Store"}
        </button>
      )}
    </form>
  );
}
