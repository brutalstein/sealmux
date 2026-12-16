import { randomUUID } from "node:crypto";
import type { MailOtpFilter, NeedMessage, NeedWhat, ProvideMessage } from "./protocol.js";
import { SidecarError } from "./protocol.js";

interface PendingNeed {
  requestId: string;
  what: NeedWhat;
  timer: ReturnType<typeof setTimeout>;
  resolve: (value: string) => void;
  reject: (err: Error) => void;
}

export interface SecretsBrokerOptions {
  emitNeed: (msg: NeedMessage) => void;
  defaultTimeoutMs?: number;
}

/**
 * Transient promise-based broker for `need`/`provide` secret delivery.
 * Secrets are never stored beyond resolving the pending promise.
 */
export class SecretsBroker {
  private readonly emitNeed: (msg: NeedMessage) => void;
  private readonly defaultTimeoutMs: number;
  private readonly pending = new Map<string, PendingNeed>();

  constructor(options: SecretsBrokerOptions) {
    this.emitNeed = options.emitNeed;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 60_000;
  }

  requestSecret(
    requestId: string,
    what: NeedWhat,
    filter?: MailOtpFilter,
    timeoutMs?: number,
  ): Promise<string> {
    const id = randomUUID();
    const effectiveTimeout = Math.max(1, timeoutMs ?? this.defaultTimeoutMs);

    return new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new SidecarError("timeout", `Timed out waiting for secret "${what}"`));
      }, effectiveTimeout);

      this.pending.set(id, {
        requestId,
        what,
        timer,
        resolve,
        reject,
      });

      const msg: NeedMessage = {
        type: "need",
        id,
        request_id: requestId,
        what,
        ...(filter !== undefined ? { filter } : {}),
      };
      this.emitNeed(msg);
    });
  }

  resolveProvide(msg: ProvideMessage): boolean {
    const entry = this.pending.get(msg.id);
    if (!entry) {
      return false;
    }
    this.pending.delete(msg.id);
    clearTimeout(entry.timer);

    if (typeof msg.error === "string") {
      entry.reject(new SidecarError("heal_failed", `Secret "${entry.what}" unavailable: ${msg.error}`));
      return true;
    }
    if (typeof msg.value === "string") {
      entry.resolve(msg.value);
      return true;
    }
    entry.reject(new SidecarError("invalid_request", `Malformed provide response for "${entry.what}"`));
    return true;
  }

  cancelRequest(requestId: string, reason = "Request cancelled"): void {
    for (const [id, entry] of this.pending.entries()) {
      if (entry.requestId === requestId) {
        this.pending.delete(id);
        clearTimeout(entry.timer);
        entry.reject(new SidecarError("heal_failed", reason));
      }
    }
  }

  disposeAll(reason = "Sidecar shutting down"): void {
    for (const [id, entry] of this.pending.entries()) {
      this.pending.delete(id);
      clearTimeout(entry.timer);
      entry.reject(new SidecarError("heal_failed", reason));
    }
  }

  pendingCount(): number {
    return this.pending.size;
  }
}

/**
 * Redacts a secret string and Playwright `.fill(...)` argument echoes from error text.
 */
export function scrubSecretText(text: string, secret?: string): string {
  let scrubbed = text
    .replace(/(\.fill\s*\()\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)/g, "$1[REDACTED]")
    .replace(/(\bfill\s*\(\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*,\s*)(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')/g, "$1[REDACTED]");

  if (secret !== undefined && secret.length > 0) {
    // Always redact quoted forms regardless of secret length
    scrubbed = scrubbed
      .replaceAll(`"${secret}"`, `"[REDACTED]"`)
      .replaceAll(`'${secret}'`, `'[REDACTED]'`);
    if (secret.length >= 4) {
      scrubbed = scrubbed.replaceAll(secret, "[REDACTED]");
    }
  }

  return scrubbed;
}
