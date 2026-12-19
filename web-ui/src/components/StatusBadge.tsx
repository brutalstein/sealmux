import type {
  ApprovalTier,
  AuditDecision,
  CredentialKind,
  ImportAction,
  SessionStatus,
} from "../api/types.ts";

const KIND_LABELS: Record<CredentialKind, string> = {
  api_key: "API Key",
  oauth2: "OAuth 2.0",
  mail_account: "Mail Account",
  web_session: "Web Session",
  login_password: "Login + TOTP",
  totp_secret: "TOTP Secret",
  kv_bundle: "KV Bundle",
  ssh_server: "SSH Server",
};

export function KindBadge({ kind }: { kind: CredentialKind }) {
  return (
    <span className="inline-flex items-center rounded border border-vault-hairline-strong bg-vault-elevated px-2 py-0.5 font-mono text-xs tracking-tight text-vault-ink">
      {KIND_LABELS[kind]}
    </span>
  );
}

export function TierBadge({ tier }: { tier: ApprovalTier }) {
  const styles: Record<ApprovalTier, string> = {
    autonomous: "border-signal-ok/35 bg-emerald-950/40 text-signal-ok",
    log_notify: "border-signal-amber/40 bg-amber-950/40 text-signal-amber",
    block: "border-vault-hairline-strong bg-vault-recess text-vault-muted",
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs ${styles[tier]}`}
    >
      {tier}
    </span>
  );
}

export function SessionStatusBadge({ status }: { status: SessionStatus }) {
  if (!status) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded border border-vault-hairline bg-vault-recess px-2 py-0.5 font-mono text-xs text-vault-dim">
        <span className="h-1.5 w-1.5 rounded-full bg-vault-dim" aria-hidden="true" />
        static
      </span>
    );
  }

  const styles: Record<Exclude<SessionStatus, null>, string> = {
    active: "border-signal-ok/35 bg-emerald-950/40 text-signal-ok",
    refreshing: "border-signal-amber/40 bg-amber-950/35 text-signal-amber",
    healing: "border-signal-amber/50 bg-amber-950/45 text-signal-amber",
    expired: "border-amber-500/40 bg-amber-950/30 text-amber-200",
    needs_human: "border-signal-amber bg-amber-950/60 text-signal-amber-hover font-semibold",
  };

  const dotStyles: Record<Exclude<SessionStatus, null>, string> = {
    active: "bg-signal-ok",
    refreshing: "bg-signal-amber animate-pulse",
    healing: "bg-signal-amber animate-pulse",
    expired: "bg-amber-300",
    needs_human: "bg-signal-amber-hover animate-pulse",
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-xs ${styles[status]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotStyles[status]}`} aria-hidden="true" />
      {status}
    </span>
  );
}

export function DecisionBadge({ decision }: { decision: AuditDecision }) {
  const styles: Record<AuditDecision, string> = {
    ALLOW: "border-signal-ok/35 bg-emerald-950/40 text-signal-ok",
    SCRUBBED: "border-signal-amber/55 bg-amber-950/50 text-signal-amber font-semibold",
    ERROR: "border-amber-500/45 bg-amber-950/35 text-amber-200",
    DENY: "border-signal-deny/55 bg-red-950/60 text-signal-deny-text font-semibold",
  };

  const dotStyles: Record<AuditDecision, string> = {
    ALLOW: "bg-signal-ok",
    SCRUBBED: "bg-signal-amber",
    ERROR: "bg-amber-300",
    DENY: "bg-signal-deny",
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-xs ${styles[decision]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotStyles[decision]}`} aria-hidden="true" />
      {decision}
    </span>
  );
}

export function ImportActionBadge({ action }: { action: ImportAction }) {
  const styles: Record<ImportAction, string> = {
    create: "border-signal-ok/35 bg-emerald-950/40 text-signal-ok",
    update: "border-signal-amber/45 bg-amber-950/45 text-signal-amber",
    unchanged: "border-vault-hairline bg-vault-recess text-vault-muted",
  };

  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs ${styles[action]}`}
    >
      {action}
    </span>
  );
}
