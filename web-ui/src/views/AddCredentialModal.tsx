import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Plus, Sparkles, Trash2 } from "lucide-react";
import { ApiError, SealMuxClient } from "../api/client.ts";
import type {
  ApprovalTier,
  CreateCredentialRequest,
  CredentialKind,
  CredentialSecretPayload,
  CredentialSummary,
  DetectSecretResponse,
} from "../api/types.ts";
import { DomainLockEditor } from "../components/DomainLockEditor.tsx";
import { Modal } from "../components/Modal.tsx";
import { validateDomainPattern } from "../lib/domain.ts";

/** Servers need a confirmed identity, so they are added through "Paste anything". */
type FormKind = Exclude<CredentialKind, "ssh_server">;

export interface AddCredentialModalProps {
  open: boolean;
  onClose: () => void;
  client: SealMuxClient;
  onCreated: (created: CredentialSummary) => void;
}

interface KvPair {
  id: string;
  key: string;
  value: string;
}

function splitCommaList(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

let kvCounter = 0;
function makeKvPair(): KvPair {
  kvCounter += 1;
  return { id: `kv-${kvCounter}`, key: "", value: "" };
}

export function AddCredentialModal({
  open,
  onClose,
  client,
  onCreated,
}: AddCredentialModalProps) {
  const [handle, setHandle] = useState("");
  const [kind, setKind] = useState<FormKind>("api_key");
  const [domains, setDomains] = useState<string[]>([]);
  const [pendingDomain, setPendingDomain] = useState("");
  const [domainError, setDomainError] = useState<string | null>(null);
  const [tagsText, setTagsText] = useState("");
  const [approvalTier, setApprovalTier] = useState<ApprovalTier>("autonomous");
  const [methodsText, setMethodsText] = useState("");
  const [pathsText, setPathsText] = useState("");

  // Secret fields (cleared on submit and close; never displayed in plain text)
  const [apiKeyValue, setApiKeyValue] = useState("");
  const [headerTemplate, setHeaderTemplate] = useState("");
  const [allowBodyInjection, setAllowBodyInjection] = useState(false);
  const [detectedProviderId, setDetectedProviderId] = useState<string | null>(null);
  const [detection, setDetection] = useState<DetectSecretResponse | null>(null);

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [loginUrl, setLoginUrl] = useState("");

  const [email, setEmail] = useState("");
  const [imapHost, setImapHost] = useState("");
  const [imapPort, setImapPort] = useState("");
  const [smtpHost, setSmtpHost] = useState("");
  const [smtpPort, setSmtpPort] = useState("");
  const [oauthHandle, setOauthHandle] = useState("");

  const [oauthProvider, setOauthProvider] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [accessToken, setAccessToken] = useState("");
  const [refreshToken, setRefreshToken] = useState("");
  const [expiresIn, setExpiresIn] = useState("");
  const [scopesText, setScopesText] = useState("");

  const [recipe, setRecipe] = useState("");
  const [keepaliveUrl, setKeepaliveUrl] = useState("");

  const [kvPairs, setKvPairs] = useState<KvPair[]>(() => [makeKvPair()]);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const resetAllFields = useCallback(() => {
    setHandle("");
    setKind("api_key");
    setDomains([]);
    setPendingDomain("");
    setDomainError(null);
    setTagsText("");
    setApprovalTier("autonomous");
    setMethodsText("");
    setPathsText("");

    setApiKeyValue("");
    setHeaderTemplate("");
    setAllowBodyInjection(false);
    setDetectedProviderId(null);
    setDetection(null);

    setUsername("");
    setPassword("");
    setTotp("");
    setLoginUrl("");

    setEmail("");
    setImapHost("");
    setImapPort("");
    setSmtpHost("");
    setSmtpPort("");
    setOauthHandle("");

    setOauthProvider("");
    setClientId("");
    setClientSecret("");
    setAccessToken("");
    setRefreshToken("");
    setExpiresIn("");
    setScopesText("");

    setRecipe("");
    setKeepaliveUrl("");
    setKvPairs([makeKvPair()]);

    setSubmitError(null);
    setSubmitting(false);
  }, []);

  useEffect(() => {
    if (!open) {
      resetAllFields();
    }
  }, [open, resetAllFields]);

  useEffect(() => {
    if (!open || kind !== "api_key" || apiKeyValue.trim().length < 8) {
      setDetection(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void (async () => {
        try {
          const res = await client.detectSecret(apiKeyValue);
          if (!cancelled) {
            setDetection(res);
          }
        } catch {
          if (!cancelled) {
            setDetection(null);
          }
        }
      })();
    }, 100);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [open, kind, apiKeyValue, client]);

  const handleClose = () => {
    if (submitting) {
      return;
    }
    resetAllFields();
    onClose();
  };

  const buildSecretPayload = (): { secret?: CredentialSecretPayload; error?: string } => {
    switch (kind) {
      case "api_key": {
        if (apiKeyValue.length === 0) {
          return { error: "API key secret value is required." };
        }
        return {
          secret: {
            value: apiKeyValue,
            ...(headerTemplate.trim() ? { header_template: headerTemplate.trim() } : {}),
          },
        };
      }
      case "login_password": {
        if (!username.trim() || !password) {
          return { error: "Username and password are required." };
        }
        return {
          secret: {
            username: username.trim(),
            password,
            ...(totp.trim() ? { totp: totp.trim() } : {}),
            ...(loginUrl.trim() ? { login_url: loginUrl.trim() } : {}),
          },
        };
      }
      case "totp_secret": {
        if (!totp.trim()) {
          return { error: "TOTP secret (otpauth URI or Base32) is required." };
        }
        return {
          secret: { totp: totp.trim() },
        };
      }
      case "mail_account": {
        if (!email.trim() || !imapHost.trim() || !smtpHost.trim()) {
          return { error: "Email, IMAP host, and SMTP host are required." };
        }
        const parsedImapPort = imapPort.trim() ? Number(imapPort.trim()) : undefined;
        const parsedSmtpPort = smtpPort.trim() ? Number(smtpPort.trim()) : undefined;
        if (
          (parsedImapPort !== undefined && (!Number.isInteger(parsedImapPort) || parsedImapPort <= 0)) ||
          (parsedSmtpPort !== undefined && (!Number.isInteger(parsedSmtpPort) || parsedSmtpPort <= 0))
        ) {
          return { error: "IMAP and SMTP ports must be positive integers." };
        }
        return {
          secret: {
            email: email.trim(),
            ...(username.trim() ? { username: username.trim() } : {}),
            ...(password ? { password } : {}),
            imap_host: imapHost.trim(),
            ...(parsedImapPort !== undefined ? { imap_port: parsedImapPort } : {}),
            smtp_host: smtpHost.trim(),
            ...(parsedSmtpPort !== undefined ? { smtp_port: parsedSmtpPort } : {}),
            ...(oauthHandle.trim() ? { oauth_handle: oauthHandle.trim() } : {}),
          },
        };
      }
      case "oauth2": {
        if (!oauthProvider.trim() || !clientId.trim()) {
          return { error: "OAuth provider and Client ID are required." };
        }
        const parsedExpires = expiresIn.trim() ? Number(expiresIn.trim()) : undefined;
        if (
          parsedExpires !== undefined &&
          (!Number.isFinite(parsedExpires) || parsedExpires < 0)
        ) {
          return { error: "Expires-in seconds must be zero or a positive number." };
        }
        const scopes = splitCommaList(scopesText);
        return {
          secret: {
            provider: oauthProvider.trim(),
            client_id: clientId.trim(),
            ...(clientSecret ? { client_secret: clientSecret } : {}),
            ...(accessToken ? { access_token: accessToken } : {}),
            ...(refreshToken ? { refresh_token: refreshToken } : {}),
            ...(parsedExpires !== undefined ? { expires_in: parsedExpires } : {}),
            ...(scopes.length > 0 ? { scopes } : {}),
          },
        };
      }
      case "web_session": {
        if (!loginUrl.trim()) {
          return { error: "Login URL is required for web_session credentials." };
        }
        return {
          secret: {
            login_url: loginUrl.trim(),
            ...(username.trim() ? { username: username.trim() } : {}),
            ...(password ? { password } : {}),
            ...(totp.trim() ? { totp: totp.trim() } : {}),
            ...(recipe.trim() ? { recipe: recipe.trim() } : {}),
            ...(keepaliveUrl.trim() ? { keepalive_url: keepaliveUrl.trim() } : {}),
          },
        };
      }
      case "kv_bundle": {
        const fields: Record<string, string> = {};
        for (const pair of kvPairs) {
          const trimmedKey = pair.key.trim();
          if (trimmedKey.length > 0) {
            fields[trimmedKey] = pair.value;
          }
        }
        if (Object.keys(fields).length === 0) {
          return { error: "Add at least one key/value field for kv_bundle." };
        }
        return { secret: { fields } };
      }
    }
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmitError(null);
    setDomainError(null);

    const trimmedHandle = handle.trim();
    if (!trimmedHandle) {
      setSubmitError("Handle is required.");
      return;
    }

    let finalDomains = domains;
    if (pendingDomain.trim().length > 0) {
      const check = validateDomainPattern(pendingDomain);
      if (!check.valid) {
        setDomainError(check.error);
        return;
      }
      if (!finalDomains.includes(check.normalized)) {
        finalDomains = [...finalDomains, check.normalized];
      }
    }

    const { secret, error: secretErr } = buildSecretPayload();
    if (!secret || secretErr) {
      setSubmitError(secretErr ?? "Invalid secret fields.");
      return;
    }

    const payload: CreateCredentialRequest = {
      handle: trimmedHandle,
      kind,
      allowed_domains: finalDomains,
      tags: splitCommaList(tagsText),
      approval_tier: approvalTier,
      allowed_methods: splitCommaList(methodsText).map((m) => m.toUpperCase()),
      allowed_paths: splitCommaList(pathsText),
      allow_body_injection: allowBodyInjection,
      ...(detectedProviderId ? { provider_id: detectedProviderId } : {}),
      secret,
    };

    setSubmitting(true);
    try {
      const created = await client.createCredential(payload);
      resetAllFields();
      onCreated(created);
      onClose();
    } catch (err) {
      if (err instanceof ApiError) {
        setSubmitError(`${err.code}: ${err.message}`);
      } else {
        setSubmitError("Failed to create credential.");
      }
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title="Seal New Credential"
      description="Write-only entry. Secrets are encrypted into the vault and never read back to the UI."
      maxWidthClass="max-w-2xl"
    >
      <form onSubmit={(e) => void handleSubmit(e)} autoComplete="off" className="space-y-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="cred-handle" className="block text-sm font-medium text-vault-ink">
              Handle
            </label>
            <input
              id="cred-handle"
              data-autofocus
              type="text"
              required
              autoComplete="off"
              spellCheck={false}
              placeholder="openai_prod"
              value={handle}
              onChange={(e) => setHandle(e.target.value)}
              className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="cred-kind" className="block text-sm font-medium text-vault-ink">
              Credential Kind
            </label>
            <select
              id="cred-kind"
              value={kind}
              onChange={(e) => setKind(e.target.value as FormKind)}
              className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
            >
              <option value="api_key">api_key — API Key / Bearer Token</option>
              <option value="oauth2">oauth2 — OAuth 2.0 Client & Tokens</option>
              <option value="mail_account">mail_account — IMAP / SMTP Mail Account</option>
              <option value="web_session">web_session — Browser Vault Session</option>
              <option value="login_password">login_password — Username, Password & TOTP</option>
              <option value="totp_secret">totp_secret — Standalone TOTP Seed</option>
              <option value="kv_bundle">kv_bundle — Key-Value Secret Bundle</option>
            </select>
          </div>
        </div>

        <DomainLockEditor
          domains={domains}
          onChange={setDomains}
          pendingInput={pendingDomain}
          onPendingInputChange={(val) => {
            setPendingDomain(val);
            if (domainError) {
              setDomainError(null);
            }
          }}
          externalError={domainError}
        />

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div>
            <label htmlFor="cred-tier" className="block text-sm font-medium text-vault-ink">
              Approval Tier
            </label>
            <select
              id="cred-tier"
              value={approvalTier}
              onChange={(e) => setApprovalTier(e.target.value as ApprovalTier)}
              className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
            >
              <option value="autonomous">autonomous</option>
              <option value="log_notify">log_notify</option>
              <option value="block">block</option>
            </select>
          </div>

          <div>
            <label htmlFor="cred-tags" className="block text-sm font-medium text-vault-ink">
              Tags (comma-separated)
            </label>
            <input
              id="cred-tags"
              type="text"
              autoComplete="off"
              placeholder="llm, prod"
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="cred-methods" className="block text-sm font-medium text-vault-ink">
              Allowed Methods
            </label>
            <input
              id="cred-methods"
              type="text"
              autoComplete="off"
              placeholder="GET, POST"
              value={methodsText}
              onChange={(e) => setMethodsText(e.target.value)}
              className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
            />
          </div>
        </div>

        <div>
          <label htmlFor="cred-paths" className="block text-sm font-medium text-vault-ink">
            Allowed Path Patterns (optional, comma-separated)
          </label>
          <input
            id="cred-paths"
            type="text"
            autoComplete="off"
            placeholder="/v1/chat/completions, /v1/models"
            value={pathsText}
            onChange={(e) => setPathsText(e.target.value)}
            className="surface-recess mt-1.5 w-full rounded-md border border-vault-hairline-strong bg-vault-recess px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
          />
        </div>

        {/* Kind-specific Secret Material */}
        <fieldset className="surface-recess space-y-3 rounded-md border border-vault-hairline-strong bg-vault-recess p-4">
          <legend className="px-1.5 text-xs font-semibold text-signal-amber">
            Secret Payload ({kind}) — Masked Write-Only
          </legend>

          {kind === "api_key" ? (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="secret-api-value" className="block text-xs font-medium text-vault-ink">
                    API Key Value *
                  </label>
                  <input
                    id="secret-api-value"
                    type="password"
                    autoComplete="off"
                    required
                    value={apiKeyValue}
                    onChange={(e) => setApiKeyValue(e.target.value)}
                    className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="secret-header-tpl" className="block text-xs font-medium text-vault-ink">
                    Header Template (optional)
                  </label>
                  <input
                    id="secret-header-tpl"
                    type="text"
                    autoComplete="off"
                    placeholder="Bearer {{value}}"
                    value={headerTemplate}
                    onChange={(e) => setHeaderTemplate(e.target.value)}
                    className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                  />
                </div>
              </div>

              {(() => {
                const topCandidate = detection?.candidates[0];
                if (!detection || (!topCandidate && !detection.non_secret_warning)) {
                  return null;
                }
                return (
                  <div
                    data-testid="detection-preview"
                    className="rounded-md border border-signal-amber/40 bg-vault-panel px-3.5 py-2.5 text-xs"
                  >
                    {topCandidate ? (
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-1.5 font-medium text-vault-ink">
                            <Sparkles className="h-3.5 w-3.5 text-signal-amber" aria-hidden="true" />
                            <span>
                              Detected provider:{" "}
                              <strong>{topCandidate.display_name}</strong> (
                              {topCandidate.confidence} confidence)
                            </span>
                          </div>
                          <p className="text-vault-muted">{topCandidate.reason}</p>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            setDetectedProviderId(topCandidate.provider_id);
                            if (detection.proposed_handle) {
                              setHandle(detection.proposed_handle);
                            }
                            if (detection.allowed_domains.length > 0) {
                              setDomains(detection.allowed_domains);
                            }
                          }}
                          className="tactile-btn rounded border border-signal-amber/60 bg-signal-amber/15 px-2.5 py-1 text-xs font-medium text-signal-amber hover:bg-signal-amber/25"
                        >
                          Apply suggested handle & domains
                        </button>
                      </div>
                    ) : null}
                    {detection.non_secret_warning ? (
                      <p className="mt-1 text-signal-amber">{detection.non_secret_warning}</p>
                    ) : null}
                  </div>
                );
              })()}

              <label className="flex items-start gap-2 rounded-md border border-vault-hairline bg-vault-panel px-3 py-2 text-xs text-vault-muted">
                <input
                  id="cred-allow-body"
                  type="checkbox"
                  checked={allowBodyInjection}
                  onChange={(e) => setAllowBodyInjection(e.target.checked)}
                  className="mt-0.5 rounded border-vault-hairline-strong accent-signal-amber"
                />
                <span>
                  <span className="font-medium text-vault-ink">
                    Allow body injection (advanced opt-in)
                  </span>{" "}
                  — Off by default so agents cannot smuggle secrets into request bodies or issue comments. Enable only for legacy APIs requiring credentials inside the request body.
                </span>
              </label>
            </div>
          ) : null}

          {kind === "login_password" ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="secret-login-user" className="block text-xs font-medium text-vault-ink">
                  Username *
                </label>
                <input
                  id="secret-login-user"
                  type="text"
                  autoComplete="off"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-login-pass" className="block text-xs font-medium text-vault-ink">
                  Password *
                </label>
                <input
                  id="secret-login-pass"
                  type="password"
                  autoComplete="off"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-login-totp" className="block text-xs font-medium text-vault-ink">
                  TOTP Seed / URI (optional)
                </label>
                <input
                  id="secret-login-totp"
                  type="password"
                  autoComplete="off"
                  value={totp}
                  onChange={(e) => setTotp(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-login-url" className="block text-xs font-medium text-vault-ink">
                  Login URL (optional)
                </label>
                <input
                  id="secret-login-url"
                  type="url"
                  autoComplete="off"
                  placeholder="https://portal.example.com/login"
                  value={loginUrl}
                  onChange={(e) => setLoginUrl(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
            </div>
          ) : null}

          {kind === "totp_secret" ? (
            <div>
              <label htmlFor="secret-totp-only" className="block text-xs font-medium text-vault-ink">
                TOTP Secret (otpauth:// URI or Base32) *
              </label>
              <input
                id="secret-totp-only"
                type="password"
                autoComplete="off"
                required
                value={totp}
                onChange={(e) => setTotp(e.target.value)}
                className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
              />
            </div>
          ) : null}

          {kind === "mail_account" ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="secret-mail-email" className="block text-xs font-medium text-vault-ink">
                  Email Address *
                </label>
                <input
                  id="secret-mail-email"
                  type="email"
                  autoComplete="off"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-mail-user" className="block text-xs font-medium text-vault-ink">
                  Username (optional)
                </label>
                <input
                  id="secret-mail-user"
                  type="text"
                  autoComplete="off"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-mail-pass" className="block text-xs font-medium text-vault-ink">
                  Password (optional if OAuth)
                </label>
                <input
                  id="secret-mail-pass"
                  type="password"
                  autoComplete="off"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-mail-oauth" className="block text-xs font-medium text-vault-ink">
                  OAuth Handle (optional)
                </label>
                <input
                  id="secret-mail-oauth"
                  type="text"
                  autoComplete="off"
                  value={oauthHandle}
                  onChange={(e) => setOauthHandle(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-imap-host" className="block text-xs font-medium text-vault-ink">
                  IMAP Host *
                </label>
                <input
                  id="secret-imap-host"
                  type="text"
                  autoComplete="off"
                  required
                  placeholder="imap.gmail.com"
                  value={imapHost}
                  onChange={(e) => setImapHost(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-imap-port" className="block text-xs font-medium text-vault-ink">
                  IMAP Port (optional)
                </label>
                <input
                  id="secret-imap-port"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder="993"
                  value={imapPort}
                  onChange={(e) => setImapPort(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-smtp-host" className="block text-xs font-medium text-vault-ink">
                  SMTP Host *
                </label>
                <input
                  id="secret-smtp-host"
                  type="text"
                  autoComplete="off"
                  required
                  placeholder="smtp.gmail.com"
                  value={smtpHost}
                  onChange={(e) => setSmtpHost(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-smtp-port" className="block text-xs font-medium text-vault-ink">
                  SMTP Port (optional)
                </label>
                <input
                  id="secret-smtp-port"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder="465"
                  value={smtpPort}
                  onChange={(e) => setSmtpPort(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
            </div>
          ) : null}

          {kind === "oauth2" ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="secret-oauth-provider" className="block text-xs font-medium text-vault-ink">
                  Provider *
                </label>
                <input
                  id="secret-oauth-provider"
                  type="text"
                  autoComplete="off"
                  required
                  placeholder="github"
                  value={oauthProvider}
                  onChange={(e) => setOauthProvider(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-oauth-client-id" className="block text-xs font-medium text-vault-ink">
                  Client ID *
                </label>
                <input
                  id="secret-oauth-client-id"
                  type="text"
                  autoComplete="off"
                  required
                  value={clientId}
                  onChange={(e) => setClientId(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-oauth-client-secret" className="block text-xs font-medium text-vault-ink">
                  Client Secret (optional)
                </label>
                <input
                  id="secret-oauth-client-secret"
                  type="password"
                  autoComplete="off"
                  value={clientSecret}
                  onChange={(e) => setClientSecret(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-oauth-access" className="block text-xs font-medium text-vault-ink">
                  Access Token (optional)
                </label>
                <input
                  id="secret-oauth-access"
                  type="password"
                  autoComplete="off"
                  value={accessToken}
                  onChange={(e) => setAccessToken(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-oauth-refresh" className="block text-xs font-medium text-vault-ink">
                  Refresh Token (optional)
                </label>
                <input
                  id="secret-oauth-refresh"
                  type="password"
                  autoComplete="off"
                  value={refreshToken}
                  onChange={(e) => setRefreshToken(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-oauth-expires" className="block text-xs font-medium text-vault-ink">
                  Expires In (seconds, optional)
                </label>
                <input
                  id="secret-oauth-expires"
                  type="number"
                  min={0}
                  value={expiresIn}
                  onChange={(e) => setExpiresIn(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="secret-oauth-scopes" className="block text-xs font-medium text-vault-ink">
                  Scopes (optional, comma-separated)
                </label>
                <input
                  id="secret-oauth-scopes"
                  type="text"
                  autoComplete="off"
                  placeholder="read:user, repo"
                  value={scopesText}
                  onChange={(e) => setScopesText(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
            </div>
          ) : null}

          {kind === "web_session" ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label htmlFor="secret-web-login-url" className="block text-xs font-medium text-vault-ink">
                  Login URL *
                </label>
                <input
                  id="secret-web-login-url"
                  type="url"
                  autoComplete="off"
                  required
                  placeholder="https://portal.example.com/login"
                  value={loginUrl}
                  onChange={(e) => setLoginUrl(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-web-user" className="block text-xs font-medium text-vault-ink">
                  Username (optional)
                </label>
                <input
                  id="secret-web-user"
                  type="text"
                  autoComplete="off"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-web-pass" className="block text-xs font-medium text-vault-ink">
                  Password (optional)
                </label>
                <input
                  id="secret-web-pass"
                  type="password"
                  autoComplete="off"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-web-totp" className="block text-xs font-medium text-vault-ink">
                  TOTP Seed (optional)
                </label>
                <input
                  id="secret-web-totp"
                  type="password"
                  autoComplete="off"
                  value={totp}
                  onChange={(e) => setTotp(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="secret-web-recipe" className="block text-xs font-medium text-vault-ink">
                  Self-Heal Recipe (optional)
                </label>
                <input
                  id="secret-web-recipe"
                  type="text"
                  autoComplete="off"
                  placeholder="generic-form-totp"
                  value={recipe}
                  onChange={(e) => setRecipe(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="secret-web-keepalive" className="block text-xs font-medium text-vault-ink">
                  Keep-Alive URL (optional)
                </label>
                <input
                  id="secret-web-keepalive"
                  type="url"
                  autoComplete="off"
                  placeholder="https://portal.example.com/api/ping"
                  value={keepaliveUrl}
                  onChange={(e) => setKeepaliveUrl(e.target.value)}
                  className="mt-1 w-full rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                />
              </div>
            </div>
          ) : null}

          {kind === "kv_bundle" ? (
            <div className="space-y-2.5">
              {kvPairs.map((pair, idx) => (
                <div key={pair.id} className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1fr_auto]">
                  <input
                    type="text"
                    aria-label={`Field key ${idx + 1}`}
                    autoComplete="off"
                    placeholder="KEY_NAME"
                    value={pair.key}
                    onChange={(e) => {
                      const nextKey = e.target.value;
                      setKvPairs((prev) =>
                        prev.map((p) => (p.id === pair.id ? { ...p, key: nextKey } : p)),
                      );
                    }}
                    className="rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                  />
                  <input
                    type="password"
                    aria-label={`Field secret value ${idx + 1}`}
                    autoComplete="off"
                    placeholder="Secret value"
                    value={pair.value}
                    onChange={(e) => {
                      const nextValue = e.target.value;
                      setKvPairs((prev) =>
                        prev.map((p) => (p.id === pair.id ? { ...p, value: nextValue } : p)),
                      );
                    }}
                    className="rounded-md border border-vault-hairline-strong bg-vault-panel px-3 py-2 font-mono text-sm text-vault-ink placeholder:text-vault-dim focus:border-signal-amber focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      setKvPairs((prev) =>
                        prev.length > 1 ? prev.filter((p) => p.id !== pair.id) : prev,
                      )
                    }
                    disabled={kvPairs.length === 1}
                    aria-label={`Remove field ${idx + 1}`}
                    className="tactile-btn inline-flex items-center justify-center rounded-md border border-vault-hairline-strong bg-vault-elevated px-2.5 py-2 text-vault-muted hover:text-vault-ink disabled:opacity-40"
                  >
                    <Trash2 className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
              ))}
              <button
                type="button"
                onClick={() => setKvPairs((prev) => [...prev, makeKvPair()])}
                className="tactile-btn inline-flex items-center gap-1.5 rounded-md border border-vault-hairline-strong bg-vault-elevated px-3 py-1.5 text-xs font-medium text-vault-ink hover:border-signal-amber/60 hover:text-signal-amber"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Add Field
              </button>
            </div>
          ) : null}
        </fieldset>

        {submitError ? (
          <div
            role="alert"
            className="rounded-md border border-signal-amber/50 bg-amber-950/35 px-3.5 py-2.5 text-xs text-signal-amber"
          >
            {submitError}
          </div>
        ) : null}

        <div className="flex flex-wrap justify-end gap-2.5 border-t border-vault-hairline pt-4">
          <button
            type="button"
            onClick={handleClose}
            disabled={submitting}
            className="tactile-btn rounded-md border border-vault-hairline-strong bg-vault-elevated px-4 py-2 text-sm font-medium text-vault-ink hover:bg-vault-hairline disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="tactile-btn rounded-md border border-signal-amber bg-signal-amber px-4 py-2 text-sm font-semibold text-vault-recess hover:bg-signal-amber-hover disabled:opacity-50"
          >
            {submitting ? "Sealing..." : "Seal Credential"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
