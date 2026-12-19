export interface ApiErrorBody {
  error: string;
  message: string;
}

export interface SessionResponse {
  csrf_token: string;
}

export interface VaultStatus {
  unlocked: boolean;
  cipher_mode: string;
  unsealer: string;
  credentials_count: number;
  path: string;
}

export interface KillSwitchStatus {
  active: boolean;
}

export interface AgentsSummary {
  connected: number;
  detected: number;
  total: number;
}

export interface SessionsSummary {
  total: number;
  healthy: number;
  expiring: number;
  needs_human: number;
}

export interface EndpointsInfo {
  mcp_url: string;
  proxy_url: string;
  ca_path: string;
}

export interface AuditSummary {
  entries: number;
  chain_valid: boolean;
}

export interface StatusResponse {
  version: string;
  vault: VaultStatus;
  kill_switch: KillSwitchStatus;
  agents: AgentsSummary;
  sessions: SessionsSummary;
  endpoints: EndpointsInfo;
  audit: AuditSummary;
}

export type CredentialKind =
  | "api_key"
  | "oauth2"
  | "mail_account"
  | "web_session"
  | "login_password"
  | "totp_secret"
  | "kv_bundle"
  | "ssh_server";

export type ApprovalTier = "autonomous" | "log_notify" | "block";

export type SessionStatus =
  | "active"
  | "refreshing"
  | "healing"
  | "expired"
  | "needs_human"
  | null;

export interface CredentialSummary {
  id: string;
  handle: string;
  kind: CredentialKind;
  allowed_domains: string[];
  tags: string[];
  provider_id?: string | null;
  account_label?: string | null;
  approval_tier: ApprovalTier;
  allow_body_injection?: boolean;
  version: number;
  created_at: string;
  updated_at: string;
  session_status: SessionStatus;
  expires_at: string | null;
}

export interface ApiKeySecret {
  value: string;
  header_template?: string;
}

export interface LoginPasswordSecret {
  username: string;
  password: string;
  totp?: string;
  login_url?: string;
}

export interface TotpSecret {
  totp: string;
}

export interface MailAccountSecret {
  email: string;
  username?: string;
  password?: string;
  imap_host: string;
  imap_port?: number;
  smtp_host: string;
  smtp_port?: number;
  oauth_handle?: string;
}

export interface OAuth2Secret {
  provider: string;
  client_id: string;
  client_secret?: string;
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  scopes?: string[];
}

export interface WebSessionSecret {
  login_url: string;
  username?: string;
  password?: string;
  totp?: string;
  recipe?: string;
  keepalive_url?: string;
}

export interface KvBundleSecret {
  fields: Record<string, string>;
}

export type CredentialSecretPayload =
  | ApiKeySecret
  | LoginPasswordSecret
  | TotpSecret
  | MailAccountSecret
  | OAuth2Secret
  | WebSessionSecret
  | KvBundleSecret;

export interface CreateCredentialRequest {
  handle: string;
  kind: CredentialKind;
  allowed_domains: string[];
  tags: string[];
  approval_tier: ApprovalTier;
  allowed_methods: string[];
  allowed_paths: string[];
  allow_body_injection?: boolean;
  provider_id?: string;
  secret: CredentialSecretPayload;
}

export interface ProviderScopePreset {
  id: string;
  label: string;
  description: string;
  scopes: string[];
}

export interface ProviderSummary {
  id: string;
  display_name: string;
  kind: CredentialKind;
  default_handle: string;
  allowed_domains: string[];
  docs_url?: string | null;
  has_verify: boolean;
  scope_presets: ProviderScopePreset[];
}

export interface DetectionCandidate {
  provider_id: string;
  display_name: string;
  confidence: "low" | "medium" | "high";
  reason: string;
}

export interface DetectSecretResponse {
  candidates: DetectionCandidate[];
  non_secret_warning: string | null;
  proposed_handle: string | null;
  allowed_domains: string[];
}

export type CredentialRequestStatus = "pending" | "fulfilled" | "declined" | "expired";

export interface CredentialRequestRecord {
  id: string;
  agent_name: string;
  provider: string;
  purpose: string;
  requested_handle: string | null;
  requested_domains: string[];
  requested_scopes: string[];
  status: CredentialRequestStatus;
  fulfilled_handle: string | null;
  created_at: string;
  expires_at: string;
  resolved_at: string | null;
}

export interface PasteRequest {
  text: string;
  server?: string;
  fingerprint?: string;
  request_id?: string;
}

export interface PasteStored {
  status: "stored";
  handle: string;
  kind: CredentialKind;
  fields: string[];
}

export type PasteResponse =
  | PasteStored
  | { status: "confirm_server"; fingerprint: string; differs: boolean };

export interface ApproveCredentialRequest {
  handle?: string;
  domains?: string[];
  secret?: string;
  kind?: CredentialKind;
  allow_body_injection?: boolean;
}

export interface ApproveCredentialResponse {
  request: CredentialRequestRecord;
  credential: {
    id: string;
    handle: string;
    kind: CredentialKind;
    allowed_domains: string[];
    provider_id: string | null;
    allow_body_injection: boolean;
  };
}

export interface DeleteCredentialResponse {
  deleted: boolean;
}

export type ImportFormat = "bitwarden" | "dotenv" | "csv" | "json";
export type ImportAction = "create" | "update" | "unchanged";

export interface ImportRequest {
  format: ImportFormat;
  content: string;
  dry_run: boolean;
  domains?: string[];
}

export interface ImportPreviewItem {
  handle: string;
  kind: CredentialKind;
  allowed_domains: string[];
  action: ImportAction;
}

export interface ImportResponse {
  dry_run: boolean;
  items: ImportPreviewItem[];
  created: number;
  updated: number;
  unchanged: number;
  warnings: string[];
}

export type AgentName =
  | "claude-code"
  | "opencode"
  | "codex"
  | "cursor"
  | "windsurf"
  | "claude-desktop"
  | "vscode"
  | "generic";

export interface AgentStatus {
  name: AgentName;
  display_name: string;
  detected: boolean;
  connected: boolean;
  config_path: string;
  format: string;
  transport: string;
  token_prefix: string | null;
}

export interface AgentConnectResponse {
  agent: string;
  config_path: string;
  backup_path: string | null;
  token_prefix: string;
  changed: boolean;
}

export interface AgentDisconnectResponse {
  agent: string;
  config_path: string;
  restored_from: string | null;
  changed: boolean;
}

export interface AgentSnippetResponse {
  agent: string;
  format: "json" | "toml" | "env";
  snippet: string;
  token_prefix: string;
}

export interface SessionInfo {
  handle: string;
  kind: CredentialKind;
  status: SessionStatus;
  expires_at: string | null;
  last_refreshed_at: string | null;
  last_heartbeat_at: string | null;
  heartbeat_interval_secs: number;
  recipe_name: string | null;
  last_error: string | null;
  needs_human: boolean;
}

export interface CaptureSessionRequest {
  url: string;
  handle: string;
  recipe?: string;
  allowed_domains?: string[];
}

export interface CaptureSessionResponse {
  started: boolean;
  handle: string;
}

export type AuditDecision = "ALLOW" | "DENY" | "SCRUBBED" | "ERROR";

export interface AuditEntry {
  seq: number;
  timestamp: string;
  agent_name: string;
  action: string;
  handle: string | null;
  target_host: string | null;
  decision: AuditDecision;
  reason: string;
  entry_hash: string;
}

export interface AuditListQuery {
  limit?: number;
  before_seq?: number;
  decision?: AuditDecision;
  q?: string;
}

export interface AuditListResponse {
  entries: AuditEntry[];
  total: number;
}

export interface AuditVerifyResponse {
  valid: boolean;
  total_entries: number;
  first_invalid_seq: number | null;
  issues: string[];
  head_hash: string | null;
}

export type ShellKind = "powershell" | "bash" | "zsh" | "fish";

export interface ShellCommandStep {
  label: string;
  command: string;
  notes: string;
}

export interface HowtoOption {
  id: string;
  title: string;
  command: string;
}

export interface DomainTemplate {
  template: string;
  variable: string;
  prompt: string;
  example: string;
}

export interface HowtoResponse {
  schema_version: string;
  kind: string;
  confidence: string;
  verified: boolean;
  language: string;
  shell: ShellKind;
  provider_id: string | null;
  display_name: string | null;
  credential_kind: string | null;
  create_key_url: string | null;
  recommended_handle: string | null;
  allowed_domains: string[];
  domain_templates: DomainTemplate[];
  steps: string[];
  commands: ShellCommandStep[];
  verify_command: string | null;
  usage_example: string | null;
  warnings: string[];
  closest_options: HowtoOption[];
  starter_provider_yaml: string | null;
}
