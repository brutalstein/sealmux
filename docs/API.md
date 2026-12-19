# SealMux Control Center API (`/api/v1`)

The embedded Web UI talks to the daemon (`http://127.0.0.1:47821`) through this JSON API.
It is a **management** API for the local human operator. Like every other SealMux surface,
it never returns a raw secret: credential payloads are write-only.

## Security envelope

| Control | Rule |
| --- | --- |
| Bind address | `127.0.0.1` only (explicit opt-in flag required for anything else) |
| `Host` header | must be `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`; otherwise `403 {"error":"host_rejected"}` |
| `Origin` header | if present must be `http://127.0.0.1:<port>` / `http://localhost:<port>`; otherwise `403 {"error":"origin_rejected"}` |
| Session | `smx_session` cookie, `HttpOnly; SameSite=Strict; Path=/`, issued by `POST /api/v1/session/bootstrap` |
| CSRF | every non-GET request must send header `X-SealMux-CSRF: <csrf_token>` (value returned by bootstrap / `GET /api/v1/session`) |
| Errors | non-2xx bodies are `{"error": "<machine_code>", "message": "<human text>"}` |

### Bootstrap flow

1. `sealmux ui` mints a one-time token and opens `http://127.0.0.1:47821/#bootstrap=<token>`.
2. The SPA reads `location.hash`, immediately calls `history.replaceState(null, "", location.pathname)` to strip the fragment.
3. The SPA calls `POST /api/v1/session/bootstrap` with `{"token":"<token>"}`.
4. Response `200 {"csrf_token":"..."}` + `Set-Cookie: smx_session=...`. The one-time token is burned (second use → `401 {"error":"bootstrap_invalid"}`).
5. On reload, the SPA calls `GET /api/v1/session` → `200 {"csrf_token":"..."}` when the cookie is valid, `401 {"error":"unauthenticated"}` otherwise (UI then shows "Run `sealmux ui` to open a new session").

## Endpoints

All responses are `application/json`. Timestamps are RFC 3339 UTC strings. `null` means unknown/not applicable.

### Session
- `POST /api/v1/session/bootstrap` body `{"token": string}` → `{"csrf_token": string}`
- `GET /api/v1/session` → `{"csrf_token": string}`

### Status / Kill-switch
- `GET /api/v1/status` →
```json
{
  "version": "0.3.0",
  "vault": { "unlocked": true, "cipher_mode": "sqlite+aead_envelope", "unsealer": "os-keyring", "credentials_count": 4, "path": "C:/Users/me/.sealmux/vault.db" },
  "kill_switch": { "active": false },
  "agents": { "connected": 3, "detected": 5, "total": 8 },
  "sessions": { "total": 6, "healthy": 4, "expiring": 1, "needs_human": 1 },
  "endpoints": { "mcp_url": "http://127.0.0.1:47821/mcp", "proxy_url": "http://127.0.0.1:47822", "ca_path": "C:/Users/me/.sealmux/ca/sealmux-root-ca.pem" },
  "audit": { "entries": 120, "chain_valid": true }
}
```
  `audit.chain_valid` reuses a full check for up to 60 seconds; `POST /api/v1/audit/verify` always re-checks.
- `POST /api/v1/killswitch` body `{"active": boolean}` → `{"active": boolean}`

### Credentials
- `GET /api/v1/credentials` → `CredentialSummary[]`
```json
{
  "id": "uuid", "handle": "openai_prod", "kind": "api_key",
  "allowed_domains": ["api.openai.com"], "tags": ["llm"],
  "provider_id": "openai", "account_label": null,
  "approval_tier": "autonomous", "allow_body_injection": false, "version": 1,
  "created_at": "...", "updated_at": "...",
  "session_status": "active", "expires_at": null
}
```
`kind` ∈ `api_key | oauth2 | mail_account | web_session | login_password | totp_secret | kv_bundle | ssh_server`.
`approval_tier` ∈ `autonomous | log_notify | block`. `session_status` ∈ `active | refreshing | healing | expired | needs_human | null`.

- `POST /api/v1/credentials` body:
```json
{
  "handle": "openai_prod", "kind": "api_key",
  "allowed_domains": ["api.openai.com"], "tags": [],
  "provider_id": "openai", "allow_body_injection": false,
  "approval_tier": "autonomous",
  "allowed_methods": [], "allowed_paths": [],
  "secret": { "value": "sk-..." }
}
```
`secret` field layout per kind:
  - `api_key`: `{ "value": string, "header_template"?: string }` (default template `Bearer {{value}}`)
  - `login_password`: `{ "username": string, "password": string, "totp"?: string, "login_url"?: string }`
  - `totp_secret`: `{ "totp": string }` (otpauth URI or Base32)
  - `mail_account`: `{ "email": string, "username"?: string, "password"?: string, "imap_host": string, "imap_port"?: number, "smtp_host": string, "smtp_port"?: number, "oauth_handle"?: string }`
  - `oauth2`: `{ "provider": string, "client_id": string, "client_secret"?: string, "access_token"?: string, "refresh_token"?: string, "expires_in"?: number, "scopes"?: string[] }`
  - `web_session`: `{ "login_url": string, "username"?: string, "password"?: string, "totp"?: string, "recipe"?: string, "keepalive_url"?: string }`
  - `kv_bundle`: `{ "fields": Record<string,string> }`
  - `ssh_server`: `{ "host": string, "port"?: number, "username": string, "private_key"?: string, "passphrase"?: string, "password"?: string, "sudo"?: "off"|"passwordless"|"password", "sudo_password"?: string, "host_key"?: string }`. Agents are refused while `host_key` is missing. Prefer `POST /api/v1/paste`, which confirms the server and checks the login.

  → `201 CredentialSummary`. Duplicate handle → `409 {"error":"handle_exists"}`. Validation → `400 {"error":"invalid_request"}`.
- `DELETE /api/v1/credentials/{handle}` → `{"deleted": true}` (`404 {"error":"not_found"}`)

### Provider Discovery & Credential Requests (Human-Only UI Surface)
Agent bearer tokens are rejected (`401 Unauthorized`) on all `/api/v1/*` routes; only the human bootstrap cookie + CSRF session can inspect or approve pending agent requests.

- `GET /api/v1/providers` → `{ "providers": [ { "id": string, "display_name": string, "kind": string, "default_handle": string, "allowed_domains": string[], "docs_url": string|null, "has_verify": boolean, "scope_presets": [...] } ] }`
- `POST /api/v1/providers/detect` body `{"secret": string}` → local detection only (never stores or logs `secret`) →
  `{ "candidates": [ { "provider_id": string, "display_name": string, "confidence": "high"|"medium"|"low", "reason": string } ], "non_secret_warning": string|null, "proposed_handle": string|null, "allowed_domains": string[] }`
- `POST /api/v1/suggest` body `{"need": string}` → `{ "suggestions": [ { "provider_id": string, "display_name": string, "kind": string, "recommended_handle": string, "allowed_domains": string[], "docs_url": string|null } ] }`
- `POST /api/v1/howto` body `{"query": string, "shell"?: "powershell"|"bash"|"zsh"|"fish"}` → deterministic offline `HowtoResponse` (`schema_version`, `kind`, `confidence`, `verified`, `provider_id`, `allowed_domains`, `domain_templates`, `steps`, `commands[]`, `verify_command`, `usage_example`, `warnings`, `closest_options`) powering the Control Center "How do I add..." search box.
- `POST /api/v1/paste` body `{"text": string, "server"?: string, "fingerprint"?: string, "request_id"?: string}` → recognises the text locally, stores it under a free name and returns `{ "status": "stored", "handle": string, "kind": string, "fields": string[] }`. With `server` (`user@host` or an alias from `~/.ssh/config`) the text is an SSH key or password. If the server is not in `known_hosts`, nothing is stored and the answer is `{ "status": "confirm_server", "fingerprint": string, "differs": boolean }`; send the request again with that `fingerprint` once the owner confirmed it. `request_id` answers an agent request for provider `ssh` or `record`.
- `GET /api/v1/requests` → `{ "requests": [ { "id": string, "agent_name": string, "provider": string, "purpose": string, "requested_handle": string|null, "requested_domains": string[], "requested_scopes": string[], "status": "pending"|"fulfilled"|"declined"|"expired", "fulfilled_handle": string|null, "created_at": string, "expires_at": string, "resolved_at": string|null } ] }`
- `POST /api/v1/requests/{id}/approve` body `{"secret": string, "handle"?: string, "domains"?: string[], "kind"?: string, "allow_body_injection"?: boolean}` → stores the encrypted credential, marks the request `fulfilled` (single-use; non-pending → `409 {"error":"request_not_pending"}`), updates DLP immediately, and returns `{ "request": ..., "credential": ... }` (never echoes `secret`). Requests with provider `sealmux-access` ask for an existing entry to be usable on more hosts (`requested_domains`) or servers (`requested_scopes`: `server:<handle>`); approve them with an empty body `{}`. Requests with provider `ssh` or `record` are answered through `POST /api/v1/paste`.
- `POST /api/v1/requests/{id}/decline` → marks the request `declined`, logs a `DENY` audit event, and returns `{ "request": ... }`.

### Importer
- `POST /api/v1/import` body `{"format": "bitwarden"|"dotenv"|"csv"|"json", "content": string, "dry_run": boolean, "domains"?: string[]}` →
```json
{
  "dry_run": true,
  "items": [ { "handle": "openai_api_key", "kind": "api_key", "allowed_domains": ["api.openai.com"], "action": "create" } ],
  "created": 1, "updated": 0, "unchanged": 0,
  "warnings": ["line 7: skipped empty value for FOO"]
}
```
`action` ∈ `create | update | unchanged`.

### AI agents
- `GET /api/v1/agents` → `AgentStatus[]`
```json
{ "name": "claude-code", "display_name": "Claude Code", "detected": true, "connected": false,
  "config_path": "C:/Users/me/.claude.json", "format": "json", "transport": "http", "token_prefix": null }
```
`name` ∈ `claude-code | opencode | codex | cursor | windsurf | claude-desktop | vscode | generic`.
- `POST /api/v1/agents/{name}/connect` body `{"stdio"?: boolean}` → `{"agent": string, "config_path": string, "backup_path": string|null, "token_prefix": string, "changed": boolean}`
- `POST /api/v1/agents/{name}/disconnect` body `{"restore"?: boolean}` → `{"agent": string, "config_path": string, "restored_from": string|null, "changed": boolean}`
- `POST /api/v1/agents/{name}/rotate` → same shape as connect (old token revoked, new one written to the agent config)
- `POST /api/v1/agents/{name}/snippet` → `{"agent": string, "format": "json"|"toml"|"env", "snippet": string, "token_prefix": string}` — mints a fresh scoped token for copy/paste setups (for example n8n). This is a SealMux capability token, never a vault secret.

### Sessions & browser vault
- `GET /api/v1/sessions` → `SessionInfo[]`
```json
{ "handle": "github_oauth", "kind": "oauth2", "status": "active",
  "expires_at": "...", "last_refreshed_at": "...", "last_heartbeat_at": null,
  "heartbeat_interval_secs": 0, "recipe_name": "github", "last_error": null, "needs_human": false }
```
- `POST /api/v1/sessions/{handle}/refresh` → `SessionInfo`
- `POST /api/v1/sessions/{handle}/heartbeat` body `{"interval_secs": number}` → `SessionInfo`
- `POST /api/v1/sessions/capture` body `{"url": string, "handle": string, "recipe"?: string, "allowed_domains"?: string[]}` → `202 {"started": true, "handle": string}`; `424 {"error":"sidecar_unavailable","message":"..."}` when Node/Playwright are missing.

### Audit log
- `GET /api/v1/audit?limit=100&before_seq=<n>&decision=ALLOW|DENY|SCRUBBED|ERROR&q=<text>` →
```json
{ "entries": [ { "seq": 12, "timestamp": "...", "agent_name": "claude-code", "action": "mcp_http",
  "handle": "openai_prod", "target_host": "api.openai.com", "decision": "ALLOW", "reason": "policy_passed",
  "entry_hash": "hex" } ], "total": 120 }
```
- `POST /api/v1/audit/verify` → `{"valid": boolean, "total_entries": number, "first_invalid_seq": number|null, "issues": string[], "head_hash": string|null}`
