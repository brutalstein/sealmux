# SealMux Error Code Catalog (Generated from `error_catalog.rs`)

> Auto-generated from `crates/sealmux-core/src/error_catalog.rs`. Error codes are stable and never translated. Run `sealmux explain <code>` offline anytime.

| Code | ID | Title | Fix Command |
| :--- | :--- | :--- | :--- |
| `SMX-E0001` | `vault_not_initialized` | SealMux vault is not initialized | `sealmux init` |
| `SMX-E0002` | `master_key_missing` | Vault master key unavailable | `sealmux recovery restore <file>  # or: sealmux init --headless` |
| `SMX-E0003` | `handle_not_found` | Credential handle not found | `sealmux list  # then: sealmux add` |
| `SMX-E0004` | `invalid_handle` | Invalid credential handle format | `sealmux add <provider> --handle my_key_name` |
| `SMX-E0005` | `invalid_domain_pattern` | Invalid Domain-Lock pattern | `sealmux add --domains api.example.com` |
| `SMX-E0006` | `domain_denied` | Domain-Lock denied request target | `sealmux status  # check allowed_domains for the handle; re-add only if official host is missing` |
| `SMX-E0007` | `ssrf_blocked` | SSRF guard blocked private or metadata target | `sealmux audit verify  # inspect blocked target host in audit logs` |
| `SMX-E0008` | `injection_location_denied` | Secret injection location denied (header-only default) | `Move {{smx:<handle>}} to the Authorization/API header (or opt in only if required via --allow-body-injection)` |
| `SMX-E0009` | `outbound_dlp_blocked` | Outbound DLP blocked secret in URL or body | `Remove the secret string from URL/body payloads; use {{smx:<handle>}} in allowed headers only` |
| `SMX-E0010` | `kill_switch_active` | Emergency Kill-Switch is active | `sealmux resume` |
| `SMX-E0011` | `agent_unauthorized` | Agent capability token unauthorized or insufficient scope | `sealmux connect --all --rotate` |
| `SMX-E0012` | `rate_limited` | Agent rate limit exceeded | `Wait briefly before retrying or adjust agent token RPM via `sealmux connect`` |
| `SMX-E0013` | `credential_request_not_found` | Credential request ID not found | `sealmux status  # or check pending requests in `sealmux ui`` |
| `SMX-E0014` | `credential_request_closed` | Credential request already resolved, declined, or expired | `Ask the AI agent to issue a fresh `smx_request_credential` or run `sealmux add` directly` |
| `SMX-E0015` | `oauth_client_not_configured` | OAuth client ID not configured | `sealmux login <provider>  # follows guided client ID setup and saves it in the vault` |
| `SMX-E0016` | `oauth_flow_failed` | OAuth authorization or token refresh failed | `sealmux login <provider> --handle <handle>` |
| `SMX-E0017` | `verification_failed` | Stored credential verification failed | `sealmux rotate <handle>  # replace key safely cleanly, then run: sealmux test <handle>` |
| `SMX-E0018` | `sidecar_unavailable` | Optional Playwright browser sidecar not installed | `sealmux capture --yes <url> --handle <handle>` |
| `SMX-E0019` | `provider_unknown_or_invalid` | Unknown provider or malformed provider YAML | `sealmux providers search <name>  # or add --domains <official-host> explicitly` |
| `SMX-E0020` | `daemon_unreachable` | SealMux daemon is not running | `sealmux doctor --fix  # starts daemon and repairs service registration` |
| `SMX-E0021` | `handle_already_exists` | Credential handle already exists | `sealmux rotate <handle>  # or pick a new handle like <provider>_work` |
| `SMX-E0022` | `clipboard_error` | Clipboard empty or helper unavailable | `sealmux add --from-stdin  # or run interactive: sealmux add` |
| `SMX-E0023` | `interactive_terminal_required` | Command requires a human at an interactive terminal | `Open a terminal window yourself and run: sealmux recovery export <file>` |
| `SMX-E0024` | `ssh_host_key_changed` | Server identity changed | `Check with the server's owner, then run in a terminal: sealmux test <handle>` |
| `SMX-E0025` | `ssh_host_key_unconfirmed` | Server identity not confirmed | `sealmux test <handle>` |
| `SMX-E0026` | `ssh_login_rejected` | SSH login rejected | `sealmux ssh add <user>@<host>` |
| `SMX-E0027` | `record_not_allowed_on_server` | Record not allowed on this server | `Ask the agent to call smx_request_access, then run: sealmux approve <request_id>` |
| `SMX-E0028` | `ssh_sudo_unavailable` | Root access through sudo does not work | `sealmux ssh add <user>@<host> --sudo password  # or --sudo off` |
| `SMX-E9999` | `unexpected_error` | Unexpected operational error | `sealmux doctor --fix` |

## Detailed Reference

### `SMX-E0001` — SealMux vault is not initialized

No SealMux database exists in the selected vault directory yet.

**Likely causes:**
- `sealmux init` has not been run yet
- `--vault` or `SEALMUX_HOME` points to a fresh or misspelled folder

**Fix:** `sealmux init`

### `SMX-E0002` — Vault master key unavailable

SealMux could not unseal the encryption key from the OS credential store or machine keyfile.

**Likely causes:**
- OS keyring entry (`sealmux.vault.v1`) is locked or absent
- Headless environment switched away from `--headless` machine keyfile
- Vault directory was copied from another machine without restoring a Recovery Kit
- The stored key does not match this vault (decryption failed)

**Fix:** `sealmux recovery restore <file>  # or: sealmux init --headless`

### `SMX-E0003` — Credential handle not found

The requested `{{smx:<handle>}}` credential handle does not exist in the vault.

**Likely causes:**
- The credential has not been added yet
- The handle name has a typo or underscores/hyphens mismatch

**Fix:** `sealmux list  # then: sealmux add`

### `SMX-E0004` — Invalid credential handle format

Credential handles must start cleanly and only use ASCII letters, digits, `_`, and `-`.

**Likely causes:**
- Spaces, dots, slashes, or placeholder braces were included inside the handle name

**Fix:** `sealmux add <provider> --handle my_key_name`

### `SMX-E0005` — Invalid Domain-Lock pattern

Domain-Lock accepts exact DNS hostnames (`api.github.com`) or subdomain patterns (`*.openai.azure.com`), not paths, schemes, ports, IP addresses, or bare `*`.

**Likely causes:**
- Included `https://` or `/v1/...` path inside `--domain`
- Used bare `*` wildcard or literal loopback/private IP

**Fix:** `sealmux add --domains api.example.com`

### `SMX-E0006` — Domain-Lock denied request target

SealMux blocked the request before sending any secret because the destination host is not in the credential's narrow `allowed_domains` list.

**Likely causes:**
- Prompt injection or misconfigured base URL attempted to send a secret to another host
- Credential was locked to a narrower API host than the endpoint being called

**Fix:** `sealmux status  # check allowed_domains for the handle; re-add only if official host is missing`

### `SMX-E0007` — SSRF guard blocked private or metadata target

SealMux aborted the request before connecting because the target host or resolved DNS IP belongs to loopback, RFC1918 private, CGNAT, or cloud metadata ranges.

**Likely causes:**
- Target resolved to `127.0.0.1`, `169.254.169.254`, or an internal LAN subnet
- An upstream server returned an HTTP 30x redirect toward a private or unauthorized IP

**Fix:** `sealmux audit verify  # inspect blocked target host in audit logs`

### `SMX-E0008` — Secret injection location denied (header-only default)

By default SealMux only substitutes `{{smx:<handle>}}` in HTTP headers to prevent exfiltrating secrets via URL query strings or stored request bodies (such as GitHub issue bodies).

**Likely causes:**
- Placeholder was placed inside the request body without explicit `allow_body_injection` opt-in
- Placeholder was placed in a URL path or query parameter not allowed by the provider recipe

**Fix:** `Move {{smx:<handle>}} to the Authorization/API header (or opt in only if required via --allow-body-injection)`

### `SMX-E0009` — Outbound DLP blocked secret in URL or body

SealMux detected a raw or encoded representation (Base64, URL-encoded, hex, JSON-escaped) of a vault secret inside an outbound URL or body outside permitted header injection.

**Likely causes:**
- An agent or script tried to leak or reflect a stored secret into an API payload

**Fix:** `Remove the secret string from URL/body payloads; use {{smx:<handle>}} in allowed headers only`

### `SMX-E0010` — Emergency Kill-Switch is active

All MCP tool calls and HTTP egress proxy requests are suspended (`503`) while the global Kill-Switch is engaged.

**Likely causes:**
- `sealmux panic` or the Control Center Kill-Switch button was triggered

**Fix:** `sealmux resume`

### `SMX-E0011` — Agent capability token unauthorized or insufficient scope

The MCP or proxy client presented an unknown/revoked token, or called a tool or handle not allowed by its capability token.

**Likely causes:**
- Agent token was rotated or disconnected
- Token's `allowed_tools` or `allowed_handles` omits the requested tool/handle
- Agent attempted to call a human-only `/api/v1/*` UI route

**Fix:** `sealmux connect --all --rotate`

### `SMX-E0012` — Agent rate limit exceeded

The AI agent exceeded its per-minute request quota or pending credential request quota.

**Likely causes:**
- Tight polling loop on `smx_request_credential` or upstream API calls

**Fix:** `Wait briefly before retrying or adjust agent token RPM via `sealmux connect``

### `SMX-E0013` — Credential request ID not found

No pending or historical `req_...` credential request matches that ID.

**Likely causes:**
- Request ID was mistyped
- Vault belongs to a different `--vault` directory

**Fix:** `sealmux status  # or check pending requests in `sealmux ui``

### `SMX-E0014` — Credential request already resolved, declined, or expired

Credential requests are single-use and expire after 15 minutes.

**Likely causes:**
- The 15-minute TTL elapsed before `sealmux approve` was run
- The request was already approved or declined

**Fix:** `Ask the AI agent to issue a fresh `smx_request_credential` or run `sealmux add` directly`

### `SMX-E0015` — OAuth client ID not configured

No OAuth application `client_id` was provided or saved in vault metadata for this provider.

**Likely causes:**
- First time logging into this OAuth provider without `--client-id`

**Fix:** `sealmux login <provider>  # follows guided client ID setup and saves it in the vault`

### `SMX-E0016` — OAuth authorization or token refresh failed

The OAuth provider rejected the authorization code, device poll, or refresh token.

**Likely causes:**
- Authorization timed out or user denied consent in browser
- Refresh token was revoked by the upstream provider
- Redirect URI mismatch in OAuth app settings

**Fix:** `sealmux login <provider> --handle <handle>`

### `SMX-E0017` — Stored credential verification failed

Calling the provider's read-only identity endpoint failed or returned an authentication error.

**Likely causes:**
- The API key or token is expired, revoked, or lacks read-only identity scope
- Key was saved under a mismatched provider

**Fix:** `sealmux rotate <handle>  # replace key safely cleanly, then run: sealmux test <handle>`

### `SMX-E0018` — Optional Playwright browser sidecar not installed

The Playwright sidecar is only needed for API-less web portal sessions (`sealmux capture`) and is not bundled in the core Rust binary.

**Likely causes:**
- First time running `sealmux capture` from a prebuilt binary install
- Node.js / Playwright Chromium has not been installed yet

**Fix:** `sealmux capture --yes <url> --handle <handle>`

### `SMX-E0019` — Unknown provider or malformed provider YAML

The provider ID was not found in `recipes/providers/` or a custom YAML under `~/.sealmux/providers/` failed validation.

**Likely causes:**
- Provider ID misspelled
- Syntax or regex error in custom `~/.sealmux/providers/*.yaml`

**Fix:** `sealmux providers search <name>  # or add --domains <official-host> explicitly`

### `SMX-E0020` — SealMux daemon is not running

The local HTTP MCP server and Control Center (`127.0.0.1:47821`) did not answer.

**Likely causes:**
- `sealmux daemon` has not been started in the background
- OS autostart service has not been installed yet

**Fix:** `sealmux doctor --fix  # starts daemon and repairs service registration`

### `SMX-E0021` — Credential handle already exists

Creating a new credential failed because another secret already uses that handle name.

**Likely causes:**
- Attempting to create a new key with an existing handle instead of rotating it

**Fix:** `sealmux rotate <handle>  # or pick a new handle like <provider>_work`

### `SMX-E0022` — Clipboard empty or helper unavailable

SealMux could not read a non-empty secret from the OS clipboard.

**Likely causes:**
- Clipboard was empty or contained non-text data
- Headless Linux session missing `wl-paste`, `xclip`, or `xsel`

**Fix:** `sealmux add --from-stdin  # or run interactive: sealmux add`

### `SMX-E0023` — Command requires a human at an interactive terminal

Recovery kit export reveals material that unlocks every stored secret, so SealMux only prints it to an interactive terminal and refuses captured output such as AI agent shells, pipes and CI logs.

**Likely causes:**
- An AI assistant ran the command through its own shell tool
- stdin or stdout was redirected or piped

**Fix:** `Open a terminal window yourself and run: sealmux recovery export <file>`

### `SMX-E0024` — Server identity changed

The SSH server presented a different key than the one you confirmed. SealMux stopped before sending the login.

**Likely causes:**
- The server was reinstalled or replaced
- The address now belongs to another machine, or someone intercepts the connection

**Fix:** `Check with the server's owner, then run in a terminal: sealmux test <handle>`

### `SMX-E0025` — Server identity not confirmed

SealMux does not log in to an SSH server until you confirm its identity once.

**Likely causes:**
- The entry was saved without reaching the server

**Fix:** `sealmux test <handle>`

### `SMX-E0026` — SSH login rejected

The server did not accept the stored user name with the stored key or password.

**Likely causes:**
- Wrong user name (Ubuntu images use `ubuntu`, Oracle Linux uses `opc`)
- The key is not in the server's authorized_keys file

**Fix:** `sealmux ssh add <user>@<host>`

### `SMX-E0027` — Record not allowed on this server

A stored value may be used in commands only on servers you allowed for it.

**Likely causes:**
- The record was never allowed on this server

**Fix:** `Ask the agent to call smx_request_access, then run: sealmux approve <request_id>`

### `SMX-E0028` — Root access through sudo does not work

SealMux can log in, but `sudo` refused to run a command as root.

**Likely causes:**
- The user needs a password for sudo
- The user may not use sudo at all

**Fix:** `sealmux ssh add <user>@<host> --sudo password  # or --sudo off`

### `SMX-E9999` — Unexpected operational error

An operation failed without matching a specific `SMX-E####` condition.

**Likely causes:**
- I/O, network timeout, permission restriction, or invalid user input

**Fix:** `sealmux doctor --fix`

