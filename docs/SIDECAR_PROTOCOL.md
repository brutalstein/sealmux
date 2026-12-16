# `sidecar-browser` IPC protocol (v1)

The Rust daemon spawns `node sidecar-browser/dist/cli.js` and talks to it over **JSON Lines**
(one UTF-8 JSON object per `\n`-terminated line) on `stdin` / `stdout`.
`stderr` carries human-readable diagnostics only and MUST NOT contain secrets.

Secrets never appear in process arguments or environment variables. Login secrets are
delivered **on demand** through `need` / `provide` messages, so the sidecar only holds a value
for the instant it is typed into a form field.

## Message types

### Daemon → sidecar

| `type` | Fields | Meaning |
| --- | --- | --- |
| `request` | `id`, `cmd`, `params` | Start a command (`ping`, `capture`, `exec`, `heal`, `shutdown`) |
| `provide` | `id` (the `need` id), `value` (string) or `error` (string) | Answer a `need` |

### Sidecar → daemon

| `type` | Fields | Meaning |
| --- | --- | --- |
| `ready` | `protocol: 1`, `version`, `playwright: boolean` | First line after start-up |
| `response` | `id`, `ok: true`, `result` | Command finished |
| `response` | `id`, `ok: false`, `error: {code, message}` | Command failed |
| `need` | `id`, `request_id`, `what` (`username`\|`password`\|`totp`\|`mail_otp`), `filter?` | Ask the daemon for a secret value while healing |
| `log` | `level` (`debug`\|`info`\|`warn`\|`error`), `message` | Non-secret diagnostics |

Error codes: `invalid_request`, `domain_denied`, `playwright_unavailable`, `navigation_failed`,
`selector_not_found`, `login_wall`, `heal_failed`, `timeout`, `internal`.

## Shared types

```ts
interface Fingerprint {
  user_agent: string;
  viewport: { width: number; height: number };
  locale: string;        // e.g. "en-US"
  timezone_id: string;   // e.g. "Europe/Istanbul"
}
// Playwright BrowserContext.storageState() JSON
interface StorageState { cookies: unknown[]; origins: unknown[] }
```

`allowed_domains` uses the same patterns as the vault: exact host (`app.example.com`) or
wildcard (`*.example.com`, which matches subdomains only, never the apex and never
`example.com.evil.com`). Every navigation (initial and redirected main-frame) is checked; a violation aborts the
command with `domain_denied`. Requests to other hosts for sub-resources are allowed, but the
final main-frame URL must stay inside `allowed_domains`.

## Commands

### `ping`
`params: {}` → `result: { "pong": true, "playwright": boolean, "version": string }`

### `capture`
```json
{ "url": "https://portal.example.com/login",
  "allowed_domains": ["portal.example.com"],
  "fingerprint": { ... } | null,
  "headless": false,
  "complete_when": { "url_regex": "/dashboard", "cookie_name": "sid" } | null,
  "timeout_ms": 600000 }
```
Opens a (headed by default) Chromium context with the fingerprint (generated and returned if
`null`). Completes when `complete_when` matches, the user closes the page/browser, or the
timeout elapses (timeout is an error). Result:
`{ "storage_state": StorageState, "fingerprint": Fingerprint, "final_url": string }`.
The temporary profile directory is deleted before responding.

### `exec`
```json
{ "storage_state": StorageState, "fingerprint": Fingerprint,
  "allowed_domains": ["portal.example.com"],
  "action": { "type": "navigate"|"extract_text"|"click"|"fill"|"eval_selector"|"screenshot",
              "url": "https://portal.example.com/account", "selector": "#balance", "value": "..." },
  "auto_heal": true,
  "recipe": Recipe | null,
  "variables": { "login_url": "https://portal.example.com/login" },
  "headless": true, "timeout_ms": 30000 }
```
Restores the state in a fresh, isolated, non-persistent context, runs the action, and detects a
login wall (main-frame HTTP 401/403, `recipe.logged_out.url_regex`, or `recipe.logged_out.selector`).
On a login wall with `auto_heal && recipe` it runs the recipe (see `heal`) and retries the action once.

Action semantics:
- `navigate`: goto `url`; output `{ "title": string, "url": string, "status": number|null }`
- `extract_text`: optional `url` first; output `{ "text": string }` (`selector` or `body` innerText, max 100 000 chars)
- `click`: optional `url` first; click `selector`; output `{ "clicked": true, "url": string }`
- `fill`: optional `url` first; fill `selector` with `value`; output `{ "filled": true }`
- `eval_selector`: optional `url` first; output `{ "count": number, "texts": string[], "attributes": Record<string,string|null>[] }` (first 50 matches, attributes = `href`, `value`, `id`, `name`)
- `screenshot`: optional `url` first; output `{ "png_base64": string }`

Result: `{ "output": {...}, "storage_state": StorageState, "final_url": string, "status": number|null,
"logged_out_detected": boolean, "healed": boolean }`.

### `heal`
```json
{ "storage_state": StorageState | null, "fingerprint": Fingerprint,
  "allowed_domains": [...], "recipe": Recipe, "variables": {...}, "headless": true, "timeout_ms": 60000 }
```
Runs the recipe steps without any AI/LLM involvement. Result:
`{ "storage_state": StorageState, "final_url": string, "healed": true }`.

## Recipe (YAML on disk, JSON on the wire)

```yaml
name: generic-form-totp
description: Username + password form followed by a TOTP prompt
logged_out:
  url_regex: "/login"
  selector: "form#login"
  status_codes: [401, 403]
logged_in:
  selector: "[data-testid=dashboard]"
  url_regex: "/dashboard"
steps:
  - goto: "{{login_url}}"
  - fill_username: "#username"
  - fill_password: "#password"
  - click: "button[type=submit]"
  - wait_for_selector: "#totp"
  - fill_totp: "#totp"
  - fill_mail_otp: { selector: "#code", sender_contains: "no-reply@example.com", subject_contains: "code", max_age_secs: 300 }
  - click: "#verify"
  - assert_logged_in: {}
```

Each step is an object with exactly one key. `{{name}}` placeholders in string values are
replaced from `variables` (never from secrets). Steps:

| Step | Value | Behaviour |
| --- | --- | --- |
| `goto` | URL string | navigate, then domain-check |
| `fill_username` | selector | `need: username`, fill |
| `fill_password` | selector | `need: password`, fill |
| `fill_totp` | selector | `need: totp`, fill |
| `fill_mail_otp` | `{selector, sender_contains?, subject_contains?, max_age_secs?}` | `need: mail_otp` with `filter` = the object minus `selector`, fill |
| `click` | selector | click and wait for load state |
| `wait_for_selector` | selector or `{selector, timeout_ms}` | wait until visible |
| `assert_logged_in` | `{}` | `logged_in.selector` visible and/or `logged_in.url_regex` matches, else `heal_failed` |
