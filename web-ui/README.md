# SealMux Control Center (`web-ui`)

Local-first operator interface for the SealMux Zero-Exposure AI Credential Broker, built with React 19, TypeScript, Tailwind CSS v4, and Vite. Compiled static assets in `dist/` are embedded directly into the Rust daemon binary via `rust-embed` and served from `127.0.0.1`.

## Security & CSP Model

- **Zero external runtime dependencies**: no external fonts, CDNs, or analytics.
- **Strict CSP compatible**:
  - `default-src 'self'`
  - `img-src 'self' data:`
  - `style-src 'self' 'unsafe-inline'`
  - `connect-src 'self'`
  - Zero inline `<script>` tags in `index.html`.
- **Bootstrap & CSRF**:
  - On startup, if `location.hash` contains `bootstrap=<token>`, the fragment is immediately stripped via `history.replaceState(null, "", location.pathname + location.search)` and exchanged via `POST /api/v1/session/bootstrap`.
  - Otherwise `GET /api/v1/session` verifies the `HttpOnly; SameSite=Strict` `smx_session` cookie; on `401`, the UI locks and instructs the operator to run `sealmux ui`.
  - The returned `csrf_token` is held **in memory only** (`SealMuxClient`) — never written to `localStorage` or `sessionStorage` — and attached as `X-SealMux-CSRF` on every non-GET request.
  - All API requests use `credentials: "same-origin"` and decode `{ error, message }` responses into a typed `ApiError`.
- **Write-only secrets**: secret inputs use `type="password"` with `autocomplete="off"` (the multi-line paste box is masked with CSS), are cleared immediately on submit or modal close, and are never read back or rendered in plaintext (including staged import files).

## Views

1. **Dashboard & Kill-Switch (`src/views/DashboardView.tsx`)**: Vault seal state, cipher mode, unsealer, credential/agent/session counts, MCP/Proxy/CA endpoints with one-click copy, audit chain status, 5-second live polling, and a confirmation-gated Emergency Kill-Switch (`POST /api/v1/killswitch`).
2. **Credentials & Importer (`src/views/CredentialsView.tsx`, `src/views/AddCredentialModal.tsx`, `src/views/ImporterPanel.tsx`)**: Searchable handle table with confirmation-gated deletion, a "Paste anything" box (`src/components/PasteBox.tsx`) that also adds SSH servers, a write-only Add Credential modal covering the other seven `docs/API.md` credential kinds (`api_key`, `oauth2`, `mail_account`, `web_session`, `login_password`, `totp_secret`, `kv_bundle`), strict Domain-Lock chip validation (`host` / `*.host`, rejecting bare `*`, IPs, schemes, and paths), and a drag-and-drop/file-picker importer (Bitwarden JSON, `.env`, browser CSV, SealMux JSON) that always runs a dry-run diff preview before applying.
3. **AI Agents Multiplexer (`src/views/AgentsView.tsx`)**: Status cards for `claude-code`, `opencode`, `codex`, `cursor`, `windsurf`, `claude-desktop`, `vscode`, and `generic` with Connect (optional `stdio`), Disconnect (with "Restore original backup" toggle), Rotate Token, and Copy Config snippet modal.
4. **Sessions & Browser Vault (`src/views/SessionsView.tsx`)**: 1-second live TTL countdown from `expires_at`, manual Refresh Now, Keep-Alive heartbeat interval editor, self-healer state (`healing`, `needs_human`, `last_error`), and a Capture Web Session form that handles `424 sidecar_unavailable` gracefully.
5. **Audit Log & DLP Alerts (`src/views/AuditView.tsx`)**: Decision filters (`ALLOW`, `DENY`, `SCRUBBED`, `ERROR`), text search, `before_seq` cursor pagination, 3-second auto-refresh toggle, row highlights for `DENY` and DLP `SCRUBBED` events, and a Cryptographic Chain Verification report (`POST /api/v1/audit/verify`).

## Scripts

Run from `web-ui/`:

```bash
npm run dev        # Vite dev server on 127.0.0.1:5173 (proxies /api -> 127.0.0.1:47821)
npm run typecheck  # TypeScript strict check (tsc -b --noEmit)
npm test           # Vitest unit & component tests (mocked fetch, zero network)
npm run build      # Typecheck + production bundle into web-ui/dist/
```

## Project Layout

```text
web-ui/
├── index.html
├── vite.config.ts
├── tsconfig.json
└── src/
    ├── api/           # Typed API contract & CSRF-aware fetch client
    ├── components/    # Accessible modal, confirm dialog, Domain-Lock editor, badges
    ├── lib/           # Domain-Lock validator, TTL countdown formatter, import detector
    ├── test/          # Vitest + React Testing Library suites
    └── views/         # Five Control Center views + modals/panels
```
