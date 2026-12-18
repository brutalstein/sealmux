# SealMux Architecture

**SealMux** (`sealmux`) is a single-binary, local-first **Zero-Exposure AI Credential Broker & Persistent Session Multiplexer**. It physically separates credential storage and upstream injection from AI agent reasoning loops.

## Workspace Crate Graph

```text
                       +-----------------------+
                       |      sealmux-cli      |
                       | CLI, Daemon, UI, Svc  |
                       +-----------+-----------+
                                   |
       +-------------+-------------+-------------+-------------+
       |             |                           |             |
       v             v                           v             v
+-------------+ +-----------+             +------------+ +-----------+
| sealmux-mcp | |  sealmux- |             |  sealmux-  | |  sealmux- |
| rmcp stdio/ | |   proxy   |             | connectors | | importers |
|  HTTP /mcp  | | hudsucker |             | 8 AI tools | | BW/.env/  |
+------+------+ +-----+-----+             +-----+------+ |  CSV/JSON |
       |              |                         |        +-----+-----+
       +--------------+-------------------------+--------------+
                      |
                      v
               +--------------+      +-------------------+
               |   sealmux-   |----->| sidecar-browser   |
               |   lifecycle  | IPC  | Playwright/CDP    |
               | OAuth/Mail/  |      | Keepalive/Healer  |
               | TOTP/Browser |      +-------------------+
               +------+-------+
                      |
       +--------------+--------------+
       |                             |
       v                             v
+--------------+              +--------------+
|sealmux-policy|------------->| sealmux-core |
| Domain-Lock, |              | AEAD+SQLite, |
| SSRF, DLP,   |              | Unsealer,    |
| Tokens, Kill |              | Audit Chain  |
+--------------+              +--------------+
```

## Embedded Assets & Sidecar

- **`web-ui/`**: React + TypeScript + Vite + Tailwind Control Center compiled to `web-ui/dist/` and embedded inside `sealmux-cli` via `rust-embed`.
- **`sidecar-browser/`**: Isolated Node.js + Playwright process communicating solely over JSON-lines (`stdin`/`stdout`) per [`docs/SIDECAR_PROTOCOL.md`](SIDECAR_PROTOCOL.md). Secrets are fetched on demand inside memory and never serialized into command-line flags or plaintext temp files.

## Core Execution Flows

### 1. MCP Zero-Exposure Flow (`sealmux-mcp`)
1. AI client calls `smx_http_request`, `smx_oauth_request`, `smx_mail_*`, or `smx_browser_action` over `stdio` (pure JSON-RPC on `stdout`) or Streamable HTTP (`/mcp`).
2. Authentication verifies caller Bearer token in constant time (`subtle`), enforces per-agent handle/tool glob scope and token-bucket rate limit.
3. Policy evaluates target URL against credential `allowed_domains` and SSRF IP/loopback/metadata blocklists.
4. Secret placeholders (`{{smx:<handle>}}` / `__smx_ref_<handle>__`) are resolved strictly in memory just before upstream `reqwest` (`rustls`) transmission.
5. Upstream headers and body are scanned through the multi-encoding Aho-Corasick `DlpEngine` and scrubbed before serialization back to the agent.

### 2. Local Egress MITM Proxy (`sealmux-proxy`) & `sealmux run`
1. `sealmux init` mints a machine-unique ECDSA-P256 Root CA (`<vault>/ca/sealmux-root-ca.pem`), protecting its private key with AEAD envelope encryption (`sealmux-root-ca.key.enc`).
2. `sealmux run --env OPENAI_API_KEY=smx:openai_prod -- python agent.py` spawns the child process with `__smx_ref_openai_prod__`, `HTTP(S)_PROXY`, and `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE`, without ever mutating global OS trust stores.
3. `hudsucker` terminates local TLS per CONNECT host, validates agent scope + Domain-Lock + Kill-Switch, substitutes placeholders on permitted outbound requests only, aborts non-allowlisted destinations with `403`, and scrubs responses across 7 encodings. Streamed responses (SSE, chunked) are scrubbed chunk by chunk and forwarded without waiting for the end.

### 3. Single-Flight OAuth 2.0 / 2.1 Lifecycle (`sealmux-lifecycle`)
- Background ticker evaluates `session_needs_proactive_refresh` every 30s (`elapsed >= 0.75 * TTL` or `remaining <= 300s`).
- Per-handle `tokio::sync::Mutex` ensures N concurrent requests trigger at most one upstream refresh exchange and atomically persist rotated refresh tokens in SQLite.

### 4. Local Control Center (`web-ui/` + `sealmux-cli`)
- Bound strictly to `127.0.0.1:47821`.
- `sealmux ui` mints a SHA-256-hashed one-time bootstrap token wrapped in `#bootstrap=<token>`, swapped once via `POST /api/v1/session/bootstrap` for an `HttpOnly; SameSite=Strict` session cookie paired with `X-SealMux-CSRF`. See [`docs/API.md`](API.md).
