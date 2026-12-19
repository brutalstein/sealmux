# SealMux Security Model & Threat Guarantees

## Threat Model

| Adversary / Failure Mode | Defense Layer | Enforcement Behavior |
| :--- | :--- | :--- |
| Indirect Prompt Injection exfiltrating secrets to attacker server | `sealmux-policy::DomainPolicy` + `AgentToken` | Any placeholder (`{{smx:...}}`, `__smx_ref_...__`) aimed outside `allowed_domains` aborts before connection (`403` + `DENY` audit); attacker receives zero secret bytes |
| Exfiltration into allowlisted content bodies or paths (e.g. GitHub issue body) | `validate_placeholder_location` + `DlpEngine::scan_outbound` | Placeholders default to provider-declared HTTP headers only; URL paths and request bodies are rejected (`403` + `DENY` audit) unless explicitly opted in per credential (`allow_body_injection`), and outbound URL/body DLP blocks raw/encoded vault secrets before sending |
| Upstream API reflection / echo attacks (`b64`, URL, JSON-escaped, hex) | `sealmux-policy::DlpEngine` | Lock-free `ArcSwap<CompiledScrubber>` indexes 7 representations (raw, Standard B64, URL B64, percent-encoded, JSON-escaped, lowercase hex, uppercase hex) and replaces with `[SEALMUX_REDACTED:<handle>]` |
| SSRF / cloud metadata probing by compromised agents | `DomainPolicy::evaluate_url` | Rejects raw IP literals, loopback, RFC1918, `169.254.169.254`, IPv4-mapped IPv6 (`::ffff:`), and `user:pass@host` embedded credentials by default |
| DNS Rebinding & cross-site localhost requests | `validate_loopback_host_and_origin` + CSRF | Strictly validates `Host` (`127.0.0.1`, `localhost`, `::1`) and `Origin`; UI mutations require `HttpOnly; SameSite=Strict` cookie + `X-SealMux-CSRF` |
| Cross-agent lateral movement / leaked token reuse | Scoped `AgentTokenRecord` (`allowed_handles`, `allowed_tools`) | Constant-time SHA-256 verification (`subtle`), per-token RPM limiter, instant revocation (`disconnect` / `rotate` / `sealmux run` exit drop guard) |
| Encrypted database record-swapping / tampering | `XChaCha20-Poly1305` + `EnvelopeAad` | Every payload binds `(credential_id, handle, version)` in AEAD AAD alongside a fresh 24-byte CSPRNG nonce |
| Audit trail tampering or silent deletion | SHA-256 Hash-Chained `audit_log` | Each entry hashes `seq|timestamp|agent_name|action|handle|target_host|decision|reason|prev_hash` (`GENESIS` at seq 1); `verify_audit_chain()` catches single-byte edits |
| Emergency incident containment | `KillSwitch` (`Arc<AtomicBool>` + SQLite meta) | `sealmux panic` or UI toggle locks every proxy and MCP tool call immediately with `503 SEALMUX_KILL_SWITCH_ACTIVE` |

## Cryptographic Key Hierarchy

1. **Data Encryption Key (DEK):** 32-byte CSPRNG secret (`MasterKey`) wrapped in `Zeroizing` + page-refcounted OS memory locking (`mlock`/`VirtualLock`).
2. **Unsealing (`KeyUnsealer`):**
   - Primary: `OsKeyringUnsealer` (Windows Credential Manager / macOS Keychain / Linux Secret Service under `sealmux.vault.v1`).
   - Headless fallback: `MachineKeyfileUnsealer` using Argon2id + machine identity + salt with `0600` keyfile permissions (surfaced clearly in `sealmux doctor`).
3. **Database & Envelope Encryption:**
   - Default cross-platform mode (`sqlite+aead_envelope`): `rusqlite` bundled SQLite where every `credentials.encrypted_payload`, Root CA private key (`sealmux-root-ca.key.enc`), and `zstd`-compressed `.smxblob` browser state is AEAD-encrypted with `XChaCha20-Poly1305`. Optional `sqlcipher` feature enables full DB-file page encryption on toolchains with OpenSSL/Perl (`sqlcipher+aead`).
4. **Recovery Kit:** Argon2id (`m=65536, t=3, p=4`) wraps the DEK with an offline user passphrase or generated 192-bit Base32 recovery key (`AENAD-...`) and records the domain-separated DEK SHA-256 fingerprint.

## Process & Sidecar Memory Hygiene

- `sealmux mcp stdio` isolates `stdout` exclusively to JSON-RPC frames (`tracing_subscriber` writes strictly to `stderr`).
- `sidecar-browser` never receives secrets in `argv` or environment variables; usernames, passwords, TOTP codes, and mail OTPs flow strictly on demand via `need`/`provide` IPC frames over private `stdin`/`stdout` pipes.
- Agent config file patching validates syntax before touching disk, saves a `.sealmux.bak` backup of the file as it was before SealMux was added, and swaps files atomically via `NamedTempFile::persist`.
- **Windows 11 Clipboard History (`Win+V`) note:** When using `--from-clipboard`, SealMux clears the active OS clipboard immediately after reading, but Windows 11 Clipboard History (if enabled by the user) may still retain prior clipboard entries. Prefer interactive hidden prompt (`sealmux add`) or `--from-stdin` when Windows Clipboard History or cloud clipboard sync is enabled.

## Transport Rules

- Credentials are injected only into `https://` requests. Plain `http://` targets are refused before connecting.
- If the vault state cannot be read, the proxy answers `503 sealmux_vault_error` and MCP tools refuse to run.
- New handles cannot contain `.` or `__`, because the placeholder syntax could not address them.
- `CONNECT` tunnels that are not intercepted are checked against the SSRF rules but not scanned by DLP. A small window remains between the DNS check and the connection.
- WebSocket messages are scanned one by one. A secret split across two messages is not detected.
- Screenshots reach the agent as pixels, which DLP cannot scan. Do not point a browser session at pages that display secrets.

## DLP Scope & Known Non-Goals

SealMux's Aho-Corasick DLP scanner inspects raw UTF-8/bytes plus Base64 (standard and URL-safe), percent-encoding, JSON string escapes, and lowercase/uppercase hexadecimal across both outbound URLs/bodies and inbound responses. Because DLP operates synchronously over encoded representations of whole secrets (minimum 8 bytes), **transformations that split a secret into short fragments** (for example character-by-character exfiltration), **custom encodings or ciphers** (ROT13, XOR, reversed strings, binary compression), or **secrets first written outside SealMux by another process** are NOT automatically detected by DLP alone — which is why Domain-Lock, default header-only injection (`allow_body_injection = false`), and least-privilege API scopes remain the primary preventive controls.

## SSH Servers and Personal Records

- Only the owner chooses the server. Agents name a handle, cannot override the address, and the address is removed from command output. The SSRF rules do not apply to it, so a server in your own network works.
- The server's key is pinned. A key from `~/.ssh/known_hosts` is accepted, any other needs the owner's confirmation. If the server presents another key later, SealMux stops before it sends a login (`SMX-E0024`). Hashed `known_hosts` entries are not read; the owner confirms those servers once.
- The private key, passwords and `secret_env` values never appear in a command line, in an environment of a local process or in a file on this computer. They travel inside the encrypted connection.
- Every command is written to the audit log before it runs. `stdin` is recorded by size only.
- Agents see the names of record fields. Those come from a fixed word list and from `UPPER_SNAKE` variable names, never from other pasted text. Names and descriptions that an agent gives with `smx_organize` are its own words and are visible to every agent.
- A new record can be used nowhere. Only the owner can allow a host or a server. `sealmux approve` asks for this in an interactive terminal and has no flag to skip the question.

What this does not protect against:

- An agent with root on a server can damage the server and can send the server's data elsewhere. SealMux records the commands but cannot undo them.
- A record that is allowed on a server can be read there by an agent that controls the server and transforms the value before it prints it. The same holds for a host that echoes values back in an unusual encoding. Allow records only where you need them.
- Masking knows the secrets in the vault, not those that live on the server.
- Values shorter than 8 characters (a PIN, a postal code) are not masked. Longer everyday values are: if a record contains a city name of 8 or more characters, that word is also masked in other results, and requests that contain it are refused.
- Adding a server copies the key into the vault. The original key file stays where it is, readable by every program of your user.

## Trust Boundary: Processes Running as Your OS User

SealMux keeps secrets out of an AI agent's **context** (prompts, tool results, logs, transcripts sent to a model provider). It is not a sandbox. Any process running as your own OS account can, with deliberate effort, read what that account can read: the OS keyring entry `sealmux.vault.v1`, the headless keyfile, `~/.sealmux/vault.db`, and the daemon's memory. That is true of every local credential manager that auto-unlocks for the logged-in user.

What this means in practice:

| Agent setup | What SealMux guarantees |
| :--- | :--- |
| Agent limited to SealMux MCP tools (no shell, no file access to `~/.sealmux`) | Secrets never reach the agent. Exfiltration needs a Domain-Lock, SSRF, scope or DLP bypass. |
| Agent with a shell running as your user (Claude Code, Codex, Cursor terminal) | Secrets never enter the agent's context through normal use: `sealmux run` passes placeholders, CLI output and MCP results are secret-free, and commands that print recovery material refuse non-interactive output (`SMX-E0023`). A *malicious* agent that writes code to read your keyring and decrypt the vault is outside this boundary. |
| Agent in a container, VM, devcontainer, WSL distro or separate OS user, talking to SealMux over MCP HTTP / proxy only | Full guarantee: the agent cannot reach the vault or keyring at all. **Recommended for untrusted or autonomous agents.** |

Controls that apply to agents with shell access:

- `sealmux recovery export` and `sealmux init --export-recovery` run only when both stdin and stdout are an interactive terminal, so the recovery key is never captured by an agent tool call, pipe or CI log. The recovery passphrase is read with hidden input, never from argv.
- Placeholders (`__smx_ref_<handle>__`, `{{smx:<handle>}}`) are useless outside SealMux's proxy, and the proxy still enforces Domain-Lock for every request.
- Keep your agent's permission prompts on for commands that touch `~/.sealmux`, the keyring, or `sealmux` admin commands (`rm`, `connect --rotate`, `panic`/`resume`).
