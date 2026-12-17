# SealMux Security Model & Threat Guarantees

## Threat Model

| Adversary / Failure Mode | Defense Layer | Enforcement Behavior |
| :--- | :--- | :--- |
| Indirect Prompt Injection exfiltrating secrets to attacker server | `sealmux-policy::DomainPolicy` + `AgentToken` | Any placeholder (`{{smx:...}}`, `__smx_ref_...__`) aimed outside `allowed_domains` aborts before connection (`403` + `DENY` audit); attacker receives zero secret bytes |
| Exfiltration into allowlisted content bodies or paths (e.g. GitHub issue body) | `validate_placeholder_location` + `DlpEngine::scan_outbound` | Placeholders default to provider-declared HTTP headers only; URL paths and request bodies are rejected (`403` + `DENY` audit) unless explicitly opted in per credential (`allow_body_injection`), and outbound URL/body DLP blocks raw/encoded vault secrets before sending |
| Upstream API reflection / echo attacks (`b64`, URL, JSON-escaped, hex) | `sealmux-policy::DlpEngine` | Lock-free `ArcSwap<CompiledScrubber>` indexes 7 representations (raw, Standard B64, URL B64, percent-encoded, JSON-escaped, lowercase hex, uppercase hex) and replaces with `[SEALMUX_REDACTED:<handle>]` |
| SSRF / cloud metadata probing by compromised agents | `DomainPolicy::evaluate_url` | Rejects raw IP literals, loopback, RFC1918, `169.254.169.254`, IPv4-mapped IPv6 (`::ffff:`), and `user:pass@host` embedded credentials by default |
| DNS Rebinding & cross-site localhost requests (CVE-2026-42559 class) | `validate_loopback_host_and_origin` + CSRF | Strictly validates `Host` (`127.0.0.1`, `localhost`, `::1`) and `Origin`; UI mutations require `HttpOnly; SameSite=Strict` cookie + `X-SealMux-CSRF` |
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
- Agent config file patching validates syntax before touching disk, saves one-time `.sealmux.bak` backups, and swaps files atomically via `NamedTempFile::persist`.
- **Windows 11 Clipboard History (`Win+V`) note:** When using `--from-clipboard`, SealMux clears the active OS clipboard immediately after reading, but Windows 11 Clipboard History (if enabled by the user) may still retain prior clipboard entries. Prefer interactive hidden prompt (`sealmux add`) or `--from-stdin` when Windows Clipboard History or cloud clipboard sync is enabled.

## DLP Scope & Known Non-Goals

SealMux's Aho-Corasick DLP scanner inspects raw UTF-8/bytes plus Base64 (standard and URL-safe), percent-encoding, JSON string escapes, and lowercase/uppercase hexadecimal across both outbound URLs/bodies and inbound responses. Because DLP operates synchronously over encoded representations of whole secrets (minimum 8 bytes), **transformations that split a secret into short fragments** (for example character-by-character exfiltration), **custom encodings or ciphers** (ROT13, XOR, reversed strings, binary compression), or **secrets first written outside SealMux by another process** are NOT automatically detected by DLP alone — which is why Domain-Lock, default header-only injection (`allow_body_injection = false`), and least-privilege API scopes remain the primary preventive controls.
