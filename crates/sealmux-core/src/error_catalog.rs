//! Single source of truth for SealMux user-facing error codes, causes, and fixes.

use serde::Serialize;

/// Structured definition of a stable SealMux error code (`SMX-E####`).
#[derive(Debug, Clone, Serialize)]
pub struct ErrorCatalogEntry {
    /// Stable error code (`SMX-E0001`, ...). Never translated.
    pub code: &'static str,
    /// Machine-readable short identifier (`vault_not_initialized`, ...).
    pub id: &'static str,
    /// Human-readable short summary title.
    pub title: &'static str,
    /// Plain explanation of what failed and why.
    pub explanation: &'static str,
    /// Common root causes.
    pub causes: &'static [&'static str],
    /// Exact command or action to fix the problem.
    pub fix_command: &'static str,
    #[serde(skip_serializing)]
    match_patterns: &'static [&'static str],
}

static CATALOG: &[ErrorCatalogEntry] = &[
    ErrorCatalogEntry {
        code: "SMX-E0001",
        id: "vault_not_initialized",
        title: "SealMux vault is not initialized",
        explanation: "No SealMux database exists in the selected vault directory yet.",
        causes: &[
            "`sealmux init` has not been run yet",
            "`--vault` or `SEALMUX_HOME` points to a fresh or misspelled folder",
        ],
        fix_command: "sealmux init",
        match_patterns: &[
            "vault not found",
            "not been initialized",
            "run `sealmux init` first",
            "vault_not_initialized",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0002",
        id: "master_key_missing",
        title: "Vault master key unavailable",
        explanation: "SealMux could not unseal the encryption key from the OS credential store or machine keyfile.",
        causes: &[
            "OS keyring entry (`sealmux.vault.v1`) is locked or absent",
            "Headless environment switched away from `--headless` machine keyfile",
            "Vault directory was copied from another machine without restoring a Recovery Kit",
            "The stored key does not match this vault (decryption failed)",
        ],
        fix_command: "sealmux recovery restore <file>  # or: sealmux init --headless",
        match_patterns: &[
            "master key not found",
            "unseal",
            "vault key missing",
            "master.keyfile",
            "keyring",
            "aead tag",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0003",
        id: "handle_not_found",
        title: "Credential handle not found",
        explanation: "The requested `{{smx:<handle>}}` credential handle does not exist in the vault.",
        causes: &[
            "The credential has not been added yet",
            "The handle name has a typo or underscores/hyphens mismatch",
        ],
        fix_command: "sealmux list  # then: sealmux add",
        match_patterns: &[
            "handle_not_found",
            "sealmux_handle_not_found",
            "does not exist in this vault",
            "handle not found",
            "no credential with handle",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0004",
        id: "invalid_handle",
        title: "Invalid credential handle format",
        explanation: "Credential handles must start cleanly and only use ASCII letters, digits, `_`, and `-`.",
        causes: &[
            "Spaces, dots, slashes, or placeholder braces were included inside the handle name",
        ],
        fix_command: "sealmux add <provider> --handle my_key_name",
        match_patterns: &[
            "invalid handle",
            "handle may only contain",
            "validate_handle_name",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0005",
        id: "invalid_domain_pattern",
        title: "Invalid Domain-Lock pattern",
        explanation: "Domain-Lock accepts exact DNS hostnames (`api.github.com`) or subdomain patterns (`*.openai.azure.com`), not paths, schemes, ports, IP addresses, or bare `*`.",
        causes: &[
            "Included `https://` or `/v1/...` path inside `--domain`",
            "Used bare `*` wildcard or literal loopback/private IP",
        ],
        fix_command: "sealmux add --domains api.example.com",
        match_patterns: &[
            "invalid domain",
            "domain pattern",
            "wildcard `*`",
            "validate_domain_pattern",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0006",
        id: "domain_denied",
        title: "Domain-Lock denied request target",
        explanation: "SealMux blocked the request before sending any secret because the destination host is not in the credential's narrow `allowed_domains` list.",
        causes: &[
            "Prompt injection or misconfigured base URL attempted to send a secret to another host",
            "Credential was locked to a narrower API host than the endpoint being called",
        ],
        fix_command: "sealmux status  # check allowed_domains for the handle; re-add only if official host is missing",
        match_patterns: &[
            "sealmux_domain_denied",
            "domain denied",
            "not in allowed_domains",
            "host_authority_mismatch",
            "sealmux_host_authority_mismatch",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0007",
        id: "ssrf_blocked",
        title: "SSRF guard blocked private or metadata target",
        explanation: "SealMux aborted the request before connecting because the target host or resolved DNS IP belongs to loopback, RFC1918 private, CGNAT, or cloud metadata ranges.",
        causes: &[
            "Target resolved to `127.0.0.1`, `169.254.169.254`, or an internal LAN subnet",
            "An upstream server returned an HTTP 30x redirect toward a private or unauthorized IP",
        ],
        fix_command: "sealmux audit verify  # inspect blocked target host in audit logs",
        match_patterns: &[
            "sealmux_ssrf_blocked",
            "ssrf",
            "metadata",
            "private ip",
            "loopback",
            "dns rebinding",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0008",
        id: "injection_location_denied",
        title: "Secret injection location denied (header-only default)",
        explanation: "By default SealMux only substitutes `{{smx:<handle>}}` in HTTP headers to prevent exfiltrating secrets via URL query strings or stored request bodies (such as GitHub issue bodies).",
        causes: &[
            "Placeholder was placed inside the request body without explicit `allow_body_injection` opt-in",
            "Placeholder was placed in a URL path or query parameter not allowed by the provider recipe",
        ],
        fix_command: "Move {{smx:<handle>}} to the Authorization/API header (or opt in only if required via --allow-body-injection)",
        match_patterns: &[
            "sealmux_injection_location_denied",
            "allow_body_injection",
            "body injection",
            "placeholder location",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0009",
        id: "outbound_dlp_blocked",
        title: "Outbound DLP blocked secret in URL or body",
        explanation: "SealMux detected a raw or encoded representation (Base64, URL-encoded, hex, JSON-escaped) of a vault secret inside an outbound URL or body outside permitted header injection.",
        causes: &[
            "An agent or script tried to leak or reflect a stored secret into an API payload",
        ],
        fix_command: "Remove the secret string from URL/body payloads; use {{smx:<handle>}} in allowed headers only",
        match_patterns: &[
            "sealmux_outbound_dlp",
            "outbound dlp",
            "secret leak blocked",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0010",
        id: "kill_switch_active",
        title: "Emergency Kill-Switch is active",
        explanation: "All MCP tool calls and HTTP egress proxy requests are suspended (`503`) while the global Kill-Switch is engaged.",
        causes: &["`sealmux panic` or the Control Center Kill-Switch button was triggered"],
        fix_command: "sealmux resume",
        match_patterns: &[
            "kill_switch_active",
            "sealmux_kill_switch_active",
            "kill switch",
            "kill-switch",
            "sealmux panic",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0011",
        id: "agent_unauthorized",
        title: "Agent capability token unauthorized or insufficient scope",
        explanation: "The MCP or proxy client presented an unknown/revoked token, or called a tool or handle not allowed by its capability token.",
        causes: &[
            "Agent token was rotated or disconnected",
            "Token's `allowed_tools` or `allowed_handles` omits the requested tool/handle",
            "Agent attempted to call a human-only `/api/v1/*` UI route",
        ],
        fix_command: "sealmux connect --all --rotate",
        match_patterns: &[
            "unauthorized",
            "policy_denied",
            "sealmux_policy_denied",
            "agent token",
            "tool not allowed",
            "handle not allowed",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0012",
        id: "rate_limited",
        title: "Agent rate limit exceeded",
        explanation: "The AI agent exceeded its per-minute request quota or pending credential request quota.",
        causes: &["Tight polling loop on `smx_request_credential` or upstream API calls"],
        fix_command: "Wait briefly before retrying or adjust agent token RPM via `sealmux connect`",
        match_patterns: &["rate limit", "too many", "quota"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0013",
        id: "credential_request_not_found",
        title: "Credential request ID not found",
        explanation: "No pending or historical `req_...` credential request matches that ID.",
        causes: &[
            "Request ID was mistyped",
            "Vault belongs to a different `--vault` directory",
        ],
        fix_command: "sealmux status  # or check pending requests in `sealmux ui`",
        match_patterns: &["credential request", "not found"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0014",
        id: "credential_request_closed",
        title: "Credential request already resolved, declined, or expired",
        explanation: "Credential requests are single-use and expire after 15 minutes.",
        causes: &[
            "The 15-minute TTL elapsed before `sealmux approve` was run",
            "The request was already approved or declined",
        ],
        fix_command: "Ask the AI agent to issue a fresh `smx_request_credential` or run `sealmux add` directly",
        match_patterns: &[
            "request_not_pending",
            "already resolved",
            "declined",
            "expired",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0015",
        id: "oauth_client_not_configured",
        title: "OAuth client ID not configured",
        explanation: "No OAuth application `client_id` was provided or saved in vault metadata for this provider.",
        causes: &["First time logging into this OAuth provider without `--client-id`"],
        fix_command: "sealmux login <provider>  # follows guided client ID setup and saves it in the vault",
        match_patterns: &["client_id", "oauth client", "no client id"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0016",
        id: "oauth_flow_failed",
        title: "OAuth authorization or token refresh failed",
        explanation: "The OAuth provider rejected the authorization code, device poll, or refresh token.",
        causes: &[
            "Authorization timed out or user denied consent in browser",
            "Refresh token was revoked by the upstream provider",
            "Redirect URI mismatch in OAuth app settings",
        ],
        fix_command: "sealmux login <provider> --handle <handle>",
        match_patterns: &[
            "oauth",
            "device authorization",
            "token refresh",
            "authorization code",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0017",
        id: "verification_failed",
        title: "Stored credential verification failed",
        explanation: "Calling the provider's read-only identity endpoint failed or returned an authentication error.",
        causes: &[
            "The API key or token is expired, revoked, or lacks read-only identity scope",
            "Key was saved under a mismatched provider",
        ],
        fix_command: "sealmux rotate <handle>  # replace key safely cleanly, then run: sealmux test <handle>",
        match_patterns: &[
            "verification failed",
            "verify failed",
            "bad credentials",
            "invalid_api_key",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0018",
        id: "sidecar_unavailable",
        title: "Optional Playwright browser sidecar not installed",
        explanation: "The Playwright sidecar is only needed for API-less web portal sessions (`sealmux capture`) and is not bundled in the core Rust binary.",
        causes: &[
            "First time running `sealmux capture` from a prebuilt binary install",
            "Node.js / Playwright Chromium has not been installed yet",
        ],
        fix_command: "sealmux capture --yes <url> --handle <handle>",
        match_patterns: &["sidecar_unavailable", "playwright", "sidecar-browser"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0019",
        id: "provider_unknown_or_invalid",
        title: "Unknown provider or malformed provider YAML",
        explanation: "The provider ID was not found in `recipes/providers/` or a custom YAML under `~/.sealmux/providers/` failed validation.",
        causes: &[
            "Provider ID misspelled",
            "Syntax or regex error in custom `~/.sealmux/providers/*.yaml`",
        ],
        fix_command: "sealmux providers search <name>  # or add --domains <official-host> explicitly",
        match_patterns: &[
            "unknown provider",
            "provider not found",
            "provider yaml",
            "invalid regex",
        ],
    },
    ErrorCatalogEntry {
        code: "SMX-E0020",
        id: "daemon_unreachable",
        title: "SealMux daemon is not running",
        explanation: "The local HTTP MCP server and Control Center (`127.0.0.1:47821`) did not answer.",
        causes: &[
            "`sealmux daemon` has not been started in the background",
            "OS autostart service has not been installed yet",
        ],
        fix_command: "sealmux doctor --fix  # starts daemon and repairs service registration",
        match_patterns: &["daemon not", "connection refused", "unreachable", "47821"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0021",
        id: "handle_already_exists",
        title: "Credential handle already exists",
        explanation: "Creating a new credential failed because another secret already uses that handle name.",
        causes: &["Attempting to create a new key with an existing handle instead of rotating it"],
        fix_command: "sealmux rotate <handle>  # or pick a new handle like <provider>_work",
        match_patterns: &["handle_exists", "already exists"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0022",
        id: "clipboard_error",
        title: "Clipboard empty or helper unavailable",
        explanation: "SealMux could not read a non-empty secret from the OS clipboard.",
        causes: &[
            "Clipboard was empty or contained non-text data",
            "Headless Linux session missing `wl-paste`, `xclip`, or `xsel`",
        ],
        fix_command: "sealmux add --from-stdin  # or run interactive: sealmux add",
        match_patterns: &["clipboard", "pbpaste", "wl-paste", "xclip", "xsel"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0023",
        id: "interactive_terminal_required",
        title: "Command requires a human at an interactive terminal",
        explanation: "Recovery kit export reveals material that unlocks every stored secret, so SealMux only prints it to an interactive terminal and refuses captured output such as AI agent shells, pipes and CI logs.",
        causes: &[
            "An AI assistant ran the command through its own shell tool",
            "stdin or stdout was redirected or piped",
        ],
        fix_command: "Open a terminal window yourself and run: sealmux recovery export <file>",
        match_patterns: &["interactive terminal", "recovery material"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0024",
        id: "ssh_host_key_changed",
        title: "Server identity changed",
        explanation: "The SSH server presented a different key than the one you confirmed. SealMux stopped before sending the login.",
        causes: &[
            "The server was reinstalled or replaced",
            "The address now belongs to another machine, or someone intercepts the connection",
        ],
        fix_command: "Check with the server's owner, then run in a terminal: sealmux test <handle>",
        match_patterns: &["server identity changed"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0025",
        id: "ssh_host_key_unconfirmed",
        title: "Server identity not confirmed",
        explanation: "SealMux does not log in to an SSH server until you confirm its identity once.",
        causes: &["The entry was saved without reaching the server"],
        fix_command: "sealmux test <handle>",
        match_patterns: &["server identity is not confirmed"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0026",
        id: "ssh_login_rejected",
        title: "SSH login rejected",
        explanation: "The server did not accept the stored user name with the stored key or password.",
        causes: &[
            "Wrong user name (Ubuntu images use `ubuntu`, Oracle Linux uses `opc`)",
            "The key is not in the server's authorized_keys file",
        ],
        fix_command: "sealmux ssh add <user>@<host>",
        match_patterns: &["server rejected the stored login"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0027",
        id: "record_not_allowed_on_server",
        title: "Record not allowed on this server",
        explanation: "A stored value may be used in commands only on servers you allowed for it.",
        causes: &["The record was never allowed on this server"],
        fix_command: "Ask the agent to call smx_request_access, then run: sealmux approve <request_id>",
        match_patterns: &["may not be used on server"],
    },
    ErrorCatalogEntry {
        code: "SMX-E0028",
        id: "ssh_sudo_unavailable",
        title: "Root access through sudo does not work",
        explanation: "SealMux can log in, but `sudo` refused to run a command as root.",
        causes: &[
            "The user needs a password for sudo",
            "The user may not use sudo at all",
        ],
        fix_command: "sealmux ssh add <user>@<host> --sudo password  # or --sudo off",
        match_patterns: &["root access through sudo"],
    },
    ErrorCatalogEntry {
        code: "SMX-E9999",
        id: "unexpected_error",
        title: "Unexpected operational error",
        explanation: "An operation failed without matching a specific `SMX-E####` condition.",
        causes: &["I/O, network timeout, permission restriction, or invalid user input"],
        fix_command: "sealmux doctor --fix",
        match_patterns: &[],
    },
];

/// Return the full ordered slice of registered SealMux error entries.
pub fn error_catalog() -> &'static [ErrorCatalogEntry] {
    CATALOG
}

/// Look up a catalog entry by exact error code (case-insensitive, e.g. `SMX-E0003` or `e0003`).
pub fn lookup_error_by_code(code: &str) -> Option<&'static ErrorCatalogEntry> {
    let norm = code.trim().to_ascii_uppercase();
    let canonical = if norm.starts_with("SMX-") {
        norm
    } else if norm.starts_with('E') && norm.len() == 5 {
        format!("SMX-{norm}")
    } else {
        norm
    };
    CATALOG.iter().find(|entry| entry.code == canonical)
}

/// Deterministically map a raw error message string to a stable [`ErrorCatalogEntry`].
pub fn classify_error_message(message: &str) -> &'static ErrorCatalogEntry {
    let lower = message.to_ascii_lowercase();
    for entry in CATALOG {
        if let Some(code_start) = lower.find("smx-e")
            && lower[code_start..]
                .get(..9)
                .is_some_and(|c| c.eq_ignore_ascii_case(entry.code))
        {
            return entry;
        }
    }
    for entry in CATALOG {
        if entry.code == "SMX-E9999" {
            continue;
        }
        if entry.match_patterns.iter().any(|p| lower.contains(p)) {
            return entry;
        }
    }
    CATALOG
        .last()
        .expect("fallback SMX-E9999 must always exist in CATALOG")
}

/// Resolve either an explicit error code (`SMX-E0006`) or free-text error message.
pub fn explain_error(code_or_message: &str) -> &'static ErrorCatalogEntry {
    if let Some(exact) = lookup_error_by_code(code_or_message) {
        return exact;
    }
    let lower = code_or_message.trim().to_ascii_lowercase();
    if let Some(by_id) = CATALOG.iter().find(|e| e.id == lower) {
        return by_id;
    }
    classify_error_message(code_or_message)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn catalog_codes_are_unique_well_formed_and_complete() {
        let mut codes = HashSet::new();
        let mut ids = HashSet::new();
        for entry in error_catalog() {
            assert!(
                entry.code.starts_with("SMX-E") && entry.code.len() == 9,
                "bad code format: {}",
                entry.code
            );
            assert!(
                entry.code[5..].chars().all(|c| c.is_ascii_digit()),
                "non-numeric suffix in {}",
                entry.code
            );
            assert!(codes.insert(entry.code), "duplicate code {}", entry.code);
            assert!(ids.insert(entry.id), "duplicate id {}", entry.id);
            assert!(!entry.title.trim().is_empty());
            assert!(!entry.explanation.trim().is_empty());
            assert!(!entry.causes.is_empty());
            assert!(!entry.fix_command.trim().is_empty());
        }
        assert!(codes.contains("SMX-E0001"));
        assert!(codes.contains("SMX-E9999"));
    }

    #[test]
    fn explain_resolves_codes_ids_and_error_substrings() {
        assert_eq!(explain_error("SMX-E0006").id, "domain_denied");
        assert_eq!(
            explain_error("SMX-E0023").id,
            "interactive_terminal_required"
        );
        assert_eq!(explain_error("e0010").code, "SMX-E0010");
        assert_eq!(explain_error("ssrf_blocked").code, "SMX-E0007");
        assert_eq!(
            explain_error("Host evil.invalid not in allowed_domains").code,
            "SMX-E0006"
        );
        assert_eq!(
            explain_error("Placeholder in body denied: enable allow_body_injection").code,
            "SMX-E0008"
        );
    }
}
