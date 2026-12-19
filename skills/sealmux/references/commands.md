# SealMux CLI Command Reference (Generated from clap)

> Auto-generated from live `clap` command definitions. Do not edit manually; verify with `sealmux agent-docs generate --check`.

## Global Flags

| Flag | Type | Description |
| :--- | :--- | :--- |
| `--json` | `boolean` | Output structured machine-readable JSON on stdout where supported |
| `--vault` | `dir` | Override vault directory (defaults to SEALMUX_HOME or ~/.sealmux) |

## Commands

### `sealmux add`

Add or update a credential (interactive wizard by default, or `<provider>` shortcut / explicit flags)

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<target>` | no | `-` | Optional handle name or provider shortcut (e.g. `github`, `openai`). Omit to launch the interactive wizard |
| `--allow-body-injection` | no | `-` | Allow placeholder substitution inside HTTP request bodies (disabled by default for security) |
| `--domains` | no | `-` | Comma-separated or repeated allowed target domains (e.g. api.openai.com) |
| `--from-clipboard` | no | `-` | Read secret once from clipboard and offer to clear it immediately |
| `--from-stdin` | no | `-` | Read plaintext secret value (or structured JSON object for non-API-key kinds) from stdin |
| `--handle` | no | `-` | Explicit credential handle override (e.g. `github_work`) |
| `--kind` | no | `-` | Credential kind: api_key | login_password | totp_secret | mail_account | oauth2 | web_session | kv_bundle | ssh_server |
| `--no-verify` | no | `-` | Skip verification prompt during interactive setup |
| `--provider` | no | `-` | Explicit provider ID (e.g. `github`, `openai`, `anthropic`) |
| `--secret` | no | `-` | Inline secret string (prefer interactive paste, --from-clipboard, or --from-stdin) |
| `--tags` | no | `-` | Comma-separated tags |
| `--totp` | no | `-` | Optional TOTP otpauth URI or Base32 secret |
| `--username` | no | `-` | Optional username (for login_password / web_session / mail_account) |
| `--verify` | no | `-` | Verify the credential against the provider endpoint before completing |
| `-y, --yes` | no | `-` | Accept detected provider/handle/domains without prompting (for scripts & CI) |

**Examples:**
```bash
sealmux add
sealmux add stripe
sealmux add --from-clipboard
```

### `sealmux agent-docs`

Generate or drift-check single-source Agent Skills, CLI schema, and assistant rule files

**Examples:**
```bash
sealmux agent-docs
```

### `sealmux agent-docs generate`

Regenerate all skill, schema, and assistant rule files (or verify freshness with `--check`)

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--check` | no | `-` | Fail with non-zero exit if any generated file is missing or stale |
| `--root` | no | `-` | Optional repository root directory override |

**Examples:**
```bash
sealmux agent-docs generate
```

### `sealmux approve`

Review and fulfill or decline an agent-initiated pending credential request (`req_...`)

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<request_id>` | yes | `-` | Request ID printed by an AI agent's `smx_request_credential` call |
| `--decline` | no | `-` | Decline the request cleanly instead of storing a credential |
| `--domain` | no | `-` | Comma-separated or repeated allowed domains (allows narrowing requested domains) |
| `--from-clipboard` | no | `-` | Read secret once from clipboard and clear it immediately |
| `--from-stdin` | no | `-` | Read plaintext secret value from stdin |
| `--handle` | no | `-` | Override or confirm the target handle name before saving |
| `--secret` | no | `-` | Inline secret value (prefer interactive prompt or `--from-stdin`) |
| `-y, --yes` | no | `-` | Accept request defaults without interactive handle/domain confirmation prompts |

**Examples:**
```bash
sealmux approve req_1234abcd
```

### `sealmux capture`

Interactive one-time Playwright browser login capture into encrypted storageState archive

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<url>` | yes | `-` |  |
| `--domain` | no | `-` |  |
| `--handle` | yes | `-` |  |
| `--headless` | no | `-` |  |
| `--recipe` | no | `-` |  |
| `-y, --yes` | no | `-` | Automatically install the optional Playwright browser sidecar if missing |

**Examples:**
```bash
sealmux capture
```

### `sealmux completions`

Generate or install dynamic shell completions (PowerShell, bash, zsh, fish)

**Examples:**
```bash
sealmux completions
```

### `sealmux completions bash`

Print bash completion script (with dynamic handle & provider completion)

**Examples:**
```bash
sealmux completions bash
```

### `sealmux completions fish`

Print fish completion script (with dynamic handle & provider completion)

**Examples:**
```bash
sealmux completions fish
```

### `sealmux completions install`

Install dynamic completions into the user's shell profile or completions directory

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--dry-run` | no | `-` | Preview installation target without writing files |
| `--shell` | no | `-` | Override target shell (`powershell`, `bash`, `zsh`, `fish`) |

**Examples:**
```bash
sealmux completions install
```

### `sealmux completions powershell`

Print PowerShell completion script (with dynamic handle & provider completion)

**Examples:**
```bash
sealmux completions powershell
```

### `sealmux completions zsh`

Print zsh completion script (with dynamic handle & provider completion)

**Examples:**
```bash
sealmux completions zsh
```

### `sealmux connect`

Auto-discover and configure AI agent tools to use SealMux MCP & scoped capability tokens

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--agent` | no | `-` |  |
| `--all` | no | `-` |  |
| `--dry-run` | no | `-` |  |
| `--port` | no | `47821` |  |
| `--project` | no | `-` |  |
| `--proxy-port` | no | `47822` |  |
| `--rotate` | no | `-` |  |
| `--stdio` | no | `-` |  |
| `--with-skill` | no | `-` | Also install the SealMux Agent Skill or rule file in SealMux-owned paths (never edits CLAUDE.md / AGENTS.md) |
| `--wsl-bridge` | no | `-` |  |

**Examples:**
```bash
sealmux connect --all --with-skill
sealmux connect --agent cursor --dry-run
```

### `sealmux daemon`

Run the SealMux background daemon (MCP HTTP, Web UI Control Center, Egress Proxy & Refreshers)

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--allow-non-loopback` | no | `-` | Explicitly allow binding beyond 127.0.0.1 (requires external TLS/firewall) |
| `--background` | no | `-` | Run without a console window (set by the Windows autostart task) |
| `--headless` | no | `-` |  |
| `--host` | no | `127.0.0.1` |  |
| `--port` | no | `47821` |  |
| `--proxy-port` | no | `47822` |  |

**Examples:**
```bash
sealmux daemon
```

### `sealmux disconnect`

Remove SealMux integration from agent config(s) and optionally restore original `.sealmux.bak`

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--agent` | no | `-` |  |
| `--all` | no | `-` |  |
| `--port` | no | `47821` |  |
| `--project` | no | `-` |  |
| `--proxy-port` | no | `47822` |  |
| `--restore` | no | `-` |  |

**Examples:**
```bash
sealmux disconnect --agent cursor --restore
```

### `sealmux doctor`

Inspect vault integrity, cipher mode, audit hash-chain, Root CA, connectors, and sidecar

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--fix` | no | `-` | Automatically repair safe issues (initialize vault/CA, re-patch agent configs, register service, start daemon) |
| `--no-daemon` | no | `-` | Do not attempt to spawn the background daemon when running with `--fix` |
| `--port` | no | `47821` |  |
| `--proxy-port` | no | `47822` |  |

**Examples:**
```bash
sealmux doctor
sealmux doctor --fix
```

### `sealmux explain`

Explain a SealMux error code (`SMX-E0006`) or error message offline with causes and fix

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<code_or_message>` | yes | `-` | Error code (`SMX-E0006`) or error text to look up |

**Examples:**
```bash
sealmux explain SMX-E0006
```

### `sealmux howto`

Turn a natural-language request (English or Turkish) into exact safe SealMux commands

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<query>` | yes | `-` | Natural-language request (e.g. `"add my stripe key"` or `connect cursor`) |
| `--shell` | no | `-` | Override target shell (`powershell`, `bash`, `zsh`, `fish`) |

**Examples:**
```bash
sealmux howto "add my stripe key" --shell powershell
```

### `sealmux import`

Import credentials from Bitwarden JSON, .env, browser CSV, or generic JSON manifests

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<path>` | yes | `-` |  |
| `--domain` | no | `-` |  |
| `--dry-run` | no | `-` |  |
| `--format` | yes | `-` |  |

**Examples:**
```bash
sealmux import
```

### `sealmux init`

Initialize the SealMux encrypted vault, unsealer, Local Root CA, and optional OS autostart

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--export-recovery` | no | `-` | Export an encrypted recovery kit immediately after initialization (interactive terminal only) |
| `--guided` | no | `-` | Run guided onboarding prompts even when stdin is scripted or headless |
| `--headless` | no | `-` | Force permission-hardened machine keyfile unsealing (WSL2 / headless Linux / CI) |
| `--no-guided` | no | `-` | Skip guided onboarding prompts (initialize vault, CA & service only) |
| `--no-service` | no | `-` | Skip installing the OS background autostart service |
| `--port` | no | `47821` |  |
| `--proxy-port` | no | `47822` |  |
| `-y, --yes` | no | `-` | Automatically connect detected AI agents during guided setup without extra prompts |

**Examples:**
```bash
sealmux init
sealmux init --headless --no-service --json
```

### `sealmux list`

List credential handles and non-secret metadata (zero secret values)

**Examples:**
```bash
sealmux list
```

### `sealmux login`

Friendly OAuth sign-in (`sealmux login google`) with guided client setup, scope presets, and device flow

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<provider>` | yes | `-` | OAuth provider (`google`, `github`, `microsoft`, `slack`, `notion`, `linear`, or custom recipe) |
| `--client-id` | no | `-` | Optional OAuth Client ID (reuses encrypted vault client config if previously saved) |
| `--client-secret` | no | `-` | Optional OAuth Client Secret |
| `--domain` | no | `-` | Override default allowlisted domains |
| `--flow` | no | `auto` | Authorization flow preference: `auto` (device flow first when supported), `device`, or `loopback` |
| `--handle` | no | `-` | Optional handle override (defaults to `<provider>_<account>` from verified userinfo identity) |
| `--scopes` | no | `-` | Comma-separated scope preset IDs (e.g. `gmail-read,calendar`) or raw OAuth scopes |
| `--timeout-secs` | no | `300` | Timeout in seconds waiting for browser/device approval |
| `-y, --yes` | no | `-` | Non-interactive mode: accept default scopes and stored client config without prompting |

**Examples:**
```bash
sealmux login github
sealmux login google --scopes gmail-read,calendar
```

### `sealmux mcp`

Run an MCP server transport (`sealmux mcp stdio`)

**Examples:**
```bash
sealmux mcp
```

### `sealmux mcp stdio`

Serve pure JSON-RPC MCP frames over stdin/stdout (logs strictly on stderr / log file)

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--allow-loopback-for-tests` | no | `-` |  |
| `--token` | no | `-` |  |

**Examples:**
```bash
sealmux mcp stdio
```

### `sealmux oauth`

OAuth 2.0 / 2.1 + PKCE session commands

**Examples:**
```bash
sealmux oauth
```

### `sealmux oauth connect`

Complete an interactive PKCE S256 OAuth 2.0/2.1 authorization flow over 127.0.0.1 callback

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<provider>` | yes | `-` |  |
| `--client-id` | yes | `-` |  |
| `--client-secret` | no | `-` |  |
| `--domains` | no | `-` |  |
| `--handle` | yes | `-` |  |
| `--scopes` | no | `-` |  |
| `--timeout-secs` | no | `180` |  |

**Examples:**
```bash
sealmux oauth connect
```

### `sealmux panic`

Engage the global Emergency Kill-Switch immediately blocking all agent secret usage

**Examples:**
```bash
sealmux panic
```

### `sealmux paste`

Store anything from the clipboard: a key, a password, an address, a list. Names it for you

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--from-file` | no | `-` | Read the text from a file instead of the clipboard |
| `--from-stdin` | no | `-` | Read the text from stdin instead of the clipboard |
| `--name` | no | `-` | Name to use. It must be free. Without it SealMux picks one |
| `--tags` | no | `-` | Comma-separated tags |

**Examples:**
```bash
sealmux paste
```

### `sealmux providers`

List, inspect, or fuzzy-search built-in and custom YAML API/OAuth providers

**Examples:**
```bash
sealmux providers
```

### `sealmux providers approve`

Review and activate one pending recipe in an interactive terminal

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<id>` | yes | `-` | Pending provider ID |

**Examples:**
```bash
sealmux providers approve
```

### `sealmux providers list`

List all known built-in and `~/.sealmux/providers/` entries

**Examples:**
```bash
sealmux providers list --json
```

### `sealmux providers pending`

List provider proposals awaiting review

**Examples:**
```bash
sealmux providers pending
```

### `sealmux providers reject`

Discard a pending provider proposal

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<id>` | yes | `-` | Pending provider ID |

**Examples:**
```bash
sealmux providers reject
```

### `sealmux providers search`

Fuzzy search providers across IDs, aliases (including typos & Turkish), categories, and keywords

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<text>` | yes | `-` | Search text |

**Examples:**
```bash
sealmux providers search supabase --json
```

### `sealmux providers show`

Show full details (URLs, narrow domains, domain templates, inject rules) for a provider

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<id>` | yes | `-` | Provider ID or alias (e.g. `stripe`, `gemini`, `jira`) |

**Examples:**
```bash
sealmux providers show stripe --json
```

### `sealmux recovery`

Export or restore an encrypted Argon2id vault Recovery Kit

**Examples:**
```bash
sealmux recovery
```

### `sealmux recovery export`

Export an Argon2id-encrypted recovery kit for vault disaster recovery (interactive terminal only)

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<file>` | yes | `-` |  |

**Examples:**
```bash
sealmux recovery export ~/sealmux-recovery.kit
```

### `sealmux recovery restore`

Restore the master vault DEK from an encrypted recovery kit on a new machine

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<file>` | yes | `-` |  |
| `--headless` | no | `-` |  |
| `--key` | no | `-` |  |

**Examples:**
```bash
sealmux recovery restore ~/sealmux-recovery.kit
```

### `sealmux resume`

Disengage the Emergency Kill-Switch and restore normal policy evaluation

**Examples:**
```bash
sealmux resume
```

### `sealmux rm`

Remove a credential handle from the vault

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<handle>` | yes | `-` |  |

**Examples:**
```bash
sealmux rm
```

### `sealmux rotate`

Rotate an existing credential secret safely (hidden input, keeps handle & narrow domains intact)

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<handle>` | yes | `-` | Existing credential handle to rotate |
| `--from-clipboard` | no | `-` | Read replacement secret once from clipboard and clear clipboard immediately |
| `--from-stdin` | no | `-` | Read replacement secret from stdin instead of hidden prompt |
| `--verify` | no | `-` | Verify the replacement secret against the provider endpoint before completing |
| `-y, --yes` | no | `-` | Skip interactive confirmations |

**Examples:**
```bash
sealmux rotate openai_personal
```

### `sealmux run`

Execute a command inside a zero-exposure egress proxy environment with opaque placeholders

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<command>` | yes | `-` | Target executable and arguments after `--` |
| `--env` | no | `-` | Map child env vars to opaque handles (`--env OPENAI_API_KEY=smx:openai_prod`) |
| `--preset` | no | `-` | Optional preset handle tags/profile hint |
| `--proxy-port` | no | `47822` |  |

**Examples:**
```bash
sealmux run --env OPENAI_API_KEY=smx:openai_personal -- python app.py
```

### `sealmux schema`

Export the machine-readable CLI command & flag schema generated from clap

**Examples:**
```bash
sealmux schema --json
```

### `sealmux service`

Manage the native OS autostart background service (Task Scheduler / launchd / systemd --user)

**Examples:**
```bash
sealmux service
```

### `sealmux service install`

Install & start the SealMux background daemon for automatic login startup

**Examples:**
```bash
sealmux service install
```

### `sealmux service restart`

Restart the OS autostart service

**Examples:**
```bash
sealmux service restart
```

### `sealmux service status`

Show OS autostart registration & service status

**Examples:**
```bash
sealmux service status
```

### `sealmux service uninstall`

Stop and remove the SealMux autostart service

**Examples:**
```bash
sealmux service uninstall
```

### `sealmux ssh`

Add SSH servers that agents can work on, run commands and copy files

**Examples:**
```bash
sealmux ssh
```

### `sealmux ssh add`

Store a server login, confirm the server's identity and check that it works

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<target>` | yes | `-` | Alias from `~/.ssh/config`, or `user@host[:port]` |
| `--fingerprint` | no | `-` | Expected server fingerprint (`SHA256:...`), to add a server without a question |
| `--key-file` | no | `-` | Private key file. Default: the file from `~/.ssh/config`, then the clipboard, then a password prompt |
| `--name` | no | `-` | Name to use. It must be free. Without it SealMux picks one |
| `--sudo` | no | `-` | How commands become root: passwordless | password | off |

**Examples:**
```bash
sealmux ssh add
```

### `sealmux ssh exec`

Run one command on a stored server. Output is masked

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<command>` | yes | `-` | Command line, after `--` |
| `<handle>` | yes | `-` | Server handle |
| `--stdin` | no | `-` | Send this command's standard input to the remote command |

**Examples:**
```bash
sealmux ssh exec
```

### `sealmux ssh get`

Copy a file from a stored server

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<handle>` | yes | `-` | Server handle |
| `<local>` | yes | `-` | Local file to create |
| `<remote>` | yes | `-` | Absolute path on the server |
| `--force` | no | `-` | Replace an existing local file |

**Examples:**
```bash
sealmux ssh get
```

### `sealmux ssh put`

Copy a local file to a stored server

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<handle>` | yes | `-` | Server handle |
| `<local>` | yes | `-` | Local file |
| `<remote>` | yes | `-` | Absolute path on the server |

**Examples:**
```bash
sealmux ssh put
```

### `sealmux status`

Show single-screen SealMux status: daemon, vault, agents, credentials, and health

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--port` | no | `47821` |  |
| `--proxy-port` | no | `47822` |  |

**Examples:**
```bash
sealmux status
sealmux status --json
```

### `sealmux test`

Test a stored credential handle safely against its provider endpoint without revealing the secret

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `<handle>` | yes | `-` | Stored credential handle to test |
| `--provider` | no | `-` | Optional provider ID override when handle has no recorded provider metadata |

**Examples:**
```bash
sealmux test github_personal
```

### `sealmux ui`

Mint a one-time Control Center URL and open the embedded local Web UI

| Argument / Flag | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `--no-open` | no | `-` |  |
| `--port` | no | `47821` |  |

**Examples:**
```bash
sealmux ui
```

