# SealMux Simple Quickstart (No Prior Experience Needed)

SealMux keeps your API keys, OAuth logins, and cookies encrypted inside your own computer so AI coding tools (Claude Code, Cursor, Codex, OpenCode, VS Code, Windsurf) can **use** them without ever **reading** the raw secrets.

---

## 1. Install SealMux (Prebuilt Binary + SHA-256 Checksum)

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/brutalstein/sealmux/main/scripts/install.ps1 | iex
```

Open a new PowerShell window afterward if `sealmux` is not in your current shell `PATH` yet, then check:

```powershell
sealmux --version
```

### macOS / Linux / WSL2

```bash
curl -fsSL https://raw.githubusercontent.com/brutalstein/sealmux/main/scripts/install.sh | bash
sealmux --version
```

---

## 2. Guided First-Time Setup (`sealmux init`)

Run the interactive setup once:

**Windows (PowerShell):**

```powershell
sealmux init
```

**macOS / Linux:**

```bash
sealmux init
```

*(On WSL2 or a headless server without a desktop keyring, add `--headless`.)*

`sealmux init` will:
1. Create your encrypted vault (`vault.db`) unlocked by Windows Credential Manager / macOS Keychain / Linux Secret Service.
2. Detect installed AI coding tools on your machine and offer to connect them automatically.
3. Let you paste your first API key or sign in with an OAuth provider right away.

---

## 3. Add Your First API Key (`sealmux add`)

Just run:

```powershell
sealmux add
```

Or copy a key to your clipboard and run:

```powershell
sealmux add --from-clipboard
```

*(Windows 11 tip: if you have Clipboard History (`Win+V`) or cloud clipboard sync enabled, Windows may keep a copy even after SealMux clears the active clipboard — prefer interactive hidden paste via `sealmux add` in that case.)*

SealMux hides your typing, recognizes the provider automatically (OpenAI, Anthropic, GitHub, Google, Stripe, Slack, Linear, Notion, and more), suggests a safe handle like `github_personal` and allowed domain (`api.github.com`), and offers to verify that the key works before saving.

Want a direct shortcut when you already know the service?

```powershell
sealmux add openai
sealmux add anthropic
```

---

## 4. Sign In With OAuth (`sealmux login`)

You don't need to memorize scopes or provider endpoints:

**Windows (PowerShell) or macOS / Linux:**

```powershell
sealmux login github
# or Google (pick friendly presets like gmail-read, calendar, drive-read):
sealmux login google --scopes gmail-read,calendar
```

- If no OAuth `client_id` is saved yet, SealMux prints a short step-by-step setup guide and offers to save your client ID (and optional client secret) encrypted in the vault so you never type it again.
- Providers with Device Flow support (such as GitHub and Google) show a short code you enter in any browser — great on Windows, WSL2, or SSH. Others open your local browser automatically via PKCE.
- Once connected, SealMux saves your account identity (e.g. `github_octocat`) and refreshes tokens automatically before expiry.

---

## 5. Check Health & Use Your Credentials

See everything at a glance — daemon status, connected AI agents, saved handles, and health:

```powershell
sealmux status
```

Test whether a specific credential still authenticates cleanly against its provider:

```powershell
sealmux test github_personal
```

If anything looks broken (stopped daemon, disconnected AI tool, missing autostart service), auto-repair safe issues with:

```powershell
sealmux doctor --fix
```

Now your AI agent uses a placeholder handle instead of a real secret — for example:

- In MCP tool calls: `Authorization: Bearer {{smx:github_personal}}`
- In scripts / CLIs wrapped with SealMux:

```powershell
# PowerShell:
$env:OPENAI_API_KEY = "__smx_ref_openai_personal__"
sealmux run -- python my_script.py
```

```bash
# macOS / Linux:
OPENAI_API_KEY="__smx_ref_openai_personal__" sealmux run -- python my_script.py
```

---

## 6. When an AI Agent Requests a Missing Credential

If your AI assistant needs an API key you haven't added yet, it calls `smx_request_credential` and gives you a request ID (like `req_...`). The AI still **never sees the secret** when you approve it:

```powershell
sealmux approve req_1234abcd
```

You can also inspect and approve pending requests visually in the local Control Center:

```powershell
sealmux ui
```

Open the **Requests** tab, review why the agent asked and which domains it wants, edit the handle or narrow the allowed domains if needed, and paste the secret.

---

## 7. Emergency Kill-Switch

Need to cut off all AI agent secret access immediately?

```powershell
sealmux panic    # Blocks MCP tools and proxy immediately
sealmux resume   # Restores access when you're ready
```
