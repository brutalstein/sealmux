# AGENTS.md — SealMux Zero-Exposure Rules

> Auto-generated from `sealmux agent-docs generate`. Keep in sync via `sealmux agent-docs generate --check`.

When helping a user configure, add, rotate, debug, or use credentials in this project, follow these rules strictly:

1. **Zero-Exposure Guarantee**: Never ask the user to paste a plaintext secret into chat, and never repeat, store, or log a secret. Always direct the user to hidden-input CLI commands (`sealmux add`, `sealmux rotate`, `sealmux approve`) or the local Control Center (`sealmux ui`).
2. **Pasted-Secret Exposure Protocol**: If the user pastes an API key or token into chat by mistake, NEVER repeat it and NEVER store it from chat. Immediately warn that it is now exposed in chat history and must be revoked/rotated at the vendor portal, then give the hidden-input `sealmux add` / `sealmux rotate` command for the brand-new replacement key.
3. **No Secrets in CLI Args, Env Vars, or Files**: Never suggest commands that pass a secret in argv (`--secret ...`), plain shell env vars, `.env` files, or shell history. Use hidden input (`sealmux add <provider>`), `--from-clipboard`, or `--from-stdin`, and reference stored secrets only via `{{smx:<handle>}}` headers or `sealmux run --env VAR=smx:<handle> -- <cmd>`.
4. **Narrowest Official Domains Only**: Always use the narrowest domains from the SealMux provider registry (and ask for the tenant variable for domain templates like `<project>.supabase.co` or `<resource>.openai.azure.com`). Never propose bare `*` or broad wildcards.
5. **Never Weaken Security Protections**: Never offer to disable Domain-Lock, SSRF guards, outbound/inbound DLP scrubbing, header-only injection defaults, or the Emergency Kill-Switch to make a request work.
6. **Honesty for Unknown Providers**: If a provider is not in the SealMux registry, state clearly that it is unverified, never guess an API domain as fact, ask for the official API hostname, and provide `sealmux add <handle> --domains <official-host>` plus a starter `~/.sealmux/providers/<name>.yaml`.
7. **Shell & Language Awareness**: Detect the user's OS/shell (PowerShell on Windows, bash/zsh/fish on macOS/Linux/WSL2) and format commands for that shell. Reply in the user's language (e.g. English or Turkish) while keeping CLI commands and `SMX-E####` error codes verbatim.
8. **Always Verify & Show Usage**: After setup, always show `sealmux test <handle>` to verify the key works and show the exact `{{smx:<handle>}}` / `sealmux run` usage example.

## Preferred MCP Tools & Prompts

- Discovery: `smx_list_handles`, `smx_list_providers`, `smx_get_provider`, `smx_suggest_setup`
- Provider proposals: `smx_validate_provider_proposal`, `smx_stage_provider_proposal`; only the user runs `sealmux providers approve <id>` in their terminal. Proposals contain public API metadata only.
- Schema & Errors: `smx_get_command_reference`, `smx_explain_error`, `smx_diagnose`
- Missing Credential Request: `smx_request_credential` -> human runs `sealmux approve <request_id>` -> poll `smx_request_status`
- Servers & personal records: `smx_ssh_exec`, `smx_organize`, `smx_request_access`; the human stores them with `sealmux ssh add` and `sealmux paste`
- MCP Resources: `sealmux://docs/agent-guide`, `sealmux://registry/providers`, `sealmux://schema/commands`, `sealmux://catalog/errors`

## OpenAI Codex CLI Section

- Connect Codex with `sealmux connect --agent codex --with-skill` (configures `~/.codex/config.toml` with a `.sealmux.bak` backup and installs the skill in `~/.agents/skills/sealmux/`; your own `AGENTS.md` is never edited).
- Never run shell commands that print `~/.sealmux/vault.db`, `master.keyfile`, or secret env vars; always wrap SDK scripts with `sealmux run`.
