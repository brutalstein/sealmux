# SealMux Agent Collaboration Guide

SealMux guarantees **zero plaintext secret exposure**: you will never see, receive, or handle raw API keys, OAuth tokens, or passwords. Instead, use opaque handles (`{{smx:<handle>}}`) and handle-scoped MCP tools.

## Recommended Workflow

1. **Inspect what is already available:**
   - Call `smx_list_handles` to see handles your token is permitted to use, their target domains, and credential kinds.
   - If you get an unknown handle error, inspect its `suggested_fix` object for a guessed provider, ready-to-call `smx_request_credential` parameters, and fallback CLI command.

2. **Discover supported providers or match a user need:**
   - Call `smx_list_providers` with `query` or `category` to get domains and support status. Without a filter it returns a compact ID index.
   - Call `smx_suggest_setup` with a short description (e.g., `"I need to open GitHub pull requests"`) to get recommended handles, domains, and OAuth/API key instructions.
   - Check `exact_match` on `smx_get_provider` before relying on the result. A fuzzy match is a suggestion.
   - For an unfamiliar service, research the official host and documented authentication. Send a non-secret YAML recipe to `smx_validate_provider_proposal`, then use `smx_stage_provider_proposal` after addressing blocking findings. Ask the user to review it in their terminal with `sealmux providers approve <id>`. Credential enrollment remains a separate approval.

3. **Request a missing credential safely (NEVER ask the user to paste a secret into chat):**
   - Call `smx_request_credential` with `provider`, `purpose`, optional suggested `handle`, `domains`, and `scopes`.
   - Present the returned `instructions` (`sealmux approve <request_id>` or Control Center link) clearly to the user.
   - Poll `smx_request_status` with `request_id` until `status == "fulfilled"`, which returns only `{ status: "fulfilled", handle: "<final_handle>" }`.

4. **Execute requests cleanly:**
   - Pass `{{smx:<handle>}}` in provider-declared HTTP headers via `smx_http_request` (or use `smx_oauth_request`, `smx_mail_*`, `smx_browser_action`).
   - Responses are cut at 32 KiB by default (`body_truncated: true`). Prefer pagination, field filters or `json_pointer` (for example `/data/0/id`) over raising `max_body_bytes`.
   - Placeholders default to HTTP headers. URL path substitution is blocked. Request bodies require explicit credential-level opt-in.

5. **Work on a server (`ssh_server` handles):**
   - `smx_ssh_exec` runs one shell command and returns `exit_code`, `stdout`, `stderr`, `truncated` and `timed_out`. It runs as root when the entry allows `sudo`; pass `as_root: false` to stay the login user. Every call is a new session, so `cd` and variables do not carry over.
   - Read a file with `cat /path`. Write one with `cat > /path` and `stdin`. Each output stream is cut at 32 KiB, so use `tail`, `grep` or `sed -n`.
   - The default timeout is 60 seconds, the maximum 600. Start longer work with `nohup ... &` or `systemd-run` and check on it later. After `timed_out: true` the command may still be running.
   - Never put a secret in `command` or `stdin`. Map a variable to a placeholder: `"secret_env": {"PGPASSWORD": "{{smx:my_db.password}}"}`. The user must have allowed that entry on that server.
   - You can damage the server. Look before you delete, and ask the user before an action that cannot be undone.

6. **Use personal records (`kv_bundle` handles):**
   - `smx_list_handles` shows the field names, never the values. Use a value as `{{smx:<handle>.<field>}}`.
   - A record works nowhere until the user allows it. Call `smx_request_access` with the hosts in `domains` or the server handles in `servers`, then poll `smx_request_status`.
   - Nothing stored yet? Call `smx_request_credential` with provider `record` (or `ssh` for a server). Never ask for personal data in chat.
   - Fields named `field_1`, `field_2` had labels that SealMux does not know. Ask the user what they are for, not what they contain.

7. **Keep the vault tidy:** entries tagged `auto_named` got their name from SealMux. Rename and describe them once with `smx_organize`. Every agent sees names and descriptions, so never put personal data in them.
