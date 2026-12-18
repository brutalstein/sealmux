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
