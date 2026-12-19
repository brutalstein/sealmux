# SealMux Core Workflows

> Auto-generated from `sealmux agent-docs generate`.

## 1. Add an API Key (Zero Chat Exposure)
- Interactive wizard (auto-detects provider, suggests narrow domain & verifies):
  - PowerShell / bash / zsh / fish: `sealmux add` or `sealmux add <provider>`
- From clipboard once (offers to clear clipboard): `sealmux add --from-clipboard`
- Verify afterwards: `sealmux test <handle>`

## 2. Sign In With OAuth (Device Flow / PKCE)
- `sealmux login google --scopes gmail-read,calendar`
- `sealmux login github`
- `sealmux login microsoft --scopes mail-read`
- If no OAuth `client_id` is stored yet, SealMux prints a guided setup and saves it encrypted in the vault so you enter it once. Tokens refresh automatically at 75% TTL.

## 3. Migrate `.env`, Bitwarden, CSV, or JSON
- Preview first (no writes): `sealmux import .env --format dotenv --dry-run`
- Apply import: `sealmux import .env --format dotenv`
- Remove plaintext `.env` after verifying `sealmux status`.

## 4. Connect AI Assistants & Skills
- Connect all detected assistants + install skills/rules: `sealmux connect --all --with-skill`
- Connect one assistant: `sealmux connect --agent cursor --with-skill`
- Clean byte-for-byte rollback: `sealmux disconnect --agent cursor --restore`

## 5. Run Scripts / SDKs Without Plaintext Env Vars (`sealmux run`)
- Any shell (PowerShell, bash, zsh, fish): `sealmux run --env OPENAI_API_KEY=smx:openai_personal -- python app.py`
- Field of a multi-field credential: `sealmux run --env STRIPE_KEY=smx:stripe_live.api_key -- node app.js`
- Always pass `--env`: it scopes the run's ephemeral token to exactly those handles.

## 6. Rotate or Revoke Credentials
- Rotate in place (keeps handle & narrow domains, uses hidden input): `sealmux rotate <handle>`
- Verify rotated secret: `sealmux test <handle>`
- Delete credential: `sealmux rm <handle>`

## 7. Emergency Kill-Switch
- Stop all MCP & proxy secret access immediately (`503`): `sealmux panic`
- Restore brokering: `sealmux resume`

## 8. Backup & Move to a New PC (Recovery Kit)
- Export Argon2id-encrypted kit: `sealmux recovery export ~/sealmux-recovery.kit`
- The human must run this in their own terminal window: it refuses agent shells, pipes and CI (`SMX-E0023`) so the recovery key never enters an assistant's context. Never try to work around this.
- Store the printed recovery key offline, separate from the kit file.
- On the new machine: copy `~/.sealmux/vault.db`, then run `sealmux recovery restore ~/sealmux-recovery.kit`.

## 9. Servers (SSH)
- Add a server from `~/.ssh/config`: `sealmux ssh add <alias>`. Without a config entry: `sealmux ssh add <user@host>`
- The human confirms a server that is not in `~/.ssh/known_hosts` in their own terminal.
- Agents run commands with `smx_ssh_exec`, as root where the entry allows `sudo`. They never see the address or the key.
- Large files: `sealmux ssh put <handle> <local> <remote>` and `sealmux ssh get <handle> <remote> <local>`

## 10. Personal Records and Anything Else
- Copy the text, then run `sealmux paste`. It accepts keys, addresses, IDs, `NAME=value` and `Label: value` lists, and free text.
- A record can be used nowhere until the human allows a host or a server: `smx_request_access`, then `sealmux approve <request_id>`.
- Agents give automatically named entries a better name with `smx_organize`.
