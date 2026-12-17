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
- PowerShell: `$env:OPENAI_API_KEY = '__smx_ref_openai_personal__'; sealmux run -- python app.py`
- bash / zsh: `OPENAI_API_KEY='__smx_ref_openai_personal__' sealmux run -- python app.py`
- fish: `env OPENAI_API_KEY='__smx_ref_openai_personal__' sealmux run -- python app.py`
- Or explicit mapping: `sealmux run --env OPENAI_API_KEY=smx:openai_personal -- python app.py`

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
