# `@sealmux/sidecar-browser`

Playwright-driven Chromium sidecar for SealMux. Speaks JSON Lines (v1) over `stdin`/`stdout` to perform human-assisted session capture, isolated authenticated browser actions, and deterministic recipe-based session healing without storing secrets on disk or exposing them in logs/errors.

## Requirements

- Node.js `>= 24`
- Chromium installed via Playwright:

```bash
cd sidecar-browser
npm install
npx playwright install chromium
```

## Scripts

```bash
npm run typecheck   # Strict TypeScript check for src/ and tests/
npm run build       # Clean dist/ and compile src/ to dist/
npm test            # Run Vitest unit, IPC, and Chromium E2E tests
```

## Running the Sidecar

```bash
node dist/cli.js
```

- **`stdout`** carries **only** `\n`-delimited JSON protocol messages (`ready`, `response`, `need`, `log`).
- **`stderr`** carries human-readable diagnostics only.
- On startup, the sidecar emits `ready` (`protocol: 1`, `version`, `playwright: boolean`).
- Requests are dispatched concurrently by `id`, allowing `need` / `provide` secret exchanges to complete while commands are running.
- On `shutdown` or `stdin` EOF, active browser contexts and Chromium instances are closed cleanly before exiting `0`.
- If `playwright` or its Chromium executable is unavailable, `ping` still succeeds (`playwright: false`) and browser commands fail with `playwright_unavailable`.

## Modules (`src/`)

- `protocol.ts`: JSON Lines framing, message/parameter validation, and `SidecarError` definitions.
- `domain.ts`: Vault-compatible host matching (exact host/IP literals, `*.example.com` subdomain-only wildcards, lowercase/trailing-dot/punycode normalization, bare `*` rejected).
- `fingerprint.ts`: Deterministic browser fingerprint generation and validation.
- `recipe.ts`: YAML/JSON healer recipe validation and `{{var}}` interpolation (from `variables` only).
- `secrets.ts`: Transient `need` / `provide` broker with per-need timeouts and Playwright error scrubbing.
- `engine.ts`: Playwright implementations of `capture`, `exec`, and `heal` with domain guards, login-wall detection, and an optional `onPage` test hook.
- `cli.ts`: Stdio JSON Lines daemon entrypoint.
- `index.ts`: Public TypeScript API re-exports.

## Security Guarantees

- **No secrets in args, env, logs, or disk**: Credentials (`username`, `password`, `totp`, `mail_otp`) are requested transiently via `need` / `provide` only at the moment a recipe step fills an input, and Playwright errors are scrubbed before emission.
- **Navigation containment**: All main-frame navigations and HTTP redirects are checked against `allowed_domains`; violations abort with `domain_denied`.
- **Context isolation**: `exec` and `heal` run in fresh non-persistent `browser.newContext(...)` instances. `capture` runs in a temporary user-data directory that is removed before returning.

## Healer Recipes (`../recipes/web-healers/`)

- `generic-form-totp.yaml`: Username + password form followed by TOTP verification.
- `generic-form-mail-otp.yaml`: Username + password form followed by email OTP verification.
- `example-portal.yaml`: Example portal username + password login flow.
