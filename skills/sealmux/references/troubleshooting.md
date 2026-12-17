# SealMux Troubleshooting Guide (Windows, macOS, Linux & WSL2)

> Auto-generated from `sealmux agent-docs generate`.

## First Step
- Run `sealmux doctor` (or `sealmux doctor --fix` to auto-start the daemon, repair agent patches, and register autostart).
- For any error ending in `[SMX-E####]`, run `sealmux explain SMX-E####`.

## Windows (PowerShell / Credential Manager / Task Scheduler)
- Ensure `%LOCALAPPDATA%\SealMux\bin` is in User `PATH` and open a fresh PowerShell tab after installing.
- Hidden prompts use `rpassword` (no echo in Windows Terminal, PowerShell, and cmd). For non-TTY scripts, pipe via `--from-stdin` or `--from-clipboard`.
- If Credential Manager is unavailable in a headless session/CI, initialize with `sealmux init --headless --no-service`.

## WSL2
- Use `sealmux connect --all --wsl-bridge` to translate Windows Root CA paths (`C:\Users\...`) to `/mnt/c/Users/...`.
- On WSL2 without desktop keyring daemon, initialize with `sealmux init --headless --no-service`.
- Verify mirrored localhost (`127.0.0.1:47821`) with `sealmux doctor`.

## Proxy & Local Root CA Certificates (`sealmux run`)
- `sealmux run` automatically sets `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `CURL_CA_BUNDLE` to `~/.sealmux/ca/sealmux-root-ca.pem`.
- Custom runtimes that ignore standard CA env vars must trust `~/.sealmux/ca/sealmux-root-ca.pem` explicitly (never disable TLS verification).

## Optional Playwright Browser Sidecar
- Only required for API-less web portal sessions (`sealmux capture` / `smx_browser_action`).
- Missing sidecar is reported as optional (`warn`, not fatal) in `sealmux doctor`. Install on demand with `sealmux capture --yes <url> --handle <handle>`.
