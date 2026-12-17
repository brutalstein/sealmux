# SealMux Usability & AI Collaboration Plan

## Baseline (Commit `d4b9b9f`)
- `cargo fmt --all -- --check`: PASS (0 diffs)
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test --workspace`: 47 / 47 PASS (`sealmux_cli`: 2, `sealmux_connectors`: 3, `sealmux_core`: 8, `sealmux_importers`: 3, `sealmux_lifecycle`: 2, `sealmux_mcp`: 1, `sealmux_policy`: 9, `sealmux_proxy`: 1, `e2e_binary_smoke`: 1, `integration_connectors`: 1, `integration_mail`: 1, `integration_mcp`: 2, `integration_oauth`: 1, `integration_proxy`: 2, `security_redteam`: 10)
- `web-ui` `npm test`: 22 / 22 PASS (9 files)
- `sidecar-browser` `npm test`: 22 / 22 PASS (7 files)

## Phase 1: Provider Registry & Automatic Key Detection
- **Files**:
  - `crates/sealmux-policy/Cargo.toml` (add `serde_norway`)
  - `recipes/providers/*.yaml` (`openai.yaml`, `anthropic.yaml`, `github.yaml`, `gitlab.yaml`, `google.yaml`, `slack.yaml`, `stripe.yaml`, `huggingface.yaml`, `replicate.yaml`, `groq.yaml`, `perplexity.yaml`, `xai.yaml`, `aws.yaml`, `notion.yaml`, `linear.yaml`, `common-apis.yaml`)
  - `crates/sealmux-policy/src/providers.rs` (`ProviderRegistry`, `ProviderSpec`, `Confidence`, `DetectionCandidate`, `DetectionResult`, `detect`, `load_with_diagnostics`, `infer_domains_for_env_key`, `suggest_by_text`, `propose_handle`)
  - `crates/sealmux-policy/src/lib.rs`
  - `crates/sealmux-importers/src/domain_inference.rs` (delegate `infer_domains_for_env_key` to `ProviderRegistry`)
- **Tests**:
  - Table-driven prefix/format detection across all providers (valid fake keys, ambiguous prefixes, wrong lengths, whitespace/newlines, low-entropy/URL non-secrets)
  - YAML merge/override (`~/.sealmux/providers/` overriding built-ins) and invalid YAML file+line diagnostics without daemon crash
  - Handle proposal and deduplication

## Phase 2: Guided `sealmux add`, `test`, `status`, `doctor --fix`, Friendly Errors
- **Files**:
  - `Cargo.toml`, `crates/sealmux-cli/Cargo.toml` (add `rpassword`)
  - `crates/sealmux-core/src/models.rs`, `crates/sealmux-core/src/vault.rs` (schema v2 migration adding `provider_id`, `account_label`)
  - `crates/sealmux-cli/src/clipboard.rs` (cross-platform clipboard read/clear with `SEALMUX_TEST_CLIPBOARD_FILE` hook, no secrets in argv/env)
  - `crates/sealmux-cli/src/verify.rs` (allowlisted HTTP verification with `Policy::none()`, `DomainPolicy`, `validate_resolved_ips`, DLP redaction, audit logging)
  - `crates/sealmux-cli/src/wizard.rs` (`sealmux add` interactive wizard + `add <provider>` + `--from-stdin` / `--from-clipboard` / `--verify` / `--yes` / `--json`)
  - `crates/sealmux-cli/src/doctor.rs` (`--fix` remediation)
  - `crates/sealmux-cli/src/main.rs` (`Add`, `Test`, `Status`, `Doctor`, friendly errors)
- **Tests**:
  - `tests/integration_usability.rs`: scripted wizard (accept, edit, no-match), `--from-stdin`, `--from-clipboard`, `--yes`, `--json`, `sealmux test`, `sealmux status`, `sealmux doctor --fix`
  - `tests/security_redteam.rs`: verification SSRF/redirect blocking and zero secret leaks across new paths

## Phase 3: OAuth Near-Zero Configuration
- **Files**: `recipes/providers/*.yaml` (`oauth_setup_guide`, `scope_presets`, device/userinfo endpoints), `crates/sealmux-lifecycle/src/oauth.rs` (Device Authorization Grant + PKCE fallback + vault client secret persistence + userinfo identity lookup), `crates/sealmux-cli/src/main.rs` (`sealmux login <provider>`), `tests/integration_oauth.rs`
- **Tests**: Device flow + PKCE flow against mock server, encrypted client ID/secret storage, identity metadata, 75% TTL refresh.

## Phase 4: Close the Exfiltration Gap
- **Files**: `crates/sealmux-core/src/models.rs` (`allow_body_injection`), `crates/sealmux-policy/src/dlp.rs` (hex upper/lower variants + outbound URL/body scanner), `crates/sealmux-policy/src/placeholder.rs`, `crates/sealmux-mcp/src/server.rs`, `crates/sealmux-proxy/src/handler.rs`, `docs/SECURITY_MODEL.md`
- **Tests**: Injection-location unit tests, outbound DLP multi-encoding tests, red-team test blocking placeholder injection in issue body with zero upstream requests.

## Phase 5: Deep, Safe AI Collaboration
- **Files**: `crates/sealmux-core/src/vault.rs` & `models.rs` (`credential_requests` table), `crates/sealmux-mcp/src/server.rs` (`smx_list_providers`, `smx_suggest_setup`, `smx_request_credential`, `smx_request_status`, actionable `suggested_fix`), `crates/sealmux-cli/src/daemon.rs` (`/api/v1/requests*` + bootstrap approve routes), `crates/sealmux-cli/src/main.rs` (`sealmux approve <id>`), `web-ui/`, `docs/AGENT_GUIDE.md`
- **Tests**: Full MCP workflow (unknown handle -> request -> CLI approve -> poll -> use), red-team token isolation, expiry/decline checks, web-ui component tests.

## Phase 6: Easier Installation & First Run
- **Files**: `.github/workflows/ci.yml` & release workflow, `scripts/install.sh`, `scripts/install.ps1`, `crates/sealmux-lifecycle/src/browser.rs` (on-demand Playwright install), `crates/sealmux-cli/src/main.rs` (guided `sealmux init`), `docs/QUICKSTART_SIMPLE.md`, `README.md`, `docs/API.md`, `docs/EXTENDING.md`
- **Tests**: Cross-platform CI (`windows-latest`, `macos-latest`, `ubuntu-latest`), installer verification, docs parity check.
