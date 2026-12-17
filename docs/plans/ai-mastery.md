# SealMux AI Mastery Plan (`docs/plans/ai-mastery.md`)

## Recorded Baseline (`main` @ `61352bc`)

- `cargo fmt --all -- --check`: clean (0 diffs)
- `cargo clippy --workspace --all-targets -- -D warnings`: clean (0 warnings)
- `cargo test --workspace`: **62 passed**, 0 failed (35 unit tests across crates + 27 integration/red-team/e2e tests)
- `web-ui`: `npm run typecheck` (0 errors), `npm test` (**25 passed**, 11 test files), `npm run build` clean
- `sidecar-browser`: `npm test` (**22 passed**, 7 test files)

---

## Single-Source-of-Truth Architecture

1. **CLI Schema**: Generated directly from `clap` command metadata (`crates/sealmux-cli/src/cli_schema.rs`), exported via `sealmux schema --json`, embedded for MCP in `crates/sealmux-mcp/src/generated_cli_schema.json`, and rendered into `skills/sealmux/references/commands.md`.
2. **Provider Knowledge**: Driven exclusively by YAML definitions in `recipes/providers/*.yaml` merged with user overrides in `~/.sealmux/providers/*.yaml`, exposed through `sealmux-policy::providers::ProviderRegistry`, CLI `sealmux providers` / `sealmux howto`, MCP tools/resources, and generated `skills/sealmux/references/providers.md`.
3. **Error Catalog**: Defined once in `crates/sealmux-core/src/error_catalog.rs` (`SMX-E0001`–`SMX-E0022`, `SMX-E9999`), appended to every CLI friendly error, served via `sealmux explain`, MCP `smx_explain_error` + `sealmux://catalog/errors`, and generated into `skills/sealmux/references/errors.md`.
4. **Assistant Rules & Drift Gate**: Generated from shared specification templates + code artifacts via `sealmux agent-docs generate` (`skills/sealmux/`, `AGENTS.md`, `.cursor/rules/sealmux.mdc`, `.windsurf/rules/sealmux.md`, `.github/copilot-instructions.md`, `CLAUDE.md` snippet). `sealmux agent-docs generate --check` runs in CI and fails if any generated artifact is stale.

---

## Deliverables & Verification Map

| Deliverable | Key Files | Proving Tests |
| :--- | :--- | :--- |
| **1. Machine-Readable Knowledge** | `crates/sealmux-core/src/error_catalog.rs`, `crates/sealmux-policy/src/{providers.rs, howto.rs}`, `recipes/providers/*.yaml` (44+ providers), `crates/sealmux-cli/src/{cli_schema.rs, main.rs}` | `error_catalog::tests::*`, `providers::tests::*` (40+ providers, narrow domains, URL/regex validation), `howto::tests::*` (aliases, typos, EN/TR, shell quoting, zero secret echo, refusal of `*`/bypass) |
| **2. Assistant-Ready MCP Surface** | `crates/sealmux-mcp/src/{server.rs, generated_cli_schema.json}`, `crates/sealmux-mcp/Cargo.toml` | `tests/integration_mcp.rs` (17 tools, 6 prompts, 4 resources, initialize instructions, scope denial over stdio & HTTP), `tests/security_redteam.rs` (zero secret leak across new surfaces & refusal of unsafe setup) |
| **3. Skills & Multi-Assistant Rules** | `skills/sealmux/**`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/sealmux.mdc`, `.windsurf/rules/sealmux.md`, `.github/copilot-instructions.md`, `crates/sealmux-connectors/src/{connectors.rs, patcher.rs}`, `crates/sealmux-cli/src/agent_docs.rs` | `agent-docs generate --check` test & CI step; `connect --with-skill` & `disconnect --restore` byte-for-byte rollback test across all assistants |
| **4. General Usability & Control Center** | `crates/sealmux-policy/src/i18n.rs`, `crates/sealmux-cli/src/{completions.rs, main.rs, daemon.rs}`, `web-ui/src/{App.tsx, views/DashboardView.tsx, api/client.ts, api/types.ts}` | Localization (`SEALMUX_LANG=en\|tr`) preserving codes & commands, shell completions (PowerShell/bash/zsh/fish + dynamic handles/providers), `sealmux rotate`, no-arg status hint, `did-you-mean`, Web UI Vitest suite |
| **5. AI Mastery Evaluation Suite & Docs** | `evals/ai-mastery/{cases.yaml, run.py, README.md}`, `tests/eval_ai_mastery.rs`, `README.md` ("Ask your AI" section), `.github/workflows/ci.yml` | Deterministic eval test running 60+ EN/TR cases through `sealmux howto --json` and `smx_suggest_setup`, CI enforcement across Ubuntu, macOS, and Windows |
