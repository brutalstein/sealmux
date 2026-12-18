# Extending SealMux

SealMux abstracts every security, storage, protocol, and integration boundary behind documented Rust traits and declarative YAML recipes.

## Core Extension Traits

| Trait | Crate | Built-in Implementations | Future Extension Examples |
| :--- | :--- | :--- | :--- |
| `KeyUnsealer` | `sealmux-core` | `OsKeyringUnsealer`, `MachineKeyfileUnsealer`, `AutoUnsealer` | YubiKey PIV, TPM 2.0, AWS KMS / 1Password CLI |
| `VaultRepository` | `sealmux-core` | `SqliteVault` | Encrypted Postgres backend, cloud-synced CRDT vault |
| `DlpScrubber` | `sealmux-policy` | `DlpEngine` (Aho-Corasick 7-encoding + outbound DLP) | Custom PII regexes, Shannon-entropy scanner |
| `CredentialImporter` | `sealmux-importers` | `BitwardenJsonImporter`, `DotEnvImporter`, `BrowserCsvImporter`, `GenericJsonImporter` | KeePass `.kdbx`, Vaultwarden API, LastPass CSV |
| `AgentConnector` | `sealmux-connectors` | `BuiltinConnector` (all 8 targets) | Zed, Continue.dev, Goose, OpenHands |
| `MailBackend` | `sealmux-lifecycle` | `NativeImapSmtpBackend`, `MockMailBackend` | JMAP, Gmail REST API, Graph Mail API |
| `SessionKeeper` & `AuthHealer` | `sealmux-lifecycle` | `BrowserSidecarCoordinator` | Custom CDP engines, Kerberos/SSH ticket keepers |

## Example: Adding a New AI Agent Connector

In `crates/sealmux-connectors/src/connectors.rs`:
1. Add your variant to `AgentKind` (`as_str`, `display_name`, `format`, `parse`).
2. Add its default config path to `BuiltinConnector::config_path` and detection check to `config_exists_or_parent_detected`.
3. Add its config shape inside `render_patched_content` and `unpatch_file_in_place` (using `patch_json_text`, `patch_jsonc_text` to preserve comments, or `patch_toml_mcp_server`).
4. Add round-trip coverage (including `.bak` restore) to `tests/integration_connectors.rs`.

Or implement `AgentConnector` on an external struct and register it dynamically.

## Adding Custom Provider Specs (`~/.sealmux/providers/*.yaml`)

Local recipes are read from the vault's `providers/` directory or the path set by `SEALMUX_PROVIDER_DIR`. Set `override_builtin: true` in a local file to replace bundled metadata for the same ID. An override does not change the saved Domain-Lock of an enrolled credential. The loader reports invalid files with their path and line number when available.

```yaml
id: acme_cloud
display_name: Acme Cloud
kind: api_key
default_handle: acme_personal
docs_url: https://acme.example.com/settings/tokens
allowed_domains:
  - api.acme.example.com
env_var_names:
  - ACME_API_KEY
keywords:
  - acme
  - deployment
key_patterns:
  - regex: "^acme_[A-Za-z0-9]{24,}$"
    confidence: high
    description: Acme API token (acme_*)
inject:
  - "header:Authorization: Bearer {secret}"
verify:
  method: GET
  url: https://api.acme.example.com/v1/whoami
  expected_status: [200]
  identity_fields:
    - email
    - account_id
```

### Proposing a provider through MCP

1. Look up the service using `smx_get_provider` and check `exact_match`.
2. Read the vendor's official API and authentication docs. Submit one YAML recipe with exact API hosts, explicit headers and `verification: { status: experimental, sources: [...] }` to `smx_validate_provider_proposal`. Change the status to `documented` once the cited material confirms the recipe.
3. Use `smx_stage_provider_proposal` after addressing errors. The recipe goes to `providers/pending/`. A user can inspect pending IDs with `sealmux providers pending`, review the full recipe and type its ID in `sealmux providers approve <id>`, or discard it with `sealmux providers reject <id>`.
4. Enroll a credential separately with `sealmux add <id>`. If the recipe declares a read-only verification endpoint, run `sealmux test <handle>`. Use the resulting handle in the header declared by the recipe.

The queue accepts public metadata only, up to 64 KiB per recipe. Staging checks the schema offline and never creates a credential. A proposal can describe authentication that SealMux cannot broker by declaring `support: unsupported` and spelling out the limitations. Automatic verification in a proposal uses HTTPS GET or HEAD on an exact recipe host.

### Contributing a bundled recipe

Add a recipe to a `schema_version: 2` bundle under `recipes/providers/`. Build-time discovery loads these files in sorted path order. Use exact documented hosts and the narrowest supported authentication header. For tenant APIs, add a template such as `<project>.api.example.com`. Enrollment fills each variable as a DNS label and stores the resulting exact host. Independent credential handles can keep production and sandbox domains separate.

Current provenance levels are `unreviewed`, `experimental`, and `documented`. Run `cargo test -p sealmux-policy --locked` for schema and catalog checks, then `sealmux agent-docs generate` from the repository root. The [generated provider catalog](../skills/sealmux/references/providers.md) shows counts, support levels and evidence for each entry. Live verification requires an authorized vendor credential through hidden input and is recorded separately from recipe provenance.

## Adding Custom OAuth 2.0 / 2.1 Provider Recipes

Create a YAML file under `~/.sealmux/recipes/oauth/<provider>.yaml` (overrides bundled `recipes/oauth/*.yaml`):

```yaml
provider: gitlab
display_name: GitLab
authorize_url: https://gitlab.com/oauth/authorize
token_url: https://gitlab.com/oauth/token
pkce_required: true
default_scopes:
  - read_user
  - api
allowed_domains:
  - gitlab.com
extra_auth_params: {}
```

## Adding Web Self-Healer Recipes

Create `~/.sealmux/recipes/web-healers/<name>.yaml`:

```yaml
name: custom-sso
login_url_pattern: "https://portal\\.example\\.com/login"
logged_out_selectors:
  - "form[action='/login']"
  - "button#sign-in"
steps:
  - action: goto
    url: "{{login_url}}"
  - action: fill
    selector: "input[name='email']"
    secret_need: username
  - action: fill
    selector: "input[name='password']"
    secret_need: password
  - action: click
    selector: "button[type='submit']"
  - action: wait_for_selector
    selector: "input[name='totp']"
  - action: fill
    selector: "input[name='totp']"
    secret_need: totp
  - action: click
    selector: "button[type='submit']"
  - action: assert_logged_in
    url_not_matches: "/login"
    selector_present: "[data-testid='dashboard']"
```
