# Extending SealMux

SealMux abstracts every security, storage, protocol, and integration boundary behind documented Rust traits and declarative YAML recipes.

## Core Extension Traits

| Trait | Crate | Built-in Implementations | Future Extension Examples |
| :--- | :--- | :--- | :--- |
| `KeyUnsealer` | `sealmux-core` | `OsKeyringUnsealer`, `MachineKeyfileUnsealer`, `AutoUnsealer` | YubiKey PIV, TPM 2.0, AWS KMS / 1Password CLI |
| `VaultRepository` | `sealmux-core` | `SqliteVault` | Encrypted Postgres backend, cloud-synced CRDT vault |
| `DlpScrubber` | `sealmux-policy` | `DlpEngine` (Aho-Corasick 5-encoding) | Custom PII regexes, Shannon-entropy scanner |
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
