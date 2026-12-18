use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use jsonc_parser::ParseOptions;
use jsonc_parser::cst::{CstInputValue, CstRootNode};
use serde_json::{Map, Value};
use tempfile::NamedTempFile;
use toml_edit::{DocumentMut, Item, Table};

use crate::error::{ConnectorError, Result};

/// File format supported by [`ConfigPatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    /// Standard JSON (`serde_json` with `preserve_order`).
    Json,
    /// JSON with Comments and trailing commas (`jsonc-parser` CST).
    Jsonc,
    /// TOML (`toml_edit` preserving comments & formatting).
    Toml,
    /// Shell / dotenv / snippet export format.
    Env,
}

impl ConfigFormat {
    /// Machine-readable format tag matching `docs/API.md`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Jsonc => "jsonc",
            Self::Toml => "toml",
            Self::Env => "env",
        }
    }
}

/// Result of writing a patched config atomically.
#[derive(Debug, Clone)]
pub struct AtomicWriteOutcome {
    /// Backup path created before modifying an existing file, if any.
    pub backup_path: Option<PathBuf>,
}

/// Canonical backup file path (`<file>.sealmux.bak`) in the same directory.
pub fn backup_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".sealmux.bak");
    PathBuf::from(os)
}

/// Marker created when SealMux creates a config file that did not exist previously.
pub fn created_marker_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".sealmux.created");
    PathBuf::from(os)
}

/// Validate that `content` parses cleanly under `format` before writing to disk.
pub fn validate_syntax(format: ConfigFormat, content: &str) -> Result<()> {
    match format {
        ConfigFormat::Json => {
            let _: Value = serde_json::from_str(content)?;
            Ok(())
        }
        ConfigFormat::Jsonc => {
            let _ = jsonc_parser::parse_to_serde_value::<Option<Value>>(
                content,
                &ParseOptions::default(),
            )
            .map_err(|e| ConnectorError::Jsonc(e.to_string()))?;
            Ok(())
        }
        ConfigFormat::Toml => {
            let _ = content.parse::<DocumentMut>()?;
            Ok(())
        }
        ConfigFormat::Env => Ok(()),
    }
}

/// Follow a symlinked config (dotfile managers) so the rename replaces the real file, not the link.
fn resolve_symlink(target: &Path) -> PathBuf {
    if target.is_symlink() {
        fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf())
    } else {
        target.to_path_buf()
    }
}

/// Persist `content` through a temp file next to the real `target`, so readers never see a partial file.
fn persist_atomically(target: &Path, content: &[u8]) -> Result<()> {
    let real = resolve_symlink(target);
    let parent = real.parent().ok_or_else(|| {
        ConnectorError::Validation(format!(
            "config path '{}' has no parent directory",
            real.display()
        ))
    })?;
    fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(content)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(&real)
        .map_err(|e| ConnectorError::Io(e.error))?;
    Ok(())
}

/// Write `content` to `target` atomically after syntax verification and initial backup creation.
///
/// The `.sealmux.bak` backup is only written if `target` already exists AND no `.sealmux.bak` is
/// already on disk, ensuring repeated connect/rotate cycles never overwrite the pre-SealMux
/// user configuration.
pub fn atomic_write_verified(
    target: &Path,
    format: ConfigFormat,
    content: &str,
) -> Result<AtomicWriteOutcome> {
    validate_syntax(format, content)?;

    let parent = target.parent().ok_or_else(|| {
        ConnectorError::Validation(format!(
            "config path '{}' has no parent directory",
            target.display()
        ))
    })?;
    fs::create_dir_all(parent)?;

    let backup_path = backup_path_for(target);
    let created_marker = created_marker_path_for(target);
    let mut recorded_backup: Option<PathBuf> = None;

    if target.exists() {
        if !backup_path.exists() && !created_marker.exists() {
            fs::copy(target, &backup_path)?;
            restrict_owner_only(&backup_path);
            recorded_backup = Some(backup_path.clone());
        } else if backup_path.exists() {
            recorded_backup = Some(backup_path.clone());
        }
    } else if !created_marker.exists() {
        fs::write(&created_marker, b"created_by_sealmux\n")?;
        restrict_owner_only(&created_marker);
    }

    persist_atomically(target, content.as_bytes())?;
    restrict_owner_only(target);

    Ok(AtomicWriteOutcome {
        backup_path: recorded_backup,
    })
}

/// Restore `target` byte-for-byte from `.sealmux.bak` if present, or delete if created by SealMux.
pub fn restore_from_backup(target: &Path) -> Result<(bool, Option<PathBuf>)> {
    let backup = backup_path_for(target);
    if backup.exists() {
        persist_atomically(target, &fs::read(&backup)?)?;
        let _ = fs::remove_file(&backup);
        return Ok((true, Some(backup)));
    }

    let created = created_marker_path_for(target);
    if created.exists() {
        let changed = if target.exists() {
            fs::remove_file(target)?;
            true
        } else {
            false
        };
        let _ = fs::remove_file(&created);
        return Ok((changed, Some(created)));
    }

    Ok((false, None))
}

/// Drop rollback files left by an earlier connection, so the next write backs up the current file.
pub(crate) fn forget_rollback_state(target: &Path) -> Result<()> {
    for stale in [backup_path_for(target), created_marker_path_for(target)] {
        if stale.exists() {
            fs::remove_file(stale)?;
        }
    }
    Ok(())
}

/// Convert a `serde_json::Value` into a `jsonc_parser::cst::CstInputValue`.
pub fn json_to_cst(val: &Value) -> CstInputValue {
    match val {
        Value::Null => CstInputValue::Null,
        Value::Bool(b) => CstInputValue::Bool(*b),
        Value::Number(n) => CstInputValue::Number(n.to_string()),
        Value::String(s) => CstInputValue::String(s.clone()),
        Value::Array(arr) => CstInputValue::Array(arr.iter().map(json_to_cst).collect()),
        Value::Object(map) => CstInputValue::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), json_to_cst(v)))
                .collect(),
        ),
    }
}

/// Patch `<section>.<entry_key> = entry_val` in standard JSON text while preserving key order.
pub fn patch_json_text(
    existing: Option<&str>,
    section_key: &str,
    entry_key: &str,
    entry_val: &Value,
) -> Result<String> {
    let mut root = match existing {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str::<Value>(raw)?,
        _ => Value::Object(Map::new()),
    };

    let root_obj = root.as_object_mut().ok_or_else(|| {
        ConnectorError::Validation("existing JSON config root must be an object".to_string())
    })?;

    if !root_obj.contains_key(section_key) {
        root_obj.insert(section_key.to_string(), Value::Object(Map::new()));
    }

    let section = root_obj
        .get_mut(section_key)
        .and_then(|v| v.as_object_mut())
        .ok_or_else(|| {
            ConnectorError::Validation(format!(
                "expected JSON object at top-level key '{section_key}'"
            ))
        })?;

    section.insert(entry_key.to_string(), entry_val.clone());
    let mut out = serde_json::to_string_pretty(&root)?;
    out.push('\n');
    Ok(out)
}

/// Remove `<section>.<entry_key>` from JSON text if present. Returns `(new_text, changed)`.
pub fn unpatch_json_text(
    existing: &str,
    section_key: &str,
    entry_key: &str,
) -> Result<(String, bool)> {
    if existing.trim().is_empty() {
        return Ok((existing.to_string(), false));
    }
    let mut root: Value = serde_json::from_str(existing)?;
    let changed = root
        .as_object_mut()
        .and_then(|o| o.get_mut(section_key))
        .and_then(|s| s.as_object_mut())
        .map(|s| s.shift_remove(entry_key).is_some())
        .unwrap_or(false);
    if !changed {
        return Ok((existing.to_string(), false));
    }
    let mut out = serde_json::to_string_pretty(&root)?;
    out.push('\n');
    Ok((out, true))
}

/// Inspect `<section>.<entry_key>` inside existing JSON or JSONC text.
pub fn read_json_or_jsonc_entry(
    raw: &str,
    section_key: &str,
    entry_key: &str,
) -> Result<Option<Value>> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let parsed = jsonc_parser::parse_to_serde_value::<Option<Value>>(raw, &ParseOptions::default())
        .map_err(|e| ConnectorError::Jsonc(e.to_string()))?;
    let entry = parsed
        .as_ref()
        .and_then(|v| v.as_object())
        .and_then(|o| o.get(section_key))
        .and_then(|s| s.as_object())
        .and_then(|m| m.get(entry_key))
        .cloned();
    Ok(entry)
}

/// Patch `<section>.<entry_key>` in JSONC text using `jsonc-parser`'s CST, preserving all
/// comments (`//` and `/* */`) and existing keys verbatim.
pub fn patch_jsonc_text(
    existing: Option<&str>,
    section_key: &str,
    entry_key: &str,
    entry_val: &Value,
) -> Result<String> {
    let source = match existing {
        Some(raw) if !raw.trim().is_empty() => raw,
        _ => "{\n}\n",
    };

    let root = CstRootNode::parse(source, &ParseOptions::default())
        .map_err(|e| ConnectorError::Jsonc(e.to_string()))?;
    let root_obj = root.object_value_or_set();
    let section = root_obj.object_value_or_set(section_key);
    let cst_val = json_to_cst(entry_val);

    if let Some(prop) = section.get(entry_key) {
        prop.set_value(cst_val);
    } else {
        section.append(entry_key, cst_val);
    }

    let mut out = root.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    validate_syntax(ConfigFormat::Jsonc, &out)?;
    Ok(out)
}

/// Remove `<section>.<entry_key>` from JSONC text while preserving all comments.
pub fn unpatch_jsonc_text(
    existing: &str,
    section_key: &str,
    entry_key: &str,
) -> Result<(String, bool)> {
    if existing.trim().is_empty() {
        return Ok((existing.to_string(), false));
    }
    let root = CstRootNode::parse(existing, &ParseOptions::default())
        .map_err(|e| ConnectorError::Jsonc(e.to_string()))?;
    let Some(root_obj) = root.object_value() else {
        return Ok((existing.to_string(), false));
    };
    let Some(section) = root_obj.object_value(section_key) else {
        return Ok((existing.to_string(), false));
    };
    let Some(prop) = section.get(entry_key) else {
        return Ok((existing.to_string(), false));
    };
    prop.remove();
    let mut out = root.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    validate_syntax(ConfigFormat::Jsonc, &out)?;
    Ok((out, true))
}

/// Patch `[<section>.<entry_key>]` in TOML text using `toml_edit`, preserving `#` comments.
pub fn patch_toml_mcp_server(
    existing: Option<&str>,
    section_key: &str,
    entry_key: &str,
    server_table: Table,
) -> Result<String> {
    let mut doc = match existing {
        Some(raw) if !raw.trim().is_empty() => raw.parse::<DocumentMut>()?,
        _ => DocumentMut::new(),
    };

    if !doc.contains_key(section_key) {
        let mut tbl = Table::new();
        tbl.set_implicit(true);
        doc[section_key] = Item::Table(tbl);
    }

    let section = doc[section_key].as_table_mut().ok_or_else(|| {
        ConnectorError::Validation(format!(
            "expected TOML table at top-level key '{section_key}'"
        ))
    })?;
    section.insert(entry_key, Item::Table(server_table));

    let mut out = doc.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    validate_syntax(ConfigFormat::Toml, &out)?;
    Ok(out)
}

/// Remove `[<section>.<entry_key>]` from TOML text while preserving comments.
pub fn unpatch_toml_mcp_server(
    existing: &str,
    section_key: &str,
    entry_key: &str,
) -> Result<(String, bool)> {
    if existing.trim().is_empty() {
        return Ok((existing.to_string(), false));
    }
    let mut doc = existing.parse::<DocumentMut>()?;
    let changed = doc
        .get_mut(section_key)
        .and_then(|item| item.as_table_mut())
        .map(|tbl| tbl.remove(entry_key).is_some())
        .unwrap_or(false);
    if !changed {
        return Ok((existing.to_string(), false));
    }
    let mut out = doc.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    validate_syntax(ConfigFormat::Toml, &out)?;
    Ok((out, true))
}

/// Inspect whether `[<section>.<entry_key>]` exists in TOML text and read bearer/token string if present.
pub fn read_toml_entry(
    raw: &str,
    section_key: &str,
    entry_key: &str,
) -> Result<Option<TableSnapshot>> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let doc = raw.parse::<DocumentMut>()?;
    let Some(tbl) = doc
        .get(section_key)
        .and_then(|i| i.as_table())
        .and_then(|s| s.get(entry_key))
        .and_then(|e| e.as_table())
    else {
        return Ok(None);
    };
    let url = tbl.get("url").and_then(|v| v.as_str()).map(str::to_string);
    let command = tbl
        .get("command")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let auth_header = tbl
        .get("http_headers")
        .and_then(|v| v.as_table())
        .and_then(|h| h.get("Authorization"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let args = tbl
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(Some(TableSnapshot {
        url,
        command,
        args,
        auth_header,
    }))
}

/// Extracted fields from a TOML `[mcp_servers.sealmux]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSnapshot {
    pub url: Option<String>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub auth_header: Option<String>,
}

fn restrict_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(unix)]
    #[test]
    fn writes_go_through_a_symlinked_config() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("dotfiles.json");
        let link = tmp.path().join("config.json");
        fs::write(&real, "{}").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        atomic_write_verified(&link, ConfigFormat::Json, "{\"a\":1}").unwrap();
        assert!(link.is_symlink());
        assert_eq!(fs::read_to_string(&real).unwrap(), "{\"a\":1}");
    }

    #[test]
    fn jsonc_patcher_preserves_comments_and_unpatches() {
        let orig = r#"{
  // Global OpenCode settings comment
  "theme": "dark",
  /* Block comment above mcp */
  "mcp": {
    // Existing custom server
    "context7": { "type": "remote", "url": "https://mcp.context7.com" }
  }
}
"#;
        let patched = patch_jsonc_text(
            Some(orig),
            "mcp",
            "sealmux",
            &json!({
                "type": "remote",
                "url": "http://127.0.0.1:47821/mcp",
                "headers": { "Authorization": "Bearer smx_test" },
                "enabled": true
            }),
        )
        .expect("patch jsonc");

        assert!(patched.contains("// Global OpenCode settings comment"));
        assert!(patched.contains("/* Block comment above mcp */"));
        assert!(patched.contains("// Existing custom server"));
        assert!(patched.contains("\"sealmux\""));

        let (unpatched, changed) = unpatch_jsonc_text(&patched, "mcp", "sealmux").expect("unpatch");
        assert!(changed);
        assert!(unpatched.contains("// Global OpenCode settings comment"));
        assert!(!unpatched.contains("\"sealmux\""));
        assert!(unpatched.contains("\"context7\""));
    }

    #[test]
    fn toml_patcher_preserves_comments_and_unpatches() {
        let orig = r#"# User Codex config
model = "gpt-5"

# Keep this comment above existing server
[mcp_servers.other]
url = "https://example.invalid/mcp"
"#;
        let mut tbl = Table::new();
        tbl.insert("url", toml_edit::value("http://127.0.0.1:47821/mcp"));
        let mut headers = toml_edit::Table::new();
        headers.insert("Authorization", toml_edit::value("Bearer smx_tok"));
        tbl.insert("http_headers", Item::Table(headers));

        let patched =
            patch_toml_mcp_server(Some(orig), "mcp_servers", "sealmux", tbl).expect("patch toml");
        assert!(patched.contains("# User Codex config"));
        assert!(patched.contains("# Keep this comment above existing server"));
        assert!(patched.contains("[mcp_servers.sealmux]"));

        let (unpatched, changed) =
            unpatch_toml_mcp_server(&patched, "mcp_servers", "sealmux").expect("unpatch");
        assert!(changed);
        assert!(unpatched.contains("# User Codex config"));
        assert!(!unpatched.contains("mcp_servers.sealmux"));
    }
}
