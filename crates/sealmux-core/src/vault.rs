use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};
use secrecy::SecretBox;
use zeroize::Zeroizing;

use crate::audit::{GENESIS_PREV_HASH, compute_audit_entry_hash};
use crate::crypto::{EnvelopeAad, MasterKey, decrypt_record_envelope, encrypt_record_envelope};
use crate::error::{CoreError, Result};
use crate::models::{
    AgentTokenRecord, AuditDecision, AuditEntry, AuditQuery, AuditVerificationReport,
    CredentialKind, CredentialMetadata, CredentialPayload, DecryptedCredential, InjectionPolicy,
    NewAuditEvent, NewCredential, SessionRecord, SessionStatus, now_rfc3339, validate_handle_name,
};

const CURRENT_SCHEMA_VERSION: i64 = 1;

/// Returns the active database cipher mode reported by `sealmux doctor`.
pub fn storage_cipher_mode() -> &'static str {
    if cfg!(feature = "sqlcipher") {
        "sqlcipher+aead"
    } else {
        "sqlite+aead_envelope"
    }
}

/// Extensible persistence boundary for SealMux vaults.
pub trait VaultRepository: Send + Sync {
    /// Active database cipher mode string.
    fn storage_cipher_mode(&self) -> &'static str;

    /// Path to the vault database if file-backed.
    fn db_path(&self) -> Option<&Path>;

    /// Directory containing vault artifacts (`blobs/`, `ca/`, `vault.db`).
    fn vault_dir(&self) -> &Path;

    /// Expose DEK reference strictly for internal encrypted blob / CA encryption operations.
    fn master_key(&self) -> &MasterKey;

    /// Insert or update a credential atomically, encrypting its payload with AEAD envelope encryption.
    fn upsert_credential(&self, input: NewCredential) -> Result<CredentialMetadata>;

    /// Fetch non-secret metadata and decrypted payload by handle.
    fn get_credential_by_handle(&self, handle: &str) -> Result<Option<DecryptedCredential>>;

    /// Fetch non-secret metadata and decrypted payload by ID.
    fn get_credential_by_id(&self, id: &str) -> Result<Option<DecryptedCredential>>;

    /// List all credential metadata records (no decrypted payloads).
    fn list_credentials(&self) -> Result<Vec<CredentialMetadata>>;

    /// List every decrypted credential (used strictly internally to rebuild the DLP scrubber).
    fn list_decrypted_credentials(&self) -> Result<Vec<DecryptedCredential>>;

    /// Delete a credential by handle. Returns `true` if a row was removed.
    fn delete_credential_by_handle(&self, handle: &str) -> Result<bool>;

    /// Persist a new scoped agent capability token record.
    fn insert_agent_token(&self, token: AgentTokenRecord) -> Result<AgentTokenRecord>;

    /// Lookup an agent token by its SHA-256 hex digest.
    fn find_agent_token_by_hash(&self, token_hash: &str) -> Result<Option<AgentTokenRecord>>;

    /// List all agent tokens.
    fn list_agent_tokens(&self) -> Result<Vec<AgentTokenRecord>>;

    /// Revoke a token by ID or by `agent_name` (when `by_agent_name == true`).
    fn revoke_agent_tokens_for_agent(&self, agent_name: &str) -> Result<usize>;

    /// Revoke a specific token by ID.
    fn revoke_agent_token_by_id(&self, token_id: &str) -> Result<bool>;

    /// Update `last_used_at` timestamp on an authenticated token.
    fn touch_agent_token_used(&self, token_id: &str) -> Result<()>;

    /// Insert or update a session record.
    fn upsert_session(&self, session: SessionRecord) -> Result<SessionRecord>;

    /// Get a session by credential ID.
    fn get_session(&self, credential_id: &str) -> Result<Option<SessionRecord>>;

    /// List all session records paired with their handle & kind.
    fn list_sessions(&self) -> Result<Vec<(String, CredentialKind, SessionRecord)>>;

    /// Read persistent emergency kill-switch flag.
    fn get_kill_switch(&self) -> Result<bool>;

    /// Persist emergency kill-switch state.
    fn set_kill_switch(&self, active: bool) -> Result<()>;

    /// Append a tamper-evident hash-chained audit entry.
    fn append_audit(&self, event: NewAuditEvent) -> Result<AuditEntry>;

    /// Query audit entries ordered newest-first.
    fn query_audit(&self, query: &AuditQuery) -> Result<(Vec<AuditEntry>, usize)>;

    /// Recompute and verify the entire SHA-256 hash chain from `GENESIS`.
    fn verify_audit_chain(&self) -> Result<AuditVerificationReport>;

    /// Run SQLite `PRAGMA quick_check` or integrity verification.
    fn check_integrity(&self) -> Result<bool>;

    /// Lightweight monotonic version covering both external SQLite commits and local writes.
    fn data_version(&self) -> Result<i64>;
}

/// SQLite + mandatory XChaCha20-Poly1305 AEAD envelope implementation of [`VaultRepository`].
pub struct SqliteVault {
    conn: Arc<Mutex<Connection>>,
    dek: MasterKey,
    db_path: Option<PathBuf>,
    vault_dir: PathBuf,
    local_version: Arc<AtomicI64>,
}

impl std::fmt::Debug for SqliteVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteVault")
            .field("db_path", &self.db_path)
            .field("cipher_mode", &storage_cipher_mode())
            .finish()
    }
}

impl SqliteVault {
    /// Open or initialize an encrypted vault database at `vault_dir/vault.db`.
    pub fn open(vault_dir: impl AsRef<Path>, dek: MasterKey) -> Result<Self> {
        let vault_dir = vault_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&vault_dir)?;
        let db_path = vault_dir.join("vault.db");

        let conn = Connection::open(&db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if db_path.exists() {
                let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
            }
        }

        let vault = Self {
            conn: Arc::new(Mutex::new(conn)),
            dek,
            db_path: Some(db_path),
            vault_dir,
            local_version: Arc::new(AtomicI64::new(0)),
        };
        vault.configure_and_migrate()?;
        Ok(vault)
    }

    /// Open an isolated in-memory vault for fast deterministic unit/integration tests.
    pub fn open_in_memory(vault_dir: impl AsRef<Path>, dek: MasterKey) -> Result<Self> {
        let vault_dir = vault_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&vault_dir)?;
        let conn = Connection::open_in_memory()?;
        let vault = Self {
            conn: Arc::new(Mutex::new(conn)),
            dek,
            db_path: None,
            vault_dir,
            local_version: Arc::new(AtomicI64::new(0)),
        };
        vault.configure_and_migrate()?;
        Ok(vault)
    }

    /// Access the underlying connection lock (intended for integrity/tamper testing).
    pub fn with_connection<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Connection) -> Result<R>,
    {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| CoreError::Database(rusqlite::Error::InvalidQuery))?;
        f(&mut guard)
    }

    fn configure_and_migrate(&self) -> Result<()> {
        let dek = &self.dek;
        self.with_connection(|conn| {
            if cfg!(feature = "sqlcipher") {
                let key_hex = Zeroizing::new(hex::encode(dek.as_bytes()));
                conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", *key_hex))?;
            }
            conn.execute_batch(
                "PRAGMA foreign_keys = ON;\nPRAGMA busy_timeout = 5000;\nPRAGMA journal_mode = WAL;\nPRAGMA synchronous = NORMAL;",
            )?;

            let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if version < CURRENT_SCHEMA_VERSION {
                let tx = conn.transaction()?;
                tx.execute_batch(
                    r#"
                    CREATE TABLE IF NOT EXISTS credentials (
                        id TEXT PRIMARY KEY,
                        handle TEXT NOT NULL UNIQUE,
                        kind TEXT NOT NULL,
                        encrypted_payload BLOB NOT NULL,
                        allowed_domains TEXT NOT NULL,
                        injection_policy TEXT NOT NULL,
                        tags TEXT NOT NULL DEFAULT '[]',
                        version INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS agent_tokens (
                        id TEXT PRIMARY KEY,
                        agent_name TEXT NOT NULL,
                        token_prefix TEXT NOT NULL,
                        token_hash TEXT NOT NULL UNIQUE,
                        allowed_handles TEXT NOT NULL,
                        allowed_tools TEXT NOT NULL,
                        rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
                        revoked INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        last_used_at TEXT
                    );

                    CREATE TABLE IF NOT EXISTS sessions (
                        credential_id TEXT PRIMARY KEY REFERENCES credentials(id) ON DELETE CASCADE,
                        status TEXT NOT NULL,
                        expires_at TEXT,
                        last_refreshed_at TEXT,
                        last_heartbeat_at TEXT,
                        heartbeat_interval_secs INTEGER NOT NULL DEFAULT 0,
                        encrypted_blob_path TEXT,
                        recipe_name TEXT,
                        last_error TEXT,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS audit_log (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        agent_name TEXT NOT NULL,
                        action TEXT NOT NULL,
                        handle TEXT,
                        target_host TEXT,
                        decision TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS vault_meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(seq DESC);
                    CREATE INDEX IF NOT EXISTS idx_tokens_agent ON agent_tokens(agent_name);
                    "#,
                )?;
                tx.execute_batch(&format!("PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"))?;
                tx.commit()?;
            }
            Ok(())
        })
    }
}

impl VaultRepository for SqliteVault {
    fn storage_cipher_mode(&self) -> &'static str {
        storage_cipher_mode()
    }

    fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    fn master_key(&self) -> &MasterKey {
        &self.dek
    }

    fn upsert_credential(&self, input: NewCredential) -> Result<CredentialMetadata> {
        validate_handle_name(&input.handle)?;
        let now = now_rfc3339();
        let kind = input.payload.kind();
        let domains_json = serde_json::to_string(&input.allowed_domains)?;
        let policy_json = serde_json::to_string(&input.injection_policy)?;
        let tags_json = serde_json::to_string(&input.tags)?;
        let payload_json = Zeroizing::new(serde_json::to_vec(&input.payload)?);

        let dek = &self.dek;
        self.with_connection(|conn| {
            let tx = conn.transaction()?;

            let existing: Option<(String, i64, String)> = tx
                .query_row(
                    "SELECT id, version, created_at FROM credentials WHERE handle = ?1",
                    params![&input.handle],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;

            let (id, version, created_at) = match existing {
                Some((id, old_ver, created)) => (id, old_ver + 1, created),
                None => (uuid::Uuid::new_v4().to_string(), 1, now.clone()),
            };

            let aad = EnvelopeAad::new(&id, &input.handle, version);
            let encrypted_payload = encrypt_record_envelope(dek, &payload_json, &aad)?;

            tx.execute(
                r#"
                INSERT INTO credentials (
                    id, handle, kind, encrypted_payload, allowed_domains,
                    injection_policy, tags, version, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                ON CONFLICT(handle) DO UPDATE SET
                    kind = excluded.kind,
                    encrypted_payload = excluded.encrypted_payload,
                    allowed_domains = excluded.allowed_domains,
                    injection_policy = excluded.injection_policy,
                    tags = excluded.tags,
                    version = excluded.version,
                    updated_at = excluded.updated_at
                "#,
                params![
                    &id,
                    &input.handle,
                    kind.as_str(),
                    &encrypted_payload,
                    &domains_json,
                    &policy_json,
                    &tags_json,
                    version,
                    &created_at,
                    &now,
                ],
            )?;

            tx.commit()?;
            self.local_version.fetch_add(1, Ordering::SeqCst);

            Ok(CredentialMetadata {
                id,
                handle: input.handle,
                kind,
                allowed_domains: input.allowed_domains,
                injection_policy: input.injection_policy,
                tags: input.tags,
                version,
                created_at,
                updated_at: now,
            })
        })
    }

    fn get_credential_by_handle(&self, handle: &str) -> Result<Option<DecryptedCredential>> {
        let dek = &self.dek;
        self.with_connection(|conn| {
            let row = conn
                .query_row(
                    r#"
                    SELECT id, handle, kind, encrypted_payload, allowed_domains,
                           injection_policy, tags, version, created_at, updated_at
                    FROM credentials WHERE handle = ?1
                    "#,
                    params![handle],
                    decode_credential_row,
                )
                .optional()?;

            match row {
                Some((meta, blob)) => decrypt_row(dek, meta, &blob).map(Some),
                None => Ok(None),
            }
        })
    }

    fn get_credential_by_id(&self, id: &str) -> Result<Option<DecryptedCredential>> {
        let dek = &self.dek;
        self.with_connection(|conn| {
            let row = conn
                .query_row(
                    r#"
                    SELECT id, handle, kind, encrypted_payload, allowed_domains,
                           injection_policy, tags, version, created_at, updated_at
                    FROM credentials WHERE id = ?1
                    "#,
                    params![id],
                    decode_credential_row,
                )
                .optional()?;

            match row {
                Some((meta, blob)) => decrypt_row(dek, meta, &blob).map(Some),
                None => Ok(None),
            }
        })
    }

    fn list_credentials(&self) -> Result<Vec<CredentialMetadata>> {
        self.with_connection(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, handle, kind, allowed_domains, injection_policy,
                       tags, version, created_at, updated_at
                FROM credentials ORDER BY handle ASC
                "#,
            )?;
            let rows = stmt.query_map([], decode_metadata_only)?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item?);
            }
            Ok(out)
        })
    }

    fn list_decrypted_credentials(&self) -> Result<Vec<DecryptedCredential>> {
        let dek = &self.dek;
        self.with_connection(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, handle, kind, encrypted_payload, allowed_domains,
                       injection_policy, tags, version, created_at, updated_at
                FROM credentials ORDER BY handle ASC
                "#,
            )?;
            let rows = stmt.query_map([], decode_credential_row)?;
            let mut out = Vec::new();
            for item in rows {
                let (meta, blob) = item?;
                out.push(decrypt_row(dek, meta, &blob)?);
            }
            Ok(out)
        })
    }

    fn delete_credential_by_handle(&self, handle: &str) -> Result<bool> {
        self.with_connection(|conn| {
            let affected =
                conn.execute("DELETE FROM credentials WHERE handle = ?1", params![handle])?;
            if affected > 0 {
                self.local_version.fetch_add(1, Ordering::SeqCst);
            }
            Ok(affected > 0)
        })
    }

    fn insert_agent_token(&self, token: AgentTokenRecord) -> Result<AgentTokenRecord> {
        let handles_json = serde_json::to_string(&token.allowed_handles)?;
        let tools_json = serde_json::to_string(&token.allowed_tools)?;
        self.with_connection(|conn| {
            conn.execute(
                r#"
                INSERT INTO agent_tokens (
                    id, agent_name, token_prefix, token_hash, allowed_handles,
                    allowed_tools, rate_limit_rpm, revoked, created_at, last_used_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
                params![
                    &token.id,
                    &token.agent_name,
                    &token.token_prefix,
                    &token.token_hash,
                    &handles_json,
                    &tools_json,
                    i64::from(token.rate_limit_rpm),
                    i64::from(token.revoked),
                    &token.created_at,
                    &token.last_used_at,
                ],
            )?;
            Ok(token)
        })
    }

    fn find_agent_token_by_hash(&self, token_hash: &str) -> Result<Option<AgentTokenRecord>> {
        self.with_connection(|conn| {
            conn.query_row(
                r#"
                SELECT id, agent_name, token_prefix, token_hash, allowed_handles,
                       allowed_tools, rate_limit_rpm, revoked, created_at, last_used_at
                FROM agent_tokens WHERE token_hash = ?1
                "#,
                params![token_hash],
                decode_agent_token_row,
            )
            .optional()
            .map_err(CoreError::from)
        })
    }

    fn list_agent_tokens(&self) -> Result<Vec<AgentTokenRecord>> {
        self.with_connection(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, agent_name, token_prefix, token_hash, allowed_handles,
                       allowed_tools, rate_limit_rpm, revoked, created_at, last_used_at
                FROM agent_tokens ORDER BY created_at DESC
                "#,
            )?;
            let rows = stmt.query_map([], decode_agent_token_row)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    fn revoke_agent_tokens_for_agent(&self, agent_name: &str) -> Result<usize> {
        self.with_connection(|conn| {
            let affected = conn.execute(
                "UPDATE agent_tokens SET revoked = 1 WHERE agent_name = ?1 AND revoked = 0",
                params![agent_name],
            )?;
            Ok(affected)
        })
    }

    fn revoke_agent_token_by_id(&self, token_id: &str) -> Result<bool> {
        self.with_connection(|conn| {
            let affected = conn.execute(
                "UPDATE agent_tokens SET revoked = 1 WHERE id = ?1 AND revoked = 0",
                params![token_id],
            )?;
            Ok(affected > 0)
        })
    }

    fn touch_agent_token_used(&self, token_id: &str) -> Result<()> {
        let now = now_rfc3339();
        self.with_connection(|conn| {
            conn.execute(
                "UPDATE agent_tokens SET last_used_at = ?1 WHERE id = ?2",
                params![&now, token_id],
            )?;
            Ok(())
        })
    }

    fn upsert_session(&self, mut session: SessionRecord) -> Result<SessionRecord> {
        if session.updated_at.is_empty() {
            session.updated_at = now_rfc3339();
        }
        self.with_connection(|conn| {
            conn.execute(
                r#"
                INSERT INTO sessions (
                    credential_id, status, expires_at, last_refreshed_at,
                    last_heartbeat_at, heartbeat_interval_secs, encrypted_blob_path,
                    recipe_name, last_error, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                ON CONFLICT(credential_id) DO UPDATE SET
                    status = excluded.status,
                    expires_at = excluded.expires_at,
                    last_refreshed_at = excluded.last_refreshed_at,
                    last_heartbeat_at = excluded.last_heartbeat_at,
                    heartbeat_interval_secs = excluded.heartbeat_interval_secs,
                    encrypted_blob_path = excluded.encrypted_blob_path,
                    recipe_name = excluded.recipe_name,
                    last_error = excluded.last_error,
                    updated_at = excluded.updated_at
                "#,
                params![
                    &session.credential_id,
                    session.status.as_str(),
                    &session.expires_at,
                    &session.last_refreshed_at,
                    &session.last_heartbeat_at,
                    session.heartbeat_interval_secs,
                    &session.encrypted_blob_path,
                    &session.recipe_name,
                    &session.last_error,
                    &session.updated_at,
                ],
            )?;
            Ok(session)
        })
    }

    fn get_session(&self, credential_id: &str) -> Result<Option<SessionRecord>> {
        self.with_connection(|conn| {
            conn.query_row(
                r#"
                SELECT credential_id, status, expires_at, last_refreshed_at,
                       last_heartbeat_at, heartbeat_interval_secs, encrypted_blob_path,
                       recipe_name, last_error, updated_at
                FROM sessions WHERE credential_id = ?1
                "#,
                params![credential_id],
                decode_session_row,
            )
            .optional()
            .map_err(CoreError::from)
        })
    }

    fn list_sessions(&self) -> Result<Vec<(String, CredentialKind, SessionRecord)>> {
        self.with_connection(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT c.handle, c.kind, s.credential_id, s.status, s.expires_at,
                       s.last_refreshed_at, s.last_heartbeat_at, s.heartbeat_interval_secs,
                       s.encrypted_blob_path, s.recipe_name, s.last_error, s.updated_at
                FROM sessions s
                JOIN credentials c ON c.id = s.credential_id
                ORDER BY c.handle ASC
                "#,
            )?;
            let rows = stmt.query_map([], |row| {
                let handle: String = row.get(0)?;
                let kind_str: String = row.get(1)?;
                let kind = kind_str.parse::<CredentialKind>().map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                let status_str: String = row.get(3)?;
                let status = status_str.parse::<SessionStatus>().map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                let sess = SessionRecord {
                    credential_id: row.get(2)?,
                    status,
                    expires_at: row.get(4)?,
                    last_refreshed_at: row.get(5)?,
                    last_heartbeat_at: row.get(6)?,
                    heartbeat_interval_secs: row.get(7)?,
                    encrypted_blob_path: row.get(8)?,
                    recipe_name: row.get(9)?,
                    last_error: row.get(10)?,
                    updated_at: row.get(11)?,
                };
                Ok((handle, kind, sess))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    fn get_kill_switch(&self) -> Result<bool> {
        self.with_connection(|conn| {
            let val: Option<String> = conn
                .query_row(
                    "SELECT value FROM vault_meta WHERE key = 'kill_switch_active'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(val.as_deref() == Some("1"))
        })
    }

    fn set_kill_switch(&self, active: bool) -> Result<()> {
        self.with_connection(|conn| {
            conn.execute(
                r#"
                INSERT INTO vault_meta (key, value) VALUES ('kill_switch_active', ?1)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                "#,
                params![if active { "1" } else { "0" }],
            )?;
            self.local_version.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }

    fn append_audit(&self, event: NewAuditEvent) -> Result<AuditEntry> {
        let timestamp = now_rfc3339();
        self.with_connection(|conn| {
            let tx = conn.transaction()?;

            let last: Option<(i64, String)> = tx
                .query_row(
                    "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let (seq, prev_hash) = match last {
                Some((last_seq, last_hash)) => (last_seq + 1, last_hash),
                None => (1, GENESIS_PREV_HASH.to_string()),
            };

            let entry_hash = compute_audit_entry_hash(
                seq,
                &timestamp,
                &event.agent_name,
                &event.action,
                event.handle.as_deref(),
                event.target_host.as_deref(),
                event.decision,
                &event.reason,
                &prev_hash,
            );

            tx.execute(
                r#"
                INSERT INTO audit_log (
                    seq, timestamp, agent_name, action, handle,
                    target_host, decision, reason, prev_hash, entry_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
                params![
                    seq,
                    &timestamp,
                    &event.agent_name,
                    &event.action,
                    &event.handle,
                    &event.target_host,
                    event.decision.as_str(),
                    &event.reason,
                    &prev_hash,
                    &entry_hash,
                ],
            )?;
            tx.commit()?;

            Ok(AuditEntry {
                seq,
                timestamp,
                agent_name: event.agent_name,
                action: event.action,
                handle: event.handle,
                target_host: event.target_host,
                decision: event.decision,
                reason: event.reason,
                prev_hash,
                entry_hash,
            })
        })
    }

    fn query_audit(&self, query: &AuditQuery) -> Result<(Vec<AuditEntry>, usize)> {
        let limit = if query.limit == 0 {
            100
        } else {
            query.limit.min(500)
        };
        self.with_connection(|conn| {
            let total: i64 = conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
            let mut stmt = conn.prepare(
                r#"
                SELECT seq, timestamp, agent_name, action, handle,
                       target_host, decision, reason, prev_hash, entry_hash
                FROM audit_log
                WHERE (?1 IS NULL OR seq < ?1)
                  AND (?2 IS NULL OR decision = ?2)
                  AND (?3 IS NULL OR (
                        LOWER(agent_name) LIKE ?3 OR
                        LOWER(action) LIKE ?3 OR
                        LOWER(COALESCE(handle, '')) LIKE ?3 OR
                        LOWER(COALESCE(target_host, '')) LIKE ?3 OR
                        LOWER(reason) LIKE ?3
                  ))
                ORDER BY seq DESC
                LIMIT ?4
                "#,
            )?;

            let decision_str = query.decision.map(|d| d.as_str().to_string());
            let like_pattern = query
                .query
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!("%{}%", s.to_ascii_lowercase()));

            let rows = stmt.query_map(
                params![
                    query.before_seq,
                    decision_str,
                    like_pattern,
                    i64::try_from(limit).unwrap_or(100),
                ],
                decode_audit_row,
            )?;

            let mut entries = Vec::new();
            for r in rows {
                entries.push(r?);
            }
            Ok((entries, usize::try_from(total).unwrap_or(0)))
        })
    }

    fn verify_audit_chain(&self) -> Result<AuditVerificationReport> {
        self.with_connection(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT seq, timestamp, agent_name, action, handle,
                       target_host, decision, reason, prev_hash, entry_hash
                FROM audit_log
                ORDER BY seq ASC
                "#,
            )?;
            let rows = stmt.query_map([], decode_audit_row)?;

            let mut expected_seq = 1i64;
            let mut expected_prev_hash = GENESIS_PREV_HASH.to_string();
            let mut total_entries = 0usize;
            let mut first_invalid_seq = None;
            let mut issues = Vec::new();
            let mut head_hash = None;

            for item in rows {
                let entry = item?;
                total_entries += 1;

                if entry.seq != expected_seq {
                    if first_invalid_seq.is_none() {
                        first_invalid_seq = Some(entry.seq);
                    }
                    issues.push(format!(
                        "sequence gap or reorder: expected seq {expected_seq}, got {}",
                        entry.seq
                    ));
                }

                if entry.prev_hash != expected_prev_hash {
                    if first_invalid_seq.is_none() {
                        first_invalid_seq = Some(entry.seq);
                    }
                    issues.push(format!(
                        "seq {}: prev_hash mismatch (expected {}, found {})",
                        entry.seq, expected_prev_hash, entry.prev_hash
                    ));
                }

                let recomputed = compute_audit_entry_hash(
                    entry.seq,
                    &entry.timestamp,
                    &entry.agent_name,
                    &entry.action,
                    entry.handle.as_deref(),
                    entry.target_host.as_deref(),
                    entry.decision,
                    &entry.reason,
                    &entry.prev_hash,
                );

                if entry.entry_hash != recomputed {
                    if first_invalid_seq.is_none() {
                        first_invalid_seq = Some(entry.seq);
                    }
                    issues.push(format!(
                        "seq {}: entry_hash tampered (expected {recomputed}, found {})",
                        entry.seq, entry.entry_hash
                    ));
                }

                expected_seq = entry.seq + 1;
                expected_prev_hash = entry.entry_hash.clone();
                head_hash = Some(entry.entry_hash);
            }

            Ok(AuditVerificationReport {
                valid: issues.is_empty(),
                total_entries,
                first_invalid_seq,
                issues,
                head_hash,
            })
        })
    }

    fn check_integrity(&self) -> Result<bool> {
        self.with_connection(|conn| {
            let status: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            Ok(status.eq_ignore_ascii_case("ok"))
        })
    }

    fn data_version(&self) -> Result<i64> {
        let dv: i64 = self
            .with_connection(|conn| Ok(conn.query_row("PRAGMA data_version", [], |r| r.get(0))?))?;
        let local = self.local_version.load(Ordering::Acquire);
        Ok(dv.wrapping_add(local))
    }
}

fn decode_metadata_only(row: &rusqlite::Row<'_>) -> rusqlite::Result<CredentialMetadata> {
    let kind_str: String = row.get(2)?;
    let kind = kind_str.parse::<CredentialKind>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let domains_json: String = row.get(3)?;
    let policy_json: String = row.get(4)?;
    let tags_json: String = row.get(5)?;

    let allowed_domains: Vec<String> = serde_json::from_str(&domains_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let injection_policy: InjectionPolicy = serde_json::from_str(&policy_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(CredentialMetadata {
        id: row.get(0)?,
        handle: row.get(1)?,
        kind,
        allowed_domains,
        injection_policy,
        tags,
        version: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn decode_credential_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(CredentialMetadata, Vec<u8>)> {
    let kind_str: String = row.get(2)?;
    let kind = kind_str.parse::<CredentialKind>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let encrypted_payload: Vec<u8> = row.get(3)?;
    let domains_json: String = row.get(4)?;
    let policy_json: String = row.get(5)?;
    let tags_json: String = row.get(6)?;

    let allowed_domains: Vec<String> = serde_json::from_str(&domains_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let injection_policy: InjectionPolicy = serde_json::from_str(&policy_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok((
        CredentialMetadata {
            id: row.get(0)?,
            handle: row.get(1)?,
            kind,
            allowed_domains,
            injection_policy,
            tags,
            version: row.get(7)?,
            created_at: row.get(8)?,
            updated_at: row.get(9)?,
        },
        encrypted_payload,
    ))
}

fn decrypt_row(
    dek: &MasterKey,
    meta: CredentialMetadata,
    encrypted_blob: &[u8],
) -> Result<DecryptedCredential> {
    let aad = EnvelopeAad::new(&meta.id, &meta.handle, meta.version);
    let plaintext = decrypt_record_envelope(dek, encrypted_blob, &aad)?;
    let payload: CredentialPayload = serde_json::from_slice(&plaintext)?;
    Ok(DecryptedCredential {
        meta,
        payload: SecretBox::new(Box::new(payload)),
    })
}

fn decode_agent_token_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentTokenRecord> {
    let handles_json: String = row.get(4)?;
    let tools_json: String = row.get(5)?;
    let rpm_i64: i64 = row.get(6)?;
    let revoked_i64: i64 = row.get(7)?;
    let allowed_handles: Vec<String> = serde_json::from_str(&handles_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let allowed_tools: Vec<String> = serde_json::from_str(&tools_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(AgentTokenRecord {
        id: row.get(0)?,
        agent_name: row.get(1)?,
        token_prefix: row.get(2)?,
        token_hash: row.get(3)?,
        allowed_handles,
        allowed_tools,
        rate_limit_rpm: u32::try_from(rpm_i64.max(1)).unwrap_or(120),
        revoked: revoked_i64 != 0,
        created_at: row.get(8)?,
        last_used_at: row.get(9)?,
    })
}

fn decode_session_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    let status_str: String = row.get(1)?;
    let status = status_str.parse::<SessionStatus>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(SessionRecord {
        credential_id: row.get(0)?,
        status,
        expires_at: row.get(2)?,
        last_refreshed_at: row.get(3)?,
        last_heartbeat_at: row.get(4)?,
        heartbeat_interval_secs: row.get(5)?,
        encrypted_blob_path: row.get(6)?,
        recipe_name: row.get(7)?,
        last_error: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn decode_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
    let decision_str: String = row.get(6)?;
    let decision = decision_str.parse::<AuditDecision>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(AuditEntry {
        seq: row.get(0)?,
        timestamp: row.get(1)?,
        agent_name: row.get(2)?,
        action: row.get(3)?,
        handle: row.get(4)?,
        target_host: row.get(5)?,
        decision,
        reason: row.get(7)?,
        prev_hash: row.get(8)?,
        entry_hash: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ApprovalTier;

    fn sample_vault() -> (tempfile::TempDir, SqliteVault) {
        let dir = tempfile::tempdir().expect("tempdir");
        let dek = MasterKey::generate().expect("dek");
        let vault = SqliteVault::open(dir.path(), dek).expect("open vault");
        (dir, vault)
    }

    #[test]
    fn credential_crud_and_aad_swap_rejection() {
        let (_dir, vault) = sample_vault();

        let meta_a = vault
            .upsert_credential(NewCredential {
                handle: "openai_prod".to_string(),
                allowed_domains: vec!["api.openai.com".to_string()],
                injection_policy: InjectionPolicy::default(),
                tags: vec!["llm".to_string()],
                payload: CredentialPayload::ApiKey {
                    value: "sk-secret-alpha-12345".to_string(),
                    header_template: None,
                },
            })
            .expect("upsert A");
        assert_eq!(meta_a.version, 1);

        let meta_b = vault
            .upsert_credential(NewCredential {
                handle: "github_main".to_string(),
                allowed_domains: vec!["api.github.com".to_string()],
                injection_policy: InjectionPolicy {
                    approval_tier: ApprovalTier::LogNotify,
                    ..Default::default()
                },
                tags: vec![],
                payload: CredentialPayload::ApiKey {
                    value: "ghp_secret_beta_98765".to_string(),
                    header_template: None,
                },
            })
            .expect("upsert B");
        assert_eq!(meta_b.version, 1);

        // Update A increments version to 2
        let meta_a2 = vault
            .upsert_credential(NewCredential {
                handle: "openai_prod".to_string(),
                allowed_domains: vec!["api.openai.com".to_string()],
                injection_policy: InjectionPolicy::default(),
                tags: vec!["llm".to_string()],
                payload: CredentialPayload::ApiKey {
                    value: "sk-secret-alpha-v2".to_string(),
                    header_template: None,
                },
            })
            .expect("update A");
        assert_eq!(meta_a2.version, 2);

        let fetched = vault
            .get_credential_by_handle("openai_prod")
            .expect("get")
            .expect("present");
        assert_eq!(
            fetched
                .payload()
                .resolve_field(None)
                .map(|s| secrecy::ExposeSecret::expose_secret(&s).to_string())
                .as_deref(),
            Some("sk-secret-alpha-v2")
        );

        // Directly swapping encrypted_payload from github_main into openai_prod MUST fail AAD verification!
        vault
            .with_connection(|conn| {
                let blob_b: Vec<u8> = conn.query_row(
                    "SELECT encrypted_payload FROM credentials WHERE handle = 'github_main'",
                    [],
                    |r| r.get(0),
                )?;
                conn.execute(
                    "UPDATE credentials SET encrypted_payload = ?1 WHERE handle = 'openai_prod'",
                    params![blob_b],
                )?;
                Ok(())
            })
            .expect("swap ciphertext");

        assert!(vault.get_credential_by_handle("openai_prod").is_err());
        assert!(
            vault
                .delete_credential_by_handle("github_main")
                .expect("delete")
        );
        assert!(
            !vault
                .delete_credential_by_handle("missing")
                .expect("delete missing")
        );
    }

    #[test]
    fn audit_log_chain_verification_detects_tampering_and_deletion() {
        let (_dir, vault) = sample_vault();

        for idx in 0..5 {
            vault
                .append_audit(NewAuditEvent {
                    agent_name: "claude-code".to_string(),
                    action: "mcp_http".to_string(),
                    handle: Some(format!("handle_{idx}")),
                    target_host: Some("api.openai.com".to_string()),
                    decision: AuditDecision::Allow,
                    reason: "policy_passed".to_string(),
                })
                .expect("append");
        }

        let report = vault.verify_audit_chain().expect("verify");
        assert!(report.valid);
        assert_eq!(report.total_entries, 5);
        assert!(report.issues.is_empty());

        // Mutate a single character in seq=3 reason.
        vault
            .with_connection(|conn| {
                conn.execute(
                    "UPDATE audit_log SET reason = 'policy_bypassed' WHERE seq = 3",
                    [],
                )?;
                Ok(())
            })
            .expect("mutate");

        let tampered = vault.verify_audit_chain().expect("verify tampered");
        assert!(!tampered.valid);
        assert_eq!(tampered.first_invalid_seq, Some(3));

        // Restore reason, then delete seq=2 to test gap detection.
        vault
            .with_connection(|conn| {
                conn.execute(
                    "UPDATE audit_log SET reason = 'policy_passed' WHERE seq = 3",
                    [],
                )?;
                conn.execute("DELETE FROM audit_log WHERE seq = 2", [])?;
                Ok(())
            })
            .expect("delete middle row");

        let deleted = vault.verify_audit_chain().expect("verify gap");
        assert!(!deleted.valid);
        assert_eq!(deleted.first_invalid_seq, Some(3));
    }

    #[test]
    fn agent_tokens_sessions_and_kill_switch_persistence() {
        let (_dir, vault) = sample_vault();

        let cred = vault
            .upsert_credential(NewCredential {
                handle: "oauth_gh".to_string(),
                allowed_domains: vec!["api.github.com".to_string()],
                injection_policy: InjectionPolicy::default(),
                tags: vec![],
                payload: CredentialPayload::Oauth2 {
                    provider: "github".to_string(),
                    client_id: "cid".to_string(),
                    client_secret: None,
                    access_token: Some("gho_secret_token_123".to_string()),
                    refresh_token: Some("ghr_refresh_token_456".to_string()),
                    expires_in: Some(3600),
                    scopes: vec!["repo".to_string()],
                    token_url_override: None,
                },
            })
            .expect("cred");

        vault
            .upsert_session(SessionRecord {
                credential_id: cred.id.clone(),
                status: SessionStatus::Active,
                expires_at: Some("2027-01-01T00:00:00Z".to_string()),
                last_refreshed_at: Some(now_rfc3339()),
                last_heartbeat_at: None,
                heartbeat_interval_secs: 60,
                encrypted_blob_path: None,
                recipe_name: Some("github".to_string()),
                last_error: None,
                updated_at: now_rfc3339(),
            })
            .expect("upsert session");

        let sessions = vault.list_sessions().expect("list sessions");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].0, "oauth_gh");
        assert_eq!(sessions[0].2.status, SessionStatus::Active);

        vault
            .insert_agent_token(AgentTokenRecord {
                id: "tok-1".to_string(),
                agent_name: "cursor".to_string(),
                token_prefix: "smx_abcd".to_string(),
                token_hash: "deadbeef".to_string(),
                allowed_handles: vec!["*".to_string()],
                allowed_tools: vec!["*".to_string()],
                rate_limit_rpm: 120,
                revoked: false,
                created_at: now_rfc3339(),
                last_used_at: None,
            })
            .expect("insert token");

        assert!(
            vault
                .find_agent_token_by_hash("deadbeef")
                .expect("find")
                .is_some()
        );
        assert_eq!(
            vault
                .revoke_agent_tokens_for_agent("cursor")
                .expect("revoke"),
            1
        );
        assert!(
            vault
                .find_agent_token_by_hash("deadbeef")
                .expect("find")
                .unwrap()
                .revoked
        );

        assert!(!vault.get_kill_switch().expect("ks default"));
        vault.set_kill_switch(true).expect("ks on");
        assert!(vault.get_kill_switch().expect("ks active"));
        assert!(vault.check_integrity().expect("integrity"));
    }
}
