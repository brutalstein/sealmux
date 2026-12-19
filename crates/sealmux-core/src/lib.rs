//! `sealmux-core`: Cryptographic vault, auto-unsealers, recovery kit, encrypted blobs, and hash-chained audit log.

pub mod audit;
pub mod blob;
pub mod crypto;
pub mod error;
pub mod error_catalog;
pub mod models;
pub mod recovery;
pub mod unsealer;
pub mod vault;

pub use audit::GENESIS_PREV_HASH;
pub use crypto::{EnvelopeAad, MasterKey};
pub use error::{CoreError, Result};
pub use error_catalog::{
    ErrorCatalogEntry, classify_error_message, error_catalog, explain_error, lookup_error_by_code,
};
pub use models::{
    AUTO_NAME_TAG, AgentTokenRecord, ApprovalTier, AuditDecision, AuditEntry, AuditQuery,
    AuditVerificationReport, CredentialKind, CredentialMetadata, CredentialPayload,
    CredentialRequestRecord, CredentialRequestStatus, DecryptedCredential, InjectionPolicy,
    NewAuditEvent, NewCredential, NewCredentialRequest, SessionRecord, SessionStatus, SudoMode,
    now_rfc3339, validate_handle_name,
};
pub use recovery::{
    RecoveryKitFile, export_recovery_kit, generate_recovery_key, restore_recovery_kit,
};
pub use unsealer::{
    AutoUnsealer, InMemoryUnsealer, KeyUnsealer, MachineKeyfileUnsealer, OsKeyringUnsealer,
    default_unsealer_for_dir,
};
pub use vault::{SqliteVault, VaultRepository, storage_cipher_mode};
