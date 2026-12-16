use crate::crypto::sha256_hex;
use crate::models::AuditDecision;

/// Genesis predecessor hash for `seq = 1`.
pub const GENESIS_PREV_HASH: &str = "GENESIS";

/// Compute canonical SHA-256 entry hash matching:
/// `SHA-256(seq|timestamp|agent_name|action|handle|target_host|decision|reason|prev_hash)`
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    seq: i64,
    timestamp: &str,
    agent_name: &str,
    action: &str,
    handle: Option<&str>,
    target_host: Option<&str>,
    decision: AuditDecision,
    reason: &str,
    prev_hash: &str,
) -> String {
    let payload = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        seq,
        timestamp,
        agent_name,
        action,
        handle.unwrap_or(""),
        target_host.unwrap_or(""),
        decision.as_str(),
        reason,
        prev_hash
    );
    sha256_hex(payload.as_bytes())
}
