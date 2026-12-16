use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sealmux_core::{AuditDecision, NewAuditEvent, VaultRepository};

use crate::error::Result;

/// Global emergency kill-switch synchronized with persistent vault state.
#[derive(Debug, Clone)]
pub struct KillSwitch {
    active: Arc<AtomicBool>,
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self::new(false)
    }
}

impl KillSwitch {
    /// Construct a `KillSwitch` with initial `active` state.
    pub fn new(active: bool) -> Self {
        Self {
            active: Arc::new(AtomicBool::new(active)),
        }
    }

    /// Initialize `KillSwitch` from persistent vault metadata.
    pub fn load_from_vault(vault: &dyn VaultRepository) -> Result<Self> {
        let active = vault.get_kill_switch()?;
        Ok(Self::new(active))
    }

    /// Check whether the kill-switch is currently engaged.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// Engage the emergency kill-switch and persist + audit the event.
    pub fn activate(&self, vault: &dyn VaultRepository, actor: &str) -> Result<()> {
        self.active.store(true, Ordering::SeqCst);
        vault.set_kill_switch(true)?;
        vault.append_audit(NewAuditEvent {
            agent_name: actor.to_string(),
            action: "kill_switch".to_string(),
            handle: None,
            target_host: None,
            decision: AuditDecision::Deny,
            reason: "emergency_kill_switch_activated".to_string(),
        })?;
        Ok(())
    }

    /// Disengage the emergency kill-switch and persist + audit the event.
    pub fn resume(&self, vault: &dyn VaultRepository, actor: &str) -> Result<()> {
        self.active.store(false, Ordering::SeqCst);
        vault.set_kill_switch(false)?;
        vault.append_audit(NewAuditEvent {
            agent_name: actor.to_string(),
            action: "kill_switch".to_string(),
            handle: None,
            target_host: None,
            decision: AuditDecision::Allow,
            reason: "emergency_kill_switch_resumed".to_string(),
        })?;
        Ok(())
    }
}
