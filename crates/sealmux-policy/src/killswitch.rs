use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use sealmux_core::{AuditDecision, NewAuditEvent, VaultRepository};

use crate::dlp::DlpEngine;
use crate::error::Result;

/// Global emergency kill-switch synchronized with persistent vault state.
#[derive(Debug, Clone)]
pub struct KillSwitch {
    active: Arc<AtomicBool>,
    last_synced_version: Arc<AtomicI64>,
    sync_lock: Arc<Mutex<()>>,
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
            last_synced_version: Arc::new(AtomicI64::new(i64::MIN)),
            sync_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Initialize `KillSwitch` from persistent vault metadata.
    pub fn load_from_vault(vault: &dyn VaultRepository) -> Result<Self> {
        let active = vault.get_kill_switch()?;
        let ks = Self::new(active);
        if let Ok(ver) = vault.data_version() {
            ks.mark_synced_version(ver);
        }
        Ok(ks)
    }

    /// Record the latest synchronized `data_version`.
    pub fn mark_synced_version(&self, version: i64) {
        self.last_synced_version.store(version, Ordering::Release);
    }

    /// Synchronize the in-memory kill-switch flag directly from persistent vault state.
    pub fn sync_from_vault(&self, vault: &dyn VaultRepository) -> Result<bool> {
        let active = vault.get_kill_switch()?;
        self.active.store(active, Ordering::SeqCst);
        Ok(active)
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
        // Persist first: if the write fails, traffic stays blocked.
        vault.set_kill_switch(false)?;
        self.active.store(false, Ordering::SeqCst);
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

/// Detect external or local vault changes via `VaultRepository::data_version` and, when changed,
/// synchronize both [`KillSwitch`] and [`DlpEngine`] atomically. Returns `true` if a sync occurred.
pub fn sync_external_vault_changes(
    vault: &dyn VaultRepository,
    kill_switch: &KillSwitch,
    dlp: &DlpEngine,
) -> Result<bool> {
    let current = vault.data_version()?;
    if kill_switch.last_synced_version.load(Ordering::Acquire) == current {
        return Ok(false);
    }

    let _guard = kill_switch
        .sync_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let current = vault.data_version()?;
    if kill_switch.last_synced_version.load(Ordering::Acquire) == current {
        return Ok(false);
    }

    kill_switch.sync_from_vault(vault)?;
    dlp.rebuild_from_vault(vault)?;
    kill_switch.mark_synced_version(current);
    Ok(true)
}
