use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sealmux_connectors::{ConnectorRegistry, DiscoveryContext, wsl_bridge_diagnostics};
use sealmux_core::VaultRepository;
use sealmux_lifecycle::BrowserSidecarCoordinator;
use sealmux_policy::{DlpEngine, DomainPolicy};
use sealmux_proxy::ensure_root_ca;
use serde::Serialize;

use crate::paths::{open_vault, resolve_app_data_dir, resolve_home_dir};

/// Individual diagnostic item emitted by `sealmux doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    /// Machine-readable check identifier.
    pub name: String,
    /// Check outcome (`ok` | `warn` | `fail`).
    pub status: String,
    /// Boolean pass indicator for critical health aggregation.
    pub ok: bool,
    /// Detailed explanation.
    pub detail: String,
}

/// Complete diagnostic summary returned by `sealmux doctor [--json]`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    /// SealMux CLI/daemon binary version.
    pub version: String,
    /// True when all core vault, crypto, audit chain, and CA checks succeed.
    pub overall_healthy: bool,
    /// Active database cipher mode (`sqlite+aead_envelope` or `sqlcipher+aead`).
    pub storage_cipher_mode: String,
    /// Vault directory evaluated.
    pub vault_dir: String,
    /// Unsealer identifier (`os-keyring` or `machine-keyfile`).
    pub unsealer: String,
    /// Individual health checks.
    pub checks: Vec<DoctorCheck>,
}

/// Run comprehensive diagnostics on vault, cryptography, unsealer, audit chain, CA, daemon,
/// discovered connectors, browser sidecar, and WSL2 bridge.
pub async fn run_doctor(vault_dir: &Path, port: u16, proxy_port: u16) -> DoctorReport {
    let mut checks = Vec::new();
    let mut storage_cipher_mode = sealmux_core::vault::storage_cipher_mode().to_string();
    let mut unsealer_name = "uninitialized".to_string();
    let mut overall_healthy = true;

    let opened = open_vault(vault_dir, false, false);
    let (vault_opt, dek_opt) = match opened {
        Ok((vault, unsealer, dek)) => {
            storage_cipher_mode = vault.storage_cipher_mode().to_string();
            unsealer_name = unsealer.name().to_string();

            match vault.check_integrity() {
                Ok(msg) => checks.push(DoctorCheck {
                    name: "vault_integrity".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    detail: format!("SQLite integrity check: {msg}"),
                }),
                Err(err) => {
                    overall_healthy = false;
                    checks.push(DoctorCheck {
                        name: "vault_integrity".to_string(),
                        status: "fail".to_string(),
                        ok: false,
                        detail: format!("vault integrity check failed: {err}"),
                    });
                }
            }

            checks.push(DoctorCheck {
                name: "storage_cipher_mode".to_string(),
                status: "ok".to_string(),
                ok: true,
                detail: storage_cipher_mode.clone(),
            });

            if unsealer.is_headless_fallback() {
                checks.push(DoctorCheck {
                    name: "unsealer".to_string(),
                    status: "warn".to_string(),
                    ok: true,
                    detail: format!(
                        "{} active (headless/file-locked keyfile fallback with owner-only permissions)",
                        unsealer.name()
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "unsealer".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    detail: format!("{} native OS credential storage active", unsealer.name()),
                });
            }

            match vault.verify_audit_chain() {
                Ok(report) if report.valid => checks.push(DoctorCheck {
                    name: "audit_chain".to_string(),
                    status: "ok".to_string(),
                    ok: true,
                    detail: format!(
                        "SHA-256 hash chain valid ({} entries, head={})",
                        report.total_entries,
                        report.head_hash.as_deref().unwrap_or("GENESIS")
                    ),
                }),
                Ok(report) => {
                    overall_healthy = false;
                    checks.push(DoctorCheck {
                        name: "audit_chain".to_string(),
                        status: "fail".to_string(),
                        ok: false,
                        detail: format!(
                            "hash chain mismatch at seq {:?}: {}",
                            report.first_invalid_seq,
                            report.issues.join("; ")
                        ),
                    });
                }
                Err(err) => {
                    overall_healthy = false;
                    checks.push(DoctorCheck {
                        name: "audit_chain".to_string(),
                        status: "fail".to_string(),
                        ok: false,
                        detail: format!("audit verification error: {err}"),
                    });
                }
            }

            (Some(vault), Some(dek))
        }
        Err(err) => {
            overall_healthy = false;
            checks.push(DoctorCheck {
                name: "vault_integrity".to_string(),
                status: "fail".to_string(),
                ok: false,
                detail: err.to_string(),
            });
            (None, None)
        }
    };

    // Local CA check
    let ca_path = vault_dir.join("ca").join("sealmux-root-ca.pem");
    if let Some(dek) = dek_opt.as_ref() {
        match ensure_root_ca(vault_dir, dek) {
            Ok(ca) => checks.push(DoctorCheck {
                name: "local_root_ca".to_string(),
                status: "ok".to_string(),
                ok: true,
                detail: format!("Root CA valid at {}", ca.ca_cert_path.display()),
            }),
            Err(err) => {
                overall_healthy = false;
                checks.push(DoctorCheck {
                    name: "local_root_ca".to_string(),
                    status: "fail".to_string(),
                    ok: false,
                    detail: format!("Local Root CA invalid: {err}"),
                });
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "local_root_ca".to_string(),
            status: "warn".to_string(),
            ok: false,
            detail: "Cannot validate Root CA key while vault is uninitialized".to_string(),
        });
    }

    // Daemon reachability check (informational)
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let daemon_url = format!("http://127.0.0.1:{port}/api/v1/session");
    let daemon_ok = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(500))
        .build()
    {
        Ok(client) => client.get(&daemon_url).send().await.is_ok(),
        Err(_) => false,
    };
    checks.push(DoctorCheck {
        name: "daemon_reachability".to_string(),
        status: if daemon_ok { "ok" } else { "warn" }.to_string(),
        ok: true,
        detail: if daemon_ok {
            format!("Daemon listening at http://127.0.0.1:{port}")
        } else {
            format!(
                "Daemon not currently reachable at http://127.0.0.1:{port} (start with `sealmux daemon`)"
            )
        },
    });

    // Discovered AI agent configs
    let discovery_ctx = DiscoveryContext {
        home_dir: resolve_home_dir(),
        app_data_dir: resolve_app_data_dir(),
        project_dir: None,
        mcp_url: format!("http://127.0.0.1:{port}/mcp"),
        proxy_url: format!("http://127.0.0.1:{proxy_port}"),
        ca_path: ca_path.clone(),
        binary_path: std::env::current_exe().unwrap_or_else(|_| vault_dir.join("sealmux")),
    };
    let registry = ConnectorRegistry::new();
    let vault_ref = vault_opt
        .as_ref()
        .map(|v| v.as_ref() as &dyn VaultRepository);
    let statuses = registry.discover_all(&discovery_ctx, vault_ref);
    let detected = statuses.iter().filter(|s| s.detected).count();
    let connected = statuses.iter().filter(|s| s.connected).count();
    checks.push(DoctorCheck {
        name: "agent_connectors".to_string(),
        status: "ok".to_string(),
        ok: true,
        detail: format!("{connected}/{detected} detected AI agents connected (8 total supported)"),
    });

    // Playwright sidecar availability
    if let Some(vault) = vault_opt {
        let dlp = DlpEngine::new();
        let coord = BrowserSidecarCoordinator::new(
            vault as Arc<dyn VaultRepository>,
            dlp,
            DomainPolicy::strict(),
            None,
        );
        let (avail, detail) = coord.availability_status();
        checks.push(DoctorCheck {
            name: "sidecar_browser".to_string(),
            status: if avail { "ok" } else { "warn" }.to_string(),
            ok: true,
            detail,
        });
    }

    // WSL2 bridge diagnostics
    let wsl = wsl_bridge_diagnostics(
        &ca_path,
        &format!("http://127.0.0.1:{port}/mcp"),
        &format!("http://127.0.0.1:{proxy_port}"),
    );
    checks.push(DoctorCheck {
        name: "wsl2_bridge".to_string(),
        status: "ok".to_string(),
        ok: true,
        detail: wsl.notes.join(" "),
    });

    DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        overall_healthy,
        storage_cipher_mode,
        vault_dir: vault_dir.to_string_lossy().to_string(),
        unsealer: unsealer_name,
        checks,
    }
}
