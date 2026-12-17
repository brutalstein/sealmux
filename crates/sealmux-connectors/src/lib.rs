//! Safe auto-discovery, comment-preserving configuration patching, rollback, and WSL2 bridge
//! for AI coding agents and automation engines (`sealmux connect --all`).

pub mod connectors;
pub mod error;
pub mod patcher;
pub mod skills;
pub mod wsl;

pub use connectors::{
    AgentConnector, AgentKind, AgentSnippet, AgentStatus, BuiltinConnector, ConnectOptions,
    ConnectOutcome, ConnectorRegistry, DisconnectOutcome, DiscoveryContext,
};
pub use error::{ConnectorError, Result};
pub use patcher::{ConfigFormat, backup_path_for};
pub use wsl::{
    WslBridgeStatus, is_wsl2, windows_path_to_wsl, wsl_bridge_diagnostics, wsl_path_to_windows,
};
