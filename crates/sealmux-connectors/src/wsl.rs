use std::path::Path;

use serde::{Deserialize, Serialize};

/// Diagnostic report for Windows <-> WSL2 localhost/CA bridging.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WslBridgeStatus {
    /// Whether the current process appears to be running inside WSL2.
    pub is_wsl2: bool,
    /// Endpoint URL reachable from WSL2 agents (`127.0.0.1` in mirrored mode or gateway fallback).
    pub mcp_url: String,
    /// Proxy URL reachable from WSL2 agents.
    pub proxy_url: String,
    /// CA bundle path mapped into `/mnt/<drive>/...` if applicable.
    pub bridged_ca_path: Option<String>,
    /// Optional Windows UNC or host path when running inside WSL2.
    pub detected_gateway_ip: Option<String>,
    /// Human-readable guidance.
    pub notes: Vec<String>,
}

/// Detect whether a kernel `/proc/version` string identifies Microsoft WSL/WSL2.
pub fn is_wsl2_from_version_str(proc_version: &str) -> bool {
    let lower = proc_version.to_ascii_lowercase();
    lower.contains("microsoft") || lower.contains("wsl2") || lower.contains("wsl")
}

/// Detect whether the runtime is executing inside WSL2.
pub fn is_wsl2() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(ver) = std::fs::read_to_string("/proc/version") {
            return is_wsl2_from_version_str(&ver);
        }
        if let Ok(rel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            return is_wsl2_from_version_str(&rel);
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Convert a Windows path (`C:\Users\alice\.sealmux\ca.pem` or `C:/...`) into `/mnt/c/...`.
pub fn windows_path_to_wsl(win_path: &str) -> Option<String> {
    let bytes = win_path.as_bytes();
    if bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        if !drive.is_ascii_lowercase() {
            return None;
        }
        let rest = win_path[3..].replace('\\', "/");
        return Some(format!("/mnt/{drive}/{rest}"));
    }
    None
}

/// Convert a WSL mount path (`/mnt/c/Users/alice/...`) into a Windows path (`C:\Users\alice\...`).
pub fn wsl_path_to_windows(wsl_path: &str) -> Option<String> {
    let rest = wsl_path.strip_prefix("/mnt/")?;
    let mut chars = rest.chars();
    let drive = chars.next()?;
    if !drive.is_ascii_alphabetic() {
        return None;
    }
    let sep = chars.next();
    if let Some(ch) = sep
        && ch != '/'
    {
        return None;
    }
    let tail = chars.as_str().replace('/', "\\");
    if tail.is_empty() {
        Some(format!("{}:\\", drive.to_ascii_uppercase()))
    } else {
        Some(format!("{}:\\{}", drive.to_ascii_uppercase(), tail))
    }
}

/// Inspect `/etc/resolv.conf` contents for a nameserver gateway IP.
pub fn parse_resolv_nameserver(resolv_conf: &str) -> Option<String> {
    for line in resolv_conf.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let ip = rest.trim();
            if !ip.is_empty() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

/// Compute Windows <-> WSL2 bridge configuration and diagnostics.
pub fn wsl_bridge_diagnostics(
    ca_path: &Path,
    default_mcp_url: &str,
    default_proxy_url: &str,
) -> WslBridgeStatus {
    let running_in_wsl = is_wsl2();
    let ca_str = ca_path.to_string_lossy().to_string();
    let bridged_ca_path = windows_path_to_wsl(&ca_str).or_else(|| wsl_path_to_windows(&ca_str));

    let detected_gateway_ip = if running_in_wsl {
        std::fs::read_to_string("/etc/resolv.conf")
            .ok()
            .and_then(|c| parse_resolv_nameserver(&c))
    } else {
        None
    };

    let mut notes = Vec::new();
    if running_in_wsl {
        notes.push(
            "WSL2 environment detected; Windows 11 mirrored networking forwards 127.0.0.1 directly."
                .to_string(),
        );
        if let Some(gw) = &detected_gateway_ip {
            notes.push(format!(
                "If mirrored networking is disabled, use gateway IP {gw} with explicit opt-in bind on Windows host."
            ));
        }
    } else if cfg!(windows) {
        notes.push(
            "Windows host detected; pass --wsl-bridge to translate Windows CA paths to /mnt/<drive>/... for WSL2 agents."
                .to_string(),
        );
    } else {
        notes.push("Native POSIX environment; no WSL2 bridging required.".to_string());
    }

    WslBridgeStatus {
        is_wsl2: running_in_wsl,
        mcp_url: default_mcp_url.to_string(),
        proxy_url: default_proxy_url.to_string(),
        bridged_ca_path,
        detected_gateway_ip,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_windows_and_wsl_paths_cleanly() {
        assert_eq!(
            windows_path_to_wsl(r"C:\Users\alice\.sealmux\ca\root.pem").as_deref(),
            Some("/mnt/c/Users/alice/.sealmux/ca/root.pem")
        );
        assert_eq!(
            wsl_path_to_windows("/mnt/c/Users/alice/.sealmux/ca/root.pem").as_deref(),
            Some(r"C:\Users\alice\.sealmux\ca\root.pem")
        );
        assert!(is_wsl2_from_version_str(
            "Linux version 5.15.153.1-microsoft-standard-WSL2"
        ));
        assert!(!is_wsl2_from_version_str("Linux version 6.8.0-generic"));
    }
}
