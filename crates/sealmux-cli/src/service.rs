use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::Subcommand;

use crate::paths::resolve_home_dir;

/// Supported OS autostart service subcommands (`sealmux service ...`).
#[derive(Debug, Clone, Copy, Subcommand)]
pub enum ServiceAction {
    /// Install & start the SealMux background daemon for automatic login startup.
    Install,
    /// Stop and remove the SealMux autostart service.
    Uninstall,
    /// Show OS autostart registration & service status.
    Status,
    /// Restart the OS autostart service.
    Restart,
}

/// Generated OS service manifest info returned by [`service_manifest_path_and_content`].
#[derive(Debug, Clone)]
pub struct ServiceManifest {
    pub platform: &'static str,
    pub path: PathBuf,
    pub content: String,
    pub service_name: &'static str,
}

/// Current Windows account as `DOMAIN\user` (falls back to `user`).
fn current_windows_user() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    match std::env::var("USERDOMAIN") {
        Ok(domain) if !domain.is_empty() => format!("{domain}\\{user}"),
        _ => user,
    }
}

/// Build a Windows Task Scheduler XML manifest explicitly (also testable on non-Windows hosts).
///
/// `user_id` scopes the logon trigger and principal to one account: without it the task
/// fires for every user's logon, which Windows only lets administrators register.
pub fn build_windows_task_manifest(
    vault_dir: &Path,
    exe_path: &Path,
    port: u16,
    proxy_port: u16,
    user_id: &str,
) -> ServiceManifest {
    let exe_clean = exe_path.to_string_lossy();
    let exe_str = exe_clean.strip_prefix(r"\\?\").unwrap_or(&exe_clean);
    let vault_str = vault_dir.to_string_lossy();
    let args = format!(
        "daemon --background --vault \"{vault_str}\" --port {port} --proxy-port {proxy_port}"
    );

    let content = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>SealMux Zero-Exposure Credential Broker Daemon</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <UserId>{user}</UserId>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        user = xml_escape(user_id),
        exe = xml_escape(exe_str),
        args = xml_escape(&args)
    );
    ServiceManifest {
        platform: "windows-task-scheduler",
        path: vault_dir.join("service").join("sealmux-daemon.xml"),
        content,
        service_name: "SealMuxDaemon",
    }
}

/// Encode a generated [`ServiceManifest`] into exact on-disk bytes.
/// Windows Task Scheduler manifests declaring `encoding="UTF-16"` are encoded as UTF-16LE with BOM.
pub fn encode_service_manifest_bytes(manifest: &ServiceManifest) -> Vec<u8> {
    if manifest.platform == "windows-task-scheduler" {
        let mut bytes = Vec::with_capacity(2 + manifest.content.len() * 2);
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in manifest.content.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    } else {
        manifest.content.as_bytes().to_vec()
    }
}

/// Build the native service definition for Windows Task Scheduler, macOS `launchd`, or Linux `systemd --user`.
pub fn service_manifest_path_and_content(
    vault_dir: &Path,
    exe_path: &Path,
    port: u16,
    proxy_port: u16,
) -> ServiceManifest {
    let exe_clean = exe_path.to_string_lossy();
    let exe_str = exe_clean.strip_prefix(r"\\?\").unwrap_or(&exe_clean);
    let vault_str = vault_dir.to_string_lossy();

    if cfg!(target_os = "windows") {
        build_windows_task_manifest(
            vault_dir,
            exe_path,
            port,
            proxy_port,
            &current_windows_user(),
        )
    } else if cfg!(target_os = "macos") {
        let log_dir = xml_escape(&vault_dir.join("logs").to_string_lossy());
        let exe_str = xml_escape(exe_str);
        let vault_str = xml_escape(&vault_str);
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.sealmux.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe_str}</string>
    <string>daemon</string>
    <string>--vault</string>
    <string>{vault_str}</string>
    <string>--port</string>
    <string>{port}</string>
    <string>--proxy-port</string>
    <string>{proxy_port}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{log_dir}/daemon.out.log</string>
  <key>StandardErrorPath</key>
  <string>{log_dir}/daemon.err.log</string>
</dict>
</plist>
"#
        );
        ServiceManifest {
            platform: "macos-launchd",
            path: resolve_home_dir()
                .join("Library")
                .join("LaunchAgents")
                .join("io.sealmux.daemon.plist"),
            content,
            service_name: "io.sealmux.daemon",
        }
    } else {
        let unit_dir = resolve_home_dir()
            .join(".config")
            .join("systemd")
            .join("user");
        let content = format!(
            r#"[Unit]
Description=SealMux Zero-Exposure Credential Broker Daemon
After=network-online.target

[Service]
Type=simple
ExecStart="{exe_str}" daemon --vault "{vault_str}" --port {port} --proxy-port {proxy_port}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"#
        );
        ServiceManifest {
            platform: "linux-systemd-user",
            path: unit_dir.join("sealmux.service"),
            content,
            service_name: "sealmux.service",
        }
    }
}

/// Execute `sealmux service <action>`.
pub fn handle_service_command(
    action: ServiceAction,
    vault_dir: &Path,
    port: u16,
    proxy_port: u16,
    dry_run: bool,
) -> Result<String> {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sealmux"));
    let manifest = service_manifest_path_and_content(vault_dir, &exe, port, proxy_port);

    if dry_run {
        return Ok(format!(
            "[dry-run] platform={} target={}\n{}",
            manifest.platform,
            manifest.path.display(),
            manifest.content
        ));
    }

    match action {
        ServiceAction::Install => install_service(&manifest, vault_dir),
        ServiceAction::Uninstall => uninstall_service(&manifest),
        ServiceAction::Status => status_service(&manifest),
        ServiceAction::Restart => restart_service(&manifest),
    }
}

fn install_service(manifest: &ServiceManifest, vault_dir: &Path) -> Result<String> {
    if let Some(parent) = manifest.path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(vault_dir.join("logs"))?;
    let bytes = encode_service_manifest_bytes(manifest);
    fs::write(&manifest.path, bytes).with_context(|| {
        format!(
            "failed to write service manifest '{}'",
            manifest.path.display()
        )
    })?;

    #[cfg(target_os = "windows")]
    {
        let out = Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                manifest.service_name,
                "/XML",
                &manifest.path.to_string_lossy(),
                "/F",
            ])
            .output()?;
        if !out.status.success() {
            bail!(
                "schtasks /Create failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let _ = Command::new("schtasks")
            .args(["/Run", "/TN", manifest.service_name])
            .output();
    }

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("launchctl")
            .args(["unload", &manifest.path.to_string_lossy()])
            .output();
        let out = Command::new("launchctl")
            .args(["load", "-w", &manifest.path.to_string_lossy()])
            .output()?;
        if !out.status.success() {
            bail!(
                "launchctl load failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        let out = Command::new("systemctl")
            .args(["--user", "enable", "--now", manifest.service_name])
            .output()?;
        if !out.status.success() {
            bail!(
                "systemctl --user enable --now failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    Ok(format!(
        "Installed and enabled {} service '{}' at {}",
        manifest.platform,
        manifest.service_name,
        manifest.path.display()
    ))
}

fn uninstall_service(manifest: &ServiceManifest) -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("schtasks")
            .args(["/End", "/TN", manifest.service_name])
            .output();
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", manifest.service_name, "/F"])
            .output();
    }

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("launchctl")
            .args(["unload", "-w", &manifest.path.to_string_lossy()])
            .output();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", manifest.service_name])
            .output();
    }

    if manifest.path.exists() {
        let _ = fs::remove_file(&manifest.path);
    }
    Ok(format!(
        "Uninstalled {} service '{}'",
        manifest.platform, manifest.service_name
    ))
}

fn status_service(manifest: &ServiceManifest) -> Result<String> {
    #[cfg(target_os = "windows")]
    let out = Command::new("schtasks")
        .args(["/Query", "/TN", manifest.service_name, "/FO", "LIST"])
        .output()?;

    #[cfg(target_os = "macos")]
    let out = Command::new("launchctl")
        .args(["list", manifest.service_name])
        .output()?;

    #[cfg(all(unix, not(target_os = "macos")))]
    let out = Command::new("systemctl")
        .args(["--user", "status", manifest.service_name, "--no-pager"])
        .output()?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Ok(format!(
        "platform={}\nmanifest={} (exists={})\n{}{}",
        manifest.platform,
        manifest.path.display(),
        manifest.path.exists(),
        stdout,
        if stderr.is_empty() {
            String::new()
        } else {
            format!("\n{stderr}")
        }
    ))
}

fn restart_service(manifest: &ServiceManifest) -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("schtasks")
            .args(["/End", "/TN", manifest.service_name])
            .output();
        let out = Command::new("schtasks")
            .args(["/Run", "/TN", manifest.service_name])
            .output()?;
        if !out.status.success() {
            bail!(
                "schtasks /Run failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("launchctl")
            .args(["unload", &manifest.path.to_string_lossy()])
            .output();
        let out = Command::new("launchctl")
            .args(["load", "-w", &manifest.path.to_string_lossy()])
            .output()?;
        if !out.status.success() {
            bail!(
                "launchctl load failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let out = Command::new("systemctl")
            .args(["--user", "restart", manifest.service_name])
            .output()?;
        if !out.status.success() {
            bail!(
                "systemctl --user restart failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    Ok(format!(
        "Restarted {} service '{}'",
        manifest.platform, manifest.service_name
    ))
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_service_manifest() {
        let m = service_manifest_path_and_content(
            Path::new("/tmp/sealmux"),
            Path::new("/usr/local/bin/sealmux"),
            47821,
            47822,
        );
        assert!(m.content.contains("47821"));
        assert!(m.content.contains("47822"));
        assert!(m.content.contains("daemon"));
    }

    #[test]
    fn windows_task_xml_encodes_utf16le_with_bom_and_unicode_paths() {
        let vault = Path::new(r"C:\Users\CenkÜsta\.sealmux");
        let exe = Path::new(r"\\?\C:\Users\CenkÜsta\R&D\sealmux.exe");
        let manifest = build_windows_task_manifest(vault, exe, 47821, 47822, r"CENKPC\CenkÜsta&Co");
        assert_eq!(manifest.platform, "windows-task-scheduler");
        // Trigger and principal are both scoped to the user so non-admins can register it.
        assert_eq!(
            manifest
                .content
                .matches(r"<UserId>CENKPC\CenkÜsta&amp;Co</UserId>")
                .count(),
            2
        );
        assert!(
            manifest
                .content
                .starts_with(r#"<?xml version="1.0" encoding="UTF-16"?>"#)
        );
        assert!(manifest.content.contains("CenkÜsta"));
        assert!(manifest.content.contains("R&amp;D"));
        assert!(manifest.content.contains("daemon --background"));

        let encoded = encode_service_manifest_bytes(&manifest);
        assert!(encoded.len() >= 2);
        assert_eq!(&encoded[..2], &[0xFF, 0xFE]);
        assert_eq!((encoded.len() - 2) % 2, 0);

        let (chunks, remainder) = encoded[2..].as_chunks::<2>();
        assert!(remainder.is_empty());
        let units: Vec<u16> = chunks.iter().map(|&c| u16::from_le_bytes(c)).collect();
        let decoded = String::from_utf16(&units).expect("valid UTF-16LE XML");
        assert_eq!(decoded, manifest.content);
    }
}
