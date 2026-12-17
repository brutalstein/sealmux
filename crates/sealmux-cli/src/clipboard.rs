//! Cross-platform clipboard read and clear helpers without passing secrets via argv or env.

use std::process::Command;
#[cfg(not(target_os = "windows"))]
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;

/// Read text from the system clipboard (or `SEALMUX_TEST_CLIPBOARD_FILE` in tests) once.
pub fn read_clipboard() -> Result<SecretString> {
    if let Ok(test_file) = std::env::var("SEALMUX_TEST_CLIPBOARD_FILE") {
        let path = test_file.trim();
        if !path.is_empty() {
            let content = Zeroizing::new(
                std::fs::read_to_string(path)
                    .with_context(|| format!("failed to read test clipboard file {path}"))?,
            );
            let trimmed = Zeroizing::new(content.trim().to_string());
            if trimmed.is_empty() {
                bail!("clipboard is empty");
            }
            return Ok(SecretString::from(trimmed.as_str().to_owned()));
        }
    }

    let raw = read_os_clipboard()?;
    let trimmed = Zeroizing::new(raw.trim().to_string());
    if trimmed.is_empty() {
        bail!("clipboard is empty");
    }
    Ok(SecretString::from(trimmed.as_str().to_owned()))
}

/// Clear the system clipboard (or `SEALMUX_TEST_CLIPBOARD_FILE` in tests) so pasted secrets do
/// not linger in clipboard history.
pub fn clear_clipboard() -> Result<()> {
    if let Ok(test_file) = std::env::var("SEALMUX_TEST_CLIPBOARD_FILE") {
        let path = test_file.trim();
        if !path.is_empty() {
            std::fs::write(path, "")
                .with_context(|| format!("failed to clear test clipboard file {path}"))?;
            return Ok(());
        }
    }

    clear_os_clipboard()
}

fn read_os_clipboard() -> Result<Zeroizing<String>> {
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", "Get-Clipboard"])
            .output()
            .context("failed to launch PowerShell Get-Clipboard")?;
        if !out.status.success() {
            bail!("PowerShell Get-Clipboard exited with status {}", out.status);
        }
        Ok(Zeroizing::new(
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("pbpaste")
            .output()
            .context("failed to launch pbpaste")?;
        if !out.status.success() {
            bail!("pbpaste exited with status {}", out.status);
        }
        Ok(Zeroizing::new(
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("wl-paste", &["--no-newline"]),
            ("xclip", &["-o", "-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--output"]),
        ];
        for (cmd, args) in candidates {
            if which::which(cmd).is_ok() {
                let out = Command::new(cmd)
                    .args(*args)
                    .output()
                    .with_context(|| format!("failed to execute {cmd}"))?;
                if out.status.success() {
                    return Ok(Zeroizing::new(
                        String::from_utf8_lossy(&out.stdout).into_owned(),
                    ));
                }
            }
        }
        bail!(
            "no clipboard utility found (`wl-paste`, `xclip`, or `xsel`); use `--from-stdin` or interactive paste instead"
        );
    }
}

fn clear_os_clipboard() -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let status = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Set-Clipboard -Value $null",
            ])
            .status()
            .context("failed to clear Windows clipboard")?;
        if !status.success() {
            bail!("failed to clear clipboard via Set-Clipboard");
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .spawn()
            .context("failed to launch pbcopy")?;
        drop(child.stdin.take());
        let status = child.wait()?;
        if !status.success() {
            bail!("pbcopy exited with status {}", status);
        }
        return Ok(());
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if which::which("wl-copy").is_ok() {
            let status = Command::new("wl-copy").arg("--clear").status()?;
            if status.success() {
                return Ok(());
            }
        }
        if which::which("xclip").is_ok() {
            let mut child = Command::new("xclip")
                .args(["-i", "-selection", "clipboard"])
                .stdin(Stdio::piped())
                .spawn()?;
            drop(child.stdin.take());
            let status = child.wait()?;
            if status.success() {
                return Ok(());
            }
        }
        if which::which("xsel").is_ok() {
            let status = Command::new("xsel")
                .args(["--clipboard", "--clear"])
                .status()?;
            if status.success() {
                return Ok(());
            }
        }
        Ok(())
    }
}
