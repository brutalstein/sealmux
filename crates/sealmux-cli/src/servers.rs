//! `sealmux ssh`: add a server with as few questions as possible, run commands and move files.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use sealmux_core::{
    CredentialKind, CredentialMetadata, CredentialPayload, InjectionPolicy, NewCredential,
    SudoMode, VaultRepository,
};
use sealmux_lifecycle::SshEngine;
use sealmux_lifecycle::ssh::{
    OutputStream, check_login, check_private_key, fetch_host_key, host_key_fingerprint,
    known_host_keys, sh_quote,
};
use sealmux_policy::DlpEngine;
use secrecy::ExposeSecret;
use secrecy::zeroize::Zeroizing;

use crate::paste::{self, Draft};
use crate::paths::resolve_home_dir;

/// Where and as whom to log in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddress {
    /// Host name or IP address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Login user.
    pub user: String,
    /// Key file named in `~/.ssh/config`.
    pub key_file: Option<PathBuf>,
    /// Name to start from. Agents see it, so it is never built from the address.
    pub base_name: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ConfigEntry {
    host_name: Option<String>,
    user: Option<String>,
    port: Option<String>,
    key_files: Vec<String>,
    jump: bool,
    /// A `Host` line names the alias itself, not only a wildcard.
    named: bool,
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let mut reachable = vec![false; t.len() + 1];
    reachable[0] = true;
    for &c in &p {
        let mut next = vec![false; t.len() + 1];
        if c == '*' {
            let mut any = false;
            for (i, slot) in next.iter_mut().enumerate() {
                any |= reachable[i];
                *slot = any;
            }
        } else {
            for i in 0..t.len() {
                next[i + 1] = reachable[i] && (c == '?' || c == t[i]);
            }
        }
        reachable = next;
    }
    reachable[t.len()]
}

/// Read what `ssh` would use for `alias`. The first value of each option wins.
// shortcut: no `Include` and no `Match` blocks, add them when someone's config needs it
fn read_ssh_config(text: &str, alias: &str) -> ConfigEntry {
    let mut entry = ConfigEntry::default();
    let mut applies = true;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else {
            continue;
        };
        let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        let value = value.trim().trim_matches('"');
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                let patterns: Vec<&str> = value.split_whitespace().collect();
                let excluded = patterns
                    .iter()
                    .filter_map(|p| p.strip_prefix('!'))
                    .any(|p| glob_matches(p, alias));
                applies = !excluded && patterns.iter().any(|p| glob_matches(p, alias));
                entry.named |= applies && patterns.contains(&alias);
            }
            "match" => applies = false,
            _ if !applies => {}
            "hostname" => {
                entry.host_name.get_or_insert_with(|| value.to_string());
            }
            "user" => {
                entry.user.get_or_insert_with(|| value.to_string());
            }
            "port" => {
                entry.port.get_or_insert_with(|| value.to_string());
            }
            "identityfile" => entry.key_files.push(value.to_string()),
            "proxyjump" | "proxycommand" => entry.jump |= !value.eq_ignore_ascii_case("none"),
            _ => {}
        }
    }
    entry
}

fn expand_home(path: &str, home: &Path) -> PathBuf {
    path.strip_prefix("~/")
        .or_else(|| path.strip_prefix("~\\"))
        .or_else(|| path.strip_prefix("%d/"))
        .map_or_else(|| PathBuf::from(path), |rest| home.join(rest))
}

fn parse_port(port: &str) -> Result<u16> {
    match port.parse::<u16>() {
        Ok(port) if port > 0 => Ok(port),
        _ => bail!("'{port}' is not a valid port."),
    }
}

/// Split `host`, `host:port`, `[v6]` or `[v6]:port`. A bare IPv6 address has no port.
fn split_host_port(text: &str) -> Result<(String, u16)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            bail!("'{text}' is not a valid address.");
        };
        (host, tail.strip_prefix(':'))
    } else if text.matches(':').count() == 1 {
        text.split_once(':')
            .map_or((text, None), |(h, p)| (h, Some(p)))
    } else {
        (text, None)
    };
    let valid = !host.is_empty()
        && !host.starts_with('-')
        && !host.contains(|c: char| c.is_whitespace() || c.is_control() || "/\\@'\"".contains(c));
    if !valid {
        bail!("'{text}' is not a valid address.");
    }
    Ok((host.to_string(), port.map_or(Ok(22), parse_port)?))
}

/// Understand `user@host[:port]` or an alias from `~/.ssh/config`.
pub fn resolve_address(target: &str) -> Result<ServerAddress> {
    let home = resolve_home_dir();
    let config = std::fs::read_to_string(home.join(".ssh").join("config")).unwrap_or_default();
    resolve_address_in(target, &config, &home)
}

fn resolve_address_in(target: &str, config: &str, home: &Path) -> Result<ServerAddress> {
    let target = target.trim();
    if let Some((user, address)) = target.split_once('@') {
        if user.is_empty() || user.contains(char::is_whitespace) {
            bail!("Write the server as user@host, for example ubuntu@203.0.113.7.");
        }
        let (host, port) = split_host_port(address)?;
        return Ok(ServerAddress {
            host,
            port,
            user: user.to_string(),
            key_file: None,
            base_name: "server".to_string(),
        });
    }
    let entry = read_ssh_config(config, target);
    if target.is_empty() || !entry.named {
        bail!(
            "'{target}' is not in ~/.ssh/config. Write the server as user@host, for example ubuntu@203.0.113.7."
        );
    }
    if entry.jump {
        bail!("'{target}' is reached through a jump host, which SealMux does not support.");
    }
    let Some(user) = entry.user else {
        bail!("~/.ssh/config has no User for '{target}'. Write the server as user@host.");
    };
    let (host, _) = split_host_port(&format!(
        "[{}]",
        entry.host_name.as_deref().unwrap_or(target)
    ))?;
    let key_file = entry
        .key_files
        .iter()
        .map(|f| expand_home(f, home))
        .find(|f| f.is_file());
    // An alias that is an address would show it to agents.
    let is_address = target.contains(['.', ':']);
    Ok(ServerAddress {
        host,
        port: entry.port.as_deref().map_or(Ok(22), parse_port)?,
        user,
        key_file,
        base_name: if is_address { "server" } else { target }.to_string(),
    })
}

/// How the server's identity stands before the owner was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// `~/.ssh/known_hosts` has exactly this key.
    Known(String),
    /// Not seen before.
    New(String),
    /// `known_hosts` holds another key for this server.
    Differs(String),
}

impl Identity {
    /// The key the server presented, as `<type> <base64>`.
    pub fn key(&self) -> &str {
        match self {
            Self::Known(k) | Self::New(k) | Self::Differs(k) => k,
        }
    }
}

/// Ask the server for its key and look it up in `known_hosts`. Nothing secret is sent.
pub async fn identify(host: &str, port: u16) -> Result<Identity> {
    let key = fetch_host_key(host, port).await?;
    let path = resolve_home_dir().join(".ssh").join("known_hosts");
    let known = known_host_keys(&path, host, port);
    Ok(if known.contains(&key) {
        Identity::Known(key)
    } else if known.is_empty() {
        Identity::New(key)
    } else {
        Identity::Differs(key)
    })
}

fn interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

fn ask(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn ask_hidden(prompt: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

/// Get a key the owner accepts. A key from `known_hosts` needs no question.
fn accept_identity(identity: &Identity, expected: Option<&str>) -> Result<String> {
    let key = identity.key().to_string();
    let fingerprint = host_key_fingerprint(&key)?;
    if let Some(expected) = expected {
        if expected.trim() != fingerprint {
            bail!(
                "The server's fingerprint is not the one you gave. Nothing was sent to it. [SMX-E0024]"
            );
        }
        return Ok(key);
    }
    if matches!(identity, Identity::Known(_)) {
        return Ok(key);
    }
    if !interactive() {
        bail!(
            "SealMux does not know this server yet. Run this command in your own terminal to confirm its identity, or pass --fingerprint. [SMX-E0025]"
        );
    }
    if matches!(identity, Identity::Differs(_)) {
        eprintln!(
            "WARNING: ~/.ssh/known_hosts has a different key for this server. Someone may be intercepting the connection."
        );
    }
    eprintln!("Server identity: {fingerprint}");
    if !matches!(
        ask("Is this your server? [y/N]: ")?
            .to_ascii_lowercase()
            .as_str(),
        "y" | "yes" | "e" | "evet"
    ) {
        bail!("Stopped. Nothing was sent to the server.");
    }
    Ok(key)
}

/// Login secret of a new server.
pub enum Login {
    /// Private key and its passphrase.
    Key(Zeroizing<String>, Option<Zeroizing<String>>),
    /// Login password.
    Password(Zeroizing<String>),
}

/// A login pasted without a terminal: a private key, or else a password.
pub fn login_from_text(text: &str) -> Result<Login> {
    let text = Zeroizing::new(text.trim().replace('\r', ""));
    if paste::is_private_key(&text) {
        if check_private_key(&text, None).is_err() {
            bail!(
                "The key could not be read. If it has a passphrase, use `sealmux ssh add` in a terminal."
            );
        }
        return Ok(Login::Key(text, None));
    }
    if text.is_empty() || text.contains('\n') {
        bail!("This is neither a private key nor a password.");
    }
    Ok(Login::Password(text))
}

/// Build the entry. The caller still has to check that it works.
pub fn server_payload(
    address: &ServerAddress,
    login: &Login,
    host_key: &str,
    sudo: SudoMode,
    sudo_password: Option<&str>,
) -> CredentialPayload {
    let (private_key, passphrase, password) = match login {
        Login::Key(key, pass) => (
            // Some servers' tools and parsers want the final line break.
            Some(format!("{}\n", key.trim())),
            pass.as_ref().map(|p| p.as_str().to_string()),
            None,
        ),
        Login::Password(p) => (None, None, Some(p.as_str().to_string())),
    };
    CredentialPayload::SshServer {
        host: address.host.clone(),
        port: address.port,
        username: address.user.clone(),
        private_key,
        passphrase,
        password,
        sudo: if address.user == "root" {
            SudoMode::Off
        } else {
            sudo
        },
        sudo_password: sudo_password.map(str::to_string),
        host_key: Some(host_key.to_string()),
    }
}

/// Store a checked server under a free name.
pub fn store_server(
    vault: &dyn VaultRepository,
    address: &ServerAddress,
    payload: CredentialPayload,
    name: Option<&str>,
    actor: &str,
    tags: Vec<String>,
) -> Result<CredentialMetadata> {
    paste::store(
        vault,
        Draft {
            base: address.base_name.clone(),
            provider_id: None,
            domains: Vec::new(),
            policy: InjectionPolicy::default(),
            payload,
        },
        name,
        tags,
        actor,
    )
}

/// What the owner gave on the command line for a new server.
#[derive(Default)]
pub struct NewServer {
    /// Alias or `user@host`.
    pub target: String,
    /// Handle to use instead of an automatic one.
    pub name: Option<String>,
    /// Private key file.
    pub key_file: Option<PathBuf>,
    /// Key text from a paste. Wins over every other source.
    pub key_text: Option<Zeroizing<String>>,
    /// How to become root. `None` tries without a password first.
    pub sudo: Option<SudoMode>,
    /// Expected `SHA256:…` fingerprint.
    pub fingerprint: Option<String>,
    /// Tags for the new entry.
    pub tags: Vec<String>,
}

/// Where a login came from, for what the owner should hear afterwards.
enum Source {
    File(PathBuf),
    Clipboard,
    Typed,
}

fn find_login(address: &ServerAddress, new: &NewServer) -> Result<(Login, Source)> {
    let mut source = Source::Typed;
    let key = if let Some(text) = &new.key_text {
        Some(text.clone())
    } else if let Some(file) = new.key_file.as_ref().or(address.key_file.as_ref()) {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("Could not read the key file {}", file.display()))?;
        source = Source::File(file.clone());
        Some(Zeroizing::new(text))
    } else {
        // A key that is already on the clipboard is what the owner just copied for this.
        let copied = crate::clipboard::read_clipboard()
            .ok()
            .map(|c| Zeroizing::new(c.expose_secret().to_string()))
            .filter(|text| paste::is_private_key(text));
        if copied.is_some() {
            source = Source::Clipboard;
        }
        copied
    };
    let Some(key) = key else {
        if !interactive() {
            bail!(
                "No key found. Pass --key-file, or run this in your own terminal to type a password."
            );
        }
        let password = ask_hidden(&format!("Password for {} (hidden): ", address.user))?;
        if password.is_empty() {
            bail!("No key or password given. Nothing was stored.");
        }
        return Ok((Login::Password(password), source));
    };
    // Windows copies and editors add carriage returns.
    let key = Zeroizing::new(key.replace('\r', ""));
    if !paste::is_private_key(&key) {
        bail!("This is not a private key. Use the private key file, not the one ending in .pub.");
    }
    if check_private_key(&key, None).is_ok() {
        return Ok((Login::Key(key, None), source));
    }
    if !interactive() {
        bail!("The private key needs a passphrase. Run this in your own terminal.");
    }
    let passphrase = ask_hidden("Passphrase of the key (hidden): ")?;
    check_private_key(&key, Some(&passphrase))?;
    Ok((Login::Key(key, Some(passphrase)), source))
}

/// `sealmux ssh add`: find the login, confirm the server, check that it works, then store it.
pub async fn add_server(
    vault: &dyn VaultRepository,
    new: NewServer,
    quiet: bool,
) -> Result<CredentialMetadata> {
    let address = resolve_address(&new.target)?;
    let (login, source) = find_login(&address, &new)?;
    let identity = identify(&address.host, address.port).await?;
    let host_key = accept_identity(&identity, new.fingerprint.as_deref())?;

    let mut sudo = new.sudo.unwrap_or_default();
    let mut sudo_password = None;
    let payload = loop {
        if sudo == SudoMode::Password && address.user != "root" && sudo_password.is_none() {
            if !interactive() {
                bail!("The sudo password can only be typed in your own terminal.");
            }
            sudo_password = Some(ask_hidden("sudo password (hidden): ")?);
        }
        let payload = server_payload(
            &address,
            &login,
            &host_key,
            sudo,
            sudo_password.as_ref().map(|p| p.as_str()),
        );
        match check_login(&payload).await {
            Ok(()) => break payload,
            // Ask for the password only when the owner did not choose a mode.
            Err(e)
                if sudo == SudoMode::Passwordless
                    && new.sudo.is_none()
                    && interactive()
                    && e.to_string().contains("SMX-E0028") =>
            {
                eprintln!("Root access on this server needs the sudo password.");
                let answer = ask_hidden("sudo password (hidden, empty = no root access): ")?;
                if answer.is_empty() {
                    sudo = SudoMode::Off;
                } else {
                    sudo = SudoMode::Password;
                    sudo_password = Some(answer);
                }
            }
            Err(e) => return Err(e.into()),
        }
    };

    let meta = store_server(
        vault,
        &address,
        payload,
        new.name.as_deref(),
        "cli",
        new.tags,
    )?;
    if matches!(source, Source::Clipboard) {
        let _ = crate::clipboard::clear_clipboard();
    }
    if !quiet {
        println!("Saved server '{}'. Login checked.", meta.handle);
        if let Source::File(file) = source {
            println!(
                "The key file {} still exists. An agent that can run commands on this computer can read it. Delete it if you keep a copy elsewhere.",
                file.display()
            );
        }
    }
    Ok(meta)
}

/// `sealmux test` for a server: log in, and let the owner confirm a new or changed identity.
pub async fn verify_server(vault: &dyn VaultRepository, handle: &str) -> Result<()> {
    let Some(cred) = vault.get_credential_by_handle(handle)? else {
        bail!("Credential handle `{handle}` does not exist in this vault.");
    };
    let mut payload = cred.payload().clone();
    let unconfirmed = match check_login(&payload).await {
        Ok(()) => return Ok(()),
        Err(e) => {
            let text = e.to_string();
            if !text.contains("SMX-E0024") && !text.contains("SMX-E0025") {
                return Err(e.into());
            }
            text.contains("SMX-E0025")
        }
    };
    let CredentialPayload::SshServer {
        host,
        port,
        host_key,
        ..
    } = &mut payload
    else {
        bail!("'{handle}' is not a server.");
    };
    let mut identity = identify(host, *port).await?;
    if !unconfirmed {
        // A changed key always needs the owner, also when `known_hosts` has it.
        eprintln!("WARNING: the server presents another identity than the one you confirmed.");
        identity = Identity::Differs(identity.key().to_string());
    }
    *host_key = Some(accept_identity(&identity, None)?);
    check_login(&payload).await?;
    vault.upsert_credential(NewCredential {
        handle: cred.meta.handle.clone(),
        allowed_domains: cred.meta.allowed_domains.clone(),
        injection_policy: cred.meta.injection_policy.clone(),
        tags: cred.meta.tags.clone(),
        provider_id: cred.meta.provider_id.clone(),
        account_label: cred.meta.account_label.clone(),
        payload,
    })?;
    Ok(())
}

fn engine(vault: Arc<dyn VaultRepository>, handle: &str) -> Result<(SshEngine, DlpEngine)> {
    if vault.get_kill_switch()? {
        bail!("SEALMUX_KILL_SWITCH_ACTIVE: run `sealmux resume` first.");
    }
    match vault.get_credential_by_handle(handle)? {
        Some(c) if c.meta.kind == CredentialKind::SshServer => {}
        Some(_) => bail!("'{handle}' is not a server. See `sealmux list`."),
        None => bail!("Credential handle `{handle}` does not exist in this vault."),
    }
    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref())?;
    Ok((SshEngine::new(vault, dlp.clone()), dlp))
}

/// `sealmux ssh exec`: run one command and show its masked output. Returns the remote exit code.
pub async fn exec(
    vault: Arc<dyn VaultRepository>,
    handle: &str,
    command: &str,
    forward_stdin: bool,
) -> Result<u32> {
    let (engine, dlp) = engine(vault, handle)?;
    let streams = Mutex::new((dlp.stream_scrubber(), dlp.stream_scrubber()));
    let mut show = |stream: OutputStream, chunk: &[u8]| -> io::Result<()> {
        let mut streams = streams
            .lock()
            .map_err(|_| io::Error::other("output lock"))?;
        match stream {
            OutputStream::Stdout => {
                let mut out = io::stdout().lock();
                out.write_all(&streams.0.push(chunk).0)?;
                out.flush()
            }
            OutputStream::Stderr => io::stderr().write_all(&streams.1.push(chunk).0),
        }
    };
    let end = if forward_stdin {
        engine
            .transfer("cli", handle, command, tokio::io::stdin(), &mut show)
            .await
    } else {
        engine
            .transfer("cli", handle, command, tokio::io::empty(), &mut show)
            .await
    }?;
    let (mut out, mut err) = streams
        .into_inner()
        .map_err(|_| io::Error::other("output lock"))?;
    io::stdout().write_all(&out.finish().0)?;
    io::stderr().write_all(&err.finish().0)?;
    io::stdout().flush()?;
    end.exit_code
        .context("The connection closed before the command finished.")
}

/// `sealmux ssh put`: copy a local file to the server, as root when the entry allows it.
pub async fn put(
    vault: Arc<dyn VaultRepository>,
    handle: &str,
    local: &Path,
    remote: &str,
) -> Result<u64> {
    let (engine, _) = engine(vault, handle)?;
    let file = tokio::fs::File::open(local)
        .await
        .with_context(|| format!("Could not open {}", local.display()))?;
    let meta = file.metadata().await?;
    if !meta.is_file() {
        bail!("{} is not a file.", local.display());
    }
    let mut stderr = Vec::new();
    let command = format!("cat > {}", sh_quote(remote));
    let end = engine
        .transfer("cli", handle, &command, file, &mut |stream, chunk| {
            if stream == OutputStream::Stderr && stderr.len() < 2000 {
                stderr.extend_from_slice(chunk);
            }
            Ok(())
        })
        .await?;
    if end.exit_code != Some(0) {
        bail!("Upload failed: {}", String::from_utf8_lossy(&stderr).trim());
    }
    Ok(meta.len())
}

/// `sealmux ssh get`: copy a server file here. An existing local file is kept unless `force`.
pub async fn get(
    vault: Arc<dyn VaultRepository>,
    handle: &str,
    remote: &str,
    local: &Path,
    force: bool,
) -> Result<u64> {
    let (engine, _) = engine(vault, handle)?;
    if local.is_dir() {
        bail!("{} is a folder. Give a file name.", local.display());
    }
    if local.exists() && !force {
        bail!(
            "{} already exists. Use --force to replace it.",
            local.display()
        );
    }
    // A broken download must not leave half a file under the final name.
    let mut part = local.as_os_str().to_owned();
    part.push(format!(".{}.part", uuid::Uuid::new_v4().simple()));
    let part = PathBuf::from(part);
    let mut file = std::fs::File::create_new(&part)
        .with_context(|| format!("Could not write to {}", part.display()))?;

    let (mut size, mut stderr) = (0_u64, Vec::new());
    let command = format!("cat -- {}", sh_quote(remote));
    let result = engine
        .transfer(
            "cli",
            handle,
            &command,
            tokio::io::empty(),
            &mut |stream, chunk| {
                if stream == OutputStream::Stdout {
                    size += chunk.len() as u64;
                    file.write_all(chunk)?;
                } else if stderr.len() < 2000 {
                    stderr.extend_from_slice(chunk);
                }
                Ok(())
            },
        )
        .await;
    let saved = match result {
        Ok(end) if end.exit_code == Some(0) => file
            .sync_all()
            .and_then(|()| {
                drop(file);
                std::fs::rename(&part, local)
            })
            .with_context(|| format!("Could not write {}", local.display())),
        Ok(_) => Err(anyhow::anyhow!(
            "Download failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        )),
        Err(e) => Err(e.into()),
    };
    if saved.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    saved.map(|()| size)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "\
# servers
Host web-*  !web-old
  User deploy
Host web-1
  HostName 203.0.113.7
  Port=2222
  User ignored
  IdentityFile \"~/.ssh/web.key\"
Host jump
  HostName 203.0.113.8
  User a
  ProxyJump bastion
Host 203.0.113.9
  User ubuntu
Match host x
  User never
Host *
  IdentityFile ~/.ssh/missing
";

    #[test]
    fn reads_an_alias_like_ssh_does() {
        let home = tempfile::tempdir().expect("home");
        std::fs::create_dir(home.path().join(".ssh")).expect("dir");
        let key = home.path().join(".ssh").join("web.key");
        std::fs::write(&key, "k").expect("key");

        let got = resolve_address_in("web-1", CONFIG, home.path()).expect("alias");
        assert_eq!(
            got,
            ServerAddress {
                host: "203.0.113.7".to_string(),
                port: 2222,
                user: "deploy".to_string(),
                key_file: Some(key),
                base_name: "web-1".to_string(),
            }
        );
        // Only a wildcard matches, so this is a typing error, not a server.
        assert!(resolve_address_in("web-2", CONFIG, home.path()).is_err());
        assert!(resolve_address_in("jump", CONFIG, home.path()).is_err());
        let by_ip = resolve_address_in("203.0.113.9", CONFIG, home.path()).expect("ip alias");
        assert_eq!(by_ip.base_name, "server");
    }

    #[test]
    fn reads_user_at_host() {
        let parse = |t: &str| resolve_address_in(t, "", Path::new("/home/x"));
        let got = parse("ubuntu@203.0.113.7").expect("plain");
        assert_eq!((got.host.as_str(), got.port), ("203.0.113.7", 22));
        assert_eq!(got.base_name, "server");
        let got = parse("root@[2001:db8::1]:2200").expect("v6");
        assert_eq!((got.host.as_str(), got.port), ("2001:db8::1", 2200));
        assert_eq!(parse("root@2001:db8::1").expect("bare v6").port, 22);
        for bad in [
            "",
            "host",
            "@host",
            "a@",
            "a@-oProxy",
            "a@b c",
            "a@h:0",
            "a@h:x",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_servers_are_refused_without_a_terminal() {
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
        let fingerprint = host_key_fingerprint(key).expect("fingerprint");
        let new = Identity::New(key.to_string());
        assert!(accept_identity(&new, Some("SHA256:other")).is_err());
        assert_eq!(
            accept_identity(&new, Some(&fingerprint)).expect("given"),
            key
        );
        assert!(accept_identity(&Identity::Known(key.to_string()), None).is_ok());
    }
}
