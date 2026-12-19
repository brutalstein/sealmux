//! SSH client for `ssh_server` credentials: pinned server identity, root through `sudo`,
//! secrets passed over the encrypted channel's input, masked output and an audit entry per command.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{
    Algorithm, HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate, decode_secret_key,
};
use russh::{ChannelMsg, Disconnect, Preferred};
use sealmux_core::{
    ApprovalTier, AuditDecision, CredentialMetadata, CredentialPayload, NewAuditEvent, SudoMode,
    VaultRepository,
};
use sealmux_policy::{DlpEngine, DlpScrubber, DlpStream, ScrubReport, extract_placeholders};
use secrecy::ExposeSecret;
use tokio::io::AsyncRead;
use zeroize::Zeroizing;

use crate::error::{LifecycleError, Result};

/// Longest a single command may run.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(600);
/// Largest `stdin` accepted from an agent.
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const AUDIT_COMMAND_CHARS: usize = 500;

/// Receives output chunks of a remote command.
pub type OutputSink<'a> = dyn FnMut(OutputStream, &[u8]) -> std::io::Result<()> + Send + 'a;

fn ssh_err(message: impl Into<String>) -> LifecycleError {
    LifecycleError::Ssh(message.into())
}

/// Connection data borrowed from an `ssh_server` payload.
struct Target<'a> {
    host: &'a str,
    port: u16,
    username: &'a str,
    private_key: Option<&'a str>,
    passphrase: Option<&'a str>,
    password: Option<&'a str>,
    sudo: SudoMode,
    sudo_password: Option<&'a str>,
    host_key: Option<&'a str>,
}

impl<'a> Target<'a> {
    fn new(payload: &'a CredentialPayload) -> Result<Self> {
        let CredentialPayload::SshServer {
            host,
            port,
            username,
            private_key,
            passphrase,
            password,
            sudo,
            sudo_password,
            host_key,
        } = payload
        else {
            return Err(ssh_err(format!(
                "this entry is '{}', expected ssh_server",
                payload.kind()
            )));
        };
        Ok(Self {
            host,
            port: *port,
            username,
            private_key: private_key.as_deref(),
            passphrase: passphrase.as_deref(),
            password: password.as_deref(),
            sudo: *sudo,
            sudo_password: sudo_password.as_deref(),
            host_key: host_key.as_deref(),
        })
    }

    /// The `sudo` mode to use, or `None` when the command runs as the login user.
    fn root_mode(&self, as_root: Option<bool>) -> Option<SudoMode> {
        (self.sudo != SudoMode::Off && self.username != "root" && as_root.unwrap_or(true))
            .then_some(self.sudo)
    }
}

/// Compares the presented server key with the pinned one and remembers what it saw.
struct HostKeyCheck {
    pinned: Option<PublicKey>,
    seen: Arc<Mutex<Option<PublicKey>>>,
}

impl client::Handler for HostKeyCheck {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
            return Ok(false);
        };
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(key.clone());
        }
        Ok(self
            .pinned
            .as_ref()
            .is_some_and(|pinned| pinned.key_data() == key.key_data()))
    }
}

fn parse_host_key(stored: &str) -> Result<PublicKey> {
    PublicKey::from_openssh(stored).map_err(|_| ssh_err("the stored server identity is unreadable"))
}

/// SHA-256 fingerprint as `ssh` prints it (`SHA256:…`).
pub fn host_key_fingerprint(host_key: &str) -> Result<String> {
    Ok(parse_host_key(host_key)?
        .fingerprint(HashAlg::Sha256)
        .to_string())
}

/// Keys recorded for this server in an OpenSSH `known_hosts` file, as `<type> <base64>`.
pub fn known_host_keys(path: &std::path::Path, host: &str, port: u16) -> Vec<String> {
    russh::keys::known_hosts::known_host_keys_path(host, port, path)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(_, key)| plain_host_key(key))
        .collect()
}

fn plain_host_key(mut key: PublicKey) -> Option<String> {
    key.set_comment("");
    key.to_openssh().ok()
}

/// Check that a private key can be read, so a bad paste fails before it is stored.
pub fn check_private_key(key: &str, passphrase: Option<&str>) -> Result<()> {
    decode_secret_key(key, passphrase)
        .map(|_| ())
        .map_err(|_| ssh_err("the private key could not be read; check its format and passphrase"))
}

fn same_key_type(a: &Algorithm, b: &Algorithm) -> bool {
    matches!((a, b), (Algorithm::Rsa { .. }, Algorithm::Rsa { .. })) || a == b
}

/// Connect up to the identity check. Also returns the key the server presented.
async fn open(
    host: &str,
    port: u16,
    pinned: Option<PublicKey>,
) -> (
    std::result::Result<Handle<HostKeyCheck>, russh::Error>,
    Option<PublicKey>,
) {
    let mut config = client::Config::default();
    if let Some(key) = &pinned {
        // Ask for the key type we pinned; the server may own several.
        let wanted: Vec<Algorithm> = Preferred::default()
            .key
            .iter()
            .filter(|a| same_key_type(a, &key.algorithm()))
            .cloned()
            .collect();
        config.preferred.key = Cow::Owned(wanted);
    }
    let seen = Arc::new(Mutex::new(None));
    let check = HostKeyCheck {
        pinned,
        seen: Arc::clone(&seen),
    };
    let result = client::connect(Arc::new(config), (host, port), check).await;
    let seen = seen.lock().ok().and_then(|mut s| s.take());
    (result, seen)
}

/// Read the key a server presents, without logging in. Returns `<type> <base64>`.
pub async fn fetch_host_key(host: &str, port: u16) -> Result<String> {
    let (result, seen) = tokio::time::timeout(HANDSHAKE_TIMEOUT, open(host, port, None))
        .await
        .map_err(|_| ssh_err("the server did not answer in time"))?;
    match (seen.and_then(plain_host_key), result) {
        (Some(key), _) => Ok(key),
        (None, Err(e)) => Err(ssh_err(format!("could not connect: {e}"))),
        (None, Ok(_)) => Err(ssh_err("the server presented no identity")),
    }
}

/// Connect and log in. Sends nothing secret to a server whose identity is not the pinned one.
async fn login(target: &Target<'_>) -> Result<Handle<HostKeyCheck>> {
    let pinned = parse_host_key(target.host_key.ok_or_else(|| {
        ssh_err("the server identity is not confirmed yet; run `sealmux test <handle>` in a terminal [SMX-E0025]")
    })?)?;
    let (result, seen) = open(target.host, target.port, Some(pinned.clone())).await;
    let mut session = result.map_err(|e| {
        // A server that replaced its key with another type fails during negotiation.
        let changed = seen
            .as_ref()
            .is_some_and(|k| k.key_data() != pinned.key_data())
            || matches!(
                e,
                russh::Error::NoCommonAlgo {
                    kind: russh::AlgorithmKind::Key,
                    ..
                }
            );
        if changed {
            ssh_err("the server identity changed since it was confirmed, so nothing was sent [SMX-E0024]")
        } else {
            ssh_err(format!("could not connect: {e}"))
        }
    })?;

    let auth = if let Some(key) = target.private_key {
        let key = decode_secret_key(key, target.passphrase)
            .map_err(|_| ssh_err("the stored private key could not be read"))?;
        let hash = session
            .best_supported_rsa_hash()
            .await
            .map_err(|e| ssh_err(format!("login failed: {e}")))?
            .flatten();
        session
            .authenticate_publickey(
                target.username,
                PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            )
            .await
    } else if let Some(password) = target.password {
        session
            .authenticate_password(target.username, password)
            .await
    } else {
        return Err(ssh_err("this entry has neither a key nor a password"));
    }
    .map_err(|e| ssh_err(format!("login failed: {e}")))?;

    if !auth.success() {
        return Err(ssh_err(
            "the server rejected the stored login; check the user name and key [SMX-E0026]",
        ));
    }
    Ok(session)
}

/// Quote text for a POSIX shell.
pub fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Build the remote command and the input lines it consumes before the caller's own input.
///
/// `sudo` may or may not read its password. The nonce line marks where the caller's data starts, so
/// a password that `sudo` did not need is dropped instead of reaching the command.
fn wrap_command(
    command: &str,
    root: Option<SudoMode>,
    sudo_password: Option<&str>,
    env: &[(String, Zeroizing<String>)],
) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let mut input = Zeroizing::new(Vec::new());
    let needs_password = root == Some(SudoMode::Password);
    if root.is_none() && env.is_empty() {
        return Ok((command.to_string(), input));
    }

    let mut script = String::new();
    if needs_password || !env.is_empty() {
        if needs_password {
            let password = sudo_password
                .filter(|p| !p.contains(['\n', '\0']))
                .ok_or_else(|| ssh_err("this entry needs a sudo password but has none"))?;
            input.extend_from_slice(password.as_bytes());
            input.push(b'\n');
        }
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        input.extend_from_slice(nonce.as_bytes());
        input.push(b'\n');
        script.push_str(&format!(
            "while :; do IFS= read -r SMX_LINE || exit 97; [ \"$SMX_LINE\" = {nonce} ] && break; done; unset SMX_LINE\n"
        ));
        for (name, value) in env {
            script.push_str(&format!("IFS= read -r {name}; export {name}\n"));
            input.extend_from_slice(value.as_bytes());
            input.push(b'\n');
        }
    }
    script.push_str(command);

    let shell = format!("sh -c {}", sh_quote(&script));
    let remote = match root {
        None | Some(SudoMode::Off) => shell,
        Some(SudoMode::Passwordless) => format!("sudo -n -- {shell}"),
        Some(SudoMode::Password) => format!("sudo -k -S -p '' -- {shell}"),
    };
    Ok((remote, input))
}

/// Which output of the remote command a chunk belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// How a remote command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandEnd {
    /// Exit code, if the server reported one.
    pub exit_code: Option<u32>,
    /// SealMux stopped waiting. The remote command may still be running.
    pub timed_out: bool,
}

async fn run_remote(
    target: &Target<'_>,
    remote: String,
    preamble: &[u8],
    mut stdin: impl AsyncRead + Unpin,
    timeout: Duration,
    on_output: &mut OutputSink<'_>,
) -> Result<CommandEnd> {
    let session = tokio::time::timeout(HANDSHAKE_TIMEOUT, login(target))
        .await
        .map_err(|_| ssh_err("the server did not answer in time"))??;
    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| ssh_err(format!("could not start a command: {e}")))?;
    channel
        .exec(true, remote)
        .await
        .map_err(|e| ssh_err(format!("could not start a command: {e}")))?;
    let (mut output, input) = channel.split();

    let feed = async {
        // A command may exit without reading its input, so write errors are not failures.
        if !preamble.is_empty() && input.data_bytes(preamble.to_vec()).await.is_err() {
            return Ok(());
        }
        let mut read_error = None;
        let mut source = ErrorTap {
            inner: &mut stdin,
            error: &mut read_error,
        };
        if input.data(&mut source).await.is_ok() {
            let _ = input.eof().await;
        }
        read_error.map_or(Ok(()), Err)
    };
    tokio::pin!(feed);
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    let mut fed = false;
    let mut end = CommandEnd {
        exit_code: None,
        timed_out: false,
    };
    loop {
        tokio::select! {
            sent = &mut feed, if !fed => {
                // Losing the local source halfway must not look like a finished upload.
                sent?;
                fed = true;
            }
            () = &mut deadline => {
                end.timed_out = true;
                break;
            }
            msg = output.wait() => match msg {
                Some(ChannelMsg::Data { data }) => on_output(OutputStream::Stdout, &data)?,
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    on_output(OutputStream::Stderr, &data)?;
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => end.exit_code = Some(exit_status),
                Some(ChannelMsg::Failure) => {
                    return Err(ssh_err("the server refused to run commands"));
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
    }
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;
    Ok(end)
}

/// Keeps a read error, which the channel writer would report as its own.
struct ErrorTap<'a, R> {
    inner: &'a mut R,
    error: &'a mut Option<std::io::Error>,
}

impl<R: AsyncRead + Unpin> AsyncRead for ErrorTap<'_, R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let polled = std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Err(e)) = &polled {
            *self.error = Some(std::io::Error::new(e.kind(), e.to_string()));
        }
        polled
    }
}

/// One command for [`SshEngine::exec`].
pub struct SshCommand {
    /// Shell command line.
    pub command: String,
    /// Bytes for the command's standard input.
    pub stdin: Vec<u8>,
    /// Environment variable name to `{{smx:record.field}}`.
    pub secret_env: BTreeMap<String, String>,
    /// Run as root. Defaults to yes when the entry allows `sudo`.
    pub as_root: Option<bool>,
    /// How long to wait, at most [`MAX_TIMEOUT`].
    pub timeout: Duration,
    /// Keep at most this many bytes of each output stream.
    pub max_output_bytes: usize,
}

/// Masked result of [`SshEngine::exec`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct SshOutput {
    /// Exit code, if the server reported one.
    pub exit_code: Option<u32>,
    /// Masked standard output.
    pub stdout: String,
    /// Masked standard error.
    pub stderr: String,
    /// Output beyond the limit was dropped.
    pub truncated: bool,
    /// SealMux stopped waiting. The remote command may still be running.
    pub timed_out: bool,
}

struct MaskedOutput {
    stream: DlpStream,
    bytes: Vec<u8>,
    limit: usize,
    redactions: usize,
    truncated: bool,
}

impl MaskedOutput {
    fn new(dlp: &DlpEngine, limit: usize) -> Self {
        Self {
            stream: dlp.stream_scrubber(),
            bytes: Vec::new(),
            limit,
            redactions: 0,
            truncated: false,
        }
    }

    fn keep(&mut self, (bytes, report): (Vec<u8>, ScrubReport)) {
        self.redactions += report.total_redactions;
        let room = self.limit.saturating_sub(self.bytes.len()).min(bytes.len());
        self.truncated |= room < bytes.len();
        self.bytes.extend_from_slice(&bytes[..room]);
    }

    fn push(&mut self, chunk: &[u8]) {
        let scrubbed = self.stream.push(chunk);
        self.keep(scrubbed);
    }

    fn finish(&mut self, host: &str, handle: &str) -> String {
        let scrubbed = self.stream.finish();
        self.keep(scrubbed);
        String::from_utf8_lossy(&self.bytes).replace(host, &format!("[SEALMUX_REDACTED:{handle}]"))
    }
}

/// Runs commands on stored servers for agents and for the owner's CLI.
#[derive(Clone)]
pub struct SshEngine {
    vault: Arc<dyn VaultRepository>,
    dlp: DlpEngine,
}

impl SshEngine {
    /// Construct an engine over the vault and its masking table.
    pub fn new(vault: Arc<dyn VaultRepository>, dlp: DlpEngine) -> Self {
        Self { vault, dlp }
    }

    fn audit(
        &self,
        actor: &str,
        action: &str,
        handle: &str,
        host: &str,
        decision: AuditDecision,
        reason: String,
    ) -> Result<()> {
        self.vault.append_audit(NewAuditEvent {
            agent_name: actor.to_string(),
            action: action.to_string(),
            handle: Some(handle.to_string()),
            target_host: Some(host.to_string()),
            decision,
            reason,
        })?;
        Ok(())
    }

    fn resolve_env(
        &self,
        server: &CredentialMetadata,
        secret_env: &BTreeMap<String, String>,
    ) -> Result<Vec<(String, Zeroizing<String>)>> {
        let mut out = Vec::with_capacity(secret_env.len());
        for (name, value) in secret_env {
            let valid_name = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !valid_name {
                return Err(ssh_err(format!(
                    "'{name}' is not a valid environment variable name"
                )));
            }
            let refs = extract_placeholders(value);
            let reference = match refs.as_slice() {
                [only] if only.raw_token == value.trim() => only,
                _ => {
                    return Err(ssh_err(format!(
                        "secret_env '{name}' must be exactly one {{{{smx:handle.field}}}} placeholder"
                    )));
                }
            };
            let cred = self
                .vault
                .get_credential_by_handle(&reference.handle)?
                .ok_or_else(|| {
                    LifecycleError::NotFound(format!("handle '{}' not found", reference.handle))
                })?;
            let policy = &cred.meta.injection_policy;
            if policy.approval_tier == ApprovalTier::Block
                || !policy.allowed_servers.iter().any(|id| id == &server.id)
            {
                return Err(LifecycleError::PolicyDenied(format!(
                    "'{}' may not be used on server '{}'; ask for it with smx_request_access [SMX-E0027]",
                    reference.handle, server.handle
                )));
            }
            let secret = cred
                .payload()
                .resolve_field(reference.field.as_deref())
                .ok_or_else(|| {
                    LifecycleError::NotFound(format!("{} has no such field", reference.raw_token))
                })?;
            if secret.expose_secret().contains(['\n', '\0']) {
                return Err(ssh_err(format!(
                    "the value for '{name}' has several lines and cannot be an environment variable"
                )));
            }
            out.push((
                name.clone(),
                Zeroizing::new(secret.expose_secret().to_string()),
            ));
        }
        Ok(out)
    }

    fn prepare(
        &self,
        server: &CredentialMetadata,
        target: &Target<'_>,
        cmd: &SshCommand,
    ) -> Result<(String, Zeroizing<Vec<u8>>)> {
        if server.injection_policy.approval_tier == ApprovalTier::Block {
            return Err(LifecycleError::PolicyDenied(format!(
                "handle '{}' has approval_tier=block",
                server.handle
            )));
        }
        if cmd.command.trim().is_empty() || cmd.command.contains('\0') {
            return Err(ssh_err("the command is empty or not valid text"));
        }
        if !extract_placeholders(&cmd.command).is_empty() {
            return Err(ssh_err(
                "placeholders do not work inside `command`; pass the value with `secret_env`",
            ));
        }
        for bytes in [cmd.command.as_bytes(), cmd.stdin.as_slice()] {
            if self
                .dlp
                .scan_outbound(bytes, &HashSet::new())
                .was_scrubbed()
            {
                return Err(LifecycleError::PolicyDenied(
                    "the command or its input contains a vault secret".to_string(),
                ));
            }
        }
        let env = self.resolve_env(server, &cmd.secret_env)?;
        wrap_command(
            &cmd.command,
            target.root_mode(cmd.as_root),
            target.sudo_password,
            &env,
        )
    }

    /// Run one command. Output is masked, and the command is audited before it starts.
    pub async fn exec(&self, actor: &str, handle: &str, cmd: SshCommand) -> Result<SshOutput> {
        let cred = self
            .vault
            .get_credential_by_handle(handle)?
            .ok_or_else(|| LifecycleError::NotFound(format!("handle '{handle}' not found")))?;
        let target = Target::new(cred.payload())?;
        let host = target.host;

        let (remote, preamble) = match self.prepare(&cred.meta, &target, &cmd) {
            Ok(prepared) => prepared,
            Err(e) => {
                self.audit(
                    actor,
                    "ssh_exec",
                    handle,
                    host,
                    AuditDecision::Deny,
                    e.to_string(),
                )?;
                return Err(e);
            }
        };

        // The command holds no vault secret: `prepare` refused that.
        let shown: String = cmd.command.chars().take(AUDIT_COMMAND_CHARS).collect();
        let secrets: Vec<&str> = cmd.secret_env.values().map(String::as_str).collect();
        self.audit(
            actor,
            "ssh_exec",
            handle,
            host,
            AuditDecision::Allow,
            format!(
                "root={} stdin={}B secrets={secrets:?} command: {shown}",
                target.username == "root" || target.root_mode(cmd.as_root).is_some(),
                cmd.stdin.len(),
            ),
        )?;

        let mut stdout = MaskedOutput::new(&self.dlp, cmd.max_output_bytes);
        let mut stderr = MaskedOutput::new(&self.dlp, cmd.max_output_bytes);
        let result = run_remote(
            &target,
            remote,
            &preamble,
            cmd.stdin.as_slice(),
            cmd.timeout.min(MAX_TIMEOUT),
            &mut |stream, chunk| {
                match stream {
                    OutputStream::Stdout => stdout.push(chunk),
                    OutputStream::Stderr => stderr.push(chunk),
                }
                Ok(())
            },
        )
        .await;

        let end = match result {
            Ok(end) => end,
            Err(e) => {
                let reason = e.to_string();
                let _ = self.audit(
                    actor,
                    "ssh_exec_end",
                    handle,
                    host,
                    AuditDecision::Deny,
                    reason,
                );
                return Err(e);
            }
        };
        let out = SshOutput {
            exit_code: end.exit_code,
            stdout: stdout.finish(host, handle),
            stderr: stderr.finish(host, handle),
            truncated: stdout.truncated || stderr.truncated,
            timed_out: end.timed_out,
        };
        let redactions = stdout.redactions + stderr.redactions;
        let _ = self.audit(
            actor,
            "ssh_exec_end",
            handle,
            host,
            if redactions > 0 {
                AuditDecision::Scrubbed
            } else {
                AuditDecision::Allow
            },
            format!(
                "exit={:?} timed_out={} scrubbed={redactions}",
                out.exit_code, out.timed_out
            ),
        );
        Ok(out)
    }

    /// Run a file transfer command for the owner. Bytes are passed through unchanged.
    pub async fn transfer(
        &self,
        actor: &str,
        handle: &str,
        command: &str,
        stdin: impl AsyncRead + Unpin,
        on_output: &mut OutputSink<'_>,
    ) -> Result<CommandEnd> {
        let cred = self
            .vault
            .get_credential_by_handle(handle)?
            .ok_or_else(|| LifecycleError::NotFound(format!("handle '{handle}' not found")))?;
        let target = Target::new(cred.payload())?;
        let (remote, preamble) =
            wrap_command(command, target.root_mode(None), target.sudo_password, &[])?;
        self.audit(
            actor,
            "ssh_transfer",
            handle,
            target.host,
            AuditDecision::Allow,
            self.dlp
                .scrub_text(command)
                .0
                .chars()
                .take(AUDIT_COMMAND_CHARS)
                .collect(),
        )?;
        // A day is enough for any transfer and still ends a connection that hangs.
        let limit = Duration::from_secs(24 * 60 * 60);
        run_remote(&target, remote, &preamble, stdin, limit, on_output).await
    }
}

/// Log in with an entry that may not be stored yet and check that commands (and `sudo`) work.
pub async fn check_login(payload: &CredentialPayload) -> Result<()> {
    let target = Target::new(payload)?;
    let root = target.root_mode(None);
    let (remote, preamble) = wrap_command("true", root, target.sudo_password, &[])?;
    let mut stderr = Vec::new();
    let end = run_remote(
        &target,
        remote,
        &preamble,
        tokio::io::empty(),
        HANDSHAKE_TIMEOUT,
        &mut |stream, chunk| {
            if stream == OutputStream::Stderr && stderr.len() < 400 {
                stderr.extend_from_slice(chunk);
            }
            Ok(())
        },
    )
    .await?;
    if end.exit_code == Some(0) {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&stderr).trim().to_string();
    Err(ssh_err(if root.is_some() {
        format!("login works, but root access through sudo does not: {detail} [SMX-E0028]")
    } else {
        format!("login works, but a test command failed: {detail}")
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, Zeroizing<String>)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), Zeroizing::new((*v).to_string())))
            .collect()
    }

    #[test]
    fn plain_commands_are_sent_unchanged() {
        let (remote, input) = wrap_command("echo 'a b' | wc -c", None, None, &[]).expect("wrap");
        assert_eq!(remote, "echo 'a b' | wc -c");
        assert!(input.is_empty());
    }

    #[test]
    fn secrets_travel_in_the_input_and_never_in_the_command() {
        let (remote, input) = wrap_command(
            "psql",
            Some(SudoMode::Password),
            Some("sudo-pass-123"),
            &env(&[("PGPASSWORD", "db-pass-456")]),
        )
        .expect("wrap");
        assert!(remote.starts_with("sudo -k -S -p '' -- sh -c "));
        assert!(!remote.contains("sudo-pass-123") && !remote.contains("db-pass-456"));
        let input = String::from_utf8(input.to_vec()).expect("utf8");
        let lines: Vec<&str> = input.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!((lines[0], lines[2]), ("sudo-pass-123", "db-pass-456"));
        assert!(remote.contains(lines[1]));
    }

    #[test]
    fn a_missing_sudo_password_is_an_error() {
        assert!(wrap_command("id", Some(SudoMode::Password), None, &[]).is_err());
    }

    /// `sudo` reads the password only sometimes. Run the wrapper with stand-ins for both cases.
    #[cfg(unix)]
    #[test]
    fn the_sudo_password_never_reaches_the_command() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        for sudo_body in [
            // Asks for the password.
            "IFS= read -r pass; shift 5; exec \"$@\"",
            // NOPASSWD: never reads it.
            "shift 5; exec \"$@\"",
        ] {
            let dir = tempfile::tempdir().expect("dir");
            let sudo = dir.path().join("sudo");
            std::fs::write(&sudo, format!("#!/bin/sh\n{sudo_body}\n")).expect("sudo");
            std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).expect("mode");

            let (remote, input) = wrap_command(
                "printf '%s|' \"$TOKEN\"; cat",
                Some(SudoMode::Password),
                Some("sudo-pass-123"),
                &env(&[("TOKEN", "it's $HOME")]),
            )
            .expect("wrap");
            let mut child = std::process::Command::new("sh")
                .arg("-c")
                .arg(&remote)
                .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("spawn");
            let mut stdin = child.stdin.take().expect("stdin");
            stdin.write_all(&input).expect("preamble");
            stdin.write_all(b"user data\n").expect("data");
            drop(stdin);
            let out = child.wait_with_output().expect("run");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "it's $HOME|user data\n"
            );
        }
    }
}
