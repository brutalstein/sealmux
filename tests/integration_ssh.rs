//! `SshEngine` against an in-process SSH server: login, pinned identity, masking, limits and policy.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use sealmux_core::{
    ApprovalTier, AuditQuery, CredentialPayload, InjectionPolicy, MasterKey, NewCredential,
    SqliteVault, SudoMode, VaultRepository,
};
use sealmux_lifecycle::ssh::{check_login, fetch_host_key};
use sealmux_lifecycle::{SshCommand, SshEngine};
use sealmux_policy::DlpEngine;
use tokio::net::TcpListener;

const PASSWORD: &str = "server-login-password-1";
const DB_PASSWORD: &str = "database-password-77";

#[derive(Default)]
struct Seen {
    logins: usize,
    commands: Vec<String>,
    stdin: Vec<u8>,
}

/// Answers every command with `reply` once its input ends. `sleep` never ends.
#[derive(Clone)]
struct TestServer {
    seen: Arc<Mutex<Seen>>,
    reply: Arc<Vec<u8>>,
    client_key: Option<russh::keys::PublicKey>,
    exit_code: u32,
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.seen.lock().unwrap().logins += 1;
        Ok(if user == "ubuntu" && password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.seen.lock().unwrap().logins += 1;
        let known = self
            .client_key
            .as_ref()
            .is_some_and(|k| k.key_data() == key.public_key.key_data());
        Ok(if known { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen
            .lock()
            .unwrap()
            .commands
            .push(String::from_utf8_lossy(data).into_owned());
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().stdin.extend_from_slice(data);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let sleeping = self
            .seen
            .lock()
            .unwrap()
            .commands
            .last()
            .is_some_and(|c| c.contains("sleep"));
        if sleeping {
            return Ok(());
        }
        session.data(channel, self.reply.as_ref().clone())?;
        session.exit_status_request(channel, self.exit_code)?;
        session.eof(channel)?;
        session.close(channel)
    }
}

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap()
}

async fn start_server(server: TestServer) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(server::Config {
        auth_rejection_time: Duration::from_millis(10),
        keys: vec![random_key()],
        ..Default::default()
    });
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (config, handler) = (config.clone(), server.clone());
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(config, socket, handler).await {
                    let _ = running.await;
                }
            });
        }
    });
    port
}

fn server_with(reply: &[u8]) -> TestServer {
    TestServer {
        seen: Arc::default(),
        reply: Arc::new(reply.to_vec()),
        client_key: None,
        exit_code: 0,
    }
}

fn password_login(port: u16, host_key: Option<String>, sudo: SudoMode) -> CredentialPayload {
    CredentialPayload::SshServer {
        host: "127.0.0.1".to_string(),
        port,
        username: "ubuntu".to_string(),
        private_key: None,
        passphrase: None,
        password: Some(PASSWORD.to_string()),
        sudo,
        sudo_password: None,
        host_key,
    }
}

struct Env {
    _dir: tempfile::TempDir,
    vault: Arc<SqliteVault>,
    engine: SshEngine,
}

fn store(vault: &SqliteVault, handle: &str, policy: InjectionPolicy, payload: CredentialPayload) {
    vault
        .upsert_credential(NewCredential {
            handle: handle.to_string(),
            allowed_domains: vec![],
            injection_policy: policy,
            tags: vec![],
            provider_id: None,
            account_label: None,
            payload,
        })
        .unwrap();
}

fn env_with(server: CredentialPayload) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(SqliteVault::open(dir.path(), MasterKey::generate().unwrap()).unwrap());
    store(&vault, "box", InjectionPolicy::default(), server);
    let server_id = vault
        .get_credential_by_handle("box")
        .unwrap()
        .unwrap()
        .meta
        .id;
    store(
        &vault,
        "db",
        InjectionPolicy {
            allowed_servers: vec![server_id],
            ..Default::default()
        },
        CredentialPayload::KvBundle {
            fields: [("password".to_string(), DB_PASSWORD.to_string())].into(),
        },
    );
    store(
        &vault,
        "elsewhere",
        InjectionPolicy::default(),
        CredentialPayload::KvBundle {
            fields: [("password".to_string(), "another-secret-88".to_string())].into(),
        },
    );
    let dlp = DlpEngine::new();
    dlp.rebuild_from_vault(vault.as_ref()).unwrap();
    let engine = SshEngine::new(vault.clone(), dlp);
    Env {
        _dir: dir,
        vault,
        engine,
    }
}

fn command(text: &str) -> SshCommand {
    SshCommand {
        command: text.to_string(),
        stdin: Vec::new(),
        secret_env: BTreeMap::new(),
        as_root: None,
        timeout: Duration::from_secs(10),
        max_output_bytes: 64 * 1024,
    }
}

#[tokio::test]
async fn runs_as_root_passes_input_and_masks_output() {
    let server =
        server_with(format!("host 127.0.0.1 says {DB_PASSWORD} and {PASSWORD}\n").as_bytes());
    let seen = server.seen.clone();
    let port = start_server(server).await;
    let pin = fetch_host_key("127.0.0.1", port).await.unwrap();
    let env = env_with(password_login(port, Some(pin), SudoMode::Passwordless));

    let mut cmd = command("psql -c 'select 1'");
    cmd.stdin = b"caller input".to_vec();
    cmd.secret_env = [("PGPASSWORD".to_string(), "{{smx:db.password}}".to_string())].into();
    let out = env.engine.exec("agent", "box", cmd).await.unwrap();

    assert_eq!(out.exit_code, Some(0));
    assert_eq!(
        out.stdout,
        "host [SEALMUX_REDACTED:box] says [SEALMUX_REDACTED:db] and [SEALMUX_REDACTED:box]\n"
    );
    {
        let seen = seen.lock().unwrap();
        assert!(seen.commands[0].starts_with("sudo -n -- sh -c "));
        assert!(!seen.commands[0].contains(DB_PASSWORD));
        let stdin = String::from_utf8_lossy(&seen.stdin).into_owned();
        assert!(stdin.ends_with(&format!("{DB_PASSWORD}\ncaller input")));
    }

    let (entries, _) = env.vault.query_audit(&AuditQuery::default()).unwrap();
    let log = serde_json::to_string(&entries).unwrap();
    assert!(log.contains("psql -c 'select 1'") && log.contains("{{smx:db.password}}"));
    assert!(!log.contains(DB_PASSWORD) && !log.contains("caller input"));
}

#[tokio::test]
async fn unconfirmed_or_changed_identity_stops_before_login() {
    let server = server_with(b"");
    let seen = server.seen.clone();
    let port = start_server(server).await;

    let env = env_with(password_login(port, None, SudoMode::Off));
    let err = env
        .engine
        .exec("agent", "box", command("id"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("SMX-E0025"), "{err}");

    let other = random_key().public_key().to_openssh().unwrap();
    let env = env_with(password_login(port, Some(other), SudoMode::Off));
    let err = env
        .engine
        .exec("agent", "box", command("id"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("SMX-E0024"), "{err}");

    assert_eq!(seen.lock().unwrap().logins, 0);
}

#[tokio::test]
async fn key_login_works_and_a_wrong_login_is_reported() {
    let key = random_key();
    let mut server = server_with(b"ok");
    server.client_key = Some(key.public_key().clone());
    let port = start_server(server).await;
    let pin = fetch_host_key("127.0.0.1", port).await.unwrap();

    let with_key = |key: &PrivateKey| CredentialPayload::SshServer {
        host: "127.0.0.1".to_string(),
        port,
        username: "ubuntu".to_string(),
        private_key: Some(
            key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .to_string(),
        ),
        passphrase: None,
        password: None,
        sudo: SudoMode::Off,
        sudo_password: None,
        host_key: Some(pin.clone()),
    };
    check_login(&with_key(&key)).await.unwrap();
    let err = check_login(&with_key(&random_key())).await.unwrap_err();
    assert!(err.to_string().contains("SMX-E0026"), "{err}");
}

#[tokio::test]
async fn refuses_records_that_are_not_allowed_and_secrets_in_the_command() {
    let server = server_with(b"");
    let seen = server.seen.clone();
    let port = start_server(server).await;
    let pin = fetch_host_key("127.0.0.1", port).await.unwrap();
    let env = env_with(password_login(port, Some(pin), SudoMode::Off));

    let mut not_allowed = command("env");
    not_allowed.secret_env = [("X".to_string(), "{{smx:elsewhere.password}}".to_string())].into();
    let mut own_key = command("env");
    own_key.secret_env = [("X".to_string(), "{{smx:box.password}}".to_string())].into();
    let mut bad_name = command("env");
    bad_name.secret_env = [("X;id".to_string(), "{{smx:db.password}}".to_string())].into();
    let mut mixed = command("env");
    mixed.secret_env = [("X".to_string(), "a{{smx:db.password}}".to_string())].into();
    let mut leaked_input = command("cat");
    leaked_input.stdin = DB_PASSWORD.as_bytes().to_vec();
    for cmd in [
        not_allowed,
        own_key,
        bad_name,
        mixed,
        leaked_input,
        command(&format!("echo {DB_PASSWORD}")),
        command("echo {{smx:db.password}}"),
        command("  "),
    ] {
        assert!(env.engine.exec("agent", "box", cmd).await.is_err());
    }
    assert!(env.engine.exec("agent", "db", command("id")).await.is_err());

    let pin = fetch_host_key("127.0.0.1", port).await.unwrap();
    store(
        &env.vault,
        "box",
        InjectionPolicy {
            approval_tier: ApprovalTier::Block,
            ..Default::default()
        },
        password_login(port, Some(pin), SudoMode::Off),
    );
    assert!(
        env.engine
            .exec("agent", "box", command("id"))
            .await
            .is_err()
    );
    assert_eq!(seen.lock().unwrap().logins, 0);
}

#[tokio::test]
async fn long_output_is_cut_and_a_hanging_command_times_out() {
    let mut reply = vec![b'x'; 200_000];
    reply.extend_from_slice(DB_PASSWORD.as_bytes());
    let port = start_server(server_with(&reply)).await;
    let pin = fetch_host_key("127.0.0.1", port).await.unwrap();
    let env = env_with(password_login(port, Some(pin), SudoMode::Off));

    let out = env
        .engine
        .exec("agent", "box", command("cat big"))
        .await
        .unwrap();
    assert!(out.truncated && out.stdout.len() == 64 * 1024);

    let mut slow = command("sleep 99");
    slow.timeout = Duration::from_millis(300);
    let out = env.engine.exec("agent", "box", slow).await.unwrap();
    assert!(out.timed_out && out.exit_code.is_none());
}

#[tokio::test]
async fn transfers_pass_bytes_through_and_report_a_broken_source() {
    let server = server_with(&[0, 159, 146, 150, b'\n']);
    let seen = server.seen.clone();
    let port = start_server(server).await;
    let pin = fetch_host_key("127.0.0.1", port).await.unwrap();
    let env = env_with(password_login(port, Some(pin), SudoMode::Passwordless));

    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let mut received = Vec::new();
    let end = env
        .engine
        .transfer(
            "cli",
            "box",
            "cat > '/srv/a b'",
            payload.as_slice(),
            &mut |_, b| {
                received.extend_from_slice(b);
                Ok(())
            },
        )
        .await
        .unwrap();
    assert_eq!(end.exit_code, Some(0));
    assert_eq!(received, [0, 159, 146, 150, b'\n']);
    assert!(seen.lock().unwrap().stdin == payload);

    struct Broken;
    impl tokio::io::AsyncRead for Broken {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::other("disk gone")))
        }
    }
    let err = env
        .engine
        .transfer("cli", "box", "cat > /x", Broken, &mut |_, _| Ok(()))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("disk gone"), "{err}");
}

fn sealmux_binary() -> std::path::PathBuf {
    if let Some(path) = std::env::var_os("SEALMUX_BIN") {
        return path.into();
    }
    let mut build = std::process::Command::new("cargo");
    build.args(["build", "-p", "sealmux-cli", "--bin", "sealmux"]);
    let out = build.arg("--message-format=json").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|msg| msg["target"]["name"] == "sealmux")
        .find_map(|msg| msg["executable"].as_str().map(Into::into))
        .expect("cargo did not report the sealmux binary")
}

/// The owner types one alias: address, user and key come from `~/.ssh/config`, the identity from
/// `known_hosts`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_adds_a_server_by_alias_and_copies_files() {
    let key = random_key();
    let reply = format!("data {DB_PASSWORD}\n");
    let mut server = server_with(reply.as_bytes());
    server.client_key = Some(key.public_key().clone());
    let seen = server.seen.clone();
    let port = start_server(server).await;
    let pin = fetch_host_key("127.0.0.1", port).await.unwrap();

    let dir = tempfile::tempdir().unwrap();
    let ssh_dir = dir.path().join(".ssh");
    std::fs::create_dir(&ssh_dir).unwrap();
    let pem = key
        .to_openssh(russh::keys::ssh_key::LineEnding::CRLF)
        .unwrap();
    std::fs::write(ssh_dir.join("box.key"), pem.as_bytes()).unwrap();
    std::fs::write(
        ssh_dir.join("config"),
        format!("Host my-box\n  HostName 127.0.0.1\n  Port {port}\n  User ubuntu\n  IdentityFile ~/.ssh/box.key\n"),
    )
    .unwrap();

    let bin = tokio::task::spawn_blocking(sealmux_binary).await.unwrap();
    let home = dir.path().to_path_buf();
    let cli = move |args: &[&str], stdin: &str| {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new(&bin)
            .env("SEALMUX_HOME", home.join("vault"))
            .env("SEALMUX_TEST_HOME", &home)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that stops early does not read this.
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.code(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    };
    let known_hosts = format!("[127.0.0.1]:{port} {pin}\n");
    let local = dir.path().join("copy.txt");
    tokio::task::spawn_blocking(move || {
        assert_eq!(cli(&["init", "--headless"], "").0, Some(0));

        // Unknown identity and no terminal: refused before any login.
        let (code, text) = cli(&["ssh", "add", "my-box"], "");
        assert!(code == Some(1) && text.contains("SMX-E0025"), "{text}");
        assert_eq!(seen.lock().unwrap().logins, 0);

        std::fs::write(ssh_dir.join("known_hosts"), known_hosts).unwrap();
        let (code, text) = cli(&["ssh", "add", "my-box"], "");
        assert!(code == Some(0) && text.contains("'my_box'"), "{text}");
        let (_, text) = cli(&["ssh", "add", "my-box", "--json"], "");
        assert!(
            text.contains("my_box_2"),
            "a second one must not overwrite: {text}"
        );

        let (code, text) = cli(
            &["paste", "--from-stdin"],
            &format!("password: {DB_PASSWORD}"),
        );
        assert!(code == Some(0) && text.contains("'password'"), "{text}");
        assert!(!text.contains(DB_PASSWORD));

        let (code, text) = cli(&["ssh", "exec", "my_box", "--", "cat", "/etc/app"], "");
        assert_eq!(code, Some(0), "{text}");
        assert_eq!(text, "data [SEALMUX_REDACTED:password]\n");
        assert_eq!(cli(&["test", "my_box"], "").0, Some(0));

        let path = local.to_str().unwrap();
        assert_eq!(
            cli(&["ssh", "get", "my_box", "/srv/a", path], "").0,
            Some(0)
        );
        assert_eq!(std::fs::read_to_string(&local).unwrap(), reply);
        std::fs::write(&local, "mine").unwrap();
        assert_eq!(
            cli(&["ssh", "get", "my_box", "/srv/a", path], "").0,
            Some(1)
        );
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "mine");
        seen.lock().unwrap().stdin.clear();
        assert_eq!(
            cli(&["ssh", "put", "my_box", path, "/srv/a b"], "").0,
            Some(0)
        );
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.stdin, b"mine");
            assert!(seen.commands.last().unwrap().contains("/srv/a b"));
        }

        assert_eq!(cli(&["panic"], "").0, Some(0));
        let (code, text) = cli(&["ssh", "exec", "my_box", "--", "id"], "");
        assert!(code == Some(1) && text.contains("KILL_SWITCH"), "{text}");
    })
    .await
    .unwrap();
}
