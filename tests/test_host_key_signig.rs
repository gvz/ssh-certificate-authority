//! Integration tests for the `sign_host_key` command.
//!
//! Each test starts a CA and an SSH server in-process on its own port,
//! then talks to them through a real SSH client.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clap::Parser;
use rand::rand_core::{Rng, UnwrapErr};
use rand::rngs::SysRng;
use russh::ChannelMsg;
use russh::client::{AuthResult, Config, Handle, Handler};
use russh::keys::PrivateKeyWithHashAlg;
use ssh_key::certificate::CertType;
use ssh_key::{Algorithm, Certificate, HashAlg, LineEnding, private::PrivateKey};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use ssh_ca_server::{CliArgs, run_server};

/// Validity configured for `testhost` in the inventory.
const TESTHOST_VALIDITY_DAYS: u64 = 30;

struct AcceptAnyServerKey;

impl Handler for AcceptAnyServerKey {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// A running CA and SSH server with a host inventory of two hosts.
struct TestEnv {
    _dir: TempDir,
    port: u16,
    ca_key: PrivateKey,
    /// Key of `testhost` in the inventory.
    testhost_key: PrivateKey,
    servers: Vec<JoinHandle<()>>,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        for s in &self.servers {
            s.abort();
        }
    }
}

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
}

fn write_private_key(path: &Path, key: &PrivateKey) {
    fs::write(path, key.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn write_host_config(dir: &Path, name: &str, key: &PrivateKey, hostnames: &[&str], days: u64) {
    let hostnames = hostnames
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let content = format!(
        r#"
validity_in_days = {days}
hostnames = [{hostnames}]
public_key = "{}"
extensions = ["test-extension@example.com"]
"#,
        key.public_key().to_openssh().unwrap()
    );
    fs::write(dir.join(format!("{name}.toml")), content).unwrap();
}

fn write_token(path: &Path, token: &str) {
    fs::write(path, token).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

impl TestEnv {
    async fn start(port: u16) -> Self {
        let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
            .try_init();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let ca_key = random_key();
        write_private_key(&root.join("ca_key"), &ca_key);
        write_private_key(&root.join("server_key"), &random_key());

        let inventory = root.join("hosts");
        fs::create_dir(&inventory).unwrap();
        let testhost_key = random_key();
        write_host_config(
            &inventory,
            "testhost",
            &testhost_key,
            &["testhost", "testhost.example.com"],
            TESTHOST_VALIDITY_DAYS,
        );
        write_host_config(&inventory, "otherhost", &random_key(), &["otherhost"], 7);

        fs::write(root.join("user.toml"), "[users]\n").unwrap();
        fs::write(
            root.join("default_template.toml"),
            "validity_in_days=1\nprincipals=[\"{{user}}\"]\nextensions=[]\n[critical_options]\n",
        )
        .unwrap();

        let config_path = root.join("config.toml");
        let r = root.to_str().unwrap();
        fs::write(
            &config_path,
            format!(
                r#"
[ssh]
bind = "127.0.0.1"
port = {port}
private_key = "{r}/server_key"

[ca]
ca_key = "{r}/ca_key"
user_list_file = "{r}/user.toml"
default_user_template = "{r}/default_template.toml"
host_inventory = "{r}/hosts"

[identity_handlers]
user_authenticators = []
"#
            ),
        )
        .unwrap();

        let mut token_bytes = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut token_bytes);
        let token = BASE64.encode(token_bytes);
        let ca_token = root.join("ca_token");
        let ssh_token = root.join("ssh_token");
        write_token(&ca_token, &token);
        write_token(&ssh_token, &token);

        let config = config_path.to_str().unwrap().to_string();
        let socket = root.join("ca_socket").to_str().unwrap().to_string();

        let ca_args = CliArgs::parse_from([
            "ssh_ca_server",
            "--config-file",
            &config,
            "-a",
            "-s",
            &socket,
            "--token-file",
            ca_token.to_str().unwrap(),
        ]);
        let ca = tokio::spawn(run_server(ca_args));
        for _ in 0..50 {
            if Path::new(&socket).exists() {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }

        let ssh_args = CliArgs::parse_from([
            "ssh_ca_server",
            "--config-file",
            &config,
            "--disable-ca",
            "-s",
            &socket,
            "--token-file",
            ssh_token.to_str().unwrap(),
        ]);
        let ssh = tokio::spawn(run_server(ssh_args));

        TestEnv {
            _dir: dir,
            port,
            ca_key,
            testhost_key,
            servers: vec![ca, ssh],
        }
    }

    async fn connect(&self) -> Handle<AcceptAnyServerKey> {
        let config = Arc::new(Config::default());
        for _ in 0..50 {
            if let Ok(session) =
                russh::client::connect(config.clone(), ("127.0.0.1", self.port), AcceptAnyServerKey)
                    .await
            {
                return session;
            }
            sleep(Duration::from_millis(100)).await;
        }
        panic!("SSH server on port {} did not come up", self.port);
    }
}

async fn auth_with_key(
    session: &mut Handle<AcceptAnyServerKey>,
    user: &str,
    key: &PrivateKey,
) -> AuthResult {
    session
        .authenticate_publickey(
            user,
            PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
        )
        .await
        .unwrap()
}

/// Runs `command` on a new channel and returns all stdout data.
/// Returns whatever arrived before the channel or session closed.
async fn exec_and_collect(session: &Handle<AcceptAnyServerKey>, command: &str) -> String {
    let Ok(mut channel) = session.channel_open_session().await else {
        return String::new();
    };
    if channel.exec(true, command).await.is_err() {
        return String::new();
    }
    let mut out = Vec::new();
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    String::from_utf8(out).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn known_host_gets_signed_host_certificate() {
    let env = TestEnv::start(2241).await;
    let mut session = env.connect().await;
    assert_eq!(
        auth_with_key(&mut session, "testhost", &env.testhost_key).await,
        AuthResult::Success
    );

    let before = now();
    let out = exec_and_collect(&session, "sign_host_key").await;
    let cert = Certificate::from_openssh(out.trim()).expect("server must return a certificate");

    assert_eq!(cert.cert_type(), CertType::Host);
    assert_eq!(
        cert.public_key(),
        env.testhost_key.public_key().key_data(),
        "certificate must certify the host's own key"
    );
    assert_eq!(
        cert.valid_principals(),
        ["testhost".to_string(), "testhost.example.com".to_string()]
    );
    assert!(
        cert.key_id().starts_with("host-testhost-"),
        "key id: {}",
        cert.key_id()
    );
    assert!(
        cert.extensions().contains_key("test-extension@example.com"),
        "extensions from the host config must be copied"
    );

    let lifetime = cert.valid_before() - cert.valid_after();
    let expected = TESTHOST_VALIDITY_DAYS * 86400;
    assert!(
        (expected..=expected + 2).contains(&lifetime),
        "lifetime {lifetime}s, expected {expected}s"
    );
    assert!(cert.valid_after() >= before && cert.valid_after() <= now());

    let ca_fingerprint = env.ca_key.public_key().fingerprint(HashAlg::Sha256);
    cert.validate([&ca_fingerprint])
        .expect("certificate must be signed by the CA key");
}

#[tokio::test]
async fn unknown_host_key_is_rejected() {
    let env = TestEnv::start(2242).await;
    let mut session = env.connect().await;
    let result = auth_with_key(&mut session, "testhost", &random_key()).await;
    assert!(
        matches!(result, AuthResult::Failure { .. }),
        "a key not in the inventory must not authenticate, got {result:?}"
    );
}

#[tokio::test]
async fn ssh_username_does_not_choose_the_certified_host() {
    // Authenticate with testhost's key, but claim to be otherhost.
    // The certificate must still be for testhost: the inventory decides.
    let env = TestEnv::start(2243).await;
    let mut session = env.connect().await;
    assert_eq!(
        auth_with_key(&mut session, "otherhost", &env.testhost_key).await,
        AuthResult::Success
    );

    let out = exec_and_collect(&session, "sign_host_key").await;
    let cert = Certificate::from_openssh(out.trim()).expect("server must return a certificate");
    assert_eq!(
        cert.valid_principals(),
        ["testhost".to_string(), "testhost.example.com".to_string()]
    );
    assert!(cert.key_id().starts_with("host-testhost-"));
}

#[tokio::test]
async fn unknown_command_returns_no_certificate() {
    let env = TestEnv::start(2244).await;
    let mut session = env.connect().await;
    assert_eq!(
        auth_with_key(&mut session, "testhost", &env.testhost_key).await,
        AuthResult::Success
    );

    let out = exec_and_collect(&session, "sign_user_key").await;
    assert!(
        out.is_empty(),
        "unknown command must not return data, got {out:?}"
    );
}

#[tokio::test]
async fn extra_exec_arguments_are_ignored() {
    // The host name and key come from the authenticated session, never from
    // the command line, so arguments cannot redirect the request.
    let env = TestEnv::start(2245).await;
    let mut session = env.connect().await;
    assert_eq!(
        auth_with_key(&mut session, "testhost", &env.testhost_key).await,
        AuthResult::Success
    );

    let out = exec_and_collect(&session, "sign_host_key ../otherhost ssh-ed25519 AAAA").await;
    let cert = Certificate::from_openssh(out.trim()).expect("server must return a certificate");
    assert_eq!(cert.public_key(), env.testhost_key.public_key().key_data());
    assert!(cert.key_id().starts_with("host-testhost-"));
}

#[cfg(feature = "test_auth")]
#[tokio::test]
async fn password_user_cannot_request_host_certificate() {
    let env = TestEnv::start(2246).await;
    let mut session = env.connect().await;
    let auth = session.authenticate_password("test", "test").await.unwrap();
    assert_eq!(auth, AuthResult::Success);

    let out = exec_and_collect(&session, "sign_host_key").await;
    assert!(
        out.is_empty(),
        "password user must not get a host certificate, got {out:?}"
    );
}

/// Sends `public_key` on a shell channel and returns all stdout data.
async fn shell_send_and_collect(session: &Handle<AcceptAnyServerKey>, public_key: &str) -> Vec<u8> {
    let mut channel = session.channel_open_session().await.unwrap();
    channel.request_shell(true).await.unwrap();
    let _ = channel.data(public_key.as_bytes()).await;
    let mut out = Vec::new();
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(10), channel.wait()).await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    out
}

/// Positive control for `host_cannot_request_user_certificate`: the same
/// shell path does issue user certificates to password users.
#[cfg(feature = "test_auth")]
#[tokio::test]
async fn password_user_gets_user_certificate() {
    let env = TestEnv::start(2248).await;
    let mut session = env.connect().await;
    let auth = session.authenticate_password("test", "test").await.unwrap();
    assert_eq!(auth, AuthResult::Success);

    let user_key = random_key();
    let out = shell_send_and_collect(&session, &user_key.public_key().to_openssh().unwrap()).await;
    let cert = Certificate::from_openssh(String::from_utf8(out).unwrap().trim())
        .expect("password user must get a certificate");
    assert_eq!(cert.cert_type(), CertType::User);
    assert_eq!(cert.public_key(), user_key.public_key().key_data());
}

#[tokio::test]
async fn host_cannot_request_user_certificate() {
    // A client that logged in with a host key must not get a user certificate
    // by sending a public key on a shell channel.
    let env = TestEnv::start(2247).await;
    let mut session = env.connect().await;
    assert_eq!(
        auth_with_key(&mut session, "testhost", &env.testhost_key).await,
        AuthResult::Success
    );

    let user_key = random_key();
    let out = shell_send_and_collect(&session, &user_key.public_key().to_openssh().unwrap()).await;
    assert!(
        out.is_empty(),
        "host must not get a user certificate, got {:?}",
        String::from_utf8_lossy(&out)
    );
}
