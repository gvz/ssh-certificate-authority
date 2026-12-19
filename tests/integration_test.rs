use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clap::Parser;
use rand::rand_core::{Rng, UnwrapErr};
use rand::rngs::SysRng;
use russh::client::{AuthResult, Config};
use ssh_ca_server::{CliArgs, run_server};
use ssh_key::private::PrivateKey;
use ssh_key::{Algorithm, LineEnding};
use tempfile::tempdir;
use tokio::time::sleep;

mod common;
use common::client_handler::ClientHandler;

#[tokio::test]
async fn test_user_key_signing() {
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .try_init();
    let dir = tempdir().expect("Failed to create temporary directory");
    let base = dir.path();

    let mut rng = UnwrapErr(SysRng);
    let ca_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let ca_key_openssh = ca_key.to_openssh(LineEnding::LF).unwrap();
    let ca_key_path = base.join("ca_key");
    fs::write(&ca_key_path, ca_key_openssh.as_bytes()).unwrap();

    let host_keys_dir = base.join("host_keys");
    fs::create_dir_all(&host_keys_dir).unwrap();
    fs::write(
        host_keys_dir.join("ssh_host_rsa_key"),
        ca_key_openssh.as_bytes(),
    )
    .unwrap();

    let mut user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    user_key.set_comment("integration_test_user@test.com");
    let user_public_key = user_key.public_key().to_openssh().unwrap();

    let base_str = base.to_str().unwrap();
    let config_path = base.join("config.toml");
    let socket_path = base.join("ca_socket");
    fs::write(
        &config_path,
        format!(
            "[ssh]\nbind = \"127.0.0.1\"\nport = 2223\nprivate_key = \"{base_str}/host_keys/ssh_host_rsa_key\"\n\n\
             [ca]\nca_key = \"{}\"\nuser_list_file = \"{base_str}/user.toml\"\n\
             default_user_template = \"{base_str}/default_template.toml\"\n\
             host_inventory = \"{base_str}/host_cert_template.toml\"\n\n\
             [identity_handlers]\nuser_authenticators = []\n",
            ca_key_path.to_str().unwrap()
        ),
    )
    .unwrap();

    fs::write(
        base.join("user.toml"),
        "[users]\ntest = \"./user_template.toml\"\ntest2 = \"./test2_user_template.toml\"\n",
    )
    .unwrap();
    let user_tmpl = "validity_in_days = 7\nprincipals = [\"{{user}}\"]\n\
        extensions = [\"permit-x11-forwarding\", \"permit-pty\", \"permit-user-rc\", \"permit-agent-forwarding\"]\n\
        [critical_options]\n";
    fs::write(base.join("default_template.toml"), user_tmpl).unwrap();
    fs::write(base.join("user_template.toml"), user_tmpl).unwrap();

    let mut token_bytes = [0u8; 32];
    rng.fill_bytes(&mut token_bytes);
    let auth_token = BASE64.encode(token_bytes);
    let write_token = |name: &str| {
        let p = base.join(name);
        fs::write(&p, &auth_token).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        p.to_str().unwrap().to_string()
    };
    let ca_token = write_token("ca_token");
    let ssh_token = write_token("ssh_token");
    let cfg_str = config_path.to_str().unwrap();
    let sock_str = socket_path.to_str().unwrap();

    let ssh_args = CliArgs::parse_from([
        "-c",
        "--config-file",
        cfg_str,
        "--disable-ca",
        "-s",
        sock_str,
        "--token-file",
        &ssh_token,
    ]);
    let ca_args = CliArgs::parse_from([
        "-c",
        "--config-file",
        cfg_str,
        "-a",
        "-s",
        sock_str,
        "--token-file",
        &ca_token,
    ]);

    let ssh_server = tokio::spawn(run_server(ssh_args));
    let ca_server = tokio::spawn(run_server(ca_args));
    sleep(Duration::from_secs(1)).await;

    let mut session = russh::client::connect(
        Arc::new(Config::default()),
        ("127.0.0.1", 2223),
        ClientHandler,
    )
    .await
    .expect("Failed to connect to server");
    let auth = session
        .authenticate_password("test", "test")
        .await
        .expect("Failed to authenticate to server");
    assert_eq!(auth, AuthResult::Success);

    let mut channel = session.channel_open_session().await.unwrap();
    channel.request_shell(true).await.unwrap();
    channel.data(user_public_key.as_bytes()).await.unwrap();
    channel.wait().await.unwrap();

    session
        .disconnect(russh::Disconnect::ByApplication, "Test complete", "en")
        .await
        .expect("Failed to disconnect client");
    ca_server.abort();
    ssh_server.abort();
}
