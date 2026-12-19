//! Core entry points for the SSH Certificate Authority server and CA daemon.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::{env, process::Command, time::Duration};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clap::Parser;
use log::{error, info};
use rand::rand_core::{Rng, UnwrapErr};
use rand::rngs::SysRng;
use tempfile::tempdir;

pub mod certificat_authority;
mod config;
mod identiy_handlers;
pub mod ssh_server;

use crate::certificat_authority::{CertificateAuthority, ca_client::CaClient, ca_server::CaServer};
use crate::ssh_server::SshCaServer;
pub use ssh_server::{host_key_signer::validate_hostname, parse_exec_command};

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
pub struct CliArgs {
    #[arg(short = 'c', long)]
    config_file: String,
    #[arg(short = 'a', long, default_value_t = false)]
    certificate_authority: bool,
    #[arg(short = 's', long)]
    socket_path: Option<String>,
    #[arg(long, default_value_t = false)]
    disable_ca: bool,
    #[arg(long)]
    token_file: Option<String>,
}

pub async fn run_server(args: CliArgs) {
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .try_init();
    if let Err(e) = run_server_inner(args).await {
        error!("{e:#}");
    }
}

async fn run_server_inner(args: CliArgs) -> Result<()> {
    let config = config::read_config(&args.config_file).context("Failed to read config file")?;

    if args.certificate_authority {
        info!("Starting CA server");
        let socket = args
            .socket_path
            .expect("in CA mode the socket path in mandatory");
        let token_file = args
            .token_file
            .expect("in CA mode the --token-file path is mandatory");
        let auth_token = fs::read_to_string(&token_file)
            .with_context(|| format!("Failed to read token file '{token_file}'"))?;
        fs::remove_file(&token_file)
            .with_context(|| format!("Failed to delete token file '{token_file}'"))?;
        let ca = CertificateAuthority::new(&config.ca)?;
        return CaServer::new(socket, ca, auth_token).run().await;
    }

    info!("Starting SSH server");
    let socket_path = args.socket_path.unwrap_or_else(|| {
        let mut dir = tempdir().unwrap();
        dir.disable_cleanup(true);
        dir.path()
            .join(format!("ssh_ca.{}.sock", std::process::id()))
            .to_string_lossy()
            .into_owned()
    });
    let auth_token = match args.token_file {
        Some(ref p) => {
            fs::read_to_string(p).with_context(|| format!("Failed to read token file '{p}'"))?
        }
        None => {
            let mut bytes = [0u8; 32];
            UnwrapErr(SysRng).fill_bytes(&mut bytes);
            BASE64.encode(bytes)
        }
    };

    let ca_process = if !args.disable_ca {
        info!("spawning CA");
        let token_path = PathBuf::from(&socket_path).with_extension("token");
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&token_path)?
            .write_all(auth_token.as_bytes())?;
        let child = Command::new(env::current_exe()?)
            .args(["-c", &args.config_file, "-a", "-s", &socket_path])
            .args(["--token-file", token_path.to_str().unwrap()])
            .spawn()
            .inspect_err(|_| {
                let _ = fs::remove_file(&token_path);
            })
            .context("Failed to spawn CA server process")?;
        Some(child)
    } else {
        info!("skip spawning CA");
        None
    };

    let sock = Path::new(&socket_path);
    for _ in 0..10 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !sock.exists() {
        if let Some(mut ca) = ca_process {
            let _ = ca.kill();
        }
        bail!("CA server did not start in time");
    }

    let user_authenticators =
        identiy_handlers::setup_user_authenticators(config.identity_handlers.user_authenticators)?;
    info!("starting server");
    SshCaServer {
        ca_client: CaClient::new(socket_path.clone(), auth_token),
        config: config.ssh,
        user_authenticators,
    }
    .run()
    .await;

    info!("Terminating CA process");
    if let Some(mut ca) = ca_process {
        let _ = ca.kill();
        let _ = ca.wait();
    }
    let _ = fs::remove_file(&socket_path);
    Ok(())
}
