//! SSH server handling authentication and user/host certificate signing requests.

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use log::{debug, error, info, warn};
use russh::keys::{PublicKey, load_openssh_certificate, load_secret_key};
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Server, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Disconnect, Error, MethodKind, MethodSet};
use serde::Deserialize;

use crate::certificat_authority::{CaRequest, CaResponse, ca_client::CaClient, key_from_openssh};
use crate::identiy_handlers::UserAuthenticator;

#[derive(Deserialize, Debug, Clone)]
pub(crate) struct SshServerConfig {
    pub bind: String,
    pub port: u16,
    pub private_key: String,
    pub certificate: Option<String>,
}

pub mod host_key_signer {
    /// Rejects empty hostnames, path separators, `..`, and NUL bytes.
    pub fn validate_hostname(host_name: &str) -> Result<(), String> {
        if host_name.is_empty() || host_name.contains(['/', '\\', '\0']) || host_name.contains("..")
        {
            return Err(format!("invalid host name: '{host_name}'"));
        }
        Ok(())
    }
}

/// Accepts `[a-zA-Z0-9._@-]`, 1-64 chars, to prevent template/TOML injection.
pub fn validate_username(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'))
}

/// Splits an exec-request payload into command name and whitespace-separated args.
pub fn parse_exec_command(data: &[u8]) -> (String, Vec<String>) {
    let command = String::from_utf8_lossy(data);
    let mut parts = command.split_whitespace();
    let name = parts.next().unwrap_or("").to_string();
    (name, parts.map(str::to_string).collect())
}

#[derive(Clone)]
pub struct SshCaServer {
    pub(crate) ca_client: CaClient,
    pub(crate) config: SshServerConfig,
    pub(crate) user_authenticators: Vec<UserAuthenticator>,
}

pub struct ConnectionHandler {
    server: Arc<SshCaServer>,
    username: Option<String>,
    /// Present only after public-key authentication (hosts).
    public_key: Option<PublicKey>,
}

const REJECT: Auth = Auth::Reject {
    proceed_with_methods: None,
    partial_success: false,
};

impl SshCaServer {
    pub async fn run(&mut self) {
        let key = load_secret_key(Path::new(&self.config.private_key), None)
            .expect("failed to load private key");
        let certificates = self
            .config
            .certificate
            .as_deref()
            .map(|p| load_openssh_certificate(Path::new(p)).expect("failed to load certificate"))
            .into_iter()
            .collect();

        let mut methods = MethodSet::empty();
        methods.push(MethodKind::Password);
        methods.push(MethodKind::PublicKey);

        // OpenSSH probes with "none" first (1 rejection), so 3 leaves one real retry.
        let ssh_config = Arc::new(russh::server::Config {
            inactivity_timeout: Some(Duration::from_secs(5)),
            auth_rejection_time: Duration::from_secs(3),
            auth_rejection_time_initial: None,
            max_auth_attempts: 3,
            methods,
            keys: vec![key],
            certificates,
            ..Default::default()
        });

        info!(
            "starting ssh server at {}:{}",
            self.config.bind, self.config.port
        );
        self.run_on_address(ssh_config, (self.config.bind.clone(), self.config.port))
            .await
            .unwrap();
    }
}

impl Server for SshCaServer {
    type Handler = ConnectionHandler;

    fn new_client(&mut self, addr: Option<SocketAddr>) -> ConnectionHandler {
        debug!("new client: {addr:?}");
        ConnectionHandler {
            server: Arc::new(self.clone()),
            username: None,
            public_key: None,
        }
    }

    fn handle_session_error(&mut self, error: Error) {
        error!("Session error: {error:#?}");
    }
}

impl ConnectionHandler {
    fn accept_password(&mut self, user: &str) -> Result<Auth, Error> {
        self.username = Some(user.to_string());
        Ok(Auth::Accept)
    }

    async fn sign_and_send(
        &self,
        channel: ChannelId,
        session: &mut Session,
        req: Result<CaRequest, String>,
    ) -> Result<(), Error> {
        let result = match req {
            Ok(r) => match self.server.ca_client.send_request(r).await {
                Ok(CaResponse::SignedCertificate(c)) => c
                    .to_openssh()
                    .map_err(|e| format!("failed to convert cert to openssh format: {e}")),
                Ok(CaResponse::Error(e)) => Err(format!("CA server error: {e}")),
                Err(e) => Err(format!("Failed to send request to CA server: {e}")),
                Ok(CaResponse::KeyFound(_)) => {
                    panic!("Signing request replied with KeyFound, which must not happen")
                }
            },
            Err(e) => Err(e),
        };
        match result {
            Ok(cert) => {
                let _ = session.data(channel, cert);
                let _ = session.exit_status_request(channel, 0);
                let _ = session.eof(channel);
                let _ = session.close(channel);
            }
            Err(msg) => {
                error!("{msg}");
                let _ = session.disconnect(Disconnect::ByApplication, &msg, "en");
            }
        }
        Ok(())
    }
}

impl Handler for ConnectionHandler {
    type Error = Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if !validate_username(user) {
            warn!("rejected login: username '{user}' contains disallowed characters");
            return Ok(REJECT);
        }
        #[cfg(feature = "test_auth")]
        {
            warn!("Test Authenticate: {user}, {password}");
            return if user == "test" && password == "test" {
                self.accept_password(user)
            } else {
                error!("Reject test user");
                Ok(REJECT)
            };
        }
        #[allow(unreachable_code)]
        for auth in &self.server.user_authenticators {
            match auth.authenticate(user, password) {
                Ok(true) => return self.accept_password(user),
                Ok(false) => debug!("login for user: {user} FAILED"),
                Err(e) => warn!("pam auth error: {e}"),
            }
        }
        Err(Error::RequestDenied)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        verified: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let public_key = verified.public_key;
        info!("Public key authentication requested for user/host: {user}");
        let req = CaRequest::CheckPublicKey {
            public_key: ssh_key::PublicKey::from_openssh(&public_key.to_openssh().unwrap())
                .unwrap(),
        };
        let key_found = match self.server.ca_client.send_request(req).await {
            Ok(CaResponse::KeyFound(found)) => found,
            Ok(CaResponse::SignedCertificate(_)) => {
                panic!("Key check replied with signed cert, which must not happen")
            }
            Ok(CaResponse::Error(e)) => {
                error!("CA server error: {e}");
                None
            }
            Err(e) => {
                error!("Failed to send request to CA server: {e}");
                None
            }
        };
        let Some(host) = key_found else {
            return Ok(REJECT);
        };
        self.username = Some(host);
        self.public_key = Some(public_key.clone());
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let req = if self.public_key.is_some() {
            Err("Public key authenticated users can only request host certificates.".into())
        } else {
            let user = self.username.clone().expect("user not set");
            let raw = String::from_utf8_lossy(data);
            info!("user {user} requested signing of key: {raw}");
            key_from_openssh(&raw)
                .map(|public_key| CaRequest::SignCertificate { user, public_key })
                .map_err(|e| format!("failed to read openssh public key: {e}"))
        };
        self.sign_and_send(channel, session, req).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (command, _) = parse_exec_command(data);
        let pub_key = self
            .public_key
            .as_ref()
            .ok_or(Error::RequestDenied)?
            .to_openssh()?;
        let host_name = self.username.clone().ok_or(Error::RequestDenied)?;

        let req = if command != "sign_host_key" {
            Err(format!("Unknown command: {command}"))
        } else {
            host_key_signer::validate_hostname(&host_name).and_then(|()| {
                info!("host {host_name} requested signing of host key");
                key_from_openssh(&pub_key)
                    .map(|public_key| CaRequest::SignHostCertificate {
                        host_name,
                        public_key,
                    })
                    .map_err(|e| format!("failed to read openssh public key: {e}"))
            })
        };
        self.sign_and_send(channel, session, req).await
    }
}

#[cfg(test)]
mod tests {
    use super::host_key_signer::validate_hostname;
    use super::{parse_exec_command, validate_username};

    #[test]
    fn accepts_plain_hostnames() {
        for name in ["testhost", "test-host_01", "host.example.com", "a"] {
            assert!(validate_hostname(name).is_ok());
        }
    }

    #[test]
    fn rejects_empty_hostname() {
        assert!(validate_hostname("").is_err());
    }

    #[test]
    fn rejects_path_separators() {
        for name in ["a/b", "/etc/passwd", "a\\b", "\\host"] {
            assert!(validate_hostname(name).is_err());
        }
    }

    #[test]
    fn rejects_parent_directory_references() {
        for name in ["..", "..host", "host..", "a..b"] {
            assert!(validate_hostname(name).is_err());
        }
    }

    #[test]
    fn rejects_nul_bytes() {
        assert!(validate_hostname("host\0.toml").is_err());
        assert!(validate_hostname("\0").is_err());
    }

    #[test]
    fn error_message_names_the_hostname() {
        assert!(validate_hostname("../x").unwrap_err().contains("../x"));
    }

    #[test]
    fn username_accepts_allowed_characters() {
        for u in [
            "alice",
            "a",
            "Bob_01",
            "first.last",
            "user@example.com",
            "a-b",
        ] {
            assert!(validate_username(u));
        }
    }

    #[test]
    fn username_length_limit_is_64() {
        assert!(validate_username(&"a".repeat(64)));
        assert!(!validate_username(&"a".repeat(65)));
    }

    #[test]
    fn username_rejects_empty() {
        assert!(!validate_username(""));
    }

    #[test]
    fn username_rejects_injection_characters() {
        for u in [
            "a b", "a\"b", "a'b", "a{b", "a}b", "{{user}}", "a\nb", "a\0b", "a/b", "../x", "a\\b",
            "a=b", "a[b]", "a#b", "a$b", "a;b",
        ] {
            assert!(!validate_username(u));
        }
    }

    #[test]
    fn username_rejects_non_ascii() {
        for u in ["jürgen", "аlice", "ａlice"] {
            assert!(!validate_username(u));
        }
    }

    #[test]
    fn exec_command_splits_name_and_args() {
        let (name, args) = parse_exec_command(b"sign_host_key  host   key");
        assert_eq!(name, "sign_host_key");
        assert_eq!(args, ["host", "key"]);
    }

    #[test]
    fn exec_command_without_args() {
        let (name, args) = parse_exec_command(b"sign_host_key");
        assert_eq!(name, "sign_host_key");
        assert!(args.is_empty());
    }

    #[test]
    fn exec_command_empty_or_whitespace() {
        for input in [&b""[..], b"   ", b"\t\n"] {
            let (name, args) = parse_exec_command(input);
            assert_eq!(name, "");
            assert!(args.is_empty());
        }
    }

    #[test]
    fn exec_command_invalid_utf8_does_not_match_known_command() {
        assert_ne!(parse_exec_command(b"sign_host_key\xff").0, "sign_host_key");
    }
}
