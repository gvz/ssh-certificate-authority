//! Unix-socket IPC server for the Certificate Authority.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use anyhow::Result;
use log::{debug, error, info};
use subtle::ConstantTimeEq;
use tokio::net::{UnixListener, UnixStream};

use super::{
    AuthenticatedRequest, CaRequest, CaResponse, CertificateAuthority, read_frame_str, write_frame,
};

pub struct CaServer {
    socket_path: String,
    ca: CertificateAuthority,
    auth_token: String,
    last_counter: u64,
}

impl CaServer {
    pub fn new(socket_path: String, ca: CertificateAuthority, auth_token: String) -> Self {
        Self {
            socket_path,
            ca,
            auth_token,
            last_counter: 0,
        }
    }

    pub async fn run(&mut self) -> Result<()> {
        let _ = fs::remove_file(&self.socket_path);
        let listener = UnixListener::bind(&self.socket_path)?;
        fs::set_permissions(&self.socket_path, fs::Permissions::from_mode(0o600))?;
        let server_uid = nix::unistd::getuid().as_raw();
        info!("CA server listening on {}", self.socket_path);
        loop {
            match listener.accept().await {
                Ok((stream, _)) => self.handle_connection(stream, server_uid).await,
                Err(e) => error!("connection failed: {e:?}"),
            }
        }
    }

    async fn handle_connection(&mut self, mut stream: UnixStream, server_uid: u32) {
        debug!("New connection to CA server");
        if !matches!(stream.peer_cred(), Ok(c) if c.uid() == server_uid) {
            error!("Rejected CA connection: peer UID check failed");
            return;
        }
        let Ok(json) = read_frame_str(&mut stream)
            .await
            .inspect_err(|e| error!("Failed to read CA request: {e}"))
        else {
            return;
        };
        let response = match serde_json::from_str::<AuthenticatedRequest>(&json) {
            Ok(req) => {
                let valid: bool = req
                    .token
                    .as_bytes()
                    .ct_eq(self.auth_token.as_bytes())
                    .into();
                if !valid || req.counter <= self.last_counter {
                    error!("Rejected CA request: authentication or replay check failed");
                    CaResponse::Error("authentication failed".into())
                } else {
                    self.last_counter = req.counter;
                    self.handle_request(req.request).unwrap_or_else(|e| {
                        error!("Error handling CA request: {e}");
                        CaResponse::Error(e.to_string())
                    })
                }
            }
            Err(e) => CaResponse::Error(format!("Invalid request format: {e}")),
        };
        let _ = write_frame(&mut stream, &response)
            .await
            .inspect_err(|e| error!("Failed to write CA response: {e}"));
    }

    pub fn handle_request(&self, request: CaRequest) -> Result<CaResponse> {
        match request {
            CaRequest::SignCertificate { user, public_key } => Ok(CaResponse::SignedCertificate(
                self.ca.sign_certificate(&user, &public_key)?,
            )),
            CaRequest::SignHostCertificate {
                host_name,
                public_key,
            } => Ok(CaResponse::SignedCertificate(
                self.ca.sign_host_certificate(&host_name, &public_key)?,
            )),
            CaRequest::CheckPublicKey { public_key } => Ok(CaResponse::KeyFound(
                public_key
                    .to_openssh()
                    .ok()
                    .and_then(|k| self.ca.check_public_key(&k)),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::MAX_MESSAGE_SIZE;
    use super::*;
    use crate::certificat_authority::test_support::{random_key, setup_ca, write_host};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const TOKEN: &str = "test-token-12345";

    fn test_server() -> (CaServer, TempDir) {
        let (dir, _cfg, ca) = setup_ca(
            "[users]\n",
            "validity_in_days = 1\nprincipals = [\"{{ user_name }}\"]\nextensions = [\"permit-pty\"]\n",
        );
        let sock = dir.path().join("ca.sock").to_string_lossy().into_owned();
        (CaServer::new(sock, ca, TOKEN.into()), dir)
    }

    async fn start_server() -> (String, TempDir, tokio::task::JoinHandle<()>) {
        let (mut server, dir) = test_server();
        let socket = server.socket_path.clone();
        let handle = tokio::spawn(async move {
            let _ = server.run().await;
        });
        for _ in 0..100 {
            if std::path::Path::new(&socket).exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        (socket, dir, handle)
    }

    async fn send_frame(socket: &str, declared_len: u32, payload: &[u8]) -> Option<CaResponse> {
        let mut stream = UnixStream::connect(socket).await.unwrap();
        stream.write_all(&declared_len.to_be_bytes()).await.unwrap();
        let _ = stream.write_all(payload).await;
        let _ = stream.shutdown().await;
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.ok()?;
        let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        stream.read_exact(&mut buf).await.unwrap();
        Some(serde_json::from_slice(&buf).unwrap())
    }

    async fn send_request(socket: &str, token: &str, counter: u64) -> Option<CaResponse> {
        let req = AuthenticatedRequest {
            token: token.into(),
            counter,
            request: CaRequest::CheckPublicKey {
                public_key: random_key().public_key().clone(),
            },
        };
        let json = serde_json::to_string(&req).unwrap();
        send_frame(socket, json.len() as u32, json.as_bytes()).await
    }

    fn is_accepted(r: &Option<CaResponse>) -> bool {
        matches!(r, Some(CaResponse::KeyFound(None)))
    }

    fn is_auth_failure(r: &Option<CaResponse>) -> bool {
        matches!(r, Some(CaResponse::Error(e)) if e == "authentication failed")
    }

    #[test]
    fn test_handle_request_sign_certificate() {
        let (server, _dir) = test_server();
        let pub_key = random_key().public_key().clone();
        let resp = server
            .handle_request(CaRequest::SignCertificate {
                user: "testuser".into(),
                public_key: pub_key.clone(),
            })
            .unwrap();
        let CaResponse::SignedCertificate(cert) = resp else {
            panic!("Expected SignedCertificate response");
        };
        assert_eq!(cert.public_key(), pub_key.key_data());
        assert!(cert.key_id().starts_with("user-testuser-"));
    }

    #[test]
    fn test_handle_request_check_public_key() {
        let (server, _dir) = test_server();
        let resp = server
            .handle_request(CaRequest::CheckPublicKey {
                public_key: random_key().public_key().clone(),
            })
            .unwrap();
        assert!(matches!(resp, CaResponse::KeyFound(None)));
    }

    #[test]
    fn test_handle_request_sign_host_certificate() {
        let (server, dir) = test_server();
        let host_pub = random_key().public_key().clone();
        write_host(
            &dir.path().join("hosts"),
            "testhost",
            &host_pub.to_openssh().unwrap(),
            "testhost.example.com",
        );
        let resp = server
            .handle_request(CaRequest::SignHostCertificate {
                host_name: "testhost".into(),
                public_key: host_pub.clone(),
            })
            .unwrap();
        let CaResponse::SignedCertificate(cert) = resp else {
            panic!("Expected SignedCertificate response");
        };
        assert_eq!(cert.public_key(), host_pub.key_data());
        assert!(cert.key_id().starts_with("host-testhost-"));
    }

    #[test]
    fn test_handle_request_sign_host_certificate_wrong_key() {
        let (server, dir) = test_server();
        write_host(
            &dir.path().join("hosts"),
            "testhost",
            &random_key().public_key().to_openssh().unwrap(),
            "testhost.example.com",
        );
        let err = server
            .handle_request(CaRequest::SignHostCertificate {
                host_name: "testhost".into(),
                public_key: random_key().public_key().clone(),
            })
            .unwrap_err();
        assert!(err.to_string().contains("wrong public key"));
    }

    #[tokio::test]
    async fn run_accepts_valid_token_and_counter() {
        let (socket, _dir, server) = start_server().await;
        assert!(is_accepted(&send_request(&socket, TOKEN, 1).await));
        server.abort();
    }

    #[tokio::test]
    async fn run_restricts_socket_to_owner() {
        let (socket, _dir, server) = start_server().await;
        assert_eq!(
            fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        server.abort();
    }

    #[tokio::test]
    async fn run_rejects_wrong_token() {
        let (socket, _dir, server) = start_server().await;
        for token in [
            "test-token-12346",
            "",
            "test-token-1234",
            "test-token-123456",
        ] {
            assert!(is_auth_failure(&send_request(&socket, token, 1).await));
        }
        server.abort();
    }

    #[tokio::test]
    async fn run_rejects_replayed_and_old_counters() {
        let (socket, _dir, server) = start_server().await;
        assert!(is_accepted(&send_request(&socket, TOKEN, 5).await));
        assert!(is_auth_failure(&send_request(&socket, TOKEN, 5).await));
        assert!(is_auth_failure(&send_request(&socket, TOKEN, 4).await));
        assert!(is_auth_failure(&send_request(&socket, TOKEN, 0).await));
        assert!(is_accepted(&send_request(&socket, TOKEN, 6).await));
        server.abort();
    }

    #[tokio::test]
    async fn run_rejected_token_does_not_advance_counter() {
        let (socket, _dir, server) = start_server().await;
        assert!(is_auth_failure(
            &send_request(&socket, "wrong", u64::MAX).await
        ));
        assert!(is_accepted(&send_request(&socket, TOKEN, 1).await));
        server.abort();
    }

    #[tokio::test]
    async fn run_drops_oversized_message_and_keeps_serving() {
        let (socket, _dir, server) = start_server().await;
        assert!(
            send_frame(&socket, MAX_MESSAGE_SIZE + 1, b"{}")
                .await
                .is_none()
        );
        assert!(send_frame(&socket, u32::MAX, b"").await.is_none());
        assert!(is_accepted(&send_request(&socket, TOKEN, 1).await));
        server.abort();
    }

    #[tokio::test]
    async fn run_drops_truncated_payload_and_keeps_serving() {
        let (socket, _dir, server) = start_server().await;
        assert!(send_frame(&socket, 100, b"short").await.is_none());
        assert!(is_accepted(&send_request(&socket, TOKEN, 1).await));
        server.abort();
    }

    #[tokio::test]
    async fn run_drops_invalid_utf8_and_keeps_serving() {
        let (socket, _dir, server) = start_server().await;
        assert!(send_frame(&socket, 3, &[0xff, 0xfe, 0xfd]).await.is_none());
        assert!(is_accepted(&send_request(&socket, TOKEN, 1).await));
        server.abort();
    }

    #[tokio::test]
    async fn run_rejects_malformed_json_and_keeps_serving() {
        let (socket, _dir, server) = start_server().await;
        for json in [
            "not json",
            "{}",
            r#"{"token":"test-token-12345","counter":1}"#,
        ] {
            let resp = send_frame(&socket, json.len() as u32, json.as_bytes()).await;
            assert!(
                matches!(&resp, Some(CaResponse::Error(e)) if e.starts_with("Invalid request format"))
            );
        }
        assert!(is_accepted(&send_request(&socket, TOKEN, 1).await));
        server.abort();
    }
}
