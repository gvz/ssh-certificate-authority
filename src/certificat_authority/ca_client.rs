//! Unix-socket IPC client for the Certificate Authority.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;
use log::{debug, error};
use tokio::net::UnixStream;

use super::{AuthenticatedRequest, CaRequest, CaResponse, read_frame_str, write_frame};

#[derive(Clone)]
pub struct CaClient {
    socket_path: String,
    auth_token: String,
    counter: Arc<AtomicU64>,
}

impl CaClient {
    pub fn new(socket_path: String, auth_token: String) -> Self {
        Self {
            socket_path,
            auth_token,
            counter: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn send_request(&self, request: CaRequest) -> Result<CaResponse> {
        debug!("connecting to: {}", self.socket_path);
        let mut stream = UnixStream::connect(&self.socket_path).await?;
        let counter = self
            .counter
            .fetch_add(1, Ordering::SeqCst)
            .checked_add(1)
            .ok_or_else(|| {
                error!("IPC counter exhausted after 2^64 requests; CA must be restarted");
                anyhow::anyhow!("IPC counter exhausted: restart the CA process to restore service")
            })?;
        let auth_request = AuthenticatedRequest {
            token: self.auth_token.clone(),
            counter,
            request,
        };
        write_frame(&mut stream, &auth_request).await?;
        let response_json = read_frame_str(&mut stream).await?;
        debug!("read from {}: {response_json}", self.socket_path);
        Ok(serde_json::from_str(&response_json)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> CaClient {
        CaClient::new("/tmp/test.sock".into(), "test-token".into())
    }

    #[test]
    fn test_counter_starts_at_zero() {
        assert_eq!(client().counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_counter_increment_behavior() {
        let c = client();
        assert_eq!(c.counter.fetch_add(1, Ordering::SeqCst) + 1, 1);
        assert_eq!(c.counter.fetch_add(1, Ordering::SeqCst) + 1, 2);
        assert_eq!(c.counter.fetch_add(1, Ordering::SeqCst) + 1, 3);
    }

    #[test]
    fn test_cloned_clients_share_counter() {
        let c1 = client();
        let c2 = c1.clone();
        assert_eq!(c1.counter.fetch_add(1, Ordering::SeqCst) + 1, 1);
        assert_eq!(c2.counter.fetch_add(1, Ordering::SeqCst) + 1, 2);
        assert_eq!(c1.counter.load(Ordering::SeqCst), 2);
        assert_eq!(c2.counter.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn test_counter_thread_safety() {
        let c = Arc::new(client());
        let handles: Vec<_> = (0..10)
            .map(|_| {
                let c = Arc::clone(&c);
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        c.counter.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(c.counter.load(Ordering::SeqCst), 1000);
    }

    #[test]
    fn test_counter_near_max() {
        let c = client();
        c.counter.store(u64::MAX - 2, Ordering::SeqCst);
        assert_eq!(
            c.counter.fetch_add(1, Ordering::SeqCst).checked_add(1),
            Some(u64::MAX - 1)
        );
        assert_eq!(
            c.counter.fetch_add(1, Ordering::SeqCst).checked_add(1),
            Some(u64::MAX)
        );
        let prev = c.counter.fetch_add(1, Ordering::SeqCst);
        assert_eq!(prev, u64::MAX);
        assert!(prev.checked_add(1).is_none());
    }
}
