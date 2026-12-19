//! Certificate Authority core logic, IPC types, and framing helpers.

use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use log::{debug, error, info};
use rand::rand_core::{Rng, UnwrapErr};
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use ssh_key::{
    PublicKey,
    certificate::{Builder as CertBuilder, CertType, Certificate},
    private::PrivateKey,
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::Zeroizing;

/// Maximum size (in bytes) for a single IPC message on the Unix socket.
pub const MAX_MESSAGE_SIZE: u32 = 65_536;

pub mod ca_client;
pub mod ca_server;
mod readers;

pub mod config {
    use serde::Deserialize;
    use std::path::PathBuf;

    #[derive(Deserialize, Debug, Clone)]
    pub struct Ca {
        pub user_list_file: PathBuf,
        pub default_user_template: PathBuf,
        pub host_inventory: PathBuf,
        pub ca_key: PathBuf,
    }
}

#[derive(Debug, Error)]
pub enum CaError {
    #[error("wrong public key for host: {0}")]
    WrongPublicKey(String),
}

pub struct CertificateAuthority {
    private_key: PrivateKey,
    config: config::Ca,
}

impl CertificateAuthority {
    pub fn new(ca_config: &config::Ca) -> Result<Self> {
        let key_buffer = Zeroizing::new(fs::read(&ca_config.ca_key)?);
        Ok(Self {
            private_key: PrivateKey::from_openssh(key_buffer)?,
            config: ca_config.clone(),
        })
    }

    fn build_and_sign(
        &self,
        cert_type: CertType,
        name: &str,
        public_key: &PublicKey,
        validity_days: u16,
        principals: Vec<String>,
        extensions: Vec<String>,
    ) -> Result<Certificate> {
        let prefix = if cert_type == CertType::User {
            "user"
        } else {
            "host"
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut rng = UnwrapErr(SysRng);
        let mut builder = CertBuilder::new_with_random_nonce(
            &mut rng,
            public_key,
            now,
            now + u64::from(validity_days) * 86_400,
        )?;
        builder.serial(rng.next_u64())?;
        builder.key_id(format!("{prefix}-{name}-{now}"))?;
        builder.cert_type(cert_type)?;
        for p in principals {
            debug!("adding principal: {p}");
            let _ = builder.valid_principal(p);
        }
        builder.comment(public_key.comment().clone())?;
        for ext in extensions {
            builder.extension(ext, "")?;
        }
        builder.sign(&self.private_key).map_err(|e| {
            error!("signing failed: {e}");
            e.into()
        })
    }

    pub fn sign_certificate(&self, user: &str, public_key: &PublicKey) -> Result<Certificate> {
        info!("signing key for user {user}");
        let d = readers::read_user_defaults(user, &self.config)?;
        self.build_and_sign(
            CertType::User,
            user,
            public_key,
            d.validity_in_days,
            d.principals,
            d.extensions,
        )
    }

    pub fn check_public_key(&self, public_key: &str) -> Option<String> {
        readers::find_config_by_public_key(public_key, &self.config).map(|(host, _)| host)
    }

    pub fn sign_host_certificate(
        &self,
        host_name: &str,
        public_key: &PublicKey,
    ) -> Result<Certificate> {
        info!("signing key for host {host_name}");
        let host = readers::read_host_config(host_name, &self.config)?;
        let config_key = PublicKey::from_openssh(&host.public_key)
            .map_err(|_| CaError::WrongPublicKey(host_name.to_string()))?;
        if config_key.key_data() != public_key.key_data() {
            error!("Key Mismatch for host {host_name}");
            return Err(CaError::WrongPublicKey(host_name.to_string()).into());
        }
        self.build_and_sign(
            CertType::Host,
            host_name,
            public_key,
            host.validity_in_days,
            host.hostnames,
            host.extensions,
        )
    }
}

pub(crate) fn read_toml_file<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = fs::read_to_string(path).inspect_err(|e| error!("failed to read {path:?}: {e}"))?;
    Ok(toml::from_str(&text)?)
}

pub fn key_from_openssh(openssh_key: &str) -> Result<PublicKey> {
    Ok(PublicKey::from_openssh(openssh_key)?)
}

pub(crate) async fn write_frame<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_MESSAGE_SIZE as usize {
        bail!(
            "Message size {} exceeds maximum allowed {MAX_MESSAGE_SIZE}",
            bytes.len()
        );
    }
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

pub(crate) async fn read_frame_str(stream: &mut UnixStream) -> Result<String> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_MESSAGE_SIZE {
        bail!("Message size {len} exceeds maximum allowed {MAX_MESSAGE_SIZE}");
    }
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).await?;
    Ok(String::from_utf8(buf)?)
}

#[derive(Serialize, Deserialize, Debug)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
pub enum CaRequest {
    SignCertificate {
        user: String,
        #[cfg_attr(feature = "arbitrary", arbitrary(with = arbitrary_public_key))]
        public_key: PublicKey,
    },
    CheckPublicKey {
        #[cfg_attr(feature = "arbitrary", arbitrary(with = arbitrary_public_key))]
        public_key: PublicKey,
    },
    SignHostCertificate {
        host_name: String,
        #[cfg_attr(feature = "arbitrary", arbitrary(with = arbitrary_public_key))]
        public_key: PublicKey,
    },
}

#[cfg(feature = "arbitrary")]
pub fn arbitrary_public_key(u: &mut Unstructured) -> arbitrary::Result<PublicKey> {
    let bytes: [u8; 32] = u.arbitrary()?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .map_err(|_| arbitrary::Error::IncorrectFormat)?;
    Ok(PublicKey::from(ssh_key::public::KeyData::Ed25519(
        vk.into(),
    )))
}

#[derive(Serialize, Deserialize, Debug)]
pub enum CaResponse {
    SignedCertificate(Certificate),
    Error(String),
    KeyFound(Option<String>),
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AuthenticatedRequest {
    pub token: String,
    pub counter: u64,
    pub request: CaRequest,
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use ssh_key::{Algorithm, LineEnding};
    use tempfile::TempDir;

    pub(crate) fn random_key() -> PrivateKey {
        PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap()
    }

    pub(crate) fn setup_ca(
        user_list: &str,
        user_template: &str,
    ) -> (TempDir, config::Ca, CertificateAuthority) {
        let dir = TempDir::new().unwrap();
        let base = dir.path();
        let ca_key = base.join("ca_key");
        let user_list_file = base.join("user.toml");
        let default_user_template = base.join("user_default.toml");
        let host_inventory = base.join("hosts");
        fs::write(&ca_key, random_key().to_openssh(LineEnding::LF).unwrap()).unwrap();
        fs::write(&user_list_file, user_list).unwrap();
        fs::write(&default_user_template, user_template).unwrap();
        fs::create_dir(&host_inventory).unwrap();
        let cfg = config::Ca {
            user_list_file,
            ca_key,
            default_user_template,
            host_inventory,
        };
        let ca = CertificateAuthority::new(&cfg).unwrap();
        (dir, cfg, ca)
    }

    pub(crate) fn write_host(dir: &Path, name: &str, pub_key: &str, hostname: &str) {
        let toml = format!(
            "public_key = \"{pub_key}\"\nvalidity_in_days = 30\nhostnames = [\"{hostname}\"]\nextensions = []\n"
        );
        fs::write(dir.join(format!("{name}.toml")), toml).unwrap();
    }
}

#[cfg(test)]
mod test {
    use super::test_support::{random_key, setup_ca, write_host};
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn sign_certificate() {
        let _ = env_logger::try_init();
        let authority = CertificateAuthority {
            private_key: random_key(),
            config: config::Ca {
                user_list_file: PathBuf::from("./config/user.toml"),
                ca_key: PathBuf::from("./config/ca_key"),
                default_user_template: PathBuf::from("./config/user_default.toml"),
                host_inventory: PathBuf::from("./config/hosts/"),
            },
        };
        let cert = authority
            .sign_certificate("test", random_key().public_key())
            .unwrap();
        println!("cert: {:?}", cert.extensions());
    }

    #[test]
    fn test_sign_certificate_principals() {
        let (_dir, _cfg, ca) = setup_ca(
            "[users]",
            "validity_in_days = 1\nprincipals = [\"{{ user_name }}\", \"admin\"]\nextensions = [\"permit-pty\", \"permit-port-forwarding\"]\n",
        );
        let cert = ca
            .sign_certificate("testuser", random_key().public_key())
            .unwrap();
        assert_eq!(cert.cert_type(), CertType::User);
        assert!(cert.key_id().starts_with("user-testuser-"));
        assert_eq!(cert.valid_principals(), &["testuser", "admin"]);
        assert!(cert.extensions().contains_key("permit-pty"));
        assert!(cert.extensions().contains_key("permit-port-forwarding"));
    }

    #[test]
    fn test_sign_certificate_validity() {
        let (_dir, _cfg, ca) = setup_ca(
            "[users]",
            "validity_in_days = 7\nprincipals = [\"{{ user_name }}\"]\nextensions = []\n",
        );
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = ca
            .sign_certificate("testuser", random_key().public_key())
            .unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(cert.valid_after() >= before && cert.valid_after() <= after);
        assert_eq!(cert.valid_before() - cert.valid_after(), 7 * 86_400);
    }

    #[test]
    fn test_check_public_key_found() {
        let (_dir, cfg, ca) = setup_ca("[users]", "");
        let host_pub = random_key().public_key().to_openssh().unwrap();
        write_host(
            &cfg.host_inventory,
            "myserver",
            &host_pub,
            "myserver.example.com",
        );
        let search = host_pub
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(ca.check_public_key(&search), Some("myserver".into()));
    }

    #[test]
    fn test_check_public_key_not_found() {
        let (_dir, _cfg, ca) = setup_ca("[users]", "");
        let unknown_pub = random_key().public_key().to_openssh().unwrap();
        let search = unknown_pub
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(ca.check_public_key(&search), None);
    }
}
