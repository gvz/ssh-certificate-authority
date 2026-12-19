//! Reading and parsing the main server configuration file.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::certificat_authority::config::Ca;
use crate::identiy_handlers::IndentityHanderConfig;
use crate::ssh_server::SshServerConfig;

#[derive(Deserialize, Debug)]
pub struct Config {
    pub ssh: SshServerConfig,
    pub ca: Ca,
    pub identity_handlers: IndentityHanderConfig,
}

pub fn read_config(file_path: &str) -> Result<Config> {
    let path = Path::new(file_path);
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Config file {file_path} not readable"))?;
    let mut config: Config = toml::from_str(&raw)?;
    let root = path.parent().unwrap();
    for p in [
        &mut config.ca.ca_key,
        &mut config.ca.default_user_template,
        &mut config.ca.user_list_file,
        &mut config.ca.host_inventory,
    ] {
        if !p.has_root() {
            *p = root.join(&*p);
        }
    }
    ensure!(
        config.ca.ca_key.exists(),
        "CA key file {:?} not found",
        config.ca.ca_key
    );
    Ok(config)
}

#[cfg(test)]
mod test {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn read_config_test() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("test_key");
        fs::write(&key_path, b"test key data").unwrap();
        let config_path = dir.path().join("config.toml");
        fs::write(
            &config_path,
            format!(
                "[ssh]\nbind = \"127.0.0.1\"\nport = 2222\nprivate_key = \"/etc/ssh/ssh_host_ed25519_key\"\n\n\
                 [ca]\nca_key = \"{}\"\ncertificate_validity_days = 30\n\
                 user_list_file = \"../test_data/test_key\"\ndefault_user_template = \"../test_data/test_key\"\n\
                 host_inventory = \"../test_data/\"\n\n[identity_handlers]\nuser_authenticators = [\"pam\"]\n",
                key_path.to_str().unwrap()
            ),
        )
        .unwrap();
        let config = read_config(config_path.to_str().unwrap()).unwrap();
        println!("config: {config:?}");
    }
}
