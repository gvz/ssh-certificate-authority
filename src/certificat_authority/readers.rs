//! Host config and user template readers for the CA.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail, ensure};
use glob::glob;
use log::{debug, error, warn};
use minijinja::{Environment, context};
use serde::Deserialize;
use ssh_key::PublicKey;

use super::{config, read_toml_file};

/// Maximum template size (64 KiB) to defend against adversarial minijinja allocation.
const MAX_TEMPLATE_SIZE: usize = 64 * 1024;

#[derive(Deserialize, Debug)]
pub struct HostConfig {
    pub public_key: String,
    pub validity_in_days: u16,
    pub hostnames: Vec<String>,
    pub extensions: Vec<String>,
}

#[derive(Deserialize, Debug)]
pub struct UserDefaults {
    pub validity_in_days: u16,
    pub principals: Vec<String>,
    pub extensions: Vec<String>,
}

#[derive(Deserialize, Debug)]
struct UserList {
    users: HashMap<String, PathBuf>,
}

fn ensure_path_within_directory(candidate: &Path, base_dir: &Path) -> Result<PathBuf> {
    let base = base_dir
        .canonicalize()
        .map_err(|e| anyhow!("failed to resolve inventory directory: {e}"))?;
    let path = candidate
        .canonicalize()
        .map_err(|e| anyhow!("failed to resolve host config path: {e}"))?;
    ensure!(
        path.starts_with(&base),
        "path traversal detected in host name"
    );
    Ok(path)
}

pub fn read_host_config(host_name: &str, config: &config::Ca) -> Result<HostConfig> {
    let path = config.host_inventory.join(format!("{host_name}.toml"));
    read_toml_file(&ensure_path_within_directory(
        &path,
        &config.host_inventory,
    )?)
}

pub fn find_config_by_public_key(
    public_key: &str,
    config: &config::Ca,
) -> Option<(String, HostConfig)> {
    let search_key = PublicKey::from_openssh(public_key).ok()?;
    let inventory = config.host_inventory.canonicalize().ok()?;
    glob(&format!("{}/**/*.toml", inventory.to_str()?))
        .ok()?
        .flatten()
        .find_map(|file| {
            let canonical = file.canonicalize().ok()?;
            if !canonical.starts_with(&inventory) {
                warn!("skipping file outside inventory directory: {canonical:?}");
                return None;
            }
            let hc: HostConfig = read_toml_file(&file).ok()?;
            let key = PublicKey::from_openssh(&hc.public_key).ok()?;
            if key.key_data() == search_key.key_data() {
                debug!("host for public key found: {:?}", hc.hostnames.first());
                return Some((file.file_stem()?.to_str()?.to_string(), hc));
            }
            None
        })
}

pub fn read_user_defaults(user: &str, config: &config::Ca) -> Result<UserDefaults> {
    let user_list: UserList = read_toml_file(&config.user_list_file)?;
    let template_path = match user_list.users.get(user) {
        Some(p) if p.is_relative() => config
            .user_list_file
            .parent()
            .expect("user list file has no parent")
            .join(p),
        Some(p) => p.clone(),
        None => config.default_user_template.clone(),
    };
    let text = fs::read_to_string(&template_path)
        .inspect_err(|e| error!("failed to read user template {template_path:?}: {e}"))?;
    if text.len() > MAX_TEMPLATE_SIZE {
        bail!(
            "user template {template_path:?} exceeds maximum allowed size of {MAX_TEMPLATE_SIZE} bytes"
        );
    }
    let rendered = Environment::new().render_str(&text, context!(user_name => user))?;
    Ok(toml::from_str(&rendered)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificat_authority::test_support::{setup_ca, write_host};
    use tempfile::TempDir;

    const TEST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPvWF5WtFPlxWSSr4xSg5sAR7Wdp5zZd7hqmZvC4Fkj";

    #[test]
    fn test_ensure_path_within_directory_valid() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("valid.toml");
        fs::write(&file, "test").unwrap();
        assert_eq!(
            ensure_path_within_directory(&file, dir.path()).unwrap(),
            file.canonicalize().unwrap()
        );
    }

    #[test]
    fn test_ensure_path_within_directory_rejects_traversal() {
        let dir = TempDir::new().unwrap();
        let outside = dir.path().parent().unwrap().join("outside.toml");
        fs::write(&outside, "test").unwrap();
        let err = ensure_path_within_directory(&dir.path().join("../outside.toml"), dir.path())
            .unwrap_err();
        assert!(err.to_string().contains("path traversal"));
    }

    #[test]
    fn test_ensure_path_within_directory_rejects_absolute_outside() {
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        let outside = dir2.path().join("outside.toml");
        fs::write(&outside, "test").unwrap();
        let err = ensure_path_within_directory(&outside, dir1.path()).unwrap_err();
        assert!(err.to_string().contains("path traversal"));
    }

    #[test]
    #[cfg(unix)]
    fn test_ensure_path_within_directory_rejects_symlink_escape() {
        let dir = TempDir::new().unwrap();
        let outside = dir.path().parent().unwrap().join("outside.toml");
        fs::write(&outside, "test").unwrap();
        let link = dir.path().join("symlink.toml");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let err = ensure_path_within_directory(&link, dir.path()).unwrap_err();
        assert!(err.to_string().contains("path traversal"));
    }

    #[test]
    fn test_ensure_path_within_directory_nested_valid() {
        let dir = TempDir::new().unwrap();
        let nested = dir.path().join("subdir1/subdir2");
        fs::create_dir_all(&nested).unwrap();
        let file = nested.join("nested.toml");
        fs::write(&file, "test").unwrap();
        assert_eq!(
            ensure_path_within_directory(&file, dir.path()).unwrap(),
            file.canonicalize().unwrap()
        );
    }

    #[test]
    fn test_find_config_by_public_key_match() {
        let (_dir, cfg, _) = setup_ca("[users]", "");
        write_host(
            &cfg.host_inventory,
            "testhost",
            &format!("{TEST_KEY} comment"),
            "testhost.example.com",
        );
        let (host, hc) = find_config_by_public_key(TEST_KEY, &cfg).unwrap();
        assert_eq!(host, "testhost");
        assert_eq!(hc.validity_in_days, 30);
        assert_eq!(hc.hostnames, vec!["testhost.example.com"]);
    }

    #[test]
    fn test_find_config_by_public_key_no_match() {
        let (_dir, cfg, _) = setup_ca("[users]", "");
        write_host(
            &cfg.host_inventory,
            "testhost",
            &format!("{TEST_KEY} comment"),
            "testhost.example.com",
        );
        let other =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDifferentKeyDataHereXXXXXXXXXXXXXXXXXXXXX";
        assert!(find_config_by_public_key(other, &cfg).is_none());
    }

    #[test]
    fn test_find_config_by_public_key_malformed_key() {
        let (_dir, cfg, _) = setup_ca("[users]", "");
        write_host(
            &cfg.host_inventory,
            "testhost",
            "ssh-ed25519",
            "testhost.example.com",
        );
        assert!(find_config_by_public_key(TEST_KEY, &cfg).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn test_find_config_by_public_key_skips_symlink_escape() {
        let outside = TempDir::new().unwrap();
        let (_dir, cfg, _) = setup_ca("[users]", "");
        write_host(outside.path(), "evil", TEST_KEY, "evil.example.com");
        std::os::unix::fs::symlink(
            outside.path().join("evil.toml"),
            cfg.host_inventory.join("evil.toml"),
        )
        .unwrap();
        assert!(find_config_by_public_key(TEST_KEY, &cfg).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn test_find_config_by_public_key_skips_dangling_symlink() {
        let (_dir, cfg, _) = setup_ca("[users]", "");
        std::os::unix::fs::symlink(
            cfg.host_inventory.join("missing.toml"),
            cfg.host_inventory.join("a_dangling.toml"),
        )
        .unwrap();
        write_host(
            &cfg.host_inventory,
            "testhost",
            TEST_KEY,
            "testhost.example.com",
        );
        assert_eq!(
            find_config_by_public_key(TEST_KEY, &cfg).unwrap().0,
            "testhost"
        );
    }

    #[test]
    fn read_user_defaults_test() {
        let cfg = config::Ca {
            user_list_file: PathBuf::from("./config/user.toml"),
            default_user_template: PathBuf::from("./config/user_default.toml"),
            ca_key: PathBuf::from("./config/ca_key"),
            host_inventory: PathBuf::from("./config/hosts"),
        };
        let defaults = read_user_defaults("test", &cfg).unwrap();
        println!("{:?}", defaults.validity_in_days);
    }

    #[test]
    fn test_template_rendering_username_substitution() {
        let (_dir, cfg, _) = setup_ca(
            "[users]",
            "validity_in_days = 1\nprincipals = [\"{{ user_name }}\", \"{{ user_name }}-admin\"]\nextensions = [\"permit-pty\"]\n",
        );
        let res = read_user_defaults("alice", &cfg).unwrap();
        assert_eq!(res.principals, vec!["alice", "alice-admin"]);
        assert_eq!(res.validity_in_days, 1);
        assert_eq!(res.extensions, vec!["permit-pty"]);
    }

    #[test]
    fn test_user_specific_template_override() {
        let (dir, cfg, _) = setup_ca(
            "[users]\nadmin = \"admin_template.toml\"\n",
            "validity_in_days = 1\nprincipals = [\"{{ user_name }}\"]\nextensions = [\"permit-pty\"]\n",
        );
        fs::write(
            dir.path().join("admin_template.toml"),
            "validity_in_days = 30\nprincipals = [\"{{ user_name }}\", \"root\", \"admin\"]\nextensions = [\"permit-pty\", \"permit-port-forwarding\", \"permit-agent-forwarding\"]\n",
        )
        .unwrap();
        let admin = read_user_defaults("admin", &cfg).unwrap();
        assert_eq!(admin.validity_in_days, 30);
        assert_eq!(admin.principals, vec!["admin", "root", "admin"]);
        assert_eq!(admin.extensions.len(), 3);

        let regular = read_user_defaults("regularuser", &cfg).unwrap();
        assert_eq!(regular.validity_in_days, 1);
        assert_eq!(regular.principals, vec!["regularuser"]);
        assert_eq!(regular.extensions, vec!["permit-pty"]);
    }

    #[test]
    fn test_relative_path_resolution() {
        let (dir, cfg, _) = setup_ca(
            "[users]\nspecial = \"templates/special.toml\"\n",
            "validity_in_days = 1\nprincipals = [\"{{ user_name }}\"]\nextensions = []\n",
        );
        let templates = dir.path().join("templates");
        fs::create_dir(&templates).unwrap();
        fs::write(
            templates.join("special.toml"),
            "validity_in_days = 5\nprincipals = [\"{{ user_name }}\"]\nextensions = []\n",
        )
        .unwrap();
        assert_eq!(
            read_user_defaults("special", &cfg)
                .unwrap()
                .validity_in_days,
            5
        );
    }

    #[test]
    fn test_empty_extensions() {
        let (_dir, cfg, _) = setup_ca(
            "[users]",
            "validity_in_days = 1\nprincipals = [\"{{ user_name }}\"]\nextensions = []\n",
        );
        assert!(
            read_user_defaults("testuser", &cfg)
                .unwrap()
                .extensions
                .is_empty()
        );
    }
}
