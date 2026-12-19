//! Pluggable user authentication handlers (currently PAM).

use anyhow::Result;
use log::{error, warn};
use nix::unistd::User;
use pam::Client;
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("user {0} is forbidden from logging in")]
    ForbiddenUser(String),
}

#[derive(Deserialize, Debug)]
pub(crate) struct IndentityHanderConfig {
    pub user_authenticators: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct UserAuthenticator;

impl UserAuthenticator {
    pub(crate) fn authenticate(&self, user: &str, password: &str) -> Result<bool> {
        if user == "root" || matches!(User::from_name(user), Ok(Some(u)) if u.uid.as_raw() < 1000) {
            warn!("forbidden login attempt blocked: {user}");
            return Err(Error::ForbiddenUser(user.to_string()).into());
        }
        let mut auth = Client::with_password("login")?;
        auth.conversation_mut().set_credentials(user, password);
        auth.authenticate()?;
        Ok(true)
    }
}

pub(crate) fn setup_user_authenticators(enabled: Vec<String>) -> Result<Vec<UserAuthenticator>> {
    enabled
        .into_iter()
        .map(|name| match name.as_str() {
            "pam" => Ok(UserAuthenticator),
            other => {
                error!("unknown user authenticator: {other}");
                panic!("unknown user authenticator: {other}");
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Error, UserAuthenticator};

    fn is_forbidden(result: anyhow::Result<bool>) -> bool {
        matches!(
            result.map_err(|e| e.downcast::<Error>()),
            Err(Ok(Error::ForbiddenUser(_)))
        )
    }

    #[test]
    fn root_is_forbidden() {
        assert!(is_forbidden(
            UserAuthenticator.authenticate("root", "anything")
        ));
    }

    #[test]
    fn system_accounts_are_forbidden() {
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let system_user = passwd.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let uid: u32 = fields.nth(1)?.parse().ok()?;
            (uid > 0 && uid < 1000).then(|| name.to_string())
        });
        let Some(user) = system_user else {
            return;
        };
        assert!(
            is_forbidden(UserAuthenticator.authenticate(&user, "anything")),
            "{user} must be refused"
        );
    }
}
