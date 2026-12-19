use anyhow::Result;
use log::warn;
use nix::unistd::User;
use pam::Client;

use crate::identiy_handlers::{Credential, Error, UserAuthenticator};

/// A `UserAuthenticator` that uses PAM to authenticate users.
#[derive(Clone)]
pub(super) struct PamAuthenticator {}
impl UserAuthenticator for PamAuthenticator {
    fn authenticate(&self, username: &str, credential: Credential) -> Result<bool> {
        match credential {
            Credential::Password(password) => pam_authenticate_user(username, password),
        }
    }
    fn clone_box(&self) -> Box<dyn UserAuthenticator + Send + Sync> {
        Box::new(self.clone())
    }
}

/// Authenticates a user using PAM.
///
/// # Arguments
///
/// * `user` - The username to authenticate.
/// * `password` - The password to use for authentication.
///
/// # Returns
///
/// A `Result` containing `true` if the user is authenticated, `false` otherwise, or an error.
pub fn pam_authenticate_user(user: &str, password: &str) -> Result<bool> {
    if user == "root" {
        warn!("forbidden user was provided: {}", user);
        return Err(Error::ForbiddenUser(user.to_string()).into());
    }
    if let Ok(Some(u)) = User::from_name(user) {
        if u.uid.as_raw() < 1000 {
            warn!("system account login attempt blocked: {}", user);
            return Err(Error::ForbiddenUser(user.to_string()).into());
        }
    }

    let mut auth = Client::with_password("login")?;
    auth.conversation_mut().set_credentials(user, password);

    auth.authenticate()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::pam_authenticate_user;
    use crate::identiy_handlers::Error;

    fn is_forbidden(result: anyhow::Result<bool>) -> bool {
        matches!(
            result.map_err(|e| e.downcast::<Error>()),
            Err(Ok(Error::ForbiddenUser(_)))
        )
    }

    /// Root is refused before PAM is called.
    #[test]
    fn root_is_forbidden() {
        assert!(is_forbidden(pam_authenticate_user("root", "anything")));
    }

    /// Accounts with a UID below 1000 are refused before PAM is called.
    /// Uses the first such account in /etc/passwd; skips if there is none.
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
            eprintln!("no system account in /etc/passwd, skipping");
            return;
        };
        assert!(
            is_forbidden(pam_authenticate_user(&user, "anything")),
            "{user} must be refused"
        );
    }
}
