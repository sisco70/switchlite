//! Local authentication with bcrypt passwords and SQLite sessions for the Web UI.

use chrono::Duration;

use crate::models::{Session, User};
use crate::store::{Store, StoreError};

/// Name of the HTTP session cookie.
pub const SESSION_COOKIE: &str = "switchlite_session";

/// Default session lifetime (365 days for homelab use; max 20 rows in SQLite).
pub const DEFAULT_SESSION_TTL_DAYS: i64 = 365;

/// Errors returned by the authentication manager.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("bcrypt error: {0}")]
    Bcrypt(#[from] bcrypt::BcryptError),
    #[error("{0}")]
    InvalidInput(String),
}

/// Result alias for authentication operations.
pub type Result<T> = std::result::Result<T, AuthError>;

/// Generates a bcrypt hash of the plaintext password using the default cost.
pub fn hash_password(plain: &str) -> Result<String> {
    Ok(bcrypt::hash(plain, bcrypt::DEFAULT_COST)?)
}

/// Verifies whether the plaintext password matches the stored bcrypt hash.
pub fn verify_password(hash: &str, plain: &str) -> bool {
    bcrypt::verify(plain, hash).unwrap_or(false)
}

/// Coordinates initial admin setup, bcrypt login, and SQLite session management.
#[derive(Debug, Clone)]
pub struct AuthManager {
    store: Store,
    ttl: Duration,
}

impl AuthManager {
    /// Creates an `AuthManager` with the default 365-day session lifetime.
    pub fn new(store: Store) -> Self {
        Self {
            store,
            ttl: Duration::days(DEFAULT_SESSION_TTL_DAYS),
        }
    }

    /// Creates an `AuthManager` with a custom session TTL.
    pub fn with_ttl(store: Store, ttl: Duration) -> Self {
        Self { store, ttl }
    }

    /// Returns the configured session lifetime.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Generates a bcrypt hash of the plaintext password (`bcrypt::DEFAULT_COST`).
    pub fn hash_password(plain: &str) -> Result<String> {
        hash_password(plain)
    }

    /// Verifies whether the plaintext password matches the bcrypt hash.
    pub fn verify_password(hash: &str, plain: &str) -> bool {
        verify_password(hash, plain)
    }

    /// Returns `true` if no user exists in the database yet (first-run setup).
    pub fn needs_setup(&self) -> Result<bool> {
        Ok(self.store.user_count()? == 0)
    }

    /// Creates the initial administrator account with a bcrypt-hashed password.
    pub fn setup_admin(&self, username: &str, password: &str) -> Result<User> {
        let user = username.trim();
        if user.is_empty() || password.is_empty() {
            return Err(AuthError::InvalidInput(
                "username and password are required".into(),
            ));
        }
        let hash = Self::hash_password(password)?;
        Ok(self.store.create_user(user, &hash, "admin")?)
    }

    /// Verifies credentials and returns the authenticated user if valid.
    pub fn authenticate(&self, username: &str, password: &str) -> Result<Option<User>> {
        let Some(user) = self.store.get_user_by_username(username)? else {
            return Ok(None);
        };
        if !Self::verify_password(&user.password_hash, password) {
            return Ok(None);
        }
        Ok(Some(user))
    }

    /// Creates a new persistent session for `user_id` and returns the token.
    pub fn create_session(&self, user_id: i64) -> Result<String> {
        Ok(self.store.create_session(user_id, self.ttl)?)
    }

    /// Retrieves a valid session by token.
    pub fn get_session(&self, token: &str) -> Result<Option<Session>> {
        if token.is_empty() {
            return Ok(None);
        }
        Ok(self.store.get_session(token)?)
    }

    /// Revokes an active session by deleting it from the database.
    pub fn logout(&self, token: &str) -> Result<()> {
        if token.is_empty() {
            return Ok(());
        }
        Ok(self.store.delete_session(token)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_lifecycle() {
        let store = Store::open(":memory:").expect("open memory store");
        let auth = AuthManager::new(store);

        assert!(auth.needs_setup().expect("initial needs_setup"));

        let admin = auth
            .setup_admin("admin", "super-secret")
            .expect("setup_admin");
        assert_eq!(admin.username, "admin");
        assert_eq!(admin.role, "admin");
        assert!(!auth.needs_setup().expect("needs_setup after setup"));

        assert!(auth
            .authenticate("admin", "wrong")
            .expect("auth fail")
            .is_none());
        let ok = auth
            .authenticate("admin", "super-secret")
            .expect("auth ok")
            .expect("authenticated user");
        assert_eq!(ok.id, admin.id);

        let token = auth.create_session(admin.id).expect("create_session");
        let sess = auth
            .get_session(&token)
            .expect("get_session")
            .expect("session present");
        assert_eq!(sess.username, "admin");

        auth.logout(&token).expect("logout");
        assert!(auth.get_session(&token).expect("post logout").is_none());
    }
}
