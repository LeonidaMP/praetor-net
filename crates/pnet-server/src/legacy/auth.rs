//! Server-side accounts and session tokens.
//!
//! Passwords are Argon2id hashes. A session token is shown once to the client;
//! only its SHA-256 hash is stored. `Hello` must carry a valid token when the
//! server has a database, and the character is loaded by the token's account,
//! never by the name the client asks for.
//!
//! Revoked, expired and unknown tokens get the same answer, so a caller cannot
//! use the error to test whether a token ever existed.

use crate::database::{AccountRecord, Database, SessionAccount, StoredSession};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::warn;

/// Thirty days. The launcher checks and extends the token when it joins or
/// opens the companion, so an active player never hits the expiry.
pub const SESSION_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const MAX_USERNAME: usize = 32;
const MAX_DISPLAY_NAME: usize = 48;
const MAX_PASSWORD: usize = 128;
const MIN_PASSWORD: usize = 8;
const TOKEN_BYTES: usize = 32;

#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub account_id: u64,
    pub token: String,
    pub username: String,
    pub display_name: String,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug)]
struct CachedSession {
    account_id: u64,
    username: String,
    display_name: String,
    expires_at_ms: u64,
}

/// Token verification without a database query. The game server loads every
/// unexpired session at startup; register, login, check and refresh update the
/// same cache, so a join never touches MariaDB.
#[derive(Default)]
pub struct SessionCache {
    entries: HashMap<String, CachedSession>,
}

impl SessionCache {
    pub fn from_stored(rows: Vec<StoredSession>) -> Self {
        let entries = rows
            .into_iter()
            .map(|row| {
                (
                    row.token_hash,
                    CachedSession {
                        account_id: row.account_id,
                        username: row.username,
                        display_name: row.display_name,
                        expires_at_ms: row.expires_at_ms,
                    },
                )
            })
            .collect();
        Self { entries }
    }

    pub fn insert(&mut self, session: &SessionInfo) {
        self.entries.insert(
            token_hash(&session.token),
            CachedSession {
                account_id: session.account_id,
                username: session.username.clone(),
                display_name: session.display_name.clone(),
                expires_at_ms: session.expires_at_ms,
            },
        );
    }

    pub fn remove(&mut self, token: &str) {
        self.entries.remove(&token_hash(token.trim()));
    }

    /// Verify a token for a join. An expired entry is dropped on access.
    pub fn verify(&mut self, token: &str) -> Result<Identity, AuthError> {
        let token = token.trim();
        if token.len() != TOKEN_BYTES * 2 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(AuthError::InvalidToken);
        }
        let hash = token_hash(token);
        let Some(session) = self.entries.get(&hash) else {
            return Err(AuthError::InvalidToken);
        };
        if session.expires_at_ms <= now_ms() {
            self.entries.remove(&hash);
            return Err(AuthError::InvalidToken);
        }
        Ok(Identity {
            account_id: session.account_id,
            username: session.username.clone(),
            display_name: session.display_name.clone(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub account_id: u64,
    pub username: String,
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthError {
    InvalidInput(String),
    UsernameTaken,
    BadCredentials,
    InvalidToken,
    Unavailable,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl AuthError {
    pub fn status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::UsernameTaken => 409,
            Self::BadCredentials | Self::InvalidToken => 401,
            Self::Unavailable => 503,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::InvalidInput(message) => message.clone(),
            Self::UsernameTaken => "That username is already registered.".into(),
            Self::BadCredentials => "Invalid username or password.".into(),
            Self::InvalidToken => "The session is missing, expired or revoked.".into(),
            Self::Unavailable => "Account storage is unavailable.".into(),
        }
    }
}

pub fn register(
    database: &Database,
    username: &str,
    password: &str,
    display_name: &str,
) -> Result<SessionInfo, AuthError> {
    let username = validate_username(username)?;
    validate_password(password)?;
    let display_name = validate_display_name(display_name)?;
    let key = username.to_lowercase();
    match database
        .find_account(&key)
        .map_err(|error| unavailable("read account", error))?
    {
        Some(_) => return Err(AuthError::UsernameTaken),
        None => {}
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error| {
            warn!("password hash failed: {error}");
            AuthError::Unavailable
        })?
        .to_string();
    let account = database
        .create_account(&username, &key, &display_name, &hash)
        .map_err(|error| {
            warn!("account insert failed: {error}");
            AuthError::Unavailable
        })?;
    new_session(database, &account)
}

pub fn login(
    database: &Database,
    username: &str,
    password: &str,
) -> Result<SessionInfo, AuthError> {
    if username.trim().is_empty() || username.chars().count() > MAX_USERNAME {
        return Err(AuthError::BadCredentials);
    }
    if password.is_empty() || password.chars().count() > MAX_PASSWORD {
        return Err(AuthError::BadCredentials);
    }
    let key = username.trim().to_lowercase();
    let account = database
        .find_account(&key)
        .map_err(|error| unavailable("read account", error))?
        .ok_or(AuthError::BadCredentials)?;
    let parsed = PasswordHash::new(&account.password_hash).map_err(|error| {
        warn!("stored password hash is unreadable: {error}");
        AuthError::Unavailable
    })?;
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|_| AuthError::BadCredentials)?;
    let _ = database.touch_account_login(account.id);
    new_session(database, &account)
}

/// Verify a token for a join. This is the hot path and does no password work.
#[allow(dead_code)]
pub fn verify(database: &Database, token: &str) -> Result<Identity, AuthError> {
    let token = token.trim();
    if token.len() != TOKEN_BYTES * 2 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AuthError::InvalidToken);
    }
    let hash = token_hash(token);
    let account = database
        .resolve_session(&hash, now_ms())
        .map_err(|error| unavailable("read session", error))?
        .ok_or(AuthError::InvalidToken)?;
    Ok(identity(account))
}

/// Check a valid token and extend its life without rotating it. The launcher
/// and companion can share one token, so neither signs the other out.
pub fn check(database: &Database, token: &str) -> Result<SessionInfo, AuthError> {
    let token = token.trim();
    if token.len() != TOKEN_BYTES * 2 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AuthError::InvalidToken);
    }
    let hash = token_hash(token);
    let account = database
        .resolve_session(&hash, now_ms())
        .map_err(|error| unavailable("read session", error))?
        .ok_or(AuthError::InvalidToken)?;
    let expires_at_ms = now_ms() + SESSION_TTL_MS;
    database
        .extend_session(&hash, expires_at_ms)
        .map_err(|error| unavailable("extend session", error))?;
    Ok(SessionInfo {
        account_id: account.account_id,
        token: token.to_string(),
        username: account.username,
        display_name: account.display_name,
        expires_at_ms,
    })
}

/// Rotate a valid token and extend its life. The old token stops working.
pub fn refresh(database: &Database, token: &str) -> Result<SessionInfo, AuthError> {
    let token = token.trim();
    if token.len() != TOKEN_BYTES * 2 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AuthError::InvalidToken);
    }
    let old_hash = token_hash(token);
    let account = database
        .resolve_session(&old_hash, now_ms())
        .map_err(|error| unavailable("read session", error))?
        .ok_or(AuthError::InvalidToken)?;
    let (new_token, expires_at_ms) = fresh_token()?;
    let new_hash = token_hash(&new_token);
    let rotated = database
        .rotate_session(&old_hash, &new_hash, account.account_id, expires_at_ms)
        .map_err(|error| unavailable("rotate session", error))?;
    if !rotated {
        return Err(AuthError::InvalidToken);
    }
    Ok(SessionInfo {
        account_id: account.account_id,
        token: new_token,
        username: account.username,
        display_name: account.display_name,
        expires_at_ms,
    })
}

fn new_session(database: &Database, account: &AccountRecord) -> Result<SessionInfo, AuthError> {
    let (token, expires_at_ms) = fresh_token()?;
    database
        .create_session(&token_hash(&token), account.id, expires_at_ms)
        .map_err(|error| unavailable("create session", error))?;
    Ok(SessionInfo {
        account_id: account.id,
        token,
        username: account.username.clone(),
        display_name: account.display_name.clone(),
        expires_at_ms,
    })
}

fn identity(account: SessionAccount) -> Identity {
    Identity {
        account_id: account.account_id,
        username: account.username,
        display_name: account.display_name,
    }
}

fn validate_username(username: &str) -> Result<String, AuthError> {
    let username = username.trim();
    if !(3..=MAX_USERNAME).contains(&username.chars().count()) {
        return Err(AuthError::InvalidInput(
            "The username must be 3 to 32 characters.".into(),
        ));
    }
    if !username
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(AuthError::InvalidInput(
            "Use only letters, digits, dot, dash or underscore in the username.".into(),
        ));
    }
    Ok(username.to_string())
}

fn validate_display_name(display_name: &str) -> Result<String, AuthError> {
    let display_name = display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > MAX_DISPLAY_NAME {
        return Err(AuthError::InvalidInput(
            "The display name must be 1 to 48 characters.".into(),
        ));
    }
    if display_name.chars().any(char::is_control) {
        return Err(AuthError::InvalidInput(
            "The display name contains control characters.".into(),
        ));
    }
    Ok(display_name.to_string())
}

fn validate_password(password: &str) -> Result<(), AuthError> {
    let length = password.chars().count();
    if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&length) {
        return Err(AuthError::InvalidInput(
            "The password must be 8 to 128 characters.".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
fn test_session(account_id: u64, expires_at_ms: u64) -> SessionInfo {
    SessionInfo {
        account_id,
        token: format!("{:064x}", account_id),
        username: format!("user{account_id}"),
        display_name: format!("User {account_id}"),
        expires_at_ms,
    }
}

#[test]
fn session_cache_verifies_without_a_database() {
    let mut cache = SessionCache::default();
    let session = test_session(7, now_ms() + 60_000);
    cache.insert(&session);
    assert_eq!(cache.verify(&session.token).unwrap().account_id, 7);
    assert!(cache.verify("not-a-token").is_err());

    let expired = test_session(8, 1);
    cache.insert(&expired);
    assert!(cache.verify(&expired.token).is_err());

    cache.remove(&session.token);
    assert!(cache.verify(&session.token).is_err());
}

#[cfg(test)]
fn test_database() -> Option<Database> {
    let url = std::env::var("PRAETOR_TEST_DATABASE_URL").ok()?;
    Database::connect(url.trim()).ok()
}

#[cfg(test)]
fn test_stamp() -> u128 {
    now_ms() as u128 % 1_000_000_000
}

/// Needs a database: PRAETOR_TEST_DATABASE_URL. Skipped otherwise.
#[cfg(test)]
#[test]
fn account_owns_character_and_tokens_rotate() {
    let Some(db) = test_database() else {
        return;
    };
    let stamp = test_stamp();
    let user_a = format!("lm{stamp}a");
    let user_b = format!("lm{stamp}b");
    let name = format!("Char{stamp}");
    let name_key = name.to_lowercase();
    let a = register(&db, &user_a, "correct-horse", "DbA").expect("register a");
    let account_a = verify(&db, &a.token).expect("verify a");
    db.create_character_for_account(account_a.account_id, &name, &name_key, 12, 3, 5, 99)
        .expect("create character");
    let loaded = db
        .load_character_for_account(account_a.account_id)
        .expect("load")
        .expect("character");
    assert_eq!((loaded.xp, loaded.level), (12, 3));
    assert_eq!(
        db.character_owner(&name_key).expect("owner"),
        Some(account_a.account_id)
    );

    let b = register(&db, &user_b, "another-horse", "DbB").expect("register b");
    let account_b = verify(&db, &b.token).expect("verify b");
    let checked = check(&db, &b.token).expect("check b");
    assert_eq!(checked.token, b.token);
    assert_eq!(
        verify(&db, &b.token)
            .expect("verify after check")
            .account_id,
        account_b.account_id
    );
    assert!(db
        .load_character_for_account(account_b.account_id)
        .expect("load b")
        .is_none());
    assert!(db
        .create_character_for_account(account_b.account_id, &name, &name_key, 0, 1, 0, 0)
        .is_err());

    let login_a = login(&db, &user_a, "correct-horse").expect("login a");
    assert_eq!(
        verify(&db, &login_a.token)
            .expect("verify login")
            .account_id,
        account_a.account_id
    );
    assert!(login(&db, &user_a, "wrong-password").is_err());
    assert!(register(&db, &user_a, "whatever-1", "Again").is_err());
    assert!(register(&db, "x", "short", "X").is_err());

    let refreshed = refresh(&db, &a.token).expect("refresh");
    assert!(verify(&db, &a.token).is_err());
    assert_eq!(
        verify(&db, &refreshed.token)
            .expect("verify refreshed")
            .account_id,
        account_a.account_id
    );

    // Two concurrent refreshes of one token must not both win.
    let other_db = db.clone();
    let other_token = login_a.token.clone();
    let thread = std::thread::spawn(move || refresh(&other_db, &other_token).is_ok());
    let first = refresh(&db, &login_a.token).is_ok();
    let second = thread.join().expect("refresh thread");
    assert!(first ^ second, "exactly one refresh must win");

    db.delete_account_for_test(&user_a.to_lowercase());
    db.delete_account_for_test(&user_b.to_lowercase());
}

fn fresh_token() -> Result<(String, u64), AuthError> {
    let mut bytes = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(|error| {
        warn!("random token failed: {error}");
        AuthError::Unavailable
    })?;
    let token = hex(&bytes);
    Ok((token, now_ms() + SESSION_TTL_MS))
}

fn token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn unavailable(action: &str, error: anyhow::Error) -> AuthError {
    warn!("{action} failed: {error}");
    AuthError::Unavailable
}
