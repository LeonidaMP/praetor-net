//! MariaDB/MySQL character store.
//!
//! The server keeps `progression.json` as a timestamped backup. When
//! `--database-url` (or `PRAETOR_DATABASE_URL`) is set, characters live in
//! MariaDB. The schema is created on startup; a server with no database keeps
//! using the JSON file exactly as before.
//!
//! The table is deliberately one row per character, keyed by the case-folded
//! player name. It can be read from other tools (website, admin panel) without
//! touching the game protocol.

use crate::protocol::Vec3;
use anyhow::{Context, Result};
use mysql::prelude::*;
use mysql::{params, Opts, Pool};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

/// Each migration runs once. Keep them in order; never edit an old one.
const MIGRATIONS: &[(i32, &str)] = &[
    (
        1,
        r#"CREATE TABLE IF NOT EXISTS characters (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            name VARCHAR(24) NOT NULL,
            name_key VARCHAR(24) NOT NULL,
            xp INT UNSIGNED NOT NULL DEFAULT 0,
            level SMALLINT UNSIGNED NOT NULL DEFAULT 1,
            balance BIGINT NOT NULL DEFAULT 0,
            character_hash INT UNSIGNED NOT NULL DEFAULT 0,
            model BIGINT UNSIGNED NOT NULL DEFAULT 0,
            position_x DOUBLE NOT NULL DEFAULT 0,
            position_y DOUBLE NOT NULL DEFAULT 0,
            position_z DOUBLE NOT NULL DEFAULT 0,
            health FLOAT NOT NULL DEFAULT 100,
            armor FLOAT NOT NULL DEFAULT 0,
            metadata JSON NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY characters_name_key (name_key),
            KEY characters_last_seen (last_seen)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"#,
    ),
    // A 24-character name can expand when case-folded (for example a capital
    // dotted I becomes two code points), so the key column is wider than the
    // display name.
    (
        2,
        "ALTER TABLE characters MODIFY name_key VARCHAR(64) NOT NULL",
    ),
    // Millisecond timestamp for last-write-wins reconciliation with the JSON
    // backup. The TIMESTAMP column only has one-second resolution.
    (
        3,
        "ALTER TABLE characters ADD COLUMN last_seen_ms BIGINT UNSIGNED NOT NULL DEFAULT 0",
    ),
    (
        4,
        r#"CREATE TABLE IF NOT EXISTS accounts (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            username VARCHAR(32) NOT NULL,
            username_key VARCHAR(32) NOT NULL,
            display_name VARCHAR(48) NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP NULL,
            PRIMARY KEY (id),
            UNIQUE KEY accounts_username_key (username_key)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"#,
    ),
    (
        5,
        r#"CREATE TABLE IF NOT EXISTS sessions (
            token_hash CHAR(64) NOT NULL,
            account_id BIGINT UNSIGNED NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at_ms BIGINT UNSIGNED NOT NULL,
            last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (token_hash),
            KEY sessions_account (account_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin"#,
    ),
    (
        6,
        "ALTER TABLE characters ADD COLUMN account_id BIGINT UNSIGNED NULL, ADD UNIQUE KEY characters_account (account_id)",
    ),
];

/// One server account. `password_hash` is an Argon2 string and never leaves
/// the server through a public response.
#[derive(Clone, Debug)]
pub struct AccountRecord {
    pub id: u64,
    pub username: String,
    pub display_name: String,
    pub password_hash: String,
}

/// The account behind a valid session token.
#[derive(Clone, Debug)]
pub struct SessionAccount {
    pub account_id: u64,
    pub username: String,
    pub display_name: String,
}

/// One unexpired session row, loaded into the in-memory auth cache at startup.
#[derive(Clone, Debug)]
pub struct StoredSession {
    pub token_hash: String,
    pub account_id: u64,
    pub username: String,
    pub display_name: String,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CharacterRow {
    pub id: u64,
    /// None for a row created before accounts. Such a row reserves its name.
    pub account_id: Option<u64>,
    pub name: String,
    pub xp: u32,
    pub level: u16,
    pub balance: i64,
    pub character_hash: u32,
    pub model: u64,
    pub position: Vec3,
    pub health: f32,
    pub armor: f32,
    pub last_seen_ms: u64,
}

/// The values the game loop hands to the writer on leave and every 30 seconds.
#[derive(Clone, Debug)]
pub struct CharacterSave {
    pub account_id: u64,
    pub name: String,
    pub xp: u32,
    pub level: u16,
    pub balance: i64,
    pub character_hash: u32,
    pub model: u64,
    pub position: Vec3,
    pub health: f32,
    pub armor: f32,
}

/// The 13 selected columns. A struct is used because mysql implements
/// `FromRow` for tuples only up to 12 values. Field order matches the SELECT.
#[derive(mysql::prelude::FromRow)]
struct CharacterDbRow {
    id: u64,
    name: String,
    xp: u32,
    level: u16,
    balance: i64,
    character_hash: u32,
    model: u64,
    position_x: f64,
    position_y: f64,
    position_z: f64,
    health: f32,
    armor: f32,
    last_seen_ms: u64,
    account_id: Option<u64>,
}

impl CharacterDbRow {
    fn into_row(self) -> CharacterRow {
        CharacterRow {
            id: self.id,
            account_id: self.account_id,
            name: self.name,
            xp: self.xp,
            level: self.level,
            balance: self.balance,
            character_hash: self.character_hash,
            model: self.model,
            position: Vec3::new(
                self.position_x as f32,
                self.position_y as f32,
                self.position_z as f32,
            ),
            health: self.health,
            armor: self.armor,
            last_seen_ms: self.last_seen_ms,
        }
    }
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
    label: String,
}

impl Database {
    /// Connect, create the schema and verify the connection.
    pub fn connect(url: &str) -> Result<Self> {
        let opts = Opts::from_url(url).context("invalid database URL")?;
        let pool = Pool::new(opts).context("could not open the database pool")?;
        let database = Self {
            pool,
            label: redact_url(url),
        };
        database.migrate()?;
        // Fail fast when the server cannot really read the schema.
        let mut conn = database
            .pool
            .get_conn()
            .context("could not connect to the database")?;
        conn.query_drop("SELECT 1").context("database ping")?;
        Ok(database)
    }

    /// The URL with the password removed, for logs.
    pub fn label(&self) -> &str {
        &self.label
    }

    fn migrate(&self) -> Result<()> {
        let mut conn = self.pool.get_conn()?;
        conn.query_drop(
            r#"CREATE TABLE IF NOT EXISTS schema_migrations (
                version INT NOT NULL PRIMARY KEY,
                applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB"#,
        )?;
        for (version, sql) in MIGRATIONS {
            let applied: Option<i32> = conn.exec_first(
                "SELECT version FROM schema_migrations WHERE version = ?",
                (*version,),
            )?;
            if applied.is_some() {
                continue;
            }
            conn.query_drop(*sql)?;
            conn.exec_drop(
                "INSERT INTO schema_migrations (version) VALUES (?)",
                (*version,),
            )?;
            info!("character database: applied schema version {version}");
        }
        Ok(())
    }

    /// Upsert one account-owned character. Called on the writer thread, never
    /// on the game loop. If the row is missing (database restored or wiped),
    /// this recreates it. The guard stops a save from writing stats into a
    /// legacy row that happens to hold the same name.
    pub fn save(&self, save: &CharacterSave) -> Result<bool> {
        let mut conn = self.pool.get_conn()?;
        let name_key = save.name.trim().to_lowercase();
        conn.exec_drop(
            r#"INSERT INTO characters
                (name, name_key, account_id, xp, level, balance, character_hash, model,
                 position_x, position_y, position_z, health, armor,
                 last_seen, last_seen_ms)
               VALUES (:name, :name_key, :account_id, :xp, :level, :balance,
                       :character_hash, :model, :position_x, :position_y, :position_z,
                       :health, :armor, CURRENT_TIMESTAMP, :last_seen_ms)
               ON DUPLICATE KEY UPDATE
                 xp = IF(characters.account_id <=> VALUES(account_id), VALUES(xp), xp),
                 level = IF(characters.account_id <=> VALUES(account_id), VALUES(level), level),
                 balance = IF(characters.account_id <=> VALUES(account_id), VALUES(balance), balance),
                 character_hash = IF(characters.account_id <=> VALUES(account_id), VALUES(character_hash), character_hash),
                 model = IF(characters.account_id <=> VALUES(account_id), VALUES(model), model),
                 position_x = IF(characters.account_id <=> VALUES(account_id), VALUES(position_x), position_x),
                 position_y = IF(characters.account_id <=> VALUES(account_id), VALUES(position_y), position_y),
                 position_z = IF(characters.account_id <=> VALUES(account_id), VALUES(position_z), position_z),
                 health = IF(characters.account_id <=> VALUES(account_id), VALUES(health), health),
                 armor = IF(characters.account_id <=> VALUES(account_id), VALUES(armor), armor),
                 last_seen = IF(characters.account_id <=> VALUES(account_id), CURRENT_TIMESTAMP, last_seen),
                 last_seen_ms = IF(characters.account_id <=> VALUES(account_id), VALUES(last_seen_ms), last_seen_ms)"#,
            params! {
                "name" => &save.name,
                "name_key" => name_key,
                "account_id" => save.account_id,
                "xp" => save.xp,
                "level" => save.level,
                "balance" => save.balance,
                "character_hash" => save.character_hash,
                "model" => save.model,
                "position_x" => save.position.x as f64,
                "position_y" => save.position.y as f64,
                "position_z" => save.position.z as f64,
                "health" => save.health,
                "armor" => save.armor,
                "last_seen_ms" => now_ms(),
            },
        )?;
        Ok(conn.affected_rows() > 0)
    }

    /// Test-only: remove a character row to exercise the upsert recovery path.
    #[cfg(test)]
    pub fn delete_character_for_test(&self, account_id: u64) {
        let Ok(mut conn) = self.pool.get_conn() else {
            return;
        };
        let _ = conn.exec_drop("DELETE FROM characters WHERE account_id = ?", (account_id,));
    }

    /// Every character, loaded once at startup. The game loop keeps them in
    /// memory so a slow database cannot stall a tick or a join.
    pub fn load_all_characters(&self) -> Result<Vec<CharacterRow>> {
        let mut conn = self.pool.get_conn()?;
        let rows: Vec<CharacterDbRow> = conn.exec(
            "SELECT id, name, xp, level, balance, character_hash, model,
                    position_x, position_y, position_z, health, armor, last_seen_ms, account_id
             FROM characters",
            (),
        )?;
        Ok(rows.into_iter().map(CharacterDbRow::into_row).collect())
    }

    /// Unexpired sessions, loaded once at startup into an in-memory cache. The
    /// auth routes update the same cache, so a join never queries the database.
    pub fn load_active_sessions(&self, now_ms: u64) -> Result<Vec<StoredSession>> {
        let mut conn = self.pool.get_conn()?;
        let rows: Vec<(String, u64, String, String, u64)> = conn.exec(
            "SELECT s.token_hash, s.account_id, a.username, a.display_name, s.expires_at_ms
             FROM sessions s JOIN accounts a ON a.id = s.account_id
             WHERE s.expires_at_ms > ?",
            (now_ms,),
        )?;
        Ok(rows
            .into_iter()
            .map(
                |(token_hash, account_id, username, display_name, expires_at_ms)| StoredSession {
                    token_hash,
                    account_id,
                    username,
                    display_name,
                    expires_at_ms,
                },
            )
            .collect())
    }

    // ---- Accounts and sessions (protocol 8) ----

    pub fn create_account(
        &self,
        username: &str,
        username_key: &str,
        display_name: &str,
        password_hash: &str,
    ) -> Result<AccountRecord> {
        let mut conn = self.pool.get_conn()?;
        conn.exec_drop(
            "INSERT INTO accounts (username, username_key, display_name, password_hash)
             VALUES (?, ?, ?, ?)",
            (username, username_key, display_name, password_hash),
        )?;
        Ok(AccountRecord {
            id: conn.last_insert_id(),
            username: username.to_string(),
            display_name: display_name.to_string(),
            password_hash: password_hash.to_string(),
        })
    }

    pub fn find_account(&self, username_key: &str) -> Result<Option<AccountRecord>> {
        let mut conn = self.pool.get_conn()?;
        let row: Option<(u64, String, String, String)> = conn.exec_first(
            "SELECT id, username, display_name, password_hash
             FROM accounts WHERE username_key = ?",
            (username_key,),
        )?;
        Ok(row.map(
            |(id, username, display_name, password_hash)| AccountRecord {
                id,
                username,
                display_name,
                password_hash,
            },
        ))
    }

    pub fn touch_account_login(&self, account_id: u64) -> Result<()> {
        let mut conn = self.pool.get_conn()?;
        conn.exec_drop(
            "UPDATE accounts SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
            (account_id,),
        )?;
        Ok(())
    }

    pub fn create_session(
        &self,
        token_hash: &str,
        account_id: u64,
        expires_at_ms: u64,
    ) -> Result<()> {
        let mut conn = self.pool.get_conn()?;
        conn.exec_drop(
            "INSERT INTO sessions (token_hash, account_id, expires_at_ms) VALUES (?, ?, ?)",
            (token_hash, account_id, expires_at_ms),
        )?;
        Ok(())
    }

    pub fn resolve_session(&self, token_hash: &str, now_ms: u64) -> Result<Option<SessionAccount>> {
        let mut conn = self.pool.get_conn()?;
        let row: Option<(u64, String, String)> = conn.exec_first(
            "SELECT a.id, a.username, a.display_name
             FROM sessions s JOIN accounts a ON a.id = s.account_id
             WHERE s.token_hash = ? AND s.expires_at_ms > ?",
            (token_hash, now_ms),
        )?;
        if let Some((account_id, ref username, ref display_name)) = row {
            let _ = conn.exec_drop(
                "UPDATE sessions SET last_seen = CURRENT_TIMESTAMP WHERE token_hash = ?",
                (token_hash,),
            );
            return Ok(Some(SessionAccount {
                account_id,
                username: username.clone(),
                display_name: display_name.clone(),
            }));
        }
        Ok(None)
    }

    /// Extend a live session without rotating its token. The launcher and the
    /// companion share one token, so a rotation would sign the other out.
    pub fn extend_session(&self, token_hash: &str, expires_at_ms: u64) -> Result<()> {
        let mut conn = self.pool.get_conn()?;
        conn.exec_drop(
            "UPDATE sessions SET expires_at_ms = ?, last_seen = CURRENT_TIMESTAMP
             WHERE token_hash = ?",
            (expires_at_ms, token_hash),
        )?;
        Ok(())
    }

    /// Replace an old token with a new one for the same account. The old hash
    /// is deleted, so a stolen old token stops working after a refresh.
    pub fn rotate_session(
        &self,
        old_hash: &str,
        new_hash: &str,
        account_id: u64,
        expires_at_ms: u64,
    ) -> Result<bool> {
        let mut conn = self.pool.get_conn()?;
        conn.exec_drop("DELETE FROM sessions WHERE token_hash = ?", (old_hash,))?;
        // Two concurrent refreshes both resolve the old token. Only the one
        // that actually deleted it may mint a replacement.
        if conn.affected_rows() == 0 {
            return Ok(false);
        }
        conn.exec_drop(
            "INSERT INTO sessions (token_hash, account_id, expires_at_ms) VALUES (?, ?, ?)",
            (new_hash, account_id, expires_at_ms),
        )?;
        Ok(true)
    }

    /// One character per account. The name is ignored when a character exists,
    /// so a client cannot choose a different character by changing its name.
    #[cfg(test)]
    pub fn load_character_for_account(&self, account_id: u64) -> Result<Option<CharacterRow>> {
        let mut conn = self.pool.get_conn()?;
        let row: Option<CharacterDbRow> = conn.exec_first(
            "SELECT id, name, xp, level, balance, character_hash, model,
                    position_x, position_y, position_z, health, armor, last_seen_ms, account_id
             FROM characters WHERE account_id = ? LIMIT 1",
            (account_id,),
        )?;
        Ok(row.map(CharacterDbRow::into_row))
    }

    /// The account that owns a name, if any. Used to reject a second account
    /// that asks for the same character name.
    #[cfg(test)]
    pub fn character_owner(&self, name_key: &str) -> Result<Option<u64>> {
        let mut conn = self.pool.get_conn()?;
        let row: Option<Option<u64>> = conn.exec_first(
            "SELECT account_id FROM characters WHERE name_key = ?",
            (name_key,),
        )?;
        Ok(row.flatten())
    }

    #[cfg(test)]
    pub fn create_character_for_account(
        &self,
        account_id: u64,
        name: &str,
        name_key: &str,
        seed_xp: u32,
        seed_level: u16,
        seed_balance: i64,
        seed_last_seen_ms: u64,
    ) -> Result<CharacterRow> {
        let mut conn = self.pool.get_conn()?;
        conn.exec_drop(
            "INSERT INTO characters
                (name, name_key, account_id, xp, level, balance, last_seen_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                name,
                name_key,
                account_id,
                seed_xp,
                seed_level,
                seed_balance,
                seed_last_seen_ms,
            ),
        )?;
        let row: Option<CharacterDbRow> = conn.exec_first(
            "SELECT id, name, xp, level, balance, character_hash, model,
                    position_x, position_y, position_z, health, armor, last_seen_ms, account_id
             FROM characters WHERE account_id = ? LIMIT 1",
            (account_id,),
        )?;
        row.map(CharacterDbRow::into_row)
            .ok_or_else(|| anyhow::anyhow!("character row vanished after insert"))
    }

    /// Attach an unowned pre-protocol-8 character to an account. Used by the
    /// one-time migration for characters created before accounts existed.
    #[allow(dead_code)]
    pub fn bind_character_to_account(&self, account_id: u64, name_key: &str) -> Result<bool> {
        let mut conn = self.pool.get_conn()?;
        conn.exec_drop(
            "UPDATE characters SET account_id = ? WHERE name_key = ? AND account_id IS NULL",
            (account_id, name_key),
        )?;
        Ok(conn.affected_rows() > 0)
    }

    /// Test cleanup for one account: sessions, characters and the account.
    #[cfg(test)]
    pub fn delete_account_for_test(&self, username_key: &str) {
        let Ok(mut conn) = self.pool.get_conn() else {
            return;
        };
        let id: Option<u64> = conn
            .exec_first(
                "SELECT id FROM accounts WHERE username_key = ?",
                (username_key,),
            )
            .ok()
            .flatten();
        if let Some(id) = id {
            let _ = conn.exec_drop("DELETE FROM sessions WHERE account_id = ?", (id,));
            let _ = conn.exec_drop("DELETE FROM characters WHERE account_id = ?", (id,));
            let _ = conn.exec_drop("DELETE FROM accounts WHERE id = ?", (id,));
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Hide the password in `mysql://user:secret@host/db` before logging it.
fn redact_url(url: &str) -> String {
    let Some(scheme) = url.find("://") else {
        return "database".to_string();
    };
    let rest = &url[scheme + 3..];
    let Some(at) = rest.find('@') else {
        return url.to_string();
    };
    let user = rest[..at].split(':').next().unwrap_or("");
    format!("{}://{}:***@{}", &url[..scheme], user, &rest[at + 1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_url_is_redacted_for_logs() {
        let redacted = redact_url("mysql://praetor:sup3r-secret@127.0.0.1:3306/praetor");
        assert_eq!(redacted, "mysql://praetor:***@127.0.0.1:3306/praetor");
        assert!(!redacted.contains("sup3r-secret"));
        assert_eq!(redact_url("not a url"), "database");
    }

    /// Real MariaDB round trip. Skipped unless a test database URL is set:
    /// `PRAETOR_TEST_DATABASE_URL=mysql://user:pass@127.0.0.1:3306/praetor_test`.
    #[test]
    fn roundtrip_with_test_database() {
        let Ok(url) = std::env::var("PRAETOR_TEST_DATABASE_URL") else {
            return;
        };
        let database = Database::connect(&url).expect("connect test database");
        let stamp = now_ms() % 100_000_000;
        let name = format!("DbT{stamp}");
        let key = name.to_lowercase();
        let username = format!("dbu{stamp}");
        let user_key = username.to_lowercase();
        let account = database
            .create_account(&username, &user_key, "Db Test", "not-a-real-hash")
            .expect("create test account");
        let created = database
            .create_character_for_account(account.id, &name, &key, 11, 2, 33, 1_000)
            .expect("create test character");
        assert_eq!(created.xp, 11);
        assert_eq!(created.balance, 33);
        assert_eq!(created.account_id, Some(account.id));

        let saved = database
            .save(&CharacterSave {
                account_id: account.id,
                name: name.clone(),
                xp: 4321,
                level: 7,
                balance: 99,
                character_hash: 12,
                model: 34,
                position: Vec3::new(1.0, 2.0, 3.0),
                health: 88.0,
                armor: 12.0,
            })
            .expect("save test character");
        assert!(saved);

        let rows = database.load_all_characters().expect("load characters");
        let reloaded = rows
            .iter()
            .find(|row| row.account_id == Some(account.id))
            .expect("reload test character");
        assert_eq!(reloaded.xp, 4321);
        assert_eq!(reloaded.level, 7);
        assert_eq!(reloaded.balance, 99);
        assert_eq!(reloaded.character_hash, 12);
        assert_eq!(reloaded.model, 34);
        assert!((reloaded.position.x - 1.0).abs() < 0.01);
        assert!((reloaded.armor - 12.0).abs() < 0.01);

        // A missing row is recreated by the next save from memory.
        database.delete_character_for_test(account.id);
        assert!(database
            .save(&CharacterSave {
                account_id: account.id,
                name: name.clone(),
                xp: 77,
                level: 4,
                balance: 123,
                character_hash: 3,
                model: 5,
                position: Vec3::new(4.0, 5.0, 6.0),
                health: 70.0,
                armor: 30.0,
            })
            .expect("recreate test character"));
        let rows = database.load_all_characters().expect("load characters");
        let recreated = rows
            .iter()
            .find(|row| row.account_id == Some(account.id))
            .expect("recreated test character");
        assert_eq!(recreated.xp, 77);
        assert_eq!(recreated.balance, 123);

        let token = format!("{:064x}", stamp);
        database
            .create_session(&token, account.id, now_ms() + 60_000)
            .expect("create test session");
        let sessions = database
            .load_active_sessions(now_ms())
            .expect("load sessions");
        assert!(sessions
            .iter()
            .any(|session| session.account_id == account.id));

        database.delete_account_for_test(&user_key);
    }
}
