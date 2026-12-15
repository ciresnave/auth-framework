// SPDX-License-Identifier: MIT OR Apache-2.0
/// PostgreSQL storage implementation for auth-framework.
/// This module provides a production-ready PostgreSQL backend for storing
/// authentication tokens, sessions, and audit logs.
use crate::errors::{AuthError, Result};
use crate::storage::{AuthStorage, SessionData};
use crate::tokens::AuthToken;
use async_trait::async_trait;
use sqlx::PgPool;
use sqlx::Row;
// use std::time::Duration;

// `sqlx` is built without a date-time crate: instants cross this boundary as microseconds since the
// Unix epoch, and Postgres converts them to and from its `TIMESTAMPTZ` columns. Writes add whole
// seconds and the remainder separately: `INTERVAL` multiplication goes through a double, which
// cannot hold every microsecond count.

/// Every token column, plus the two instants as the microseconds `AuthToken`'s `FromRow` reads.
macro_rules! select_tokens {
    ($rest:literal) => {
        concat!(
            "SELECT *, ",
            "(EXTRACT(EPOCH FROM issued_at) * 1000000)::bigint AS issued_at_us, ",
            "(EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint AS expires_at_us ",
            "FROM auth_tokens",
            $rest
        )
    };
}

/// When a KV entry with this TTL expires, in microseconds since the epoch.
fn expiry_micros(ttl: Option<std::time::Duration>) -> Option<i64> {
    ttl.map(|d| {
        let ahead = i64::try_from(d.as_micros()).unwrap_or(0);
        jiff::Timestamp::now()
            .as_microsecond()
            .saturating_add(ahead)
    })
}

/// PostgreSQL storage backend
pub struct PostgresStorage {
    pool: PgPool,
}

#[cfg(feature = "cli")]
impl PostgresStorage {
    /// Every typed token row, expired or not (ADR-011 slice 4 sweep).
    pub(crate) async fn all_typed_tokens(&self) -> Result<Vec<AuthToken>> {
        sqlx::query_as::<_, AuthToken>(select_tokens!(""))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to list token rows: {e}"
                )))
            })
    }

    /// Every typed session row, expired or not (ADR-011 slice 4 sweep).
    pub(crate) async fn all_typed_sessions(&self) -> Result<Vec<SessionData>> {
        let rows = sqlx::query("SELECT data FROM sessions")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to list session rows: {e}"
                )))
            })?;
        rows.into_iter()
            .map(|row| {
                let data: serde_json::Value = row.try_get("data").map_err(|e| {
                    AuthError::Storage(crate::errors::StorageError::operation_failed(e.to_string()))
                })?;
                serde_json::from_value(data).map_err(|e| {
                    AuthError::Storage(crate::errors::StorageError::operation_failed(e.to_string()))
                })
            })
            .collect()
    }
}

/// Advisory-lock key serialising `PostgresStorage::migrate` across connections ("authfmwk" as ASCII).
const MIGRATION_LOCK_KEY: i64 = 0x6175_7468_666d_776b;

impl PostgresStorage {
    /// Create a new PostgreSQL storage instance.
    ///
    /// # Example
    /// ```rust,ignore
    /// let pool = PgPool::connect("postgres://user:pass@localhost/db").await?;
    /// let storage = PostgresStorage::new(pool);
    /// ```
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The token's profile as a JSONB value; `None` is stored as SQL NULL.
    fn profile_json(token: &AuthToken) -> Option<serde_json::Value> {
        token
            .user_profile
            .as_ref()
            .and_then(|profile| serde_json::to_value(profile).ok())
    }

    /// Initialize database tables.
    ///
    /// Creates the `auth_tokens`, `sessions`, and `kv_store` tables together with
    /// their secondary indexes if they do not already exist.  Safe to call on every
    /// application startup (`IF NOT EXISTS` / `IF NOT EXISTS` guards are idempotent).
    ///
    /// # Errors
    /// Returns an error if any DDL statement fails (e.g. insufficient privileges).
    pub async fn migrate(&self) -> Result<()> {
        // `CREATE TABLE IF NOT EXISTS` is not safe under concurrency: two connections can both pass
        // the existence check and then collide on Postgres's own `pg_type` catalog (every table
        // creates a composite row type there). Run the whole migration in one transaction behind a
        // transaction-scoped advisory lock, so concurrent callers (several instances starting at
        // once) take turns and the later ones see the finished schema. The lock is released by the
        // commit or rollback; there is no unlock to forget.
        let mut tx = self.pool.begin().await.map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Migration failed (begin): {e}"
            )))
        })?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATION_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Migration failed (lock): {e}"
                )))
            })?;

        // Each statement is executed separately because sqlx::query() accepts
        // exactly one SQL statement per call.

        // --- auth_tokens table ---
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS auth_tokens (
                token_id    VARCHAR(255) PRIMARY KEY,
                user_id     VARCHAR(255) NOT NULL,
                access_token TEXT        NOT NULL UNIQUE,
                refresh_token TEXT,
                token_type  VARCHAR(50),
                expires_at  TIMESTAMPTZ  NOT NULL,
                scopes      TEXT[],
                issued_at   TIMESTAMPTZ  NOT NULL,
                auth_method VARCHAR(100) NOT NULL,
                subject     VARCHAR(255),
                issuer      VARCHAR(255),
                client_id   VARCHAR(255),
                metadata    JSONB,
                created_at  TIMESTAMPTZ  DEFAULT NOW()
            )
            "#,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Migration failed (auth_tokens): {e}"
            )))
        })?;

        // Secondary indexes for auth_tokens (PostgreSQL requires separate CREATE INDEX statements)
        for stmt in [
            "CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_id ON auth_tokens (user_id)",
            "CREATE INDEX IF NOT EXISTS idx_auth_tokens_access_token ON auth_tokens (access_token)",
            "CREATE INDEX IF NOT EXISTS idx_auth_tokens_expires_at ON auth_tokens (expires_at)",
        ] {
            sqlx::query(stmt).execute(&mut *tx).await.map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Migration failed (index): {e}"
                )))
            })?;
        }

        // Columns added after the first release of this schema (#93): `AuthToken` derives `FromRow`, so
        // a row must carry a column for every field. `ADD COLUMN IF NOT EXISTS` upgrades existing tables.
        for stmt in [
            "ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS user_profile JSONB",
            "ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS permissions TEXT[] NOT NULL DEFAULT '{}'",
            "ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS roles TEXT[] NOT NULL DEFAULT '{}'",
        ] {
            sqlx::query(stmt).execute(&mut *tx).await.map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Migration failed (auth_tokens column): {e}"
                )))
            })?;
        }

        // --- sessions table (one definition, shared with the CLI's migrations; issue #147) ---
        sqlx::raw_sql(crate::migrations::SESSIONS_SCHEMA_SQL)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Migration failed (sessions): {e}"
                )))
            })?;

        // --- kv_store table ---
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS kv_store (
                key        VARCHAR(512) PRIMARY KEY,
                value      BYTEA        NOT NULL,
                expires_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ  DEFAULT NOW()
            )
            "#,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Migration failed (kv_store): {e}"
            )))
        })?;

        sqlx::query("CREATE INDEX IF NOT EXISTS idx_kv_store_expires_at ON kv_store (expires_at)")
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Migration failed (index idx_kv_store_expires_at): {e}"
                )))
            })?;

        tx.commit().await.map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Migration failed (commit): {e}"
            )))
        })?;

        Ok(())
    }
}

#[async_trait]
impl AuthStorage for PostgresStorage {
    async fn store_token(&self, token: &AuthToken) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO auth_tokens (
                token_id, user_id, access_token, refresh_token, token_type,
                expires_at, scopes, issued_at, auth_method, subject, issuer,
                client_id, metadata, user_profile, permissions, roles
            ) VALUES ($1, $2, $3, $4, $5, TIMESTAMPTZ 'epoch' + ($6::bigint / 1000000) * INTERVAL '1 second' + ($6::bigint % 1000000) * INTERVAL '1 microsecond', $7,
                TIMESTAMPTZ 'epoch' + ($8::bigint / 1000000) * INTERVAL '1 second' + ($8::bigint % 1000000) * INTERVAL '1 microsecond', $9, $10, $11, $12, $13, $14, $15, $16)
            ON CONFLICT (token_id) DO UPDATE SET
                access_token = EXCLUDED.access_token,
                refresh_token = EXCLUDED.refresh_token,
                expires_at = EXCLUDED.expires_at,
                user_profile = EXCLUDED.user_profile,
                permissions = EXCLUDED.permissions,
                roles = EXCLUDED.roles
            "#,
        )
        .bind(&token.token_id)
        .bind(&token.user_id)
        .bind(&token.access_token)
        .bind(&token.refresh_token)
        .bind(&token.token_type)
        .bind(token.expires_at.timestamp_micros())
        .bind(&token.scopes)
        .bind(token.issued_at.timestamp_micros())
        .bind(&token.auth_method)
        .bind(&token.subject)
        .bind(&token.issuer)
        .bind(&token.client_id)
        .bind(serde_json::to_value(&token.metadata).unwrap_or_default())
        .bind(Self::profile_json(token))
        .bind(&token.permissions)
        .bind(&token.roles)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to store token: {}",
                e
            )))
        })?;

        Ok(())
    }

    // ... implement other AuthStorage methods
    async fn get_token(&self, token_id: &str) -> Result<Option<AuthToken>> {
        let row = sqlx::query_as::<_, AuthToken>(select_tokens!(" WHERE token_id = $1"))
            .bind(token_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to fetch token: {}",
                    e
                )))
            })?;
        // An expired token is not returned (the trait asks backends to honour expiry).
        Ok(row.filter(|t| !t.is_expired()))
    }

    async fn get_token_by_access_token(&self, access_token: &str) -> Result<Option<AuthToken>> {
        let row = sqlx::query_as::<_, AuthToken>(select_tokens!(" WHERE access_token = $1"))
            .bind(access_token)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to fetch token by access_token: {}",
                    e
                )))
            })?;
        Ok(row.filter(|t| !t.is_expired()))
    }

    async fn update_token(&self, token: &AuthToken) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE auth_tokens SET
                access_token = $1,
                refresh_token = $2,
                token_type = $3,
                expires_at = TIMESTAMPTZ 'epoch' + ($4::bigint / 1000000) * INTERVAL '1 second' + ($4::bigint % 1000000) * INTERVAL '1 microsecond',
                scopes = $5,
                issued_at = TIMESTAMPTZ 'epoch' + ($6::bigint / 1000000) * INTERVAL '1 second' + ($6::bigint % 1000000) * INTERVAL '1 microsecond',
                auth_method = $7,
                subject = $8,
                issuer = $9,
                client_id = $10,
                metadata = $11,
                user_profile = $12,
                permissions = $13,
                roles = $14
            WHERE token_id = $15
            "#,
        )
        .bind(&token.access_token)
        .bind(&token.refresh_token)
        .bind(&token.token_type)
        .bind(token.expires_at.timestamp_micros())
        .bind(&token.scopes)
        .bind(token.issued_at.timestamp_micros())
        .bind(&token.auth_method)
        .bind(&token.subject)
        .bind(&token.issuer)
        .bind(&token.client_id)
        .bind(serde_json::to_value(&token.metadata).unwrap_or_default())
        .bind(Self::profile_json(token))
        .bind(&token.permissions)
        .bind(&token.roles)
        .bind(&token.token_id)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to update token: {}",
                e
            )))
        })?;
        Ok(())
    }

    async fn delete_token(&self, token_id: &str) -> Result<()> {
        sqlx::query(r#"DELETE FROM auth_tokens WHERE token_id = $1"#)
            .bind(token_id)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to delete token: {}",
                    e
                )))
            })?;
        Ok(())
    }

    async fn list_user_tokens(&self, user_id: &str) -> Result<Vec<AuthToken>> {
        let tokens = sqlx::query_as::<_, AuthToken>(select_tokens!(" WHERE user_id = $1"))
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to list user tokens: {}",
                    e
                )))
            })?;
        Ok(tokens)
    }

    async fn store_session(
        &self,
        session_id: &str,
        data: &crate::storage::core::SessionData,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO sessions (session_id, user_id, data, expires_at)
            VALUES ($1, $2, $3, TIMESTAMPTZ 'epoch' + ($4::bigint / 1000000) * INTERVAL '1 second' + ($4::bigint % 1000000) * INTERVAL '1 microsecond')
            ON CONFLICT (session_id) DO UPDATE SET
                data = EXCLUDED.data,
                expires_at = EXCLUDED.expires_at
            "#,
        )
        .bind(session_id)
        .bind(&data.user_id)
        .bind(serde_json::to_value(data).unwrap_or_default())
        .bind(data.expires_at.as_microsecond())
        .execute(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to store session: {}",
                e
            )))
        })?;
        Ok(())
    }

    async fn get_session(
        &self,
        session_id: &str,
    ) -> Result<Option<crate::storage::core::SessionData>> {
        let row = sqlx::query(r#"SELECT data FROM sessions WHERE session_id = $1"#)
            .bind(session_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to fetch session: {}",
                    e
                )))
            })?;
        if let Some(row) = row {
            let data: serde_json::Value = row.try_get("data").map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to deserialize session data: {}",
                    e
                )))
            })?;
            let session: crate::storage::core::SessionData =
                serde_json::from_value(data).map_err(|e| {
                    AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                        "Failed to parse session data: {}",
                        e
                    )))
                })?;
            Ok(Some(session).filter(|s| s.expires_at > jiff::Timestamp::now()))
        } else {
            Ok(None)
        }
    }

    async fn delete_session(&self, session_id: &str) -> Result<()> {
        sqlx::query(r#"DELETE FROM sessions WHERE session_id = $1"#)
            .bind(session_id)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to delete session: {}",
                    e
                )))
            })?;
        Ok(())
    }

    async fn store_kv(
        &self,
        key: &str,
        value: &[u8],
        ttl: Option<std::time::Duration>,
    ) -> Result<()> {
        let expires_at = expiry_micros(ttl);
        sqlx::query(
            r#"
            INSERT INTO kv_store (key, value, expires_at)
            VALUES ($1, $2, TIMESTAMPTZ 'epoch' + ($3::bigint / 1000000) * INTERVAL '1 second' + ($3::bigint % 1000000) * INTERVAL '1 microsecond')
            ON CONFLICT (key) DO UPDATE SET
                value = EXCLUDED.value,
                expires_at = EXCLUDED.expires_at
            "#,
        )
        .bind(key)
        .bind(value)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to store kv: {}",
                e
            )))
        })?;
        Ok(())
    }

    async fn store_kv_if_absent(
        &self,
        key: &str,
        value: &[u8],
        ttl: Option<std::time::Duration>,
    ) -> Result<bool> {
        let expires_at = expiry_micros(ttl);
        // One statement: insert, or take over an EXPIRED row; a live row is left alone.
        let result = sqlx::query(
            r#"
            INSERT INTO kv_store (key, value, expires_at)
            VALUES ($1, $2, TIMESTAMPTZ 'epoch' + ($3::bigint / 1000000) * INTERVAL '1 second' + ($3::bigint % 1000000) * INTERVAL '1 microsecond')
            ON CONFLICT (key) DO UPDATE SET
                value = EXCLUDED.value,
                expires_at = EXCLUDED.expires_at
            WHERE kv_store.expires_at IS NOT NULL AND kv_store.expires_at <= NOW()
            "#,
        )
        .bind(key)
        .bind(value)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to store kv if absent: {}",
                e
            )))
        })?;
        Ok(result.rows_affected() == 1)
    }

    async fn swap_kv(
        &self,
        remove: &[String],
        key: &str,
        value: &[u8],
        ttl: Option<std::time::Duration>,
    ) -> Result<bool> {
        if remove.is_empty() {
            return Ok(false);
        }
        let expires_at = expiry_micros(ttl);
        let fail = |what: &str, e: sqlx::Error| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to swap kv ({what}): {e}"
            )))
        };
        let mut tx = self.pool.begin().await.map_err(|e| fail("begin", e))?;

        // Deleting takes the row locks: a competing swap of the same key waits here, then finds
        // the row gone and loses.
        let removed = sqlx::query(
            r#"
            DELETE FROM kv_store
            WHERE key = ANY($1) AND (expires_at IS NULL OR expires_at > NOW())
            "#,
        )
        .bind(remove)
        .execute(&mut *tx)
        .await
        .map_err(|e| fail("remove", e))?
        .rows_affected();
        if removed == 0 {
            tx.rollback().await.map_err(|e| fail("rollback", e))?;
            return Ok(false);
        }

        // Insert, or take over an EXPIRED row; a live row refuses and rolls the delete back.
        let inserted = sqlx::query(
            r#"
            INSERT INTO kv_store (key, value, expires_at)
            VALUES ($1, $2, TIMESTAMPTZ 'epoch' + ($3::bigint / 1000000) * INTERVAL '1 second' + ($3::bigint % 1000000) * INTERVAL '1 microsecond')
            ON CONFLICT (key) DO UPDATE SET
                value = EXCLUDED.value,
                expires_at = EXCLUDED.expires_at
            WHERE kv_store.expires_at IS NOT NULL AND kv_store.expires_at <= NOW()
            "#,
        )
        .bind(key)
        .bind(value)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| fail("store", e))?
        .rows_affected();
        if inserted != 1 {
            tx.rollback().await.map_err(|e| fail("rollback", e))?;
            return Ok(false);
        }
        tx.commit().await.map_err(|e| fail("commit", e))?;
        Ok(true)
    }

    fn supports_atomic_swap(&self) -> bool {
        true
    }

    async fn get_kv(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let row = sqlx::query(
            r#"SELECT value FROM kv_store WHERE key = $1 AND (expires_at IS NULL OR expires_at > NOW())"#
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to fetch kv: {}", e
            )))
        })?;
        if let Some(row) = row {
            let value: Vec<u8> = row.try_get("value").map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to deserialize kv value: {}",
                    e
                )))
            })?;
            Ok(Some(value))
        } else {
            Ok(None)
        }
    }

    async fn get_kv_ttl(&self, key: &str) -> Result<Option<std::time::Duration>> {
        let row = sqlx::query(
            r#"SELECT EXTRACT(EPOCH FROM (expires_at - NOW()))::float8 AS seconds
               FROM kv_store
               WHERE key = $1 AND expires_at IS NOT NULL AND expires_at > NOW()"#,
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to fetch kv ttl: {}",
                e
            )))
        })?;
        Ok(row
            .and_then(|row| row.try_get::<f64, _>("seconds").ok())
            .filter(|seconds| *seconds > 0.0)
            .map(std::time::Duration::from_secs_f64))
    }

    fn tracks_kv_ttl(&self) -> bool {
        true
    }

    async fn delete_kv(&self, key: &str) -> Result<()> {
        sqlx::query(r#"DELETE FROM kv_store WHERE key = $1"#)
            .bind(key)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to delete kv: {}",
                    e
                )))
            })?;
        Ok(())
    }

    fn lists_kv_keys(&self) -> bool {
        true
    }

    async fn list_kv_keys(&self, prefix: &str) -> Result<Vec<String>> {
        let rows = sqlx::query(
            r#"
            SELECT key
            FROM kv_store
            WHERE key LIKE $1 AND (expires_at IS NULL OR expires_at > NOW())
            ORDER BY key
            "#,
        )
        .bind(format!("{prefix}%"))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to list kv keys: {}",
                e
            )))
        })?;

        rows.into_iter()
            .map(|row| {
                row.try_get("key").map_err(|e| {
                    AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                        "Failed to decode kv key: {}",
                        e
                    )))
                })
            })
            .collect()
    }

    async fn cleanup_expired(&self) -> Result<()> {
        // Remove expired tokens
        sqlx::query("DELETE FROM auth_tokens WHERE expires_at < NOW()")
            .execute(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to cleanup expired tokens: {}",
                    e
                )))
            })?;

        // Remove expired sessions
        sqlx::query("DELETE FROM sessions WHERE expires_at IS NOT NULL AND expires_at < NOW()")
            .execute(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to cleanup expired sessions: {}",
                    e
                )))
            })?;

        // Remove expired kv entries
        sqlx::query("DELETE FROM kv_store WHERE expires_at IS NOT NULL AND expires_at < NOW()")
            .execute(&self.pool)
            .await
            .map_err(|e| {
                AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                    "Failed to cleanup expired kv: {}",
                    e
                )))
            })?;

        Ok(())
    }

    async fn list_user_sessions(&self, user_id: &str) -> Result<Vec<SessionData>> {
        // `data` holds the whole session (as `store_session` writes it and `get_session` reads
        // it); the table has no `last_activity`, `ip_address` or `user_agent` columns.
        let rows = sqlx::query(
            r#"
            SELECT data
            FROM sessions
            WHERE user_id = $1 AND (expires_at IS NULL OR expires_at > NOW())
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to list user sessions: {}",
                e
            )))
        })?;

        rows.into_iter()
            .map(|row| {
                let data: serde_json::Value = row.try_get("data").map_err(|e| {
                    AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                        "Failed to read session data: {}",
                        e
                    )))
                })?;
                serde_json::from_value::<SessionData>(data).map_err(|e| {
                    AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                        "Failed to parse session data: {}",
                        e
                    )))
                })
            })
            .collect()
    }

    async fn count_active_sessions(&self) -> Result<u64> {
        let row = sqlx::query(
            "SELECT COUNT(*) as count FROM sessions WHERE expires_at IS NULL OR expires_at > NOW()",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to count active sessions: {}",
                e
            )))
        })?;

        let count: i64 = row.try_get("count").map_err(|e| {
            AuthError::Storage(crate::errors::StorageError::operation_failed(format!(
                "Failed to parse session count: {}",
                e
            )))
        })?;

        Ok(count as u64)
    }
}
