// SPDX-License-Identifier: MIT OR Apache-2.0
//! User management module

use crate::config::PasswordHashAlgorithm;
use crate::errors::{AuthError, Result};
use crate::storage::AuthStorage;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{debug, info, warn};

/// Storage key of the list of every user id (admin listing reads it).
const USERS_INDEX_KEY: &str = "users:index";

/// Serialises the read-modify-write of the index within this process.
static USERS_INDEX_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Add (`add == true`) or remove `user_id` in the `users:index` list.
///
/// The list is one stored value, so an update is a read-modify-write: two simultaneous updates
/// could both read the old list and the later write would drop the earlier change (a registered
/// user missing from the admin listing). Updates are serialised within this process, and each
/// write is read back and retried if another writer (another process sharing the storage)
/// overwrote it. Across processes there is still no atomic compare-and-set on a stored value, so
/// the read-back narrows that window rather than closing it.
pub(crate) async fn update_users_index(
    storage: &dyn AuthStorage,
    user_id: &str,
    add: bool,
) -> Result<()> {
    let _guard = USERS_INDEX_LOCK.lock().await;
    for _ in 0..5 {
        let mut ids: Vec<String> = match storage.get_kv(USERS_INDEX_KEY).await? {
            Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            None => Vec::new(),
        };
        if ids.iter().any(|id| id == user_id) == add {
            return Ok(());
        }
        if add {
            ids.push(user_id.to_string());
        } else {
            ids.retain(|id| id != user_id);
        }
        let json = serde_json::to_vec(&ids)
            .map_err(|e| AuthError::internal(format!("Failed to encode user index: {e}")))?;
        storage.store_kv(USERS_INDEX_KEY, &json, None).await?;
    }
    // The last write was not read back above: check it once more.
    let present = match storage.get_kv(USERS_INDEX_KEY).await? {
        Some(bytes) => serde_json::from_slice::<Vec<String>>(&bytes)
            .unwrap_or_default()
            .iter()
            .any(|id| id == user_id),
        None => false,
    };
    if present == add {
        Ok(())
    } else {
        Err(AuthError::internal(
            "The user index kept being overwritten by a concurrent update",
        ))
    }
}

/// Canonical user information type shared with [`crate::auth::UserInfo`].
pub type UserInfo = crate::auth::UserInfo;

// Test-only call counters, used to prove the unknown-user path in
// UserManager::verify_login_credentials performs exactly one
// verification and zero hashing operations -- a plain "does the result
// stay the same" test on `dummy_password_hash` cannot catch a regression
// that reintroduces hashing *in addition to* that field, since the field
// itself would be untouched by such a mutation. Thread-local, not a
// shared global: #[tokio::test] uses a single-threaded runtime by
// default, so one test's counts cannot be polluted by another test
// running concurrently on a different OS thread.
#[cfg(test)]
thread_local! {
    static HASH_CALL_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VERIFY_CALL_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_call_counters() {
    HASH_CALL_COUNT.set(0);
    VERIFY_CALL_COUNT.set(0);
}

#[cfg(test)]
fn call_counts() -> (usize, usize) {
    (HASH_CALL_COUNT.get(), VERIFY_CALL_COUNT.get())
}

/// Verify `password` against `hash`, detecting the hash's own format
/// (bcrypt or Argon2id PHC string) rather than assuming one. Used so that
/// changing [`PasswordHashAlgorithm`] doesn't break verification for users
/// whose password was hashed before the change.
fn verify_password_any_format(password: &str, hash: &str) -> Result<bool> {
    #[cfg(test)]
    VERIFY_CALL_COUNT.set(VERIFY_CALL_COUNT.get() + 1);
    if hash.starts_with("$argon2") {
        crate::utils::password::verify_password_argon2id(password, hash)
    } else {
        crate::security::secure_utils::verify_password_bcrypt(password, hash)
    }
}

/// Result of a successful credential verification via [`UserManager::verify_login_credentials`].
///
/// # Example
/// ```rust,ignore
/// if let Some(result) = mgr.verify_login_credentials("alice", "pass").await? {
///     println!("user_id={}, mfa={}", result.user_id, result.mfa_enabled);
/// }
/// ```
pub struct CredentialCheckResult {
    /// The verified user's ID.
    pub user_id: String,
    /// Whether the user has MFA enabled.
    pub mfa_enabled: bool,
}

/// User manager for handling user operations.
///
/// # Example
/// ```rust,ignore
/// use auth_framework::auth_modular::UserManager;
/// use auth_framework::config::PasswordHashAlgorithm;
/// let um = UserManager::new(storage.clone(), PasswordHashAlgorithm::Argon2);
/// let uid = um.register_user("alice", "alice@example.com", "Str0ng!Pass").await?;
/// ```
pub struct UserManager {
    storage: Arc<dyn AuthStorage>,
    password_hash_algorithm: PasswordHashAlgorithm,
    /// A hash of a fixed dummy password, computed once under the configured
    /// algorithm at construction time. Used by the unknown-user path in
    /// [`Self::verify_login_credentials`] so that path costs exactly one
    /// verification, the same as a known user with a wrong password --
    /// computing a fresh hash on every lookup (one hash + one verify)
    /// would cost roughly double, which is itself a username-enumeration
    /// timing oracle. `None` only when `password_hash_algorithm` has no
    /// working hasher (currently just `Scrypt`, constructed directly
    /// rather than through a validated `AuthConfig`); the unknown-user
    /// path degrades to doing no dummy work at all in that case, which is
    /// a known, narrow limitation rather than a silent regression.
    dummy_password_hash: Option<String>,
    /// Roles an API key may carry. A key is created with one of these, and a stored key whose role is
    /// no longer in the set stops validating (see [`Self::validate_api_key`]).
    api_key_roles: Vec<String>,
}

/// The role of an API key created without choosing one, and of keys stored before roles existed.
pub const DEFAULT_API_KEY_ROLE: &str = "api_user";

/// The roles an API key may carry unless [`UserManager::with_api_key_roles`] says otherwise.
pub const DEFAULT_API_KEY_ROLES: [&str; 3] = ["admin", "user", DEFAULT_API_KEY_ROLE];

impl UserManager {
    /// Create a new user manager that hashes new/changed passwords with
    /// `password_hash_algorithm`. Verification is unaffected by this
    /// setting -- it detects the stored hash's own format, so existing
    /// users keep verifying correctly across an algorithm change.
    ///
    /// Computes a dummy password hash under `password_hash_algorithm` once,
    /// synchronously, before returning -- this blocks the calling thread
    /// for roughly the same time as one real hash operation (measured:
    /// ~39ms for Argon2id with this crate's parameters, ~366ms for
    /// bcrypt's default cost; `Scrypt` returns immediately since it has
    /// no implementation and the dummy hash is simply absent in that
    /// case). This is a one-time, per-instance cost, not per-request.
    ///
    /// # Example
    /// ```rust,ignore
    /// let um = UserManager::new(storage.clone(), PasswordHashAlgorithm::Argon2);
    /// ```
    pub fn new(
        storage: Arc<dyn AuthStorage>,
        password_hash_algorithm: PasswordHashAlgorithm,
    ) -> Self {
        let dummy_password_hash =
            Self::hash_with_algorithm(&password_hash_algorithm, "dummy-password-for-timing").ok();
        Self {
            storage,
            password_hash_algorithm,
            dummy_password_hash,
            api_key_roles: DEFAULT_API_KEY_ROLES
                .iter()
                .map(|r| r.to_string())
                .collect(),
        }
    }

    /// Set the roles an API key may carry (default: `admin`, `user`, `api_user`).
    ///
    /// Role names are compared exactly (case and whitespace included). Narrowing the set makes existing
    /// keys whose role left it fail validation, and keys created without a role carry `api_user`, so
    /// leave that in the set unless no such key exists.
    ///
    /// Minting a key with a privileged role is an authorization decision for the caller of
    /// [`Self::create_api_key_with_role`]; this type does not know who is asking.
    pub fn with_api_key_roles(mut self, roles: Vec<String>) -> Self {
        self.api_key_roles = roles;
        self
    }

    /// Hash `password` using the configured algorithm.
    fn hash_password(&self, password: &str) -> Result<String> {
        Self::hash_with_algorithm(&self.password_hash_algorithm, password)
    }

    fn hash_with_algorithm(algorithm: &PasswordHashAlgorithm, password: &str) -> Result<String> {
        #[cfg(test)]
        HASH_CALL_COUNT.set(HASH_CALL_COUNT.get() + 1);
        match algorithm {
            PasswordHashAlgorithm::Argon2 => {
                crate::utils::password::hash_password_argon2id(password)
            }
            PasswordHashAlgorithm::Bcrypt => {
                crate::security::secure_utils::hash_password_bcrypt(password)
            }
            PasswordHashAlgorithm::Scrypt => Err(AuthError::internal(
                "PasswordHashAlgorithm::Scrypt is not yet implemented; configure Argon2 or \
                 Bcrypt instead of silently hashing with a different algorithm"
                    .to_string(),
            )),
        }
    }

    /// KV row name for an API key: a domain-separated one-way digest, never
    /// the raw key.
    fn api_key_storage_key(api_key: &str) -> String {
        format!(
            "api_key_h:{}",
            crate::storage::key_names::digest("api_key", api_key)
        )
    }

    /// The pre-fix row name (the raw key). Read only to migrate or delete.
    fn legacy_api_key_storage_key(api_key: &str) -> String {
        format!("api_key:{api_key}")
    }

    /// Fetch an API key's row, migrating one stored under the legacy name:
    /// create the row under the digest name with its remaining TTL, then delete
    /// the legacy row.
    ///
    /// Safe against a concurrent revoke: the new row is only ever created with
    /// `store_kv_if_absent` (so it never overwrites a newer write), and only
    /// the reader that created it deletes the legacy row. After creating it
    /// the legacy row must therefore still be present: if it has vanished, only
    /// a revoke can have deleted it, and the row just created is removed again.
    /// A reader that did not create the digest row leaves the legacy row to the
    /// creator, so its delete is never mistaken for a revoke.
    async fn get_api_key_row(&self, api_key: &str, storage_key: &str) -> Result<Option<Vec<u8>>> {
        if let Some(row) = self.storage.get_kv(storage_key).await? {
            return Ok(Some(row));
        }
        let legacy_key = Self::legacy_api_key_storage_key(api_key);
        let Some(row) = self.storage.get_kv(&legacy_key).await? else {
            // Not under the legacy name either. A migration that ran between
            // the two reads has moved the row to the digest name: read that
            // once more rather than report a live key as missing.
            return self.storage.get_kv(storage_key).await;
        };

        // The row's own `expires_at` is authoritative where the backend cannot
        // report a TTL: an expired row is served as is (the caller rejects it)
        // and not copied, and a live one keeps its remaining lifetime.
        let row_expiry = serde_json::from_slice::<serde_json::Value>(&row)
            .ok()
            .and_then(|v| v["expires_at"].as_str().map(str::to_owned))
            .and_then(|at| at.parse::<chrono::DateTime<chrono::Utc>>().ok());
        let mut remaining = self.storage.get_kv_ttl(&legacy_key).await?;
        if let Some(at) = row_expiry {
            match (at - chrono::Utc::now()).to_std() {
                Err(_) => return Ok(Some(row)),
                Ok(left) if remaining.is_none() => remaining = Some(left),
                Ok(_) => {}
            }
        }
        if self.storage.tracks_kv_ttl() {
            match remaining {
                // about to expire: serve it, do not write a new row
                Some(left) if left.is_zero() => return Ok(Some(row)),
                // no TTL reported: either a row with no expiry or one that
                // expired between the two reads; only the latter is gone now
                None if self.storage.get_kv(&legacy_key).await?.is_none() => {
                    return Ok(None);
                }
                _ => {}
            }
        }

        let created = self
            .storage
            .store_kv_if_absent(storage_key, &row, remaining)
            .await?;
        if !created {
            // another reader created the digest row and finishes the move
            return Ok(Some(row));
        }
        if self.storage.get_kv(&legacy_key).await?.is_none() {
            // only this reader deletes the legacy row, so it is gone because
            // of a revoke while we were migrating: take the new row back out
            self.storage.delete_kv(storage_key).await?;
            return Ok(None);
        }
        self.storage.delete_kv(&legacy_key).await?;
        Ok(Some(row))
    }

    /// Create API key for a user.
    ///
    /// # Example
    /// ```rust,ignore
    /// let key = um.create_api_key("user-1", Some(Duration::from_secs(86400))).await?;
    /// ```
    pub async fn create_api_key(
        &self,
        user_id: &str,
        expires_in: Option<std::time::Duration>,
    ) -> Result<String> {
        self.create_api_key_with_role(user_id, DEFAULT_API_KEY_ROLE, expires_in)
            .await
    }

    /// Create an API key that carries `role`, which [`Self::validate_api_key`] returns for it.
    ///
    /// `role` must be one of the allowed roles (see [`Self::with_api_key_roles`]); anything else,
    /// including a different case or surrounding whitespace, is an error and nothing is stored.
    ///
    /// # Example
    /// ```rust,ignore
    /// let key = um.create_api_key_with_role("user-1", "admin", None).await?;
    /// ```
    pub async fn create_api_key_with_role(
        &self,
        user_id: &str,
        role: &str,
        expires_in: Option<std::time::Duration>,
    ) -> Result<String> {
        if !self.api_key_roles.iter().any(|allowed| allowed == role) {
            return Err(AuthError::validation(format!(
                "API key role {role:?} is not one of the allowed roles"
            )));
        }
        debug!(
            "Creating API key for user '{}' with role '{}'",
            user_id, role
        );

        // Generate a secure API key
        let api_key = format!("ak_{}", crate::utils::crypto::generate_token(32));

        // Store API key metadata
        let key_data = serde_json::json!({
            "user_id": user_id,
            "role": role,
            "created_at": chrono::Utc::now(),
            "expires_at": expires_in.map(|d| chrono::Utc::now() + chrono::Duration::from_std(d).unwrap_or(chrono::Duration::days(365 * 10)))
        });

        // The raw key is a bearer credential: the row is named by a one-way
        // digest so a reader of the store cannot recover working keys.
        let storage_key = Self::api_key_storage_key(&api_key);
        self.storage
            .store_kv(&storage_key, key_data.to_string().as_bytes(), expires_in)
            .await?;

        info!("API key created for user '{}'", user_id);
        Ok(api_key)
    }

    /// Validate API key and return user information.
    ///
    /// # Example
    /// ```rust,ignore
    /// let info = um.validate_api_key("ak_abc123").await?;
    /// println!("user: {}", info.username);
    /// ```
    pub async fn validate_api_key(&self, api_key: &str) -> Result<UserInfo> {
        debug!("Validating API key");

        let storage_key = Self::api_key_storage_key(api_key);
        if let Some(key_data) = self.get_api_key_row(api_key, &storage_key).await? {
            let key_info: serde_json::Value = serde_json::from_slice(&key_data)?;

            if let Some(user_id) = key_info["user_id"].as_str() {
                // A row a rotation has stored but not yet made live authenticates nobody.
                if key_info["pending"].as_bool() == Some(true) {
                    return Err(AuthError::token("Invalid API key"));
                }
                // The key stops working with its account: deactivated or deleted, or the
                // account's credentials reset after the key was made. A key is a local
                // credential, so its account record must exist.
                crate::auth::ensure_account_active(&*self.storage, user_id, true).await?;
                let created_ms = key_info["created_at"]
                    .as_str()
                    .and_then(|s| s.parse::<chrono::DateTime<chrono::Utc>>().ok())
                    .map(|t| t.timestamp_millis());
                // A row with no readable creation time predates the check: treat it as made
                // at the epoch, so any reset of the account ends it.
                crate::auth::ensure_issued_after_revocation(
                    &*self.storage,
                    user_id,
                    created_ms.unwrap_or(0),
                )
                .await?;
                // Check expiration
                if let Some(expires_at_str) = key_info["expires_at"].as_str() {
                    let expires_at: chrono::DateTime<chrono::Utc> = expires_at_str
                        .parse()
                        .map_err(|_| AuthError::token("Invalid API key expiration"))?;

                    if chrono::Utc::now() > expires_at {
                        return Err(AuthError::token("API key expired"));
                    }
                }

                // The key's role: rows stored before roles existed have none and read as `api_user`.
                // A role that has left the allowed set fails closed -- it is neither kept nor
                // replaced by another role.
                let role = key_info["role"].as_str().unwrap_or(DEFAULT_API_KEY_ROLE);
                if !self.api_key_roles.iter().any(|allowed| allowed == role) {
                    return Err(AuthError::token("API key role is not permitted"));
                }

                // Return user information
                Ok(UserInfo {
                    id: user_id.to_string(),
                    username: format!("api_user_{}", user_id),
                    email: None,
                    name: None,
                    roles: vec![role.to_string()].into(),
                    active: true,
                    email_verified: false,
                    attributes: crate::types::UserAttributes::empty(),
                })
            } else {
                Err(AuthError::token("Invalid API key format"))
            }
        } else {
            Err(AuthError::token("Invalid API key"))
        }
    }

    /// Revoke API key.
    ///
    /// # Example
    /// ```rust,ignore
    /// um.revoke_api_key("ak_abc123").await?;
    /// ```
    pub async fn revoke_api_key(&self, api_key: &str) -> Result<()> {
        debug!("Revoking API key");

        let storage_key = Self::api_key_storage_key(api_key);
        let legacy_key = Self::legacy_api_key_storage_key(api_key);
        // Legacy name first: a migration creates the digest row before it
        // deletes the legacy row, so a row is always visible under one of the
        // two names when read in this order.
        let found_legacy = self.storage.get_kv(&legacy_key).await?.is_some();
        let found_new = self.storage.get_kv(&storage_key).await?.is_some();
        if found_new || found_legacy {
            // Both names (a key may exist under either, or both mid-migration),
            // legacy first so a migration in flight cannot recreate the row.
            self.storage.delete_kv(&legacy_key).await?;
            self.storage.delete_kv(&storage_key).await?;
            info!("API key revoked");
            Ok(())
        } else {
            Err(AuthError::token("API key not found"))
        }
    }

    /// Replace an API key with a new one that has the same user and role.
    ///
    /// Returns the new raw key, once; the old key stops validating. The new key's lifetime is as long
    /// as the old key's was (a key that never expired still never expires), counted from now. Use
    /// [`Self::rotate_api_key_with_expiry`] to choose the lifetime.
    ///
    /// # Semantics
    ///
    /// A revoked, expired, unknown, or role-no-longer-permitted key is refused and nothing is created.
    ///
    /// On a backend whose [`AuthStorage::supports_atomic_swap`] is true (memory, SQLite, PostgreSQL,
    /// Redis, and the encrypted wrapper over them) the old key's rows are replaced by the new key's
    /// row in ONE `swap_kv`: the old key or the new key is live, never both and never neither,
    /// whatever dies or races (the in-process memory backends are atomic with respect to other
    /// rotations, not to a concurrent reader). Of several simultaneous rotations exactly one succeeds
    /// and the others get `Invalid API key`. The rest of this section describes the fallback for
    /// backends without a swap.
    ///
    /// Otherwise the steps are: (1) claim the rotation with an atomic `store_kv_if_absent` (so
    /// of several simultaneous rotations of one key exactly one proceeds and the rest get an
    /// error); (2) store the new key INERT (it authenticates nobody); (3) delete the old key; (4)
    /// make the new key live; (5) release the claim.
    ///
    /// * If step 3 fails, the new key is deleted again and an error is returned, so on every returned
    ///   result exactly one of the two keys is valid: the old key on `Err`, the new key on `Ok`.
    /// * Two keys are never live at once, also across a crash. A process that dies before step 3
    ///   completes leaves the old key as the only live one (the claim expires after 60 seconds, so a
    ///   retry is possible); one that dies after step 3 and before step 4 leaves NO live key, the
    ///   caller never having received the new one, and the user creates another. An inert row is
    ///   removed by its TTL on backends that track one.
    /// * "Never both and never neither" would need a storage-level transaction; this is not one.
    /// * The storage backend must implement `store_kv_if_absent` atomically; one that does not makes
    ///   this method fail rather than rotate without the single-winner guarantee.
    ///
    /// Who may rotate a key is the caller's authorization decision.
    ///
    /// # Example
    /// ```rust,ignore
    /// let new_key = um.rotate_api_key("ak_abc123").await?;
    /// ```
    pub async fn rotate_api_key(&self, old_key: &str) -> Result<String> {
        self.rotate_api_key_inner(old_key, None).await
    }

    /// Like [`Self::rotate_api_key`], but the new key lives for `expires_in` (`None`: no expiry)
    /// instead of the old key's lifetime.
    pub async fn rotate_api_key_with_expiry(
        &self,
        old_key: &str,
        expires_in: Option<std::time::Duration>,
    ) -> Result<String> {
        self.rotate_api_key_inner(old_key, Some(expires_in)).await
    }

    /// How long a rotation claim lives if its owner dies before releasing it.
    const ROTATION_CLAIM_TTL: std::time::Duration = std::time::Duration::from_secs(60);

    /// How long an inert (not yet live) rotation row is kept if the rotation dies before it is
    /// made live or removed. Backends that do not track TTLs keep such a row until it is removed;
    /// it never authenticates.
    const PENDING_KEY_TTL: std::time::Duration = std::time::Duration::from_secs(600);

    async fn rotate_api_key_inner(
        &self,
        old_key: &str,
        expires_in: Option<Option<std::time::Duration>>,
    ) -> Result<String> {
        debug!("Rotating API key");
        let old_storage_key = Self::api_key_storage_key(old_key);

        // Refuse anything that could not be used: unknown, revoked, expired, or a role that is no
        // longer permitted. Nothing is written until this passes.
        let row = self
            .live_api_key_row(old_key, &old_storage_key)
            .await?
            .ok_or_else(|| AuthError::token("Invalid API key"))?;

        // A backend with an atomic swap replaces the key in ONE step: the old key or the new key
        // is live, never both and never neither, whatever dies or races.
        if self.storage.supports_atomic_swap() {
            return self
                .rotate_by_swap(old_key, &old_storage_key, &row, expires_in)
                .await;
        }

        // Of several simultaneous rotations of this key, exactly one wins the claim.
        let claim_key = format!(
            "api_key_rot:{}",
            crate::storage::key_names::digest("api_key_rotation", old_key)
        );
        let claimed = self
            .storage
            .store_kv_if_absent(&claim_key, b"1", Some(Self::ROTATION_CLAIM_TTL))
            .await?;
        if !claimed {
            return Err(AuthError::token("API key is being rotated"));
        }

        let outcome = self
            .rotate_claimed(old_key, &old_storage_key, expires_in)
            .await;
        // Release the claim whatever happened; if this fails it expires on its own.
        if let Err(e) = self.storage.delete_kv(&claim_key).await {
            warn!("Failed to release API key rotation claim: {e}");
        }
        outcome
    }

    /// A rotation as one `swap_kv`: the old key's rows are removed and the new key's row stored
    /// together. Of several simultaneous rotations exactly one succeeds; the others (and a rotation
    /// of a key revoked in the meantime) get `Invalid API key`.
    async fn rotate_by_swap(
        &self,
        old_key: &str,
        old_storage_key: &str,
        row: &serde_json::Value,
        expires_in: Option<Option<std::time::Duration>>,
    ) -> Result<String> {
        let user_id = row["user_id"].as_str().unwrap_or_default();
        let role = row["role"].as_str().unwrap_or(DEFAULT_API_KEY_ROLE);
        let lifetime = match expires_in {
            Some(chosen) => chosen,
            None => Self::original_lifetime(row),
        };
        let now = chrono::Utc::now();
        let new_key = format!("ak_{}", crate::utils::crypto::generate_token(32));
        let new_storage_key = Self::api_key_storage_key(&new_key);
        let new_row = serde_json::json!({
            "user_id": user_id,
            "role": role,
            "created_at": now,
            "expires_at": lifetime.map(|d| {
                now + chrono::Duration::from_std(d).unwrap_or(chrono::Duration::days(365 * 10))
            }),
        });
        let remove = [
            Self::legacy_api_key_storage_key(old_key),
            old_storage_key.to_string(),
        ];
        let swapped = self
            .storage
            .swap_kv(
                &remove,
                &new_storage_key,
                new_row.to_string().as_bytes(),
                lifetime,
            )
            .await?;
        if !swapped {
            return Err(AuthError::token("Invalid API key"));
        }
        info!("API key rotated for user '{}'", user_id);
        Ok(new_key)
    }

    /// The row of `api_key` if it can be used now, `None` if it does not exist; an error if it has
    /// expired or carries a role that is no longer permitted.
    async fn live_api_key_row(
        &self,
        api_key: &str,
        storage_key: &str,
    ) -> Result<Option<serde_json::Value>> {
        let Some(bytes) = self.get_api_key_row(api_key, storage_key).await? else {
            return Ok(None);
        };
        let row: serde_json::Value = serde_json::from_slice(&bytes)?;
        if row["user_id"].as_str().is_none() {
            return Err(AuthError::token("Invalid API key format"));
        }
        if row["pending"].as_bool() == Some(true) {
            return Ok(None);
        }
        if let Some(expires_at) = row["expires_at"].as_str() {
            let expires_at: chrono::DateTime<chrono::Utc> = expires_at
                .parse()
                .map_err(|_| AuthError::token("Invalid API key expiration"))?;
            if chrono::Utc::now() > expires_at {
                return Err(AuthError::token("API key expired"));
            }
        }
        let role = row["role"].as_str().unwrap_or(DEFAULT_API_KEY_ROLE);
        if !self.api_key_roles.iter().any(|allowed| allowed == role) {
            return Err(AuthError::token("API key role is not permitted"));
        }
        Ok(Some(row))
    }

    /// Steps 2 and 3 of a rotation, with the claim held.
    async fn rotate_claimed(
        &self,
        old_key: &str,
        old_storage_key: &str,
        expires_in: Option<Option<std::time::Duration>>,
    ) -> Result<String> {
        // Re-read under the claim: a rotation or revoke that finished between our first read and
        // winning the claim has already removed the key, and then there is nothing to rotate.
        let row = self
            .live_api_key_row(old_key, old_storage_key)
            .await?
            .ok_or_else(|| AuthError::token("Invalid API key"))?;

        let user_id = row["user_id"].as_str().unwrap_or_default();
        let role = row["role"].as_str().unwrap_or(DEFAULT_API_KEY_ROLE);
        let lifetime = match expires_in {
            Some(chosen) => chosen,
            None => Self::original_lifetime(&row),
        };

        let now = chrono::Utc::now();
        let new_key = format!("ak_{}", crate::utils::crypto::generate_token(32));
        let new_storage_key = Self::api_key_storage_key(&new_key);
        let mut new_row = serde_json::json!({
            "user_id": user_id,
            "role": role,
            "created_at": now,
            "expires_at": lifetime.map(|d| {
                now + chrono::Duration::from_std(d).unwrap_or(chrono::Duration::days(365 * 10))
            }),
            "pending": true,
        });
        // The new key is stored inert first and made live only after the old key is gone, so a
        // process that dies between the steps leaves at most one live key (worst case none).
        let pending_ttl = lifetime.map_or(Self::PENDING_KEY_TTL, |d| d.min(Self::PENDING_KEY_TTL));
        let stored = self
            .storage
            .store_kv_if_absent(
                &new_storage_key,
                new_row.to_string().as_bytes(),
                Some(pending_ttl),
            )
            .await?;
        if !stored {
            return Err(AuthError::internal(
                "generated API key already exists".to_string(),
            ));
        }

        // Retire the old key, legacy name first as revoke does. If that fails, take the new key
        // back out so the old key stays the only valid one.
        let legacy_key = Self::legacy_api_key_storage_key(old_key);
        let retired = match self.storage.delete_kv(&legacy_key).await {
            Ok(()) => self.storage.delete_kv(old_storage_key).await,
            Err(e) => Err(e),
        };
        if let Err(e) = retired {
            if let Err(undo) = self.storage.delete_kv(&new_storage_key).await {
                warn!("Failed to remove the new API key after a failed rotation: {undo}");
            }
            return Err(e);
        }

        // Make the new key live. If this fails the old key is already gone: no key is live (the
        // fail-safe direction) and the caller, who never receives the new key, creates another.
        new_row["pending"] = serde_json::Value::Bool(false);
        self.storage
            .store_kv(&new_storage_key, new_row.to_string().as_bytes(), lifetime)
            .await?;

        info!("API key rotated for user '{}'", user_id);
        Ok(new_key)
    }

    /// The lifetime a key was created with, from its row: `expires_at - created_at`, or `None` for
    /// a key that never expires (or whose row does not say).
    fn original_lifetime(row: &serde_json::Value) -> Option<std::time::Duration> {
        let created: chrono::DateTime<chrono::Utc> = row["created_at"].as_str()?.parse().ok()?;
        let expires: chrono::DateTime<chrono::Utc> = row["expires_at"].as_str()?.parse().ok()?;
        (expires - created).to_std().ok().filter(|d| !d.is_zero())
    }

    /// Validate username format.
    ///
    /// # Example
    /// ```rust,ignore
    /// assert!(um.validate_username("alice").await?);
    /// assert!(!um.validate_username("").await?);
    /// ```
    pub async fn validate_username(&self, username: &str) -> Result<bool> {
        debug!("Validating username format: '{}'", username);

        let is_valid = username.len() >= 3
            && username.len() <= 32
            && username
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == '-');

        Ok(is_valid)
    }

    /// Validate display name format.
    ///
    /// # Example
    /// ```rust,ignore
    /// assert!(um.validate_display_name("Alice B.").await?);
    /// ```
    pub async fn validate_display_name(&self, display_name: &str) -> Result<bool> {
        debug!("Validating display name format");

        let is_valid = !display_name.is_empty()
            && display_name.len() <= 100
            && !display_name.trim().is_empty();

        Ok(is_valid)
    }

    /// Validate password strength using security policy.
    ///
    /// Requires Strong or VeryStrong to protect production deployments.
    ///
    /// # Example
    /// ```rust,ignore
    /// assert!(um.validate_password_strength("C0mpl3x!Pa$$word").await?);
    /// assert!(!um.validate_password_strength("weak").await?);
    /// ```
    pub async fn validate_password_strength(&self, password: &str) -> Result<bool> {
        debug!("Validating password strength");
        let strength = crate::utils::password::check_password_strength(password);
        let is_valid = crate::utils::password::meets_production_strength(strength.level);
        if !is_valid {
            warn!(
                "Password validation failed - Actual: {:?}, Feedback: {}",
                strength.level,
                strength.feedback.join(", ")
            );
        }
        Ok(is_valid)
    }

    /// Validate user input for security.
    ///
    /// Combines a character whitelist with pattern checks for common injection
    /// vectors. Rejects HTML tags, null bytes, path traversal sequences,
    /// template injection markers, and dangerous URI schemes.
    ///
    /// # Example
    /// ```rust,ignore
    /// assert!(um.validate_user_input("hello world").await?);
    /// assert!(!um.validate_user_input("<script>alert(1)</script>").await?);
    /// ```
    pub async fn validate_user_input(&self, input: &str) -> Result<bool> {
        debug!("Validating user input");

        if input.is_empty() || input.len() > 1000 {
            return Ok(false);
        }

        // Character whitelist: reject control characters and angle brackets.
        if !input.chars().all(|c| {
            if c.is_control() {
                matches!(c, ' ' | '\t' | '\n' | '\r')
            } else {
                !matches!(c, '<' | '>')
            }
        }) {
            return Ok(false);
        }

        let lower = input.to_ascii_lowercase();
        if lower.contains("%3c") || lower.contains("%3e") || lower.contains("%00") {
            return Ok(false);
        }
        if lower.contains("javascript:")
            || lower.contains("data:")
            || lower.contains("file:")
            || lower.contains("jndi:")
        {
            return Ok(false);
        }
        if input.contains("${") || input.contains("{{") {
            return Ok(false);
        }
        if input.contains("../") || input.contains("..\\") {
            return Ok(false);
        }
        if input.contains('\0') {
            return Ok(false);
        }
        if lower.contains("; drop")
            || lower.contains(";drop")
            || lower.contains("' drop")
            || lower.contains("'; drop")
            || lower.contains("--")
        {
            return Ok(false);
        }

        Ok(true)
    }

    /// Get user information by ID.
    ///
    /// # Example
    /// ```rust,ignore
    /// let info = um.get_user_info("user-1").await?;
    /// println!("username: {}", info.username);
    /// ```
    pub async fn get_user_info(&self, user_id: &str) -> Result<UserInfo> {
        debug!("Getting user info for '{}'", user_id);

        let key = format!("user:{}", user_id);
        if let Some(data) = self.storage.get_kv(&key).await? {
            let user_data: serde_json::Value = serde_json::from_slice(&data)
                .map_err(|e| AuthError::internal(format!("Failed to parse user data: {e}")))?;

            Ok(UserInfo {
                id: user_data["user_id"].as_str().unwrap_or(user_id).to_string(),
                username: user_data["username"].as_str().unwrap_or("").to_string(),
                email: user_data["email"].as_str().map(String::from),
                name: user_data["name"].as_str().map(String::from),
                roles: user_data["roles"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_else(|| vec!["user".to_string()])
                    .into(),
                active: user_data["active"].as_bool().unwrap_or(true),
                email_verified: user_data["email_verified"].as_bool().unwrap_or(false),
                attributes: crate::types::UserAttributes::empty(),
            })
        } else {
            Err(AuthError::validation(format!("User '{user_id}' not found")))
        }
    }

    /// List users from the canonical user index.
    ///
    /// # Example
    /// ```rust,ignore
    /// let users = um.list_users(Some(10), Some(0), true).await?;
    /// for u in &users { println!("{}", u.username); }
    /// ```
    pub async fn list_users(
        &self,
        limit: Option<usize>,
        offset: Option<usize>,
        active_only: bool,
    ) -> Result<Vec<UserInfo>> {
        let bytes = self.storage.get_kv("users:index").await?;
        let user_ids: Vec<String> = match bytes {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| AuthError::internal(format!("Failed to parse user index: {e}")))?,
            None => return Ok(Vec::new()),
        };

        let skip = offset.unwrap_or(0);
        let take = limit.unwrap_or(usize::MAX);
        let mut users = Vec::new();

        for user_id in user_ids.into_iter().skip(skip) {
            let user = self.get_user_info(&user_id).await?;
            if active_only && !user.active {
                continue;
            }
            users.push(user);
            if users.len() >= take {
                break;
            }
        }

        Ok(users)
    }

    /// Check if user exists.
    ///
    /// # Example
    /// ```rust,ignore
    /// if um.user_exists("user-1").await? {
    ///     println!("user found");
    /// }
    /// ```
    pub async fn user_exists(&self, user_id: &str) -> Result<bool> {
        debug!("Checking if user '{}' exists", user_id);

        if user_id.is_empty() {
            return Ok(false);
        }

        let key = format!("user:{}", user_id);
        Ok(self.storage.get_kv(&key).await?.is_some())
    }

    // ────────────────────────────────────────────────────────────────────────
    // Full user lifecycle management (migrated from auth.rs::AuthFramework)
    // ────────────────────────────────────────────────────────────────────────

    /// Register a new user, creating all required storage records.
    ///
    /// # Example
    /// ```rust,ignore
    /// let uid = um.register_user("alice", "alice@example.com", "Str0ng!Pass").await?;
    /// println!("registered user: {}", uid);
    /// ```
    pub async fn register_user(
        &self,
        username: &str,
        email: &str,
        password: &str,
    ) -> Result<String> {
        debug!("Registering new user: {}", username);

        let username_key = format!("user:username:{}", username);
        if self.storage.get_kv(&username_key).await?.is_some() {
            return Err(AuthError::validation("Username already exists".to_string()));
        }

        let email_key = format!("user:email:{}", email);
        if self.storage.get_kv(&email_key).await?.is_some() {
            return Err(AuthError::validation("Email already exists".to_string()));
        }

        let user_id = crate::utils::string::generate_id(Some("user"));

        let password_hash = self.hash_password(password)?;

        let user_data = serde_json::json!({
            "user_id": user_id,
            "username": username,
            "email": email,
            "password_hash": password_hash,
            "roles": ["user"],
            "active": true,
            "email_verified": false,
            "created_at": chrono::Utc::now().to_rfc3339(),
        });

        // Claim the username and the email atomically. The existence checks above are only a
        // cheap early exit: two simultaneous registrations both pass them, so the claim itself
        // has to be a compare-and-set, and exactly one caller wins each key.
        if !self
            .storage
            .store_kv_if_absent(&username_key, user_id.as_bytes(), None)
            .await?
        {
            return Err(AuthError::validation("Username already exists".to_string()));
        }
        if !self
            .storage
            .store_kv_if_absent(&email_key, user_id.as_bytes(), None)
            .await?
        {
            let _ = self.storage.delete_kv(&username_key).await;
            return Err(AuthError::validation("Email already exists".to_string()));
        }

        let user_key = format!("user:{}", user_id);
        if let Err(e) = self
            .storage
            .store_kv(&user_key, user_data.to_string().as_bytes(), None)
            .await
        {
            // Do not leave the name and the address claimed by an account that does not exist.
            let _ = self.storage.delete_kv(&username_key).await;
            let _ = self.storage.delete_kv(&email_key).await;
            return Err(e);
        }

        // Maintain global user index for admin listing.
        if let Err(e) = update_users_index(&*self.storage, &user_id, true).await {
            warn!("Failed to update user index during registration: {}", e);
        }

        // Store the credentials record for verify_login_credentials, hashed
        // with the same configured algorithm as the user:{id} record above.
        let creds_key = format!("user:credentials:{}", username);
        let creds_hash = match self.hash_password(password) {
            Ok(h) => h,
            Err(e) => {
                warn!("Failed to hash credentials for user '{}': {}", username, e);
                return Ok(user_id);
            }
        };
        let creds_data = serde_json::json!({
            "user_id": user_id,
            "username": username,
            "email": email,
            "password_hash": creds_hash,
            "created_at": chrono::Utc::now().to_rfc3339(),
        });
        if let Err(e) = self
            .storage
            .store_kv(&creds_key, creds_data.to_string().as_bytes(), None)
            .await
        {
            warn!("Failed to store credentials for user '{}': {}", username, e);
        }

        info!("User '{}' registered successfully", username);
        Ok(user_id)
    }

    /// Delete a user and all associated storage records.
    ///
    /// # Example
    /// ```rust,ignore
    /// um.delete_user("alice").await?;
    /// ```
    pub async fn delete_user(&self, username: &str) -> Result<()> {
        debug!("Deleting user: {}", username);

        let username_key = format!("user:username:{}", username);
        let user_id_data = self
            .storage
            .get_kv(&username_key)
            .await?
            .ok_or_else(|| AuthError::validation("User not found".to_string()))?;

        let user_id = String::from_utf8(user_id_data)
            .map_err(|e| AuthError::crypto(format!("Invalid user ID format: {}", e)))?;

        // Every step is attempted; the first failure is returned once they all have been.
        let mut failure: Option<AuthError> = None;
        let mut check = |what: &str, result: Result<()>| {
            if let Err(e) = result {
                warn!("Failed to {} while deleting '{}': {}", what, username, e);
                failure.get_or_insert(e);
            }
        };

        // Remove email reverse-lookup.
        let user_key = format!("user:{}", user_id);
        let record = self.storage.get_kv(&user_key).await?;
        if let Some(record) = &record
            && let Ok(user_data) = serde_json::from_slice::<serde_json::Value>(record)
            && let Some(email) = user_data.get("email").and_then(|v| v.as_str())
        {
            check(
                "delete the email index",
                self.storage
                    .delete_kv(&format!("user:email:{}", email))
                    .await,
            );
        }

        // Remove from global index.
        check(
            "update the user index",
            update_users_index(&*self.storage, &user_id, false).await,
        );

        // Remember that this account existed and was deleted: a missing record alone cannot be
        // told apart from a federated subject that never had one, and the deleted account's
        // tokens must stop working.
        // Without the tombstone the deleted account's tokens would keep working: abort.
        self.storage
            .store_kv(&format!("deleted_user:{}", user_id), b"1", None)
            .await
            .map_err(|e| {
                warn!("Failed to record the deletion of '{}': {}", username, e);
                e
            })?;
        for (what, key) in [
            (
                "delete the credentials",
                format!("user:credentials:{}", username),
            ),
            (
                "delete the TOTP secret",
                format!("user:{}:totp_secret", user_id),
            ),
            (
                "delete the backup codes",
                format!("user:{}:backup_codes", user_id),
            ),
            (
                "delete the backup codes",
                crate::auth_modular::mfa::backup_codes::store_key(&user_id),
            ),
        ] {
            check(what, self.storage.delete_kv(&key).await);
        }
        // Whatever the account was issued stops working with it.
        check(
            "revoke the credentials",
            crate::auth::revoke_user_credentials(&*self.storage, &user_id).await,
        );

        // The record and the username index are what a second attempt starts from, so they
        // go last and only once everything else is gone.
        if failure.is_none() {
            failure = match self.storage.delete_kv(&user_key).await {
                Ok(()) => self.storage.delete_kv(&username_key).await.err(),
                Err(e) => Some(e),
            };
        }
        if let Some(e) = failure {
            warn!("User '{}' was not completely deleted: {}", username, e);
            // An account that is partly deleted must not stay usable.
            if let Some(record) = self.storage.get_kv(&user_key).await?
                && let Ok(mut user_data) = serde_json::from_slice::<serde_json::Value>(&record)
            {
                user_data["active"] = serde_json::json!(false);
                if let Err(e) = self
                    .storage
                    .store_kv(&user_key, user_data.to_string().as_bytes(), None)
                    .await
                {
                    warn!("Failed to deactivate '{}': {}", username, e);
                }
            }
            return Err(e);
        }

        info!("User '{}' deleted successfully", username);
        Ok(())
    }

    /// Delete a user by canonical user ID.
    ///
    /// # Example
    /// ```rust,ignore
    /// um.delete_user_by_id("user-1").await?;
    /// ```
    pub async fn delete_user_by_id(&self, user_id: &str) -> Result<()> {
        let username = self.get_username_by_id(user_id).await?;
        self.delete_user(&username).await
    }

    /// Update the roles assigned to a user.
    ///
    /// # Example
    /// ```rust,ignore
    /// um.update_user_roles("user-1", &["admin".into(), "editor".into()]).await?;
    /// ```
    pub async fn update_user_roles(&self, user_id: &str, roles: &[String]) -> Result<()> {
        let user_key = format!("user:{}", user_id);
        let bytes = self
            .storage
            .get_kv(&user_key)
            .await?
            .ok_or(AuthError::UserNotFound)?;
        let mut user_data: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| AuthError::crypto(format!("{e}")))?;
        user_data["roles"] = serde_json::json!(roles);
        user_data["updated_at"] = serde_json::json!(chrono::Utc::now().to_rfc3339());
        self.storage
            .store_kv(&user_key, user_data.to_string().as_bytes(), None)
            .await?;
        info!("Roles updated for user '{}'", user_id);
        Ok(())
    }

    /// Enable or disable a user account.
    ///
    /// # Example
    /// ```rust,ignore
    /// um.set_user_active("user-1", false).await?; // disable
    /// ```
    pub async fn set_user_active(&self, user_id: &str, active: bool) -> Result<()> {
        let user_key = format!("user:{}", user_id);
        let bytes = self
            .storage
            .get_kv(&user_key)
            .await?
            .ok_or(AuthError::UserNotFound)?;
        let mut user_data: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| AuthError::crypto(format!("{e}")))?;
        user_data["active"] = serde_json::json!(active);
        user_data["updated_at"] = serde_json::json!(chrono::Utc::now().to_rfc3339());
        self.storage
            .store_kv(&user_key, user_data.to_string().as_bytes(), None)
            .await?;
        if !active {
            crate::auth::revoke_user_credentials(&*self.storage, user_id).await?;
        }
        info!("User '{}' active status set to {}", user_id, active);
        Ok(())
    }

    /// Update the email address stored on a user.
    ///
    /// # Example
    /// ```rust,ignore
    /// um.update_user_email("user-1", "new@example.com").await?;
    /// ```
    pub async fn update_user_email(&self, user_id: &str, email: &str) -> Result<()> {
        let user_key = format!("user:{}", user_id);
        let bytes = self
            .storage
            .get_kv(&user_key)
            .await?
            .ok_or(AuthError::UserNotFound)?;
        let mut user_data: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| AuthError::crypto(format!("{e}")))?;

        let new_email_key = format!("user:email:{}", email);
        if let Some(existing_user_id) = self.storage.get_kv(&new_email_key).await? {
            let existing_user_id = String::from_utf8(existing_user_id)
                .map_err(|e| AuthError::crypto(format!("Invalid user ID format: {e}")))?;
            if existing_user_id != user_id {
                return Err(AuthError::validation("Email already exists".to_string()));
            }
        }

        if let Some(old_email) = user_data.get("email").and_then(|value| value.as_str())
            && old_email != email
        {
            self.storage
                .delete_kv(&format!("user:email:{}", old_email))
                .await?;
        }

        user_data["email"] = serde_json::json!(email);
        user_data["updated_at"] = serde_json::json!(chrono::Utc::now().to_rfc3339());

        self.storage
            .store_kv(&user_key, user_data.to_string().as_bytes(), None)
            .await?;
        self.storage
            .store_kv(&new_email_key, user_id.as_bytes(), None)
            .await?;

        Ok(())
    }

    /// Verify a user's password against the stored hash.
    ///
    /// Detects whether the stored hash is bcrypt or Argon2id from its own
    /// prefix and verifies against that format, independent of the
    /// currently configured [`PasswordHashAlgorithm`]. This is deliberate:
    /// changing the configured algorithm must not break verification for
    /// users whose password was hashed under the old one.
    ///
    /// # Example
    /// ```rust,ignore
    /// let ok = um.verify_user_password("user-1", "secret").await?;
    /// assert!(ok);
    /// ```
    pub async fn verify_user_password(&self, user_id: &str, password: &str) -> Result<bool> {
        let user_key = format!("user:{}", user_id);
        let bytes = self
            .storage
            .get_kv(&user_key)
            .await?
            .ok_or(AuthError::UserNotFound)?;
        let user_data: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| AuthError::crypto(format!("{e}")))?;
        let hash = user_data["password_hash"]
            .as_str()
            .ok_or_else(|| AuthError::internal("User has no password hash".to_string()))?;
        verify_password_any_format(password, hash)
    }

    /// Resolve a user_id to its username.
    ///
    /// # Example
    /// ```rust,ignore
    /// let name = um.get_username_by_id("user-1").await?;
    /// ```
    pub async fn get_username_by_id(&self, user_id: &str) -> Result<String> {
        let user_key = format!("user:{}", user_id);
        let bytes = self
            .storage
            .get_kv(&user_key)
            .await?
            .ok_or(AuthError::UserNotFound)?;
        let user_data: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| AuthError::crypto(format!("{e}")))?;
        user_data["username"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| AuthError::internal("User has no username field".to_string()))
    }

    /// Check whether a username is already taken.
    ///
    /// # Example
    /// ```rust,ignore
    /// if um.username_exists("alice").await? {
    ///     println!("taken");
    /// }
    /// ```
    pub async fn username_exists(&self, username: &str) -> Result<bool> {
        Ok(self
            .storage
            .get_kv(&format!("user:username:{}", username))
            .await?
            .is_some())
    }

    /// Check whether an email address is already registered.
    ///
    /// # Example
    /// ```rust,ignore
    /// if um.email_exists("a@b.com").await? {
    ///     println!("already registered");
    /// }
    /// ```
    pub async fn email_exists(&self, email: &str) -> Result<bool> {
        Ok(self
            .storage
            .get_kv(&format!("user:email:{}", email))
            .await?
            .is_some())
    }

    /// Fetch raw user data by username.
    ///
    /// # Example
    /// ```rust,ignore
    /// let data = um.get_user_by_username("alice").await?;
    /// println!("email: {:?}", data.get("email"));
    /// ```
    pub async fn get_user_by_username(
        &self,
        username: &str,
    ) -> Result<HashMap<String, serde_json::Value>> {
        let username_key = format!("user:username:{}", username);
        let user_id_data = self
            .storage
            .get_kv(&username_key)
            .await?
            .ok_or_else(|| AuthError::validation("User not found".to_string()))?;
        let user_id = String::from_utf8(user_id_data)
            .map_err(|e| AuthError::crypto(format!("Invalid user ID format: {}", e)))?;
        let user_key = format!("user:{}", user_id);
        let user_data = self
            .storage
            .get_kv(&user_key)
            .await?
            .ok_or_else(|| AuthError::validation("User not found".to_string()))?;
        let user_obj: serde_json::Value = serde_json::from_slice(&user_data)
            .map_err(|e| AuthError::crypto(format!("Failed to parse user data: {}", e)))?;
        if let Some(obj) = user_obj.as_object() {
            Ok(obj
                .into_iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect())
        } else {
            Err(AuthError::validation(
                "Invalid user data structure".to_string(),
            ))
        }
    }

    /// Get a sanitised user profile (no password hash) for display/API.
    ///
    /// # Example
    /// ```rust,ignore
    /// let profile = um.get_user_profile("user-1").await?;
    /// println!("email: {:?}", profile.email);
    /// ```
    pub async fn get_user_profile(
        &self,
        user_id: &str,
    ) -> Result<crate::providers::ProviderProfile> {
        let user_key = format!("user:{}", user_id);
        if let Ok(Some(bytes)) = self.storage.get_kv(&user_key).await
            && let Ok(user_data) = serde_json::from_slice::<serde_json::Value>(&bytes)
        {
            let username = user_data["username"].as_str().map(|s| s.to_string());
            let email = user_data["email"].as_str().map(|s| s.to_string());
            let name = user_data["name"].as_str().map(|s| s.to_string());
            let email_verified = user_data["email_verified"].as_bool();

            let mut additional_data = std::collections::HashMap::new();
            if let Some(obj) = user_data.as_object() {
                for (k, v) in obj {
                    match k.as_str() {
                        "user_id" | "username" | "email" | "name" | "email_verified"
                        | "password_hash" | "created_at" | "updated_at" => {}
                        _ => {
                            additional_data.insert(k.clone(), v.clone());
                        }
                    }
                }
            }

            return Ok(crate::providers::ProviderProfile {
                id: Some(user_id.to_string()),
                provider: Some("local".to_string()),
                username,
                name,
                email,
                email_verified,
                picture: None,
                locale: None,
                additional_data,
            });
        }
        Err(AuthError::UserNotFound)
    }

    /// Get a user's roles/scopes from storage, returning `["user"]` as fallback.
    ///
    /// # Example
    /// ```rust,ignore
    /// let roles = um.get_user_roles("user-1").await?;
    /// assert!(roles.contains(&"user".to_string()));
    /// ```
    pub async fn get_user_roles(&self, user_id: &str) -> Result<Vec<String>> {
        let user_key = format!("user:{}", user_id);
        if let Ok(Some(data)) = self.storage.get_kv(&user_key).await
            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&data)
            && let Some(arr) = v.get("roles").and_then(|r| r.as_array())
        {
            let roles: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            if !roles.is_empty() {
                return Ok(roles);
            }
        }
        Ok(vec!["user".to_string()])
    }

    /// Verify username/password credentials in a timing-safe manner.
    ///
    /// Returns `Ok(None)` when the credentials are invalid — a dummy
    /// verification (under the configured algorithm, against a hash
    /// precomputed once at construction) is always executed when the
    /// username is not found, so callers cannot distinguish missing users
    /// from wrong passwords via timing **for a manager whose stored users
    /// all hash under the currently configured algorithm**. Returns
    /// `Ok(Some(result))` on success.
    ///
    /// **Known gap: mid-migration timing oracle.** The dummy hash always
    /// follows the *configured* algorithm, while a real existing user
    /// verifies under whatever algorithm their own stored hash actually
    /// is. If a deployment changes its configured algorithm without
    /// rehashing existing users (this crate never rehashes on login), a
    /// legacy user's wrong-password check costs their *old* algorithm's
    /// verify time while an unknown username costs the *new* one's --
    /// e.g. a Bcrypt-configured manager with legacy Argon2id users shows
    /// ~39ms for a real wrong-password check vs. ~390ms for an unknown
    /// username (and the reverse, Argon2-configured with legacy Bcrypt
    /// users). This is not fixed by this crate and is not fixable without
    /// rehashing on login (a separate, larger change): the oracle this
    /// function closes is closed only once every stored user's hash
    /// matches the currently configured algorithm.
    ///
    /// # Example
    /// ```rust,ignore
    /// match um.verify_login_credentials("alice", "password123").await? {
    ///     Some(cred) => println!("user_id={}, mfa={}", cred.user_id, cred.mfa_enabled),
    ///     None => println!("invalid credentials"),
    /// }
    /// ```
    pub async fn verify_login_credentials(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<CredentialCheckResult>> {
        if username.is_empty() || password.is_empty() {
            return Ok(None);
        }

        let user_key = format!("user:credentials:{username}");
        let stored_bytes = match self.storage.get_kv(&user_key).await? {
            Some(bytes) => bytes,
            None => {
                // Constant-time defense: perform exactly one verification
                // under the configured algorithm even for a nonexistent
                // user, costing the same as a known user with a wrong
                // password (one verify, below). Verifying against a hash
                // computed ONCE at construction time (dummy_password_hash),
                // rather than hashing a fresh password on every lookup, is
                // the point: hashing here too would cost one hash + one
                // verify -- roughly double a real wrong-password check --
                // which is itself a username-enumeration timing oracle.
                if let Some(dummy_hash) = &self.dummy_password_hash {
                    let _ = verify_password_any_format(password, dummy_hash);
                }
                return Ok(None);
            }
        };

        let user_data_str = String::from_utf8(stored_bytes)
            .map_err(|e| AuthError::internal(format!("Failed to parse user data: {e}")))?;
        let user_data: serde_json::Value = serde_json::from_str(&user_data_str)
            .map_err(|e| AuthError::internal(format!("Failed to parse user JSON: {e}")))?;

        let password_hash = user_data["password_hash"].as_str().ok_or_else(|| {
            AuthError::internal("Missing password hash in user record".to_string())
        })?;

        if !verify_password_any_format(password, password_hash).unwrap_or(false) {
            return Ok(None);
        }

        let user_id = user_data["user_id"]
            .as_str()
            .ok_or_else(|| AuthError::internal("Missing user_id in user record".to_string()))?
            .to_string();

        // Check whether the account has been deactivated.
        let canonical_key = format!("user:{}", user_id);
        if let Ok(Some(canonical_bytes)) = self.storage.get_kv(&canonical_key).await
            && let Ok(canonical_str) = String::from_utf8(canonical_bytes)
            && let Ok(canonical_data) = serde_json::from_str::<serde_json::Value>(&canonical_str)
            && !canonical_data["active"].as_bool().unwrap_or(true)
        {
            return Ok(None);
        }

        let mfa_enabled = matches!(
            self.storage
                .get_kv(&format!("mfa_enabled:{}", user_id))
                .await,
            Ok(Some(_))
        );

        Ok(Some(CredentialCheckResult {
            user_id,
            mfa_enabled,
        }))
    }

    /// Update a user's password by username.
    ///
    /// # Example
    /// ```rust,ignore
    /// um.update_user_password("alice", "N3wStr0ng!Pass").await?;
    /// ```
    pub async fn update_user_password(&self, username: &str, new_password: &str) -> Result<()> {
        debug!("Updating password for user: {}", username);

        crate::utils::validation::validate_password(new_password)
            .map_err(|e| AuthError::validation(format!("Password validation failed: {e}")))?;

        let username_key = format!("user:username:{}", username);
        let user_id_data = self
            .storage
            .get_kv(&username_key)
            .await?
            .ok_or_else(|| AuthError::validation("User not found".to_string()))?;
        let user_id = String::from_utf8(user_id_data)
            .map_err(|e| AuthError::crypto(format!("Invalid user ID format: {}", e)))?;

        let user_key = format!("user:{}", user_id);
        let user_bytes = self
            .storage
            .get_kv(&user_key)
            .await?
            .ok_or_else(|| AuthError::validation("User not found".to_string()))?;
        let mut user_data: serde_json::Value = serde_json::from_slice(&user_bytes)
            .map_err(|e| AuthError::crypto(format!("Failed to parse user data: {}", e)))?;

        let password_hash = self.hash_password(new_password)?;
        user_data["password_hash"] = serde_json::json!(password_hash);
        user_data["updated_at"] = serde_json::json!(chrono::Utc::now().to_rfc3339());
        self.storage
            .store_kv(&user_key, user_data.to_string().as_bytes(), None)
            .await?;

        // Update the credentials record used by verify_login_credentials,
        // hashed with the same configured algorithm as above.
        let creds_key = format!("user:credentials:{}", username);
        let creds_hash = self.hash_password(new_password)?;
        let creds_bytes =
            self.storage.get_kv(&creds_key).await?.ok_or_else(|| {
                AuthError::internal("Login credentials record not found".to_string())
            })?;
        let mut creds: serde_json::Value = serde_json::from_slice(&creds_bytes)
            .map_err(|e| AuthError::internal(format!("Failed to parse credentials record: {e}")))?;
        creds["password_hash"] = serde_json::json!(creds_hash);
        creds["updated_at"] = serde_json::json!(chrono::Utc::now().to_rfc3339());
        self.storage
            .store_kv(&creds_key, creds.to_string().as_bytes(), None)
            .await?;

        // Credentials issued under the old password end with it.
        crate::auth::revoke_user_credentials(&*self.storage, &user_id).await?;

        info!("Password updated for user: {}", username);
        Ok(())
    }

    /// Update a user password by canonical user ID.
    ///
    /// # Example
    /// ```rust,ignore
    /// um.update_user_password_by_id("user-1", "N3wStr0ng!Pass").await?;
    /// ```
    pub async fn update_user_password_by_id(
        &self,
        user_id: &str,
        new_password: &str,
    ) -> Result<()> {
        let username = self.get_username_by_id(user_id).await?;
        self.update_user_password(&username, new_password).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryStorage;

    fn make_manager() -> UserManager {
        UserManager::new(
            Arc::new(MemoryStorage::new()),
            PasswordHashAlgorithm::Bcrypt,
        )
    }

    fn make_manager_with_algorithm(algorithm: PasswordHashAlgorithm) -> UserManager {
        UserManager::new(Arc::new(MemoryStorage::new()), algorithm)
    }

    // ── register_user ───────────────────────────────────────────────────

    #[tokio::test]
    async fn test_register_user_success() {
        let mgr = make_manager();
        let id = mgr
            .register_user("alice", "alice@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(id.starts_with("user"));
    }

    #[tokio::test]
    async fn test_register_user_duplicate_username() {
        let mgr = make_manager();
        mgr.register_user("bob", "bob@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let err = mgr
            .register_user("bob", "bob2@example.com", "StrongP@ss1!")
            .await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn test_register_user_duplicate_email() {
        let mgr = make_manager();
        mgr.register_user("carol", "dup@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let err = mgr
            .register_user("carol2", "dup@example.com", "StrongP@ss1!")
            .await;
        assert!(err.is_err());
    }

    // ── get_user_info ───────────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_user_info_success() {
        let mgr = make_manager();
        let id = mgr
            .register_user("dave", "dave@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let info = mgr.get_user_info(&id).await.unwrap();
        assert_eq!(info.username, "dave");
        assert!(info.active);
    }

    #[tokio::test]
    async fn test_get_user_info_not_found() {
        let mgr = make_manager();
        assert!(mgr.get_user_info("nonexistent").await.is_err());
    }

    // ── user_exists ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_user_exists_true() {
        let mgr = make_manager();
        let id = mgr
            .register_user("eve", "eve@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(mgr.user_exists(&id).await.unwrap());
    }

    #[tokio::test]
    async fn test_user_exists_false() {
        let mgr = make_manager();
        assert!(!mgr.user_exists("nobody").await.unwrap());
    }

    #[tokio::test]
    async fn test_user_exists_empty_id() {
        let mgr = make_manager();
        assert!(!mgr.user_exists("").await.unwrap());
    }

    // ── delete_user ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_delete_user_success() {
        let mgr = make_manager();
        let id = mgr
            .register_user("frank", "frank@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.delete_user("frank").await.unwrap();
        assert!(!mgr.user_exists(&id).await.unwrap());
    }

    #[tokio::test]
    async fn test_delete_user_not_found() {
        let mgr = make_manager();
        assert!(mgr.delete_user("ghost").await.is_err());
    }

    #[tokio::test]
    async fn test_delete_user_by_id() {
        let mgr = make_manager();
        let id = mgr
            .register_user("gina", "gina@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.delete_user_by_id(&id).await.unwrap();
        assert!(!mgr.user_exists(&id).await.unwrap());
    }

    // ── list_users ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_list_users_empty() {
        let mgr = make_manager();
        let users = mgr.list_users(None, None, false).await.unwrap();
        assert!(users.is_empty());
    }

    #[tokio::test]
    async fn test_list_users_with_limit_and_offset() {
        let mgr = make_manager();
        mgr.register_user("u1", "u1@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.register_user("u2", "u2@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.register_user("u3", "u3@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let page = mgr.list_users(Some(1), Some(1), false).await.unwrap();
        assert_eq!(page.len(), 1);
    }

    // ── verify_user_password ────────────────────────────────────────────

    #[tokio::test]
    async fn test_verify_password_correct() {
        let mgr = make_manager();
        let id = mgr
            .register_user("hank", "hank@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(mgr.verify_user_password(&id, "StrongP@ss1!").await.unwrap());
    }

    #[tokio::test]
    async fn test_verify_password_incorrect() {
        let mgr = make_manager();
        let id = mgr
            .register_user("ivan", "ivan@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(!mgr.verify_user_password(&id, "wrong").await.unwrap());
    }

    #[tokio::test]
    async fn test_verify_password_user_not_found() {
        let mgr = make_manager();
        assert!(mgr.verify_user_password("ghost", "x").await.is_err());
    }

    #[tokio::test]
    async fn test_register_and_verify_round_trips_with_bcrypt_configured() {
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Bcrypt);
        let id = mgr
            .register_user("bcrypt_user", "bcrypt_user@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(mgr.verify_user_password(&id, "StrongP@ss1!").await.unwrap());
        assert!(!mgr.verify_user_password(&id, "wrong").await.unwrap());
    }

    #[tokio::test]
    async fn test_register_and_verify_round_trips_with_argon2_configured() {
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Argon2);
        let id = mgr
            .register_user("argon2_user", "argon2_user@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(mgr.verify_user_password(&id, "StrongP@ss1!").await.unwrap());
        assert!(!mgr.verify_user_password(&id, "wrong").await.unwrap());
    }

    #[tokio::test]
    async fn test_register_user_honors_configured_algorithm_not_hardcoded_bcrypt() {
        // Before this fix, register_user always called bcrypt::hash
        // regardless of configuration. Prove the stored hash's own format
        // actually reflects PasswordHashAlgorithm::Argon2 -- an Argon2id PHC
        // string, not a bcrypt `$2` hash.
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Argon2);
        let id = mgr
            .register_user("argon2_format", "argon2_format@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let user_key = format!("user:{}", id);
        let bytes = mgr.storage.get_kv(&user_key).await.unwrap().unwrap();
        let user_data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let hash = user_data["password_hash"].as_str().unwrap();
        assert!(
            hash.starts_with("$argon2"),
            "expected an Argon2id PHC hash, got: {hash}"
        );
    }

    #[tokio::test]
    async fn test_existing_bcrypt_hash_still_verifies_after_switching_to_argon2() {
        // A user registered under the old/Bcrypt-configured manager must
        // keep verifying correctly even after the deployment switches its
        // configured algorithm to Argon2 -- verification must detect the
        // stored hash's actual format, not assume the current config.
        let bcrypt_mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Bcrypt);
        let id = bcrypt_mgr
            .register_user("legacy_user", "legacy_user@example.com", "StrongP@ss1!")
            .await
            .unwrap();

        // Re-open the same storage under a manager now configured for Argon2.
        let argon2_mgr =
            UserManager::new(bcrypt_mgr.storage.clone(), PasswordHashAlgorithm::Argon2);
        assert!(
            argon2_mgr
                .verify_user_password(&id, "StrongP@ss1!")
                .await
                .unwrap(),
            "a bcrypt hash created under the old config must still verify after the \
             configured algorithm changes"
        );
    }

    #[tokio::test]
    async fn test_scrypt_is_rejected_not_silently_substituted() {
        // Scrypt has no implementation in this crate yet. Registering must
        // fail loudly rather than silently falling back to a different
        // algorithm than the one configured.
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Scrypt);
        let result = mgr
            .register_user("scrypt_user", "scrypt_user@example.com", "StrongP@ss1!")
            .await;
        assert!(result.is_err());
    }

    // ── update_user_password ────────────────────────────────────────────

    #[tokio::test]
    async fn test_update_password() {
        let mgr = make_manager();
        let id = mgr
            .register_user("jack", "jack@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.update_user_password("jack", "NewStr0ng!Pass")
            .await
            .unwrap();
        assert!(
            mgr.verify_user_password(&id, "NewStr0ng!Pass")
                .await
                .unwrap()
        );
        assert!(!mgr.verify_user_password(&id, "StrongP@ss1!").await.unwrap());
    }

    #[tokio::test]
    async fn test_update_password_user_not_found() {
        let mgr = make_manager();
        assert!(
            mgr.update_user_password("ghost", "NewStr0ng!Pass")
                .await
                .is_err()
        );
    }

    // ── update_user_roles ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_update_user_roles() {
        let mgr = make_manager();
        let id = mgr
            .register_user("kate", "kate@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.update_user_roles(&id, &["admin".into(), "user".into()])
            .await
            .unwrap();
        let info = mgr.get_user_info(&id).await.unwrap();
        assert!(info.roles.contains("admin"));
    }

    #[tokio::test]
    async fn test_update_user_roles_not_found() {
        let mgr = make_manager();
        assert!(
            mgr.update_user_roles("ghost", &["admin".into()])
                .await
                .is_err()
        );
    }

    // ── set_user_active ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_set_user_active_disable() {
        let mgr = make_manager();
        let id = mgr
            .register_user("leon", "leon@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.set_user_active(&id, false).await.unwrap();
        let info = mgr.get_user_info(&id).await.unwrap();
        assert!(!info.active);
    }

    #[tokio::test]
    async fn test_set_user_active_not_found() {
        let mgr = make_manager();
        assert!(mgr.set_user_active("ghost", false).await.is_err());
    }

    // ── update_user_email ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_update_user_email() {
        let mgr = make_manager();
        let id = mgr
            .register_user("mary", "mary@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.update_user_email(&id, "mary_new@example.com")
            .await
            .unwrap();
        let info = mgr.get_user_info(&id).await.unwrap();
        assert_eq!(info.email.as_deref(), Some("mary_new@example.com"));
    }

    #[tokio::test]
    async fn test_update_user_email_already_taken() {
        let mgr = make_manager();
        mgr.register_user("n1", "taken@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let id2 = mgr
            .register_user("n2", "n2@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(
            mgr.update_user_email(&id2, "taken@example.com")
                .await
                .is_err()
        );
    }

    // ── API key operations ──────────────────────────────────────────────

    #[tokio::test]
    async fn test_create_and_validate_api_key() {
        let mgr = make_manager();
        let id = mgr
            .register_user("oscar", "oscar@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let key = mgr.create_api_key(&id, None).await.unwrap();
        assert!(key.starts_with("ak_"));
        let info = mgr.validate_api_key(&key).await.unwrap();
        assert_eq!(info.id, id);
    }

    #[tokio::test]
    async fn test_validate_api_key_invalid() {
        let mgr = make_manager();
        assert!(mgr.validate_api_key("bad_key").await.is_err());
    }

    #[tokio::test]
    async fn test_revoke_api_key() {
        let mgr = make_manager();
        let id = mgr
            .register_user("pat", "pat@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let key = mgr.create_api_key(&id, None).await.unwrap();
        mgr.revoke_api_key(&key).await.unwrap();
        assert!(mgr.validate_api_key(&key).await.is_err());
    }

    #[tokio::test]
    async fn test_revoke_api_key_not_found() {
        let mgr = make_manager();
        assert!(mgr.revoke_api_key("nonexistent").await.is_err());
    }

    // ── validate_username ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_validate_username_valid() {
        let mgr = make_manager();
        assert!(mgr.validate_username("good_user-1").await.unwrap());
    }

    #[tokio::test]
    async fn test_validate_username_too_short() {
        let mgr = make_manager();
        assert!(!mgr.validate_username("ab").await.unwrap());
    }

    #[tokio::test]
    async fn test_validate_username_special_chars() {
        let mgr = make_manager();
        assert!(!mgr.validate_username("user@name").await.unwrap());
    }

    // ── validate_display_name ───────────────────────────────────────────

    #[tokio::test]
    async fn test_validate_display_name_valid() {
        let mgr = make_manager();
        assert!(mgr.validate_display_name("Alice Bob").await.unwrap());
    }

    #[tokio::test]
    async fn test_validate_display_name_empty() {
        let mgr = make_manager();
        assert!(!mgr.validate_display_name("").await.unwrap());
    }

    #[tokio::test]
    async fn test_validate_display_name_only_whitespace() {
        let mgr = make_manager();
        assert!(!mgr.validate_display_name("   ").await.unwrap());
    }

    // ── validate_password_strength ──────────────────────────────────────

    #[tokio::test]
    async fn test_validate_password_strong() {
        let mgr = make_manager();
        assert!(
            mgr.validate_password_strength("C0mpl3x!P@ssw0rd")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_validate_password_weak() {
        let mgr = make_manager();
        assert!(!mgr.validate_password_strength("123").await.unwrap());
    }

    // ── validate_user_input ─────────────────────────────────────────────

    #[tokio::test]
    async fn test_validate_user_input_clean() {
        let mgr = make_manager();
        assert!(mgr.validate_user_input("Hello World 123").await.unwrap());
    }

    #[tokio::test]
    async fn test_validate_user_input_html_tags() {
        let mgr = make_manager();
        assert!(
            !mgr.validate_user_input("<script>alert(1)</script>")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_validate_user_input_sql_injection() {
        let mgr = make_manager();
        assert!(
            !mgr.validate_user_input("'; drop table users--")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_validate_user_input_template_injection() {
        let mgr = make_manager();
        assert!(!mgr.validate_user_input("${evil}").await.unwrap());
    }

    #[tokio::test]
    async fn test_validate_user_input_path_traversal() {
        let mgr = make_manager();
        assert!(!mgr.validate_user_input("../../etc/passwd").await.unwrap());
    }

    #[tokio::test]
    async fn test_validate_user_input_javascript_uri() {
        let mgr = make_manager();
        assert!(
            !mgr.validate_user_input("javascript:alert(1)")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_validate_user_input_empty() {
        let mgr = make_manager();
        assert!(!mgr.validate_user_input("").await.unwrap());
    }

    #[tokio::test]
    async fn test_validate_user_input_encoded_tags() {
        let mgr = make_manager();
        assert!(!mgr.validate_user_input("%3cscript%3e").await.unwrap());
    }

    // ── username_exists / email_exists ───────────────────────────────────

    #[tokio::test]
    async fn test_username_exists() {
        let mgr = make_manager();
        mgr.register_user("quinn", "quinn@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(mgr.username_exists("quinn").await.unwrap());
        assert!(!mgr.username_exists("noone").await.unwrap());
    }

    #[tokio::test]
    async fn test_email_exists() {
        let mgr = make_manager();
        mgr.register_user("ross", "ross@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(mgr.email_exists("ross@example.com").await.unwrap());
        assert!(!mgr.email_exists("nobody@example.com").await.unwrap());
    }

    // ── get_user_by_username ────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_user_by_username() {
        let mgr = make_manager();
        mgr.register_user("sam", "sam@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let data = mgr.get_user_by_username("sam").await.unwrap();
        assert_eq!(data["username"].as_str(), Some("sam"));
    }

    #[tokio::test]
    async fn test_get_user_by_username_not_found() {
        let mgr = make_manager();
        assert!(mgr.get_user_by_username("ghost").await.is_err());
    }

    // ── get_user_profile ────────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_user_profile() {
        let mgr = make_manager();
        let id = mgr
            .register_user("tina", "tina@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let profile = mgr.get_user_profile(&id).await.unwrap();
        assert_eq!(profile.username.as_deref(), Some("tina"));
        assert_eq!(profile.email.as_deref(), Some("tina@example.com"));
        // password_hash should NOT be in additional_data
        assert!(!profile.additional_data.contains_key("password_hash"));
    }

    #[tokio::test]
    async fn test_get_user_profile_not_found() {
        let mgr = make_manager();
        assert!(mgr.get_user_profile("ghost").await.is_err());
    }

    // ── get_user_roles ──────────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_user_roles_default() {
        let mgr = make_manager();
        let id = mgr
            .register_user("uma", "uma@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let roles = mgr.get_user_roles(&id).await.unwrap();
        assert!(roles.contains(&"user".to_string()));
    }

    #[tokio::test]
    async fn test_get_user_roles_not_found_returns_default() {
        let mgr = make_manager();
        let roles = mgr.get_user_roles("ghost").await.unwrap();
        assert_eq!(roles, vec!["user".to_string()]);
    }

    // ── verify_login_credentials ────────────────────────────────────────

    #[tokio::test]
    async fn test_verify_login_credentials_success() {
        let mgr = make_manager();
        mgr.register_user("vera", "vera@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let result = mgr
            .verify_login_credentials("vera", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(result.is_some());
        assert!(!result.unwrap().mfa_enabled);
    }

    #[tokio::test]
    async fn test_verify_login_credentials_wrong_password() {
        let mgr = make_manager();
        mgr.register_user("wanda", "wanda@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let result = mgr
            .verify_login_credentials("wanda", "wrong")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_register_user_credentials_record_honors_bcrypt_configured_algorithm() {
        // The user:credentials:{username} record (read by
        // verify_login_credentials -- the actual login path) must be hashed
        // with the configured algorithm too, not hardcoded to Argon2id
        // independent of the user:{id} record.
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Bcrypt);
        mgr.register_user("bcrypt_login", "bcrypt_login@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let creds_key = "user:credentials:bcrypt_login";
        let bytes = mgr.storage.get_kv(creds_key).await.unwrap().unwrap();
        let creds: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let hash = creds["password_hash"].as_str().unwrap();
        assert!(
            hash.starts_with("$2"),
            "expected a bcrypt hash on the login-credentials record, got: {hash}"
        );
    }

    #[tokio::test]
    async fn test_register_user_credentials_record_argon2_default_unchanged() {
        // Derive the algorithm from AuthConfig::default() itself, not a
        // hardcoded PasswordHashAlgorithm::Argon2, so this proves the
        // crate's actual default produces an Argon2id credentials record --
        // not just that Argon2 behaves correctly when explicitly chosen.
        let default_algorithm = crate::config::AuthConfig::default()
            .security
            .password_hash_algorithm;
        assert!(matches!(default_algorithm, PasswordHashAlgorithm::Argon2));
        let mgr = make_manager_with_algorithm(default_algorithm);
        mgr.register_user("argon2_login", "argon2_login@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let creds_key = "user:credentials:argon2_login";
        let bytes = mgr.storage.get_kv(creds_key).await.unwrap().unwrap();
        let creds: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let hash = creds["password_hash"].as_str().unwrap();
        assert!(
            hash.starts_with("$argon2"),
            "expected an Argon2id hash on the login-credentials record, got: {hash}"
        );
    }

    #[tokio::test]
    async fn test_login_round_trip_under_bcrypt_configured_algorithm() {
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Bcrypt);
        mgr.register_user("bcrypt_rt", "bcrypt_rt@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(
            mgr.verify_login_credentials("bcrypt_rt", "StrongP@ss1!")
                .await
                .unwrap()
                .is_some(),
            "correct password must log in under Bcrypt"
        );
        assert!(
            mgr.verify_login_credentials("bcrypt_rt", "wrong")
                .await
                .unwrap()
                .is_none(),
            "wrong password must be rejected under Bcrypt"
        );
    }

    #[tokio::test]
    async fn test_login_round_trip_under_argon2_configured_algorithm() {
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Argon2);
        mgr.register_user("argon2_rt", "argon2_rt@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(
            mgr.verify_login_credentials("argon2_rt", "StrongP@ss1!")
                .await
                .unwrap()
                .is_some(),
            "correct password must log in under Argon2"
        );
        assert!(
            mgr.verify_login_credentials("argon2_rt", "wrong")
                .await
                .unwrap()
                .is_none(),
            "wrong password must be rejected under Argon2"
        );
    }

    #[tokio::test]
    async fn test_update_password_updates_credentials_record_under_configured_algorithm() {
        // update_password's user:credentials:{username} rewrite must also
        // use the configured algorithm, not hardcoded Argon2id.
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Bcrypt);
        mgr.register_user("bcrypt_update", "bcrypt_update@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.update_user_password("bcrypt_update", "NewerP@ss2!")
            .await
            .unwrap();

        let creds_key = "user:credentials:bcrypt_update";
        let bytes = mgr.storage.get_kv(creds_key).await.unwrap().unwrap();
        let creds: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let hash = creds["password_hash"].as_str().unwrap();
        assert!(
            hash.starts_with("$2"),
            "expected the rewritten login-credentials hash to stay bcrypt, got: {hash}"
        );
        assert!(
            mgr.verify_login_credentials("bcrypt_update", "NewerP@ss2!")
                .await
                .unwrap()
                .is_some(),
            "login must succeed with the new password after update_password"
        );
    }

    #[tokio::test]
    async fn test_verify_login_credentials_unknown_user() {
        let mgr = make_manager();
        let result = mgr
            .verify_login_credentials("ghost", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_dummy_password_hash_is_precomputed_at_construction() {
        // Structural proof that the unknown-user path in
        // verify_login_credentials costs exactly one verification, not one
        // hash plus one verification: the dummy hash must already exist
        // right after construction, before any lookup happens at all.
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Argon2);
        assert!(
            mgr.dummy_password_hash.is_some(),
            "dummy_password_hash must be computed at construction time, not lazily on first \
             unknown-user lookup"
        );

        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Bcrypt);
        assert!(mgr.dummy_password_hash.is_some());
    }

    #[tokio::test]
    async fn test_unknown_user_lookup_performs_zero_hashes_and_one_verify() {
        // Mutation-proof version of the earlier (removed) test: comparing
        // dummy_password_hash before/after a lookup cannot catch a
        // regression that reintroduces "hash a fresh dummy, then verify"
        // in the None branch while leaving the (now-unused) field alone --
        // that mutation calls hash_with_algorithm once and
        // verify_password_any_format once, exactly like the buggy
        // round-2 code did, and the field itself would never be touched
        // either way. Counting both operations directly is what actually
        // distinguishes "one verify against a precomputed hash" (the
        // fix) from "one hash plus one verify" (the regression this is
        // guarding against), which is the actual cost difference that
        // created the timing oracle.
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Argon2);
        reset_call_counters();

        mgr.verify_login_credentials("ghost", "whatever")
            .await
            .unwrap();

        assert_eq!(
            call_counts(),
            (0, 1),
            "the unknown-user path must perform zero hashing operations and exactly one \
             verification -- any hashing here (even once) reintroduces the timing oracle \
             this test guards against"
        );
    }

    #[tokio::test]
    async fn test_known_user_wrong_password_performs_zero_hashes_and_one_verify() {
        // Same shape as above, for a real user with a wrong password --
        // establishing that the unknown-user path (test above) costs
        // exactly the same number of operations as this one, which is the
        // actual property a constant-time comparison needs.
        let mgr = make_manager_with_algorithm(PasswordHashAlgorithm::Argon2);
        mgr.register_user("real_user", "real_user@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        reset_call_counters();

        mgr.verify_login_credentials("real_user", "wrong")
            .await
            .unwrap();

        assert_eq!(call_counts(), (0, 1));
    }

    #[tokio::test]
    async fn test_verify_login_credentials_empty_inputs() {
        let mgr = make_manager();
        assert!(
            mgr.verify_login_credentials("", "pass")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            mgr.verify_login_credentials("user", "")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_verify_login_credentials_deactivated() {
        let mgr = make_manager();
        let id = mgr
            .register_user("xena", "xena@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.set_user_active(&id, false).await.unwrap();
        let result = mgr
            .verify_login_credentials("xena", "StrongP@ss1!")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    // ── get_username_by_id ──────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_username_by_id() {
        let mgr = make_manager();
        let id = mgr
            .register_user("yara", "yara@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let username = mgr.get_username_by_id(&id).await.unwrap();
        assert_eq!(username, "yara");
    }

    #[tokio::test]
    async fn test_get_username_by_id_not_found() {
        let mgr = make_manager();
        assert!(mgr.get_username_by_id("ghost").await.is_err());
    }

    // ── list_users active_only filter ───────────────────────────────────

    #[tokio::test]
    async fn test_list_users_active_only() {
        let mgr = make_manager();
        let id1 = mgr
            .register_user("active1", "active1@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        let id2 = mgr
            .register_user("inactive1", "inactive1@example.com", "StrongP@ss1!")
            .await
            .unwrap();
        mgr.set_user_active(&id2, false).await.unwrap();

        let all = mgr.list_users(None, None, false).await.unwrap();
        let active = mgr.list_users(None, None, true).await.unwrap();
        assert!(all.len() > active.len());
        assert!(active.iter().all(|u| u.active));
        // The inactive user should still be in the "all" list
        assert!(all.iter().any(|u| u.id == id1));
        assert!(all.iter().any(|u| u.id == id2));
    }
}

#[cfg(test)]
mod users_index_tests {
    use super::*;
    use crate::storage::MemoryStorage;

    async fn ids(storage: &dyn AuthStorage) -> Vec<String> {
        match storage.get_kv(USERS_INDEX_KEY).await.unwrap() {
            Some(bytes) => serde_json::from_slice(&bytes).unwrap(),
            None => Vec::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_index_updates_lose_nothing() {
        let storage: Arc<dyn AuthStorage> = Arc::new(MemoryStorage::new());

        let mut adds = Vec::new();
        for i in 0..200 {
            let s = storage.clone();
            adds.push(tokio::spawn(async move {
                update_users_index(&*s, &format!("user_{i}"), true)
                    .await
                    .unwrap();
            }));
        }
        for t in adds {
            t.await.unwrap();
        }
        assert_eq!(ids(&*storage).await.len(), 200, "adds lost entries");

        let mut removes = Vec::new();
        for i in 0..100 {
            let s = storage.clone();
            removes.push(tokio::spawn(async move {
                update_users_index(&*s, &format!("user_{}", i * 2), false)
                    .await
                    .unwrap();
            }));
        }
        for t in removes {
            t.await.unwrap();
        }
        let left = ids(&*storage).await;
        assert_eq!(left.len(), 100, "removes lost or repeated entries");
        assert!(left.iter().all(|id| {
            id.strip_prefix("user_")
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|n| n % 2 == 1)
        }));
    }

    #[tokio::test]
    async fn adding_twice_and_removing_a_missing_id_are_noops() {
        let storage: Arc<dyn AuthStorage> = Arc::new(MemoryStorage::new());
        update_users_index(&*storage, "a", true).await.unwrap();
        update_users_index(&*storage, "a", true).await.unwrap();
        update_users_index(&*storage, "b", false).await.unwrap();
        assert_eq!(ids(&*storage).await, vec!["a".to_string()]);
    }
}
