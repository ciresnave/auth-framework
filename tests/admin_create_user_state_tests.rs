// SPDX-License-Identifier: MIT OR Apache-2.0
//! `POST /admin/users` never reports roles or an active state it failed to store.

#![cfg(feature = "api-server")]

use async_trait::async_trait;
use auth_framework::api::ApiState;
use auth_framework::api::admin::{self, CreateUserRequest};
use auth_framework::errors::{AuthError, Result};
use auth_framework::storage::{AuthStorage, MemoryStorage, SessionData};
use auth_framework::tokens::AuthToken;
use auth_framework::{AuthConfig, AuthFramework};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header::AUTHORIZATION};
use axum::response::IntoResponse;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// A memory store whose user-record updates and deletions can be made to fail.
struct Failing {
    inner: Arc<dyn AuthStorage>,
    fail_updates: AtomicBool,
    fail_delete: AtomicBool,
}

#[async_trait]
impl AuthStorage for Failing {
    async fn store_token(&self, t: &AuthToken) -> Result<()> {
        self.inner.store_token(t).await
    }
    async fn get_token(&self, id: &str) -> Result<Option<AuthToken>> {
        self.inner.get_token(id).await
    }
    async fn get_token_by_access_token(&self, a: &str) -> Result<Option<AuthToken>> {
        self.inner.get_token_by_access_token(a).await
    }
    async fn update_token(&self, t: &AuthToken) -> Result<()> {
        self.inner.update_token(t).await
    }
    async fn delete_token(&self, id: &str) -> Result<()> {
        self.inner.delete_token(id).await
    }
    async fn list_user_tokens(&self, u: &str) -> Result<Vec<AuthToken>> {
        self.inner.list_user_tokens(u).await
    }
    async fn store_session(&self, id: &str, d: &SessionData) -> Result<()> {
        self.inner.store_session(id, d).await
    }
    async fn get_session(&self, id: &str) -> Result<Option<SessionData>> {
        self.inner.get_session(id).await
    }
    async fn delete_session(&self, id: &str) -> Result<()> {
        self.inner.delete_session(id).await
    }
    async fn list_user_sessions(&self, u: &str) -> Result<Vec<SessionData>> {
        self.inner.list_user_sessions(u).await
    }
    async fn count_active_sessions(&self) -> Result<u64> {
        self.inner.count_active_sessions().await
    }
    async fn store_kv(&self, k: &str, v: &[u8], ttl: Option<Duration>) -> Result<()> {
        let is_update = k.starts_with("user:") && String::from_utf8_lossy(v).contains("updated_at");
        if is_update && self.fail_updates.load(Ordering::SeqCst) {
            return Err(AuthError::internal("update refused".to_string()));
        }
        self.inner.store_kv(k, v, ttl).await
    }
    async fn store_kv_if_absent(&self, k: &str, v: &[u8], ttl: Option<Duration>) -> Result<bool> {
        self.inner.store_kv_if_absent(k, v, ttl).await
    }
    async fn get_kv(&self, k: &str) -> Result<Option<Vec<u8>>> {
        self.inner.get_kv(k).await
    }
    async fn list_kv_keys(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list_kv_keys(prefix).await
    }
    async fn delete_kv(&self, k: &str) -> Result<()> {
        if k.starts_with("user:") && self.fail_delete.load(Ordering::SeqCst) {
            return Err(AuthError::internal("delete refused".to_string()));
        }
        self.inner.delete_kv(k).await
    }
    async fn cleanup_expired(&self) -> Result<()> {
        self.inner.cleanup_expired().await
    }
}

async fn setup() -> (Arc<Failing>, ApiState, HeaderMap) {
    let storage = Arc::new(Failing {
        inner: Arc::new(MemoryStorage::new()),
        fail_updates: AtomicBool::new(false),
        fail_delete: AtomicBool::new(false),
    });
    let config =
        AuthConfig::new().secret("test_admin_create_secret_key_that_is_long_enough".to_string());
    let mut framework = AuthFramework::new_with_storage(config, storage.clone());
    framework.initialize().await.unwrap();
    let state = ApiState::new(Arc::new(framework)).await.unwrap();

    let id = state
        .auth_framework
        .register_user("the_admin", "the_admin@test.example.com", "SecurePass123!")
        .await
        .unwrap();
    state
        .auth_framework
        .update_user_roles(&id, &["admin".to_string()])
        .await
        .unwrap();
    let token = state
        .auth_framework
        .token_manager()
        .create_auth_token(&id, vec!["read".to_string()], "test", None)
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", token.access_token)).unwrap(),
    );
    (storage, state, headers)
}

async fn create(state: &ApiState, headers: HeaderMap, roles: &[&str], active: bool) -> StatusCode {
    create_response(state, headers, roles, active).await.0
}

async fn create_response(
    state: &ApiState,
    headers: HeaderMap,
    roles: &[&str],
    active: bool,
) -> (StatusCode, String) {
    let req = CreateUserRequest {
        username: "newcomer".to_string(),
        password: "SecurePass123!".to_string(),
        email: "newcomer@example.com".to_string(),
        first_name: None,
        last_name: None,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        active,
    };
    let response = admin::create_user(State(state.clone()), headers, Json(req))
        .await
        .into_response();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn exists(state: &ApiState) -> bool {
    state
        .auth_framework
        .username_exists("newcomer")
        .await
        .unwrap()
}

#[tokio::test]
async fn succeeds_when_every_write_succeeds() {
    let (_storage, state, headers) = setup().await;
    assert_eq!(
        create(&state, headers, &["editor"], false).await,
        StatusCode::OK
    );
    assert!(exists(&state).await);
}

#[tokio::test]
async fn failed_role_write_is_an_error_and_leaves_no_account() {
    let (storage, state, headers) = setup().await;
    storage.fail_updates.store(true, Ordering::SeqCst);
    assert_eq!(
        create(&state, headers, &["editor"], true).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(!exists(&state).await);
}

#[tokio::test]
async fn failed_deactivation_is_an_error_and_leaves_no_account() {
    let (storage, state, headers) = setup().await;
    storage.fail_updates.store(true, Ordering::SeqCst);
    assert_eq!(
        create(&state, headers, &[], false).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(!exists(&state).await);
}

#[tokio::test]
async fn failed_rollback_is_still_an_error() {
    let (storage, state, headers) = setup().await;
    storage.fail_updates.store(true, Ordering::SeqCst);
    storage.fail_delete.store(true, Ordering::SeqCst);
    let (status, body) = create_response(&state, headers, &[], false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.contains("could not be removed"), "{body}");
    assert!(exists(&state).await);
}
