// SPDX-License-Identifier: MIT OR Apache-2.0
//! The lifetime of an OAuth 2.0 refresh chain: it ends when the account's credentials are
//! reset or the account is no longer active, and when a spent token is presented again
//! (RFC 9700 section 4.14.2).

#[cfg(all(test, feature = "api-server"))]
mod refresh_lifecycle_tests {
    use auth_framework::api::ApiState;
    use auth_framework::server::oauth::oauth2_server::TokenRequest;
    use auth_framework::{AuthConfig, AuthFramework};
    use axum::Json;
    use axum::extract::State;
    use std::sync::Arc;

    const CLIENT: &str = "lifecycle-client";

    async fn state() -> ApiState {
        let config = AuthConfig::new()
            .secret("test_refresh_lifecycle_secret_key_that_is_long_enough".to_string());
        let mut framework = AuthFramework::new(config);
        framework.initialize().await.unwrap();
        let state = ApiState::new(Arc::new(framework)).await.unwrap();
        put(
            &state,
            &format!("oauth2_client:{CLIENT}"),
            serde_json::json!({"client_id": CLIENT, "redirect_uris": ["https://app.example.com/cb"]}),
        )
        .await;
        state
    }

    async fn put(state: &ApiState, key: &str, value: serde_json::Value) {
        state
            .auth_framework
            .storage()
            .store_kv(
                key,
                value.to_string().as_bytes(),
                Some(std::time::Duration::from_secs(3600)),
            )
            .await
            .unwrap();
    }

    async fn user(state: &ApiState) -> String {
        state
            .auth_framework
            .register_user(
                &format!("lc_{}", uuid::Uuid::new_v4().simple()),
                &format!("{}@test.example.com", uuid::Uuid::new_v4().simple()),
                "SecurePass123!",
            )
            .await
            .unwrap()
    }

    /// A refresh record in the shape older releases stored: no issue time, no chain id.
    async fn issue(state: &ApiState, user_id: &str) -> String {
        let token = uuid::Uuid::new_v4().simple().to_string();
        put(
            state,
            &format!("oauth2_refresh_token:{token}"),
            serde_json::json!({"user_id": user_id, "client_id": CLIENT, "scopes": "openid"}),
        )
        .await;
        token
    }

    /// Redeem, returning the rotated token or the error code.
    async fn redeem(state: &ApiState, token: &str) -> Result<String, String> {
        let response = auth_framework::api::oauth2::token(
            State(state.clone()),
            Json(TokenRequest {
                grant_type: "refresh_token".to_string(),
                refresh_token: Some(token.to_string()),
                client_id: Some(CLIENT.to_string()),
                ..Default::default()
            }),
        )
        .await;
        if response.success {
            Ok(response.data.unwrap().refresh_token.unwrap())
        } else {
            Err(response.error.unwrap().code)
        }
    }

    async fn tick() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    #[tokio::test]
    async fn a_password_change_ends_an_older_record_without_an_issue_time() {
        let state = state().await;
        let user_id = user(&state).await;
        let token = issue(&state, &user_id).await;
        state
            .auth_framework
            .update_user_password_by_id(&user_id, "AnotherPass456!")
            .await
            .unwrap();
        assert_eq!(redeem(&state, &token).await, Err("invalid_grant".into()));
    }

    #[tokio::test]
    async fn a_password_change_ends_a_rotated_chain() {
        let state = state().await;
        let user_id = user(&state).await;
        let rotated = redeem(&state, &issue(&state, &user_id).await)
            .await
            .unwrap();
        tick().await;
        state
            .auth_framework
            .update_user_password_by_id(&user_id, "AnotherPass456!")
            .await
            .unwrap();
        assert_eq!(redeem(&state, &rotated).await, Err("invalid_grant".into()));
    }

    #[tokio::test]
    async fn deactivation_ends_the_chain_and_reactivation_does_not_revive_it() {
        let state = state().await;
        let user_id = user(&state).await;
        let rotated = redeem(&state, &issue(&state, &user_id).await)
            .await
            .unwrap();
        tick().await;
        let framework = &state.auth_framework;
        framework.set_user_active(&user_id, false).await.unwrap();
        assert_eq!(redeem(&state, &rotated).await, Err("invalid_grant".into()));
        framework.set_user_active(&user_id, true).await.unwrap();
        assert_eq!(redeem(&state, &rotated).await, Err("invalid_grant".into()));
    }

    #[tokio::test]
    async fn a_deleted_account_cannot_refresh() {
        let state = state().await;
        let user_id = user(&state).await;
        let token = issue(&state, &user_id).await;
        state
            .auth_framework
            .delete_user_by_id(&user_id)
            .await
            .unwrap();
        assert_eq!(redeem(&state, &token).await, Err("invalid_grant".into()));
    }

    #[tokio::test]
    async fn presenting_a_spent_token_ends_the_whole_chain() {
        let state = state().await;
        let user_id = user(&state).await;
        let first = issue(&state, &user_id).await;
        let second = redeem(&state, &first).await.unwrap();
        let third = redeem(&state, &second).await.unwrap();
        assert_eq!(redeem(&state, &first).await, Err("invalid_grant".into()));
        assert_eq!(redeem(&state, &third).await, Err("invalid_grant".into()));
    }

    #[tokio::test]
    async fn another_chain_of_the_same_account_survives_that() {
        let state = state().await;
        let user_id = user(&state).await;
        let first = issue(&state, &user_id).await;
        let other = issue(&state, &user_id).await;
        redeem(&state, &first).await.unwrap();
        redeem(&state, &first).await.unwrap_err();
        redeem(&state, &other).await.unwrap();
    }

    async fn log_out(state: &ApiState, token: &str) {
        let response = auth_framework::api::auth::logout(
            State(state.clone()),
            axum::http::HeaderMap::new(),
            Json(auth_framework::api::auth::LogoutRequest {
                refresh_token: Some(token.to_string()),
            }),
        )
        .await;
        assert!(response.success);
    }

    #[tokio::test]
    async fn logout_ends_the_chain_of_the_token_it_is_given() {
        let state = state().await;
        let user_id = user(&state).await;
        let rotated = redeem(&state, &issue(&state, &user_id).await)
            .await
            .unwrap();
        let other = issue(&state, &user_id).await;
        log_out(&state, &rotated).await;
        assert_eq!(redeem(&state, &rotated).await, Err("invalid_grant".into()));
        redeem(&state, &other).await.unwrap();
    }

    #[tokio::test]
    async fn logout_ends_a_record_without_a_chain_id() {
        let state = state().await;
        let user_id = user(&state).await;
        let token = issue(&state, &user_id).await;
        log_out(&state, &token).await;
        assert_eq!(redeem(&state, &token).await, Err("invalid_grant".into()));
    }

    #[tokio::test]
    async fn logout_with_an_already_rotated_token_ends_its_successor() {
        let state = state().await;
        let user_id = user(&state).await;
        let first = issue(&state, &user_id).await;
        let second = redeem(&state, &first).await.unwrap();
        log_out(&state, &first).await;
        assert_eq!(redeem(&state, &second).await, Err("invalid_grant".into()));
    }

    /// The state the loser of two simultaneous redemptions sees: the record is still readable
    /// but the winner has already claimed it, naming the chain its rotated token belongs to.
    #[tokio::test]
    async fn losing_the_claim_ends_the_winners_chain() {
        let state = state().await;
        let user_id = user(&state).await;
        let spent = issue(&state, &user_id).await;
        let successor = uuid::Uuid::new_v4().simple().to_string();
        put(
            &state,
            &format!("oauth2_refresh_token:{successor}"),
            serde_json::json!({"user_id": user_id, "client_id": CLIENT, "scopes": "openid",
                               "family_id": "winner-chain"}),
        )
        .await;
        state
            .auth_framework
            .storage()
            .store_kv(
                &format!("oauth2_refresh_consumed:{spent}"),
                b"winner-chain",
                Some(std::time::Duration::from_secs(3600)),
            )
            .await
            .unwrap();
        assert_eq!(redeem(&state, &spent).await, Err("invalid_grant".into()));
        assert_eq!(
            redeem(&state, &successor).await,
            Err("invalid_grant".into())
        );
    }

    #[tokio::test]
    async fn revoking_an_already_rotated_token_ends_its_successor() {
        let state = state().await;
        let user_id = user(&state).await;
        let first = issue(&state, &user_id).await;
        let second = redeem(&state, &first).await.unwrap();
        let response = auth_framework::api::oauth2::revoke(
            State(state.clone()),
            axum::http::HeaderMap::new(),
            Json(auth_framework::api::oauth2::RevokeRequest {
                token: first,
                token_type_hint: Some("refresh_token".to_string()),
                client_id: Some(CLIENT.to_string()),
                client_secret: None,
            }),
        )
        .await;
        assert!(response.success);
        assert_eq!(redeem(&state, &second).await, Err("invalid_grant".into()));
    }

    #[tokio::test]
    async fn an_untouched_account_keeps_refreshing() {
        let state = state().await;
        let user_id = user(&state).await;
        let mut token = issue(&state, &user_id).await;
        for _ in 0..3 {
            token = redeem(&state, &token).await.unwrap();
        }
    }
}
