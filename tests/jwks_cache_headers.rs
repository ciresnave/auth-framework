// SPDX-License-Identifier: MIT OR Apache-2.0
//! KM6: `/.well-known/jwks.json` is served with a `Cache-Control` that matches the key overlap.

#[cfg(feature = "api-server")]
mod jwks_cache_headers {
    use auth_framework::api::{ApiState, oauth2};
    use auth_framework::{AuthConfig, AuthFramework};
    use axum::extract::State;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use std::sync::Arc;

    #[tokio::test]
    async fn the_endpoint_serves_the_set_with_a_cache_lifetime() {
        let config = AuthConfig::new()
            .secret("test_jwks_cache_secret_key_that_is_long_enough_for_jwt".to_string());
        let mut framework = AuthFramework::new(config);
        framework.initialize().await.unwrap();
        let state = ApiState::new(Arc::new(framework)).await.unwrap();
        let expected = state.auth_framework.token_manager().jwks_cache_control();

        let response = oauth2::jwks(State(state)).await.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let served = response
            .headers()
            .get(header::CACHE_CONTROL)
            .expect("a cache lifetime is stated")
            .to_str()
            .unwrap();
        assert_eq!(served, expected);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let set: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // An HMAC-only deployment publishes no keys; the shape is still a JWKS.
        assert!(set["keys"].is_array());
    }
}
