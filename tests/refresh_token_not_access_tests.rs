// SPDX-License-Identifier: MIT OR Apache-2.0
//! A refresh token is refused wherever a bearer access token is validated.

use auth_framework::{AuthConfig, AuthFramework};
use std::time::Duration;

#[tokio::test]
async fn validate_access_jwt_refuses_refresh_tokens() {
    let config = AuthConfig::new()
        .secret("test_refresh_not_access_secret_key_long_enough_for_jwt".to_string())
        .token_lifetime(Duration::from_secs(3600));
    let mut f = AuthFramework::new(config);
    f.initialize().await.unwrap();

    let name = format!("rna_{}", uuid::Uuid::new_v4().simple());
    let user = f
        .register_user(
            &name,
            &format!("{name}@test.example.com"),
            "SecurePass123!x",
        )
        .await
        .unwrap();

    let access = f
        .token_manager()
        .create_jwt_token(
            &user,
            vec!["read".to_string()],
            Some(Duration::from_secs(600)),
        )
        .unwrap();
    assert!(f.validate_access_jwt(&access).await.is_ok());

    let refresh = f
        .token_manager()
        .create_refresh_jwt_token(&user, Some(Duration::from_secs(600)))
        .unwrap();
    assert!(f.validate_access_jwt(&refresh).await.is_err());
}
