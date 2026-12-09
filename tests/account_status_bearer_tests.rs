//! Every place that accepts a bearer JWT checks the account status of its subject.

use auth_framework::{AuthConfig, AuthFramework};
use std::time::Duration;

async fn framework() -> AuthFramework {
    let config = AuthConfig::new()
        .secret("test_account_status_secret_key_long_enough_for_jwt".to_string())
        .token_lifetime(Duration::from_secs(3600));
    let mut f = AuthFramework::new(config);
    f.initialize().await.unwrap();
    f
}

async fn set_account(f: &AuthFramework, id: &str, active: bool) {
    let record = serde_json::json!({ "id": id, "active": active });
    f.storage()
        .store_kv(&format!("user:{id}"), record.to_string().as_bytes(), None)
        .await
        .unwrap();
}

fn access(f: &AuthFramework, id: &str) -> String {
    f.token_manager()
        .create_jwt_token(id, vec!["read".to_string()], Some(Duration::from_secs(600)))
        .unwrap()
}

#[tokio::test]
async fn token_of_an_active_account_is_accepted() {
    let f = framework().await;
    set_account(&f, "u_active", true).await;
    let jwt = access(&f, "u_active");
    assert!(f.validate_access_jwt(&jwt).await.is_ok());
}

#[tokio::test]
async fn token_of_a_deactivated_account_is_refused() {
    let f = framework().await;
    set_account(&f, "u_off", true).await;
    let jwt = access(&f, "u_off");
    assert!(f.validate_access_jwt(&jwt).await.is_ok());
    set_account(&f, "u_off", false).await;
    assert!(f.validate_access_jwt(&jwt).await.is_err());
}

#[tokio::test]
async fn token_of_an_unknown_account_is_refused() {
    let f = framework().await;
    let jwt = access(&f, "u_nobody");
    assert!(f.validate_access_jwt(&jwt).await.is_err());
}

#[tokio::test]
async fn token_issued_before_a_credential_reset_is_refused() {
    let f = framework().await;
    set_account(&f, "u_reset", true).await;
    let jwt = access(&f, "u_reset");
    assert!(f.validate_access_jwt(&jwt).await.is_ok());
    let future_ms = (chrono::Utc::now().timestamp_millis() + 5_000).to_string();
    f.storage()
        .store_kv(
            "user:u_reset:credentials_not_before",
            future_ms.as_bytes(),
            None,
        )
        .await
        .unwrap();
    assert!(f.validate_access_jwt(&jwt).await.is_err());
}
