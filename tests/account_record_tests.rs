// SPDX-License-Identifier: MIT OR Apache-2.0
//! A credential is honoured only for a subject whose account the store knows: an API key always needs
//! the account record, and a deployment that accepts federated subjects (no local record) says so in
//! its configuration. A live account whose record predates any deletion marker keeps working.

use auth_framework::auth_modular::session_manager::SessionManager;
use auth_framework::methods::{AuthMethodEnum, PasswordMethod};
use auth_framework::{AuthConfig, AuthFramework};
use std::sync::Arc;
use std::time::Duration;

const PASSWORD: &str = "SecurePass123!x";

async fn framework(federated: bool) -> Arc<AuthFramework> {
    let config = AuthConfig::new()
        .secret("test_account_record_secret_key_long_enough_for_jwt".to_string())
        .token_lifetime(Duration::from_secs(3600))
        .refresh_token_lifetime(Duration::from_secs(86400))
        .federated_subjects(federated);
    let mut f = AuthFramework::new(config);
    f.register_method("password", AuthMethodEnum::Password(PasswordMethod::new()));
    f.initialize().await.unwrap();
    Arc::new(f)
}

async fn account(f: &Arc<AuthFramework>) -> (String, String) {
    let name = format!("rec_{}", uuid::Uuid::new_v4().simple());
    let id = f
        .register_user(&name, &format!("{name}@test.example.com"), PASSWORD)
        .await
        .unwrap();
    let key = f.create_api_key(&id, None).await.unwrap();
    (id, key)
}

/// Remove the account record the way an older release's deletion left the store: no record, and neither
/// a deletion marker nor a credentials cut-off.
async fn forget_account(f: &Arc<AuthFramework>, id: &str) {
    f.storage().delete_kv(&format!("user:{id}")).await.unwrap();
}

#[tokio::test]
async fn an_api_key_whose_account_record_is_gone_is_refused_with_federated_subjects_off() {
    let f = framework(false).await;
    let (id, key) = account(&f).await;
    forget_account(&f, &id).await;
    assert!(f.validate_api_key(&key).await.is_err());
}

#[tokio::test]
async fn an_api_key_whose_account_record_is_gone_is_refused_with_federated_subjects_on() {
    let f = framework(true).await;
    let (id, key) = account(&f).await;
    forget_account(&f, &id).await;
    assert!(f.validate_api_key(&key).await.is_err());
}

#[tokio::test]
async fn a_live_account_with_no_deletion_marker_keeps_working_with_federated_subjects_off_and_on() {
    for federated in [false, true] {
        let f = framework(federated).await;
        let (id, key) = account(&f).await;
        assert!(f.validate_api_key(&key).await.is_ok(), "api key");
        let sessions = SessionManager::new(f.storage()).with_federated_subjects(federated);
        let session = sessions
            .create_session(&id, Duration::from_secs(600), None, None)
            .await
            .unwrap();
        assert!(
            sessions.validate_session(&session).await.unwrap().is_some(),
            "session"
        );
    }
}

#[tokio::test]
async fn a_session_of_a_record_less_subject_is_refused_off_and_accepted_on() {
    let f = framework(false).await;
    let subject = format!("fed_{}", uuid::Uuid::new_v4().simple());
    let strict = SessionManager::new(f.storage()).with_federated_subjects(false);
    let session = strict
        .create_session(&subject, Duration::from_secs(600), None, None)
        .await
        .unwrap();
    assert!(
        strict.validate_session(&session).await.unwrap().is_none(),
        "refused without the setting"
    );
    let open = SessionManager::new(f.storage()).with_federated_subjects(true);
    assert!(
        open.validate_session(&session).await.unwrap().is_some(),
        "accepted with the setting"
    );
}

#[tokio::test]
async fn a_token_of_a_record_less_subject_is_refused_off_and_accepted_on() {
    for (federated, accepted) in [(false, false), (true, true)] {
        let f = framework(federated).await;
        let subject = format!("fed_{}", uuid::Uuid::new_v4().simple());
        let token = f
            .create_auth_token(&subject, vec!["read".to_string()], "password", None)
            .await
            .unwrap();
        assert_eq!(
            f.validate_token(&token).await.unwrap(),
            accepted,
            "federated_subjects = {federated}"
        );
    }
}

/// `authenticate("jwt")` and `authenticate("oauth2")` follow the same rule as every other path: the
/// setting decides whether a subject with no account record is accepted, not the method.
#[tokio::test]
async fn authenticate_by_jwt_and_oauth2_follows_the_federated_setting() {
    use auth_framework::authentication::credentials::Credential;
    for method in ["jwt", "oauth2"] {
        for (federated, record, accepted) in [
            (false, false, false),
            (true, false, true),
            (false, true, true),
        ] {
            let f = framework(federated).await;
            let subject = if record {
                account(&f).await.0
            } else {
                format!("fed_{}", uuid::Uuid::new_v4().simple())
            };
            let token = f
                .create_auth_token(&subject, vec!["read".to_string()], "password", None)
                .await
                .unwrap();
            let result = f
                .authenticate(method, Credential::jwt(token.access_token.clone()))
                .await
                .unwrap();
            assert_eq!(
                matches!(result, auth_framework::AuthResult::Success(_)),
                accepted,
                "{method}: federated_subjects = {federated}, record = {record}"
            );
        }
    }
}
