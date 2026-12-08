// SPDX-License-Identifier: MIT OR Apache-2.0
//! Token and KV timestamps keep microsecond precision and the right instant in `TIMESTAMPTZ`
//! columns. Needs a server (`DATABASE_URL`; CI's test job provides it) and fails without it.

#![cfg(feature = "postgres-storage")]

use auth_framework::storage::AuthStorage;
use auth_framework::storage::postgres::PostgresStorage;
use auth_framework::tokens::AuthToken;
use sqlx::{PgPool, Row};
use std::time::Duration;

#[tokio::test]
async fn pg_timestamps_round_trip_to_the_microsecond() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let pool = PgPool::connect(&url).await.expect("connect");
    let storage = PostgresStorage::new(pool.clone());
    storage.migrate().await.expect("migrate");

    let mut token = AuthToken::new("pg_ts_user", "pg_ts_access", Duration::from_secs(3600), "t");
    token.token_id = "pg_ts_token".to_string();
    // 2001-09-09T01:46:40.123456Z and 2286-11-20T17:46:39.999999Z.
    token.issued_at = "2001-09-09T01:46:40.123456Z".parse().unwrap();
    token.expires_at = "2286-11-20T17:46:39.999999Z".parse().unwrap();
    storage.delete_token(&token.token_id).await.unwrap();
    storage.store_token(&token).await.unwrap();

    for _ in 0..2 {
        let got = storage.get_token(&token.token_id).await.unwrap().unwrap();
        assert_eq!(got.issued_at, token.issued_at);
        assert_eq!(got.expires_at, token.expires_at);
        // The stored instant, read by Postgres itself.
        let row = sqlx::query(
            "SELECT (issued_at = TIMESTAMPTZ '2001-09-09 01:46:40.123456+00') AS i, \
             (expires_at = TIMESTAMPTZ '2286-11-20 17:46:39.999999+00') AS e \
             FROM auth_tokens WHERE token_id = 'pg_ts_token'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(row.get::<bool, _>("i") && row.get::<bool, _>("e"));
        storage.update_token(&token).await.unwrap();
    }
    storage.delete_token(&token.token_id).await.unwrap();

    // A KV entry with no TTL has no expiry; one with a TTL expires about that far ahead.
    storage.store_kv("pg_ts_none", b"v", None).await.unwrap();
    assert!(storage.get_kv_ttl("pg_ts_none").await.unwrap().is_none());
    let hour = Duration::from_secs(3600);
    storage
        .store_kv("pg_ts_hour", b"v", Some(hour))
        .await
        .unwrap();
    let left = storage.get_kv_ttl("pg_ts_hour").await.unwrap().unwrap();
    assert!(left > hour - Duration::from_secs(60) && left <= hour + Duration::from_secs(60));
    storage.delete_kv("pg_ts_none").await.unwrap();
    storage.delete_kv("pg_ts_hour").await.unwrap();
}
