// SPDX-License-Identifier: MIT OR Apache-2.0
//! RFC 9635 section 9.1, RS-first discovery of the AS.

use auth_framework::protocols::gnap_challenge::GnapChallenge;

fn full() -> GnapChallenge {
    GnapChallenge::new()
        .with_as_uri("https://as.example/tx")
        .unwrap()
        .with_access("FWWIKYBQ6U56NL1")
        .unwrap()
        .with_referrer("https://rs.example")
        .unwrap()
}

/// The header value of the RFC's own example, unfolded.
const RFC: &str =
    "GNAP as_uri=https://as.example/tx;access=FWWIKYBQ6U56NL1;referrer=https://rs.example";

#[test]
fn the_rfc_example_is_written_and_read() {
    assert_eq!(full().header_value(), RFC);
    let read = GnapChallenge::parse(RFC).unwrap();
    assert_eq!(read, full());
    assert_eq!(read.as_uri(), Some("https://as.example/tx"));
    assert_eq!(read.access(), Some("FWWIKYBQ6U56NL1"));
    assert_eq!(read.referrer(), Some("https://rs.example"));
}

#[test]
fn every_parameter_is_optional() {
    assert_eq!(GnapChallenge::new().header_value(), "GNAP");
    assert_eq!(GnapChallenge::parse("gnap").unwrap(), GnapChallenge::new());
}

#[test]
fn the_answer_is_a_401_with_the_challenge() {
    let r = full().response();
    assert_eq!(r.status, 401);
    assert_eq!(r.header("WWW-Authenticate"), Some(RFC));
    assert!(r.body.is_empty());
}

#[test]
fn a_value_that_would_change_the_header_is_refused() {
    for bad in [
        "",
        "a;as_uri=https://evil.example",
        "a b",
        "a\r\nX: y",
        "a,b",
        "a\"b",
    ] {
        assert!(GnapChallenge::new().with_access(bad).is_err(), "{bad:?}");
    }
    for bad in [
        "http://as.example/tx",
        "https://as.example/tx#f",
        "https://as.example/a;b",
        "tx",
    ] {
        assert!(GnapChallenge::new().with_as_uri(bad).is_err(), "{bad:?}");
        assert!(GnapChallenge::new().with_referrer(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_malformed_challenge_is_not_read() {
    for bad in [
        "Bearer",
        "GNAPX as_uri=https://as.example/tx",
        "GNAP as_uri",
        "GNAP as_uri=http://as.example/tx",
        "GNAP access=a;access=b",
    ] {
        assert!(GnapChallenge::parse(bad).is_err(), "{bad:?}");
    }
    let unknown = GnapChallenge::parse("GNAP  extra=1; access=a").unwrap();
    assert_eq!(unknown.access(), Some("a"));
}

/// The client instance MUST check `referrer` by simple string comparison (RFC 3986 section 6.2.1).
#[test]
fn the_referrer_must_be_the_rs_that_was_called() {
    assert!(full().check_referrer("https://rs.example").is_ok());
    for other in [
        "https://evil.example",
        "https://rs.example/",
        "https://RS.example",
    ] {
        assert!(full().check_referrer(other).is_err(), "{other}");
    }
    assert!(
        GnapChallenge::new()
            .check_referrer("https://rs.example")
            .is_ok()
    );
}

/// E2: the last two public `GnapService` methods whose refusals were coded strings.
mod typed_refusals {
    use auth_framework::protocols::gnap::{GnapService, GnapTransactionRequest};
    use auth_framework::protocols::gnap_wire::{GnapErrorCode, GnapServiceError};

    #[test]
    fn an_unprovable_client_key_is_a_typed_refusal() {
        let request: GnapTransactionRequest = serde_json::from_value(serde_json::json!({
            "client": {"key": {"proof": "nonsense", "jwk": {"kty": "EC"}}}
        }))
        .unwrap();
        let refused = GnapService::validate_client_key_with_proof(&request.client, None, None);
        assert!(matches!(
            refused,
            Err(GnapServiceError::Refused(e)) if e.code == GnapErrorCode::InvalidClient
        ));
    }
}
