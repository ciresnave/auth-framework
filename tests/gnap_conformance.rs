// SPDX-License-Identifier: MIT OR Apache-2.0
//! Replays the language-neutral GNAP vectors in `tests/conformance/gnap/vectors.json`
//! against `GnapService`. The format is described in `tests/conformance/gnap/README.md`.

use async_trait::async_trait;
use auth_framework::protocols::gnap::{
    GnapAccessPolicy, GnapAccessRequest, GnapConfig, GnapDownstreamPolicy, GnapJwk, GnapProof,
    GnapService, GnapTransactionRequest,
};
use auth_framework::protocols::gnap_store::GnapIssuedToken;
use auth_framework::security::secure_jwt::{SecureJwtConfig, SecureJwtValidator};
use auth_framework::server::security::dpop::DpopManager;
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::Value;
use sha2::Digest;
use std::collections::HashMap;
use std::sync::Arc;

const URI: &str = "https://as.example.test/api/gnap/tx";
const CONTINUE_URI: &str = "https://as.example.test/api/gnap/tx/continue";
const MANAGE_URI: &str = "https://as.example.test/api/gnap/token/1";
const VECTORS: &str = include_str!("conformance/gnap/vectors.json");

/// The server under test grants whatever is requested; the vectors test the protocol, not a policy.
struct GrantAll;

#[async_trait]
impl GnapAccessPolicy for GrantAll {
    async fn grant(
        &self,
        _thumbprint: &str,
        requested: &[GnapAccessRequest],
    ) -> Vec<GnapAccessRequest> {
        requested.to_vec()
    }
}

/// Derives exactly what a resource server asks for (RFC 9767 section 4), for vectors that set `downstream`.
struct DeriveAll;

#[async_trait]
impl GnapDownstreamPolicy for DeriveAll {
    async fn derive(
        &self,
        _rs_key_thumbprint: &str,
        _presented: &GnapIssuedToken,
        requested: &[GnapAccessRequest],
    ) -> Vec<GnapAccessRequest> {
        requested.to_vec()
    }
}

struct ClientKey {
    signing: EncodingKey,
    jwk: GnapJwk,
}

/// A fresh P-256 key, as a replayer in any language would generate.
fn client_key() -> ClientKey {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let raw = key.public_key_raw();
    let point = &raw[raw.len() - 65..];
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    ClientKey {
        signing: EncodingKey::from_ec_pem(key.serialize_pem().as_bytes()).unwrap(),
        jwk: GnapJwk {
            kty: "EC".to_string(),
            kid: None,
            crv: Some("P-256".to_string()),
            x: Some(b64.encode(&point[1..33])),
            y: Some(b64.encode(&point[33..65])),
            n: None,
            e: None,
        },
    }
}

/// A DPoP proof for `htm` `htu`, signed by `signer`, naming `named` in its header.
fn dpop_header(signer: &ClientKey, named: &ClientKey, htm: &str, htu: &str, jti: &str) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": named.jwk});
    let claims = serde_json::json!({
        "jti": jti, "htm": htm, "htu": htu, "iat": jiff::Timestamp::now().as_second()
    });
    let si = format!(
        "{}.{}",
        b64.encode(header.to_string()),
        b64.encode(claims.to_string())
    );
    let sig = jsonwebtoken::crypto::sign(si.as_bytes(), &signer.signing, Algorithm::ES256).unwrap();
    format!("{si}.{sig}")
}

/// `sign` over `base` with `k` (ES256, the fixed 64-byte form), as standard base64 for an RFC 9421 `Signature`.
fn httpsig_sign(k: &ClientKey, base: &str) -> String {
    let b64url = jsonwebtoken::crypto::sign(base.as_bytes(), &k.signing, Algorithm::ES256).unwrap();
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64url)
        .unwrap();
    base64::engine::general_purpose::STANDARD.encode(raw)
}

/// The headers of a `POST` to `uri` with `body`, signed by `k` as an RFC 9421 `gnap` request
/// (covering `@method`, `@target-uri`, `content-digest` and, with a token, `authorization`).
fn httpsig_headers(k: &ClientKey, uri: &str, body: &[u8], nonce: &str) -> Vec<(String, String)> {
    let digest = auth_framework::protocols::gnap_httpsig::content_digest_header("sha-256", body)
        .expect("sha-256 digest");
    let created = jiff::Timestamp::now().as_second();
    let covered = "\"@method\" \"@target-uri\" \"content-digest\"";
    let params = format!("({covered});created={created};nonce=\"{nonce}\";tag=\"gnap\"");
    let base = format!(
        "\"@method\": POST\n\"@target-uri\": {uri}\n\"content-digest\": {digest}\n\"@signature-params\": {params}"
    );
    vec![
        ("Content-Digest".to_string(), digest),
        ("Signature-Input".to_string(), format!("sig1={params}")),
        (
            "Signature".to_string(),
            format!("sig1=:{}:", httpsig_sign(k, &base)),
        ),
    ]
}

/// The headers of a key-rotation request (RFC 9635 section 7.3.1.1): `old` signs as `old-key`, `new` as
/// `new-key`, the second signature also covering the first signature and its input.
fn httpsig_rotation_headers(
    old: &ClientKey,
    new: &ClientKey,
    uri: &str,
    body: &[u8],
    token: &str,
    nonce: &str,
) -> Vec<(String, String)> {
    let digest = auth_framework::protocols::gnap_httpsig::content_digest_header("sha-256", body)
        .expect("sha-256 digest");
    let auth = format!("GNAP {token}");
    let created = jiff::Timestamp::now().as_second();
    let plain = "\"@method\" \"@target-uri\" \"content-digest\" \"authorization\"";
    let lines = format!(
        "\"@method\": POST\n\"@target-uri\": {uri}\n\"content-digest\": {digest}\n\"authorization\": {auth}\n"
    );
    let old_params = format!("({plain});created={created};nonce=\"o-{nonce}\";tag=\"gnap\"");
    let old_b64 = httpsig_sign(old, &format!("{lines}\"@signature-params\": {old_params}"));
    let covered =
        format!("{plain} \"signature\";key=\"old-key\" \"signature-input\";key=\"old-key\"");
    let new_params =
        format!("({covered});created={created};nonce=\"n-{nonce}\";tag=\"gnap-rotate\"");
    let new_base = format!(
        "{lines}\"signature\";key=\"old-key\": :{old_b64}:\n\"signature-input\";key=\"old-key\": {old_params}\n\"@signature-params\": {new_params}"
    );
    let new_b64 = httpsig_sign(new, &new_base);
    vec![
        ("Content-Digest".to_string(), digest),
        ("Authorization".to_string(), auth),
        (
            "Signature-Input".to_string(),
            format!("old-key={old_params}, new-key={new_params}"),
        ),
        (
            "Signature".to_string(),
            format!("old-key=:{old_b64}:, new-key=:{new_b64}:"),
        ),
    ]
}

fn config_from(v: &Value) -> GnapConfig {
    GnapConfig {
        enabled: v["enabled"].as_bool().expect("config.enabled"),
        transaction_endpoint: v["transaction_endpoint"]
            .as_str()
            .expect("config.transaction_endpoint")
            .to_string(),
        interaction_base_url: v["interaction_base_url"].as_str().map(str::to_string),
        token_lifetime_secs: 3600,
        transaction_lifetime_secs: 600,
    }
}

/// A `$name` string is replaced by the value a previous step saved under that name. An object
/// `{"sha256_b64url_lines": [..]}` is the RFC 9635 section 4.2.3 hash of its lines (each resolved the
/// same way), joined by a newline: SHA-256, URL-safe base64, no padding; `sha3_512_b64url_lines` is the same
/// with SHA3-512 (the RFC's second example).
fn subst(vars: &HashMap<String, String>, v: &Value) -> Option<String> {
    for (key, is_sha3_512) in [
        ("sha256_b64url_lines", false),
        ("sha3_512_b64url_lines", true),
    ] {
        let Some(lines) = v[key].as_array() else {
            continue;
        };
        let base = lines
            .iter()
            .map(|l| subst(vars, l).expect("hash line"))
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        let digest = if is_sha3_512 {
            sha3::Sha3_512::digest(base.as_bytes()).to_vec()
        } else {
            sha2::Sha256::digest(base.as_bytes()).to_vec()
        };
        return Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest));
    }
    let s = v.as_str()?;
    match s.strip_prefix('$') {
        Some(name) => Some(
            vars.get(name)
                .unwrap_or_else(|| panic!("no saved value named {name}"))
                .clone(),
        ),
        None => Some(s.to_string()),
    }
}

fn check(id: &str, vars: &HashMap<String, String>, response: &Value, a: &Value) {
    let path = a["path"].as_str().expect("assert.path");
    let got = response.pointer(path);
    match a["op"].as_str().expect("assert.op") {
        "exists" => assert!(got.is_some(), "{id}: {path} should exist in {response}"),
        "absent" => assert!(got.is_none(), "{id}: {path} should be absent in {response}"),
        "is_string" => assert!(
            got.is_some_and(Value::is_string),
            "{id}: {path} not a string in {response}"
        ),
        "is_number" => assert!(
            got.is_some_and(Value::is_number),
            "{id}: {path} not a number in {response}"
        ),
        "is_array" => assert!(
            got.is_some_and(Value::is_array),
            "{id}: {path} not an array in {response}"
        ),
        "equals" => assert_eq!(got, Some(&a["value"]), "{id}: {path} in {response}"),
        "starts_with" => {
            let prefix = a["value"].as_str().expect("starts_with value");
            assert!(
                got.and_then(Value::as_str)
                    .is_some_and(|s| s.starts_with(prefix) && s.len() > prefix.len()),
                "{id}: {path} should be a string that starts with {prefix} and continues in {response}"
            );
        }
        "min_length" => {
            let n = a["value"].as_u64().expect("min_length value") as usize;
            assert!(
                got.and_then(Value::as_str).is_some_and(|s| s.len() >= n),
                "{id}: {path} should be a string of at least {n} characters in {response}"
            );
        }
        "not_equals_saved" => {
            let saved = subst(vars, &a["value"]).expect("value");
            let g = got.and_then(Value::as_str);
            assert!(
                g.is_some() && g != Some(saved.as_str()),
                "{id}: {path} should be a string different from the saved value in {response}"
            );
        }
        "not_equals_at" => {
            // Differs from the string at another JSON Pointer of the same response.
            let other_path = a["value"].as_str().expect("not_equals_at value");
            assert!(
                other_path.starts_with('/'),
                "{id}: not_equals_at value must be a JSON Pointer (starting with /), got {other_path}"
            );
            let g = got.and_then(Value::as_str);
            let o = response.pointer(other_path).and_then(Value::as_str);
            assert!(
                g.is_some() && o.is_some() && g != o,
                "{id}: {path} should be a string different from the one at {other_path} in {response}"
            );
        }
        other => panic!("{id}: unknown op {other}"),
    }
}

/// Which proof (if any) accompanies a request, per the step's `proof` field.
fn make_header(
    id: &str,
    proof: Option<&str>,
    key: &ClientKey,
    other: &ClientKey,
    htm: &str,
    htu: &str,
    jti: &str,
) -> Option<String> {
    match proof {
        None | Some("absent") => None,
        Some("valid") => Some(dpop_header(key, key, htm, htu, jti)),
        Some("wrong_key") => Some(dpop_header(other, key, htm, htu, jti)),
        Some(p) => panic!("{id}: unknown proof {p}"),
    }
}

/// Check `result` against the step's `expect`, then save what the step asks to keep.
fn finish_step(
    id: &str,
    step: &Value,
    vars: &mut HashMap<String, String>,
    result: Result<Value, impl std::fmt::Display + std::fmt::Debug>,
) {
    match step["expect"]["outcome"].as_str().unwrap_or("response") {
        "error" => {
            assert!(result.is_err(), "{id}: expected a refusal, got {result:?}");
            if let Some(want) = step["expect"]["error_contains"].as_str() {
                let got = format!("{}", result.as_ref().unwrap_err());
                assert!(got.contains(want), "{id}: refusal {got:?} lacks {want:?}");
            }
        }
        "response" => {
            let response = result.unwrap_or_else(|e| panic!("{id}: expected a response, got {e}"));
            if let Some(asserts) = step["expect"]["assert"].as_array() {
                for a in asserts {
                    check(id, vars, &response, a);
                }
            }
            if let Some(save) = step["save"].as_object() {
                for (name, spec) in save {
                    let ptr = spec["pointer"].as_str().expect("save.pointer");
                    let mut val = response
                        .pointer(ptr)
                        .and_then(Value::as_str)
                        .unwrap_or_else(|| panic!("{id}: nothing at {ptr} to save in {response}"))
                        .to_string();
                    if spec["tail"].as_bool() == Some(true) {
                        val = val.rsplit('/').next().unwrap_or_default().to_string();
                    }
                    vars.insert(name.clone(), val);
                }
            }
        }
        other => panic!("{id}: unknown outcome {other}"),
    }
}

#[tokio::test]
async fn gnap_vectors() {
    let suite: Value = serde_json::from_str(VECTORS).expect("vectors.json is valid JSON");
    let vectors = suite["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty(), "no vectors loaded");

    let dpop = DpopManager::new(SecureJwtValidator::new(SecureJwtConfig::default()).unwrap());
    let (mut positive, mut negative) = (0, 0);
    for v in vectors {
        let id = v["id"].as_str().expect("id");
        assert!(
            v["rfc"].is_string() && v["section"].is_string(),
            "{id}: rfc and section required"
        );
        match v["kind"].as_str() {
            Some("positive") => positive += 1,
            Some("negative") => negative += 1,
            other => panic!("{id}: kind must be positive or negative, got {other:?}"),
        }

        // The server's clock starts at the real time and moves only when a step says so.
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(
            jiff::Timestamp::now().as_second() as u64,
        ));
        let service_clock = Arc::clone(&clock);
        let mut service = GnapService::new(config_from(&v["config"]))
            .with_clock(move || service_clock.load(std::sync::atomic::Ordering::SeqCst))
            .with_poll_wait_secs(v["config"]["poll_wait_secs"].as_u64().unwrap_or(0))
            .with_access_policy(Arc::new(GrantAll));
        assert!(
            v["config"]["downstream"].is_null() || v["config"]["downstream"].is_boolean(),
            "{id}: config.downstream must be a boolean"
        );
        if v["config"]["downstream"].as_bool() == Some(true) {
            service = service.with_downstream_policy(Arc::new(DeriveAll));
        }
        let (key, other, fresh) = (client_key(), client_key(), client_key());
        let mut last_rotation: Option<Vec<(String, String)>> = None;
        let mut vars: HashMap<String, String> = HashMap::new();

        // A vector without `steps` is one transaction step made of its own fields.
        let single = [serde_json::json!({
            "do": "transaction", "request": v["request"], "proof": v["proof"], "expect": v["expect"]
        })];
        let steps: &[Value] = v["steps"].as_array().map_or(&single[..], |s| &s[..]);

        for (n, step) in steps.iter().enumerate() {
            let jti = step["jti"]
                .as_str()
                .map_or_else(|| format!("{id}-{n}"), str::to_string);
            let proof_kind = step["proof"].as_str();
            match step["do"].as_str().expect("step.do") {
                "transaction" => {
                    let mut body = step["request"].clone();
                    // `as: rs` is a resource server asking with its own key, not the client's (RFC 9767 section 4).
                    let (signer, spare) = match step["as"].as_str() {
                        Some("rs") => (&other, &key),
                        None | Some("client") => (&key, &other),
                        Some(bad) => panic!("{id}: unknown step.as {bad}"),
                    };
                    if v["client_key"].as_str() == Some("dpop") {
                        body["client"] =
                            serde_json::json!({"key": {"proof": "dpop", "jwk": signer.jwk}});
                    }
                    if let Some(parent) = subst(&vars, &step["existing_access_token"]) {
                        body["existing_access_token"] = Value::String(parent);
                    }
                    let header = make_header(id, proof_kind, signer, spare, "POST", URI, &jti);
                    let request: GnapTransactionRequest = match serde_json::from_value(body) {
                        Ok(r) => r,
                        Err(e) => {
                            // A body the server cannot even parse counts as a refusal.
                            assert_eq!(
                                step["expect"]["outcome"], "error",
                                "{id}: request did not parse: {e}"
                            );
                            continue;
                        }
                    };
                    let proof = GnapProof {
                        http_method: "POST",
                        http_uri: URI,
                        dpop_proof: header.as_deref(),
                        expected_nonce: None,
                        client_certificate_der: None,
                        http_headers: &[],
                        http_body: &[],
                    };
                    let result = service
                        .handle_transaction_with_proof(&dpop, &proof, request)
                        .await;
                    finish_step(id, step, &mut vars, result);
                }
                "approve" => {
                    // The resource owner's decision happens at the server, not on the wire.
                    let tx = subst(&vars, &step["transaction"]).expect("step.transaction");
                    let result = service.approve_transaction(&tx, None).await.map(
                        |c| serde_json::json!({"interact_ref": c.interact_ref, "hash": c.hash}),
                    );
                    finish_step(id, step, &mut vars, result);
                }
                "continue" => {
                    let tx = subst(&vars, &step["transaction"]).expect("step.transaction");
                    let token = subst(&vars, &step["token"]).expect("step.token");
                    let iref = subst(&vars, &step["interact_ref"]);
                    let hash = subst(&vars, &step["interact_hash"]);
                    let header =
                        make_header(id, proof_kind, &key, &other, "POST", CONTINUE_URI, &jti);
                    let proof = GnapProof {
                        http_method: "POST",
                        http_uri: CONTINUE_URI,
                        dpop_proof: header.as_deref(),
                        expected_nonce: None,
                        client_certificate_der: None,
                        http_headers: &[],
                        http_body: &[],
                    };
                    let result = service
                        .continue_transaction_with_proof(
                            &dpop,
                            &proof,
                            &tx,
                            &token,
                            iref.as_deref(),
                            hash.as_deref(),
                        )
                        .await;
                    finish_step(id, step, &mut vars, result);
                }
                "hash" => {
                    // A pure computation a client must get right; no server is involved.
                    let got = subst(&vars, &step["compute"]).expect("step.compute");
                    assert_eq!(
                        Some(got.as_str()),
                        step["expect_hash"].as_str(),
                        "{id}: hash of the given lines"
                    );
                }
                "rotate" => {
                    let token = subst(&vars, &step["token"]).expect("step.token");
                    // Management is proved with the token's own key (RFC 9635 section 6): a valid proof unless
                    // the step says otherwise.
                    let header = make_header(
                        id,
                        proof_kind.or(Some("valid")),
                        &key,
                        &other,
                        "POST",
                        MANAGE_URI,
                        &jti,
                    );
                    let proof = GnapProof {
                        http_method: "POST",
                        http_uri: MANAGE_URI,
                        dpop_proof: header.as_deref(),
                        expected_nonce: None,
                        client_certificate_der: None,
                        http_headers: &[],
                        http_body: &[],
                    };
                    let result = service.rotate_token_with_proof(&dpop, &proof, &token).await;
                    finish_step(id, step, &mut vars, result);
                }
                "revoke" => {
                    let token = subst(&vars, &step["token"]).expect("step.token");
                    let header = make_header(
                        id,
                        proof_kind.or(Some("valid")),
                        &key,
                        &other,
                        "DELETE",
                        MANAGE_URI,
                        &jti,
                    );
                    let proof = GnapProof {
                        http_method: "DELETE",
                        http_uri: MANAGE_URI,
                        dpop_proof: header.as_deref(),
                        expected_nonce: None,
                        client_certificate_der: None,
                        http_headers: &[],
                        http_body: &[],
                    };
                    let result = service
                        .revoke_token_with_proof(&dpop, &proof, &token)
                        .await
                        .map(|()| serde_json::json!({}));
                    finish_step(id, step, &mut vars, result);
                }
                "httpsig_issue" => {
                    // A transaction whose client key is proved by `httpsig` (RFC 9421, tag `gnap`).
                    let body = serde_json::json!({
                        "access_token": {"access": [{"type": "read"}]},
                        "client": {"key": {"proof": "httpsig", "jwk": key.jwk}}
                    });
                    let bytes = serde_json::to_vec(&body).unwrap();
                    let headers = httpsig_headers(&key, URI, &bytes, &jti);
                    let borrowed: Vec<(&str, &str)> = headers
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.as_str()))
                        .collect();
                    let proof = GnapProof {
                        http_method: "POST",
                        http_uri: URI,
                        dpop_proof: None,
                        expected_nonce: None,
                        client_certificate_der: None,
                        http_headers: &borrowed,
                        http_body: &bytes,
                    };
                    let request: GnapTransactionRequest = serde_json::from_value(body).unwrap();
                    let result = service
                        .handle_transaction_with_proof(&dpop, &proof, request)
                        .await;
                    finish_step(id, step, &mut vars, result);
                }
                "httpsig_rotate_key" => {
                    // Key rotation (RFC 9635 section 7.3.1.1): `old_signer` is `bound` (the token's key) or
                    // `other`; `new_signer` is `new` (the key named in the body) or `other`. `replay` resends
                    // the previous rotation request unchanged.
                    let token = subst(&vars, &step["token"]).expect("step.token");
                    let body = serde_json::to_vec(&serde_json::json!({
                        "key": {"proof": "httpsig", "jwk": fresh.jwk}
                    }))
                    .unwrap();
                    let headers = if step["replay"].as_bool() == Some(true) {
                        last_rotation
                            .clone()
                            .expect("replay needs a previous rotation")
                    } else {
                        let old = match step["old_signer"].as_str() {
                            Some("bound") => &key,
                            Some("other") => &other,
                            x => panic!("{id}: old_signer {x:?}"),
                        };
                        let new = match step["new_signer"].as_str() {
                            Some("new") => &fresh,
                            Some("other") => &other,
                            x => panic!("{id}: new_signer {x:?}"),
                        };
                        httpsig_rotation_headers(old, new, URI, &body, &token, &jti)
                    };
                    last_rotation = Some(headers.clone());
                    let borrowed: Vec<(&str, &str)> = headers
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.as_str()))
                        .collect();
                    let proof = GnapProof {
                        http_method: "POST",
                        http_uri: URI,
                        dpop_proof: None,
                        expected_nonce: None,
                        client_certificate_der: None,
                        http_headers: &borrowed,
                        http_body: &body,
                    };
                    let result = service.rotate_token_key_with_proof(&proof, &token).await;
                    finish_step(id, step, &mut vars, result);
                }
                "advance_clock" => {
                    // Moves the server's clock forward by `secs` (the replayer's own proofs keep the real time).
                    let secs = step["secs"].as_u64().expect("step.secs");
                    clock.fetch_add(secs, std::sync::atomic::Ordering::SeqCst);
                }
                "introspect" => {
                    // The server's own view of a token: `active` is false for one it no longer honours.
                    let token = subst(&vars, &step["token"]).expect("step.token");
                    let result = service
                        .introspect_token(&token)
                        .await
                        .map(|t| t.unwrap_or_else(|| serde_json::json!({"active": false})));
                    finish_step(id, step, &mut vars, result);
                }
                other => panic!("{id}: unknown step {other}"),
            }
        }
    }
    assert!(
        positive > 0 && negative > 0,
        "suite needs both kinds ({positive}/{negative})"
    );
}
