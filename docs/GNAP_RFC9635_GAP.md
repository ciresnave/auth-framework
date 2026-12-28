# GNAP: `src/protocols/gnap.rs` against RFC 9635 (and RFC 9767)

Status: **gap note, slice G0**. Written from the RFC text (<https://www.rfc-editor.org/rfc/rfc9635.txt>,
<https://www.rfc-editor.org/rfc/rfc9767.txt>), not from the Internet-Draft the module header used to cite.
Code claims are file:line in `src/protocols/gnap.rs` at `b66692a7` (the `GnapService` hardening, 0.6.0-rc217), re-measure
before acting on any line number. Nothing here is implemented by the change that adds this file.

States: **done** (behaves as the RFC says, verified by a test), **partial** (some of the section, or a different shape),
**missing** (no code), **n/a** (a registry, or the integrator's job by design). The RFC's own section numbers are used.

## 0. What the module is

An in-memory grant engine without an HTTP layer: `GnapService` holds `transactions` and `issued_tokens` in two `HashMap`s
(lines 398-408) and is driven by method calls, not requests. It is not served by `src/api`; an integrator wires it.
Everything is lost on restart and is not shared across instances (compare ROADMAP A3 for WS-Trust).

## 1. Section by section

### 2 Requesting access

| RFC | State | What the code does | Gap |
|---|---|---|---|
| 2.1 `access_token` object / array of objects | **done (G5 slice 1)** | `GnapTransactionRequest.access_token` is `gnap_wire::GnapAccessTokenRequests`: `{"access_token":{"access":[...]}}` and the array form both parse; access rights as objects or reference strings. `GnapService::requested_rights` applies the section 2.1.1/2.1.2 checks (empty token, empty type, labels in arrays, `invalid_flag` for any flag, since this server supports none) and refuses more than one token per request | Not carried yet: several tokens per request |
| 2.1.1 `label`, `flags` (`bearer`, `split`) | **partial (wire only)** | `GnapAccessTokenRequest.label`/`flags` parse and validate in `gnap_wire.rs` (87-90); the service refuses any flag with `invalid_flag` since it supports none | Label is echoed in the issued token (3.2.1) and in a rotated one (the record stores it, #513; test `rotation_echoes_the_label`); no flag changes token behaviour |
| 2.1.2 multiple access tokens | **done** | one token per labelled entry; labels required and unique; all or none | |
| 2.2 `subject` (`sub_id_formats`, `assertion_formats`, `sub_ids`) | **partial** | formats are parsed (82, 85); `sub_ids` is a field of `GnapSubjectRequest`: a hint, and subject information is released only when the user the AS saw approve matches one named (`opaque`, `email`, `iss_sub`), else none | assertions are issued by the deployer's `GnapAssertionIssuer` (none without one) |
| 2.3 `client` by value | **partial** | `GnapClientInfo { key, display, class_id }` in the service (a key is required since rc217); `display` is the wire `GnapClientDisplay`, which carries `logo_uri` (never fetched, 11.16); `class_id` is stored for the policy and proves nothing (11.15) | nothing |
| 2.3.1 `client` by reference (string) | **partial (wire only)** | `GnapClientRef` (`gnap_wire.rs` 282) accepts both forms | `GnapTransactionRequest.client` stays an object **by decision (pm-platform 2026-11-28)**: resolving an `instance_id` needs the instance store and the proof check against the stored key, which the AS HTTP layer already does in one place before the service reads the request, so the service never sees an unresolved reference and a second resolver in the service would be a second place to get the key check wrong. The AS HTTP layer resolves a `client` string through the instance store (`resolve_client_reference`) before reading the request, so the proof is checked against the stored key; an unknown id is `invalid_client` |
| 2.3.3 authenticating the client instance | **partial** | see 7.3 | only one method verifies |
| 2.4 `user` (and by reference) | **done (as a hint)** | `GnapTransactionRequest.user` (`GnapUserRef`, builder `.user(..)`): shape-checked at `handle_transaction` (`invalid_request`), its `sub_ids` are added to those under `subject` (`subject_with_user_hint`) and subject information is released only to an approver who matches one of the combined list (11.13): the hint narrows a request that named nobody, and adds to one that already named others | a user reference or assertions are not resolved (the AS has no user directory): they change nothing; no acting for an account holder |
| 2.5 `interact.start` | **partial** | `start: Vec<String>`, read by `parse_start` at transaction open (G4 slice 1); `"redirect"` and `"user_code"` produce a response | `app` is answered with the integrator's `with_app_uri` plus `?txn=<id>` (G4 slice 6) and is otherwise not offered; `user_code_uri` is answered `{code, uri}` when the integrator set `with_user_code_uri` (G4 slice 4) and is otherwise not offered; the object form of `start` (`{"mode":...}`) is accepted on the wire |
| 2.5.2 `interact.finish` | **partial** | `{method, uri, nonce}`, validated by `FinishRequest::parse` at transaction open; a `push` target that is not public https (loopback, private, link-local, metadata, credentials) is refused (11.34, G4 slice 1) | `hash_method` `sha-256`, `sha-384` and `sha-512` are honoured (the interaction hash is computed with the named method); any other value is refused at open with an error naming it (not ignored); the push is delivered by `GnapService::push_interaction` (G4 slice 2), which resolves the host, refuses if any resolved address is blocked, and connects to the checked address, with no redirect followed (11.34); a delivery to a real public host over TLS is not tested here |
| 2.5.3 `interact.hints` (`ui_locales`) | **done** | `GnapInteractionRequirements.hints`; shape checked at transaction open (`validate_hints`); `GnapService::interaction_locales` reads it back for the consent page | the AS decides what it can serve; other hint keys are kept, not read |

### 3 Grant response

| RFC | State | What the code does | Gap |
|---|---|---|---|
| 3.1 `continue` (`uri`, `wait`, `access_token`) | **done** | `uri` is `{transaction_endpoint}/continue` (999-1000, 1150-1153), `wait` is `with_poll_wait_secs` (default 5, 0 = off) and is enforced, a rotated continuation token (done, tested) | `uri` is absolute (on the origin of `interaction_base_url`, `section_3_1_the_continue_uri_is_absolute`); an interactive flow needs the base URL, so a pending grant always has one |
| 3.2.1 access token `value`, `expires_in`, `access` | **done / partial** | `value`, `expires_in` (832), `access` = what the policy granted (the token is no longer the request echoed) | `access` may differ from the request, which the RFC allows; strings (8.1) are not represented |
| 3.2.1 `label`, `flags` | **partial** | `label` is echoed in the issued token when the request gave one (`requested_label`) | a key-less token carries no `bearer` flag |
| 3.2.1 `manage` | **partly done** | an object `{uri, access_token: {value}}` built by `GnapService::manage_object`: `uri` is `<transaction endpoint>/token/<manage secret>` per token, and `access_token.value` is a second secret that is not in the URI (`access` is `["management"]`); `gnap_as_http.rs` accepts that value as the credential at the token's own URI, in place of the token's value, and still requires the token's key proof | the token's own value is also still accepted there. A token stored before per-token URIs has a `manage` object with `uri` only. Deferred from the #513 review: the rotation-retry record (11.33) is held in memory, so a restart between the store write and the client reading the answer loses it (a store-level old-to-new record is a new `GnapTokenStore` method, a separate Breaking change); a shared serialized store needs every writer upgraded before the new fields are written (changelog note). |
| 3.2.1 `key` | **done** | omitted: every token is bound to the presented key, which the RFC shows by omission (`section_3_2_1_a_token_bound_to_the_presented_key_carries_no_key_field`); it used to be the boolean `true`, which is no defined value | a `key` object or reference for a token bound to a different key is not built (nothing issues one; 11.38 asks that an AS-chosen key be limited) |
| 3.2.2 multiple access tokens | **done** | the response is an array in request order, also for an array of one | |
| 3.3 interaction responses | **partial** | `redirect` (931-935), `finish` = the AS nonce (941) | `user_code` is returned (G4 slice 1) and kept on the transaction; `user_code_uri` is answered when configured (G4 slice 4); `app` (G4 slice 6) and `expires_in` (the transaction lifetime, 3.3) are returned; a typed code is looked up by `transaction_for_user_code` (G4 slice 3) |
| 3.4 subject information | **partial** | `sub_ids` in `opaque`, `email`, `iss_sub` (`build_subject_response`, `gnap.rs` 3342); `iss` is the AS identifier: `GnapService::with_issuer` (https URL), else `interaction_base_url`; with neither, `iss_sub` is not offered (the literal `"self"` is gone) | `updated_at` is released with `sub_ids` (the time the user approved: `GnapTransaction.subject_updated_at`); `assertions` come from a `GnapAssertionIssuer` (`with_assertion_issuer`), after approval, under the same hint rule |
| 3.5 `instance_id` | **partial** | returned by the RS-facing API (`gnap_http.rs` 354, RFC 9767 registration) | the grant response carries `instance_id` when the integrator sets `GnapService::with_instance_store` (one id per proved key, `GnapInstanceStore`, `InMemoryInstanceStore` provided; off unless the store is set); the in-memory store is lost on restart |
| 3.6 error response | **partial** | `GnapError`/`GnapErrorCode` (all registered codes, `gnap_wire.rs` 540-625); the AS HTTP layer answers `{"error":{"code","description"}}` (`gnap_as_http.rs` 252); the service still returns `AuthError` strings, but one that starts with a registered code and a colon (`invalid_rotation: ...`, from key rotation) is read back as a typed `GnapError` by `GnapError::from_service_message` and answered with that code and its status; the key and proof refusals (`invalid_client`) and the no-policy refusal (`request_denied`) now name their code too (the service message starts with it); a token or transaction not found, a denied transaction and the other refusals are still mapped from their wording, and the continuation refusals share one message | the service API does not return `GnapError`, so each caller maps strings to codes; `too_many_attempts` is raised by the fifth wrong interaction hash or reference, or poll inside the wait, of one transaction (`with_max_bad_attempts`, default 5, never reset), which deletes the transaction; `user_denied` is already prefixed by the service message (`GnapTransactionState::Denied` path), only not-found (404) is still mapped from wording Typed service errors (a `GnapError` return type) are deferred: it is a separate Breaking change to every service method signature, kept out of the issued-token PR to hold it under the split size. |

### 4 Determining authorization and consent

| RFC | State | What the code does | Gap |
|---|---|---|---|
| 4 AS decides what to grant | **partial** | an integrator's `GnapAccessPolicy` (375-382, `with_access_policy` 437) returns the rights granted; empty denies; no policy denies (803-810) | the policy is a yes/narrow function of (client key thumbprint, requested rights). The engine behind it exists (`EngineGnapPolicy`, AC1-AC4, #432). Consent records exist (`gnap_consent.rs`, G6 slice 1): an approved interactive grant is recorded per resource owner through a `GnapConsentStore` and can be withdrawn, which revokes its tokens. Issued tokens are kept through a `GnapTokenStore` (`gnap_store.rs`, G6 slice 2; in-memory by default). Open transactions are kept through a `GnapTransactionStore` (G6 slice 3; in-memory by default), whose compare-and-swap on a revision and single-winner `remove` keep a continuation token rotating once and an approved transaction spendable once even with several server processes. Agent and room requirements (board 384) are audited and covered: a grant can be shared to a registered agent, and `delegate` refuses an unknown or inactive delegatee with `DelegateeUnknown` or `DelegateeInactive`. G6 is done |
| 4.1 starting interaction | **n/a** | the AS's own UI is the integrator's | |
| 4.2 completion: one-time `interact_ref`, hash | **partial** | `approve_transaction` returns `{interact_ref, hash}` (1228, struct at 391); continuation of a finish-method transaction needs the reference; hash per 4.2.3 | `push` is delivered by `GnapService::push_interaction` (G4 slice 2; the target is refused at open if it is not public https, and re-checked after name resolution at delivery); the `redirect` callback URI is built by `GnapService::redirect_callback` (G4 slice 5; the integrator answers the browser `303` with it); the hash input is the absolute grant URL: `interaction_base_url`'s origin plus `transaction_endpoint` (`GnapService::grant_url`); with no base URL only the configured path can be hashed, so set one when a client hashes an absolute URL |
| grant states (1.5: pending, processing, approved, finalized) | **done** | `Pending`, `Processing`, `Approved`, `Denied`, `Finalized`; `begin_processing`, `finalize_transaction` | an approved transaction is still deleted when its token issues, so `finalized` is set by the AS, not by issue |

### 5 Continuing a grant request

| RFC | State | What the code does | Gap |
|---|---|---|---|
| 5.1 after interaction (POST `interact_ref`) | **done** | `continue_transaction_with_proof` (1037) | the HTTP shape is the integrator's |
| 5.2 polling | **partial** | a pending transaction answers with a new `continue`; a poll before `wait` has elapsed is refused with `TOO_FAST`, the token is kept and the clock restarts (`last_poll_at`) | `too_many_attempts` is answered for wrong interaction references and for polls inside the wait (one shared cap per transaction, `with_max_bad_attempts`, default 5; at the cap the grant is deleted; `TOO_MANY_POLLS`); the count never resets |
| 5.3 modify (PATCH) | **done (service method)** | `modify_transaction_with_proof`: pending only, no `client`/`interact` | the HTTP route (surface lane) |
| 5.4 revoke a grant (DELETE) | **done (service method)** | `delete_transaction_with_proof` lets the client cancel; `deny_transaction` is the AS side | the HTTP route (surface lane); the tokens issued under a cancelled grant are revoked (`delete_revokes_the_tokens_issued_under_the_grant`) |

### 6 Token management

| RFC | State | What the code does | Gap |
|---|---|---|---|
| 6.1 rotate | **done** | `rotate_token_with_proof` (client-key proof, `POST <grant endpoint>/token` in `gnap_as_http.rs`); `rotate_token(value)` is the unproved internal call | no separate management token (the token is its own manage credential); 6.1.1 key rotation is done for tokens bound under `jws`, `jwsd` and `httpsig` (`rotate_token_key_with_proof`, `gnap_jws::verify_attached_rotation` and `verify_detached_rotation`, `gnap_httpsig::verify_gnap_rotation` for the 7.3.1.1 form: an old-key signature tagged `gnap` and a new-key signature tagged `gnap-rotate` that covers `"signature";key=` and `"signature-input";key=` of the old one; both keys prove, answers `invalid_rotation` or `key_rotation_not_supported`, discovery says `key_rotation_supported: true`); `dpop` and `mtls` define no key rotation (RFC 9635 7.3.2.1 says `mtls` has none; `dpop` is not an RFC method), so those tokens answer `key_rotation_not_supported` |
| 6.2 revoke | **done (service + HTTP)** | `revoke_token_with_proof`; `DELETE` on the token endpoint (`gnap_as_http.rs`) | `revoke_token(value)` stays as the unproved internal call |

### 7 Securing requests

| RFC | State | What the code does | Gap |
|---|---|---|---|
| 7.1 key formats | **partial** | `jwk` (107); thumbprint per RFC 7638 for EC, RSA, OKP (446) | **Decision (pm-platform 2026-11-28): `cert` and `cert#S256` are key formats for the `mtls` proof method only.** The key id of a certificate key is `x5t#S256:` and its SHA-256 digest (`key_binding`, `gnap.rs`; `verify_mtls`, `gnap_jws.rs`); there is no cross-format identity between a certificate key and a JWK thumbprint, and `httpsig`, `jws` and `jwsd` stay JWK-only (refused with `invalid_request`; test `section_7_1_certificate_keys_are_for_mtls_only`). Key references (7.1.1) missing |
| 7.2 `Authorization: GNAP <token>` | **done (AS API)** | parsed in `gnap_as_http.rs` (236) for continue, rotate and revoke, with the key proof required | RS-side presentation is the RS API's (`gnap_rs.rs`); no key-less `bearer` flag path |
| 7.3.1 `httpsig` (RFC 9421, tag `gnap`, Content-Digest RFC 9530) | **done** | `gnap_httpsig.rs` verifies signature base, tag, `created`, `keyid`, covered components, `Content-Digest` (sha-256/512) and nonce replay; `GnapService` verifies it at issuance, continuation, modification, deletion, rotation and revocation against the key's JWK (kept on the issued token as `key_jwk`) with one shared nonce cache; the AS HTTP layer passes the request's headers and body and lists `httpsig` in `key_proofs_supported` | the object form of `proof` (`alg`, `content-digest-alg`) is not parsed: the string form is the only one the key type carries; the nonce cache is per `GnapService` instance (share one service, or route a client to one instance) |
| 7.3.2 `mtls` | **done (certificate match)** | `check_mtls_proof` calls `gnap_jws::verify_mtls` for `cert` and `cert#S256` keys (gnap.rs 1052-1073; form checks tested at 5048) | the TLS terminator must vouch for the certificate it presents; the crate does not terminate TLS |
| 7.3.3 `jwsd` (detached JWS) | **done** | `gnap_jws::verify_detached`, driven from the `Detached-JWS` header at the same six entry points as `httpsig`; the JWS carries no nonce, so its signature is remembered in the shared cache and a replay inside the 300 s skew window is refused; listed in `key_proofs_supported` | none known |
| 7.3.4 `jws` (attached JWS) | **done** | `gnap_jws::verify_attached`, driven from the request body at the same six entry points: the AS HTTP layer reads the payload of an `application/jose` body as the request, and the service verifies the whole JWS against the key the payload names; a request with no body is proved with `Detached-JWS` as `jwsd` is; the signature is remembered in the shared cache (replay refused inside 300 s); listed in `key_proofs_supported` | a library caller of `_with_proof` must pass the payload of `http_body` as the request (the AS HTTP layer does) |
| `dpop` | **extension, not in the RFC** | verified through `DpopManager::validate_dpop_proof_for_key` (736-759) | `dpop` is not a registered GNAP key proofing method (RFC 9635 10.16 lists `httpsig`, `mtls`, `jwsd`, `jws`). It is the one method that verifies today; keep it as a named extension or register it, a decision for slice G3 |

Nothing claims a method it does not verify: an unlisted or unverifiable method is refused (761), and the unit-test-only `"test"` method is compiled out of a build (760).

### 8 Resource access rights

| RFC | State | Gap |
|---|---|---|
| 8 access object | **done** | `type`, `actions`, `locations`, `datatypes`, `identifier`, `privileges` are carried from the request to the policy (`GnapAccessRequest`) | the policy decides what is granted; the engine policy narrows only actions and locations |
| 8.1 references (strings) | **done** | a string entry is carried as `GnapAccessRequest::reference` and returned as the same string |

### 9 Discovery

**Done.** `OPTIONS` on the grant endpoint answers the 9.2 document (`GnapAsHttp`, `src/protocols/gnap_as_http.rs`), listing only what is verified today (`dpop`, `httpsig`, `jwsd` and `jws` proofs, `redirect` start and finish, key rotation for `jws`, `jwsd` and `httpsig` tokens). RS-first (9.1): `GnapChallenge` (`src/protocols/gnap_challenge.rs`) writes the resource server's `401` `WWW-Authenticate: GNAP` answer and reads it for a client, with the `referrer` check (`tests/gnap_rs_first.rs`). The crate protects no resource itself, so the integrator sends it. An `access` reference is carried, but this AS does not yet accept a string reference in a grant request (8.1).

### 10 and 11

10 is IANA. 11 (security considerations) has no item-by-item test coverage; slice G10 adds one test per item. Covered by a test each (`gnap.rs`): 11.27 (`section_11_27_...`, the announced `wait` and `too_fast` on the injected clock) and 11.26/11.28 (`section_11_28_...`, distinct and long random values, no cross-use, expiry, the finish URI kept as given). 11.18 and 11.19 (`gnap_interaction.rs`, `section_11_18_...` and `section_11_19_...`: callback parameters cannot be smuggled, the redirect is a 303) and 11.34, SSRF on `push` (`gnap_interaction.rs`: `the_push_target_guard_refuses_the_ases_own_network`; `gnap.rs`: `a_push_to_a_target_the_server_must_not_call_is_refused_at_transaction_open`, with a public https control, and `a_push_whose_name_now_resolves_to_a_private_address_is_refused_at_delivery`, which sends nothing; `gnap_push.rs`: `the_default_sender_does_not_follow_a_redirect`). 11.23 and 11.25 (`gnap.rs`, `section_11_23_...`, `section_11_25_...`: the finish nonce, polling without a finish method, the hash covering both nonces, the reference and the endpoint, a crossed token and reference refused). 11.21, 11.22 and 11.31 (`gnap.rs`, `section_11_21_and_11_22_...`: the token is bound to the presented key, a rotation retires the old token and its key). 11.29 (`gnap_interaction.rs`, `each_finish_rule_is_enforced`: a `javascript:`, `file:` or credentialed finish URI is refused at parse, and a push to a private name at delivery, 11.34). 11.24: the session binding is a client-instance duty (bind the finish callback to the browser session that started the grant, or make the callback URI unique per grant, section 2.5.2); the AS side is tested by `section_11_24_two_grants_on_one_finish_uri_get_callbacks_that_differ` (`gnap.rs`): one finish URI, distinct interaction reference and hash per grant, and one grant's reference does not finish the other. The AS-side counterpart is 11.15 (inform the user about the client): the hooks that hand a pending grant to a UI are `GnapService::transaction_for_user_code`, `approve_transaction` and `deny_transaction`, and there is no accessor that returns the client's display name or key for the page to show; the integrator reads it from the transaction it stored. 11.30: `section_11_30_...` (`gnap_wire.rs`): an assertion value is opaque, shape-checked and never parsed here. 11.32: `section_11_32_...` (`gnap.rs`): stateful tokens, so revocation and rotation take effect at once. 11.33: `section_11_33_...` (`gnap.rs`): a retried rotation returns the same new token (a retry within 30 seconds gets the same token after a fresh key proof; the record is dropped once the new token is seen in use; not kept for a key rotation; not kept for a token that carries no key; never answered with a token already past its lifetime). Retry idempotency is per process only: the `rotated` map is in memory, so a retry that reaches another replica is refused. A retry needs the retired token's key proof exactly as the first rotation did (`verify_token_key_proof`); a token with no key proves nothing, so no retry record is made for it. RFC 9635 11.33 relied on: "If the AS sees the old token value within a small enough time window, such as a few seconds since the first rotation attempt, the AS can return the same rotated access token value." and "subsequent calls to the same function with the same credentials are meant to produce the same results." The retry therefore carries no more authority than the first rotation of the same token. 11.8, 11.9 and 11.10: `section_11_8_access_tokens_are_random_opaque_and_key_bound_by_default` (`gnap.rs`: 50 equal requests give 50 distinct 32-plus-character values naming nothing of the grant, a value one character off is no token, key-bound by default) and `test_token_key_binding_check` (another key is refused). 11.35: `section_11_35_a_key_in_two_formats_or_none_is_refused` (`gnap.rs`: a key in two formats or none is refused whole and nothing is issued, a single format is the control). 11.13: `section_11_13_a_user_the_client_names_is_a_hint_and_releases_no_subject` (`gnap.rs`: a named user is not echoed and releases no subject; control: the approving user's subject is released). 11.38: `section_11_38_a_token_response_never_carries_a_key_of_the_ass_choosing` (`gnap.rs`: no `key` on issue and rotation, so no key object, reference or private parameter). 11.12: the finish hash binds the grant endpoint, so a callback for another AS does not verify: covered by `section_11_25_the_hash_binds_both_nonces_the_reference_and_the_endpoint`; the client must still check the hash. 11.16: `logo_uri` is carried as data and never fetched here (the only outbound HTTP in the GNAP modules is `gnap_push.rs`, which is SSRF-guarded, 11.34); `section_11_16_only_the_push_delivery_makes_outbound_http` (`tests/gnap_section11_outbound.rs`) scans every `src/protocols/gnap*.rs` and fails if any module but `gnap_push.rs` names an HTTP client (controls: it sees one in `gnap_push.rs`; a planted `reqwest` in `gnap_rs.rs` turned it red). 11.20: the token-bearing and error responses of the AS HTTP surface (grant, rotate, continue, revoke and their refusals) carry `Cache-Control: no-store` (`a_proved_post_rotates_the_token`); the discovery answer and the 404 and 405 answers carry none, as they hold no token material; tokens are key-bound by default (11.8). Deployment or client advice with nothing for this crate to test: 11.1 to 11.7, 11.11, 11.14, 11.17, 11.36, 11.37. Still open: nothing in section 11 that this crate can enforce beyond the rows above. Was: every other item of section 11 that is not listed here.

### 12 Privacy considerations

Nothing here is a wire rule. What this crate can enforce is tested: 12.4.2 (`section_12_4_2_introspection_names_no_user`, `gnap.rs`: the introspection answer holds exactly `access`, `active`, `expires_in`, `key_bound` and `key_thumbprint`, no user identifier), and 12.5 (references are random: the 11.26/11.28 test above). 12.1.1 and 12.1.2 (the logo is never fetched here, 11.16; no RS callback is needed when the integrator validates itself), 12.2 (what each party stores), 12.3 (the form of a Subject Identifier is the integrator's choice: prefer opaque ones), 12.4.1 (stable user ids across clients, RS-first discovery) and 12.4.3 (one client key per AS) are deployment or client advice.

## 2. RFC 9767 (resource-server connections)

**Done** (`src/protocols/gnap_rs.rs`, `gnap_http.rs`, the axum and actix adapters; guide: `docs/GNAP_RS_API.md`): RS-facing discovery (3.1, #424), authenticating the RS by its own key through the deployer's `ResourceServerAuthenticator` (3.2), token introspection (3.3, #424, #425) and resource set registration (3.4, #472). The suite `tests/conformance/gnap/rs-vectors.json` (version 2) covers all four.  Downstream tokens (4) are built: a resource server posts to the grant endpoint with its own proved key and `existing_access_token`; the request is refused with one message when it carries `interact`, `subject` or `user`, when no `GnapDownstreamPolicy` is configured, or when the presented token is unknown or expired. The policy decides what is derived (RFC 9767 requires the AS to judge that the token suits the RS; only the deployer knows that), an empty answer denies, and the derived token expires no later than its parent. **Still open**: revoking a parent token does not revoke what was derived from it, and token formats (2.2) beyond advertising the AS's list and intersecting it on registration. The crate ships no RS key proof verifier until G2 (`httpsig`) lands; the deployer supplies one. `introspect_token` (1346) is an in-process lookup with a different response shape, not the RFC 9767 introspection.

## 3. Facts about tokens and storage

- What an issued token carries is decided by the integrator's policy (rc217); before that decision the request is only a proposal. Policy implementations are the integrator's: the crate ships none.
- Tokens are stored before the response is returned (rc217), in memory only.
- Continuation tokens and the interaction reference are compared in constant time; the continuation refusals are indistinguishable.
- Persistence: issued tokens (`GnapTokenStore`) and open transactions (`GnapTransactionStore`) survive a restart with a durable store; the in-memory defaults lose them. A storage choice that is not one hard-wired store (the PersistAnt-style choice the PM named) is part of G6.

## 4. Slice plan

Each slice is one PR, with a born-red test before the code, a mutation check, and an RFC-text citation per claim. No slice may claim a method it does not verify.

| Row | Slice | Content |
|---|---|---|
| G0 | gap note | this file, the rows below, rustdoc warnings on `permissions::Delegation` / `check_delegation` |
| G1 | types and errors | RFC types with Appendix E polymorphism: `access_token` object or array, access objects, labels, flags, references (8.1), `manage` object, `key` object/string, `client` by reference, `user`, `class_id`; the 3.6 error object and codes |
| G2 | `httpsig` | RFC 9421 + RFC 9530, tag `gnap`; first check crates.io for a maintained crate (any new dependency is an ask) |
| G3 | `jwsd`, `jws`, `mtls`, key formats | 7.3.2-7.3.4, `cert` / `cert#S256`; decide the fate of the `dpop` extension |

> **Erratum candidate (RFC 9635 section 7.3.2 vs its own example).** The text requires the JOSE `typ` header `gnap-binding-jwsd` (`gnap-binding-jws` for attached), but the section 7.3.2 `jwsd` example header decodes to `gnap-binding+jwsd`. `gnap_jws.rs` enforces the normative spelling and a test pins that the example spelling is refused. Not filed upstream; recorded here only.
| G4 | interaction | start modes `redirect`/`app`/`user_code`/`user_code_uri`, finish `redirect`/`push`, `hash_method`, hints, interaction expiry, callback checks. Built in `gnap_interaction.rs`; `hash_method` supports `sha-256`, `sha-384`, `sha-512` and refuses `sha3-*` and the other registry names with `UnsupportedHashMethod` (the RFC 4.2.3 sha3-512 example needs the `sha3` crate: an [ASK] if G10 or a client needs it) |
| G5 | continuation and tokens | polling with `wait` / `too_fast`, PATCH modify, DELETE revoke grant, grant state machine, rotate and revoke with proof, key rotation, `Authorization: GNAP` parsing |
| G6 | policy, consent, storage | policy backed by the access-control engine (AC4), consent records, storage through a trait (PersistAnt-style), not one hard-wired store |
| G7 | HTTP and discovery | axum and actix routes, `OPTIONS` discovery (9.2), RS-first (9.1) |
| G8 | RFC 9767 | RS connections, introspection, resource set registration, downstream tokens. Done: 3.1-3.4 (#424, #425, #472). Downstream tokens (4) done, including revocation of derived tokens with their parent. Open: token formats (2.2) |
| G9 | agents | agent principals and delegation by an account holder (below) |
| G10 | conformance | RFC example vectors (including the 4.2.3 hash example), one test per 11.x item |

## 5. Agent principals (slice G9)

CireSnave, 2026-11-06: *"auth-framework should support authentication of and authorization for agents as well as for humans and programs."*
GNAP's model fits: an agent is a client instance with a key, an account holder is the resource owner, and a grant is what the
owner approves. What the crate needs, none of which exists:

- **An agent identity**: a principal kind next to human and program, with a stable id, an owner (the account holder), one or more
  keys (a GNAP client key), an optional software class (`class_id`), and a lifecycle (register, rotate key, suspend, revoke). Agents
  authenticate by key proof, never by a shared secret.
- **Delegation by an account holder**: an account holder starts with permission to create and edit any rule about its own agents
  and rooms; anyone, human, program or agent, may share a subset of what it holds with others, including agents, and a shared
  grant can only narrow (attenuation). Chains are allowed to a configurable depth (default 3), the effective grant is the
  intersection along the chain, its expiry is the earliest, and revoking any link revokes everything below it (today a stored
  delegation survives its delegator losing the permission).
- **See / send grants**: consumers register their own actions (Synapse: `see`, `send` on rooms and agents) with the engine, and
  ask `decide(principal, action, resource)`. A GNAP token for an agent names the principal acting and the account holder on whose
  behalf it acts.
- **Creator grants**: when a principal creates another (an agent creating a sub-agent), the creator is issued a grant over the new principal, a strict subset of the creator's own grants, revocable by any ancestor up to the account holder, who always holds override.
- **Freshness**: a decision may be cached for at most 60 s; a grant marked sensitive is checked live at its source on every use.

## 6. Access-control engine (rows AC1-AC6, feeding Synapse)

`permissions.rs` has no deny effect; a deny-wins evaluator exists separately in `src/protocols/opa.rs` (`PolicyEffect::Deny`,
lines 514-523) and is the candidate base (board 385, ruled A: auth-framework holds principals, grants, delegation and the decision
engine; Synapse enforces through an `Authorizer` trait).

| Row | Content |
|---|---|
| AC1 | deny effect, deny wins; `decide(principal, action, resource) -> Decision`; action registry for consumers |
| AC2 | attenuation: a shared grant is a subset of what the sharer holds, checked when shared and when used; chains to depth 3 (configurable); stored delegations consulted by every check; revocation cascades. **Creator grants**: creating a principal issues the creator a grant over the new principal, a strict subset of the creator's own grants, revocable by any ancestor up to the account holder, who always holds override (an agent that creates a sub-agent can set see and send rules about it, for example hide a long-running helper from every other agent) |
| AC3 | cache contract (a decision is valid for at most 60 s, explicit invalidation) and a live path for grants marked sensitive |
| AC4 | the engine behind `GnapAccessPolicy` (slice G6) |
| AC5 | principal kinds: human, program, agent (slice G9) |
| AC6 | an account holder's default permission over rules about its own agents and rooms |

Suggested order after G0, so the Synapse lane can plan: **AC1** (deny, `decide`, action registry: small, unblocks enforcement),
**AC2** (attenuation and chains), **AC3** (cache contract and live path), then **G1-G6** in parallel as the GNAP build needs
them, **AC5/AC6 with G9** once principals exist, and **G7-G8, G10** last. Release numbers are the PM's.

## 7. Delegation that exists today (measured, rc214)

Two unrelated mechanisms; see the rustdoc warnings on `permissions::Delegation` and `PermissionChecker::check_delegation`.
`permissions::Delegation` is an evaluator input: `check_delegation` never looks at the delegator, so it must not be fed
caller-supplied records. `AuthorizationManager::delegate_permission` checks that the delegator holds the permission at creation
(and refuses a wider grant than held), allows one level only, and its stored delegations are consulted by no check.

## 8. Key management (rows KM1-KM8)

CireSnave 2026-11-06, verbatim: *"Auth-framework should include full key management tooling for most, if not all keys that a client or server could need to generate.  That includes key creation."*
Measured at `4eb8f99d` (origin/main) by reading the files named; "none found" means a search of `src` for the symbols named, not a proof of absence.

| Key kind | Exists | Missing |
| --- | --- | --- |
| JWS/JWT signing | `tokens/mod.rs` `TokenManager`: HS256 and RS256 only; keys are supplied by the caller as PEM or secret bytes. `rotate_hmac_key`, `rotate_rsa_key` keep exactly one previous key; `retire_previous_key` drops it | Creation (the RSA generator is in `#[cfg(test)]`, line 2053); EC and Ed25519 signing keys; more than one previous key; persistence; rotation on a schedule |
| JWKS publishing | `export_public_jwks` and OIDC `generate_jwks` (`server/oidc/core.rs:1067`) | RSA only (`kty` is hard-coded `"RSA"`); `kid` is SHA-256 of the modulus, not an RFC 7638 thumbprint; the no-feature error text recommends ES256/ES384 which `TokenManager` cannot be built with |
| JWE encryption | JARM response encryption in `server/oidc/oidc_advanced_jarm.rs` | No encryption key creation, rotation or publishing (`use: "enc"`) |
| GNAP client key (JWK) | `gnap.rs` verifies a presented key | Creation, thumbprint helper, `cert` and `cert#S256` forms |
| DPoP key | `server/security/dpop.rs` verifies proofs; RFC 7638 thumbprint is a private method (line 946) | Client-side generation (only `#[cfg(test)]` code makes keys) and export |
| httpsig key | none | everything (G2) |
| mTLS key pair and certificate | `server/security/x509_signing.rs`: CA load from file, PKCS#11 (`hsm` feature, loads the CA certificate), Azure Key Vault and AWS Secrets Manager (certificate only); `generate_development_root_ca` (line 1219); `sign_certificate_request` (line 1399) signs a requester's public key; `methods/client_cert/mod.rs` `cert_thumbprint_s256` (line 581) and a CRL store | CSR creation (none found: `acme.rs` `finalize_order` takes DER the caller built); CA private key custody other than a PEM path; certificate renewal |
| ACME account key | `protocols/acme.rs:326` generates a P-256 key with `ring`; `account_thumbprint`; `revoke_certificate` | persistence of the account key; rotation |
| Symmetric: AEAD | `storage/encryption.rs`: AES-256-GCM `StorageEncryption`, `KeyProvider` trait (`load_keys` returns the current id and a map), `EnvKeyProvider` (env var or a JSON keys file), `generate_key` (line 608), `rewrap_kv_keys` re-encrypts under the current key. ChaCha20-Poly1305 behind `enhanced-crypto` | A provider that creates and stores keys; file permissions are unchecked on Windows; KMS provider |
| Symmetric: HMAC | `rotate_hmac_key` | Creation helper beyond random-token generators (`utils/crypto.rs` has only `generate_token`, `generate_secure_token`, `generate_hex_token`) |
| Ed25519 / X25519 | `security/enhanced_crypto.rs` `Ed25519KeyPair`, `X25519KeyPair` (feature `enhanced-crypto`) | JWK conversion, storage, any link to tokens |
| OS keystore, TPM, KMS | none (no keyring crate; `security-framework` appears in `Cargo.lock` only as a transitive dependency). `cryptoki` exists behind `hsm` | all of it |

Backends in the tree: `ring` 0.17.14, `aws-lc-rs` (through `jsonwebtoken` 11.1 and `kryptering`), `rcgen` 0.14 with its `aws_lc_rs` feature (production use in `x509_signing.rs`).
No new crypto backend is needed for KM1-KM2, KM6 and KM7. Any new crate for KM3 (an OS keystore or TPM binding) is an ASK before use.

**Design choices to settle with the PM before KM3:** a non-exportable key must sign through the store, so `KeyStore` offers `sign(kid, alg, msg)` and does not return private bytes; `TokenManager` and the DPoP, mTLS and httpsig paths take a signer, not PEM bytes.

## 9. Which anchor ties a key to an identity (per principal kind)

Rule from CireSnave 2026-11-06: the agent keeps its private key; the server never holds it. A key proves *possession*; an anchor says *whose* key it is.

| Principal kind | Who generates the key | Anchor | Server holds |
| --- | --- | --- | --- |
| Human | the human's device (passkey or authenticator, or a client key in their app) | registration by the human at an authenticated session, or a passkey ceremony; account recovery is a separate, audited path | public key, thumbprint, state |
| Program (service, confidential client) | the program's operator, in the program's own environment | registration by the account holder (key or `jwks_uri`), or a certificate chain to a CA the account holder trusts (mTLS, `cert`) | public key or trust anchor, thumbprint |
| Agent | the agent itself, at start; the private key never leaves it | registration by the account holder or by the creating agent (creator grants, section 5), which binds the agent's public key and thumbprint to the new agent id; optional attestation from the host runtime where one exists; no attestation means the anchor is the registrar's word only | public key, thumbprint, registrar, state |

Rules: (1) the registrar must hold the grants it confers on the new principal (strict subset, section 5); (2) a key bound to no registrar has no identity and gets no grant; (3) revoking a registrar's grant over a principal revokes that principal's bindings (KM5); (4) a human vouching for another principal is a registration by that human, recorded as such, and carries only what that human holds; (5) "none" is a valid anchor only for an anonymous, unprivileged GNAP client (RFC 9635 permits key-bound clients with no registered identity), and such a client holds no grants beyond what the policy gives every unknown key.
