# GNAP conformance vectors

`vectors.json` is plain JSON so a client or server in any language can replay it. The Rust
harness is `tests/gnap_conformance.rs`.

Each vector has:

- `id`, `rfc`, `section`: where in the RFC the behaviour comes from.
- `kind`: `positive` (a conforming exchange) or `negative` (a request that must be refused).
- `config`: the server settings to start from (`enabled`, `transaction_endpoint`, `interaction_base_url`, and optionally `poll_wait_secs`, the continuation wait the server announces and enforces; default 0, no wait; and `downstream`, a boolean: when true the server under test is given a downstream policy that derives exactly the access a resource server asks for, from any presented token it holds, RFC 9767 section 4; default false).
- `client_key`: `dpop` means the replayer generates a fresh P-256 key and puts it in the request as
  `client.key` (`proof: "dpop"`, with the public key as `jwk`). Absent means the request names no key.
- `proof`: with a `client_key`, what accompanies the request: `valid` (a DPoP proof for `POST` and the
  transaction endpoint URL, signed by that key), `absent` (no `DPoP` header) or `wrong_key` (signed by a
  different key than the one named).
- `steps` (optional): an ordered list, for flows of more than one request. Without it the vector is
  one `transaction` step made of its own `request`, `proof` and `expect`. Each step has `do`:
  - `transaction`: `request`, `proof` as above; `jti` fixes the proof's `jti` (to send one proof twice). `as: rs` signs as a resource server with its own key, and `existing_access_token` (a saved `$name`) asks for a token derived from that one (RFC 9767 section 4); a server under test needs a downstream policy (`config.downstream`).
  - `approve`: the resource owner approves at the server (not on the wire); saves `interact_ref` and `hash`.
  - `continue`: `transaction`, `token`, `interact_ref`, `interact_hash` (null to omit) and `proof`
    (`valid`, `absent`, `wrong_key`), sent to the continuation URL.
    RFC 9635 does not send the interaction hash to the server: the client verifies it (section
    4.2.3) and continues with the reference alone (section 5.1). A non-null `interact_hash`
    exercises an optional check of this library; another server need not make it.
  - `rotate`, `revoke`: `token`; token management (RFC 9635 section 6).
  - `httpsig_issue`: a transaction whose client key is proved by `httpsig` (RFC 9421, tag `gnap`, covering
    `@method`, `@target-uri` and `content-digest`); the replayer signs with its fresh key. Saves like `transaction`.
  - `httpsig_rotate_key`: `token`, `old_signer` (`bound`: the token's key, or `other`), `new_signer` (`new`: the key
    named in the body, or `other`) and `replay` (true resends the previous rotation request unchanged). The request
    is the RFC 9635 7.3.1.1 form: `old-key` signs `@method`, `@target-uri`, `content-digest` and `authorization`
    (tag `gnap`); `new-key` signs the same plus the `old-key` `signature` and `signature-input` (tag `gnap-rotate`).
  - `advance_clock`: `secs`; moves the server's clock forward (token expiry, poll interval, `httpsig`/`jws`/`jwsd`
    freshness). The replayer's own proofs keep the real time, and DPoP proof freshness and resource-server
    introspection read the wall clock, so no vector depends on them.
  - `introspect`: `token`; the server's own view of a token (not on the RFC 9635 wire); the response
    has `active` true or false.
  - `hash`: `compute` and `expect_hash`; a computation a client must get right, with no server.
  Anywhere a string value is taken from a saved name, `{"sha256_b64url_lines": [..]}` may stand in
  for it: the lines (each resolved the same way) joined by a newline, hashed with SHA-256 and
  encoded as URL-safe base64 without padding (RFC 9635 section 4.2.3).
  A step may carry `expect` (as below) and `save`: a map of name to `{pointer, tail}` that keeps a
  string from the response (with `tail`, only what follows the last `/`). A later step writes `$name`
  to use it. `not_equals_saved` asserts a response string differs from a saved one.
  A refused step is not retried: later steps run against whatever state the server is left in.
- `request`: the JSON body sent to the transaction endpoint (before the replayer adds `client`).
- `expect.outcome`: `response` (the server answers) or `error` (it refuses).  An `error` may carry `error_contains`, a substring the refusal text must hold.
- `expect.assert`: checks on a response, each a JSON Pointer `path` and an `op`:
  `exists`, `absent`, `is_string`, `is_number`, `is_array`, `equals` (with `value`), `starts_with` (with `value`, and something after it), `not_equals_at` (a string different from the one at the JSON Pointer in `value`; unlike `not_equals_saved`, `value` is a pointer starting with `/`, never a saved `$name`), `min_length`
  (a string of at least `value` characters) or `not_equals_saved`.

Rules for adding a vector:

1. Cite the RFC section, and say positive or negative.
2. Keep wording neutral: describe the required behaviour, not an attack.
3. A vector that describes behaviour not yet fixed in a published release is held back until
   that release is out.

Scope of suite version 12: the transaction endpoint, continuation, token rotation and revocation, the interaction hash and the RFC 9635 section 11 checks the endpoint can answer, with DPoP client-key proofs. The server under test grants whatever is requested (a permissive access policy). RFC 9767 section 4 (a token derived from another, revoked with it) is covered; the rest of RFC 9767 and the remaining section 11 checks are added
in later versions of the suite.
