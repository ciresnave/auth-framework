### Changed (Breaking)

- `AuthRequest::timestamp` is now a `jiff::Timestamp`. API responses that stamped `created_at`, `updated_at`, `expires_at` and `revoked_at` now use jiff's RFC 3339 form.
- RAR types (`RarAuthorizationDecision`, `RarCondition`, `RarSessionAuthorizationContext`, `RarConfig::default_lifetime`) now use `jiff::Timestamp` and `jiff::SignedDuration` instead of chrono types; serialized durations are jiff strings such as `PT1H`.
- SAML assertion condition checks, the SAML IdP response builder and `SamlAuthMethod::parse_timestamp` now use jiff; no chrono remains outside a test in `utils::time`.
- **Breaking: `MfaChallenge` and `CrossMethodChallenge` times (`created_at`, `expires_at`) and `SessionCoordinationStats::last_coordination_time` are `jiff::Timestamp` instead of `chrono::DateTime<Utc>` (CH3b).** Stored challenges still load (a time past jiff's maximum becomes the maximum) and are written in the old format; the MFA-required API response now writes `expires_at` with `Z` rather than `+00:00`. Callers that build or read these fields switch to `jiff`. Checked by the MFA unit tests and `mfa_attempt_limit_tests`.
