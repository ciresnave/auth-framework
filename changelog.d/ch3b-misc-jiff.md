### Changed (Breaking)

- `AuthRequest::timestamp` is now a `jiff::Timestamp`. API responses that stamped `created_at`, `updated_at`, `expires_at` and `revoked_at` now use jiff's RFC 3339 form.
- RAR types (`RarAuthorizationDecision`, `RarCondition`, `RarSessionAuthorizationContext`, `RarConfig::default_lifetime`) now use `jiff::Timestamp` and `jiff::SignedDuration` instead of chrono types; serialized durations are jiff strings such as `PT1H`.
- SAML assertion condition checks, the SAML IdP response builder and `SamlAuthMethod::parse_timestamp` now use jiff; no chrono remains outside a test in `utils::time`.
