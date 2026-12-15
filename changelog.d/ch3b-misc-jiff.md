### Changed (Breaking)

- `AuthRequest::timestamp` is now a `jiff::Timestamp`. API responses that stamped `created_at`, `updated_at`, `expires_at` and `revoked_at` now use jiff's RFC 3339 form.
