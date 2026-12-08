**Breaking: the public time types in `migration` are `jiff::Timestamp` and `jiff::SignedDuration`.** Saved plans and results still load: durations stay `[seconds, nanoseconds]` and instants stay RFC 3339. Times in migration manifests and reports are written in jiff's form (`Z` suffix).

**Breaking: the public time types in `access_control` are `jiff::Timestamp` and `jiff::SignedDuration`.** This covers `Grant::expires`, the `now` argument of the `*_at` methods and of `AuthorizationSource`, `Decision` validity, `MAX_CACHE_TTL` and `with_ttl`.

**Breaking: `audit::SecurityAuditStats::collection_timestamp`, `permissions::Delegation::expires_at` (and `with_expiry`) and `permissions::UserPermissions::last_updated` are `jiff::Timestamp`.** Their serialized form is still RFC 3339. The `timestamp` field of the `auth_audit` tracing event now ends in `Z` instead of `+00:00`.

**Breaking: `authorization_enhanced` times are `jiff` types.** `AuthorizationContext::request_time` and `RoleAssignment::expires_at` are `jiff::Timestamp`, and `ContextBuilder::with_holidays` takes `Vec<jiff::civil::Date>`. Hours, weekdays and holidays are still read in UTC. The `enriched_timestamp` attribute and the audit event `timestamp` now end in `Z` instead of `+00:00`.

**Breaking: the public time fields in `admin` (`AdminSession`, `AdminLoginAttemptRecord`, `ServerStatus`, `SecurityEvent`) are `jiff::Timestamp`.** The web admin's `last_config_update` string and the terminal UI's security event times now end in `Z` instead of `+00:00`.
