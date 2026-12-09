**Breaking: OAuth2 refresh grants follow the account and chain lifecycle.** `/oauth/token` with
`grant_type=refresh_token` now answers `invalid_grant` when the account is deactivated or deleted, when the grant is
older than the account's last credential reset, or when its chain has been ended because a spent token was presented
again (RFC 9700 section 4.14.2). With `federated_subjects` off (the default) the subject must have an account record.
Stored refresh records gain `family_id` and `issued_at_ms`; records written by earlier releases keep working unless the
account has ever had a credential reset, in which case the client must authorize again.
