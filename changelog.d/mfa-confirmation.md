**Breaking: MFA setup and backup-code regeneration ask for identity confirmation.** `POST /mfa/setup` and
`POST /mfa/regenerate-backup-codes` now need `current_password`, or `current_mfa_code` for an account with no
password; an account with neither can still enrol its first authenticator. Clients must send the field. The
`setup_mfa` and `regenerate_backup_codes` handlers take an extra `Option<Json<MfaStepUpRequest>>` argument.
In the JavaScript SDK `mfa.setup(options)` is now `mfa.setup(request, options)`; the Python SDK's
`regenerate_backup_codes` now sends `password` (and the new `mfa_code`) to the server.
