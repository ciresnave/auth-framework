**Breaking: `GnapService::approve_transaction`, `deny_transaction`, `begin_processing` and `finalize_transaction` return `GnapServiceError`.** A protocol refusal is `Refused(GnapError)`; anything else is `Other(AuthError)`. `?` into `AuthError` still compiles.
**Breaking: `GnapService::revoke_token_with_proof`, `rotate_token_with_proof`, `rotate_token_key_with_proof`, `introspect_token` and `validate_token_key_binding` return `GnapServiceError`.** HTTP responses are unchanged.
**Breaking: `GnapService::continue_transaction_with_proof`, `modify_transaction_with_proof` and `delete_transaction_with_proof` return `GnapServiceError`.** HTTP responses are unchanged.
**Breaking: `GnapService::handle_transaction_with_proof` returns `GnapServiceError`.** HTTP responses are unchanged.
