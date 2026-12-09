**`POST /auth/logout` accepts an OAuth2 refresh token.** When `refresh_token` in the body is one issued by
`/oauth/token`, logout now ends its refresh chain. It answers `server_error` if storage cannot record that.

**`OAuth2Server` ends a refresh chain on reuse.** Presenting an already-rotated refresh token again now
revokes every token in that chain, as `/oauth/token` does.

**`/oauth/revoke` and simultaneous redemptions end the whole chain.** Revoking an already-rotated refresh token
now ends its chain, and so does losing a simultaneous redemption of a token issued by an older release.
`OAuth2Server::revoke_token` does the same, and only for the client the token was issued to.
