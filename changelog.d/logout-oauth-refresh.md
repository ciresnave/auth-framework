**`POST /auth/logout` accepts an OAuth2 refresh token.** When `refresh_token` in the body is one issued by
`/oauth/token`, logout now ends its refresh chain. It answers `server_error` if storage cannot record that.
