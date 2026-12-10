**Breaking: `AuthFramework::use_key_store` requires a refresh interval above zero and under ten minutes.** Other values
return a configuration error; `use_key_store_with_max_staleness` takes another bound. A `KeyRing` signs, verifies and
publishes only within its staleness bound. `POST /admin/users` treats the requested roles and active state as part of
creating the account.
