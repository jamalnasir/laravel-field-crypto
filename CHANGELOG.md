# Changelog

## Unreleased

Initial implementation.

- `Encrypted` and `EncryptedDeterministic` Eloquent casts returning a masked-by-default `EncryptedValue`
- Versioned keys with `config` and `database` key stores
- `whereEncrypted` / `orWhereEncrypted` scopes for deterministic columns
- Gate-checked `reveal()`, `@reveal` Blade directive, `FieldCrypto::withoutAuthorization()`
- `FieldCrypto::redact()` for log payloads
- Commands: `key:generate`, `key:rotate`, `key:audit`, `reencrypt`, `migration:suggest`
