
# Laravel Field Crypto

Field‑level encryption and masking for Laravel 10 & 11 using libsodium (XChaCha20‑Poly1305).

## Highlights

- Per‑field keys via pluggable key stores (env or database)
- Eloquent casts for **Encrypted** and **EncryptedDeterministic** (equality search)
- Masked serialization for JSON, Blade, and logs
- Gate‑enforced access to decrypted values
- Key rotation commands with safe re‑encryption
- No runtime external services required

## Installation

**Prerequisites:**

    This package requires the `sodium` PHP extension (`ext-sodium`) to perform cryptographic operations. Ensure this extension is enabled in your PHP environment before proceeding.

    To install the extension:

    *   **Ubuntu/Debian:** `sudo apt-get install php-sodium`
    *   **CentOS/RHEL:** `sudo yum install php-sodium`
    *   **macOS (via Homebrew):** The extension is typically bundled with PHP. If missing, verify your installation or reinstall PHP.
    *   **Windows:** Enable `extension=sodium` in your `php.ini` file.

```bash
composer require jamal/laravel-field-crypto
php artisan vendor:publish --provider="Jamal\FieldCrypto\FieldCryptoServiceProvider" --tag=config
php artisan vendor:publish --provider="Jamal\FieldCrypto\FieldCryptoServiceProvider" --tag=migrations
php artisan migrate
```

If you use the **DatabaseKeyStore**, set a master key:

```
FIELD_CRYPTO_KEY_STORE=database
FIELD_CRYPTO_MASTER_KEY=base64:...   # 32 bytes base64
FIELD_CRYPTO_DET_SALT=base64:...     # >= 16 bytes for deterministic mode
```

For **EnvKeyStore**, provide per‑field keys like:

```
FIELD_CRYPTO_KEYS_APP_MODELS_USER_EMAIL=base64:...
```

## Quick Start

```php
use Jamal\FieldCrypto\Eloquent\Casts\Encrypted;
use Jamal\FieldCrypto\Eloquent\Casts\EncryptedDeterministic;
use Jamal\FieldCrypto\Support\AuthorizesDecryption;

class User extends Model {
    use AuthorizesDecryption;

    protected $casts = [
        'email' => EncryptedDeterministic::class,
        'ssn'   => Encrypted::class,
    ];

    protected $encryptedMasking = [
        'email' => ['type' => 'email', 'keep_start' => 2, 'keep_end' => 2, 'mask' => '*'],
        'ssn'   => ['pattern' => '***-**-####'],
    ];
}
```

Configure keys in `config/field-crypto.php`:

```php
'keys' => [
    App\Models\User::class => [
        'email' => 'App\\Models\\User.email',
        'ssn'   => 'App\\Models\\User.ssn',
    ],
],
```

### Blade helpers

```blade
@masked($user->email)    {{-- masked by default --}}
@decrypted($user->email) {{-- output whatever cast returned (still masked unless authorized) --}}
```

### Programmatic access

```php
$user->withDecrypted(function ($u) {
    return $u->ssn; // plaintext if Gate allows
});
```

Register a Gate in `AuthServiceProvider`:

```php
Gate::define('view-decrypted', function ($user, $model, $attribute) {
    return $user->hasRole('admin');
});
```

### Deterministic mode (equality search)

Use `EncryptedDeterministic` on a field, and set `FIELD_CRYPTO_DET_SALT`. This derives a nonce from a keyed hash of `plaintext|aad` so the same plaintext yields the same ciphertext for equality filters. **Trade‑off:** reveals equality patterns. Avoid for high‑sensitivity data.

To build a query value from raw input:

```php
$aad = config('field-crypto.aad_base').'|'.App\Models\User::class.'|email|null';
$value = Jamal\FieldCrypto\Eloquent\Casts\EncryptedDeterministic::encryptForQuery(
    'alice@example.com',
    'App\\Models\\User.email',
    $aad,
    env('FIELD_CRYPTO_DET_SALT')
);
User::where('email', $value)->first();
```

## Commands

- `field-crypto:key:generate --name=App\Models\User.email`
- `field-crypto:key:audit`
- `field-crypto:key:rotate --model=App\Models\User --column=ssn --new-key-id=...`
- `field-crypto:reencrypt --model=App\Models\User --column=ssn --from-key=... --to-key=... --chunk=500`
- `field-crypto:migration:suggest --model=User --column=email`

## Logging redaction

```php
Log::info('User payload', FieldCrypto::redact($user->toArray()));
```

## Security Notes

- AEAD: XChaCha20-Poly1305 via sodium
- AAD includes app, model, column, and record id
- Random nonces for standard encryption; keyed-hash nonces only in deterministic mode
- Never log keys or plaintext
- Zeroing memory is limited in PHP userland

## Tests

Run `composer test`. Tests cover encryption/decryption, masking, authorization defaults, deterministic equality, and re‑encryption flow.

## License

MIT
