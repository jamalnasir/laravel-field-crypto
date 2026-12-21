# Laravel Field Crypto

Field-level encryption, masking and key rotation for Eloquent, built on libsodium (XChaCha20-Poly1305).

- Encrypted attributes that print, serialize and log as a **masked** value; the plaintext is only handed out by an explicit, Gate-checked `reveal()`
- **Versioned keys**: rotate a key without downtime, old data keeps decrypting, and a command moves rows to the new version
- **Deterministic** mode for equality search and unique indexes, with a query scope that keeps working during a rotation
- Keys from the environment or from a database table wrapped with a master key
- Every ciphertext is tied to its table and column (optionally its row), so it cannot be moved elsewhere
- Tools for encrypting an existing plaintext column in place

## Requirements

- PHP 8.2+ with the `sodium` and `mbstring` extensions
- Laravel 12 or 13

Laravel 10 and 11 are not supported: they no longer receive security fixes and Composer refuses to install them by default.

## Installation

```bash
composer require jamal/laravel-field-crypto
php artisan vendor:publish --tag=field-crypto-config
```

## Quick start

**1. Create a key per column.** Key names default to `<table>.<column>`.

```bash
php artisan field-crypto:key:generate users.ssn
php artisan field-crypto:key:generate users.email
```

With the default `config` key store this prints an environment line and the config entry to add:

```dotenv
FIELD_CRYPTO_KEY_USERS_SSN=base64:...
FIELD_CRYPTO_KEY_USERS_EMAIL=base64:...
```

```php
// config/field-crypto.php
'keys' => [
    'users.ssn'   => env('FIELD_CRYPTO_KEY_USERS_SSN'),
    'users.email' => env('FIELD_CRYPTO_KEY_USERS_EMAIL'),
],
```

**2. Add the casts.**

```php
use Jamal\FieldCrypto\Eloquent\Casts\Encrypted;
use Jamal\FieldCrypto\Eloquent\Casts\EncryptedDeterministic;
use Jamal\FieldCrypto\Eloquent\HasEncryptedFields;

class User extends Model
{
    use HasEncryptedFields;

    protected $casts = [
        'ssn'   => Encrypted::class,              // random nonce, not searchable
        'email' => EncryptedDeterministic::class, // searchable by equality
    ];

    protected $encryptedMasking = [
        'ssn'   => ['pattern' => '***-**-####'],
        'email' => ['type' => 'email', 'keep_start' => 2],
    ];
}
```

**3. Size the columns.** Ciphertext is longer than the plaintext:

```bash
php artisan field-crypto:migration:suggest email --max-length=100 --deterministic
php artisan field-crypto:migration:suggest ssn --max-length=11
```

**4. Decide who may see plaintext.**

```php
Gate::define('view-decrypted', function (User $actor, Model $model, string $attribute) {
    return $actor->is_admin;
});
```

## Reading values

An encrypted attribute returns an `EncryptedValue`, not a string.

```php
$user->ssn = '123-45-6789';   // write plain strings as usual
$user->save();

(string) $user->ssn;          // "***-**-6789"
$user->toArray()['ssn'];      // "***-**-6789"   (toJson too)
$user->ssn->masked();         // "***-**-6789"

$user->ssn->reveal();         // "123-45-6789", or AuthorizationException
$user->ssn->canReveal();      // bool
$user->ssn->revealOrMask();   // plaintext if allowed, otherwise the mask
$user->decrypted('ssn');      // same as ->ssn?->reveal(), null-safe
```

In Blade, `{{ $user->ssn }}` always prints the mask. `@reveal($user->ssn)` prints the plaintext for users who pass the gate and the mask for everyone else.

Because the attribute is an object, compare with `reveal()` (`$user->ssn->reveal() === $input`), not with `==`.

### Authorization

`reveal()` asks the `view-decrypted` Gate ability with the model and the attribute name. If you never define the ability, nobody can reveal values in a web request.

Console commands and queue workers have no logged-in user, so by default they are trusted (`authorization.bypass_in_console`). For trusted server-side code inside a web request, such as sending mail to an encrypted address:

```php
$address = FieldCrypto::withoutAuthorization(fn () => $user->email->reveal());
```

### Masking rules

| Rule | Example | Result |
| --- | --- | --- |
| `['pattern' => '***-**-####']` | `123-45-6789` | `***-**-6789` |
| `['type' => 'email', 'keep_start' => 2]` | `alice@example.com` | `al***@example.com` |
| `['keep_end' => 4]` | `4111111111111111` | `************1111` |
| none | anything | `********` |

With no rule the mask has a fixed length, so it does not reveal how long the value is. A value too short for its `keep_start` / `keep_end` is masked completely.

Masking needs the plaintext, so `toArray()` decrypts each encrypted attribute. Add attributes you do not need to `$hidden` when serializing large collections.

## Searching

Deterministic columns can be searched by equality:

```php
User::whereEncrypted('email', 'alice@example.com')->first();

User::whereEncrypted('email', $a)->orWhereEncrypted('email', $b)->get();
```

The scope matches rows written with any key version, so it keeps working while a rotation is in progress. A deterministic column can also carry a unique index.

**Trade-off:** deterministic encryption reveals which rows hold the same value. Do not use it for values with few possibilities (booleans, status codes, birthdays) or for your most sensitive data. `LIKE`, sorting and range queries are not possible on any encrypted column.

## Key rotation

```bash
php artisan field-crypto:key:rotate users.ssn       # add version 2; new writes use it at once
php artisan field-crypto:reencrypt User ssn         # move existing rows to version 2
php artisan field-crypto:key:audit User ssn         # rows per key version
```

- The key version is stored with every value, so old rows keep decrypting during and after a rotation.
- `reencrypt` works in chunks, can be stopped and re-run, skips rows that are already current, and never overwrites a row the application changed in the meantime. `--dry-run` reports without writing.
- Remove an old key version only when `key:audit` shows no rows on it.

With the `config` store, `key:rotate` prints the new environment line and you list the versions yourself:

```php
'users.ssn' => [
    1 => env('FIELD_CRYPTO_KEY_USERS_SSN'),
    2 => env('FIELD_CRYPTO_KEY_USERS_SSN_V2'),
],
```

## Encrypting an existing column

1. Widen the column (`field-crypto:migration:suggest`), add the cast, and set `FIELD_CRYPTO_ALLOW_PLAINTEXT=true` so rows that are still plaintext stay readable.
2. Deploy. New writes are encrypted.
3. Run `php artisan field-crypto:reencrypt User ssn --encrypt-plaintext`.
4. When `field-crypto:key:audit User ssn` shows no unencrypted rows, remove `FIELD_CRYPTO_ALLOW_PLAINTEXT`.

Without that setting, an unencrypted value in an encrypted column raises an error instead of being returned.

## Key stores

**`config` (default).** Keys live in the environment and are listed in `config/field-crypto.php`. Nothing to migrate.

**`database`.** Keys live in a table, each wrapped with a master key from the environment. `key:generate` and `key:rotate` then write the keys for you.

```bash
php artisan vendor:publish --tag=field-crypto-migrations
php artisan migrate
php artisan field-crypto:key:generate        # prints a key to use as the master key
```

```dotenv
FIELD_CRYPTO_KEY_STORE=database
FIELD_CRYPTO_MASTER_KEY=base64:...
```

**Custom.** Implement `Jamal\FieldCrypto\Contracts\KeyStore` (for example on top of a cloud KMS) and set `'store' => YourStore::class`.

To share one key between columns, name it in the cast: `Encrypted::class.':pii'`.

## Logging

```php
Log::info('User updated', FieldCrypto::redact($payload));
```

`redact()` masks encrypted values, replaces raw ciphertexts, and replaces values under sensitive key names (`password`, `token`, ... see `redact.keys`).

## Commands

| Command | Purpose |
| --- | --- |
| `field-crypto:key:generate [name]` | Create a key, or print a bare key when no name is given |
| `field-crypto:key:rotate <name>` | Add a new version of a key |
| `field-crypto:key:audit [model] [column]` | List keys, or count rows per key version |
| `field-crypto:reencrypt <model> <column>` | Move rows to the current key version (`--chunk`, `--dry-run`, `--encrypt-plaintext`) |
| `field-crypto:migration:suggest <column>` | Suggest a column definition (`--max-length`, `--deterministic`) |

`<model>` accepts `User` (resolved under `App\Models`) or a full class name; quote full class names so the shell keeps the backslashes.

## Security notes

- **Back up your keys.** Data encrypted with a lost key (or, for the database store, a lost master key) cannot be recovered.
- AEAD is XChaCha20-Poly1305 with a random 192-bit nonce. Each field key is split into separate subkeys per purpose.
- The table, column and a configurable namespace are authenticated with every value. Renaming a table or column therefore requires re-encrypting it; plan renames as: add new column, copy through the model, drop old column.
- `bind_record_id` also ties values to their primary key when it is known at write time (updates, and inserts with UUID/ULID keys). Rows inserted with an auto-increment id are bound the next time the value changes, or by `field-crypto:reencrypt`.
- Deterministic mode derives the nonce from a keyed hash of the context and plaintext (a synthetic IV). It leaks equality and nothing else.
- Ciphertext length reveals the approximate plaintext length.
- Encryption protects data at rest: database dumps, backups, replicas, read-only SQL injection. It does not protect against an attacker who can run code in your application.
- Only strings are encrypted; other scalar values are stored as their string form.

## Stored format

```
fc1:<mode>:<key version>:<base64url(nonce + ciphertext)>
```

Modes: `r` random, `b` random and bound to the record id, `d` deterministic.

## Testing

```bash
composer test
```

## License

MIT
