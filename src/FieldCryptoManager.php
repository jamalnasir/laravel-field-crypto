<?php

namespace Jamal\FieldCrypto;

use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\Eloquent\Model;
use Jamal\FieldCrypto\Contracts\KeyStore;
use Jamal\FieldCrypto\Crypto\Cipher;
use Jamal\FieldCrypto\Crypto\Envelope;
use Jamal\FieldCrypto\Crypto\FieldContext;
use Jamal\FieldCrypto\Eloquent\Casts\Encrypted;
use Jamal\FieldCrypto\Eloquent\EncryptedValue;
use Jamal\FieldCrypto\Exceptions\DecryptionFailedException;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\Keys\Key;
use Jamal\FieldCrypto\KeyStores\ConfigKeyStore;
use Jamal\FieldCrypto\KeyStores\DatabaseKeyStore;
use Jamal\FieldCrypto\Masking\Masker;
use SensitiveParameter;

class FieldCryptoManager
{
    private ?KeyStore $keyStore = null;

    private ?Cipher $cipher = null;

    private ?Masker $masker = null;

    private int $authorizationBypass = 0;

    public function __construct(private readonly Application $app)
    {
    }

    public function keyStore(): KeyStore
    {
        return $this->keyStore ??= $this->makeKeyStore();
    }

    /**
     * Swap the key store (custom stores, tests).
     */
    public function useKeyStore(KeyStore $store): static
    {
        $this->keyStore = $store;
        $this->cipher = null;

        return $this;
    }

    public function cipher(): Cipher
    {
        return $this->cipher ??= new Cipher(
            $this->keyStore(),
            (string) $this->config('namespace', 'field-crypto'),
        );
    }

    public function masker(): Masker
    {
        return $this->masker ??= new Masker((array) $this->config('masking', []));
    }

    public function generateKey(): string
    {
        return Key::generateEncoded();
    }

    public function bindsRecordId(): bool
    {
        return (bool) $this->config('bind_record_id', false);
    }

    /**
     * @param  array<string, mixed>|null  $attributes  raw model attributes, when known
     */
    public function contextFor(Model $model, string $column, ?string $keyName = null, ?array $attributes = null): FieldContext
    {
        $table = $model->getTable();
        $id = $attributes[$model->getKeyName()] ?? $model->getKey();

        return new FieldContext(
            $table,
            $column,
            $keyName ?: $table.'.'.$column,
            is_scalar($id) ? (string) $id : null,
        );
    }

    /**
     * How a model attribute is encrypted, or null if it is not.
     *
     * @return array{deterministic: bool, key: string}|null
     */
    public function definition(Model $model, string $attribute): ?array
    {
        $cast = $model->getCasts()[$attribute] ?? null;

        if (! is_string($cast)) {
            return null;
        }

        [$class, $arguments] = array_pad(explode(':', $cast, 2), 2, null);

        if (! is_a($class, Encrypted::class, true)) {
            return null;
        }

        /** @var Encrypted $instance */
        $instance = new $class(...($arguments === null ? [] : explode(',', $arguments)));

        return [
            'deterministic' => $instance->isDeterministic(),
            'key' => $instance->keyName() ?: $model->getTable().'.'.$attribute,
        ];
    }

    /**
     * Stored values to match in a WHERE IN for an equality search.
     *
     * @return string[]
     */
    public function searchValues(Model $model, string $column, #[SensitiveParameter] string $value): array
    {
        $definition = $this->definition($model, $column);

        if ($definition === null || ! $definition['deterministic']) {
            throw new FieldCryptoException(
                "[{$column}] on ".$model::class.' must use the EncryptedDeterministic cast to be searchable.'
            );
        }

        return $this->cipher()->deterministicCandidates(
            $value,
            new FieldContext($model->getTable(), $column, $definition['key']),
        );
    }

    /**
     * Decrypt a stored value. Values written before the column was encrypted
     * are passed through only when "allow_plaintext" is on.
     */
    public function decryptField(string $stored, FieldContext $context): string
    {
        if (! Envelope::looksEncrypted($stored)) {
            if ($this->config('allow_plaintext', false)) {
                return $stored;
            }

            throw new DecryptionFailedException(
                "The value in [{$context->table}.{$context->column}] is not encrypted. "
                .'Run field-crypto:reencrypt with --encrypt-plaintext, or enable allow_plaintext during migration.'
            );
        }

        return $this->cipher()->decrypt($stored, $context);
    }

    /**
     * @return array<string, mixed>
     */
    public function maskingRule(Model $model, string $attribute): array
    {
        return method_exists($model, 'encryptedMaskingRule')
            ? $model->encryptedMaskingRule($attribute)
            : [];
    }

    /**
     * Whether the current user may see the plaintext of an attribute.
     */
    public function allows(Model $model, string $attribute): bool
    {
        if ($this->authorizationBypass > 0 || ! $this->config('authorization.enabled', true)) {
            return true;
        }

        if ($this->config('authorization.bypass_in_console', true) && $this->app->runningInConsole()) {
            return true;
        }

        return $this->app->make(Gate::class)->allows(
            (string) $this->config('authorization.ability', 'view-decrypted'),
            [$model, $attribute],
        );
    }

    /**
     * Run a callback with the authorization gate switched off, for trusted
     * server-side work such as sending an email to an encrypted address.
     *
     * @template T
     *
     * @param  callable(): T  $callback
     * @return T
     */
    public function withoutAuthorization(callable $callback): mixed
    {
        $this->authorizationBypass++;

        try {
            return $callback();
        } finally {
            $this->authorizationBypass--;
        }
    }

    /**
     * Make an array safe to log: encrypted values become their masked form
     * and values under sensitive key names are replaced.
     *
     * @param  array<array-key, mixed>  $data
     * @param  string[]  $keys  extra key names to redact
     * @return array<array-key, mixed>
     */
    public function redact(array $data, array $keys = []): array
    {
        $sensitive = array_map('strtolower', array_merge((array) $this->config('redact.keys', []), $keys));
        $replacement = (string) $this->config('redact.replacement', '[REDACTED]');

        $walk = function (array $items) use (&$walk, $sensitive, $replacement): array {
            foreach ($items as $key => $value) {
                if ($value instanceof Model) {
                    $value = $value->toArray();
                }

                if ($value instanceof EncryptedValue) {
                    $items[$key] = $this->safeMask($value, $replacement);
                } elseif (is_string($key) && in_array(strtolower($key), $sensitive, true)) {
                    $items[$key] = $replacement;
                } elseif (is_string($value) && Envelope::looksEncrypted($value)) {
                    $items[$key] = $replacement;
                } elseif (is_array($value)) {
                    $items[$key] = $walk($value);
                } else {
                    $items[$key] = $value;
                }
            }

            return $items;
        };

        return $walk($data);
    }

    private function safeMask(EncryptedValue $value, string $replacement): string
    {
        try {
            return $value->masked();
        } catch (FieldCryptoException) {
            return $replacement;
        }
    }

    private function makeKeyStore(): KeyStore
    {
        $store = (string) $this->config('store', 'config');

        if ($store === 'config') {
            return new ConfigKeyStore((array) $this->config('keys', []));
        }

        if ($store === 'database') {
            $master = $this->config('database.master_key');

            if (! is_string($master) || $master === '') {
                throw new FieldCryptoException(
                    'The database key store needs FIELD_CRYPTO_MASTER_KEY. Generate one with: php artisan field-crypto:key:generate'
                );
            }

            return new DatabaseKeyStore(
                $this->app->make('db')->connection($this->config('database.connection')),
                (string) $this->config('database.table', 'field_crypto_keys'),
                Key::decode($master),
            );
        }

        if (class_exists($store) && is_a($store, KeyStore::class, true)) {
            return $this->app->make($store);
        }

        throw new FieldCryptoException("Unknown field-crypto key store [{$store}].");
    }

    private function config(string $key, mixed $default = null): mixed
    {
        return $this->app->make('config')->get('field-crypto.'.$key, $default);
    }
}
