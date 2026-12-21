<?php

namespace Jamal\FieldCrypto\Eloquent\Casts;

use Illuminate\Contracts\Database\Eloquent\CastsAttributes;
use Illuminate\Contracts\Database\Eloquent\SerializesCastableAttributes;
use Illuminate\Database\Eloquent\Model;
use Jamal\FieldCrypto\Crypto\Envelope;
use Jamal\FieldCrypto\Eloquent\EncryptedValue;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\FieldCryptoManager;
use Stringable;

/**
 * Encrypts an attribute with a random nonce. Use as:
 *
 *     'ssn' => Encrypted::class               key name "<table>.<column>"
 *     'ssn' => Encrypted::class.':pii'        explicit key name
 */
class Encrypted implements CastsAttributes, SerializesCastableAttributes
{
    /**
     * Each read builds a fresh value object, so Eloquent never writes a
     * cached one back on save.
     */
    public bool $withoutObjectCaching = true;

    protected bool $deterministic = false;

    public function __construct(protected ?string $keyName = null)
    {
    }

    public function isDeterministic(): bool
    {
        return $this->deterministic;
    }

    public function keyName(): ?string
    {
        return $this->keyName;
    }

    public function get(Model $model, string $key, mixed $value, array $attributes): ?EncryptedValue
    {
        if ($value === null) {
            return null;
        }

        $manager = $this->manager();

        return new EncryptedValue(
            $manager,
            $model,
            $manager->contextFor($model, $key, $this->keyName, $attributes),
            (string) $value,
        );
    }

    public function set(Model $model, string $key, mixed $value, array $attributes): ?string
    {
        if ($value === null) {
            return null;
        }

        $manager = $this->manager();
        $context = $manager->contextFor($model, $key, $this->keyName, $attributes);
        $cipher = $manager->cipher();

        if ($value instanceof EncryptedValue) {
            if ($this->canReuse($value, $context, $cipher->currentVersion($context->keyName))) {
                return $value->ciphertext();
            }

            $value = $value->plaintext();
        }

        if (! is_scalar($value) && ! $value instanceof Stringable) {
            throw new FieldCryptoException("Only string values can be encrypted; [{$key}] was given ".get_debug_type($value).'.');
        }

        $plaintext = (string) $value;

        if ($this->deterministic) {
            return $cipher->encryptDeterministic($plaintext, $context);
        }

        // Keep the stored ciphertext when the plaintext has not changed, so
        // re-assigning the same value does not make the model dirty.
        $existing = $attributes[$key] ?? null;

        if (is_string($existing)
            && Envelope::parse($existing)?->version === $cipher->currentVersion($context->keyName)) {
            try {
                if (hash_equals($cipher->decrypt($existing, $context), $plaintext)) {
                    return $existing;
                }
            } catch (FieldCryptoException) {
                // Unreadable existing value: replace it.
            }
        }

        return $cipher->encrypt($plaintext, $context, $manager->bindsRecordId());
    }

    /**
     * toArray() and toJson() expose the masked value only.
     */
    public function serialize(Model $model, string $key, mixed $value, array $attributes): ?string
    {
        return $value instanceof EncryptedValue ? $value->masked() : null;
    }

    private function canReuse(EncryptedValue $value, $context, int $currentVersion): bool
    {
        $envelope = Envelope::parse($value->ciphertext());
        $source = $value->context();

        if ($envelope === null || $envelope->version !== $currentVersion) {
            return false;
        }

        if ($source->table !== $context->table
            || $source->column !== $context->column
            || $source->keyName !== $context->keyName) {
            return false;
        }

        if ($envelope->mode === Envelope::MODE_BOUND) {
            return $source->recordId === $context->recordId;
        }

        return ($envelope->mode === Envelope::MODE_DETERMINISTIC) === $this->deterministic;
    }

    private function manager(): FieldCryptoManager
    {
        return app(FieldCryptoManager::class);
    }
}
