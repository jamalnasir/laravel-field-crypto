<?php

namespace Jamal\FieldCrypto\Eloquent;

use Illuminate\Database\Eloquent\Builder;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\FieldCryptoManager;

/**
 * Optional helpers for models with encrypted casts.
 *
 * Masking rules are read from an $encryptedMasking property:
 *
 *     protected $encryptedMasking = [
 *         'email' => ['type' => 'email', 'keep_start' => 2],
 *         'ssn'   => ['pattern' => '***-**-####'],
 *     ];
 *
 * @method static Builder whereEncrypted(string $column, string $value)
 * @method static Builder orWhereEncrypted(string $column, string $value)
 */
trait HasEncryptedFields
{
    /**
     * @return array<string, mixed>
     */
    public function encryptedMaskingRule(string $attribute): array
    {
        return property_exists($this, 'encryptedMasking')
            ? ($this->encryptedMasking[$attribute] ?? [])
            : [];
    }

    /**
     * The plaintext of an attribute, subject to the authorization gate.
     *
     * @throws \Illuminate\Auth\Access\AuthorizationException
     */
    public function decrypted(string $attribute): ?string
    {
        $value = $this->getAttribute($attribute);

        if ($value !== null && ! $value instanceof EncryptedValue) {
            throw new FieldCryptoException("Attribute [{$attribute}] is not an encrypted attribute.");
        }

        return $value?->reveal();
    }

    /**
     * Names of the attributes that use an encrypted cast.
     *
     * @return string[]
     */
    public function encryptedAttributes(): array
    {
        $manager = app(FieldCryptoManager::class);

        return array_values(array_filter(
            array_keys($this->getCasts()),
            fn (string $attribute) => $manager->definition($this, $attribute) !== null,
        ));
    }

    /**
     * Equality search on a deterministic column. Matches rows written with
     * any key version, so it keeps working during a rotation.
     */
    public function scopeWhereEncrypted(Builder $query, string $column, string $value, string $boolean = 'and'): Builder
    {
        return $query->whereIn(
            $query->qualifyColumn($column),
            app(FieldCryptoManager::class)->searchValues($this, $column, $value),
            $boolean,
        );
    }

    public function scopeOrWhereEncrypted(Builder $query, string $column, string $value): Builder
    {
        return $this->scopeWhereEncrypted($query, $column, $value, 'or');
    }
}
