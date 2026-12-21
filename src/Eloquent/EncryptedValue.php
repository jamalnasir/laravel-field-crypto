<?php

namespace Jamal\FieldCrypto\Eloquent;

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Database\Eloquent\Model;
use Jamal\FieldCrypto\Crypto\Envelope;
use Jamal\FieldCrypto\Crypto\FieldContext;
use Jamal\FieldCrypto\FieldCryptoManager;
use JsonSerializable;
use Stringable;

/**
 * What an encrypted attribute returns. It prints, serializes and logs as the
 * masked value; the plaintext is only handed out by reveal().
 */
final class EncryptedValue implements JsonSerializable, Stringable
{
    private ?string $plaintext = null;

    public function __construct(
        private readonly FieldCryptoManager $manager,
        private readonly Model $model,
        private readonly FieldContext $context,
        private readonly string $stored,
    ) {
    }

    /**
     * The plaintext, if the current user may see it.
     *
     * @throws AuthorizationException
     * @throws \Jamal\FieldCrypto\Exceptions\FieldCryptoException
     */
    public function reveal(): string
    {
        if (! $this->canReveal()) {
            throw new AuthorizationException(
                "You are not allowed to view the decrypted [{$this->context->column}] value."
            );
        }

        return $this->plaintext();
    }

    /**
     * The plaintext if allowed, otherwise the masked value.
     */
    public function revealOrMask(): string
    {
        return $this->canReveal() ? $this->plaintext() : $this->masked();
    }

    public function canReveal(): bool
    {
        return $this->manager->allows($this->model, $this->context->column);
    }

    public function masked(): string
    {
        return $this->manager->masker()->mask(
            $this->plaintext(),
            $this->manager->maskingRule($this->model, $this->context->column),
        );
    }

    /**
     * The raw stored string.
     */
    public function ciphertext(): string
    {
        return $this->stored;
    }

    public function isEncrypted(): bool
    {
        return Envelope::looksEncrypted($this->stored);
    }

    public function keyVersion(): ?int
    {
        return Envelope::parse($this->stored)?->version;
    }

    public function context(): FieldContext
    {
        return $this->context;
    }

    /**
     * The plaintext with no authorization check. For the package's own use
     * (casts, re-encryption); application code should call reveal().
     *
     * @internal
     */
    public function plaintext(): string
    {
        return $this->plaintext ??= $this->manager->decryptField($this->stored, $this->context);
    }

    public function jsonSerialize(): string
    {
        return $this->masked();
    }

    public function __toString(): string
    {
        return $this->masked();
    }

    public function __debugInfo(): array
    {
        return [
            'column' => $this->context->table.'.'.$this->context->column,
            'keyVersion' => $this->keyVersion(),
        ];
    }

    public function __serialize(): array
    {
        throw new \LogicException('Encrypted values cannot be serialized; serialize the model instead.');
    }
}
