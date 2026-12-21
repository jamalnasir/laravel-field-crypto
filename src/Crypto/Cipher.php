<?php

namespace Jamal\FieldCrypto\Crypto;

use Jamal\FieldCrypto\Contracts\KeyStore;
use Jamal\FieldCrypto\Exceptions\DecryptionFailedException;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\Keys\Key;
use SensitiveParameter;

class Cipher
{
    private const NONCE_BYTES = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
    private const KDF_CONTEXT = 'fldcrypt';
    private const SUBKEY_RANDOM = 1;
    private const SUBKEY_DETERMINISTIC = 2;
    private const SUBKEY_NONCE = 3;

    public function __construct(
        private readonly KeyStore $keys,
        private readonly string $namespace,
    ) {
    }

    /**
     * Encrypt with a random nonce. When $bind is true and the context has a
     * record id, the value is also tied to that row.
     */
    public function encrypt(#[SensitiveParameter] string $plaintext, FieldContext $context, bool $bind = false): string
    {
        $key = $this->keys->current($context->keyName);
        $mode = $bind && $context->recordId !== null ? Envelope::MODE_BOUND : Envelope::MODE_RANDOM;
        $nonce = random_bytes(self::NONCE_BYTES);

        return (string) new Envelope($mode, $key->version, $nonce.$this->seal(
            $plaintext,
            $this->aad($context, $mode),
            $nonce,
            $this->subkey($key, self::SUBKEY_RANDOM),
        ));
    }

    /**
     * Encrypt so that equal plaintexts in the same column give equal
     * ciphertexts. The nonce is a keyed hash of the context and plaintext
     * (a synthetic IV), so no separate salt is needed.
     */
    public function encryptDeterministic(
        #[SensitiveParameter] string $plaintext,
        FieldContext $context,
        ?int $version = null,
    ): string {
        $key = $version === null
            ? $this->keys->current($context->keyName)
            : $this->keys->get($context->keyName, $version);

        $aad = $this->aad($context, Envelope::MODE_DETERMINISTIC);

        $nonce = sodium_crypto_generichash(
            pack('J', strlen($aad)).$aad.$plaintext,
            $this->subkey($key, self::SUBKEY_NONCE),
            self::NONCE_BYTES,
        );

        return (string) new Envelope(Envelope::MODE_DETERMINISTIC, $key->version, $nonce.$this->seal(
            $plaintext,
            $aad,
            $nonce,
            $this->subkey($key, self::SUBKEY_DETERMINISTIC),
        ));
    }

    /**
     * Every ciphertext a plaintext may be stored as, one per key version.
     * Used for equality search while a rotation is in progress.
     *
     * @return string[]
     */
    public function deterministicCandidates(#[SensitiveParameter] string $plaintext, FieldContext $context): array
    {
        return array_map(
            fn (int $version) => $this->encryptDeterministic($plaintext, $context, $version),
            $this->keys->versions($context->keyName),
        );
    }

    public function decrypt(string $stored, FieldContext $context): string
    {
        $envelope = Envelope::parse($stored);

        if ($envelope === null || strlen($envelope->payload) < self::NONCE_BYTES + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
            throw new DecryptionFailedException(
                "The value in [{$context->table}.{$context->column}] is not a field-crypto ciphertext."
            );
        }

        $key = $this->keys->get($context->keyName, $envelope->version);

        $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($envelope->payload, self::NONCE_BYTES),
            $this->aad($context, $envelope->mode),
            substr($envelope->payload, 0, self::NONCE_BYTES),
            $this->subkey($key, $envelope->mode === Envelope::MODE_DETERMINISTIC
                ? self::SUBKEY_DETERMINISTIC
                : self::SUBKEY_RANDOM),
        );

        if ($plaintext === false) {
            throw new DecryptionFailedException(
                "The value in [{$context->table}.{$context->column}] could not be decrypted: "
                .'wrong key, or the ciphertext was altered or moved.'
            );
        }

        return $plaintext;
    }

    public function currentVersion(string $keyName): int
    {
        return $this->keys->current($keyName)->version;
    }

    private function seal(
        #[SensitiveParameter] string $plaintext,
        string $aad,
        string $nonce,
        #[SensitiveParameter] string $key,
    ): string {
        return sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $aad, $nonce, $key);
    }

    private function subkey(Key $key, int $id): string
    {
        return sodium_crypto_kdf_derive_from_key(Key::BYTES, $id, self::KDF_CONTEXT, $key->bytes());
    }

    private function aad(FieldContext $context, string $mode): string
    {
        $parts = [$this->namespace, $context->table, $context->column, $mode];

        if ($mode === Envelope::MODE_BOUND) {
            if ($context->recordId === null) {
                throw new FieldCryptoException(
                    "The value in [{$context->table}.{$context->column}] is bound to a record id, but none is available."
                );
            }

            $parts[] = $context->recordId;
        }

        return json_encode($parts, JSON_THROW_ON_ERROR);
    }
}
