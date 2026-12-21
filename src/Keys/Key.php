<?php

namespace Jamal\FieldCrypto\Keys;

use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use SensitiveParameter;

final class Key
{
    public const BYTES = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES;

    public function __construct(
        public readonly string $name,
        public readonly int $version,
        #[SensitiveParameter] private readonly string $bytes,
    ) {
        if (strlen($bytes) !== self::BYTES) {
            throw new FieldCryptoException("Key [{$name}] v{$version} must be exactly ".self::BYTES.' bytes.');
        }

        if ($version < 1) {
            throw new FieldCryptoException("Key [{$name}] has an invalid version [{$version}].");
        }
    }

    public function bytes(): string
    {
        return $this->bytes;
    }

    /**
     * Decode a key written as "base64:...." (or bare base64).
     */
    public static function decode(#[SensitiveParameter] string $encoded): string
    {
        $raw = str_starts_with($encoded, 'base64:') ? substr($encoded, 7) : $encoded;
        $bytes = base64_decode($raw, true);

        if ($bytes === false || strlen($bytes) !== self::BYTES) {
            throw new FieldCryptoException('Keys must be '.self::BYTES.' random bytes, base64 encoded.');
        }

        return $bytes;
    }

    public static function generateEncoded(): string
    {
        return 'base64:'.base64_encode(random_bytes(self::BYTES));
    }

    public function __debugInfo(): array
    {
        return ['name' => $this->name, 'version' => $this->version];
    }
}
