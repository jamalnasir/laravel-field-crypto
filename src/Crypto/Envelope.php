<?php

namespace Jamal\FieldCrypto\Crypto;

/**
 * The stored form of an encrypted value:
 *
 *     fc1:<mode>:<key version>:<base64url(nonce . ciphertext)>
 *
 * Modes: "r" random nonce, "b" random nonce bound to the record id,
 * "d" deterministic.
 */
final class Envelope
{
    public const PREFIX = 'fc1';
    public const MODE_RANDOM = 'r';
    public const MODE_BOUND = 'b';
    public const MODE_DETERMINISTIC = 'd';

    public function __construct(
        public readonly string $mode,
        public readonly int $version,
        public readonly string $payload,
    ) {
    }

    public static function looksEncrypted(string $value): bool
    {
        return self::parse($value) !== null;
    }

    public static function parse(string $value): ?self
    {
        if (! str_starts_with($value, self::PREFIX.':')) {
            return null;
        }

        $parts = explode(':', $value);

        if (count($parts) !== 4) {
            return null;
        }

        [, $mode, $version, $encoded] = $parts;

        if (! in_array($mode, [self::MODE_RANDOM, self::MODE_BOUND, self::MODE_DETERMINISTIC], true)
            || ! ctype_digit($version)
            || (int) $version < 1) {
            return null;
        }

        $payload = base64_decode(strtr($encoded, '-_', '+/'), true);

        if ($payload === false || $payload === '') {
            return null;
        }

        return new self($mode, (int) $version, $payload);
    }

    public function __toString(): string
    {
        return implode(':', [
            self::PREFIX,
            $this->mode,
            $this->version,
            rtrim(strtr(base64_encode($this->payload), '+/', '-_'), '='),
        ]);
    }

    /**
     * Length of the stored string for a plaintext of the given byte length.
     */
    public static function storedLength(int $plaintextBytes, int $versionDigits = 4): int
    {
        $raw = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES
            + $plaintextBytes
            + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;

        return strlen(self::PREFIX) + 1 + 1 + 1 + $versionDigits + 1 + (int) ceil($raw * 4 / 3);
    }
}
