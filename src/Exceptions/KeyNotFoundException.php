<?php

namespace Jamal\FieldCrypto\Exceptions;

class KeyNotFoundException extends FieldCryptoException
{
    public static function forName(string $name, ?int $version = null): self
    {
        return new self($version === null
            ? "No encryption key is configured for [{$name}]."
            : "Encryption key [{$name}] has no version {$version}.");
    }
}
