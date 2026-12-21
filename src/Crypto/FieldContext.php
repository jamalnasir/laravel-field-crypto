<?php

namespace Jamal\FieldCrypto\Crypto;

/**
 * Where an encrypted value lives. It selects the key and is authenticated
 * with the ciphertext, so a value cannot be moved to another column
 * (or, in bound mode, another row) and still decrypt.
 */
final class FieldContext
{
    public function __construct(
        public readonly string $table,
        public readonly string $column,
        public readonly string $keyName,
        public readonly ?string $recordId = null,
    ) {
    }

    public function withRecordId(?string $recordId): self
    {
        return new self($this->table, $this->column, $this->keyName, $recordId);
    }
}
