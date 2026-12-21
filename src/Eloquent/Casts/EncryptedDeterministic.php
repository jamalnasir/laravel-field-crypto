<?php

namespace Jamal\FieldCrypto\Eloquent\Casts;

/**
 * Encrypts an attribute so equal plaintexts give equal ciphertexts, which
 * allows equality search (see HasEncryptedFields::scopeWhereEncrypted) and
 * unique indexes. This reveals which rows share a value: do not use it for
 * low-entropy or highly sensitive data.
 */
class EncryptedDeterministic extends Encrypted
{
    protected bool $deterministic = true;
}
